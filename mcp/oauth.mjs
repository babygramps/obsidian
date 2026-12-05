// Zero-dependency MCP OAuth 2.1 Authorization Server + Dynamic Client Registration (RFC 7591)
// brokered to Pocket ID (OIDC + PKCE S256 + RS256 JWKS verification).
// Node 24 built-ins only.
import {
  createHash,
  createHmac,
  createPublicKey,
  randomBytes,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto';

const DEFAULT_ALLOWED_REDIRECT_PREFIXES = [
  'https://claude.ai/api/mcp/auth_callback',
  'https://claude.com/api/mcp/auth_callback',
  'https://chatgpt.com/connector_platform_oauth_redirect',
  'https://chatgpt.com/connector/oauth/',
  'https://chat.openai.com/connector_platform_oauth_redirect',
  'https://chat.openai.com/connector/oauth/',
  'https://oauth-redirect.googleusercontent.com/',
  'https://oauth-redirect-sandbox.googleusercontent.com/',
  'https://vertexaisearch.cloud.google.com/oauth-redirect',
  'https://gemini.google.com/',
];

const ACCESS_TOKEN_TTL_SEC = 3600; // 1 hour
const REFRESH_TOKEN_TTL_SEC = 30 * 24 * 3600; // 30 days
const PENDING_AUTH_TTL_MS = 10 * 60 * 1000; // 10 minutes
const AUTH_CODE_TTL_MS = 2 * 60 * 1000; // 2 minutes
const JWKS_CACHE_TTL_MS = 15 * 60 * 1000; // 15 minutes

const b64url = (input) => Buffer.from(input).toString('base64url');
const unb64url = (str) => Buffer.from(str, 'base64url');

function pkceS256(verifier) {
  return createHash('sha256').update(verifier).digest('base64url');
}

function isAllowedRedirectUri(uri, allowedPrefixes) {
  if (typeof uri !== 'string' || uri.length > 512) return false;
  let parsed;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }
  if (parsed.hash) return false;
  // RFC 8252 Section 7.3: allow ephemeral loopback callbacks for native/CLI MCP clients (e.g. Codex CLI).
  if (
    parsed.protocol === 'http:' &&
    (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost' || parsed.hostname === '[::1]') &&
    parsed.port !== ''
  ) {
    return true;
  }
  return allowedPrefixes.some((prefix) => {
    if (prefix.endsWith('/')) {
      return uri.startsWith(prefix) && uri.length > prefix.length;
    }
    return uri === prefix;
  });
}

function hmacSign(secret, data) {
  return createHmac('sha256', secret).update(data).digest('base64url');
}

function timingSafeStringEqual(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  return bufA.length === bufB.length && timingSafeEqual(bufA, bufB);
}

function signCompactToken(secret, payloadObj) {
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = b64url(JSON.stringify(payloadObj));
  const sig = hmacSign(secret, `${header}.${payload}`);
  return `${header}.${payload}.${sig}`;
}

function verifyCompactToken(secret, token) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, payload, sig] = parts;
  const expected = hmacSign(secret, `${header}.${payload}`);
  if (!timingSafeStringEqual(sig, expected)) return null;
  try {
    const parsedHeader = JSON.parse(unb64url(header).toString('utf8'));
    if (parsedHeader.alg !== 'HS256') return null;
    const parsedPayload = JSON.parse(unb64url(payload).toString('utf8'));
    const now = Math.floor(Date.now() / 1000);
    if (typeof parsedPayload.exp !== 'number' || parsedPayload.exp <= now) return null;
    return parsedPayload;
  } catch {
    return null;
  }
}

export function createOAuthBroker({
  publicUrl,
  signingSecret,
  oidcIssuer,
  oidcClientId,
  oidcClientSecret,
  allowedSubs = [],
  allowedRedirectPrefixes = DEFAULT_ALLOWED_REDIRECT_PREFIXES,
  fetchImpl = fetch,
}) {
  const baseUrl = publicUrl.replace(/\/+$/, '');
  const issuerUrl = oidcIssuer.replace(/\/+$/, '');
  const resourceUrl = `${baseUrl}/mcp`;
  const pocketCallbackUrl = `${baseUrl}/oauth/pocket-callback`;
  const allowedSubSet = new Set(allowedSubs.map((s) => s.trim()).filter(Boolean));
  if (allowedSubSet.size === 0) {
    throw new Error('ALLOWED_OIDC_SUBS must contain at least one Pocket ID subject UUID');
  }

  const clientSecretKey = createHash('sha256').update(`client:${signingSecret}`).digest();
  const tokenSecretKey = createHash('sha256').update(`token:${signingSecret}`).digest();

  const pendingAuths = new Map();
  const authCodes = new Map();

  let discoveryCache = null;
  let jwksCache = { keys: [], fetchedAt: 0 };

  function pruneExpired() {
    const now = Date.now();
    for (const [k, v] of pendingAuths) {
      if (v.expiresAt <= now) pendingAuths.delete(k);
    }
    for (const [k, v] of authCodes) {
      if (v.expiresAt <= now) authCodes.delete(k);
    }
  }

  async function getDiscovery() {
    if (discoveryCache) return discoveryCache;
    const res = await fetchImpl(`${issuerUrl}/.well-known/openid-configuration`);
    if (!res.ok) {
      throw new Error(`OIDC discovery failed with HTTP ${res.status}`);
    }
    discoveryCache = await res.json();
    return discoveryCache;
  }

  async function getJwks(forceRefresh = false) {
    const now = Date.now();
    if (!forceRefresh && jwksCache.keys.length > 0 && now - jwksCache.fetchedAt < JWKS_CACHE_TTL_MS) {
      return jwksCache.keys;
    }
    const disc = await getDiscovery();
    const res = await fetchImpl(disc.jwks_uri);
    if (!res.ok) {
      throw new Error(`JWKS fetch failed with HTTP ${res.status}`);
    }
    const data = await res.json();
    jwksCache = { keys: data.keys ?? [], fetchedAt: now };
    return jwksCache.keys;
  }

  async function verifyUpstreamIdToken(idToken, expectedNonce) {
    if (typeof idToken !== 'string') throw new Error('Missing id_token from Pocket ID');
    const parts = idToken.split('.');
    if (parts.length !== 3) throw new Error('Malformed id_token JWT');
    const [rawHeader, rawPayload, rawSig] = parts;

    const header = JSON.parse(unb64url(rawHeader).toString('utf8'));
    const payload = JSON.parse(unb64url(rawPayload).toString('utf8'));

    if (header.alg !== 'RS256') {
      throw new Error(`Unsupported id_token alg: ${header.alg}`);
    }

    let keys = await getJwks(false);
    let jwk = keys.find((k) => (!header.kid || k.kid === header.kid) && k.kty === 'RSA');
    if (!jwk) {
      keys = await getJwks(true);
      jwk = keys.find((k) => (!header.kid || k.kid === header.kid) && k.kty === 'RSA');
    }
    if (!jwk) {
      throw new Error('Matching signing key not found in Pocket ID JWKS');
    }

    const publicKey = createPublicKey({ key: jwk, format: 'jwk' });
    const sigOk = cryptoVerify(
      'RSA-SHA256',
      Buffer.from(`${rawHeader}.${rawPayload}`),
      publicKey,
      unb64url(rawSig),
    );
    if (!sigOk) {
      throw new Error('Invalid id_token signature');
    }

    const now = Math.floor(Date.now() / 1000);
    if (payload.iss !== issuerUrl) {
      throw new Error(`Unexpected id_token issuer: ${payload.iss}`);
    }
    const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!audList.includes(oidcClientId)) {
      throw new Error('id_token audience mismatch');
    }
    if (typeof payload.exp !== 'number' || payload.exp <= now - 30) {
      throw new Error('id_token expired');
    }
    if (payload.nonce !== expectedNonce) {
      throw new Error('id_token nonce mismatch');
    }
    if (typeof payload.sub !== 'string' || !allowedSubSet.has(payload.sub)) {
      throw new Error('Pocket ID user is not authorized for this vault');
    }

    return payload;
  }

  function encodeClientId(clientMeta) {
    const body = b64url(JSON.stringify(clientMeta));
    const sig = hmacSign(clientSecretKey, body);
    return `obs_${body}.${sig}`;
  }

  function decodeClientId(clientId) {
    if (typeof clientId !== 'string' || !clientId.startsWith('obs_')) return null;
    const rest = clientId.slice(4);
    const dot = rest.indexOf('.');
    if (dot === -1) return null;
    const body = rest.slice(0, dot);
    const sig = rest.slice(dot + 1);
    const expected = hmacSign(clientSecretKey, body);
    if (!timingSafeStringEqual(sig, expected)) return null;
    try {
      const parsed = JSON.parse(unb64url(body).toString('utf8'));
      if (!Array.isArray(parsed.redirect_uris) || parsed.redirect_uris.length === 0) return null;
      return parsed;
    } catch {
      return null;
    }
  }

  function mintTokens({ sub, clientId, resource }) {
    const now = Math.floor(Date.now() / 1000);
    const accessToken = signCompactToken(tokenSecretKey, {
      typ: 'at',
      iss: baseUrl,
      aud: resource || resourceUrl,
      sub,
      client_id: clientId,
      scope: 'obsidian',
      iat: now,
      exp: now + ACCESS_TOKEN_TTL_SEC,
    });
    const refreshToken = signCompactToken(tokenSecretKey, {
      typ: 'rt',
      iss: baseUrl,
      sub,
      client_id: clientId,
      scope: 'obsidian',
      iat: now,
      exp: now + REFRESH_TOKEN_TTL_SEC,
    });
    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: ACCESS_TOKEN_TTL_SEC,
      refresh_token: refreshToken,
      scope: 'obsidian',
    };
  }

  return {
    resourceMetadataUrl: `${baseUrl}/.well-known/oauth-protected-resource`,

    getProtectedResourceMetadata() {
      return {
        resource: resourceUrl,
        authorization_servers: [baseUrl],
        bearer_methods_supported: ['header'],
        scopes_supported: ['obsidian'],
      };
    },

    getAuthorizationServerMetadata() {
      return {
        issuer: baseUrl,
        authorization_endpoint: `${baseUrl}/oauth/authorize`,
        token_endpoint: `${baseUrl}/oauth/token`,
        registration_endpoint: `${baseUrl}/oauth/register`,
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        code_challenge_methods_supported: ['S256'],
        token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
        scopes_supported: ['obsidian'],
      };
    },

    registerClient(body) {
      const uris = body?.redirect_uris;
      if (!Array.isArray(uris) || uris.length === 0 || uris.length > 10) {
        return {
          status: 400,
          body: { error: 'invalid_redirect_uri', error_description: 'redirect_uris must be a non-empty array' },
        };
      }
      for (const uri of uris) {
        if (!isAllowedRedirectUri(uri, allowedRedirectPrefixes)) {
          return {
            status: 400,
            body: {
              error: 'invalid_redirect_uri',
              error_description: `Redirect URI not in allowlist: ${uri}`,
            },
          };
        }
      }
      const clientName =
        typeof body?.client_name === 'string' && body.client_name.trim()
          ? body.client_name.trim().slice(0, 80)
          : 'MCP Client';
      const issuedAt = Math.floor(Date.now() / 1000);
      const clientId = encodeClientId({ redirect_uris: uris, client_name: clientName, iat: issuedAt });
      return {
        status: 201,
        body: {
          client_id: clientId,
          client_id_issued_at: issuedAt,
          client_name: clientName,
          redirect_uris: uris,
          grant_types: ['authorization_code', 'refresh_token'],
          response_types: ['code'],
          token_endpoint_auth_method: 'none',
        },
      };
    },

    async startAuthorize(searchParams) {
      pruneExpired();
      const responseType = searchParams.get('response_type');
      const clientId = searchParams.get('client_id');
      const redirectUri = searchParams.get('redirect_uri');
      const clientState = searchParams.get('state') ?? '';
      const codeChallenge = searchParams.get('code_challenge');
      const codeChallengeMethod = searchParams.get('code_challenge_method');
      const resource = searchParams.get('resource') || resourceUrl;

      const client = decodeClientId(clientId);
      if (!client) {
        return { status: 400, body: { error: 'invalid_client', error_description: 'Unknown or invalid client_id' } };
      }
      if (!redirectUri || !client.redirect_uris.includes(redirectUri) || !isAllowedRedirectUri(redirectUri, allowedRedirectPrefixes)) {
        return { status: 400, body: { error: 'invalid_request', error_description: 'Invalid redirect_uri' } };
      }
      if (responseType !== 'code') {
        return { status: 400, body: { error: 'unsupported_response_type', error_description: 'Only response_type=code is supported' } };
      }
      if (!codeChallenge || codeChallengeMethod !== 'S256') {
        return { status: 400, body: { error: 'invalid_request', error_description: 'PKCE S256 code_challenge is required' } };
      }

      const disc = await getDiscovery();
      const upstreamState = randomBytes(24).toString('base64url');
      const upstreamVerifier = randomBytes(32).toString('base64url');
      const upstreamNonce = randomBytes(24).toString('base64url');

      pendingAuths.set(upstreamState, {
        clientId,
        redirectUri,
        clientState,
        codeChallenge,
        upstreamVerifier,
        upstreamNonce,
        resource,
        expiresAt: Date.now() + PENDING_AUTH_TTL_MS,
      });

      const authUrl = new URL(disc.authorization_endpoint);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('client_id', oidcClientId);
      authUrl.searchParams.set('redirect_uri', pocketCallbackUrl);
      authUrl.searchParams.set('scope', 'openid');
      authUrl.searchParams.set('state', upstreamState);
      authUrl.searchParams.set('nonce', upstreamNonce);
      authUrl.searchParams.set('code_challenge', pkceS256(upstreamVerifier));
      authUrl.searchParams.set('code_challenge_method', 'S256');

      return { status: 302, location: authUrl.toString() };
    },

    async handlePocketCallback(searchParams) {
      pruneExpired();
      const upstreamState = searchParams.get('state');
      const upstreamError = searchParams.get('error');
      const upstreamCode = searchParams.get('code');

      if (!upstreamState || !pendingAuths.has(upstreamState)) {
        return { status: 400, body: { error: 'invalid_request', error_description: 'Unknown or expired OAuth state' } };
      }

      const pending = pendingAuths.get(upstreamState);
      pendingAuths.delete(upstreamState);

      const back = new URL(pending.redirectUri);
      if (upstreamError) {
        back.searchParams.set('error', upstreamError);
        if (pending.clientState) back.searchParams.set('state', pending.clientState);
        return { status: 302, location: back.toString() };
      }
      if (!upstreamCode) {
        back.searchParams.set('error', 'server_error');
        back.searchParams.set('error_description', 'Missing authorization code from Pocket ID');
        if (pending.clientState) back.searchParams.set('state', pending.clientState);
        return { status: 302, location: back.toString() };
      }

      const disc = await getDiscovery();
      const form = new URLSearchParams({
        grant_type: 'authorization_code',
        code: upstreamCode,
        redirect_uri: pocketCallbackUrl,
        client_id: oidcClientId,
        client_secret: oidcClientSecret,
        code_verifier: pending.upstreamVerifier,
      });

      const tokenRes = await fetchImpl(disc.token_endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
        body: form.toString(),
      });
      if (!tokenRes.ok) {
        back.searchParams.set('error', 'server_error');
        back.searchParams.set('error_description', 'Pocket ID token exchange failed');
        if (pending.clientState) back.searchParams.set('state', pending.clientState);
        return { status: 302, location: back.toString() };
      }

      const tokenJson = await tokenRes.json();
      let claims;
      try {
        claims = await verifyUpstreamIdToken(tokenJson.id_token, pending.upstreamNonce);
      } catch (err) {
        back.searchParams.set('error', 'access_denied');
        back.searchParams.set('error_description', err instanceof Error ? err.message : 'Unauthorized');
        if (pending.clientState) back.searchParams.set('state', pending.clientState);
        return { status: 302, location: back.toString() };
      }

      const mcpCode = randomBytes(32).toString('base64url');
      authCodes.set(mcpCode, {
        clientId: pending.clientId,
        redirectUri: pending.redirectUri,
        codeChallenge: pending.codeChallenge,
        sub: claims.sub,
        resource: pending.resource,
        expiresAt: Date.now() + AUTH_CODE_TTL_MS,
      });

      back.searchParams.set('code', mcpCode);
      if (pending.clientState) back.searchParams.set('state', pending.clientState);
      return { status: 302, location: back.toString() };
    },

    exchangeToken(params) {
      pruneExpired();
      const grantType = params.grant_type;
      const clientId = params.client_id;

      if (grantType === 'authorization_code') {
        const code = params.code;
        const redirectUri = params.redirect_uri;
        const codeVerifier = params.code_verifier;

        if (!code || !authCodes.has(code)) {
          return { status: 400, body: { error: 'invalid_grant', error_description: 'Invalid or expired authorization code' } };
        }
        const record = authCodes.get(code);
        authCodes.delete(code);

        if (clientId && record.clientId !== clientId) {
          return { status: 400, body: { error: 'invalid_grant', error_description: 'client_id mismatch' } };
        }
        if (record.redirectUri !== redirectUri) {
          return { status: 400, body: { error: 'invalid_grant', error_description: 'redirect_uri mismatch' } };
        }
        if (typeof codeVerifier !== 'string' || !timingSafeStringEqual(pkceS256(codeVerifier), record.codeChallenge)) {
          return { status: 400, body: { error: 'invalid_grant', error_description: 'PKCE verification failed' } };
        }

        return { status: 200, body: mintTokens(record) };
      }

      if (grantType === 'refresh_token') {
        const parsed = verifyCompactToken(tokenSecretKey, params.refresh_token);
        if (!parsed || parsed.typ !== 'rt' || parsed.iss !== baseUrl) {
          return { status: 400, body: { error: 'invalid_grant', error_description: 'Invalid or expired refresh_token' } };
        }
        if (clientId && parsed.client_id !== clientId) {
          return { status: 400, body: { error: 'invalid_grant', error_description: 'client_id mismatch' } };
        }
        if (!allowedSubSet.has(parsed.sub)) {
          return { status: 400, body: { error: 'invalid_grant', error_description: 'User no longer authorized' } };
        }
        return { status: 200, body: mintTokens({ sub: parsed.sub, clientId: parsed.client_id, resource: resourceUrl }) };
      }

      return { status: 400, body: { error: 'unsupported_grant_type', error_description: 'Unsupported grant_type' } };
    },

    verifyAccessToken(token) {
      const parsed = verifyCompactToken(tokenSecretKey, token);
      if (!parsed || parsed.typ !== 'at' || parsed.iss !== baseUrl) return null;
      if (!allowedSubSet.has(parsed.sub)) return null;
      return parsed;
    },
  };
}
