FROM node:24-alpine AS test
WORKDIR /app
COPY vault.mjs oauth.mjs server.mjs server.test.mjs ./
RUN node --test

FROM node:24-alpine
WORKDIR /app
ENV NODE_ENV=production PORT=8080 VAULT_DIR=/vault DAILY_NOTES_DIR=Daily TZ=America/Los_Angeles
COPY --from=test /app/vault.mjs /app/oauth.mjs /app/server.mjs ./
# Pre-create /vault with UID/GID 1000:1000 (node:node) to match linuxserver/obsidian (PUID=1000, PGID=1000).
RUN mkdir -p /vault && chown node:node /vault
USER node
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s \
  CMD node -e "fetch('http://127.0.0.1:8080/healthz').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"
CMD ["node", "server.mjs"]
