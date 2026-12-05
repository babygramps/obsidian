FROM couchdb:3.4

# Bake LiveSync-required settings directly into local.d with CouchDB's uid/gid
# so Coolify deployments never hit host bind-mount ownership issues.
COPY --chown=5984:5984 obsidian-livesync.ini /opt/couchdb/etc/local.d/obsidian-livesync.ini
