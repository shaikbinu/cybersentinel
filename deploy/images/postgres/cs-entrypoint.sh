#!/bin/sh
# PostgreSQL refuses a key readable by others; copy the mounted key with strict permissions first.
set -e
install -o postgres -g postgres -m 0600 /run/cs-tls/tls.key /etc/postgresql-tls/server.key
install -o postgres -g postgres -m 0644 /run/cs-tls/tls.crt /etc/postgresql-tls/server.crt
install -o postgres -g postgres -m 0644 /run/cs-tls/ca.crt  /etc/postgresql-tls/ca.crt
exec docker-entrypoint.sh "$@"
