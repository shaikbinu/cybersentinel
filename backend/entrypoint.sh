#!/bin/sh
# Apply migrations (and sync the role catalogue) before serving, when CS_MIGRATE_ON_START=true.
set -eu
case "${CS_MIGRATE_ON_START:-false}" in
  true|1) python -m cybersentinel.cli migrate ;;
esac
exec uvicorn cybersentinel.asgi:app --host 0.0.0.0 --port 8000 --workers "${CS_API_WORKERS:-4}" --no-server-header
