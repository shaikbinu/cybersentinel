#!/bin/bash
# Runs once, when the data directory is first initialised.
set -euo pipefail
APP_PW=$(cat /run/secrets/postgres_app)
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  --set=app_pw="$APP_PW" <<'SQL'
CREATE ROLE cs_app LOGIN PASSWORD :'app_pw';
CREATE DATABASE cybersentinel OWNER cs_app;
\connect cybersentinel
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL
