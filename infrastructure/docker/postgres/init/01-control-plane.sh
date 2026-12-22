#!/bin/sh
# Bootstrap for the local control-plane database. Runs once, on an empty data
# volume, as the postgres superuser (official image entrypoint).
#
# Roles:
#   cp_migrator  owns control_plane; used only by `core-api migrate`
#   cp_app_rw    NOLOGIN group role; migrations GRANT table privileges to it
#   cp_app       runtime login role, member of cp_app_rw, no DDL rights
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v migrator_pw="$CP_MIGRATOR_PASSWORD" -v app_pw="$CP_APP_PASSWORD" <<'SQL'
CREATE ROLE cp_migrator LOGIN PASSWORD :'migrator_pw';
CREATE ROLE cp_app_rw NOLOGIN;
CREATE ROLE cp_app LOGIN PASSWORD :'app_pw' IN ROLE cp_app_rw;
CREATE DATABASE control_plane OWNER cp_migrator;
REVOKE ALL ON DATABASE control_plane FROM PUBLIC;
GRANT CONNECT ON DATABASE control_plane TO cp_app;
\connect control_plane
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO cp_app_rw;
SQL
