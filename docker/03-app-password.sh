#!/bin/sh
# Runs once, when the database volume is first created (after schema.sql and
# roles.sql): gives the app's least-privilege role its password. The value is
# passed as a psql variable, so it is quoted by psql and can't break the SQL.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -v pw="$BLOG_APP_PASSWORD" <<'SQL'
ALTER ROLE blog_app PASSWORD :'pw';
SQL
