#!/bin/sh
set -eu
# infra/corp-postgres-bootstrap provisions the unprivileged zammad role and
# database so corp never mounts PostgreSQL superuser credentials.
export PGPASSWORD="$POSTGRESQL_PASS"
until psql --host="$POSTGRESQL_HOST" --username=zammad --dbname=zammad --no-password --tuples-only \
    --command='SELECT 1' >/dev/null 2>&1; do
  echo "Waiting for Zammad PostgreSQL database..."
  sleep 3
done
