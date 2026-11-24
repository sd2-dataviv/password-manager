#!/bin/sh
set -eu

# Fail fast on invalid or insecure configuration. Otherwise uvicorn's worker
# supervisor would keep restarting crashing workers instead of exiting.
python -c "from app.config import get_settings; get_settings()" || {
  echo "Configuration error, refusing to start." >&2
  exit 78
}

# Migrations take a Postgres advisory lock (see migrations/env.py), so several
# replicas starting at once is safe. Set RUN_MIGRATIONS=false to run them as a separate job.
if [ "${RUN_MIGRATIONS:-true}" = "true" ]; then
  echo "Applying database migrations..."
  alembic upgrade head
fi

exec "$@"
