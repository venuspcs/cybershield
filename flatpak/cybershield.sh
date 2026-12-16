#!/bin/sh
export PYTHONPATH=/app/lib/cybershield${PYTHONPATH:+:$PYTHONPATH}
export PYTHONDONTWRITEBYTECODE=1
exec python3 -m cybershield "$@"
