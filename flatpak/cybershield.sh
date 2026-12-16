#!/bin/sh
# Python isolated mode (-I): ignores PYTHONPATH, PYTHONHOME, PYTHONSTARTUP and user site-packages, so nothing outside /app
# can be imported into CyberShield. The app folder is added explicitly instead of through PYTHONPATH.
export PYTHONDONTWRITEBYTECODE=1
exec /usr/bin/python3 -I -c 'import sys, runpy; sys.path.insert(0, "/app/lib/cybershield"); sys.argv[0] = "cybershield"; runpy.run_module("cybershield", run_name="__main__", alter_sys=True)' "$@"
