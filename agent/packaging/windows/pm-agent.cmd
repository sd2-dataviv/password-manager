@echo off
rem pm-agent launcher (on the system PATH). -I (isolated mode) ignores PYTHON* environment
rem variables and user site-packages; python312._pth limits imports to the bundled folders.
rem -B: no __pycache__ folders, which uninstalling would leave behind.
"%~dp0python\python.exe" -I -B -m pm_agent %*
