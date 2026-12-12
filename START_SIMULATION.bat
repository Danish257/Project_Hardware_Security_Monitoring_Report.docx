@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if not errorlevel 1 (
    py -3 simulation.py
    goto finished
)
where python >nul 2>nul
if not errorlevel 1 (
    python simulation.py
    goto finished
)
echo Python 3 was not found. Install Python 3 with Tcl/Tk enabled.
echo Select Add python.exe to PATH in the standard Windows installer.
:finished
pause
endlocal
