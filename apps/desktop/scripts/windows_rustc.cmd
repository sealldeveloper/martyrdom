@echo off
python "%~dp0windows_rustc.py" %*
exit /b %errorlevel%
