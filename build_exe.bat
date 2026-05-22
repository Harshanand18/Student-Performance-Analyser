@echo off
echo Building Student Performance Analyzer (SPA) Executable...
pyinstaller --onefile PRN_analyzer.py
echo Build complete. The executable can be found in the dist directory.
pause
