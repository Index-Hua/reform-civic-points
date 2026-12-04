@echo off
rem reform-civic-points build (MinHook + map)
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d "%~dp0src"
cl /nologo /LD /O2 /EHsc /std:c++17 /MT /utf-8 /Fe:"%~dp0reform_civic_points.dll" ^
  reform_civic_points.cpp ^
  "%~dp0third_party\minhook\src\hde\hde64.c" ^
  "%~dp0third_party\minhook\src\buffer.c" ^
  "%~dp0third_party\minhook\src\trampoline.c" ^
  "%~dp0third_party\minhook\src\hook.c" ^
  /I"%~dp0third_party\minhook\include" /I"%~dp0third_party\minhook\src" /I"%~dp0third_party\minhook\src\hde" ^
  user32.lib advapi32.lib /link /MAP:"%~dp0reform_civic_points.map"
if errorlevel 1 (
  echo BUILD FAILED
  exit /b 1
)
del /q *.obj 2>nul
echo BUILD OK