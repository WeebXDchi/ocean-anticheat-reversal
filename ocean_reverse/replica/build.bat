@echo off
setlocal
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d "%~dp0"
if not exist build mkdir build
if not exist build\lua54 mkdir build\lua54
rc /nologo /fo build\ocean.res ocean.rc
if errorlevel 1 (echo RC_FAILED & exit /b 1)
cl /nologo /O2 /MT /W3 /D_CRT_SECURE_NO_WARNINGS /I third_party\lua54 /c /Fo:build\lua54\ third_party\lua54\*.c
if errorlevel 1 (echo LUA_BUILD_FAILED & exit /b 1)
set DEFS=/DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX
cl /nologo /utf-8 /std:c++20 /EHsc /O2 /MT /W3 %DEFS% /I include /I src /I third_party\lua54 /Fe:build\Ocean.exe /Fo:build\ src\main.cpp src\util.cpp src\scanner.cpp src\yara_engine.cpp src\lua_engine.cpp src\screenshot.cpp src\memory_scanner.cpp src\disk_forensics.cpp src\registry_forensics.cpp src\pe_analyzer.cpp src\game_scanners.cpp src\system_forensics.cpp src\db.cpp src\app.cpp src\server.cpp build\lua54\*.obj build\ocean.res /link /SUBSYSTEM:WINDOWS /MANIFEST:EMBED /MANIFESTINPUT:ocean.manifest /MANIFESTUAC:"level='requireAdministrator' uiAccess='false'" ws2_32.lib advapi32.lib shell32.lib user32.lib gdi32.lib psapi.lib bcrypt.lib
if errorlevel 1 (echo BUILD_FAILED & exit /b 1)
echo BUILD_OK
