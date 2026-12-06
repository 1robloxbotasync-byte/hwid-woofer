@echo off
setlocal
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1

set "WDK=C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0"
set "WDKLIB=C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0"
if not exist "%WDK%\km\ntddk.h" (
    for /d %%i in ("C:\Program Files (x86)\Windows Kits\10\Include\*") do set "WDK=%%i"
    for /d %%j in ("C:\Program Files (x86)\Windows Kits\10\Lib\*") do set "WDKLIB=%%j"
)

cd /d "%~dp0"

cl /nologo /c /kernel /GS- /W4 /D_AMD64_ ^
   /I"%WDK%\km" /I"%WDK%\shared" /I"%WDK%\um" ^
   robrun_driver.c /Fo:robrun_driver.obj
if errorlevel 1 goto fail

link /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /MACHINE:X64 ^
     /LIBPATH:"%WDKLIB%\km\x64" ^
     /OUT:robrun_driver.sys ^
     robrun_driver.obj ntoskrnl.lib hal.lib BufferOverflowK.lib
if errorlevel 1 goto fail

echo BUILD OK: %~dp0robrun_driver.sys
goto end

:fail
echo BUILD FAILED

:end
endlocal
