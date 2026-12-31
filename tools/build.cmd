@echo off
rem Builds bin\chooser-probe.exe for x64. Needs Visual Studio or its Build Tools with the
rem "Desktop development with C++" workload.
setlocal
cd /d "%~dp0"

rem vcvarsall.bat also expects to find vswhere on the PATH.
set "PATH=%PATH%;%ProgramFiles(x86)%\Microsoft Visual Studio\Installer"
set "vs="
for /f "usebackq delims=" %%i in (`vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "vs=%%i"
if not defined vs (
    echo Visual C++ build tools not found. 1>&2
    exit /b 1
)
call "%vs%\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul || exit /b 1

if not exist bin mkdir bin
if not exist obj mkdir obj

rem Hybrid CRT: /MT links the compiler's runtime (vcruntime) into the program, so nobody needs the
rem Visual C++ Redistributable. The Universal CRT comes from Windows, which keeps it updated.
rem webauthn.h comes from ..\src.
rem DEPENDENTLOADFLAG 0x800 loads webauthn.dll only from System32.
cl /nologo /std:c17 /O2 /MT /W4 /WX /guard:cf /I..\src chooser-probe.c /Fo:obj\ /Fe:bin\chooser-probe.exe ^
    /link /NODEFAULTLIB:libucrt.lib /DEFAULTLIB:ucrt.lib /guard:cf /CETCOMPAT /DEPENDENTLOADFLAG:0x800 webauthn.lib user32.lib bcrypt.lib
