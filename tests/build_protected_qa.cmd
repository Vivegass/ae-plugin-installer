@echo off
setlocal
call "%ProgramFiles(x86)%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0.."
if not exist build\protected-qa mkdir build\protected-qa
cd build\protected-qa
set opts=/nologo /std:c++17 /EHsc /utf-8 /MT /O2 /guard:cf /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 /DPI_PROTECTED_QA
set ld=/link /DEPENDENTLOADFLAG:0x800 /DYNAMICBASE /NXCOMPAT
cl %opts% ..\..\native\single_artifact.cpp /Fe:PiAex.exe %ld%
if errorlevel 1 exit /b 1
echo 101 RCDATA "PiAex.exe">worker.rc
rc /nologo worker.rc
if errorlevel 1 exit /b 1
cl %opts% /DPI_QA_INSTALLER ..\..\native\single_artifact.cpp worker.res /Fe:Pi-NTFS-QA.exe %ld%
exit /b %errorlevel%
