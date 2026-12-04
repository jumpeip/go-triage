@echo off
rem Builds the GoTriage Ghidra extension zip and the standalone CLI jar into dist\
setlocal
rem Needs GHIDRA_INSTALL_DIR set, a JDK 25 (JAVA_HOME or PATH) and gradle on PATH.
if "%GHIDRA_INSTALL_DIR%"=="" (
  echo Set GHIDRA_INSTALL_DIR to your Ghidra install folder first.
  exit /b 1
)
set GRADLE=gradle
call "%GRADLE%" --offline -PGHIDRA_INSTALL_DIR="%GHIDRA_INSTALL_DIR%" buildExtension %*
