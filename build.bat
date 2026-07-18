@echo off
setlocal enabledelayedexpansion

set SCRIPT_DIR=%~dp0
set SCRIPT_DIR=%SCRIPT_DIR:~0,-1%

if "%IDASDK%"=="" set IDASDK=%SCRIPT_DIR%\idasdk\src
set BUILD_DIR=%SCRIPT_DIR%\build\windows-x64
set TEST_BUILD_DIR=%BUILD_DIR%\tests
set PLUGIN_BUILD_DIR=%BUILD_DIR%\plugin
set JOBS=%NUMBER_OF_PROCESSORS%
set INSTALL_PLUGIN=0
if /I "%~1"=="--install" set INSTALL_PLUGIN=1

echo === Building tests ===
cmake -S "%SCRIPT_DIR%" -B "%TEST_BUILD_DIR%" -G "Ninja Multi-Config" -DBUILD_PLUGIN=OFF -DBUILD_TESTS=ON
if errorlevel 1 goto :error
cmake --build "%TEST_BUILD_DIR%" --config Release -j %JOBS%
if errorlevel 1 goto :error

echo.
echo === Running tests ===
"%TEST_BUILD_DIR%\Release\ida_mcp_tests.exe"
if errorlevel 1 goto :error

echo.
echo === Building plugin (IDASDK=%IDASDK%) ===
cmake -S "%SCRIPT_DIR%" -B "%PLUGIN_BUILD_DIR%" -G "Ninja Multi-Config" -DBUILD_PLUGIN=ON -DBUILD_TESTS=OFF -DIDASDK="%IDASDK%"
if errorlevel 1 goto :error
cmake --build "%PLUGIN_BUILD_DIR%" --config Release -j %JOBS%
if errorlevel 1 goto :error

set ARTIFACT=%PLUGIN_BUILD_DIR%\Release\ida_mcp.dll
if "%INSTALL_PLUGIN%"=="0" goto :done

set PLUGINS_DIR=%USERPROFILE%\ida-free-9.3\plugins
echo.
echo === Installing plugin to %PLUGINS_DIR% ===
if not exist "%PLUGINS_DIR%" mkdir "%PLUGINS_DIR%"
copy /Y "%ARTIFACT%" "%PLUGINS_DIR%\ida_mcp.dll"
if errorlevel 1 goto :error

:done
echo.
echo === Done ===
echo Plugin artifact: %ARTIFACT%
if "%INSTALL_PLUGIN%"=="0" echo Installation skipped. Run build.bat --install to install it.
goto :eof

:error
echo.
echo === Build failed ===
exit /b 1
