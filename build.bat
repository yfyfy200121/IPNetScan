@echo off
rem ============================================================
rem  IPNetScan 构建脚本（Qt 6.8.2 MinGW + CMake + Ninja）
rem  依赖: D:\Qt\6.8.2\mingw_64 与 D:\Qt\Tools\mingw1310_64
rem ============================================================
setlocal

set QT_DIR=D:\Qt\6.8.2\mingw_64
set MINGW_DIR=D:\Qt\Tools\mingw1310_64
set CMAKE=C:\Users\11568\.workbuddy\binaries\python\envs\default\Scripts\cmake.exe
set NINJA=C:\Users\11568\.workbuddy\binaries\python\envs\default\Scripts\ninja.exe

if not exist "%QT_DIR%\lib\cmake\Qt6" (
    echo [错误] 未找到 Qt: %QT_DIR%
    exit /b 1
)
if not exist "%MINGW_DIR%\bin\g++.exe" (
    echo [错误] 未找到 MinGW: %MINGW_DIR%
    exit /b 1
)

cd /d "%~dp0"
if not exist build mkdir build
cd build

echo [1/2] 配置...
"%CMAKE%" -G Ninja ^
    -DCMAKE_BUILD_TYPE=Release ^
    -DCMAKE_PREFIX_PATH=%QT_DIR% ^
    -DCMAKE_C_COMPILER=%MINGW_DIR%\bin\gcc.exe ^
    -DCMAKE_CXX_COMPILER=%MINGW_DIR%\bin\g++.exe ^
    -DCMAKE_MAKE_PROGRAM="%NINJA%" ^
    .. || exit /b 1

echo [2/2] 编译...
"%CMAKE%" --build . || exit /b 1

echo.
echo === 构建完成 ===
echo   GUI: build\IPNetScan.exe
echo   CLI: build\netscan-cli.exe
endlocal
