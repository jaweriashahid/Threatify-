@echo off
setlocal
cd /d "%~dp0"
where g++ >nul 2>nul
if errorlevel 1 (
  echo g++ not found
  exit /b 1
)

g++ -std=c++14 -Wall -Wextra -Wpedantic -Wconversion -o threatify.exe ^
  src\main.cpp src\app\ThreatifyApp.cpp src\core\ReportManager.cpp ^
  src\cloud\SupabaseSync.cpp ^
  src\modules\LoginMonitor.cpp src\modules\URLDetector.cpp ^
  src\modules\MessageDetector.cpp src\modules\USBMonitor.cpp
if errorlevel 1 exit /b 1

g++ -std=c++14 -Wall -Wextra -Wpedantic -Wconversion -o tests.exe ^
  tests\tests.cpp src\core\ReportManager.cpp ^
  src\modules\LoginMonitor.cpp src\modules\URLDetector.cpp ^
  src\modules\MessageDetector.cpp src\modules\USBMonitor.cpp
if errorlevel 1 exit /b 1

echo Build complete.
