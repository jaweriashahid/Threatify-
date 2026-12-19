@echo off
setlocal
cd /d "%~dp0"
where g++ >nul 2>nul
if errorlevel 1 (
  echo g++ not found
  exit /b 1
)

set ENGINE=src\core\ReportManager.cpp src\core\Blocklist.cpp ^
  src\app\Serve.cpp ^
  src\modules\UrlTools.cpp src\modules\LoginMonitor.cpp ^
  src\modules\URLDetector.cpp src\modules\MessageDetector.cpp ^
  src\modules\EmailDetector.cpp src\modules\EventLogMonitor.cpp

g++ -std=c++14 -O2 -Wall -Wextra -Wpedantic -Wconversion -static -o threatify.exe ^
  src\main.cpp src\app\ThreatifyApp.cpp src\cloud\SupabaseSync.cpp %ENGINE%
if errorlevel 1 exit /b 1

g++ -std=c++14 -O2 -Wall -Wextra -Wpedantic -Wconversion -static -o tests.exe ^
  tests\tests.cpp %ENGINE%
if errorlevel 1 exit /b 1

echo Build complete.
