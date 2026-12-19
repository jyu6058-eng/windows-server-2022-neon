@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "native=%SystemRoot%\System32"
if exist "%SystemRoot%\Sysnative\cmd.exe" set "native=%SystemRoot%\Sysnative"
set "PATH=%native%;%SystemRoot%;%native%\Wbem;%native%\WindowsPowerShell\v1.0"
set "companion=%~dp0Windows-Server-2022.ps1"
set "folder=%~dp0"
set "drive=%~d0"
set "readme="
set "hold="
set "mode="
set "result=2"
set "partial="
if "%~1"=="" set "hold=1"
if "%~1"=="" set "mode=-AuditOnly"
if /i "%~1"=="native" set "mode=native"
if /i "%~1"=="audit" set "mode=-AuditOnly"
if /i "%~1"=="parse" set "mode=-ParseReadmeOnly"
if /i "%~1"=="preview" set "mode=-Preview"
if not defined mode goto usage
if not [%3]==[] goto usage
if not [%2]==[] if "%~2"=="" goto usage
if defined hold if not [%2]==[] goto usage
if "%mode%"=="native" if not [%2]==[] goto usage
if not "%~2"=="" set "readme=%~f2"
if "%folder:~0,2%"=="\\" goto local
cd /d "%SystemRoot%" || goto local
"%native%\mountvol.exe" "%drive%\" /L >nul 2>&1
if errorlevel 1 goto local
set "nt=HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
"%native%\reg.exe" query "%nt%" /v CurrentBuildNumber | "%native%\findstr.exe" /r /c:"REG_SZ  *20348$" >nul
if errorlevel 1 goto wrongos
"%native%\reg.exe" query "HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions" /v ProductType | "%native%\findstr.exe" /i /r /c:"REG_SZ  *ServerNT$" /c:"REG_SZ  *LanmanNT$" >nul
if errorlevel 1 goto wrongos

echo Windows Server 2022 build 20348 - local read-only inspection
echo [Native] Installation type
"%native%\reg.exe" query "%nt%" /v InstallationType
if errorlevel 1 call :unavailable
echo [Native] Windows Event Log service
"%native%\sc.exe" query EventLog
if errorlevel 1 call :unavailable
echo [Native] Firewall profile state
"%native%\netsh.exe" advfirewall show allprofiles state
if errorlevel 1 call :unavailable
set "result=0"
if "%mode%"=="native" goto done

set "result=3"
if not exist "%companion%" goto missing
set "expected=5D888C152809D44904626689F3A93A19042F1866659AF86FF3D22EBBBF11E07C"
"%native%\certutil.exe" -hashfile "%companion%" SHA256 | "%native%\findstr.exe" /i /x /c:"%expected%" >nul
if errorlevel 1 goto mismatch
set "ps=%native%\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%ps%" goto missing
if defined readme goto selected
"%ps%" -NoLogo -NoProfile -NonInteractive -File "%companion%" %mode% -NoLog
goto status
:selected
"%ps%" -NoLogo -NoProfile -NonInteractive -File "%companion%" %mode% -NoLog -ReadmePath "%readme%"
:status
set "result=%errorlevel%"
if "%result%"=="0" goto done
if "%mode%"=="-AuditOnly" if "%result%"=="10" goto findings
echo [ERROR] Companion failed or Windows policy restricted it. See the message above.
set "result=3"
goto done
:findings
echo [COMPLETE] Audit finished with findings. Review FAIL entries above.
goto done
:unavailable
echo [PARTIAL] Query unavailable. Remaining checks will continue.
set "partial=1"
exit /b
:local
echo [ERROR] Extract the whole ZIP onto a local volume such as C:\ServerAudit.
echo Copy the folder from the UNC or VMware mapped share before running it.
goto done
:wrongos
echo [SKIP] Requires Windows Server 2022 build 20348 and readable OS registry values.
goto done
:missing
echo [PARTIAL] Companion or inbox PowerShell unavailable. Native checks ran above.
goto done
:mismatch
echo [ERROR] Companion SHA-256 verification failed. Extract both files from the same ZIP.
goto done
:usage
echo [ERROR] Usage: START-HERE.cmd native ^| audit ^| parse ^| preview
echo For audit, parse or preview, optionally add one quoted local README path.
goto done
:done
if defined partial if "%result%"=="0" set "result=4"
if defined hold pause
exit /b %result%
