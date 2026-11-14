@echo off
REM ====================================================================
REM  Chuan bi may ao khach cho CAPE Sandbox - chay tu dong o lan dang
REM  nhap dau tien (goi tu autounattend.xml / FirstLogonCommands).
REM  Muc tieu: may ao phai IM LANG (khong update, khong Defender, khong
REM  popup) de hanh vi quan sat duoc la cua MA DOC, khong phai cua Windows.
REM ====================================================================
set LOG=C:\provision.log
echo [%DATE% %TIME%] bat dau provision > %LOG%
set CD=%~d0

REM ---------- 0. Bootloader du phong (firmware nap dang ROM) ----------
REM  Guest chay UEFI qua OVMF.fd nap dang ROM nen bien NVRAM KHONG duoc luu:
REM  moi lan bat may, danh sach boot entry lai trong. Firmware khi do chi con
REM  tim duong dan du phong \EFI\Boot\BOOTX64.EFI. Chep bootmgfw.efi sang do
REM  thi may van tu khoi dong duoc sau khi CAPE revert snapshot.
echo [*] tao bootloader du phong >> %LOG%
mountvol S: /S >> %LOG% 2>&1
if not exist S:\EFI\Boot\ mkdir S:\EFI\Boot >> %LOG% 2>&1
copy /Y S:\EFI\Microsoft\Boot\bootmgfw.efi S:\EFI\Boot\BOOTX64.EFI >> %LOG% 2>&1
dir S:\EFI\Boot >> %LOG% 2>&1
mountvol S: /D >> %LOG% 2>&1

REM ---------- 1. Tat Windows Defender ----------
echo [*] tat Defender >> %LOG%
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender" /v DisableAntiSpyware /t REG_DWORD /d 1 /f >> %LOG% 2>&1
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender" /v DisableAntiVirus /t REG_DWORD /d 1 /f >> %LOG% 2>&1
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" /v DisableRealtimeMonitoring /t REG_DWORD /d 1 /f >> %LOG% 2>&1
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" /v DisableBehaviorMonitoring /t REG_DWORD /d 1 /f >> %LOG% 2>&1
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\SpynetReporting" /v SpynetReporting /t REG_DWORD /d 0 /f >> %LOG% 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command "Set-MpPreference -DisableRealtimeMonitoring $true -DisableIOAVProtection $true -DisableScriptScanning $true -MAPSReporting 0 -SubmitSamplesConsent 2" >> %LOG% 2>&1

REM ---------- 2. Tat Windows Update ----------
echo [*] tat Windows Update >> %LOG%
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" /v NoAutoUpdate /t REG_DWORD /d 1 /f >> %LOG% 2>&1
sc config wuauserv start= disabled >> %LOG% 2>&1
sc stop wuauserv >> %LOG% 2>&1

REM ---------- 3. Tat tuong lua + UAC + SmartScreen ----------
echo [*] tat tuong lua, UAC, SmartScreen >> %LOG%
netsh advfirewall set allprofiles state off >> %LOG% 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLUA /t REG_DWORD /d 0 /f >> %LOG% 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" /v SmartScreenEnabled /t REG_SZ /d Off /f >> %LOG% 2>&1

REM ---------- 4. Khong ngu, khong screensaver, hien duoi file ----------
echo [*] tat che do ngu >> %LOG%
powercfg /change standby-timeout-ac 0 >> %LOG% 2>&1
powercfg /change monitor-timeout-ac 0 >> %LOG% 2>&1
powercfg /hibernate off >> %LOG% 2>&1
reg add "HKCU\Control Panel\Desktop" /v ScreenSaveActive /t REG_SZ /d 0 /f >> %LOG% 2>&1
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v HideFileExt /t REG_DWORD /d 0 /f >> %LOG% 2>&1

REM ---------- 5. IP tinh 192.168.122.105 (CAPE trong kvm.conf tro vao day) ----------
echo [*] dat IP tinh >> %LOG%
for /f "tokens=3*" %%i in ('netsh interface show interface ^| findstr /i "Connected"') do set NIC=%%j
netsh interface ip set address name="%NIC%" static 192.168.122.105 255.255.255.0 192.168.122.1 >> %LOG% 2>&1
netsh interface ip set dns name="%NIC%" static 192.168.122.1 >> %LOG% 2>&1

REM ---------- 6. Cai Python 3 (agent.py cua CAPE can) ----------
echo [*] cai Python >> %LOG%
if exist "%CD%\python-installer.exe" (
  "%CD%\python-installer.exe" /quiet InstallAllUsers=1 PrependPath=1 Include_test=0 TargetDir=C:\Python3 >> %LOG% 2>&1
) else (
  echo     KHONG tim thay python-installer.exe tren %CD% >> %LOG%
)

REM ---------- 7. Dat agent.py va cho chay luc khoi dong ----------
echo [*] cai agent cua CAPE >> %LOG%
if exist "%CD%\agent.py" copy /Y "%CD%\agent.py" C:\agent.py >> %LOG% 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v CAPEAgent /t REG_SZ /d "C:\Python3\pythonw.exe C:\agent.py" /f >> %LOG% 2>&1
schtasks /create /tn CAPEAgent /tr "C:\Python3\pythonw.exe C:\agent.py" /sc onlogon /rl highest /f >> %LOG% 2>&1

REM ---------- 8. Chay agent ngay lan nay ----------
echo [*] chay agent >> %LOG%
start "" C:\Python3\pythonw.exe C:\agent.py

echo [%DATE% %TIME%] provision XONG >> %LOG%
echo PROVISION_DONE > C:\provision_done.txt
