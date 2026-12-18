!macro customInstall
  ; Register Network Firewall to start automatically on Windows boot/restart
  ; Uses SHELL_CONTEXT so "All Users" writes to HKLM\...\Run and "Only This User" writes to HKCU\...\Run
  WriteRegStr SHELL_CONTEXT "Software\Microsoft\Windows\CurrentVersion\Run" "Network Firewall" '"$INSTDIR\Network Firewall.exe" --minimized'
!macroend

!macro customUnInstall
  ; Cleanly remove Windows Startup entries on uninstallation (both scopes)
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Network Firewall"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "electron.app.Network Firewall"
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "Network Firewall"
!macroend
