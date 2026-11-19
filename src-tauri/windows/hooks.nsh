; Firewall rule: only Wormhole.exe, only Private networks, only from the local subnet.
!macro NSIS_HOOK_POSTINSTALL
  ; Clear any earlier rules for the exe, incl. block rules Windows creates when its prompt is dismissed
  nsExec::Exec 'netsh advfirewall firewall delete rule name=all program="$INSTDIR\${MAINBINARYNAME}.exe"'
  nsExec::Exec 'netsh advfirewall firewall delete rule name="Wormhole"'
  nsExec::Exec 'netsh advfirewall firewall add rule name="Wormhole" dir=in action=allow program="$INSTDIR\${MAINBINARYNAME}.exe" protocol=TCP localport=47474 profile=private remoteip=localsubnet enable=yes'
  nsExec::Exec 'netsh advfirewall firewall add rule name="Wormhole" dir=in action=allow program="$INSTDIR\${MAINBINARYNAME}.exe" protocol=UDP localport=5353 profile=private remoteip=localsubnet enable=yes'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::Exec 'netsh advfirewall firewall delete rule name="Wormhole"'
!macroend
