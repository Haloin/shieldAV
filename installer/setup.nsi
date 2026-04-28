!define APP_NAME      "ShieldAV"
!define APP_VERSION   "0.3.1"
!define APP_PUBLISHER "Haloin"
!define APP_URL       "https://github.com/Haloin/shieldav"
!define INSTALL_DIR   "$PROGRAMFILES64\ShieldAV"
!define REG_UNINST    "Software\Microsoft\Windows\CurrentVersion\Uninstall\ShieldAV"

Name          "${APP_NAME} ${APP_VERSION}"
OutFile       "ShieldAV-${APP_VERSION}-Setup.exe"
InstallDir    "${INSTALL_DIR}"
InstallDirRegKey HKLM "${REG_UNINST}" "InstallLocation"
RequestExecutionLevel admin
SetCompressor lzma
Unicode True

!include "MUI2.nsh"

!define MUI_ABORTWARNING
!define MUI_ICON "..\ui\resources\icons\shield.ico"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\LICENSE"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "ShieldAV Core" SecCore
    SectionIn RO

    SetOutPath "$INSTDIR"
    File /oname=ShieldAV.exe              "..\ui\build\Release\ShieldAV.exe"
    File /oname=shieldav.exe              "..\target\release\shieldav.exe"
    File /oname=shieldav-service.exe      "..\target\release\shieldav-service.exe"

    File "..\ui\build\Release\Qt6Core.dll"
    File "..\ui\build\Release\Qt6Gui.dll"
    File "..\ui\build\Release\Qt6Widgets.dll"
    File "..\ui\build\Release\Qt6Network.dll"
    File /r "..\ui\build\Release\platforms"
    File /r "..\ui\build\Release\styles"

    SetOutPath "$INSTDIR\definitions\rules"
    File "..\definitions\rules\community.yar"

    SetOutPath "$INSTDIR\definitions\hashes"
    File "..\definitions\hashes\seed.csv"

    CreateDirectory "$PROGRAMDATA\ShieldAV"
    CreateDirectory "$PROGRAMDATA\ShieldAV\quarantine"
    CreateDirectory "$PROGRAMDATA\ShieldAV\logs"
    CreateDirectory "$PROGRAMDATA\ShieldAV\definitions\rules"

    SetOutPath "$INSTDIR"
    WriteUninstaller "$INSTDIR\Uninstall.exe"

    nsExec::ExecToLog '"$INSTDIR\shieldav-service.exe" install'
    nsExec::ExecToLog 'sc start ShieldAV'

    WriteRegStr   HKLM "${REG_UNINST}" "DisplayName"      "${APP_NAME}"
    WriteRegStr   HKLM "${REG_UNINST}" "DisplayVersion"   "${APP_VERSION}"
    WriteRegStr   HKLM "${REG_UNINST}" "Publisher"        "${APP_PUBLISHER}"
    WriteRegStr   HKLM "${REG_UNINST}" "URLInfoAbout"     "${APP_URL}"
    WriteRegStr   HKLM "${REG_UNINST}" "InstallLocation"  "$INSTDIR"
    WriteRegStr   HKLM "${REG_UNINST}" "UninstallString"  '"$INSTDIR\Uninstall.exe"'
    WriteRegStr   HKLM "${REG_UNINST}" "DisplayIcon"      "$INSTDIR\ShieldAV.exe,0"
    WriteRegDWORD HKLM "${REG_UNINST}" "NoModify"         1
    WriteRegDWORD HKLM "${REG_UNINST}" "NoRepair"         1
SectionEnd

Section "Desktop shortcut" SecDesktop
    CreateShortcut "$DESKTOP\ShieldAV.lnk" "$INSTDIR\ShieldAV.exe"
SectionEnd

Section "Start Menu" SecStart
    CreateDirectory "$SMPROGRAMS\ShieldAV"
    CreateShortcut "$SMPROGRAMS\ShieldAV\ShieldAV.lnk"       "$INSTDIR\ShieldAV.exe"
    CreateShortcut "$SMPROGRAMS\ShieldAV\Uninstall.lnk"      "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Explorer context menu" SecCtx
    WriteRegStr HKCR "*\shell\ShieldAVScan"          ""      "Scan with ShieldAV"
    WriteRegStr HKCR "*\shell\ShieldAVScan"          "Icon"  "$INSTDIR\ShieldAV.exe,0"
    WriteRegStr HKCR "*\shell\ShieldAVScan\command"  ""      '"$INSTDIR\shieldav.exe" scan file "%1"'
    WriteRegStr HKCR "Directory\shell\ShieldAVScan"         ""      "Scan with ShieldAV"
    WriteRegStr HKCR "Directory\shell\ShieldAVScan"         "Icon"  "$INSTDIR\ShieldAV.exe,0"
    WriteRegStr HKCR "Directory\shell\ShieldAVScan\command" ""      '"$INSTDIR\shieldav.exe" scan path "%1"'
SectionEnd

LangString DESC_SecCore    ${LANG_ENGLISH} "Scanner engine, service, and dashboard (required)."
LangString DESC_SecDesktop ${LANG_ENGLISH} "Add a shortcut to the desktop."
LangString DESC_SecStart   ${LANG_ENGLISH} "Add entries to the Start Menu."
LangString DESC_SecCtx     ${LANG_ENGLISH} "Right-click 'Scan with ShieldAV' in Explorer."

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
    !insertmacro MUI_DESCRIPTION_TEXT ${SecCore}    $(DESC_SecCore)
    !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} $(DESC_SecDesktop)
    !insertmacro MUI_DESCRIPTION_TEXT ${SecStart}   $(DESC_SecStart)
    !insertmacro MUI_DESCRIPTION_TEXT ${SecCtx}     $(DESC_SecCtx)
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
    nsExec::ExecToLog 'sc stop ShieldAV'
    nsExec::ExecToLog '"$INSTDIR\shieldav-service.exe" uninstall'

    DeleteRegKey HKCR "*\shell\ShieldAVScan"
    DeleteRegKey HKCR "Directory\shell\ShieldAVScan"

    Delete "$INSTDIR\ShieldAV.exe"
    Delete "$INSTDIR\shieldav.exe"
    Delete "$INSTDIR\shieldav-service.exe"
    Delete "$INSTDIR\*.dll"
    RMDir /r "$INSTDIR\platforms"
    RMDir /r "$INSTDIR\styles"
    RMDir /r "$INSTDIR\definitions"
    Delete "$INSTDIR\Uninstall.exe"
    RMDir "$INSTDIR"

    Delete "$DESKTOP\ShieldAV.lnk"
    RMDir /r "$SMPROGRAMS\ShieldAV"

    DeleteRegKey HKLM "${REG_UNINST}"
SectionEnd
