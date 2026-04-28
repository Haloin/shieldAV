rule AgentTesla_v3 {
    meta:
        threat_name = "Trojan.AgentTesla"
        severity    = "critical"
        family      = "AgentTesla"
    strings:
        $s1 = "get_FtpPassword" ascii
        $s2 = "get_SmtpPassword" ascii
        $s3 = "SmtpClient" ascii
        $s4 = "agentTesla" nocase ascii
        $s5 = "keylog" nocase ascii
        $s6 = "MailAddress" ascii
    condition:
        3 of them
}

rule AsyncRAT {
    meta:
        threat_name = "Trojan.AsyncRAT"
        severity    = "critical"
    strings:
        $s1 = "AsyncRAT" ascii nocase
        $s2 = "Pastebin" ascii nocase
        $s3 = "Webcam" ascii
        $s4 = "get_Clipboard" ascii
        $s5 = "SendHeartbeat" ascii
    condition:
        2 of them
}

rule NjRAT {
    meta:
        threat_name = "Trojan.NjRAT"
        severity    = "critical"
    strings:
        $s1 = "njRAT" nocase
        $s2 = "HdCore" ascii
        $s3 = "nj-q8.com" ascii
        $s4 = { 4E 6A 52 61 54 }
    condition:
        any of them
}

rule Remcos_RAT {
    meta:
        threat_name = "Trojan.Remcos"
        severity    = "critical"
    strings:
        $s1 = "Remcos" ascii nocase
        $s2 = "remcos.exe" ascii nocase
        $s3 = "Licensed to:" ascii
        $s4 = "REGISTRY_KEY_REMCOS" ascii
    condition:
        any of them
}

rule RedLine_Stealer {
    meta:
        threat_name = "Trojan.RedLine.Stealer"
        severity    = "critical"
    strings:
        $s1 = "RedLine" ascii nocase
        $s2 = "GrabBrowsers" ascii
        $s3 = "GrabTelegram" ascii
        $s4 = "WalletStealer" ascii
        $s5 = "RecordBreaker" ascii nocase
    condition:
        2 of them
}

rule Formbook {
    meta:
        threat_name = "Trojan.Formbook"
        severity    = "critical"
    strings:
        $s1 = "FormBook" nocase
        $s2 = "formgrabber" nocase
        $hex1 = { 46 6F 72 6D 42 6F 6F 6B }
    condition:
        any of them
}

rule Emotet {
    meta:
        threat_name = "Trojan.Emotet"
        severity    = "critical"
    strings:
        $s1 = "EmotetLoader" ascii
        $s2 = { 8D 45 F4 50 FF 75 08 FF 15 }
        $s3 = "ITaskService" wide
        $s4 = "\\Appdata\\Local\\Temp\\" ascii
    condition:
        2 of them
}

rule WannaCry {
    meta:
        threat_name = "Ransom.WannaCry"
        severity    = "critical"
    strings:
        $s1 = "WannaDecryptor" ascii nocase
        $s2 = "WNCRY" ascii
        $s3 = "tasksche.exe" ascii
        $s4 = "WanaDecryptor" ascii
        $s5 = "msg\\m_" ascii
    condition:
        2 of them
}

rule REvil_Sodinokibi {
    meta:
        threat_name = "Ransom.REvil"
        severity    = "critical"
    strings:
        $s1 = "expand 32-byte k" ascii
        $s2 = ".sodinokibi" ascii
        $s3 = "REvil" nocase
        $s4 = "-norestart" ascii
        $s5 = "readme" ascii nocase
        $hex1 = { 52 45 56 69 6C }
    condition:
        2 of them
}

rule LockBit {
    meta:
        threat_name = "Ransom.LockBit"
        severity    = "critical"
    strings:
        $s1 = "LockBit" ascii nocase
        $s2 = "Restore-My-Files.txt" ascii nocase
        $s3 = "lockbit" ascii nocase
        $s4 = ".lockbit" ascii
    condition:
        any of them
}

rule Conti_Ransomware {
    meta:
        threat_name = "Ransom.Conti"
        severity    = "critical"
    strings:
        $s1 = "CONTI" ascii
        $s2 = "readme.txt" ascii nocase
        $s3 = "conti_readme" ascii nocase
        $s4 = "www.contirecovery" ascii
    condition:
        any of them
}

rule Generic_Ransomware_Behavior {
    meta:
        threat_name = "Ransom.Generic"
        severity    = "critical"
    strings:
        $note1 = "YOUR FILES HAVE BEEN ENCRYPTED" ascii nocase
        $note2 = "All your files are encrypted" ascii nocase
        $note3 = "how to recover" ascii nocase
        $note4 = "bitcoin" ascii nocase
        $note5 = ".onion" ascii nocase
        $api1  = "CryptEncrypt" ascii
        $api2  = "BCryptEncrypt" ascii
        $api3  = "CryptGenKey" ascii
    condition:
        (2 of ($note*)) or (2 of ($api*))
}

rule Raccoon_Stealer {
    meta:
        threat_name = "Trojan.Raccoon.Stealer"
        severity    = "critical"
    strings:
        $s1 = "raccoon" nocase
        $s2 = "StealPasswords" ascii
        $s3 = "GetBrowserData" ascii
        $s4 = "machine_id" ascii
    condition:
        2 of them
}

rule AZORult {
    meta:
        threat_name = "Trojan.AZORult"
        severity    = "critical"
    strings:
        $s1 = "AZORult" nocase
        $s2 = "azr" ascii
        $s3 = "GetCookies" ascii
        $s4 = "GrabPasswords" ascii
    condition:
        2 of them
}

rule Ursnif_Gozi {
    meta:
        threat_name = "Trojan.Ursnif"
        severity    = "critical"
    strings:
        $s1 = "GoziPlugin" ascii
        $s2 = "ifsb_" ascii
        $s3 = "DllRegisterServer" ascii
        $s4 = "PluginInit" ascii
    condition:
        2 of them
}

rule Lokibot {
    meta:
        threat_name = "Trojan.Lokibot"
        severity    = "critical"
    strings:
        $s1 = "lokibot" nocase
        $s2 = "Loki" nocase
        $s3 = "fre.php" ascii
        $s4 = "http_post" ascii
        $s5 = "sqlite_" ascii
    condition:
        2 of them
}

rule Vidar_Stealer {
    meta:
        threat_name = "Trojan.Vidar"
        severity    = "critical"
    strings:
        $s1 = "Vidar" nocase
        $s2 = "Arkei" nocase
        $s3 = "steam_api.dll" ascii
        $s4 = "wallet.dat" ascii
    condition:
        2 of them
}

rule Process_Injection_Classic {
    meta:
        threat_name = "Trojan.Injector.Classic"
        severity    = "malicious"
    strings:
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "CreateRemoteThread" ascii
        $a4 = "NtCreateThreadEx" ascii
        $a5 = "RtlCreateUserThread" ascii
    condition:
        3 of them
}

rule Reflective_DLL_Load {
    meta:
        threat_name = "Trojan.ReflectiveDLL"
        severity    = "malicious"
    strings:
        $s1 = "ReflectiveLoader" ascii
        $s2 = "DllMain" ascii
        $s3 = "LoadLibraryA" ascii
        $hex1 = { FC E8 82 00 00 00 }
    condition:
        ($s1 and $s2) or ($s1 and $hex1)
}

rule AntiAnalysis_Combined {
    meta:
        threat_name = "Suspicious.AntiAnalysis"
        severity    = "suspicious"
    strings:
        $a1 = "IsDebuggerPresent" ascii
        $a2 = "CheckRemoteDebuggerPresent" ascii
        $a3 = "NtQueryInformationProcess" ascii
        $a4 = "OutputDebugString" ascii
        $a5 = "IsProcessorFeaturePresent" ascii
        $vm1 = "vmware" nocase
        $vm2 = "virtualbox" nocase
        $vm3 = "vbox" nocase
        $vm4 = "sandbox" nocase
    condition:
        (2 of ($a*)) or (any of ($vm*))
}

rule Shellcode_Loader_Stub {
    meta:
        threat_name = "Suspicious.ShellcodeLoader"
        severity    = "malicious"
    strings:
        $a1 = "VirtualAlloc" ascii
        $a2 = "VirtualProtect" ascii
        $a3 = "FlushInstructionCache" ascii
        $hex1 = { FC 48 83 E4 F0 }
        $hex2 = { 55 89 E5 83 EC }
    condition:
        ($a1 and $a2 and $a3) or (any of ($hex*))
}

rule PowerShell_Malicious {
    meta:
        threat_name = "Suspicious.PowerShell.Malicious"
        severity    = "malicious"
    strings:
        $enc    = "-EncodedCommand" nocase
        $bypass = "-ExecutionPolicy Bypass" nocase
        $nop    = "-NonInteractive" nocase
        $hidden = "-WindowStyle Hidden" nocase
        $iex    = "IEX(" nocase
        $dl     = "DownloadString" nocase
        $webcl  = "Net.WebClient" nocase
        $bits   = "BitsTransfer" nocase
    condition:
        3 of them
}

rule VBScript_Malicious {
    meta:
        threat_name = "Suspicious.VBScript.Dropper"
        severity    = "suspicious"
    strings:
        $s1 = "WScript.Shell" ascii nocase
        $s2 = "ADODB.Stream" ascii nocase
        $s3 = "CreateObject" ascii nocase
        $s4 = "Shell.Exec" ascii nocase
        $s5 = "WinHttp" ascii nocase
    condition:
        3 of them
}

rule Batch_Downloader {
    meta:
        threat_name = "Suspicious.Batch.Downloader"
        severity    = "suspicious"
    strings:
        $s1 = "powershell" nocase ascii
        $s2 = "bitsadmin" nocase ascii
        $s3 = "certutil" nocase ascii
        $s4 = "wget" nocase ascii
        $s5 = "curl" nocase ascii
        $bypass = "-nop" nocase
    condition:
        (any of ($s1,$s2,$s3,$s4,$s5)) and $bypass
}

rule Persistence_Registry {
    meta:
        threat_name = "Suspicious.Persistence.Registry"
        severity    = "suspicious"
    strings:
        $r1 = "CurrentVersion\\Run" ascii nocase
        $r2 = "CurrentVersion\\RunOnce" ascii nocase
        $r3 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" ascii nocase
        $api = "RegSetValueEx" ascii
    condition:
        $api and any of ($r1,$r2,$r3)
}

rule LSASS_Credential_Access {
    meta:
        threat_name = "Credential.LSASSAccess"
        severity    = "critical"
    strings:
        $s1 = "lsass.exe" ascii nocase
        $s2 = "SeDebugPrivilege" ascii
        $s3 = "MiniDumpWriteDump" ascii
        $s4 = "NtReadVirtualMemory" ascii
    condition:
        2 of them
}
