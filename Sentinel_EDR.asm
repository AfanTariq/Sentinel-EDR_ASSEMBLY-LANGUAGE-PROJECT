; ===============================================================================
; SENTINEL EDR - ENHANCED VERSION - Advanced Multi-Layer Detection
; Description: EDR with PPID + Parent Name + Path + Memory Analysis
; Author: COAL Project Team
; Date: November 2025
; ===============================================================================
INCLUDE Irvine32.inc
; ===============================================================================
; CONSTANT DEFINITIONS
; ===============================================================================
TH32CS_SNAPPROCESS EQU 00000002h
TH32CS_SNAPMODULE EQU 00000008h ; *** NEW: For module enumeration ***
TH32CS_SNAPALL EQU 0000000Fh ; *** NEW: All snapshots ***
INVALID_HANDLE_VALUE EQU -1
MAX_PATH EQU 260
PPID_THRESHOLD EQU 2000
PROCESS_TERMINATE EQU 0001h
PROCESS_QUERY_INFORMATION EQU 0400h ; *** NEW: For querying process info ***
PROCESS_VM_READ EQU 0010h ; *** NEW: For reading process memory ***
FALSE EQU 0
TRUE EQU 1
SCAN_INTERVAL EQU 3000
; Color codes
COLOR_RED EQU 12
COLOR_GREEN EQU 10
COLOR_YELLOW EQU 14
COLOR_WHITE EQU 15
COLOR_CYAN EQU 11
COLOR_MAGENTA EQU 13 ; *** NEW: For memory alerts ***
; ===============================================================================
; STRUCTURE DEFINITIONS
; ===============================================================================
PROCESSENTRY32 STRUCT
dwSize DWORD ?
cntUsage DWORD ?
th32ProcessID DWORD ?
th32DefaultHeapID DWORD ?
th32ModuleID DWORD ?
cntThreads DWORD ?
th32ParentProcessID DWORD ?
pcPriClassBase DWORD ?
dwFlags DWORD ?
szExeFile BYTE MAX_PATH DUP(?)
PROCESSENTRY32 ENDS
; *** NEW: Module entry structure for DLL detection ***
MODULEENTRY32 STRUCT
dwSize DWORD ?
th32ModuleID DWORD ?
th32ProcessID DWORD ?
GlblcntUsage DWORD ?
ProccntUsage DWORD ?
modBaseAddr DWORD ?
modBaseSize DWORD ?
hModule DWORD ?
szModule BYTE 256 DUP(?)
szExePath BYTE MAX_PATH DUP(?)
MODULEENTRY32 ENDS
SYSTEMTIME STRUCT
wYear WORD ?
wMonth WORD ?
wDayOfWeek WORD ?
wDay WORD ?
wHour WORD ?
wMinute WORD ?
wSecond WORD ?
wMilliseconds WORD ?
SYSTEMTIME ENDS
; ===============================================================================
; EXTERNAL FUNCTION PROTOTYPES
; ===============================================================================
Sleep PROTO STDCALL,
    dwMilliseconds:DWORD
CreateToolhelp32Snapshot PROTO,
dwFlags:DWORD,
th32ProcessID:DWORD
Process32First PROTO,
hSnapshot:DWORD,
lppe:PTR PROCESSENTRY32
Process32Next PROTO,
hSnapshot:DWORD,
lppe:PTR PROCESSENTRY32
Module32First PROTO, ; *** NEW: For module enumeration ***
hSnapshot:DWORD,
lpme:PTR MODULEENTRY32
Module32Next PROTO, ; *** NEW: For module enumeration ***
hSnapshot:DWORD,
lpme:PTR MODULEENTRY32
OpenProcess PROTO,
dwDesiredAccess:DWORD,
bInheritHandle:DWORD,
dwProcessId:DWORD
TerminateProcess PROTO,
hProcess:DWORD,
uExitCode:DWORD
ReadProcessMemory PROTO, ; *** NEW: For memory reading ***
hProcess:DWORD,
lpBaseAddress:DWORD,
lpBuffer:PTR BYTE,
nSize:DWORD,
lpNumberOfBytesRead:PTR DWORD
CloseHandle PROTO,
hObject:DWORD
Sleep PROTO,
dwMilliseconds:DWORD
GetStdHandle PROTO,
nStdHandle:DWORD
SetConsoleTextAttribute PROTO,
hConsoleOutput:DWORD,
wAttributes:WORD
GetLocalTime PROTO,
lpSystemTime:PTR SYSTEMTIME
; ===============================================================================
; REGISTRY API PROTOTYPES
; ===============================================================================

RegOpenKeyExA PROTO,
    hKey:DWORD,
    lpSubKey:PTR BYTE,
    ulOptions:DWORD,
    samDesired:DWORD,
    phkResult:PTR DWORD

RegQueryValueExA PROTO,
    hKey:DWORD,
    lpValueName:PTR BYTE,
    lpReserved:DWORD,
    lpType:PTR DWORD,
    lpData:PTR BYTE,
    lpcbData:PTR DWORD

RegEnumValueA PROTO,
    hKey:DWORD,
    dwIndex:DWORD,
    lpValueName:PTR BYTE,
    lpcchValueName:PTR DWORD,
    lpReserved:DWORD,
    lpType:PTR DWORD,
    lpData:PTR BYTE,
    lpcbData:PTR DWORD

RegCloseKey PROTO,
    hKey:DWORD

    ; ===============================================================================
; REGISTRY API PROTOTYPES
; ===============================================================================

RegOpenKeyExA PROTO,
    hKey:DWORD,
    lpSubKey:PTR BYTE,
    ulOptions:DWORD,
    samDesired:DWORD,
    phkResult:PTR DWORD

RegQueryValueExA PROTO,
    hKey:DWORD,
    lpValueName:PTR BYTE,
    lpReserved:DWORD,
    lpType:PTR DWORD,
    lpData:PTR BYTE,
    lpcbData:PTR DWORD

RegEnumValueA PROTO,
    hKey:DWORD,
    dwIndex:DWORD,
    lpValueName:PTR BYTE,
    lpcchValueName:PTR DWORD,
    lpReserved:DWORD,
    lpType:PTR DWORD,
    lpData:PTR BYTE,
    lpcbData:PTR DWORD

RegCloseKey PROTO,
    hKey:DWORD

; ===============================================================================
; DATA SEGMENT
; ===============================================================================
.data
; ===============================================================================
; SIGNATURE DATABASE - Known Malware Hashes (SHA256 simplified to first 16 bytes)
; In production, use full SHA256 and update from threat intelligence feeds
; ===============================================================================
 clearProcessedMsg BYTE "[*] Clearing processed threat list for new scan...", 0Ah, 0

; Registry paths to check
regRunKey BYTE "Software\Microsoft\Windows\CurrentVersion\Run", 0
regRunOnceKey BYTE "Software\Microsoft\Windows\CurrentVersion\RunOnce", 0
regRunServicesKey BYTE "Software\Microsoft\Windows\CurrentVersion\RunServices", 0

; Registry roots
HKEY_LOCAL_MACHINE EQU 80000002h
HKEY_CURRENT_USER EQU 80000001h

; Registry access rights
KEY_READ EQU 20019h
KEY_ENUMERATE_SUB_KEYS EQU 0008h
KEY_QUERY_VALUE EQU 0001h

; Buffer for registry values
regValueName BYTE 260 DUP(?)
regValueData BYTE 1024 DUP(?)
regValueSize DWORD ?
regKeyHandle DWORD ?

; Autorun detection messages
autorunDetected BYTE "[!] AUTORUN DETECTED: Process found in startup registry", 0Ah, 0
autorunLocation BYTE "    Registry: ", 0
regHKLM BYTE "HKLM\", 0
regHKCU BYTE "HKCU\", 0

; ===============================================================================
; THREAT SCORING TRANSPARENCY - Detailed Detection Reasons
; ===============================================================================

; Threat reason bit flags (32 possible reasons)
REASON_PPID_HIGH        EQU 00000001h  ; Bit 0: PPID > 2000
REASON_WRONG_PARENT     EQU 00000002h  ; Bit 1: Parent name mismatch
REASON_SUSPICIOUS_PATH  EQU 00000004h  ; Bit 2: Running from suspicious path
REASON_CRITICAL_PATH    EQU 00000008h  ; Bit 3: Critical path (Fonts, Recycle)
REASON_OFFICE_SPAWN     EQU 00000010h  ; Bit 4: Spawned by Office/PDF
REASON_DLL_INJECTION    EQU 00000020h  ; Bit 5: Suspicious DLL loaded
REASON_ORPHAN_PROCESS   EQU 00000040h  ; Bit 6: Parent process not found
REASON_WRONG_LOCATION   EQU 00000080h  ; Bit 7: System tool in wrong location
REASON_SUSPICIOUS_EXT   EQU 00000100h  ; Bit 8: Suspicious file extension
REASON_MALWARE_STRING   EQU 00000200h  ; Bit 9: Known malware string
REASON_PID_ANOMALY      EQU 00000400h  ; Bit 10: Boot process with high PID
REASON_AUTORUN_PERSIST  EQU 00000800h  ; Bit 11: Found in autorun registry
REASON_CMD_PATTERN      EQU 00001000h  ; Bit 12: Suspicious command line
REASON_SIGNATURE_MATCH  EQU 00002000h  ; Bit 13: Malware signature match
REASON_HIGH_ENTROPY     EQU 00004000h  ; Bit 14: Packed/encrypted executable

threatReasonFlags DWORD 0  ; Current threat's reason flags

; Detailed reason messages for display
reasonMsg01 BYTE "  [x] High PPID detected (>2000) - Unusual parent process ID", 0Ah, 0
reasonMsg02 BYTE "  [x] Wrong parent process name - Expected different parent", 0Ah, 0
reasonMsg03 BYTE "  [x] Suspicious file path - Running from untrusted location", 0Ah, 0
reasonMsg04 BYTE "  [x] CRITICAL PATH - Running from malware hideout (Fonts/Recycle)", 0Ah, 0
reasonMsg05 BYTE "  [x] OFFICE/PDF SPAWN - Launched by document application", 0Ah, 0
reasonMsg06 BYTE "  [x] DLL INJECTION - Suspicious library loaded into process", 0Ah, 0
reasonMsg07 BYTE "  [x] ORPHAN PROCESS - Parent process mysteriously vanished", 0Ah, 0
reasonMsg08 BYTE "  [x] WRONG LOCATION - System tool running from non-system path", 0Ah, 0
reasonMsg09 BYTE "  [x] Suspicious file extension (.bat/.vbs/.scr)", 0Ah, 0
reasonMsg10 BYTE "  [x] MALWARE STRING - Known hacking tool name detected", 0Ah, 0
reasonMsg11 BYTE "  [x] PID ANOMALY - Boot process has abnormally high PID", 0Ah, 0
reasonMsg12 BYTE "  [x] PERSISTENCE - Process configured for autorun at startup", 0Ah, 0
reasonMsg13 BYTE "  [x] Suspicious command line patterns detected", 0Ah, 0
reasonMsg14 BYTE "  [x] MALWARE SIGNATURE - Matches known malware hash", 0Ah, 0
reasonMsg15 BYTE "  [x] HIGH ENTROPY - Likely packed/encrypted malware", 0Ah, 0

; Threat scoring summary
scoringHeader BYTE 0Ah, "THREAT SCORING BREAKDOWN:", 0Ah
              BYTE "========================", 0Ah, 0
baseScoreMsg BYTE "Base Threat Score: ", 0
detectionCountMsg BYTE "Detection Layers Triggered: ", 0
severityMsg BYTE "Severity Level: ", 0
severityCritical BYTE "CRITICAL (Score >= 5)", 0
severityHigh BYTE "HIGH (Score >= 3)", 0
severityMedium BYTE "MEDIUM (Score >= 2)", 0
severityLow BYTE "LOW (Score < 2)", 0

detectionReasonHeader BYTE 0Ah, "DETECTION REASONS:", 0Ah
                      BYTE "------------------", 0Ah, 0
MAX_MALWARE_SIGNATURES EQU 100

MalwareSignature STRUCT
    hashFirst8 DWORD ?      ; First 8 bytes of SHA256
    hashSecond8 DWORD ?     ; Next 8 bytes
    malwareName BYTE 64 DUP(?)
    severity DWORD ?        ; 1=Low, 2=Medium, 3=High, 4=Critical
MalwareSignature ENDS

; Example signatures (these would be real malware hashes in production)
signatureDB MalwareSignature MAX_MALWARE_SIGNATURES DUP(<>)
signatureCount DWORD 0

; Known malware families (for string-based detection)
malwareString1 BYTE "mimikatz", 0
malwareString2 BYTE "cobalt", 0
malwareString3 BYTE "meterpreter", 0
malwareString4 BYTE "powersploit", 0
malwareString5 BYTE "empire", 0
malwareString6 BYTE "metasploit", 0
malwareString7 BYTE "bloodhound", 0
malwareString8 BYTE "rubeus", 0
malwareString9 BYTE "sharphound", 0
malwareString10 BYTE "lazagne", 0

; Suspicious command line patterns
suspiciousCmd1 BYTE "-enc", 0               ; Encoded PowerShell
suspiciousCmd2 BYTE "IEX", 0                ; Invoke-Expression
suspiciousCmd3 BYTE "downloadstring", 0     ; Download from URL
suspiciousCmd4 BYTE "webclient", 0          ; Web download
suspiciousCmd5 BYTE "reflection.assembly", 0 ; .NET reflection
suspiciousCmd6 BYTE "bypass", 0             ; Execution policy bypass
suspiciousCmd7 BYTE "noprofile", 0          ; No profile load
suspiciousCmd8 BYTE "hidden", 0             ; Hidden window
suspiciousCmd9 BYTE "frombase64", 0         ; Base64 decode
suspiciousCmd10 BYTE "wscript", 0           ; Script execution
; *** NEW: Threat storage for batch processing ***
MAX_THREATS EQU 50
ThreatEntry STRUCT
    tPID DWORD ?
    tPPID DWORD ?
    tName BYTE MAX_PATH DUP(?)
    tScore DWORD ?
ThreatEntry ENDS
consoleHostName BYTE "conhost.exe", 0
tempProcEntry PROCESSENTRY32 <>
threatList ThreatEntry MAX_THREATS DUP(<>)
threatListCount DWORD 0
; Add after threatListCount:
processedThreats DWORD 100 DUP(0)  ; Store PIDs of processed threats
processedCount DWORD 0
banner BYTE "========================================================", 0Ah
BYTE " ", 0Ah
BYTE " SENTINEL EDR - Enhanced Multi-Layer Detection v5.0 ", 0Ah
BYTE " ", 0Ah
BYTE " Features: PPID + Parent Name + Path + Memory Check ", 0Ah
BYTE " ", 0Ah
BYTE "========================================================", 0Ah, 0Ah, 0
startMsg BYTE "[+] Starting Sentinel EDR Protection...", 0Ah, 0
modeMsg BYTE "[*] Mode: Multi-Layer Detection | Enhanced Analysis", 0Ah, 0
thresholdMsg BYTE "[*] Detection Threshold: PPID > ", 0
scanningMsg BYTE "[*] Monitoring system processes... Press 'Q' or ESC to stop", 0Ah, 0Ah, 0
separator BYTE "========================================================", 0Ah, 0
; Replace existing header message with fixed-width version:
; NEW (Use this instead):
headerMsg BYTE " PID   ", 09h, " PPID  ", 09h, "PPID Check  ", 09h, " Status     ", 09h, " Process Name", 0Ah
          BYTE "------", 09h, "------", 09h, "------------", 09h, "------------", 09h, "-------------", 0Ah, 0
suspiciousExtension1 BYTE ".tmp", 0
suspiciousExtension2 BYTE ".scr", 0        ; Screensaver exploit
suspiciousExtension3 BYTE ".bat", 0
suspiciousExtension4 BYTE ".vbs", 0
suspiciousExtension5 BYTE ".js", 0
suspiciousExtension6 BYTE ".hta", 0        ; HTML Application

; Boot order tracking - processes that MUST have low PIDs
criticalBootProcess1 BYTE "System", 0
criticalBootProcess2 BYTE "smss.exe", 0
criticalBootProcess3 BYTE "csrss.exe", 0
criticalBootProcess4 BYTE "wininit.exe", 0
criticalBootProcess5 BYTE "services.exe", 0
criticalBootProcess6 BYTE "lsass.exe", 0

; Expected PID ranges for boot processes
SYSTEM_PID_MAX EQU 1000          ; System, smss, csrss should be < 1000
SERVICES_PID_MAX EQU 1500        ; services.exe, lsass.exe should be < 1500

; ===============================================================================
; Autorun Whitelist - Known legitimate autorun programs
; ===============================================================================
autorunWhitelist1 BYTE "IAStorIcon.exe", 0          ; Intel Rapid Storage
autorunWhitelist2 BYTE "vmware-tray.exe", 0         ; VMware Tools
autorunWhitelist3 BYTE "vmware-user.exe", 0         ; VMware User Process
autorunWhitelist4 BYTE "msedge.exe", 0              ; Microsoft Edge
autorunWhitelist5 BYTE "OneDrive.exe", 0            ; Microsoft OneDrive
autorunWhitelist6 BYTE "OneDriveSetup.exe", 0       ; OneDrive Setup
autorunWhitelist7 BYTE "GoogleUpdate.exe", 0        ; Google Update
autorunWhitelist8 BYTE "chrome.exe", 0              ; Google Chrome
autorunWhitelist9 BYTE "RtkAudUService64.exe", 0    ; Realtek Audio
autorunWhitelist10 BYTE "RAVCpl64.exe", 0           ; Realtek Audio Control
autorunWhitelist11 BYTE "ETDCtrl.exe", 0            ; ELAN Touchpad
autorunWhitelist12 BYTE "igfxEM.exe", 0             ; Intel Graphics
autorunWhitelist13 BYTE "igfxHK.exe", 0             ; Intel Graphics Hotkeys
autorunWhitelist14 BYTE "nvbackend.exe", 0          ; NVIDIA Backend
autorunWhitelist15 BYTE "NvCplDaemon.exe", 0        ; NVIDIA Control Panel
autorunWhitelist16 BYTE "CCleaner.exe", 0           ; CCleaner
autorunWhitelist17 BYTE "Dropbox.exe", 0            ; Dropbox
autorunWhitelist18 BYTE "Steam.exe", 0              ; Steam Client
autorunWhitelist19 BYTE "Discord.exe", 0            ; Discord
autorunWhitelist20 BYTE "Spotify.exe", 0            ; Spotify
autorunWhitelist21 BYTE "Adobe", 0                  ; Adobe products (partial match)
autorunWhitelist22 BYTE "Microsoft", 0              ; Microsoft products
autorunWhitelist23 BYTE "Windows Defender", 0       ; Windows Security
autorunWhitelist24 BYTE "SecurityHealth", 0         ; Windows Security
autorunWhitelist25 BYTE "ctfmon.exe", 0             ; Windows CTF Loader

; ===============================================================================
; ADD TO .data SECTION - Whitelist for orphan exceptions
; ===============================================================================
; ===============================================================================
; Legitimate processes that commonly have orphaned parents
; ===============================================================================
orphanWhitelist1 BYTE "igfxEM.exe", 0           ; Intel Graphics
orphanWhitelist2 BYTE "igfxHK.exe", 0           ; Intel Graphics Hotkeys
orphanWhitelist3 BYTE "IAStorIcon.exe", 0       ; Intel Storage
orphanWhitelist4 BYTE "vmware-tray.exe", 0      ; VMware Tools
orphanWhitelist5 BYTE "vmware-user.exe", 0      ; VMware User Process
orphanWhitelist6 BYTE "OneDrive.Sync.Service.exe", 0  ; OneDrive Sync
orphanWhitelist7 BYTE "PerfWatson2.exe", 0      ; Visual Studio Telemetry
orphanWhitelist8 BYTE "mspdbsrv.exe", 0         ; VS Debug Server
orphanWhitelist9 BYTE "vctip.exe", 0            ; VS IntelliSense
orphanWhitelist10 BYTE "ServiceHub.Host.CLR.x86.exe", 0  ; VS Service Hub
orphanWhitelist11 BYTE "MSBuild.exe", 0         ; Build process (often orphaned)
orphanWhitelist12 BYTE "conhost.exe", 0         ; Console host (child of orphans)
orphanWhitelist13 BYTE "dllhost.exe", 0         ; COM surrogate
orphanWhitelist14 BYTE "RuntimeBroker.exe", 0   ; Windows Runtime
orphanWhitelist15 BYTE "audiodg.exe", 0         ; Windows Audio
orphanWhitelist16 BYTE "sihost.exe", 0         ; Shell Infrastructure Host
whitelistExplorer BYTE "explorer.exe", 0
whitelistEdge BYTE "msedge.exe", 0
whitelistChrome BYTE "chrome.exe", 0
whitelistFirefox BYTE "firefox.exe", 0

; Suspicious process names (non-system)
suspiciousName1 BYTE "cmd.exe", 0          ; Command prompt (if from Office)
suspiciousName2 BYTE "powershell.exe", 0   ; PowerShell (if from Office)
suspiciousName3 BYTE "wscript.exe", 0      ; Windows Script Host
suspiciousName4 BYTE "cscript.exe", 0      ; Console Script Host
suspiciousName5 BYTE "regsvr32.exe", 0     ; Register DLL (if from Office)
suspiciousName6 BYTE "rundll32.exe", 0     ; Run DLL (if from Office)
suspiciousName7 BYTE "mshta.exe", 0        ; HTML Application Host

startupProcess1 BYTE "ETDCtrl.exe", 0       ; ELAN Touchpad
startupProcess2 BYTE "ETDTouch.exe", 0      ; ELAN Touch Service
startupProcess3 BYTE "RAVCpl64.exe", 0      ; Realtek Audio
startupProcess4 BYTE "RtkAudUService64.exe", 0  ; Realtek Audio Service
startupProcess5 BYTE "IntelCpHDCPSvc.exe", 0    ; Intel HDCP Service
startupProcess6 BYTE "SamsungSettings*.exe", 0  ; Samsung utilities


; CRITICAL: Highly suspicious paths (malware hideouts)
criticalPath1 BYTE "\AppData\Roaming\", 0
criticalPath2 BYTE "\Windows\Fonts\", 0    ; Common malware hiding spot
criticalPath3 BYTE "\Windows\Help\", 0
criticalPath4 BYTE "\Recycle.Bin\", 0
criticalPath5 BYTE "\$Recycle.Bin\", 0
criticalPath6 BYTE "\ProgramData\", 0      ; Not Microsoft subfolder

; Legitimate system tool paths (whitelist for cmd, powershell)
systemToolPath1 BYTE "C:\Windows\System32\cmd.exe", 0
systemToolPath2 BYTE "C:\Windows\System32\WindowsPowerShell\", 0
systemToolPath3 BYTE "C:\Windows\SysWOW64\cmd.exe", 0


; *** ENHANCED: More target processes ***
targetProcess1 BYTE "svchost.exe", 0
targetProcess2 BYTE "lsass.exe", 0
targetProcess3 BYTE "csrss.exe", 0
targetProcess4 BYTE "winlogon.exe", 0 ; *** NEW ***
targetProcess5 BYTE "smss.exe", 0 ; *** NEW ***
targetProcess6 BYTE "wininit.exe", 0 ; *** NEW ***
targetProcess7 BYTE "services.exe", 0 ; *** NEW ***
targetProcess8 BYTE "lsm.exe", 0 ; *** NEW ***
; *** NEW: Expected parent process names ***
expectedParent1 BYTE "services.exe", 0 ; For svchost.exe
expectedParent2 BYTE "wininit.exe", 0 ; For lsass.exe
expectedParent3 BYTE "smss.exe", 0 ; For csrss.exe
expectedParent4 BYTE "winlogon.exe", 0 ; For some services
expectedParent5 BYTE "System", 0 ; *** ADD THIS - For smss.exe ***
; *** NEW: Suspicious parent process names ***
suspiciousParent1 BYTE "WINWORD.EXE", 0      ; Microsoft Word
suspiciousParent2 BYTE "EXCEL.EXE", 0        ; Microsoft Excel
suspiciousParent3 BYTE "POWERPNT.EXE", 0     ; PowerPoint
suspiciousParent4 BYTE "OUTLOOK.EXE", 0      ; Outlook
suspiciousParent5 BYTE "AcroRd32.exe", 0     ; Adobe Reader
suspiciousParent6 BYTE "Acrobat.exe", 0      ; Adobe Acrobat
suspiciousParent7 BYTE "chrome.exe", 0       ; Google Chrome
suspiciousParent8 BYTE "msedge.exe", 0       ; Microsoft Edge
suspiciousParent9 BYTE "firefox.exe", 0      ; Firefox
; *** NEW: Expected system paths ***
systemPath1 BYTE "C:\Windows\System32\", 0
systemPath2 BYTE "C:\WINDOWS\system32\", 0
systemPath3 BYTE "c:\windows\system32\", 0
; *** NEW: Legitimate application paths (whitelist) ***
legitimatePath1 BYTE "C:\Program Files\", 0
legitimatePath2 BYTE "C:\Program Files (x86)\", 0
legitimatePath3 BYTE "C:\Windows\", 0
legitimatePath4 BYTE "C:\ProgramData\Microsoft\", 0
; *** NEW: Suspicious path patterns ***
suspiciousPath1 BYTE "\Temp\", 0
suspiciousPath2 BYTE "\Downloads\", 0
suspiciousPath3 BYTE "\AppData\Local\Temp\", 0
suspiciousPath4 BYTE "\Desktop\", 0
suspiciousPath5 BYTE "\Users\Public\", 0
; Status indicators
statusSafe BYTE "[SAFE] ", 0
statusThreat BYTE "[THREAT] ", 0
statusSuspicious BYTE "[SUSPICIOUS]", 0 ; *** NEW: For partial matches ***
ppidLow BYTE "Low (<2000)", 0
ppidHigh BYTE "High(>2000)", 0
; *** ENHANCED: Detailed threat messages ***
threatPrompt BYTE 0Ah, "========================================================", 0Ah
BYTE "!!! MULTI-LAYER THREAT DETECTED !!!", 0Ah
BYTE "========================================================", 0Ah, 0
threatDetails BYTE "THREAT ANALYSIS:", 0Ah
BYTE "----------------", 0Ah, 0
detailProcessName BYTE "Process Name: ", 0
detailProcessPID BYTE "Process ID (PID): ", 0
detailParentPID BYTE "Parent PID (PPID): ", 0
detailParentName BYTE "Parent Name: ", 0 ; *** NEW ***
detailProcessPath BYTE "Process Path: ", 0 ; *** NEW ***
detailExpectedParent BYTE "Expected Parent: ", 0 ; *** NEW ***
detailExpectedPath BYTE "Expected Path: ", 0 ; *** NEW ***
; *** NEW: Detection reasons ***
reasonPPID BYTE "[x] High PPID detected (>2000)", 0Ah, 0
reasonParentName BYTE "[x] Wrong parent process name", 0Ah, 0
reasonPath BYTE "[x] Process running from suspicious location", 0Ah, 0
reasonMemory BYTE "[x] Suspicious memory characteristics detected", 0Ah, 0
reasonModules BYTE "[x] Suspicious DLL injection detected", 0Ah, 0
detailExplanation BYTE 0Ah, "WHY IS THIS SUSPICIOUS?", 0Ah
BYTE "Multiple detection layers triggered:", 0Ah
BYTE "1. PPID Analysis: Parent process ID indicates unusual launch", 0Ah
BYTE "2. Parent Name: Process not started by expected parent", 0Ah
BYTE "3. Path Analysis: Running from non-system location", 0Ah
BYTE "4. Memory Check: Process shows signs of code injection", 0Ah, 0Ah, 0
parentInfo BYTE "PARENT PROCESS INFO:", 0Ah
BYTE "--------------------", 0Ah, 0
parentIDMsg BYTE "Parent Process ID: ", 0
parentNameMsg BYTE "Parent Name: ", 0
parentPathMsg BYTE "Parent Path: ", 0 ; *** NEW ***
parentNotFound BYTE "(Parent process not found or exited)", 0Ah, 0
; *** NEW: Memory analysis messages ***
memoryInfo BYTE 0Ah, "MEMORY ANALYSIS:", 0Ah
BYTE "----------------", 0Ah, 0
memoryModules BYTE "Loaded Modules: ", 0
memorySuspicious BYTE "Suspicious DLLs: ", 0
memoryInjection BYTE "Injection Detected: ", 0
actionPrompt BYTE 0Ah, "========================================================", 0Ah
BYTE "Choose your action:", 0Ah
BYTE " [K] - KILL this process immediately", 0Ah
BYTE " [A] - ALLOW this process (not recommended)", 0Ah
BYTE " [S] - SKIP and continue scanning", 0Ah
BYTE "========================================================", 0Ah
BYTE "Your choice (K/A/S): ", 0
killingMsg BYTE 0Ah, "[*] Terminating malicious process...", 0Ah, 0
allowedMsg BYTE 0Ah, "[!] WARNING: Process allowed to continue!", 0Ah, 0
skippedMsg BYTE 0Ah, "[*] Process skipped.", 0Ah, 0
invalidChoice BYTE 0Ah, "[!] Invalid choice! Allowing process by default.", 0Ah, 0
logSuccess BYTE "[+] Result: Process terminated successfully", 0Ah, 0
logFailed BYTE "[-] Result: Termination failed (Protected/Access Denied)", 0Ah, 0
scanSummary BYTE 0Ah, 0Ah, "========== SCAN SUMMARY ==========", 0Ah, 0
summaryProc BYTE "Processes Scanned: ", 0
summaryThreat BYTE "Threats Detected: ", 0
summaryKilled BYTE "Threats Eliminated: ", 0
summaryFooter BYTE "==================================", 0Ah, 0
nextScan BYTE 0Ah, "[*] Next scan in 3 seconds... (Press Q/ESC to quit)", 0Ah, 0Ah, 0
exitMsg BYTE 0Ah, 0Ah, "[!] Stopping Sentinel EDR...", 0Ah
BYTE "[!] Protection disabled. Exiting program.", 0Ah, 0
errorMsg BYTE "[!] ERROR: Failed to create process snapshot!", 0Ah, 0
tabChar BYTE 09h, 0
newLine BYTE 0Ah, 0
yesMsg BYTE "YES", 0
noMsg BYTE "NO", 0
; Variables
hSnapshot DWORD ?
hParentSnapshot DWORD ?
hProcess DWORD ?
hConsole DWORD ?
procEntry PROCESSENTRY32 <>
parentEntry PROCESSENTRY32 <>
moduleEntry MODULEENTRY32 <> ; *** NEW: For module enumeration ***
sysTime SYSTEMTIME <>
processCount DWORD 0
threatCount DWORD 0
killCount DWORD 0
scanCount DWORD 0
userChoice BYTE ?
; Add to .data section after userChoice:
quitFlag BYTE 0
inputAvailable BYTE 0
threatScore DWORD 0 ; *** NEW: Threat scoring system ***
; *** NEW: Memory buffer for reading process memory ***
memoryBuffer BYTE 1024 DUP(?)
bytesRead DWORD ?
; ===============================================================================
; CODE SEGMENT
; ===============================================================================
.code
; -------------------------------------------------------------------------------
; SetConsoleColor Procedure
; -------------------------------------------------------------------------------
SetConsoleColor PROC
push eax
push ebx
movzx ebx, al
INVOKE SetConsoleTextAttribute, hConsole, bx
pop ebx
pop eax
ret
SetConsoleColor ENDP
; -------------------------------------------------------------------------------
; CompareStrings Procedure - Case insensitive string comparison
; -------------------------------------------------------------------------------
CompareStrings PROC
push eax
push esi
push edi
CompareLoop:
mov al, BYTE PTR [esi]
mov ah, BYTE PTR [edi]
cmp al, 'A'
jb SkipLower1
cmp al, 'Z'
ja SkipLower1
add al, 32
SkipLower1:
cmp ah, 'A'
jb SkipLower2
cmp ah, 'Z'
ja SkipLower2
add ah, 32
SkipLower2:
cmp al, ah
jne NotEqual
cmp al, 0
je StringsEqual
inc esi
inc edi
jmp CompareLoop
NotEqual:
pop edi
pop esi
pop eax
clc
ret
StringsEqual:
pop edi
pop esi
pop eax
stc
ret
CompareStrings ENDP
; -------------------------------------------------------------------------------
; *** NEW: CheckProcessPath Procedure ***
; Description: Checks if process is running from System32
; Input: EDX = address of process path
; Output: EAX = 1 if valid system path, 0 if suspicious
; -------------------------------------------------------------------------------
CheckProcessPath PROC
push esi
push edi
; Check against systemPath1
mov esi, edx ; Process path
lea edi, systemPath1 ; Expected path 1
call CompareStringsPartial ; Check if starts with system path
jc ValidPath
; Check against systemPath2
mov esi, edx
lea edi, systemPath2
call CompareStringsPartial
jc ValidPath
; Check against systemPath3
mov esi, edx
lea edi, systemPath3
call CompareStringsPartial

jc ValidPath
; Path doesn't match system paths
mov eax, 0
pop edi
pop esi
ret
ValidPath:
mov eax, 1
pop edi
pop esi
ret
CheckProcessPath ENDP
; -------------------------------------------------------------------------------
; *** NEW: CompareStringsPartial Procedure ***
; Description: Checks if string1 starts with string2
; -------------------------------------------------------------------------------
CompareStringsPartial PROC
push eax
push esi
push edi
PartialLoop:
mov al, BYTE PTR [edi] ; Load from pattern
cmp al, 0 ; End of pattern?
je PartialMatch ; Yes = match found
mov ah, BYTE PTR [esi] ; Load from source
; Convert to lowercase
cmp al, 'A'
jb SkipLower1P
cmp al, 'Z'
ja SkipLower1P
add al, 32
SkipLower1P:
cmp ah, 'A'
jb SkipLower2P
cmp ah, 'Z'
ja SkipLower2P
add ah, 32
SkipLower2P:
cmp al, ah
jne PartialNoMatch
inc esi
inc edi
jmp PartialLoop
PartialNoMatch:
pop edi
pop esi
pop eax
clc
ret
PartialMatch:
pop edi
pop esi
pop eax
stc
ret
CompareStringsPartial ENDP
; -------------------------------------------------------------------------------
; *** NEW: CheckSuspiciousDLLs Procedure ***
; Description: Scans process modules for suspicious DLL injections
; Input: EBX = Process ID
; Output: EAX = Number of suspicious DLLs found
; -------------------------------------------------------------------------------
CheckSuspiciousDLLs PROC
    push ebx
    push ecx
    push edx
    push esi
    push edi
    
    xor ecx, ecx  ; Suspicious DLL counter = 0
    
    ; Create module snapshot
    mov moduleEntry.dwSize, SIZEOF MODULEENTRY32
    INVOKE CreateToolhelp32Snapshot, TH32CS_SNAPMODULE, ebx
    cmp eax, INVALID_HANDLE_VALUE
    je NoModules
    mov hSnapshot, eax
    
    ; Get first module
    INVOKE Module32First, hSnapshot, ADDR moduleEntry
    test eax, eax
    jz CloseModuleSnapshot
    
ModuleLoop:
    lea edx, moduleEntry.szExePath
    mov esi, edx
    
    ; === ONLY FLAG THESE EXTREMELY SUSPICIOUS PATHS ===
    
    ; Check Windows\Fonts (common malware hideout)
    lea edi, criticalPath2  ; "\Windows\Fonts\"
    call FindSubstring
    cmp eax, 1
    je SuspiciousDLLFound
    
    ; Check $Recycle.Bin
    mov esi, edx
    lea edi, criticalPath5  ; "\$Recycle.Bin\"
    call FindSubstring
    cmp eax, 1
    je SuspiciousDLLFound
    
    ; Check Desktop (DLL on desktop is VERY suspicious)
    mov esi, edx
    lea edi, suspiciousPath4  ; "\Desktop\"
    call FindSubstring
    cmp eax, 1
    je SuspiciousDLLFound
    
    ; Check Local\Temp specifically
    mov esi, edx
    lea edi, suspiciousPath3  ; "\AppData\Local\Temp\"
    call FindSubstring
    cmp eax, 1
    je SuspiciousDLLFound
    
    ; All other paths are acceptable
    jmp NextModule
    
SuspiciousDLLFound:
    inc ecx  ; Count suspicious DLLs
    
NextModule:
    INVOKE Module32Next, hSnapshot, ADDR moduleEntry
    test eax, eax
    jnz ModuleLoop
    
CloseModuleSnapshot:
    INVOKE CloseHandle, hSnapshot
    mov eax, ecx  ; Return count
    pop edi
    pop esi
    pop edx
    pop ecx
    pop ebx
    ret
    
NoModules:
    xor eax, eax  ; Return 0
    pop edi
    pop esi
    pop edx
    pop ecx
    pop ebx
    ret
CheckSuspiciousDLLs ENDP
CheckMemoryRegions PROC
    push ebx
    
    ; Open process with VM_READ
    INVOKE OpenProcess, PROCESS_VM_READ, FALSE, ebx
    cmp eax, 0
    je NoMemAccess
    mov hProcess, eax
    
    ; Read first 4KB of executable memory
    lea edx, memoryBuffer
    INVOKE ReadProcessMemory, hProcess, 400000h, edx, 1024, ADDR bytesRead
    
    ; Check for suspicious patterns (e.g., "MZ" at wrong offset)
    ; Check for RWX memory regions (sign of injection)
    
    INVOKE CloseHandle, hProcess
NoMemAccess:
    pop ebx
    ret
CheckMemoryRegions ENDP
; -------------------------------------------------------------------------------
; *** NEW: CheckSuspiciousParent Procedure ***
; Description: Check if parent process is suspicious (Office apps, browsers, etc.)
; Output: EAX = 1 if suspicious parent, 0 if normal
; -------------------------------------------------------------------------------
CheckSuspiciousParent PROC
    push esi
    push edi
    push ebx
    
    ; Find parent process
    push procEntry.th32ParentProcessID
    call FindParentProcessInternal
    cmp eax, 0
    je ParentNotFoundSus  ; Can't find parent = suspicious
    
    ; Check if parent is Office application
    lea esi, parentEntry.szExeFile
    
    ; Check for Word
    lea edi, suspiciousParent1  ; "WINWORD.EXE"
    call CompareStrings
    jc SuspiciousParentFound
    
    ; Check for Excel
    lea edi, suspiciousParent2  ; "EXCEL.EXE"
    call CompareStrings
    jc SuspiciousParentFound
    
    ; Check for PowerPoint
    lea edi, suspiciousParent3  ; "POWERPNT.EXE"
    call CompareStrings
    jc SuspiciousParentFound
    
    ; Check for Outlook
    lea edi, suspiciousParent4  ; "OUTLOOK.EXE"
    call CompareStrings
    jc SuspiciousParentFound
    
    ; Check for PDF readers
    lea edi, suspiciousParent5  ; "AcroRd32.exe"
    call CompareStrings
    jc SuspiciousParentFound
    
    lea edi, suspiciousParent6  ; "Acrobat.exe"
    call CompareStrings
    jc SuspiciousParentFound
    
    ; Check for browsers (if spawning non-browser child)
    lea edi, suspiciousParent7  ; "chrome.exe"
    call CompareStrings
    jc CheckIfBrowserChild
    
    lea edi, suspiciousParent8  ; "msedge.exe"
    call CompareStrings
    jc CheckIfBrowserChild
    
    lea edi, suspiciousParent9  ; "firefox.exe"
    call CompareStrings
    jc CheckIfBrowserChild
    
    ; Parent is normal
    xor eax, eax
    pop ebx
    pop edi
    pop esi
    ret
    
CheckIfBrowserChild:
    ; Browser spawning something other than browser process = suspicious
    lea esi, procEntry.szExeFile
    lea edi, suspiciousParent7  ; Not another chrome.exe
    call CompareStrings
    jnc SuspiciousParentFound  ; Not a browser child = suspicious
    
    ; It's another browser process = normal
    xor eax, eax
    pop ebx
    pop edi
    pop esi
    ret
    
SuspiciousParentFound:
    mov eax, 1
    pop ebx
    pop edi
    pop esi
    ret
    
ParentNotFoundSus:
    mov eax, 1  ; No parent = suspicious
    pop ebx
    pop edi
    pop esi
    ret
CheckSuspiciousParent ENDP
; -------------------------------------------------------------------------------
; *** NEW: CheckSuspiciousPath Procedure ***
; Description: More aggressive path checking for non-system processes
; Input: EDX = address of process path
; Output: EAX = 1 if safe path, 0 if suspicious
; -------------------------------------------------------------------------------
CheckSuspiciousPath PROC
    push esi
    push edi
    push ebx
    
    ; *** NEW: First check if it's in legitimate application paths ***
    mov esi, edx
    lea edi, legitimatePath1  ; "C:\Program Files\"
    call FindSubstring
    cmp eax, 1
    je SafePath  ; Found in Program Files = SAFE
    
    mov esi, edx
    lea edi, legitimatePath2  ; "C:\Program Files (x86)\"
    call FindSubstring
    cmp eax, 1
    je SafePath
    
    mov esi, edx
    lea edi, legitimatePath3  ; "C:\Windows\"
    call FindSubstring
    cmp eax, 1
    je SafePath
    
    mov esi, edx
    lea edi, legitimatePath4  ; "C:\ProgramData\Microsoft\"
    call FindSubstring
    cmp eax, 1
    je SafePath
    
    ; Now check for SUSPICIOUS paths
    mov esi, edx
    lea edi, suspiciousPath1  ; "\Temp\"
    call FindSubstring
    cmp eax, 1
    je SuspiciousPathFound
    
    mov esi, edx
    lea edi, suspiciousPath2  ; "\Downloads\"
    call FindSubstring
    cmp eax, 1
    je SuspiciousPathFound
    
    mov esi, edx
    lea edi, suspiciousPath3  ; "\AppData\Local\Temp\"
    call FindSubstring
    cmp eax, 1
    je SuspiciousPathFound
    
    mov esi, edx
    lea edi, suspiciousPath4  ; "\Desktop\"
    call FindSubstring
    cmp eax, 1
    je SuspiciousPathFound
    
    mov esi, edx
    lea edi, suspiciousPath5  ; "\Users\Public\"
    call FindSubstring
    cmp eax, 1
    je SuspiciousPathFound
    
SafePath:
    ; Path looks safe
    mov eax, 1
    pop ebx
    pop edi
    pop esi
    ret
    
SuspiciousPathFound:
    mov eax, 0
    pop ebx
    pop edi
    pop esi
    ret
CheckSuspiciousPath ENDP

; -------------------------------------------------------------------------------
; FindSubstring Procedure - Helper to find substring in string
; -------------------------------------------------------------------------------
FindSubstring PROC
    push ebx
    push ecx
    push edx
    
    ; ESI = source string, EDI = substring to find
    xor ecx, ecx  ; Match counter
    
OuterLoop:
    mov al, BYTE PTR [esi]
    cmp al, 0
    je NotFoundSub
    
    ; Try to match substring from this position
    mov ebx, esi  ; Save current position
    push edi      ; Save substring pointer
    
InnerLoop:
    mov al, BYTE PTR [ebx]
    mov dl, BYTE PTR [edi]
    
    ; Convert to lowercase
    cmp al, 'A'
    jb SkipLower1Sub
    cmp al, 'Z'
    ja SkipLower1Sub
    add al, 32
SkipLower1Sub:
    
    cmp dl, 'A'
    jb SkipLower2Sub
    cmp dl, 'Z'
    ja SkipLower2Sub
    add dl, 32
SkipLower2Sub:
    
    cmp dl, 0
    je FoundSub  ; Reached end of substring = match!
    
    cmp al, dl
    jne NoMatchSub
    
    inc ebx
    inc edi
    jmp InnerLoop
    
NoMatchSub:
    pop edi  ; Restore substring pointer
    inc esi  ; Try next position in source
    jmp OuterLoop
    
FoundSub:
    pop edi
    mov eax, 1
    pop edx
    pop ecx
    pop ebx
    ret
    
NotFoundSub:
    mov eax, 0
    pop edx
    pop ecx
    pop ebx
    ret
FindSubstring ENDP
IsConsoleApplication PROC
    push ebx
    push ecx
    push esi
    push edi
    
    ; Check if this process has a conhost.exe child
    mov ebx, procEntry.th32ProcessID  ; Current process PID
    
    ; Take snapshot to look for children
    INVOKE CreateToolhelp32Snapshot, TH32CS_SNAPPROCESS, 0
    cmp eax, INVALID_HANDLE_VALUE
    je NotConsoleApp
    
    mov ecx, eax  ; Save snapshot handle
    
    ; Setup temporary process entry
    push SIZEOF PROCESSENTRY32
    pop eax
    mov tempProcEntry.dwSize, eax
    
    ; Get first process
    INVOKE Process32First, ecx, ADDR tempProcEntry
    test eax, eax
    jz CloseAndNotConsole
    
SearchForConhost:
    ; Check if this process is conhost.exe
    lea esi, tempProcEntry.szExeFile
    lea edi, consoleHostName  ; "conhost.exe"
    call CompareStrings
    jnc NextChild
    
    ; Found conhost.exe - check if its parent is our process
    mov eax, tempProcEntry.th32ParentProcessID
    cmp eax, ebx
    je FoundConsoleChild
    
NextChild:
    INVOKE Process32Next, ecx, ADDR tempProcEntry
    test eax, eax
    jnz SearchForConhost
    
CloseAndNotConsole:
    push ecx
    INVOKE CloseHandle, ecx
    pop ecx
    xor eax, eax
    pop edi
    pop esi
    pop ecx
    pop ebx
    ret
    
FoundConsoleChild:
    ; This process has conhost.exe child = it's a console app!
    push ecx
    INVOKE CloseHandle, ecx
    pop ecx
    mov eax, 1
    pop edi
    pop esi
    pop ecx
    pop ebx
    ret
    
NotConsoleApp:
    xor eax, eax
    pop edi
    pop esi
    pop ecx
    pop ebx
    ret
IsConsoleApplication ENDP
; -------------------------------------------------------------------------------
; Layer 1: Signature-Based Detection
; -------------------------------------------------------------------------------
CheckMalwareSignature PROC
    push esi
    push edi
    push ebx
    push ecx
    
    ; Get file path
    lea edx, procEntry.szExeFile
    
    ; Calculate simple hash (in production, use CryptAPI for SHA256)
    call CalculateSimpleHash
    mov ebx, eax  ; Save hash
    
    ; Search signature database
    xor ecx, ecx
    lea esi, signatureDB
    
CheckNextSignature:
    cmp ecx, signatureCount
    jge NoSignatureMatch
    
    ; Compare hash
    mov eax, [esi].MalwareSignature.hashFirst8
    cmp eax, ebx
    je SignatureMatch
    
    ; Move to next signature
    add esi, SIZEOF MalwareSignature
    inc ecx
    jmp CheckNextSignature
    
SignatureMatch:
    ; Known malware found!
    mov eax, [esi].MalwareSignature.severity
    add eax, 5  ; Add 5+ to threat score for known malware
    pop ecx
    pop ebx
    pop edi
    pop esi
    ret
    
NoSignatureMatch:
    xor eax, eax
    pop ecx
    pop ebx
    pop edi
    pop esi
    ret
CheckMalwareSignature ENDP

; -------------------------------------------------------------------------------
; Simple Hash Calculator (Production: Use CryptAPI SHA256)
; -------------------------------------------------------------------------------
CalculateSimpleHash PROC
    push esi
    push ebx
    push ecx
    
    xor eax, eax
    xor ebx, ebx
    mov esi, edx  ; File path
    xor ecx, ecx  ; Counter
    
HashLoop:
    lodsb
    test al, al
    jz HashDone
    
    ; Simple hash: (hash * 31 + char) mod 2^32
    imul ebx, ebx, 31
    movzx eax, al
    add ebx, eax
    
    inc ecx
    cmp ecx, 260  ; MAX_PATH
    jl HashLoop
    
HashDone:
    mov eax, ebx
    pop ecx
    pop ebx
    pop esi
    ret
CalculateSimpleHash ENDP

; -------------------------------------------------------------------------------
; Layer 2: String-Based Malware Detection
; Scans process memory and file path for known malware strings
; -------------------------------------------------------------------------------
CheckMalwareStrings PROC
    push esi
    push edi
    push ebx
    
    ; Check file path for malware strings
    lea esi, procEntry.szExeFile
    
    ; Convert to lowercase for case-insensitive match
    call ConvertToLowercase
    
    ; Check each malware string
    lea edi, malwareString1  ; "mimikatz"
    call FindSubstring
    cmp eax, 1
    je MalwareStringFound
    
    mov esi, edx  ; Restore original path
    lea edi, malwareString2  ; "cobalt"
    call FindSubstring
    cmp eax, 1
    je MalwareStringFound
    
    mov esi, edx
    lea edi, malwareString3  ; "meterpreter"
    call FindSubstring
    cmp eax, 1
    je MalwareStringFound
    
    mov esi, edx
    lea edi, malwareString4  ; "powersploit"
    call FindSubstring
    cmp eax, 1
    je MalwareStringFound
    
    mov esi, edx
    lea edi, malwareString5  ; "empire"
    call FindSubstring
    cmp eax, 1
    je MalwareStringFound
    
    mov esi, edx
    lea edi, malwareString6  ; "metasploit"
    call FindSubstring
    cmp eax, 1
    je MalwareStringFound
    
    mov esi, edx
    lea edi, malwareString7  ; "bloodhound"
    call FindSubstring
    cmp eax, 1
    je MalwareStringFound
    
    mov esi, edx
    lea edi, malwareString8  ; "rubeus"
    call FindSubstring
    cmp eax, 1
    je MalwareStringFound
    
    ; No malware strings found
    xor eax, eax
    pop ebx
    pop edi
    pop esi
    ret
    
MalwareStringFound:
    mov eax, 5  ; Critical threat score
    pop ebx
    pop edi
    pop esi
    ret
CheckMalwareStrings ENDP

; -------------------------------------------------------------------------------
; Layer 3: Heuristic Analysis - File Entropy Check
; High entropy indicates packed/encrypted malware
; -------------------------------------------------------------------------------
CheckFileEntropy PROC
    push ebx
    push ecx
    push edx
    
    ; Open file and read first 4KB
    ; Calculate Shannon entropy
    ; Entropy > 7.0 = likely packed/encrypted
    
    ; Simplified: Check for UPX/packer signatures
    lea edx, procEntry.szExeFile
    call CheckPackerSignatures
    
    pop edx
    pop ecx
    pop ebx
    ret
CheckFileEntropy ENDP

CheckPackerSignatures PROC
    ; Look for common packer signatures in file
    ; UPX: "UPX0", "UPX1", "UPX2"
    ; ASPack: ".aspack"
    ; MEW: ".MEW"
    ; Simplified implementation
    xor eax, eax
    ret
CheckPackerSignatures ENDP

; -------------------------------------------------------------------------------
; Layer 4: Command Line Analysis
; Detects suspicious PowerShell/CMD patterns
; -------------------------------------------------------------------------------
CheckCommandLinePatterns PROC
    push esi
    push edi
    push ebx
    
    ; Get process command line (would need QueryFullProcessImageName API)
    ; For now, check process name for script interpreters
    
    lea esi, procEntry.szExeFile
    
    ; Check if it's PowerShell
    lea edi, suspiciousName2  ; "powershell.exe"
    call FindSubstring
    cmp eax, 0
    je CheckWscript
    
    ; TODO: Get command line and check for suspicious patterns
    ; -enc, IEX, downloadstring, etc.
    jmp CmdLineChecked
    
CheckWscript:
    lea esi, procEntry.szExeFile
    lea edi, suspiciousName3  ; "wscript.exe"
    call FindSubstring
    cmp eax, 0
    je CmdLineChecked
    
    ; Wscript detected - check parent
    call CheckSuspiciousParent
    cmp eax, 1
    je SuspiciousCmdLine
    
CmdLineChecked:
    xor eax, eax
    pop ebx
    pop edi
    pop esi
    ret
    
SuspiciousCmdLine:
    mov eax, 3
    pop ebx
    pop edi
    pop esi
    ret
CheckCommandLinePatterns ENDP

; ===============================================================================
; FIXED: Boot Process Validation
; Prevents false positives for legitimate boot processes
; ===============================================================================
IsLegitimateBootProcess PROC
    push esi
    push edi
    push ebx
    
    mov ebx, procEntry.th32ProcessID
    mov ecx, procEntry.th32ParentProcessID
    
    ; Check if it's csrss.exe with boot-time PPID
    lea esi, procEntry.szExeFile
    lea edi, targetProcess3  ; "csrss.exe"
    call CompareStrings
    jnc CheckWininit
    
    ; It's csrss.exe - check PPID
    cmp ecx, 1000
    jb LegitimateBootCSRSS  ; PPID < 1000 = boot csrss.exe (SAFE)
    
    ; Session csrss.exe with high PPID = SAFE too
    cmp ecx, 1000
    ja LegitimateSessionCSRSS
    
CheckWininit:
    ; Check if it's wininit.exe
    lea esi, procEntry.szExeFile
    lea edi, targetProcess6  ; "wininit.exe"
    call CompareStrings
    jnc CheckSmss
    
    ; wininit should have low PID and PPID
    cmp ebx, 1500
    jb LegitimateBootCSRSS
    
CheckSmss:
    ; Check if it's smss.exe
    lea esi, procEntry.szExeFile
    lea edi, targetProcess5  ; "smss.exe"
    call CompareStrings
    jnc NotBootProcess
    
    ; smss.exe MUST have PPID = 4 (System)
    cmp ecx, 4
    je LegitimateBootCSRSS
    jmp NotBootProcess
    
LegitimateBootCSRSS:
LegitimateSessionCSRSS:
    mov eax, 1  ; Legitimate boot process
    pop ebx
    pop edi
    pop esi
    ret
    
NotBootProcess:
    xor eax, eax
    pop ebx
    pop edi
    pop esi
    ret
IsLegitimateBootProcess ENDP
; ===============================================================================
; COMPREHENSIVE THREAT SCORING SYSTEM
; ===============================================================================
IsSuspiciousProcess_Enhanced PROC
    push esi
    push edi
    push ebx
    
    mov threatScore, 0
    mov threatReasonFlags, 0  ; *** RESET REASON FLAGS ***
    
    ; === PRE-CHECK: Legitimate boot process? ===
    call IsLegitimateBootProcess
    cmp eax, 1
    je NotThreatEnhanced
    
    ; === Check if it's a monitored system process ===
    call CheckProcessName
    mov ebx, eax
    
    cmp ebx, 1
    jne CheckRegularProcessEnhanced
    
    ; System process detection
    call ValidateSystemProcessPPID
    cmp eax, 0
    je SystemLayer2
    add threatScore, 3
    or threatReasonFlags, REASON_WRONG_PARENT  ; *** SET FLAG ***
    
SystemLayer2:
    call CheckParentProcessName
    cmp eax, 0
    jne SystemLayer3
    add threatScore, 2
    or threatReasonFlags, REASON_WRONG_PARENT  ; *** SET FLAG ***
    
SystemLayer3:
    lea edx, procEntry.szExeFile
    call CheckProcessPath
    cmp eax, 1
    je SystemLayer4
    add threatScore, 2
    or threatReasonFlags, REASON_SUSPICIOUS_PATH  ; *** SET FLAG ***
    
SystemLayer4:
    call DetectPIDAnomalies
    cmp eax, 0
    je SystemLayer5
    add threatScore, 2
    or threatReasonFlags, REASON_PID_ANOMALY  ; *** SET FLAG ***
    
SystemLayer5:
    mov ebx, procEntry.th32ProcessID
    call CheckSuspiciousDLLs
    cmp eax, 0
    je EvaluateSystemThreatEnhanced
    add threatScore, 1
    or threatReasonFlags, REASON_DLL_INJECTION  ; *** SET FLAG ***
    
EvaluateSystemThreatEnhanced:
    mov eax, threatScore
    cmp eax, 5
    jge ThreatDetectedEnhanced
    jmp NotThreatEnhanced
    
CheckRegularProcessEnhanced:
    ; === LAYER 1: Signature-Based Detection ===
    call CheckMalwareSignature
    cmp eax, 0
    je Layer2_StringCheck
    add threatScore, eax
    or threatReasonFlags, REASON_SIGNATURE_MATCH  ; *** SET FLAG ***
    
Layer2_StringCheck:
    ; === LAYER 2: String-Based Detection ===
    call CheckMalwareStrings
    cmp eax, 0
    je Layer3_BehavioralCheck
    add threatScore, eax
    or threatReasonFlags, REASON_MALWARE_STRING  ; *** SET FLAG ***
    
Layer3_BehavioralCheck:
    ; === LAYER 3: Behavioral Detection ===
    call CheckSuspiciousProcessName
    cmp eax, 1
    jne Layer4_ParentEnhanced
    add threatScore, 2
    
Layer4_ParentEnhanced:
    call CheckSuspiciousParent
    cmp eax, 0
    je Layer5_CmdCheckEnhanced
    
    ; Check for critical Office ? system tool spawn
    lea esi, procEntry.szExeFile
    lea edi, suspiciousName1  ; cmd.exe
    call CompareStrings
    jc CriticalOfficeSpawnEnhanced
    
    lea edi, suspiciousName2  ; powershell.exe
    call CompareStrings
    jc CriticalOfficeSpawnEnhanced
    
    add threatScore, 1
    jmp Layer5_CmdCheckEnhanced
    
CriticalOfficeSpawnEnhanced:
    add threatScore, 5
    or threatReasonFlags, REASON_OFFICE_SPAWN  ; *** SET FLAG ***
    jmp EvaluateRegularThreatEnhanced
    
Layer5_CmdCheckEnhanced:
    ; === LAYER 4: Command Line Analysis ===
    call CheckCommandLinePatterns
    cmp eax, 0
    je Layer6_SystemToolCheck
    add threatScore, eax
    or threatReasonFlags, REASON_CMD_PATTERN  ; *** SET FLAG ***
    
Layer6_SystemToolCheck:
    ; === LAYER 5: System Tool Wrong Location ===
    call CheckSystemToolWrongLocation
    cmp eax, 1
    jne Layer7_ConsoleCheck
    add threatScore, 3
    or threatReasonFlags, REASON_WRONG_LOCATION  ; *** SET FLAG ***
    jmp Layer8_PathEnhanced
    
Layer7_ConsoleCheck:
    ; Console app outside System32
    call IsConsoleApplication
    cmp eax, 0
    je Layer8_PathEnhanced
    
    lea esi, procEntry.szExeFile
    lea edi, systemPath1
    call CompareStringsPartial
    jc Layer8_PathEnhanced
    
    lea esi, procEntry.szExeFile
    lea edi, suspiciousPath4  ; Desktop
    call FindSubstring
    cmp eax, 1
    jne CheckTempPathEnh
    add threatScore, 4
    or threatReasonFlags, REASON_SUSPICIOUS_PATH  ; *** SET FLAG ***
    jmp Layer8_PathEnhanced
    
CheckTempPathEnh:
    lea esi, procEntry.szExeFile
    lea edi, suspiciousPath1  ; Temp
    call FindSubstring
    cmp eax, 1
    jne Layer8_PathEnhanced
    add threatScore, 4
    or threatReasonFlags, REASON_SUSPICIOUS_PATH  ; *** SET FLAG ***
    
Layer8_PathEnhanced:
    ; === LAYER 6: Critical Path Analysis ===
    lea edx, procEntry.szExeFile
    call CheckCriticalPath
    cmp eax, 1
    jne Layer9_SuspiciousPath
    add threatScore, 2
    or threatReasonFlags, REASON_CRITICAL_PATH  ; *** SET FLAG ***
    jmp Layer10_OrphanEnhanced
    
Layer9_SuspiciousPath:
    lea edx, procEntry.szExeFile
    call CheckSuspiciousPath
    cmp eax, 1
    je Layer10_OrphanEnhanced
    add threatScore, 1
    or threatReasonFlags, REASON_SUSPICIOUS_PATH  ; *** SET FLAG ***
    
Layer10_OrphanEnhanced:
    ; === LAYER 7: File Extension ===
    lea edx, procEntry.szExeFile
    call CheckSuspiciousExtension
    cmp eax, 1
    jne Layer11_DLLEnhanced
    add threatScore, 1
    or threatReasonFlags, REASON_SUSPICIOUS_EXT  ; *** SET FLAG ***
    
Layer11_DLLEnhanced:
    ; === LAYER 8: DLL Injection ===
    mov ebx, procEntry.th32ProcessID
    call CheckSuspiciousDLLs
    cmp eax, 0
    je Layer12_EntropyCheckEnhanced
    add threatScore, 1
    or threatReasonFlags, REASON_DLL_INJECTION  ; *** SET FLAG ***
    
Layer12_EntropyCheckEnhanced:
    ; === LAYER 9: Entropy/Packer Detection ===
    call CheckFileEntropy
    cmp eax, 0
    je Layer13_OrphanCheck
    add threatScore, eax
    or threatReasonFlags, REASON_HIGH_ENTROPY  ; *** SET FLAG ***
    
Layer13_OrphanCheck:
    ; === LAYER 10: Orphan Process ===
    call CheckOrphanProcess
    cmp eax, 1
    jne Layer14_AutorunCheck
    add threatScore, 1
    or threatReasonFlags, REASON_ORPHAN_PROCESS  ; *** SET FLAG ***
    
Layer14_AutorunCheck:
    call CheckRegistryAutorun
    cmp eax, 1
    jne Layer15_NextCheck  ; If NOT in autorun, skip to next check
    
    ; Found in autorun
    add threatScore, 2
    or threatReasonFlags, REASON_AUTORUN_PERSIST
    ; *** ADD THIS LINE: ***
    jmp EvaluateRegularThreatEnhanced
Layer15_NextCheck:    
EvaluateRegularThreatEnhanced:
    mov eax, threatScore
    
    ; Score >= 5 = CRITICAL
    cmp eax, 5
    jge ThreatDetectedEnhanced
    
    ; Score >= 3 = SUSPICIOUS
    cmp eax, 3
    jge ThreatDetectedEnhanced
    
    jmp NotThreatEnhanced
    
ThreatDetectedEnhanced:
    mov eax, threatScore
    pop ebx
    pop edi
    pop esi
    ret
    
NotThreatEnhanced:
    xor eax, eax
    pop ebx
    pop edi
    pop esi
    ret
IsSuspiciousProcess_Enhanced ENDP
ConvertToLowercase PROC
    push eax
    push esi
    
LoopLowercase:
    lodsb
    test al, al
    jz DoneLowercase
    
    cmp al, 'A'
    jb LoopLowercase
    cmp al, 'Z'
    ja LoopLowercase
    
    add al, 32
    mov [esi-1], al
    jmp LoopLowercase
    
DoneLowercase:
    pop esi
    pop eax
    ret
ConvertToLowercase ENDP
; ===============================================================================
; IsLegitimateAutorun Procedure
; Description: Checks if process is in the autorun whitelist
; Input: Process name in procEntry.szExeFile
; Output: EAX = 1 if whitelisted, 0 if suspicious
; ===============================================================================
IsLegitimateAutorun PROC
    push esi
    push edi
    push ebx
    
    lea esi, procEntry.szExeFile
    
    ; Check all whitelist entries
    lea edi, autorunWhitelist1
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist2
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist3
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist4
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist5
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist6
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist7
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist8
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist9
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist10
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist11
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist12
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist13
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist14
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist15
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist16
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist17
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist18
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist19
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist20
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist21
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist22
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist23
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist24
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    mov esi, OFFSET procEntry.szExeFile
    lea edi, autorunWhitelist25
    call FindSubstring
    cmp eax, 1
    je LegitAutorun
    
    ; Not in whitelist - suspicious autorun
    xor eax, eax
    pop ebx
    pop edi
    pop esi
    ret
    
LegitAutorun:
    mov eax, 1  ; Legitimate autorun
    pop ebx
    pop edi
    pop esi
    ret
IsLegitimateAutorun ENDP
; ===============================================================================
; CheckRegistryAutorun Procedure
; Description: Checks if process is configured for automatic startup
; Input: Process name in procEntry.szExeFile
; Output: EAX = 1 if found in autorun, 0 if not
; ===============================================================================
CheckRegistryAutorun PROC
    push ebx
    push ecx
    push edx
    push esi
    push edi
    
    ; Check HKLM\Software\Microsoft\Windows\CurrentVersion\Run
    mov eax, HKEY_LOCAL_MACHINE
    lea edx, regRunKey
    call CheckRegistryKey
    cmp eax, 1
    je AutorunFound
    
    ; Check HKCU\Software\Microsoft\Windows\CurrentVersion\Run
    mov eax, HKEY_CURRENT_USER
    lea edx, regRunKey
    call CheckRegistryKey
    cmp eax, 1
    je AutorunFound
    
    ; Check HKLM RunOnce
    mov eax, HKEY_LOCAL_MACHINE
    lea edx, regRunOnceKey
    call CheckRegistryKey
    cmp eax, 1
    je AutorunFound
    
    ; Check HKCU RunOnce
    mov eax, HKEY_CURRENT_USER
    lea edx, regRunOnceKey
    call CheckRegistryKey
    cmp eax, 1
    je AutorunFound
    
    ; Not found in any autorun location
    xor eax, eax
    pop edi
    pop esi
    pop edx
    pop ecx
    pop ebx
    ret
    
AutorunFound:
    mov eax, 1
    pop edi
    pop esi
    pop edx
    pop ecx
    pop ebx
    ret
CheckRegistryAutorun ENDP

; ===============================================================================
; CheckRegistryKey Procedure
; Description: Opens registry key and searches for process name
; Input: EAX = Registry root (HKLM/HKCU), EDX = Registry path
; Output: EAX = 1 if found, 0 if not
; ===============================================================================
CheckRegistryKey PROC
    push ebx
    push ecx
    push edx
    push esi
    push edi
    
    mov ebx, eax  ; Save registry root
    mov esi, edx  ; Save registry path
    
    ; Open registry key
    lea edi, regKeyHandle
    INVOKE RegOpenKeyExA, ebx, esi, 0, KEY_READ, edi
    test eax, eax
    jnz KeyOpenFailed
    
    ; Enumerate all values in this key
    xor ecx, ecx  ; Value index counter
    
EnumNextValue:
    push ecx  ; Save index
    
    ; Reset buffer sizes
    mov regValueSize, 260
    mov eax, 1024
    push eax
    mov edi, esp  ; Pointer to data size
    
    mov eax, 260
    push eax
    mov esi, esp  ; Pointer to name size
    
    ; Enumerate value
    INVOKE RegEnumValueA, regKeyHandle, ecx, ADDR regValueName, esi, 0, 0, ADDR regValueData, edi
    
    add esp, 8  ; Clean up size variables
    pop ecx     ; Restore index
    
    test eax, eax
    jnz NoMoreValues
    
    ; Check if value data contains our process name
    lea esi, regValueData
    lea edi, procEntry.szExeFile
    call FindSubstringInRegistry
    cmp eax, 1
    je FoundInRegistry
    
    inc ecx
    jmp EnumNextValue
    
NoMoreValues:
    INVOKE RegCloseKey, regKeyHandle
    xor eax, eax
    pop edi
    pop esi
    pop edx
    pop ecx
    pop ebx
    ret
    
FoundInRegistry:
    ; Check if this is a legitimate autorun program
    push ecx
    call IsLegitimateAutorun
    pop ecx
    
    cmp eax, 1
    je NoMoreValues  ; If whitelisted, return 0 (not suspicious)
    
    ; Not whitelisted - this IS suspicious
    INVOKE RegCloseKey, regKeyHandle
    mov eax, 1
    pop edi
    pop esi
    pop edx
    pop ecx
    pop ebx
    ret
    
KeyOpenFailed:
    xor eax, eax
    pop edi
    pop esi
    pop edx
    pop ecx
    pop ebx
    ret
CheckRegistryKey ENDP

ClearProcessedThreats PROC
    push eax
    push ecx
    
    ; Optional: Display message
    ; mov edx, OFFSET clearProcessedMsg
    ; call WriteString
    
    ; Clear the processed threats array
    mov processedCount, 0
    
    ; Zero out the array (optional but cleaner)
    lea edi, processedThreats
    mov ecx, 100
    xor eax, eax
    rep stosd
    
    pop ecx
    pop eax
    ret
ClearProcessedThreats ENDP

; ===============================================================================
; FindSubstringInRegistry Procedure
; Description: Case-insensitive search for process name in registry value
; Input: ESI = Registry value data, EDI = Process name to find
; Output: EAX = 1 if found, 0 if not
; ===============================================================================
FindSubstringInRegistry PROC
    push ebx
    push ecx
    push edx
    push esi
    push edi
    
OuterLoopReg:
    mov al, BYTE PTR [esi]
    cmp al, 0
    je NotFoundReg
    
    ; Try to match from this position
    push esi
    push edi
    
InnerLoopReg:
    mov al, BYTE PTR [esi]
    mov dl, BYTE PTR [edi]
    
    ; Convert to lowercase
    cmp al, 'A'
    jb SkipLower1Reg
    cmp al, 'Z'
    ja SkipLower1Reg
    add al, 32
SkipLower1Reg:
    
    cmp dl, 'A'
    jb SkipLower2Reg
    cmp dl, 'Z'
    ja SkipLower2Reg
    add dl, 32
SkipLower2Reg:
    
    cmp dl, 0
    je FoundReg
    
    cmp al, dl
    jne NoMatchReg
    
    inc esi
    inc edi
    jmp InnerLoopReg
    
NoMatchReg:
    pop edi
    pop esi
    inc esi
    jmp OuterLoopReg
    
FoundReg:
    pop edi
    pop esi
    mov eax, 1
    pop edi
    pop esi
    pop edx
    pop ecx
    pop ebx
    ret
    
NotFoundReg:
    xor eax, eax
    pop edi
    pop esi
    pop edx
    pop ecx
    pop ebx
    ret
FindSubstringInRegistry ENDP

; ===============================================================================
; DisplayThreatScoringBreakdown Procedure
; Description: Shows detailed threat analysis with all detection reasons
; ===============================================================================
DisplayThreatScoringBreakdown PROC
    push eax
    push ebx
    push edx
    
    ; Display scoring header
    mov al, COLOR_CYAN
    call SetConsoleColor
    mov edx, OFFSET scoringHeader
    call WriteString
    
    ; Display base threat score
    mov al, COLOR_WHITE
    call SetConsoleColor
    mov edx, OFFSET baseScoreMsg
    call WriteString
    mov al, COLOR_RED
    call SetConsoleColor
    mov eax, threatScore
    call WriteDec
    call Crlf
    
    ; Count number of detection layers triggered
    call CountSetBits  ; Returns count in EAX
    mov ebx, eax
    
    mov al, COLOR_WHITE
    call SetConsoleColor
    mov edx, OFFSET detectionCountMsg
    call WriteString
    mov al, COLOR_YELLOW
    call SetConsoleColor
    mov eax, ebx
    call WriteDec
    call Crlf
    
    ; Display severity level
    mov al, COLOR_WHITE
    call SetConsoleColor
    mov edx, OFFSET severityMsg
    call WriteString
    
    mov eax, threatScore
    cmp eax, 5
    jge DisplayCritical
    cmp eax, 3
    jge DisplayHigh
    cmp eax, 2
    jge DisplayMedium
    
DisplayLowSev:
    mov al, COLOR_GREEN
    call SetConsoleColor
    mov edx, OFFSET severityLow
    jmp DisplaySevDone
    
DisplayMedium:
    mov al, COLOR_YELLOW
    call SetConsoleColor
    mov edx, OFFSET severityMedium
    jmp DisplaySevDone
    
DisplayHigh:
    mov al, COLOR_MAGENTA
    call SetConsoleColor
    mov edx, OFFSET severityHigh
    jmp DisplaySevDone
    
DisplayCritical:
    mov al, COLOR_RED
    call SetConsoleColor
    mov edx, OFFSET severityCritical
    
DisplaySevDone:
    call WriteString
    call Crlf
    
    ; Display detection reasons
    mov al, COLOR_YELLOW
    call SetConsoleColor
    mov edx, OFFSET detectionReasonHeader
    call WriteString
    
    mov al, COLOR_RED
    call SetConsoleColor
    
    ; Check each bit flag and display corresponding message
    mov eax, threatReasonFlags
    
    test eax, REASON_PPID_HIGH
    jz SkipReason01
    mov edx, OFFSET reasonMsg01
    call WriteString
SkipReason01:
    
    mov eax, threatReasonFlags
    test eax, REASON_WRONG_PARENT
    jz SkipReason02
    mov edx, OFFSET reasonMsg02
    call WriteString
SkipReason02:
    
    mov eax, threatReasonFlags
    test eax, REASON_SUSPICIOUS_PATH
    jz SkipReason03
    mov edx, OFFSET reasonMsg03
    call WriteString
SkipReason03:
    
    mov eax, threatReasonFlags
    test eax, REASON_CRITICAL_PATH
    jz SkipReason04
    mov edx, OFFSET reasonMsg04
    call WriteString
SkipReason04:
    
    mov eax, threatReasonFlags
    test eax, REASON_OFFICE_SPAWN
    jz SkipReason05
    mov edx, OFFSET reasonMsg05
    call WriteString
SkipReason05:
    
    mov eax, threatReasonFlags
    test eax, REASON_DLL_INJECTION
    jz SkipReason06
    mov edx, OFFSET reasonMsg06
    call WriteString
SkipReason06:
    
    mov eax, threatReasonFlags
    test eax, REASON_ORPHAN_PROCESS
    jz SkipReason07
    mov edx, OFFSET reasonMsg07
    call WriteString
SkipReason07:
    
    mov eax, threatReasonFlags
    test eax, REASON_WRONG_LOCATION
    jz SkipReason08
    mov edx, OFFSET reasonMsg08
    call WriteString
SkipReason08:
    
    mov eax, threatReasonFlags
    test eax, REASON_SUSPICIOUS_EXT
    jz SkipReason09
    mov edx, OFFSET reasonMsg09
    call WriteString
SkipReason09:
    
    mov eax, threatReasonFlags
    test eax, REASON_MALWARE_STRING
    jz SkipReason10
    mov edx, OFFSET reasonMsg10
    call WriteString
SkipReason10:
    
    mov eax, threatReasonFlags
    test eax, REASON_PID_ANOMALY
    jz SkipReason11
    mov edx, OFFSET reasonMsg11
    call WriteString
SkipReason11:
    
    mov eax, threatReasonFlags
    test eax, REASON_AUTORUN_PERSIST
    jz SkipReason12
    mov edx, OFFSET reasonMsg12
    call WriteString
SkipReason12:
    
    mov eax, threatReasonFlags
    test eax, REASON_CMD_PATTERN
    jz SkipReason13
    mov edx, OFFSET reasonMsg13
    call WriteString
SkipReason13:
    
    mov eax, threatReasonFlags
    test eax, REASON_SIGNATURE_MATCH
    jz SkipReason14
    mov edx, OFFSET reasonMsg14
    call WriteString
SkipReason14:
    
    mov eax, threatReasonFlags
    test eax, REASON_HIGH_ENTROPY
    jz SkipReason15
    mov edx, OFFSET reasonMsg15
    call WriteString
SkipReason15:
    
    call Crlf
    pop edx
    pop ebx
    pop eax
    ret
DisplayThreatScoringBreakdown ENDP

; ===============================================================================
; CountSetBits Procedure
; Description: Counts number of 1 bits in threatReasonFlags
; Output: EAX = Number of bits set
; ===============================================================================
CountSetBits PROC
    push ebx
    push ecx
    
    mov eax, threatReasonFlags
    xor ebx, ebx  ; Counter
    mov ecx, 32   ; 32 bits to check
    
CountLoop:
    test eax, 1
    jz SkipBit
    inc ebx
SkipBit:
    shr eax, 1
    loop CountLoop
    
    mov eax, ebx
    pop ecx
    pop ebx
    ret
CountSetBits ENDP
; ===============================================================================
; NEW: ValidateSystemProcessPPID - Context-aware PPID validation
; Output: EAX = 0 (valid), 1 (suspicious)
; ===============================================================================
ValidateSystemProcessPPID PROC
    push esi
    push edi
    push ebx
    
    mov ebx, procEntry.th32ParentProcessID
    
    ; === Special Cases for Boot Processes ===
    
    ; Check if it's smss.exe (should have PPID = 4 for System)
    lea esi, procEntry.szExeFile
    lea edi, targetProcess5  ; smss.exe
    call CompareStrings
    jnc CheckSvchost
    
    ; smss.exe MUST have PPID = 4 (System)
    cmp ebx, 4
    je ValidPPID
    jmp InvalidPPID  ; smss with PPID != 4 is MALWARE
    
CheckSvchost:
    ; Check if it's svchost.exe
    lea esi, procEntry.szExeFile
    lea edi, targetProcess1  ; svchost.exe
    call CompareStrings
    jnc CheckCsrss
    
    ; svchost.exe MUST have PPID = services.exe (PID usually 400-900)
    cmp ebx, 100
    jb InvalidPPID  ; PPID < 100 is impossible for svchost
    cmp ebx, 2000
    ja InvalidPPID  ; PPID > 2000 means not launched by services.exe
    
    ; Verify parent is actually services.exe
    push ebx
    call FindParentProcessInternal
    cmp eax, 0
    je ParentCheckFailed
    
    lea esi, parentEntry.szExeFile
    lea edi, targetProcess7  ; "services.exe"
    call CompareStrings
    jc ValidPPID
    jmp InvalidPPID  ; Parent exists but isn't services.exe
    
ParentCheckFailed:
    jmp InvalidPPID  ; Can't find parent = suspicious
    
CheckCsrss:
    ; Check if it's csrss.exe
    lea esi, procEntry.szExeFile
    lea edi, targetProcess3  ; csrss.exe
    call CompareStrings
    jnc CheckLsass
    
    ; csrss.exe can have PPID from smss.exe OR session manager
    cmp ebx, 50
    jb InvalidPPID  ; Too low
    cmp ebx, 20000
    ja InvalidPPID  ; Too high (session csrss can have higher PPID)
    
    ; Verify parent is smss.exe or another csrss.exe (session)
    push ebx
    call FindParentProcessInternal
    cmp eax, 0
    je ValidPPID  ; Parent exited (normal for session init)
    
    lea esi, parentEntry.szExeFile
    lea edi, targetProcess5  ; "smss.exe"
    call CompareStrings
    jc ValidPPID
    
    lea esi, parentEntry.szExeFile
    lea edi, targetProcess3  ; "csrss.exe" (session parent)
    call CompareStrings
    jc ValidPPID
    jmp InvalidPPID
    
CheckLsass:
    ; Check if it's lsass.exe
    lea esi, procEntry.szExeFile
    lea edi, targetProcess2  ; lsass.exe
    call CompareStrings
    jnc CheckWininit
    
    ; lsass.exe MUST have PPID = wininit.exe (PID usually 600-900)
    cmp ebx, 100
    jb InvalidPPID
    cmp ebx, 2000
    ja InvalidPPID
    
    ; Verify parent is wininit.exe
    push ebx
    call FindParentProcessInternal
    cmp eax, 0
    je InvalidPPID  ; lsass parent must exist
    
    lea esi, parentEntry.szExeFile
    lea edi, targetProcess6  ; "wininit.exe"
    call CompareStrings
    jc ValidPPID
    jmp InvalidPPID
    
CheckWininit:
    ; Check if it's wininit.exe
    lea esi, procEntry.szExeFile
    lea edi, targetProcess6  ; wininit.exe
    call CompareStrings
    jnc CheckServices
    
    ; wininit.exe should have low PID and PPID
    cmp ebx, 1000
    ja InvalidPPID
    jmp ValidPPID
    
CheckServices:
    ; Check if it's services.exe
    lea esi, procEntry.szExeFile
    lea edi, targetProcess7  ; services.exe
    call CompareStrings
    jnc CheckWinlogon
    
    ; services.exe MUST have PPID = wininit.exe
    cmp ebx, 100
    jb InvalidPPID
    cmp ebx, 2000
    ja InvalidPPID
    
    push ebx
    call FindParentProcessInternal
    cmp eax, 0
    je InvalidPPID
    
    lea esi, parentEntry.szExeFile
    lea edi, targetProcess6  ; "wininit.exe"
    call CompareStrings
    jc ValidPPID
    jmp InvalidPPID
    
CheckWinlogon:
    ; For all other system processes, accept reasonable PPID range
    jmp ValidPPID
    
ValidPPID:
    xor eax, eax
    pop ebx
    pop edi
    pop esi
    ret
    
InvalidPPID:
    mov eax, 1
    pop ebx
    pop edi
    pop esi
    ret
ValidateSystemProcessPPID ENDP

; ===============================================================================
; NEW: DetectPIDAnomalies - Detects boot processes with abnormally high PIDs
; Output: EAX = 1 if anomaly detected, 0 if normal
; ===============================================================================
DetectPIDAnomalies PROC
    push esi
    push edi
    push ebx
    
    mov ebx, procEntry.th32ProcessID
    
    ; Check if it's a critical boot process
    lea esi, procEntry.szExeFile
    
    ; System/smss/csrss should have PID < 1000
    lea edi, criticalBootProcess1  ; "System"
    call CompareStrings
    jc CheckSystemPID
    
    lea edi, criticalBootProcess2  ; "smss.exe"
    call CompareStrings
    jc CheckSystemPID
    
    lea edi, criticalBootProcess3  ; "csrss.exe"
    call CompareStrings
    jc CheckBootCSRSS  ; csrss can exist in sessions with higher PID
    
    ; services.exe/lsass.exe should have PID < 1500
    lea edi, criticalBootProcess4  ; "wininit.exe"
    call CompareStrings
    jc CheckServicesPID
    
    lea edi, criticalBootProcess5  ; "services.exe"
    call CompareStrings
    jc CheckServicesPID
    
    lea edi, criticalBootProcess6  ; "lsass.exe"
    call CompareStrings
    jc CheckServicesPID
    
    ; Not a boot process, PID doesn't matter
    jmp NormalPID
    
CheckSystemPID:
    ; System/smss should have very low PID
    cmp ebx, SYSTEM_PID_MAX
    ja AnomalyDetected
    jmp NormalPID
    
CheckBootCSRSS:
    ; Boot csrss should have low PID, but session csrss can be higher
    ; Check PPID to determine if it's boot or session
    mov eax, procEntry.th32ParentProcessID
    cmp eax, 1000
    jb CheckSystemPID  ; Low PPID = boot csrss, must have low PID
    jmp NormalPID  ; High PPID = session csrss, PID can be higher
    
CheckServicesPID:
    cmp ebx, SERVICES_PID_MAX
    ja AnomalyDetected
    jmp NormalPID
    
AnomalyDetected:
    mov eax, 1
    pop ebx
    pop edi
    pop esi
    ret
    
NormalPID:
    xor eax, eax
    pop ebx
    pop edi
    pop esi
    ret
DetectPIDAnomalies ENDP

; ===============================================================================
; NEW: CheckOrphanProcess - Detects processes whose parent mysteriously vanished
; Output: EAX = 1 if orphan (suspicious), 0 if normal
; ===============================================================================
; UPDATED: CheckOrphanProcess - Now checks whitelist
; ===============================================================================
CheckOrphanProcess PROC
    push ebx
    push edx
    push esi
    push edi
    
    ; Get PPID
    mov ebx, procEntry.th32ParentProcessID
    
    ; Low PPID processes can have exited parents (boot processes)
    cmp ebx, 1000
    jb NotOrphan
    
    ; Try to find parent
    push ebx
    call FindParentProcessInternal
    cmp eax, 0
    je CheckOrphanWhitelist  ; Parent not found - check if it's whitelisted
    
    ; Parent found = not orphan
    jmp NotOrphan
    
CheckOrphanWhitelist:
    ; Parent not found - check if this process is in orphan whitelist
    lea esi, procEntry.szExeFile
    
    ; Check Intel Graphics processes
    lea edi, orphanWhitelist1  ; igfxEM.exe
    call CompareStrings
    jc OrphanException
    
    lea edi, orphanWhitelist2  ; igfxHK.exe
    call CompareStrings
    jc OrphanException
    
    lea edi, orphanWhitelist3  ; IAStorIcon.exe
    call CompareStrings
    jc OrphanException
    
    ; Check VMware processes
    lea edi, orphanWhitelist4  ; vmware-tray.exe
    call CompareStrings
    jc OrphanException
    
    lea edi, orphanWhitelist5  ; vmware-user.exe
    call CompareStrings
    jc OrphanException
    
    ; Check OneDrive
    lea edi, orphanWhitelist6  ; OneDrive.Sync.Service.exe
    call CompareStrings
    jc OrphanException
    
    ; Check Visual Studio processes
    lea edi, orphanWhitelist7  ; PerfWatson2.exe
    call CompareStrings
    jc OrphanException
    
    lea edi, orphanWhitelist8  ; mspdbsrv.exe
    call CompareStrings
    jc OrphanException
    
    lea edi, orphanWhitelist9  ; vctip.exe
    call CompareStrings
    jc OrphanException
    
    lea edi, orphanWhitelist10  ; ServiceHub.Host.CLR.x86.exe
    call CompareStrings
    jc OrphanException
    
    lea edi, orphanWhitelist11  ; MSBuild.exe
    call CompareStrings
    jc OrphanException
    
    ; Check common Windows processes
    lea edi, orphanWhitelist12  ; conhost.exe
    call CompareStrings
    jc OrphanException
    
    lea edi, orphanWhitelist13  ; dllhost.exe
    call CompareStrings
    jc OrphanException
    
    lea edi, orphanWhitelist14  ; RuntimeBroker.exe
    call CompareStrings
    jc OrphanException
    
    lea edi, orphanWhitelist15  ; audiodg.exe
    call CompareStrings
    jc OrphanException
    
    ; Also check general browser/application whitelists
    lea edi, whitelistExplorer
    call CompareStrings
    jc OrphanException
    
    lea edi, whitelistEdge
    call CompareStrings
    jc OrphanException
    
    lea edi, whitelistChrome
    call CompareStrings
    jc OrphanException
    
    lea edi, whitelistFirefox
    call CompareStrings
    jc OrphanException
    
    ; Not in whitelist - this orphan IS suspicious
    jmp IsOrphan
    
OrphanException:
    ; This is a legitimate orphaned process
    pop edi
    pop esi
    xor eax, eax
    pop edx
    pop ebx
    ret
    
NotOrphan:
    xor eax, eax
    pop edi
    pop esi
    pop edx
    pop ebx
    ret
    
IsOrphan:
    ; Suspicious orphan - flag it
    mov eax, 1
    pop edi
    pop esi
    pop edx
    pop ebx
    ret
CheckOrphanProcess ENDP

; -------------------------------------------------------------------------------
; CheckSuspiciousProcessName - Detect suspicious process names
; Output: EAX = 1 if suspicious name, 0 if normal
; -------------------------------------------------------------------------------
CheckSuspiciousProcessName PROC
    push esi
    push edi
    
    lea esi, procEntry.szExeFile
    
    ; Check all suspicious names
    lea edi, suspiciousName3  ; wscript.exe
    call CompareStrings
    jc SuspiciousNameFound
    
    lea edi, suspiciousName4  ; cscript.exe
    call CompareStrings
    jc SuspiciousNameFound
    
    lea edi, suspiciousName7  ; mshta.exe
    call CompareStrings
    jc SuspiciousNameFound
    
    ; Not suspicious
    xor eax, eax
    pop edi
    pop esi
    ret
    
SuspiciousNameFound:
    mov eax, 1
    pop edi
    pop esi
    ret
CheckSuspiciousProcessName ENDP

; -------------------------------------------------------------------------------
; CheckCriticalPath - Detect highly suspicious paths
; Input: EDX = process path
; Output: EAX = 1 if critical path, 0 if not
; -------------------------------------------------------------------------------
CheckCriticalPath PROC
    push esi
    push edi
    
    mov esi, edx
    
    ; Check AppData\Roaming
    lea edi, criticalPath1
    call FindSubstring
    cmp eax, 1
    je CriticalPathFound
    
    ; Check Windows\Fonts
    mov esi, edx
    lea edi, criticalPath2
    call FindSubstring
    cmp eax, 1
    je CriticalPathFound
    
    ; Check Windows\Help
    mov esi, edx
    lea edi, criticalPath3
    call FindSubstring
    cmp eax, 1
    je CriticalPathFound
    
    ; Check Recycle Bin
    mov esi, edx
    lea edi, criticalPath4
    call FindSubstring
    cmp eax, 1
    je CriticalPathFound
    
    mov esi, edx
    lea edi, criticalPath5
    call FindSubstring
    cmp eax, 1
    je CriticalPathFound
    
    ; Check ProgramData (not Microsoft)
    mov esi, edx
    lea edi, criticalPath6
    call FindSubstring
    cmp eax, 1
    jne NotCritical
    
    ; If in ProgramData, check if it's Microsoft subfolder
    mov esi, edx
    lea edi, legitimatePath4  ; "C:\ProgramData\Microsoft\"
    call FindSubstring
    cmp eax, 1
    je NotCritical  ; Microsoft subfolder = safe
    
    ; ProgramData but not Microsoft = critical
    jmp CriticalPathFound
    
NotCritical:
    xor eax, eax
    pop edi
    pop esi
    ret
    
CriticalPathFound:
    mov eax, 1
    pop edi
    pop esi
    ret
CheckCriticalPath ENDP

; -------------------------------------------------------------------------------
; CheckSuspiciousExtension - Detect suspicious file extensions
; Input: EDX = process path
; Output: EAX = 1 if suspicious, 0 if normal
; -------------------------------------------------------------------------------
CheckSuspiciousExtension PROC
    push esi
    push edi
    push ebx
    
    mov esi, edx
    
    ; Find end of string
FindEnd:
    lodsb
    test al, al
    jnz FindEnd
    
    ; Go back 4 characters for extension
    sub esi, 5
    
    ; Check each suspicious extension
    lea edi, suspiciousExtension1  ; .tmp
    call CompareStrings
    jc SuspiciousExtFound
    
    mov esi, edx
    call FindEndAgain
    lea edi, suspiciousExtension2  ; .scr
    call CompareStrings
    jc SuspiciousExtFound
    
    mov esi, edx
    call FindEndAgain
    lea edi, suspiciousExtension3  ; .bat
    call CompareStrings
    jc SuspiciousExtFound
    
    mov esi, edx
    call FindEndAgain
    lea edi, suspiciousExtension4  ; .vbs
    call CompareStrings
    jc SuspiciousExtFound
    
    mov esi, edx
    call FindEndAgain
    lea edi, suspiciousExtension5  ; .js
    call CompareStrings
    jc SuspiciousExtFound
    
    mov esi, edx
    call FindEndAgain
    lea edi, suspiciousExtension6  ; .hta
    call CompareStrings
    jc SuspiciousExtFound
    
    xor eax, eax
    pop ebx
    pop edi
    pop esi
    ret
    
SuspiciousExtFound:
    mov eax, 1
    pop ebx
    pop edi
    pop esi
    ret
    
FindEndAgain:
    lodsb
    test al, al
    jnz FindEndAgain
    sub esi, 5
    ret
CheckSuspiciousExtension ENDP

; -------------------------------------------------------------------------------
; CheckSystemToolWrongLocation - Detect system tools from wrong paths
; Output: EAX = 1 if wrong location, 0 if correct
; -------------------------------------------------------------------------------
CheckSystemToolWrongLocation PROC
    push esi
    push edi
    
    lea esi, procEntry.szExeFile
    
    ; Check if it's cmd.exe
    lea edi, suspiciousName1
    call FindSubstring  ; Check if "cmd.exe" is in name
    cmp eax, 0
    je CheckPowerShell
    
    ; It's cmd.exe, check if from System32
    lea esi, procEntry.szExeFile
    lea edi, systemToolPath1  ; C:\Windows\System32\cmd.exe
    call CompareStrings
    jc CorrectLocation
    
    lea esi, procEntry.szExeFile
    lea edi, systemToolPath3  ; C:\Windows\SysWOW64\cmd.exe
    call CompareStrings
    jc CorrectLocation
    
    ; cmd.exe from wrong location!
    jmp WrongLocation
    
CheckPowerShell:
    ; Check if it's powershell.exe
    lea esi, procEntry.szExeFile
    lea edi, suspiciousName2
    call FindSubstring
    cmp eax, 0
    je CorrectLocation
    
    ; It's powershell, check path
    lea esi, procEntry.szExeFile
    lea edi, systemToolPath2  ; C:\Windows\System32\WindowsPowerShell\
    call CompareStringsPartial
    jc CorrectLocation
    
    ; PowerShell from wrong location!
    jmp WrongLocation
    
CorrectLocation:
    xor eax, eax
    pop edi
    pop esi
    ret
    
WrongLocation:
    mov eax, 1
    pop edi
    pop esi
    ret
CheckSystemToolWrongLocation ENDP
;-------------------------------------------------------------------------------
; *** NEW: CheckProcessName Procedure ***
; Description: Checks if process name matches any monitored process
; Output: EAX = 1 if monitored, 0 if not
; -------------------------------------------------------------------------------
CheckProcessName PROC
push esi
push edi
; Check all 8 target processes
lea esi, procEntry.szExeFile
lea edi, targetProcess1
call CompareStrings
jc IsMonitored
lea edi, targetProcess2
call CompareStrings
jc IsMonitored
lea edi, targetProcess3
call CompareStrings
jc IsMonitored
lea edi, targetProcess4
call CompareStrings
jc IsMonitored
lea edi, targetProcess5
call CompareStrings
jc IsMonitored
lea edi, targetProcess6
call CompareStrings
jc IsMonitored
lea edi, targetProcess7
call CompareStrings
jc IsMonitored
lea edi, targetProcess8
call CompareStrings
jc IsMonitored
; Not monitored
mov eax, 0
pop edi
pop esi
ret

IsMonitored:
mov eax, 1
pop edi
pop esi
ret
CheckProcessName ENDP
; -------------------------------------------------------------------------------
; *** NEW: CheckParentProcessName Procedure ***
; Description: Verifies parent process has expected name
; Output: EAX = 1 if correct parent, 0 if wrong
; -------------------------------------------------------------------------------
CheckParentProcessName PROC
push esi
push edi
push ebx
; Find parent process
push procEntry.th32ParentProcessID
call FindParentProcessInternal
cmp eax, 0
je ParentNotFoundCheck
; Compare parent name with expected parents
lea esi, parentEntry.szExeFile
lea edi, expectedParent1
call CompareStrings
jc CorrectParent
lea edi, expectedParent2
call CompareStrings
jc CorrectParent
lea edi, expectedParent3
call CompareStrings
jc CorrectParent
lea edi, expectedParent4
call CompareStrings
jc CorrectParent
; *** ADD THIS ***
lea edi, expectedParent5
call CompareStrings
jc CorrectParent
; Wrong parent
mov eax, 0
pop ebx
pop edi
pop esi
ret

CorrectParent:
mov eax, 1
pop ebx
pop edi
pop esi
ret
ParentNotFoundCheck:
mov eax, 0
pop ebx
pop edi
pop esi
ret
CheckParentProcessName ENDP
; -------------------------------------------------------------------------------
; FindParentProcessInternal Procedure (returns without displaying)
; -------------------------------------------------------------------------------
FindParentProcessInternal PROC
push ebx
push edx
mov ebx, DWORD PTR [esp + 12] ; Get parent PID from stack
mov parentEntry.dwSize, SIZEOF PROCESSENTRY32
INVOKE CreateToolhelp32Snapshot, TH32CS_SNAPPROCESS, 0
mov hParentSnapshot, eax
cmp eax, INVALID_HANDLE_VALUE
je ParentNotFoundInt
INVOKE Process32First, hParentSnapshot, ADDR parentEntry
test eax, eax
jz ParentNotFoundInt
SearchParentInt:
mov eax, parentEntry.th32ProcessID
cmp eax, ebx
je FoundParentInt
INVOKE Process32Next, hParentSnapshot, ADDR parentEntry
test eax, eax
jnz SearchParentInt
ParentNotFoundInt:
INVOKE CloseHandle, hParentSnapshot
mov eax, 0
pop edx
pop ebx
ret 4
FoundParentInt:
INVOKE CloseHandle, hParentSnapshot
mov eax, 1

pop edx
pop ebx
ret 4
FindParentProcessInternal ENDP
; -------------------------------------------------------------------------------
; FindParentProcess Procedure (displays parent info)
; -------------------------------------------------------------------------------
FindParentProcess PROC
push eax
push ebx
push edx
push ebx
mov parentEntry.dwSize, SIZEOF PROCESSENTRY32
INVOKE CreateToolhelp32Snapshot, TH32CS_SNAPPROCESS, 0
mov hParentSnapshot, eax
cmp eax, INVALID_HANDLE_VALUE
je ParentNotFoundlabel
INVOKE Process32First, hParentSnapshot, ADDR parentEntry
test eax, eax
jz ParentNotFoundInList
pop ebx
push ebx
SearchParentLoop:
mov eax, parentEntry.th32ProcessID
cmp eax, ebx
je FoundParent
INVOKE Process32Next, hParentSnapshot, ADDR parentEntry
test eax, eax
jnz SearchParentLoop
ParentNotFoundInList:
mov eax, hParentSnapshot
cmp eax, 0
je DisplayNotFoundMsg
INVOKE CloseHandle, hParentSnapshot
DisplayNotFoundMsg:
pop ebx
mov al, COLOR_RED
call SetConsoleColor
mov edx, OFFSET parentNotFound
call WriteString
jmp ParentProcDone
FoundParent:
INVOKE CloseHandle, hParentSnapshot

pop ebx
mov al, COLOR_YELLOW
call SetConsoleColor
lea edx, parentEntry.szExeFile
call WriteString
call Crlf
ParentProcDone:
pop edx
pop ebx
pop eax
ret
ParentNotFoundlabel:
pop ebx
jmp ParentProcDone
FindParentProcess ENDP
; ===============================================================================
; DisplayDetailedThreatInfo Procedure
; Description: Shows threat alert, scoring breakdown, and process details
; ===============================================================================
DisplayDetailedThreatInfo PROC
    push eax
    push ebx
    push edx
    
    call Crlf
    
    ; 1. Display The Threat Alert Header
    mov al, COLOR_RED
    call SetConsoleColor
    mov edx, OFFSET threatPrompt
    call WriteString
    
    ; 2. *** NEW: Display Threat Scoring Breakdown ***
    ; This replaces the old manual PPID check with the detailed scoring system
    call DisplayThreatScoringBreakdown
    
    ; 3. Display Process Details Header
    mov al, COLOR_YELLOW
    call SetConsoleColor
    mov edx, OFFSET threatDetails
    call WriteString
    
    ; 4. Display Process Name
    mov al, COLOR_WHITE
    call SetConsoleColor
    mov edx, OFFSET detailProcessName
    call WriteString
    
    mov al, COLOR_CYAN
    call SetConsoleColor
    lea edx, procEntry.szExeFile
    call WriteString
    call Crlf
    
    ; 5. Display PID
    mov al, COLOR_WHITE
    call SetConsoleColor
    mov edx, OFFSET detailProcessPID
    call WriteString
    
    mov al, COLOR_CYAN
    call SetConsoleColor
    mov eax, procEntry.th32ProcessID
    call WriteDec
    call Crlf
    
    ; 6. Display PPID
    mov al, COLOR_WHITE
    call SetConsoleColor
    mov edx, OFFSET detailParentPID
    call WriteString
    
    mov al, COLOR_RED
    call SetConsoleColor
    mov eax, procEntry.th32ParentProcessID
    call WriteDec
    call Crlf
    
    ; 7. Display Parent Process Name
    mov al, COLOR_WHITE
    call SetConsoleColor
    mov edx, OFFSET parentNameMsg
    call WriteString
    
    ; Use existing logic to find and print the parent name
    mov ebx, procEntry.th32ParentProcessID
    call FindParentProcess
    
    call Crlf
    
    pop edx
    pop ebx
    pop eax
    ret
DisplayDetailedThreatInfo ENDP
    ; -------------------------------------------------------------------------------
; GetUserAction Procedure
; -------------------------------------------------------------------------------
; -------------------------------------------------------------------------------
; GetUserAction Procedure
; -------------------------------------------------------------------------------
GetUserAction PROC
push edx
; Display detailed threat information
call DisplayDetailedThreatInfo
; Display action prompt
mov al, COLOR_WHITE
call SetConsoleColor
mov edx, OFFSET actionPrompt
call WriteString
; Read user input
call ReadChar
; Echo the character
call WriteChar
call Crlf
; Convert lowercase to uppercase
cmp al, 'a'
jb CheckChoice
cmp al, 'z'
ja CheckChoice
sub al, 32 ; Convert to uppercase
CheckChoice:
; Validate input

cmp al, 'K'
je ValidChoice
cmp al, 'A'
je ValidChoice
cmp al, 'S'
je ValidChoice
; Invalid input - default to Skip (safer than Allow)
mov al, COLOR_RED
call SetConsoleColor
mov edx, OFFSET invalidChoice
call WriteString
mov userChoice, 'S' ; Default to Skip
jmp ActionDone
ValidChoice:
mov userChoice, al
ActionDone:
pop edx
ret
GetUserAction ENDP
; -------------------------------------------------------------------------------
; TerminateThreat Procedure
; Description: Attempts to kill the malicious process
; -------------------------------------------------------------------------------
TerminateThreat PROC
push eax
push edx
mov al, COLOR_RED
call SetConsoleColor
mov edx, OFFSET killingMsg
call WriteString
; Open Process with Terminate rights
INVOKE OpenProcess, PROCESS_TERMINATE, FALSE, procEntry.th32ProcessID
cmp eax, 0
je KillError
mov hProcess, eax
; Terminate
INVOKE TerminateProcess, hProcess, 0
cmp eax, 0
je KillErrorClose
; Success
mov al, COLOR_GREEN
call SetConsoleColor
mov edx, OFFSET logSuccess
call WriteString
inc killCount

INVOKE CloseHandle, hProcess
jmp KillDone
KillErrorClose:
INVOKE CloseHandle, hProcess
KillError:
mov al, COLOR_RED
call SetConsoleColor
mov edx, OFFSET logFailed
call WriteString
KillDone:
pop edx
pop eax
ret
TerminateThreat ENDP
; -------------------------------------------------------------------------------
; CheckIfAlreadyProcessed - Check if threat was already handled
; Input: EAX = Process ID
; Output: EAX = 1 if already processed, 0 if new
; -------------------------------------------------------------------------------
CheckIfAlreadyProcessed PROC
    push ebx
    push ecx
    push esi
    
    mov ebx, eax  ; Save PID to check
    xor ecx, ecx  ; Counter
    lea esi, processedThreats
    
CheckLoop:
    cmp ecx, processedCount
    jge NotProcessed
    
    mov eax, [esi + ecx*4]
    cmp eax, ebx
    je AlreadyProcessed
    
    inc ecx
    jmp CheckLoop
    
AlreadyProcessed:
    mov eax, 1
    pop esi
    pop ecx
    pop ebx
    ret
    
NotProcessed:
    xor eax, eax
    pop esi
    pop ecx
    pop ebx
    ret
CheckIfAlreadyProcessed ENDP
; -------------------------------------------------------------------------------
; ScanProcesses Procedure
; Description: Main loop to iterate through snapshot and apply detection layers
; -------------------------------------------------------------------------------
; -------------------------------------------------------------------------------
; *** COMPLETELY FIXED: ScanProcesses Procedure ***
; -------------------------------------------------------------------------------
ScanProcesses PROC
    ; Save all registers at start
    push ebx
    push ecx
    push edx
    push esi
    push edi
    
    ; === CRITICAL: Reset counters for each scan ===
    mov processCount, 0
    mov threatCount, 0
    ; NOTE: Don't reset killCount - it's cumulative across scans
    mov threatListCount, 0
    
    ; Take System Snapshot
    INVOKE CreateToolhelp32Snapshot, TH32CS_SNAPPROCESS, 0
    mov hSnapshot, eax
    cmp eax, INVALID_HANDLE_VALUE
    je ScanError
    
    mov procEntry.dwSize, SIZEOF PROCESSENTRY32
    
    ; Get First Process
    INVOKE Process32First, hSnapshot, ADDR procEntry
    test eax, eax
    jz ScanComplete
    
    ; Print Table Header
    mov al, COLOR_WHITE
    call SetConsoleColor
    mov edx, OFFSET headerMsg
    call WriteString
    
ScanLoop:
    inc processCount
    
    ; Check for quit key during scan
    call CheckForQuit
    cmp quitFlag, 1
    je ScanComplete
    
    ; === PRINT PID ===
    mov al, COLOR_WHITE
    call SetConsoleColor
    mov eax, procEntry.th32ProcessID
    call WriteDec
    
    ; PID spacing calculation
    mov ebx, eax
    xor ecx, ecx
CountPIDDigits:
    inc ecx
    xor edx, edx
    mov eax, ebx
    mov ebx, 10
    div ebx
    mov ebx, eax
    test ebx, ebx
    jnz CountPIDDigits
    
    mov edx, 6
    sub edx, ecx
PrintPIDSpaces:
    cmp edx, 0
    jle DonePIDSpaces
    mov al, ' '
    call WriteChar
    dec edx
    jmp PrintPIDSpaces
DonePIDSpaces:
    
    mov edx, OFFSET tabChar
    call WriteString
    
    ; === PRINT PPID ===
    mov eax, procEntry.th32ParentProcessID
    call WriteDec
    
    ; PPID spacing
    mov ebx, eax
    xor ecx, ecx
CountPPIDDigits:
    inc ecx
    xor edx, edx
    mov eax, ebx
    mov ebx, 10
    div ebx
    mov ebx, eax
    test ebx, ebx
    jnz CountPPIDDigits
    
    mov edx, 6
    sub edx, ecx
PrintPPIDSpaces:
    cmp edx, 0
    jle DonePPIDSpaces
    mov al, ' '
    call WriteChar
    dec edx
    jmp PrintPPIDSpaces
DonePPIDSpaces:
    
    mov edx, OFFSET tabChar
    call WriteString
    
    ; === PRINT PPID CHECK ===
    mov eax, procEntry.th32ParentProcessID
    cmp eax, PPID_THRESHOLD
    ja PpidHighLabel
    
    mov al, COLOR_GREEN
    call SetConsoleColor
    mov edx, OFFSET ppidLow
    call WriteString
    mov al, ' '
    call WriteChar
    jmp PrintStatusColumn
    
PpidHighLabel:
    mov al, COLOR_YELLOW
    call SetConsoleColor
    mov edx, OFFSET ppidHigh
    call WriteString
    
PrintStatusColumn:
    mov edx, OFFSET tabChar
    call WriteString
    
    ; === DETECTION CHECK ===
    push hSnapshot
    
    call IsSuspiciousProcess_Enhanced
    mov edi, eax
    
    pop hSnapshot
    
    cmp hSnapshot, INVALID_HANDLE_VALUE
    je ScanError
    
    test edi, edi
    jz ProcessSafe
    
ProcessThreat:
    ; Check if already processed
    push hSnapshot
    mov eax, procEntry.th32ProcessID
    call CheckIfAlreadyProcessed
    pop hSnapshot
    
    cmp eax, 1
    je ProcessSafe
    
    ; Store threat
    mov ecx, threatListCount
    cmp ecx, MAX_THREATS
    jge ThreatListFull
    
    push hSnapshot
    
    ; Calculate offset
    mov eax, SIZEOF ThreatEntry
    mul ecx
    lea esi, threatList
    add esi, eax
    
    ; Store threat info
    mov eax, procEntry.th32ProcessID
    mov [esi].ThreatEntry.tPID, eax
    mov eax, procEntry.th32ParentProcessID
    mov [esi].ThreatEntry.tPPID, eax
    mov eax, threatScore
    mov [esi].ThreatEntry.tScore, eax
    
    ; Copy name
    push esi
    add esi, 8
    lea edi, procEntry.szExeFile
    mov ecx, MAX_PATH
    dec ecx
CopyThreatName:
    test ecx, ecx
    jz ForceNullTerminator
    mov al, BYTE PTR [edi]
    mov BYTE PTR [esi], al
    test al, al
    jz DoneCopyName
    inc esi
    inc edi
    dec ecx
    jmp CopyThreatName
    
ForceNullTerminator:
    mov BYTE PTR [esi], 0
DoneCopyName:
    pop esi
    pop hSnapshot
    
    inc threatListCount
    inc threatCount
    
ThreatListFull:
    ; Print THREAT
    mov al, COLOR_RED
    call SetConsoleColor
    mov edx, OFFSET statusThreat
    call WriteString
    mov edx, OFFSET tabChar
    call WriteString
    mov al, COLOR_YELLOW
    call SetConsoleColor
    lea edx, procEntry.szExeFile
    call WriteString
    call Crlf
    jmp NextProc
    
ProcessSafe:
    ; Print SAFE
    mov al, COLOR_GREEN
    call SetConsoleColor
    mov edx, OFFSET statusSafe
    call WriteString
    mov al, ' '
    call WriteChar
    mov edx, OFFSET tabChar
    call WriteString
    mov al, COLOR_WHITE
    call SetConsoleColor
    lea edx, procEntry.szExeFile
    call WriteString
    call Crlf
    
NextProc:
    push hSnapshot
    
    mov procEntry.dwSize, SIZEOF PROCESSENTRY32
    INVOKE Process32Next, hSnapshot, ADDR procEntry
    
    pop hSnapshot
    
    test eax, eax
    jnz ScanLoop
    
ScanComplete:
    ; Close snapshot
    INVOKE CloseHandle, hSnapshot
    
    ; Print Summary
    mov al, COLOR_WHITE
    call SetConsoleColor
    mov edx, OFFSET scanSummary
    call WriteString
    
    mov edx, OFFSET summaryProc
    call WriteString
    mov eax, processCount
    call WriteDec
    call Crlf
    
    mov al, COLOR_RED
    call SetConsoleColor
    mov edx, OFFSET summaryThreat
    call WriteString
    mov eax, threatCount
    call WriteDec
    call Crlf
    
    ; === Process threats in batch (if any) ===
    cmp threatListCount, 0
    je NoThreatsToProcess
    
    call ProcessThreatBatch
    
NoThreatsToProcess:
    mov al, COLOR_GREEN
    call SetConsoleColor
    mov edx, OFFSET summaryKilled
    call WriteString
    mov eax, killCount
    call WriteDec
    call Crlf
    
    mov al, COLOR_WHITE
    call SetConsoleColor
    mov edx, OFFSET summaryFooter
    call WriteString
    
    ; === CRITICAL FIX: Restore registers and return to MainLoop ===
    pop edi
    pop esi
    pop edx
    pop ecx
    pop ebx
    ret  ; This returns to MainLoop, NOT exits program
    
ScanError:
    mov edx, OFFSET errorMsg
    call WriteString
    INVOKE CloseHandle, hSnapshot  ; Close handle even on error
    pop edi
    pop esi
    pop edx
    pop ecx
    pop ebx
    ret
ScanProcesses ENDP

; -------------------------------------------------------------------------------
; ProcessThreatBatch Procedure - Handle all threats after scan
; -------------------------------------------------------------------------------
; -------------------------------------------------------------------------------
; ProcessThreatBatch Procedure - Handle all threats after scan (FIXED)
; -------------------------------------------------------------------------------
ProcessThreatBatch PROC
    push eax
    push ebx
    push ecx
    push edx
    push esi
    push edi
    
    xor ebx, ebx  ; Use EBX as threat index counter
    
ProcessNextThreat:
    mov eax, threatListCount
    cmp ebx, eax  ; Compare using EAX (threatListCount)
    jge BatchDone
    
    ; Calculate threat entry offset using EBX
    push ebx  ; Save counter
    mov eax, SIZEOF ThreatEntry
    mul ebx   ; EAX = SIZEOF ThreatEntry * index
    lea esi, threatList
    add esi, eax
    
    ; Load threat into procEntry for display
    mov eax, [esi].ThreatEntry.tPID
    mov procEntry.th32ProcessID, eax
    mov eax, [esi].ThreatEntry.tPPID
    mov procEntry.th32ParentProcessID, eax
    
    ; Copy name back
    push esi
    add esi, 8  ; Offset to tName field
    lea edi, procEntry.szExeFile
    mov ecx, MAX_PATH
CopyBackName:
    lodsb
    stosb
    test al, al
    jz DoneCopyBack
    loop CopyBackName
DoneCopyBack:
    pop esi
    pop ebx  ; Restore counter
    
    ; Display and get user action
    push ebx  ; Save before call
    call GetUserAction
    pop ebx   ; Restore after call
    
    ; Handle choice
    cmp userChoice, 'K'
    je DoBatchKill
    cmp userChoice, 'A'
    je DoBatchAllow
    jmp DoBatchSkip
    
DoBatchKill:
    push ebx
    call TerminateThreat
    pop ebx
    jmp NextThreatLabel
    
DoBatchAllow:
    push ebx
    mov al, COLOR_RED
    call SetConsoleColor
    mov edx, OFFSET allowedMsg
    call WriteString
    pop ebx
    jmp NextThreatLabel
    
DoBatchSkip:
    push ebx
    mov al, COLOR_YELLOW
    call SetConsoleColor
    mov edx, OFFSET skippedMsg
    call WriteString
    pop ebx
    
NextThreatLabel:
    ; Mark threat as processed
    push ebx
    mov eax, procEntry.th32ProcessID
    mov ecx, processedCount
    cmp ecx, 100                     ; Max 100 tracked threats
    jge SkipMark
    lea esi, processedThreats
    mov [esi + ecx*4], eax           ; Store PID in array
    inc processedCount
SkipMark:
    pop ebx
    
    inc ebx  ; Increment threat counter
    jmp ProcessNextThreat
    
BatchDone:
    pop edi
    pop esi
    pop edx
    pop ecx
    pop ebx
    pop eax
    ret
ProcessThreatBatch ENDP
; -------------------------------------------------------------------------------
; CheckForQuit Procedure - Non-blocking keyboard check
; -------------------------------------------------------------------------------
CheckForQuit PROC
    push eax
    push edx
    
    ; Check if key is available
    call ReadKey
    jz NoKeyPressed
    
    ; Check for Q, q, or ESC (27)
    cmp al, 'Q'
    je QuitDetected
    cmp al, 'q'
    je QuitDetected
    cmp al, 27  ; ESC key
    je QuitDetected
    jmp NoKeyPressed
    
QuitDetected:
    mov quitFlag, 1
    
NoKeyPressed:
    pop edx
    pop eax
    ret
CheckForQuit ENDP
; -------------------------------------------------------------------------------
; MAIN PROCEDURE
; -------------------------------------------------------------------------------
main PROC
    ; Initialize Console
    INVOKE GetStdHandle, -11
    mov hConsole, eax
    
    ; Display Banner
    mov al, COLOR_CYAN
    call SetConsoleColor
    mov edx, OFFSET banner
    call WriteString
    
    mov al, COLOR_WHITE
    call SetConsoleColor
    mov edx, OFFSET startMsg
    call WriteString
    
    mov al, COLOR_YELLOW
    call SetConsoleColor
    mov edx, OFFSET modeMsg
    call WriteString
    
MainLoop:
    ; Check quit flag at start of each iteration
    cmp quitFlag, 1
    je ExitProgram
    
    inc scanCount
    
    ; Clear screen for new scan (optional - remove if you want scrolling output)
    ; INVOKE system, ADDR clearScreen  ; Uncomment if you add clearScreen string
    
    mov al, COLOR_WHITE
    call SetConsoleColor
    mov edx, OFFSET separator
    call WriteString
    mov edx, OFFSET scanningMsg
    call WriteString
    
    ; === CRITICAL FIX: Run scan (this will handle threats in batch) ===
    call ScanProcesses
    
    ; Check quit flag after scan
    cmp quitFlag, 1
    je ExitProgram
    
    ; Wait before next scan with periodic quit checks
    mov al, COLOR_WHITE
    call SetConsoleColor
    mov edx, OFFSET nextScan
    call WriteString
    
    ; === IMPROVED: Sleep in smaller chunks to check for quit more frequently ===
    mov ecx, 30  ; 30 iterations of 100ms = 3000ms total
SleepLoop:
    push ecx  ; Save counter
    
    cmp quitFlag, 1
    je ExitAfterSleep
    
    INVOKE Sleep, 100  ; Sleep for 100ms
    call CheckForQuit  ; Check if user pressed Q/ESC
    
    pop ecx  ; Restore counter
    loop SleepLoop
    jmp MainLoop
    
ExitAfterSleep:
    pop ecx  ; Clean stack
    jmp ExitProgram
    
ExitProgram:
    mov al, COLOR_RED
    call SetConsoleColor
    mov edx, OFFSET exitMsg
    call WriteString
    
    invoke ExitProcess, 0
main ENDP
END main
