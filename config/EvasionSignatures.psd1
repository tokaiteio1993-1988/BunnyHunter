@{
    # Reglas de los modulos 'evasion' (src\modules\Evasion.ps1) y 'rootkit' (src\modules\Rootkit.ps1).
    # Son DATOS: nada de esto se ejecuta. Las expresiones regulares son de .NET. Mantener en ASCII.
    Version = '1.1.0'

    # ------------------------------------------------------------------ zonas que se recorren
    # Se recorren con el componente nativo y el prefijo \\?\, que no normaliza nombres: asi aparecen
    # los archivos con punto o espacio final, nombres reservados y rutas de mas de 260 caracteres.
    # Depth = profundidad maxima. No se siguen uniones ni enlaces simbolicos.
    ProfileHotPaths = @(
        @{ Sub = 'AppData\Roaming'; Depth = 6 }
        @{ Sub = 'AppData\Local'; Depth = 4 }
        @{ Sub = 'AppData\LocalLow'; Depth = 4 }
        @{ Sub = 'Downloads'; Depth = 4 }
        @{ Sub = 'Desktop'; Depth = 3 }
        @{ Sub = 'Documents'; Depth = 3 }
        @{ Sub = 'Music'; Depth = 2 }
        @{ Sub = 'Pictures'; Depth = 2 }
        @{ Sub = 'Videos'; Depth = 2 }
    )
    GlobalHotPaths = @(
        @{ Path = '%SystemDrive%\'; Depth = 1 }
        @{ Path = '%SystemDrive%\ProgramData'; Depth = 4 }
        @{ Path = '%SystemDrive%\Users\Public'; Depth = 6 }
        @{ Path = '%SystemDrive%\$Recycle.Bin'; Depth = 3 }
        @{ Path = '%SystemDrive%\PerfLogs'; Depth = 3 }
        @{ Path = '%SystemDrive%\Temp'; Depth = 4 }
        @{ Path = '%SystemDrive%\Intel'; Depth = 3 }
        @{ Path = '%SystemRoot%\Temp'; Depth = 4 }
        @{ Path = '%SystemRoot%\Tasks'; Depth = 2 }
        @{ Path = '%SystemRoot%\System32\Tasks'; Depth = 4 }
        @{ Path = '%SystemRoot%\Debug'; Depth = 2 }
        @{ Path = '%SystemRoot%\Fonts'; Depth = 1 }
        @{ Path = '%SystemRoot%\System32\spool\drivers\color'; Depth = 1 }
        @{ Path = '%SystemRoot%\System32\drivers'; Depth = 1 }
    )

    Limits = @{
        MaxEntriesPerRoot        = 60000
        TimeBudgetSecondsPerRoot = 30
        TotalTimeBudgetSeconds   = 300
        HeadBytes                = 64
        HeadMaxFileSizeMB        = 200
        MaxFindingsPerType       = 300
    }

    # ------------------------------------------------------------------ nombres que enganan al escaner o al analista
    ReservedNameRegex   = '(?i)^(con|prn|aux|nul|com[0-9]|lpt[0-9]|conin\$|conout\$)(\.[^.]*)*$'
    BidiCharRegex       = '[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]'
    InvisibleCharRegex  = '[\u200B-\u200D\u2060-\u2064\uFEFF\u3164\u2800\u115F\u1160\u00AD\u180E]'
    HomoglyphCharRegex  = '[\u0370-\u03FF\u0400-\u04FF\u0500-\u052F\uFF01-\uFF5E]'
    WildcardCharRegex   = '[\[\]`*?]'
    DoubleExtensionRegex = '(?i)\.(pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png|gif|bmp|zip|rar|7z|mp3|mp4|avi|mov|wav|html?|csv|odt)[\s_.]*\.(exe|scr|com|pif|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|ps1|lnk|cpl|msi|jar|reg)$'
    MaxPathLength       = 259

    ExecutableExtensions = @('.exe', '.dll', '.sys', '.scr', '.com', '.pif', '.cpl', '.ocx', '.drv', '.efi', '.msi', '.msp', '.mui')
    ScriptExtensions     = @('.ps1', '.psm1', '.psd1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.lnk', '.jar', '.py', '.pyw', '.reg', '.scf', '.url', '.inf', '.sct', '.xll', '.iqy', '.settingcontent-ms', '.appref-ms', '.library-ms', '.search-ms')
    # Cabeceras que delatan un ejecutable o script aunque la extension diga otra cosa
    PeMagicHex           = '4D5A'
    ScriptHeadRegex      = '(?i)^\s*(@\s*echo\s+off|<\s*script|<\s*hta:|#!\s*/|on\s+error\s+resume|set\s+\w+\s*=\s*createobject|\$\w+\s*=|function\s+\w+|param\s*\(|powershell(\.exe)?\s+-|cmd(\.exe)?\s+/c|\[void\]|iex\b|invoke-expression)'

    # Binarios del sistema que el malware suele imitar. Fuera de estas carpetas, el nombre exacto o uno a
    # distancia 1 de edicion (svch0st.exe, scvhost.exe...) es sospechoso.
    SystemBinaryNames = @('svchost.exe', 'lsass.exe', 'csrss.exe', 'smss.exe', 'wininit.exe', 'winlogon.exe', 'services.exe', 'explorer.exe', 'rundll32.exe', 'dllhost.exe', 'taskhostw.exe', 'conhost.exe', 'spoolsv.exe', 'lsm.exe', 'msmpeng.exe', 'searchindexer.exe', 'sihost.exe', 'ctfmon.exe', 'audiodg.exe', 'wuauclt.exe', 'taskmgr.exe', 'regsvr32.exe', 'mshta.exe', 'powershell.exe', 'cmd.exe', 'wmiprvse.exe', 'dwm.exe', 'fontdrvhost.exe', 'runtimebroker.exe', 'securityhealthservice.exe')
    SystemBinaryDirsRegex = '(?i)^[a-z]:\\Windows\\(System32|SysWOW64|WinSxS|servicing|Microsoft\.NET|ImmersiveControlPanel|SystemApps|explorer\.exe$|[^\\]+\.exe$)|^[a-z]:\\Windows\\(Prefetch|Installer|assembly|Temp\\[0-9a-f-]{36}\\)|^[a-z]:\\Program Files|^[a-z]:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\'

    # Flujos alternativos (ADS) que crean Windows o programas comunes y no son sospechosos
    BenignStreamRegex = '(?i)^(Zone\.Identifier|SmartScreen|com\.dropbox\.attrs?|com\.dropbox\.attributes|encryptable|favicon|AFP_AfpInfo|AFP_Resource|OECustomProperty|ms-properties|Win32App_1|\{4c8cc155-6c1e-11d1-8e41-00c04fb9386d\}|com\.apple\.[\w.]+|KAVICHS|TASKICHS|MBAM\.Zone\.Identifier|Afp_AfpInfo|\$KERNEL\.[\w.]+|CA_INOC_\w+|OneDrive\w*|SummaryInformation|DocumentSummaryInformation|\x05SummaryInformation|\x05DocumentSummaryInformation)$'
    AdsSuspiciousMinBytes = 4096

    # Carpetas que Windows protege y que un administrador tampoco puede abrir: no son un punto ciego anomalo
    ExpectedDeniedRegex = '(?i)\\ProgramData\\Microsoft\\(Crypto|Windows Defender|Windows\\WER|Windows\\SystemData|Diagnosis|Network\\Downloader|Search\\Data|SmsRouter|Windows\\Containers|DiagnosticLogCSP|Windows\\AppRepository|Windows\\LocationProvider|Windows\\Sqm|Windows\\WindowsApps|Windows\\Start Menu\\Programs\\Administrative Tools)|\\ProgramData\\(Packages|WindowsHolographicDevices|ssh)|\\System Volume Information|\\WindowsApps|\\Config\.Msi|\\Recovery\\|\\AppData\\Local\\(Microsoft\\Windows\\(INetCache\\Content\.IE5|WebCache|Temporary Internet Files)|Packages\\[^\\]+\\AC\\)|\\\$Recycle\.Bin\\S-1-5-[\d-]+$'

    # ------------------------------------------------------------------ configuracion que ciega al escaner o al antivirus
    # Comparador: Equals (lista de valores malos) o LessThan. Severity: Alta, Media o Baja.
    RegistryChecks = @(
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'; Name = 'DisableAntiSpyware'; Equals = @(1); Severity = 'Alta'; Technique = 'T1562.001'; Description = 'Directiva que desactiva Microsoft Defender' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'; Name = 'DisableAntiVirus'; Equals = @(1); Severity = 'Alta'; Technique = 'T1562.001'; Description = 'Directiva que desactiva el antivirus de Defender' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; Name = 'DisableRealtimeMonitoring'; Equals = @(1); Severity = 'Alta'; Technique = 'T1562.001'; Description = 'Directiva que desactiva la proteccion en tiempo real' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; Name = 'DisableBehaviorMonitoring'; Equals = @(1); Severity = 'Alta'; Technique = 'T1562.001'; Description = 'Directiva que desactiva la vigilancia de comportamiento' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; Name = 'DisableIOAVProtection'; Equals = @(1); Severity = 'Alta'; Technique = 'T1562.001'; Description = 'Directiva que deja sin analizar descargas y adjuntos' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; Name = 'DisableScriptScanning'; Equals = @(1); Severity = 'Alta'; Technique = 'T1562.001'; Description = 'Directiva que deja sin analizar los scripts' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; Name = 'DisableOnAccessProtection'; Equals = @(1); Severity = 'Alta'; Technique = 'T1562.001'; Description = 'Directiva que desactiva el analisis al abrir archivos' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Scan'; Name = 'DisableArchiveScanning'; Equals = @(1); Severity = 'Media'; Technique = 'T1562.001'; Description = 'Directiva que deja sin analizar los archivos comprimidos' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Scan'; Name = 'DisableRemovableDriveScanning'; Equals = @(1); Severity = 'Baja'; Technique = 'T1562.001'; Description = 'Directiva que deja sin analizar las unidades extraibles' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet'; Name = 'SpynetReporting'; Equals = @(0); Severity = 'Media'; Technique = 'T1562.001'; Description = 'Directiva que desconecta Defender de la nube (MAPS)' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet'; Name = 'SubmitSamplesConsent'; Equals = @(2); Severity = 'Baja'; Technique = 'T1562.001'; Description = 'Directiva que impide enviar muestras a Microsoft' }
        @{ Path = 'HKCU:\Software\Microsoft\Windows Script\Settings'; Name = 'AmsiEnable'; Equals = @(0); Severity = 'Alta'; Technique = 'T1562.001'; Description = 'AMSI desactivado para Windows Script Host (VBScript/JScript sin analizar)' }
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows Script\Settings'; Name = 'AmsiEnable'; Equals = @(0); Severity = 'Alta'; Technique = 'T1562.001'; Description = 'AMSI desactivado para Windows Script Host en todo el equipo' }
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\WinDefend'; Name = 'Start'; Equals = @(4); Severity = 'Alta'; Technique = 'T1562.001'; Description = 'Servicio de Microsoft Defender deshabilitado' }
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\WdFilter'; Name = 'Start'; Equals = @(4); Severity = 'Alta'; Technique = 'T1562.001'; Description = 'Minifiltro de Defender deshabilitado (no ve los archivos al abrirse)' }
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\WdBoot'; Name = 'Start'; Equals = @(4); Severity = 'Alta'; Technique = 'T1562.001'; Description = 'Proteccion de arranque de Defender deshabilitada' }
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog'; Name = 'Start'; Equals = @(4); Severity = 'Alta'; Technique = 'T1562.002'; Description = 'Servicio de registro de eventos deshabilitado' }
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Security'; Name = 'MaxSize'; LessThan = 1048576; Severity = 'Media'; Technique = 'T1562.002'; Description = 'Registro de Seguridad reducido a menos de 1 MB (los eventos se pierden enseguida)' }
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger\EventLog-Security'; Name = 'Start'; Equals = @(0); Severity = 'Alta'; Technique = 'T1562.006'; Description = 'Sesion ETW del registro de Seguridad desactivada' }
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger\EventLog-System'; Name = 'Start'; Equals = @(0); Severity = 'Alta'; Technique = 'T1562.006'; Description = 'Sesion ETW del registro de Sistema desactivada' }
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger\EventLog-Application'; Name = 'Start'; Equals = @(0); Severity = 'Media'; Technique = 'T1562.006'; Description = 'Sesion ETW del registro de Aplicacion desactivada' }
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger\DefenderApiLogger'; Name = 'Start'; Equals = @(0); Severity = 'Alta'; Technique = 'T1562.006'; Description = 'Telemetria ETW de Defender desactivada' }
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger\DefenderAuditLogger'; Name = 'Start'; Equals = @(0); Severity = 'Alta'; Technique = 'T1562.006'; Description = 'Auditoria ETW de Defender desactivada' }
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-PowerShell/Operational'; Name = 'Enabled'; Equals = @(0); Severity = 'Alta'; Technique = 'T1562.002'; Description = 'Canal de eventos de PowerShell desactivado' }
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Sysmon/Operational'; Name = 'Enabled'; Equals = @(0); Severity = 'Alta'; Technique = 'T1562.002'; Description = 'Canal de eventos de Sysmon desactivado' }
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Windows Defender/Operational'; Name = 'Enabled'; Equals = @(0); Severity = 'Alta'; Technique = 'T1562.002'; Description = 'Canal de eventos de Defender desactivado' }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name = 'EnableScriptBlockLogging'; Equals = @(0); Severity = 'Media'; Technique = 'T1562.002'; Description = 'Directiva que apaga expresamente el registro de bloques de PowerShell' }
        @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'DisableTaskMgr'; Equals = @(1); Severity = 'Alta'; Technique = 'T1562.001'; Description = 'Administrador de tareas bloqueado para el usuario' }
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'DisableTaskMgr'; Equals = @(1); Severity = 'Alta'; Technique = 'T1562.001'; Description = 'Administrador de tareas bloqueado en el equipo' }
        @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'DisableRegistryTools'; Equals = @(1, 2); Severity = 'Alta'; Technique = 'T1562.001'; Description = 'Editor del Registro bloqueado para el usuario' }
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'DisableRegistryTools'; Equals = @(1, 2); Severity = 'Alta'; Technique = 'T1562.001'; Description = 'Editor del Registro bloqueado en el equipo' }
        @{ Path = 'HKCU:\Software\Policies\Microsoft\Windows\System'; Name = 'DisableCMD'; Equals = @(1, 2); Severity = 'Media'; Technique = 'T1562.001'; Description = 'Simbolo del sistema bloqueado' }
        @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'; Name = 'DisallowRun'; Equals = @(1); Severity = 'Media'; Technique = 'T1562.001'; Description = 'Lista de programas prohibidos activa (DisallowRun)' }
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; Name = 'DisallowRun'; Equals = @(1); Severity = 'Media'; Technique = 'T1562.001'; Description = 'Lista de programas prohibidos activa en el equipo (DisallowRun)' }
    )

    # Opciones de Get-MpPreference que dejan zonas sin analizar
    DefenderPreferenceChecks = @(
        @{ Name = 'DisableRealtimeMonitoring'; Severity = 'Alta' }
        @{ Name = 'DisableBehaviorMonitoring'; Severity = 'Alta' }
        @{ Name = 'DisableIOAVProtection'; Severity = 'Alta' }
        @{ Name = 'DisableScriptScanning'; Severity = 'Alta' }
        @{ Name = 'DisableArchiveScanning'; Severity = 'Media' }
        @{ Name = 'DisableEmailScanning'; Severity = 'Baja' }
        @{ Name = 'DisableRemovableDriveScanning'; Severity = 'Baja' }
        @{ Name = 'DisableBlockAtFirstSeen'; Severity = 'Media' }
        @{ Name = 'DisableIntrusionPreventionSystem'; Severity = 'Media' }
    )
    # Acciones por amenaza que dejan pasar la deteccion: 6 = Permitir, 9 = Sin accion
    DefenderAllowActionValues = @(6, 9)

    AmsiDefenderProviderGuid = '{2781761E-28E0-4109-99FE-B9D127C57AFE}'

    # Herramientas de analisis y seguridad que el malware bloquea (IFEO Debugger, DisallowRun) para no ser visto
    AnalysisToolNames = @('procexp', 'procexp64', 'procexp64a', 'procmon', 'procmon64', 'autoruns', 'autoruns64', 'autorunsc', 'tcpview', 'tcpview64', 'wireshark', 'dumpcap', 'x64dbg', 'x32dbg', 'ollydbg', 'ida', 'ida64', 'pestudio', 'processhacker', 'systeminformer', 'regedit', 'regedt32', 'taskmgr', 'mmc', 'msconfig', 'mrt', 'msmpeng', 'mpcmdrun', 'msascui', 'securityhealthsystray', 'securityhealthservice', 'powershell', 'powershell_ise', 'pwsh', 'cmd', 'rstrui', 'sysmon', 'sysmon64', 'fiddler', 'hijackthis', 'adwcleaner', 'mbam', 'mbamtray', 'kvrt', 'tdsskiller', 'rkill', 'esetonlinescanner', 'avz', 'gmer', 'bunnyhunter')

    # Dominios de seguridad o actualizacion que no deberian estar desviados en el archivo hosts
    HostsSecurityDomainRegex = '(?i)(microsoft|windowsupdate|msftncsi|msftconnecttest|defender|wdcp|smartscreen|virustotal|malwarebytes|kaspersky|eset|avast|avg\.com|bitdefender|sophos|norton|symantec|mcafee|trendmicro|f-secure|clamav|hybrid-analysis|any\.run|github\.com)'

    # ------------------------------------------------------------------ rootkits, autoborrado y bombas logicas
    PseudoProcessNames = @('System', 'Registry', 'Secure System', 'Memory Compression', 'MemCompression', 'Idle', 'vmmem', 'vmmemWSL', 'System Idle Process', 'Interrupts')
    MaxPidToProbe      = 262144
    UserWritablePathRegex = '(?i)\\(Users\\[^\\]+\\(AppData|Downloads|Desktop|Documents|Music|Pictures|Videos)|ProgramData|Windows\\Temp|Users\\Public|\$Recycle\.Bin|PerfLogs|Temp|Intel)\\'
    SelfDeleteExtensionRegex = '(?i)\.(exe|dll|sys|scr|com|pif|cpl|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|jar|lnk|msi|py|pyw)$'
    # Borrados normales de instaladores y actualizadores: no se tratan como autoborrado sin otra prueba
    UsnNoisePathRegex = '(?i)\\(WinSxS|SoftwareDistribution|Installer|assembly|Microsoft\.NET|servicing|Packages\\Microsoft\.|DriverStore|Windows Defender\\(Definition Updates|Platform)|Google\\(Update|Chrome\\Application\\[\d.]+\\Installer)|Microsoft\\(EdgeUpdate|Edge\\Application\\[\d.]+\\Installer|OneDrive\\[\d.]+)|Mozilla\\updates|NVIDIA|AMD\\|Package Cache)\\'
    UsnMaxRecords        = 200000
    UsnTimeBudgetSeconds = 60
    UsnRecentJournalDays = 7

    # Tareas: un disparador unico mas alla de este margen se considera diferido (bomba de tiempo)
    FutureTriggerMinHours = 24

    # Carpetas cuyos hijos inmediatos se comparan entre la API de Windows y la MFT leida en bruto.
    # Solo con Administrador y RawNtfsCrossView = $true. %PROFILE% se repite para cada perfil de usuario.
    RawNtfsCrossView = $true
    RawCrossViewDirs = @(
        '%SystemDrive%\'
        '%SystemDrive%\ProgramData'
        '%SystemDrive%\Users\Public'
        '%SystemRoot%\Temp'
        '%SystemRoot%\System32\drivers'
        '%SystemRoot%\System32\Tasks'
        '%PROFILE%\AppData\Roaming'
        '%PROFILE%\AppData\Local'
        '%PROFILE%\AppData\Local\Temp'
        '%PROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
        '%PROFILE%\Downloads'
    )

    # Valores de Registro donde un nombre con caracter nulo hace invisible la entrada para regedit
    NullNameRegistryKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows'
        'HKLM:\SYSTEM\CurrentControlSet\Services'
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
    )
}
