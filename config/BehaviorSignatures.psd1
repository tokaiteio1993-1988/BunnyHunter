@{
    # Firmas de comportamiento: se buscan como TEXTO en scripts y lineas de comandos ya desofuscados. Nada de esto se ejecuta.
    # Pattern = expresion regular .NET. Points = peso del comportamiento (0-100); no mide ofuscacion.
    Signatures = @(
        @{ Code = 'REMOTE_ACCESS_TOKEN'; Points = 30; Description = 'Binario lanzado con token o clave de conexion (acceso remoto o proxy)'
           Pattern = '(?i)(?<![\w-])--?(token|auth-?token|auth-?key|access-?key|setup-?key|connect-?key|enroll-?key)(?:[=\s:]+)["'']?[^\s"''<>&|]{6,}|\b(accept|connect|join|enroll|up)\b[^\r\n]{0,120}\s--(id|key|session|secret|password|peer)[=\s]+["'']?[^\s"''<>&|]{3,}' }
        @{ Code = 'REMOTE_ACCESS_TOOL'; Points = 20; Description = 'Herramienta de acceso remoto o tunel'
           Pattern = '(?i)\b(anydesk|rustdesk|teamviewer|screenconnect|connectwisecontrol|meshagent|meshcentral|atera(agent)?|splashtop|netsupport|client32|remoteutilities|rutserv|ultraviewer|dwagent|supremo|ngrok|cloudflared|chisel|frpc|bore|tailscale|zerotier|tmate|plink)(\.exe)?\b' }
        @{ Code = 'SELF_DELETE'; Points = 20; Description = 'El script se borra a si mismo'
           Pattern = '(?i)\b(del|erase)\b[^\r\n&|]{0,60}(%~?[a-z]{0,6}0|%0)|\b(remove-item|ri|rm|del)\b[^\r\n;|]{0,80}(\$PSCommandPath|\$MyInvocation)|deletefile[^\r\n]{0,60}scriptfullname|rd\s+[^\r\n&|]{0,40}%~dp0' }
        @{ Code = 'HIDDEN_LAUNCH'; Points = 15; Description = 'Ejecucion oculta'
           Pattern = '(?i)\bstart\s+(?:"[^"]*"\s+)?(?:/(?!b)\w+\s+)*/b\b|-w[a-z]{0,10}\s+[''"]?(hid[a-z]*|1\b)|\b[wc]script(\.exe)?"?\s[^\r\n]*//b\b|createnowindow\s*=\s*\$?true|windowstyle\s*=\s*[''"]?hidden|\.run\b[^\r\n]{4,400},\s*(0|vbhide)\b|\bvbhide\b|\bsw_hide\b|conhost(\.exe)?\s+--headless' }
        @{ Code = 'DOWNLOAD_CRADLE'; Points = 25; Description = 'Descarga de archivos desde la red'
           Pattern = '(?i)certutil[^\r\n]*-(urlcache|verifyctl|url)\b|bitsadmin[^\r\n]*/(transfer|addfile)|start-bitstransfer|\bcurl(\.exe)?\b[^\r\n]*https?:|\bwget(\.exe)?\b[^\r\n]*https?:|\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b|download(string|file|data)\b|msxml2\.(server)?xmlhttp|winhttp\.winhttprequest|microsoft\.xmlhttp|urldownloadtofile|mshta[^\r\n]*https?:|regsvr32[^\r\n]*/i:\s*"?https?:|msiexec[^\r\n]*https?:|net\.webclient' }
        @{ Code = 'SANDBOX_DELAY'; Points = 5; Description = 'Espera prolongada, compatible con evasion de entornos de analisis'
           Pattern = '(?i)\bping\b[^\r\n&|]*(-n\s+\d+[^\r\n&|]*(127\.0\.0\.1|localhost)|(127\.0\.0\.1|localhost)[^\r\n&|]*-n\s+\d+)|\btimeout(\.exe)?\s+(/t\s+)?-?\d+|\bstart-sleep\b[^\r\n;]*\d{2,}|wscript\.sleep\s*\(?\s*\d{4,}' }
        @{ Code = 'PROCESS_KILL'; Points = 5; Description = 'Finaliza procesos'
           Pattern = '(?i)\btaskkill\b|\bstop-process\b|\.terminate\s*\(' }
        @{ Code = 'SCHEDULED_TASK'; Points = 20; Description = 'Crea una tarea programada'
           Pattern = '(?i)\bschtasks(\.exe)?"?\b[^\r\n]*/create|register-scheduledtask|schedule\.service' }
        @{ Code = 'RUN_KEY'; Points = 20; Description = 'Crea persistencia en claves Run del Registro'
           Pattern = '(?i)\breg(\.exe)?"?\s+add\b[^\r\n]*\\(run|runonce|winlogon)\b|(set|new)-itemproperty[^\r\n]*\\(run|runonce|winlogon)\b|regwrite[^\r\n]*\\(run|runonce|winlogon)\b' }
        @{ Code = 'STARTUP_COPY'; Points = 15; Description = 'Copia archivos a la carpeta de Inicio'
           Pattern = '(?i)\b(copy|xcopy|move|copy-item|cp|robocopy)\b[^\r\n]*\\start\s?up\b' }
        @{ Code = 'SERVICE_CREATE'; Points = 15; Description = 'Crea o reconfigura un servicio'
           Pattern = '(?i)\bsc(\.exe)?"?\s+(\\\\\S+\s+)?create\b|\bnew-service\b' }
        @{ Code = 'BACKUP_DESTRUCTION'; Points = 45; Description = 'Borra copias de seguridad o desactiva la recuperacion (tipico de ransomware)'
           Pattern = '(?i)vssadmin[^\r\n]*(delete\s+shadows|resize\s+shadowstorage)|wmic[^\r\n]*shadowcopy[^\r\n]*delete|win32_shadowcopy[^\r\n]*(delete|remove)|wbadmin\s+delete|bcdedit[^\r\n]*(recoveryenabled\s+no|ignoreallfailures)' }
        @{ Code = 'DISK_WIPE'; Points = 35; Description = 'Borrado masivo o formateo'
           Pattern = '(?i)\bformat(\.com)?\s+[a-z]:|\bcipher\s+/w:|\b(del|erase)\b[^\r\n&|]*\s[a-z]:\\(\*|\s|$)|\b(rd|rmdir)\s+/s[^\r\n&|]*\s[a-z]:\\\s*$|clear-disk|\\\\\.\\physicaldrive' }
        @{ Code = 'CREDENTIAL_ACCESS'; Points = 35; Description = 'Acceso a credenciales'
           Pattern = '(?i)mimikatz|sekurlsa|comsvcs\.dll[^\r\n]*minidump|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|\\login data\b|\\cookies\b[^\r\n]*(copy|sqlite)|logins\.json|key4\.db|procdump[^\r\n]*lsass|vaultcmd|cmdkey\s+/list' }
        @{ Code = 'CRYPTOMINER'; Points = 35; Description = 'Minado de criptomonedas'
           Pattern = '(?i)stratum\+(tcp|ssl)|\bxmrig\b|--donate-level|nicehash|randomx|\bmoneroocean\b' }
        @{ Code = 'INPUT_CAPTURE'; Points = 30; Description = 'Captura de teclado'
           Pattern = '(?i)getasynckeystate|setwindowshookex|getkeyboardstate' }
        @{ Code = 'SCREEN_CAPTURE'; Points = 25; Description = 'Captura de pantalla'
           Pattern = '(?i)copyfromscreen|getdc\s*\(|printwindow' }
        @{ Code = 'CLIPBOARD'; Points = 20; Description = 'Vigila o altera el portapapeles'
           Pattern = '(?i)get-clipboard|getclipboarddata|clipboard\]::(get|set)text|setclipboardviewer' }
        @{ Code = 'MEMORY_INJECTION'; Points = 35; Description = 'Inyeccion o carga directa en memoria'
           Pattern = '(?i)virtualalloc(ex)?|writeprocessmemory|createremotethread|ntunmapviewofsection|queueuserapc|getdelegateforfunctionpointer|\[?(system\.)?reflection\.assembly\]?::load\b|appdomain[^\r\n]{0,40}\.load\(' }
        @{ Code = 'AMSI_BYPASS'; Points = 40; Description = 'Intento de desactivar AMSI o el registro de PowerShell'
           Pattern = '(?i)amsi(InitFailed|Utils|ScanBuffer)|enablescriptblocklogging[^\r\n]*0|etweventwrite' }
        @{ Code = 'SECURITY_TAMPERING'; Points = 30; Description = 'Manipula Microsoft Defender, el cortafuegos o los registros'
           Pattern = '(?i)(add|set)-mppreference\b(?:\s+@|[^\r\n;|]{0,300}-(?:exclusion|disable|mapsreporting|submitsamples|puaprotection|enablecontrolled|attacksurface|\w+defaultaction))|windows defender\\exclusions|disablerealtimemonitoring|disableantispyware|netsh[^\r\n]*(firewall|advfirewall)[^\r\n]*(off|disable)|wevtutil(\.exe)?\s+(cl|clear-log)|clear-eventlog|(sc|net)(\.exe)?\s+(stop|config|delete)\s+"?(windefend|wscsvc|sense|mpssvc)' }
        @{ Code = 'LOLBIN'; Points = 15; Description = 'Usa binarios de Windows para ejecutar codigo ajeno'
           Pattern = '(?i)rundll32[^\r\n]*(javascript:|\\(appdata|temp|programdata|public|downloads)\\)|regsvr32[^\r\n]*scrobj|\bmshta(\.exe)?"?\s+\S|\b(installutil|regasm|regsvcs|msbuild)(\.exe)?"?\s[^\r\n]*\\(appdata|temp|programdata|public|downloads)\\|certutil[^\r\n]*-decode|\bforfiles\b[^\r\n]*/c|wmic[^\r\n]*process\s+call\s+create' }
        @{ Code = 'EXFILTRATION'; Points = 20; Description = 'Envio de datos a servicios externos'
           Pattern = '(?i)api\.telegram\.org/bot|discord(app)?\.com/api/webhooks|net\.mail\.smtpclient|send-mailmessage|uploadfile\b|uploadstring\b|uploaddata\b|transfer\.sh|\bcurl\b[^\r\n]*\s(-F|--form|-T|--upload-file|--data-binary)\s' }
        @{ Code = 'LOGIC_BOMB'; Points = 25; Description = 'Carga condicionada a una fecha, hora o disparador diferido (bomba logica)'
           Pattern = '(?i)\bif\s+(/i\s+)?(not\s+)?"?%(date|time)(:~[\d,-]+)?%"?\s*(==|equ|neq|lss|leq|gtr|geq)|\(\s*get-date\s*\)\s*\.\s*(year|month|day|dayofweek|dayofyear|hour|date|ticks)\s*-(eq|ne|ge|gt|le|lt)\b|(get-date|\[datetime\]::(now|today|utcnow))\s*-(ge|gt|le|lt|eq)\s*(\[datetime\]|get-date|[''"]\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4})|\b(date|now)\s*(\(\s*\))?\s*(>|>=|=|<|<=)\s*(dateserial|cdate|#\d)|\bdatediff\s*\(|new\s+date\s*\(\s*\)\s*(>|>=|<|<=)|\.get(fullyear|month|date)\s*\(\s*\)\s*(===?|>=?|<=?)\s*\d|schtasks(\.exe)?"?\b[^\r\n]*/sc\s+once\b[^\r\n]*/sd\s+\d|new-scheduledtasktrigger\b[^\r\n]*-once\b[^\r\n]*-at\b[^\r\n]*\d{4}|\bat(\.exe)?\s+\d{1,2}:\d{2}\s|__absolutetimerinstruction|win32_localtime[^\r\n]{0,200}(year|month|day|hour)\s*=' }
        @{ Code = 'ANTI_ANALYSIS'; Points = 20; Description = 'Comprueba si lo estan analizando (depurador, maquina virtual, sandbox o herramientas de analisis)'
           Pattern = '(?i)isdebuggerpresent|checkremotedebuggerpresent|ntqueryinformationprocess|outputdebugstring|\b(sbiedll|cuckoomon|wine_get_unix_file_name|vmtoolsd|vboxservice|vboxtray|prl_tools|vmsrvc|vmusrvc|qemu-ga)\b|win32_(bios|computersystem|diskdrive|videocontroller|baseboard)[^\r\n]{0,160}(vmware|virtual|vbox|qemu|xen|kvm|hyper-v|parallels)|if\s+(/i\s+)?"?%(computername|username|userdomain|processor_identifier)%"?\s*(==|equ|neq)|\$env:(computername|username|userdomain)\s*-(eq|ne|like|match)\s*[''"]|get-process\b[^\r\n]{0,200}\b(procmon|procexp|wireshark|fiddler|x64dbg|x32dbg|ollydbg|ida64|processhacker|systeminformer|pestudio|tcpview|autoruns|bunnyhunter)\b|tasklist\b[^\r\n]{0,120}(procmon|procexp|wireshark|fiddler|x64dbg|ollydbg|processhacker|pestudio|tcpview|autoruns)' }
        @{ Code = 'ANTI_FORENSICS'; Points = 30; Description = 'Borra o falsea rastros forenses (registros, diario USN, Prefetch, marcas de tiempo)'
           Pattern = '(?i)fsutil(\.exe)?"?\s+usn\s+deletejournal|fsutil(\.exe)?"?\s+(file\s+)?setshortname|\bsdelete(64)?(\.exe)?\b|\bcipher(\.exe)?"?\s+/w|wevtutil(\.exe)?"?\s+(cl|clear-log)\b|wevtutil(\.exe)?"?\s+sl\b[^\r\n]*/e:false|\b(clear|remove|limit)-eventlog\b|auditpol(\.exe)?"?\s+/(clear|remove)|\.(creationtime|lastwritetime|lastaccesstime)(utc)?\s*=\s*[^=]|\bsetfiletime\b|reg(\.exe)?"?\s+delete\b[^\r\n]*\\(bam|userassist|recentdocs|runmru|typedpaths|shellbags|bagmru|compatibility assistant|appcompatcache)\b|\b(del|erase|remove-item|ri|rm)\b[^\r\n]*\\(prefetch|recent|minidump)\\|\\amcache\.hve' }
        @{ Code = 'ADS_HIDING'; Points = 25; Description = 'Esconde o lanza datos desde un flujo alternativo NTFS (ADS)'
           Pattern = '(?i)\b(set|add|get)-content\b[^\r\n]*\s-stream\s|\b(type|more|copy|makecab|expand|esentutl|extrac32|findstr|certutil|wmic|start|rundll32|mshta|cscript|wscript|regsvr32|powershell)(\.exe)?"?\b[^\r\n]*\s"?[^\s:\\"/<>|]+\.\w{1,6}:(?=[^\\\s:"/<>|]*[a-z_])[^\\\s:"/<>|]+' }
    )
}
