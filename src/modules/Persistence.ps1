#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'persistence' de BunnyHunter (DFIR Toolkit) - Inspeccion de persistencia en Windows.
.DESCRIPTION
    Consulta de solo lectura sobre claves Run/RunOnce, gancho AutoRun de Command Processor,
    tareas programadas, carpetas de inicio, Winlogon (Shell/Userinit no estandar), IFEO Debugger,
    archivos desktop.ini y entradas huerfanas (entradas de autoarranque cuyo binario no existe en la ruta
    indicada) y suscripciones WMI permanentes (CommandLine y ActiveScript).
#>

function Get-BHWinlogonExtraPrograms {
    <#
    .SYNOPSIS
        Devuelve los programas de un valor Shell o Userinit de Winlogon que no son el predeterminado de Windows.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('Shell', 'Userinit')]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Value
    )

    $winDir = if (-not [string]::IsNullOrWhiteSpace($env:SystemRoot)) { $env:SystemRoot.TrimEnd('\') } else { 'C:\Windows' }
    $defaults = if ($Name -eq 'Shell') { @('explorer.exe', "$winDir\explorer.exe") } else { @('userinit.exe', "$winDir\system32\userinit.exe") }
    foreach ($part in $Value.Split(',')) {
        $token = $part.Trim()
        if ($token -eq '') { continue }
        $plain = [System.Environment]::ExpandEnvironmentVariables($token).Trim('"').Trim()
        if ($defaults -contains $plain) { continue }
        $token
    }
}

function Get-BHPersistence {
    [CmdletBinding()]
    param()

    Write-BHAuditEntry `
        -Module 'persistence' `
        -Function 'Get-BHPersistence' `
        -ActionRequested 'Consultar mecanismos de persistencia (Run, RunOnce, Tareas, Inicio, WMI, desktop.ini)' `
        -Status 'Started'

    $persistenceItems = New-Object System.Collections.Generic.List[PSObject]

    try {
        if ($Script:BHSession.UseSyntheticData) {
            $syn = Get-BHSyntheticState
            if ($null -ne $syn -and $null -ne $syn.PersistenceItems) {
                foreach ($item in $syn.PersistenceItems) {
                    $persistenceItems.Add([PSCustomObject]$item)
                }
                $Script:BHSession.PersistenceItems = @($persistenceItems)
                $null = Export-BHTxtAndCsv -Data @($persistenceItems) -BaseName '06_Persistence' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'persistence'

                Write-BHAuditEntry `
                    -Module 'persistence' `
                    -Function 'Get-BHPersistence' `
                    -ActionRequested 'Consultar mecanismos de persistencia (Modo Sintetico)' `
                    -Status 'Completed' `
                    -Result ("Entradas de persistencia cargadas: {0}" -f $persistenceItems.Count)
                return @($persistenceItems)
            }
            Invoke-BHThrowError -Code 'BH-1109' -Context 'Seccion PersistenceItems ausente en el JSON sintetico' -AuditModule 'persistence' -AuditFunction 'Get-BHPersistence' -AuditAction 'Consultar mecanismos de persistencia (Modo Sintetico)'
        }

        # Nombres de IOCs externos (entradas, tareas o binarios que coinciden se marcan como foco)
        $iocPersNames = @(Get-BHIocNameSet)

        # 1. Claves Run, RunOnce y Command Processor (AutoRun para scripts .cmd)
        $runKeys = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKCU:\SOFTWARE\Microsoft\Command Processor',
            'HKLM:\SOFTWARE\Microsoft\Command Processor'
        )

        foreach ($rk in $runKeys) {
            if (Test-BHPath -LiteralPath $rk) {
                try {
                    $props = Get-ItemProperty -LiteralPath $rk -ErrorAction Stop
                    if ($null -eq $props) { continue }
                    foreach ($prop in $props.PSObject.Properties) {
                        if ($prop.Name -notin @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider','CompletionChar','DefaultColor','EnableExtensions','PathCompletionChar')) {
                            if ($rk -imatch 'Command Processor' -and $prop.Name -ne 'AutoRun') { continue }
                            try {
                                $val = [string]$prop.Value
                                $binPath = Resolve-BHBinaryPathFromCommand -RawPathName $val
                                $exists = (-not [string]::IsNullOrWhiteSpace($binPath)) -and (Test-BHPath -LiteralPath $binPath -PathType Leaf)
                                $sig = if ($exists) { Get-BHFileSignatureInfo -FilePath $binPath } else { [PSCustomObject]@{ Status = 'FileNotFound'; SignerSubject = '' } }
                                $isBrowserMasq = (Test-BHBrowserMasqueradePath -Path $binPath) -or (Test-BHBrowserMasqueradePath -Path $val)
                                $isUnsigned = ($sig.Status -ne 'Valid')
                                $isScript = ($val -imatch '\.(cmd|bat|vbs|ps1)($|\s)')
                                $binLeaf = ''
                                if (-not [string]::IsNullOrWhiteSpace($binPath)) {
                                    try { $binLeaf = [System.IO.Path]::GetFileName($binPath).ToLowerInvariant() } catch { $binLeaf = ($binPath -split '[\\/]')[-1].ToLowerInvariant() }
                                }
                                $isIocEntry = ($iocPersNames.Count -gt 0 -and (($iocPersNames -contains ([string]$prop.Name).ToLowerInvariant()) -or (($binLeaf -ne '') -and ($iocPersNames -contains $binLeaf))))
                                $isFocus = ($prop.Name -imatch 'AutoRun' -or $isIocEntry -or $isBrowserMasq -or (-not $exists) -or ($isUnsigned -and ($isScript -or $val -imatch 'temp|appdata|programdata|users')))

                                $noteText = if (-not $exists) {
                                    'ALERTA AUTORUNS (FILE NOT FOUND): Entrada de persistencia apunta a un archivo que NO se encuentra en la ruta original (movido, eliminado o ruta no resoluble).'
                                } elseif ($isBrowserMasq) {
                                    'ALERTA CAMUFLAJE EN CARPETA DE NAVEGADOR: Persistencia apunta a una carpeta de navegador en AppData\Roaming.'
                                } elseif ($isUnsigned) {
                                    'ALERTA SIN FIRMA DIGITAL: Entrada de persistencia apunta a un ejecutable o script (.exe/.cmd/.dll) SIN FIRMA DIGITAL valida.'
                                } else {
                                    'Archivo presente en disco y firmado'
                                }

                                $persistenceItems.Add([PSCustomObject]@{
                                    Mechanism          = if ($rk -imatch 'Command Processor') { 'CommandProcessor_AutoRun_Hook' } else { 'Registry_Run_RunOnce' }
                                    Location           = $rk
                                    EntryName          = [string]$prop.Name
                                    CommandOrPath      = $val
                                    ResolvedBinaryPath = $binPath
                                    TargetFileExists   = [bool]$exists
                                    SignatureStatus    = $sig.Status
                                    SignerSubject      = $sig.SignerSubject
                                    ForensicFocusInterest = [bool]$isFocus
                                    AnalyticalNote     = $noteText
                                })
                            }
                            catch {
                                $null = Write-BHError -Code 'BH-1407' -AutoResolveCode -Domain 'Registry' -Context ("{0}\{1}" -f $rk, $prop.Name) -ErrorObject $_ -SilentConsole -AuditModule 'persistence' -TargetArtifact ("{0}\{1}" -f $rk, $prop.Name) -RecordIncompleteCoverage
                            }
                        }
                    }
                }
                catch {
                    $null = Write-BHError `
                        -Code 'BH-1408' `
                        -AutoResolveCode `
                        -Domain 'Registry' `
                        -Context $rk `
                        -ErrorObject $_ `
                        -SilentConsole `
                        -AuditModule 'persistence' `
                        -AuditFunction 'Get-BHPersistence' `
                        -AuditAction ("Leer clave de inicio '{0}'" -f $rk) `
                        -AuditStatus 'Skipped' `
                        -TargetArtifact $rk `
                        -RecordIncompleteCoverage
                }
            }
        }

        # 2. Carpetas de Inicio (Startup Folders) e inspeccion de desktop.ini
        $startupFolders = @(
            "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
            "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
        )

        foreach ($sf in $startupFolders) {
            if (Test-BHPath -LiteralPath $sf) {
                try {
                    $items = Get-ChildItem -LiteralPath $sf -Force -ErrorAction Stop
                    foreach ($it in $items) {
                        $sig = Get-BHFileSignatureInfo -FilePath $it.FullName
                        $note = 'Elemento en carpeta Startup'
                        $isFocus = ($it.Name -imatch '\.(cmd|bat|vbs|vbe|js|jse|ps1|hta|wsf|lnk|url|scr|pif)$' -or ($iocPersNames -contains $it.Name.ToLowerInvariant()))

                        if ($it.Name -ieq 'desktop.ini') {
                            $iniContent = ''
                            try {
                                $iniContent = (Get-Content -LiteralPath $it.FullName -Raw -ErrorAction Stop)
                            } catch {
                                $iniContent = ''
                                $null = Write-BHError `
                                    -Code 'BH-1302' `
                                    -AutoResolveCode `
                                    -Context $it.FullName `
                                    -ErrorObject $_ `
                                    -SilentConsole `
                                    -AuditModule 'persistence' `
                                    -AuditFunction 'Get-BHPersistence' `
                                    -AuditAction ("Leer contenido ini '{0}'" -f $it.FullName) `
                                    -AuditStatus 'Skipped' `
                                    -TargetArtifact $it.FullName `
                                    -RecordIncompleteCoverage
                            }
                            if ($iniContent -imatch 'CLSID|LocalizedResourceName|IconResource' -and $iniContent -notmatch '\.ShellClassInfo') {
                                $isFocus = $true
                                $note = 'desktop.ini con estructura no estandar; revisar si redirige CLSID o ejecutables.'
                            } else {
                                $note = 'desktop.ini presente en Startup; su mera presencia no demuestra relacion con el incidente.'
                            }
                        }

                        $persistenceItems.Add([PSCustomObject]@{
                            Mechanism          = 'Startup_Folder'
                            Location           = $sf
                            EntryName          = $it.Name
                            CommandOrPath      = $it.FullName
                            ResolvedBinaryPath = $it.FullName
                            TargetFileExists   = $true
                            SignatureStatus    = $sig.Status
                            SignerSubject      = $sig.SignerSubject
                            ForensicFocusInterest = [bool]$isFocus
                            AnalyticalNote     = $note
                        })
                    }
                }
                catch {
                    $null = Write-BHError -Code 'BH-1302' -AutoResolveCode -Context $sf -ErrorObject $_ -SilentConsole -AuditModule 'persistence' -TargetArtifact $sf -RecordIncompleteCoverage
                }
            }
        }

        # 3. Tareas Programadas no estandar o que invoquen scripts .cmd/.bat/rutas de usuario o binarios sin firma
        # Nota: las acciones de tipo ComHandler (muy comunes en \Microsoft\) NO tienen propiedad 'Execute';
        # bajo Set-StrictMode acceder a ella lanzaba una excepcion que anulaba TODA la enumeracion de tareas.
        $getTaskActionText = {
            param($TaskObj, [string]$Separator)
            $parts = New-Object System.Collections.Generic.List[string]
            foreach ($act in @($TaskObj.Actions)) {
                if ($null -eq $act) { continue }
                $exeProp = $act.PSObject.Properties['Execute']
                $argProp = $act.PSObject.Properties['Arguments']
                $exeVal = if ($null -ne $exeProp -and $null -ne $exeProp.Value) { [string]$exeProp.Value } else { '' }
                $argVal = if ($null -ne $argProp -and $null -ne $argProp.Value) { [string]$argProp.Value } else { '' }
                if (-not [string]::IsNullOrWhiteSpace($exeVal)) {
                    $parts.Add((("{0} {1}" -f $exeVal, $argVal).Trim()))
                }
                else {
                    $clsProp = $act.PSObject.Properties['ClassId']
                    $clsVal = if ($null -ne $clsProp -and $null -ne $clsProp.Value) { [string]$clsProp.Value } else { 'N/A' }
                    $parts.Add(("[ComHandler ClassId={0}]" -f $clsVal))
                }
            }
            return ($parts -join $Separator)
        }
        try {
            if (Get-Command -Name 'Get-ScheduledTask' -ErrorAction SilentlyContinue) {
                $tasks = try {
                    @(Get-ScheduledTask -ErrorAction Stop | Where-Object {
                        $_.TaskPath -notlike '\Microsoft\*' -or
                        ((& $getTaskActionText $_ ' ') -imatch '\.cmd|\.bat|appdata|programdata|\\temp\\|users\\| Add-MpPreference|Exclusion')
                    })
                }
                catch {
                    $null = Write-BHError -Code 'BH-1407' -AutoResolveCode -Context 'Persistence:ScheduledTasks' -ErrorObject $_ -SilentConsole -AuditModule 'persistence' -TargetArtifact 'Persistence:ScheduledTasks' -RecordIncompleteCoverage
                    @()
                }
                foreach ($t in $tasks) {
                  try {
                    $executeStr = (& $getTaskActionText $t '; ').Trim()
                    $isComHandlerOnly = ($executeStr -match '^\[ComHandler' -and $executeStr -notmatch ';')
                    $binPath = if ($isComHandlerOnly) { '' } else { Resolve-BHBinaryPathFromCommand -RawPathName $executeStr }
                    $exists = (-not [string]::IsNullOrWhiteSpace($binPath)) -and (Test-BHPath -LiteralPath $binPath -PathType Leaf)
                    $sig = if ($exists) { Get-BHFileSignatureInfo -FilePath $binPath } elseif ($isComHandlerOnly) { [PSCustomObject]@{ Status = 'NotApplicable'; SignerSubject = '' } } else { [PSCustomObject]@{ Status = 'FileNotFound'; SignerSubject = '' } }
                    $isUnsignedTask = ($sig.Status -notin @('Valid', 'NotApplicable'))
                    # Criterio de residuo de desinstalacion (analogo al de servicios del manual tecnico): binario ausente
                    # dentro de Program Files, sin scripts ni indicadores del caso -> no es foco de investigacion activa.
                    $isUninstallRemnant = ((-not $exists) -and (-not $isComHandlerOnly) -and $binPath -imatch '^[A-Z]:\\Program Files( \(x86\))?\\' -and $executeStr -notmatch '(?i)\.cmd|\.bat|\.vbs|\.ps1|powershell|cmd\.exe|mshta|rundll32|regsvr32')
                    $isFocus = if ($isUninstallRemnant) { $false } else {
                        ($iocPersNames -contains ([string]$t.TaskName).ToLowerInvariant()) -or
                        ($executeStr -imatch '\.cmd\b|\.bat\b') -or
                        (($executeStr -imatch 'appdata|programdata|\\temp\\') -and $isUnsignedTask) -or
                        ((-not $exists) -and (-not $isComHandlerOnly)) -or
                        $isUnsignedTask
                    }
                    if ($isComHandlerOnly) { $exists = $true }
                    $taskNote = if ($isUninstallRemnant) {
                        ("Estado: {0} | Residuo probable de software desinstalado (binario ausente en Program Files, sin scripts ni indicadores)" -f $t.State)
                    } elseif (-not $exists) {
                        ("Estado: {0} | [AUTORUNS FILE NOT FOUND - EL ARCHIVO SE MOVIO DE RUTA]" -f $t.State)
                    } elseif ($executeStr -imatch '\.cmd|\.bat') {
                        ("Estado: {0} | [CANDIDATO PRINCIPAL SCRIPT .CMD OFUSCADO RE-INYECTOR DE DEFENDER]" -f $t.State)
                    } elseif ($isUnsignedTask) {
                        ("Estado: {0} | [BINARIO O SCRIPT SIN FIRMA DIGITAL]" -f $t.State)
                    } else {
                        ("Estado de tarea: {0}" -f $t.State)
                    }

                    $persistenceItems.Add([PSCustomObject]@{
                        Mechanism          = 'Scheduled_Task'
                        Location           = [string]$t.TaskPath
                        EntryName          = [string]$t.TaskName
                        CommandOrPath      = $executeStr
                        ResolvedBinaryPath = $binPath
                        TargetFileExists   = [bool]$exists
                        SignatureStatus    = $sig.Status
                        SignerSubject      = $sig.SignerSubject
                        ForensicFocusInterest = [bool]$isFocus
                        AnalyticalNote     = $taskNote
                    })
                  }
                  catch {
                      $null = Write-BHError -Code 'BH-1407' -AutoResolveCode -Context ("ScheduledTask:{0}" -f $t.TaskName) -ErrorObject $_ -SilentConsole -AuditModule 'persistence' -TargetArtifact ("ScheduledTask:{0}" -f $t.TaskName) -RecordIncompleteCoverage
                  }
                }
            }
            else {
                $null = Write-BHError -Code 'BH-1010' -Context 'Get-ScheduledTask' -SilentConsole -AuditModule 'persistence' -TargetArtifact 'Persistence:ScheduledTasks' -RecordIncompleteCoverage
            }
        }
        catch {
            $null = Write-BHError `
                -Code 'BH-1407' `
                -AutoResolveCode `
                -Context 'Tareas programadas' `
                -ErrorObject $_ `
                -SilentConsole `
                -AuditModule 'persistence' `
                -AuditFunction 'Get-BHPersistence' `
                -AuditAction 'Consultar tareas programadas' `
                -AuditStatus 'Skipped' `
                -TargetArtifact 'Persistence:ScheduledTasks' `
                -RecordIncompleteCoverage
        }

        # 4. Winlogon (Shell / Userinit) e Image File Execution Options (Debugger): solo se registran valores NO estandar.
        # Se miran todos los usuarios con sesion cargada (no solo quien ejecuta la herramienta) y la directiva 'Shell'.
        $winlogonKeys = New-Object System.Collections.Generic.List[string]
        foreach ($wk in @(
            'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        )) { $winlogonKeys.Add($wk) }
        $loadedSids = @()
        try {
            $hiveErrors = $null
            $loadedSids = @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue -ErrorVariable hiveErrors | ForEach-Object { [string]$_.PSChildName } | Where-Object { $_ -notmatch '_Classes$' })
            if (@($hiveErrors).Count -gt 0) {
                Add-BHIncompleteCoverageRecord -Target 'Winlogon: HKEY_USERS' -Reason ("{0} usuario(s) cargado(s) no accesibles: {1}" -f @($hiveErrors).Count, @($hiveErrors)[0].Exception.Message) -Module 'persistence'
            }
            foreach ($wSid in $loadedSids) {
                $winlogonKeys.Add(("Registry::HKEY_USERS\{0}\Software\Microsoft\Windows NT\CurrentVersion\Winlogon" -f $wSid))
                $winlogonKeys.Add(("Registry::HKEY_USERS\{0}\Software\Microsoft\Windows\CurrentVersion\Policies\System" -f $wSid))
            }
            # Usuarios sin sesion iniciada: su registro no esta cargado y cargarlo modificaria el equipo analizado
            foreach ($wProfile in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction Stop)) {
                $wSid = [string]$wProfile.PSChildName
                if ($wSid -match '^S-1-(5-21|12-1)-[\d-]+$' -and $loadedSids -notcontains $wSid) {
                    Add-BHIncompleteCoverageRecord -Target ("Winlogon: usuario {0}" -f $wSid) -Reason 'NO VERIFICADO: el usuario no tiene la sesion iniciada y su registro no esta cargado; su valor Shell no se ha podido leer.' -Module 'persistence'
                }
            }
        }
        catch {
            Add-BHIncompleteCoverageRecord -Target 'Winlogon: usuarios' -Reason $_.Exception.Message -Module 'persistence'
        }
        foreach ($wk in $winlogonKeys) {
            if (-not (Test-BHPath -LiteralPath $wk)) { continue }
            try {
                $wProps = Get-ItemProperty -LiteralPath $wk -ErrorAction Stop
                if ($null -eq $wProps) { continue }
                $wNames = if ($wk -match '\\Policies\\System$') { @('Shell') } else { @('Shell', 'Userinit') }
                foreach ($wName in $wNames) {
                    $wProp = $wProps.PSObject.Properties[$wName]
                    if ($null -eq $wProp -or [string]::IsNullOrWhiteSpace([string]$wProp.Value)) { continue }
                    $wVal = ([string]$wProp.Value).Trim()
                    # Una entrada por cada programa anadido: con 'explorer.exe, malo.exe' hay que analizar malo.exe, no explorer.exe
                    foreach ($wExtra in @(Get-BHWinlogonExtraPrograms -Name $wName -Value $wVal)) {
                        $wBin = Resolve-BHBinaryPathFromCommand -RawPathName $wExtra
                        $wExists = (-not [string]::IsNullOrWhiteSpace($wBin)) -and (Test-BHPath -LiteralPath $wBin -PathType Leaf)
                        $wSig = if ($wExists) { Get-BHFileSignatureInfo -FilePath $wBin } else { [PSCustomObject]@{ Status = 'FileNotFound'; SignerSubject = '' } }
                        $persistenceItems.Add([PSCustomObject]@{
                            Mechanism          = 'Winlogon_Hijack'
                            Location           = $wk
                            EntryName          = $wName
                            CommandOrPath      = $wVal
                            ResolvedBinaryPath = $wBin
                            TargetFileExists   = [bool]$wExists
                            SignatureStatus    = $wSig.Status
                            SignerSubject      = $wSig.SignerSubject
                            ForensicFocusInterest = $true
                            AnalyticalNote     = ("ALERTA WINLOGON: '{0}' arranca '{1}' al iniciar sesion, ademas o en lugar del programa normal de Windows (T1547.004). Solo es normal en equipos en modo quiosco." -f $wName, $wExtra)
                        })
                    }
                }
            }
            catch {
                Add-BHIncompleteCoverageRecord -Target $wk -Reason $_.Exception.Message -Module 'persistence'
            }
        }
        $ifeoRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
        if (Test-BHPath -LiteralPath $ifeoRoot) {
            try {
                # Algunas subclaves de IFEO no son legibles sin elevacion: se enumera lo accesible en vez de abortar todo
                $ifeoErrors = $null
                $ifeoKeys = @(Get-ChildItem -LiteralPath $ifeoRoot -ErrorAction SilentlyContinue -ErrorVariable ifeoErrors)
                if (@($ifeoErrors).Count -gt 0) {
                    Add-BHIncompleteCoverageRecord -Target $ifeoRoot -Reason ("{0} subclave(s) IFEO no accesibles: {1}" -f @($ifeoErrors).Count, @($ifeoErrors)[0].Exception.Message) -Module 'persistence'
                }
                foreach ($ifeoKey in $ifeoKeys) {
                    try {
                        $ifeoProps = Get-ItemProperty -LiteralPath $ifeoKey.PSPath -ErrorAction Stop
                        if ($null -eq $ifeoProps) { continue }
                        $dbgProp = $ifeoProps.PSObject.Properties['Debugger']
                        if ($null -eq $dbgProp -or [string]::IsNullOrWhiteSpace([string]$dbgProp.Value)) { continue }
                        $dbgVal = [string]$dbgProp.Value
                        $dbgBin = Resolve-BHBinaryPathFromCommand -RawPathName $dbgVal
                        $dbgExists = (-not [string]::IsNullOrWhiteSpace($dbgBin)) -and (Test-BHPath -LiteralPath $dbgBin -PathType Leaf)
                        $dbgSig = if ($dbgExists) { Get-BHFileSignatureInfo -FilePath $dbgBin } else { [PSCustomObject]@{ Status = 'FileNotFound'; SignerSubject = '' } }
                        $persistenceItems.Add([PSCustomObject]@{
                            Mechanism          = 'IFEO_Debugger'
                            Location           = ("{0}\{1}" -f $ifeoRoot, $ifeoKey.PSChildName)
                            EntryName          = [string]$ifeoKey.PSChildName
                            CommandOrPath      = $dbgVal
                            ResolvedBinaryPath = $dbgBin
                            TargetFileExists   = [bool]$dbgExists
                            SignatureStatus    = $dbgSig.Status
                            SignerSubject      = $dbgSig.SignerSubject
                            ForensicFocusInterest = ($dbgSig.Status -ne 'Valid')
                            AnalyticalNote     = ("IFEO Debugger configurado para '{0}': el ejecutable indicado se lanza en lugar del original (tecnica de persistencia/secuestro T1546.012). Puede ser legitimo en herramientas de depuracion." -f $ifeoKey.PSChildName)
                        })
                    }
                    catch {
                        Add-BHIncompleteCoverageRecord -Target $ifeoKey.PSPath -Reason $_.Exception.Message -Module 'persistence'
                    }
                }
            }
            catch {
                Add-BHIncompleteCoverageRecord -Target $ifeoRoot -Reason $_.Exception.Message -Module 'persistence'
            }
        }

        # 5. Suscripciones WMI permanentes: ejecutan una orden o un script sin dejar nada en Run ni en tareas
        foreach ($wmiClass in @('CommandLineEventConsumer', 'ActiveScriptEventConsumer')) {
            try {
                foreach ($cons in @(Get-CimInstance -Namespace 'root/subscription' -ClassName $wmiClass -ErrorAction Stop)) {
                    $wmiCmd = if ($wmiClass -eq 'CommandLineEventConsumer') { ("{0} {1}" -f [string]$cons.ExecutablePath, [string]$cons.CommandLineTemplate).Trim() } else { ("{0} {1}" -f [string]$cons.ScriptFileName, [string]$cons.ScriptText).Trim() }
                    $wmiBin = if ($wmiClass -eq 'CommandLineEventConsumer') { Resolve-BHBinaryPathFromCommand -RawPathName $wmiCmd } else { [string]$cons.ScriptFileName }
                    $wmiExists = (-not [string]::IsNullOrWhiteSpace($wmiBin)) -and (Test-BHPath -LiteralPath $wmiBin -PathType Leaf)
                    $wmiSig = if ($wmiExists) { Get-BHFileSignatureInfo -FilePath $wmiBin } else { [PSCustomObject]@{ Status = 'NotApplicable'; SignerSubject = '' } }
                    $persistenceItems.Add([PSCustomObject]@{
                        Mechanism          = 'WMI_Subscription'
                        Location           = ("root/subscription:{0}" -f $wmiClass)
                        EntryName          = [string]$cons.Name
                        CommandOrPath      = $wmiCmd
                        ResolvedBinaryPath = $wmiBin
                        TargetFileExists   = $true
                        SignatureStatus    = $wmiSig.Status
                        SignerSubject      = $wmiSig.SignerSubject
                        ForensicFocusInterest = $true
                        AnalyticalNote     = 'Suscripcion WMI permanente que ejecuta codigo (T1546.003). Es poco habitual en equipos normales; algunos fabricantes y herramientas de administracion la usan.'
                    })
                }
            }
            catch {
                $wmiSubCode = if (-not (Test-BHIsAdmin)) { 'BH-1008' } else { 'BH-1401' }
                $null = Write-BHError -Code $wmiSubCode -AutoResolveCode -Context ("WMI root/subscription:{0}" -f $wmiClass) -ErrorObject $_ -SilentConsole -AuditModule 'persistence' -TargetArtifact ("WMI root/subscription:{0}" -f $wmiClass) -RecordIncompleteCoverage
            }
        }

        $Script:BHSession.PersistenceItems = @($persistenceItems)
        $null = Export-BHTxtAndCsv -Data @($persistenceItems) -BaseName '06_Persistence' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'persistence'

        Write-BHAuditEntry `
            -Module 'persistence' `
            -Function 'Get-BHPersistence' `
            -ActionRequested 'Consultar mecanismos de persistencia' `
            -Status 'Completed' `
            -Result ("Entradas de persistencia inventariadas: {0}" -f $persistenceItems.Count)

        return @($persistenceItems)
    }
    catch {
        $errInfo = Write-BHError `
            -Code 'BH-1407' `
            -AutoResolveCode `
            -ErrorObject $_ `
            -SilentConsole `
            -AuditModule 'persistence' `
            -AuditFunction 'Get-BHPersistence' `
            -AuditAction 'Consultar mecanismos de persistencia' `
            -AuditStatus 'Failed'
        throw ("{0} Que hacer: {1} (Ver {2})" -f $errInfo.DisplayLine, $errInfo.Action, $errInfo.DocAnchor)
    }
}
