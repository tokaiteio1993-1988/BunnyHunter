#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'rootkit' de BunnyHunter (DFIR Toolkit) - Rootkits, programas que se esconden o se autoeliminan
    y bombas logicas.
.DESCRIPTION
    Un rootkit se delata cuando dos formas de mirar lo mismo no coinciden (vista cruzada):
      - Procesos: lista de Windows, WMI y apertura directa de cada PID posible.
      - Controladores: modulos cargados en el nucleo frente a los registrados como servicio, su firma y su archivo.
      - Tareas: Registro (TaskCache) frente al Programador de tareas (tecnica Tarrask: tarea sin descriptor).
      - Registro: nombres con caracter nulo, invisibles para regedit.
      - Archivos: hijos de carpetas clave segun la MFT leida en bruto frente a lo que devuelve la API (solo Administrador).
    Autoeliminacion: procesos que se ejecutan desde un archivo ya borrado, programas ejecutados (BAM,
    Compatibility Assistant) que ya no existen, borrados programados para el reinicio, ejecutables borrados
    segun el diario USN (cruzados con Prefetch y BAM), registros de eventos vaciados y diario USN recreado.
    Bombas logicas: tareas con disparo diferido o por evento que lanzan scripts o acciones destructivas,
    tareas que se borran al caducar y filtros WMI con disparadores de fecha u hora.
    Solo lectura. Lo que no se puede comprobar (sin Administrador, sin componente nativo) es NO VERIFICADO.
#>

function Test-BHUserWritablePath {
    param([string]$Path, [regex]$Rx)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    return $Rx.IsMatch($Path)
}

function ConvertFrom-BHKernelPath {
    # \SystemRoot\..., \??\C:\..., \Windows\..., System32\... y \Device\HarddiskVolumeN\... a ruta Win32
    param([string]$RawPath, [hashtable]$DeviceMap)
    if ([string]::IsNullOrWhiteSpace($RawPath)) { return '' }
    $sysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
    $sysDrive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
    $p = $RawPath.Trim().Trim('"')
    if ($p -match '^(?i)\\SystemRoot\\') { return $sysRoot + $p.Substring(11) }
    if ($p -match '^(?i)%SystemRoot%\\') { return $sysRoot + $p.Substring(12) }
    if ($p -match '^\\\?\?\\') { return $p.Substring(4) }
    if ($p -match '^\\\\\?\\') { return $p.Substring(4) }
    if ($p -match '^(?i)\\Windows\\') { return $sysDrive + $p }
    if ($p -match '^(?i)System32\\') { return Join-Path -Path $sysRoot -ChildPath $p }
    if ($p -match '^(?i)(\\Device\\[^\\]+)(\\.*)$') {
        $dev = $Matches[1]; $rest = $Matches[2]
        if ($null -ne $DeviceMap -and $DeviceMap.ContainsKey($dev)) { return $DeviceMap[$dev] + $rest }
        return $p
    }
    if ($p -notmatch '^[A-Za-z]:\\' -and $p -notmatch '^\\') { return Join-Path -Path (Join-Path -Path $sysRoot -ChildPath 'System32\drivers') -ChildPath $p }
    return [System.Environment]::ExpandEnvironmentVariables($p)
}

function Get-BHDeviceMap {
    $map = @{}
    if (Import-BHNative) {
        $d = [BunnyHunter.Native.PathTools]::DeviceToDriveMap()
        foreach ($k in $d.Keys) { $map[$k] = $d[$k] }
    }
    return $map
}

function Get-BHRootkitProcessFindings {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][hashtable]$Catalog)

    $out = New-Object System.Collections.Generic.List[object]
    $pseudo = @($Catalog['PseudoProcessNames'])
    $apiSet = @{}
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { $apiSet[[int]$p.Id] = [string]$p.ProcessName }
    $wmiMap = @{}
    try {
        foreach ($w in @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)) { $wmiMap[[int]$w.ProcessId] = $w }
    }
    catch {
        $null = Write-BHError -Code 'BH-1401' -AutoResolveCode -Context 'Win32_Process (vista cruzada)' -ErrorObject $_ -SilentConsole -AuditModule 'rootkit' -TargetArtifact 'Win32_Process' -RecordIncompleteCoverage
    }

    $probeMap = @{}
    if (Import-BHNative) {
        $maxPid = [Math]::Max([int]$Catalog['MaxPidToProbe'], ((@($apiSet.Keys) + @($wmiMap.Keys) | Measure-Object -Maximum).Maximum + 8192))
        foreach ($pr in [BunnyHunter.Native.ProcessProbe]::Scan([int]$maxPid)) { if (-not $pr.Terminated) { $probeMap[[int]$pr.Pid] = $pr } }

        foreach ($procId in @($probeMap.Keys)) {
            if ($procId -le 4) { continue }
            $inApi = $apiSet.ContainsKey($procId)
            $inWmi = $wmiMap.ContainsKey($procId)
            if ($inApi -and $inWmi) { continue }
            # Segunda comprobacion para descartar procesos que nacen o mueren entre una vista y otra
            Start-Sleep -Milliseconds 150
            $again = [BunnyHunter.Native.ProcessProbe]::Probe($procId)
            if ($null -eq $again -or $again.Terminated) { continue }
            $apiNow = $null -ne (Get-Process -Id $procId -ErrorAction SilentlyContinue)
            $wmiNow = $null -ne (Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId = {0}" -f $procId) -ErrorAction SilentlyContinue)
            if ($apiNow -and $wmiNow) { continue }
            $img = if ($again.ImagePath) { [string]$again.ImagePath } else { '(imagen no legible)' }
            if (-not $apiNow -and -not $wmiNow) {
                $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Vista cruzada de procesos' -Technique 'PROCESO_OCULTO' -Severity 'Alta' -Mitre 'T1014' -Target ("PID {0} ({1})" -f $procId, $img) -Detail 'El proceso existe (se puede abrir por su numero) pero no aparece ni en la lista de Windows ni en WMI: algo filtra la enumeracion de procesos.' -SignalGroup 'ROOTKIT_HIDING'))
            }
            else {
                $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Vista cruzada de procesos' -Technique 'DISCREPANCIA_VISTAS_PROCESO' -Severity 'Media' -Mitre 'T1014' -Target ("PID {0} ({1})" -f $procId, $img) -Detail ("El proceso aparece en {0} pero no en {1}." -f $(if ($apiNow) { 'la lista de Windows' } else { 'WMI' }), $(if ($apiNow) { 'WMI' } else { 'la lista de Windows' })) -SignalGroup 'ROOTKIT_HIDING'))
            }
        }
    }
    else {
        Add-BHIncompleteCoverageRecord -Target 'Procesos por apertura directa de PID' -Reason 'NO VERIFICADO: componente nativo no disponible' -Module 'rootkit'
    }

    # Procesos que se ejecutan desde un archivo que ya no existe (autoborrado tras arrancar, o vaciado de proceso)
    $seen = @{}
    $candidates = New-Object System.Collections.Generic.List[object]
    foreach ($w in $wmiMap.Values) { $candidates.Add(@([int]$w.ProcessId, [string]$w.Name, [string]$w.ExecutablePath)) }
    foreach ($pr in $probeMap.Values) { if (-not $wmiMap.ContainsKey([int]$pr.Pid) -or [string]::IsNullOrWhiteSpace([string]$wmiMap[[int]$pr.Pid].ExecutablePath)) { $candidates.Add(@([int]$pr.Pid, '', [string]$pr.ImagePath)) } }
    foreach ($c in $candidates) {
        $procId = $c[0]; $pname = $c[1]; $path = $c[2]
        if ([string]::IsNullOrWhiteSpace($path) -or $pseudo -contains $pname -or $seen.ContainsKey($procId)) { continue }
        $seen[$procId] = $true
        $exists = if ($null -ne $Script:BHNativeState -and $Script:BHNativeState.Loaded) { [BunnyHunter.Native.PathTools]::Exists($path) } else { Test-Path -LiteralPath $path -PathType Leaf }
        if ($exists) { continue }
        if ($null -eq (Get-Process -Id $procId -ErrorAction SilentlyContinue) -and ($null -eq $Script:BHNativeState -or -not $Script:BHNativeState.Loaded -or $null -eq [BunnyHunter.Native.ProcessProbe]::Probe($procId))) { continue }
        $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Autoeliminacion' -Technique 'PROCESO_SIN_ARCHIVO' -Severity 'Alta' -Mitre 'T1070.004' -Target ("PID {0} ({1})" -f $procId, $path) -Detail 'El proceso sigue en marcha pero su ejecutable ya no existe en disco: se borro a si mismo tras arrancar o se sustituyo en memoria. Para recuperarlo use [17] sobre la ruta (MFT o copias sombra).' -SignalGroup 'SELF_DELETE_TRACES'))
    }
    return @($out)
}

function Get-BHRootkitDriverFindings {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][hashtable]$Catalog)

    $out = New-Object System.Collections.Generic.List[object]
    $devMap = Get-BHDeviceMap

    # Controladores registrados en el Registro (tipos 1 y 2)
    $regDrivers = @{}
    $regByLeaf = @{}
    $svcRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    foreach ($k in @(Get-ChildItem -LiteralPath $svcRoot -ErrorAction SilentlyContinue)) {
        $type = 0
        $tv = $k.GetValue('Type', $null)
        if ($null -ne $tv) { [void][int]::TryParse([string]$tv, [ref]$type) }
        if ($type -notin @(1, 2)) { continue }
        $img = [string]$k.GetValue('ImagePath', '', 'DoNotExpandEnvironmentNames')
        $resolved = if ($img) { ConvertFrom-BHKernelPath -RawPath $img -DeviceMap $devMap } else { Join-Path -Path $(if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }) -ChildPath ("System32\drivers\{0}.sys" -f $k.PSChildName) }
        $regDrivers[$k.PSChildName.ToLowerInvariant()] = @{ Image = $img; Resolved = $resolved; Start = $k.GetValue('Start', $null) }
        $leaf = ($resolved -split '\\')[-1].ToLowerInvariant()
        $regByLeaf[$leaf] = $k.PSChildName
        $regByLeaf[$resolved.ToLowerInvariant()] = $k.PSChildName
    }

    # Controladores ocultos al Administrador de control de servicios
    try {
        Add-Type -AssemblyName System.ServiceProcess -ErrorAction Stop
        $scmNames = @{}
        foreach ($d in [System.ServiceProcess.ServiceController]::GetDevices()) { $scmNames[$d.ServiceName.ToLowerInvariant()] = $true }
        foreach ($n in @($regDrivers.Keys)) {
            $info = $regDrivers[$n]
            if ($scmNames.ContainsKey($n)) { continue }
            if ([string]::IsNullOrWhiteSpace([string]$info.Image) -or $null -eq $info.Start -or [int]$info.Start -gt 3) { continue }
            $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Vista cruzada de controladores' -Technique 'DRIVER_OCULTO_AL_SCM' -Severity 'Media' -Mitre 'T1014' -Target ("{0} ({1})" -f $n, $info.Image) -Detail 'El controlador esta registrado y se carga al arrancar, pero el Administrador de servicios no lo lista.' -SignalGroup 'ROOTKIT_HIDING'))
        }
    }
    catch {
        $null = Write-BHError -Code 'BH-2005' -AutoResolveCode -Context 'ServiceController.GetDevices' -ErrorObject $_ -SilentConsole -AuditModule 'rootkit' -TargetArtifact 'Controladores (SCM)' -RecordIncompleteCoverage
    }

    # Modulos realmente cargados en el nucleo
    if (-not $Script:BHSession.IsAdmin) {
        $null = Write-BHError -Code 'BH-2004' -Context 'Modulos cargados en el nucleo (EnumDeviceDrivers)' -SilentConsole -AuditModule 'rootkit' -TargetArtifact 'Kernel modules' -RecordIncompleteCoverage
        return @($out)
    }
    if (-not (Import-BHNative)) {
        Add-BHIncompleteCoverageRecord -Target 'Modulos cargados en el nucleo' -Reason 'NO VERIFICADO: componente nativo no disponible' -Module 'rootkit'
        return @($out)
    }
    foreach ($m in [BunnyHunter.Native.DriverProbe]::Enumerate()) {
        $path = ConvertFrom-BHKernelPath -RawPath ([string]$m.RawPath) -DeviceMap $devMap
        if ([string]::IsNullOrWhiteSpace($path)) { continue }
        $leaf = ($path -split '\\')[-1].ToLowerInvariant()
        $registered = $regByLeaf.ContainsKey($path.ToLowerInvariant()) -or $regByLeaf.ContainsKey($leaf)
        if (-not [BunnyHunter.Native.PathTools]::Exists($path)) {
            $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Vista cruzada de controladores' -Technique 'DRIVER_SIN_ARCHIVO' -Severity 'Alta' -Mitre 'T1014' -Target ("{0} en {1} ({2})" -f $m.BaseName, $m.BaseAddress, $path) -Detail 'Hay un controlador cargado en el nucleo cuyo archivo no existe: se borro tras cargarse o se esconde del sistema de archivos.' -SignalGroup 'ROOTKIT_HIDING'))
            continue
        }
        $sig = Get-BHFileSignatureInfo -FilePath $path
        $signed = ([string]$sig.Status -eq 'Valid')
        $isMs = ([string]$sig.SignerSubject -match '(?i)O=Microsoft')
        if (-not $signed) {
            $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Vista cruzada de controladores' -Technique 'DRIVER_CARGADO_SIN_FIRMA' -Severity 'Alta' -Mitre 'T1014' -Target $path -Detail ("Controlador cargado en el nucleo sin firma valida (estado {0}){1}." -f $sig.Status, $(if ($registered) { '' } else { ' y sin servicio registrado que lo cargue' })) -SignalGroup 'ROOTKIT_HIDING'))
        }
        elseif (-not $registered -and -not $isMs) {
            $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Vista cruzada de controladores' -Technique 'DRIVER_NO_REGISTRADO' -Severity 'Media' -Mitre 'T1014' -Target $path -Detail ("Controlador firmado por '{0}' cargado sin ningun servicio registrado que lo cargue (posible carga manual)." -f $sig.SignerSubject) -SignalGroup 'ROOTKIT_HIDING'))
        }
    }
    return @($out)
}

function Get-BHRootkitTaskFindings {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][hashtable]$Catalog)

    $out = New-Object System.Collections.Generic.List[object]
    $treeRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
    $visible = @{}
    try {
        foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) { $visible[([string]$t.TaskPath + [string]$t.TaskName).ToLowerInvariant()] = $true }
    }
    catch {
        $null = Write-BHError -Code 'BH-2005' -AutoResolveCode -Context 'Get-ScheduledTask (vista cruzada)' -ErrorObject $_ -SilentConsole -AuditModule 'rootkit' -TargetArtifact 'Programador de tareas' -RecordIncompleteCoverage
        return @()
    }
    $errs = $null
    $keys = @(Get-ChildItem -LiteralPath $treeRoot -Recurse -ErrorAction SilentlyContinue -ErrorVariable errs)
    if (@($errs).Count -gt 0) {
        $null = Write-BHError -Code 'BH-2004' -Context ("TaskCache\Tree: {0} clave(s) no legibles" -f @($errs).Count) -SilentConsole -AuditModule 'rootkit' -TargetArtifact $treeRoot -RecordIncompleteCoverage
    }
    $tasksDir = Join-Path -Path $(if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }) -ChildPath 'System32\Tasks'
    foreach ($k in $keys) {
        $names = @($k.GetValueNames())
        if ($names -notcontains 'Id') { continue }
        $rel = $k.Name -replace '(?i)^.*\\TaskCache\\Tree', ''
        $taskPath = ($rel -replace '\\[^\\]+$', '') + '\'
        $taskFull = $rel.ToLowerInvariant()
        $shown = ConvertTo-BHPrintablePath $rel
        if ($names -notcontains 'SD') {
            $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Vista cruzada de tareas' -Technique 'TAREA_SIN_DESCRIPTOR' -Severity 'Alta' -Mitre 'T1053.005' -Target $shown -Detail 'La tarea existe en el Registro pero se le ha borrado el descriptor de seguridad (tecnica Tarrask): sigue ejecutandose y no aparece en el Programador de tareas ni en schtasks.' -SignalGroup 'ROOTKIT_HIDING'))
        }
        elseif (-not $visible.ContainsKey($taskFull)) {
            $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Vista cruzada de tareas' -Technique 'TAREA_INVISIBLE' -Severity 'Alta' -Mitre 'T1053.005' -Target $shown -Detail 'La tarea esta en el Registro pero el Programador de tareas no la devuelve.' -SignalGroup 'ROOTKIT_HIDING'))
        }
        $idx = $k.GetValue('Index', $null)
        if ($null -ne $idx -and [string]$idx -eq '0') {
            $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Vista cruzada de tareas' -Technique 'TAREA_INDICE_CERO' -Severity 'Media' -Mitre 'T1053.005' -Target $shown -Detail 'La tarea tiene Index = 0 en el Registro, un cambio usado para esconderla de las herramientas.' -SignalGroup 'ROOTKIT_HIDING'))
        }
        $xml = Join-Path -Path $tasksDir -ChildPath $rel.TrimStart('\')
        if (-not (Test-Path -LiteralPath $xml -PathType Leaf) -and $taskPath -notmatch '(?i)^\\Microsoft\\') {
            $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Vista cruzada de tareas' -Technique 'TAREA_SIN_XML' -Severity 'Media' -Mitre 'T1070.004' -Target $shown -Detail ("La tarea esta registrada pero su archivo de definicion no existe en '{0}': se borro para no dejar rastro legible." -f $xml) -SignalGroup 'ROOTKIT_HIDING'))
        }
    }
    return @($out)
}

function Get-BHRootkitRegistryNullFindings {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][hashtable]$Catalog)

    $out = New-Object System.Collections.Generic.List[object]
    $nul = [string][char]0
    foreach ($kp in @($Catalog['NullNameRegistryKeys'])) {
        if (-not (Test-Path -LiteralPath $kp)) { continue }
        try {
            $key = Get-Item -LiteralPath $kp -ErrorAction Stop
            foreach ($vn in @($key.GetValueNames())) {
                if ($vn.Contains($nul)) {
                    $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Registro invisible' -Technique 'VALOR_CON_NULO' -Severity 'Alta' -Mitre 'T1112' -Target ("{0} -> {1}" -f $kp, (ConvertTo-BHPrintablePath $vn)) -Detail 'Nombre de valor con un caracter nulo: regedit no lo muestra ni lo puede borrar, pero Windows lo usa.' -Evidence (ConvertTo-BHPrintablePath ([string]$key.GetValue($vn, ''))) -SignalGroup 'ROOTKIT_HIDING'))
                }
            }
            foreach ($sn in @($key.GetSubKeyNames())) {
                if ($sn.Contains($nul)) {
                    $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Registro invisible' -Technique 'CLAVE_CON_NULO' -Severity 'Alta' -Mitre 'T1112' -Target ("{0}\{1}" -f $kp, (ConvertTo-BHPrintablePath $sn)) -Detail 'Subclave con un caracter nulo en el nombre: invisible para regedit.' -SignalGroup 'ROOTKIT_HIDING'))
                }
            }
        }
        catch {
            $null = Write-BHError -Code 'BH-1408' -AutoResolveCode -Domain 'Registry' -Context $kp -ErrorObject $_ -SilentConsole -AuditModule 'rootkit' -TargetArtifact $kp -RecordIncompleteCoverage
        }
    }
    return @($out)
}

function Get-BHRawNtfsCrossViewFindings {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][hashtable]$Catalog)

    $out = New-Object System.Collections.Generic.List[object]
    if (-not [bool]$Catalog['RawNtfsCrossView']) {
        Add-BHIncompleteCoverageRecord -Target 'Vista cruzada de archivos (MFT)' -Reason 'Desactivada en config\EvasionSignatures.psd1 (RawNtfsCrossView = $false)' -Module 'rootkit'
        return @()
    }
    if (-not $Script:BHSession.IsAdmin) {
        $null = Write-BHError -Code 'BH-2004' -Context 'Vista cruzada de archivos con la MFT en bruto' -SilentConsole -AuditModule 'rootkit' -TargetArtifact 'MFT' -RecordIncompleteCoverage
        return @()
    }
    if (-not (Import-BHNative)) {
        Add-BHIncompleteCoverageRecord -Target 'Vista cruzada de archivos (MFT)' -Reason 'NO VERIFICADO: componente nativo no disponible' -Module 'rootkit'
        return @()
    }

    # Carpetas a comparar, agrupadas por unidad
    $dirs = New-Object System.Collections.Generic.List[string]
    $profiles = @(Get-BHProfileDirectories)
    foreach ($t in @($Catalog['RawCrossViewDirs'])) {
        if ($t -match '(?i)%PROFILE%') {
            foreach ($pr in $profiles) { $dirs.Add(($t -replace '(?i)%PROFILE%', $pr.Replace('$', '$$'))) }
        }
        else { $dirs.Add((Resolve-BHPathTemplate -Template $t)) }
    }
    $byDrive = @{}
    foreach ($d in $dirs) {
        $dd = $d.TrimEnd('\')
        if ($dd.Length -eq 2) { $dd += '\' }
        if ($dd -notmatch '^[A-Za-z]:\\' -or -not [BunnyHunter.Native.PathTools]::Exists($dd)) { continue }
        $serial = [uint32]0
        $rec = [BunnyHunter.Native.PathTools]::GetFileRecordNumber($dd, [ref]$serial)
        if ($rec -lt 0) {
            Add-BHIncompleteCoverageRecord -Target $dd -Reason 'No se pudo obtener su numero de registro MFT; no se compara' -Module 'rootkit'
            continue
        }
        $letter = [char]::ToUpperInvariant($dd[0])
        if (-not $byDrive.ContainsKey($letter)) { $byDrive[$letter] = @{} }
        $byDrive[$letter][[long]$rec] = $dd
    }

    foreach ($letter in @($byDrive.Keys)) {
        $map = $byDrive[$letter]
        $reader = $null
        try {
            $reader = New-Object BunnyHunter.Native.NtfsReader($letter)
            $children = $reader.ScanChildren([long[]]@($map.Keys))
            $byParent = @{}
            foreach ($c in $children) {
                if ($c.RecordNumber -lt 24 -or $c.Name -eq '.') { continue }
                $pk = [long]$c.ParentRecord
                if (-not $byParent.ContainsKey($pk)) { $byParent[$pk] = New-Object System.Collections.Generic.List[object] }
                $byParent[$pk].Add($c)
            }
            foreach ($pk in @($map.Keys)) {
                $dirPath = $map[$pk]
                $api = [BunnyHunter.Native.DirectoryWalker]::Walk($dirPath, 1, 500000, 60000, $false, 0, 0)
                $apiNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($e in $api.Entries) { [void]$apiNames.Add([string]$e.Name) }
                if (-not $byParent.ContainsKey($pk)) { continue }
                foreach ($c in $byParent[$pk]) {
                    if ($apiNames.Contains([string]$c.Name)) { continue }
                    $childPath = (Join-Path -Path $dirPath -ChildPath ([string]$c.Name))
                    $shown = ConvertTo-BHPrintablePath $childPath
                    if ([BunnyHunter.Native.PathTools]::Exists($childPath)) {
                        $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Vista cruzada de archivos (MFT)' -Technique 'OCULTO_EN_LISTADO' -Severity 'Alta' -Mitre 'T1014' -Target $shown -Detail ("Existe y se puede abrir, pero no aparece al listar la carpeta (registro MFT {0}): algo filtra el listado de archivos." -f $c.RecordNumber) -SignalGroup 'ROOTKIT_HIDING'))
                    }
                    else {
                        $recNow = $null
                        try { $recNow = $reader.ReadRecord([long]$c.RecordNumber) } catch { $recNow = $null }
                        if ($null -ne $recNow -and $recNow.InUse) {
                            $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Vista cruzada de archivos (MFT)' -Technique 'ARCHIVO_OCULTO_API' -Severity 'Alta' -Mitre 'T1014' -Target $shown -Detail ("La MFT tiene este {0} en uso (registro {1}) pero Windows dice que no existe: se oculta al sistema de archivos. Recuperelo con [17]." -f $(if ($c.IsDirectory) { 'directorio' } else { 'archivo' }), $c.RecordNumber) -SignalGroup 'ROOTKIT_HIDING'))
                        }
                    }
                }
            }
        }
        catch {
            $null = Write-BHError -Code 'BH-2007' -AutoResolveCode -Context ("Volumen {0}:" -f $letter) -ErrorObject $_ -SilentConsole -AuditModule 'rootkit' -TargetArtifact ("{0}:" -f $letter) -RecordIncompleteCoverage
        }
        finally {
            if ($null -ne $reader) { $reader.Dispose() }
        }
    }
    return @($out)
}

function Get-BHSelfDeleteFindings {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][hashtable]$Catalog)

    $out = New-Object System.Collections.Generic.List[object]
    $rxUser = [regex]$Catalog['UserWritablePathRegex']
    $rxExt = [regex]$Catalog['SelfDeleteExtensionRegex']
    $rxNoise = [regex]$Catalog['UsnNoisePathRegex']
    $native = Import-BHNative
    $devMap = Get-BHDeviceMap

    # 1. Borrados programados para el proximo reinicio (MoveFileEx con destino vacio)
    try {
        $sm = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
        foreach ($vn in @('PendingFileRenameOperations', 'PendingFileRenameOperations2')) {
            $prop = $sm.PSObject.Properties[$vn]
            if ($null -eq $prop -or $null -eq $prop.Value) { continue }
            $vals = @($prop.Value)
            for ($i = 0; $i + 1 -lt $vals.Count; $i += 2) {
                $src = ([string]$vals[$i]) -replace '^\\\?\?\\', ''
                $dst = [string]$vals[$i + 1]
                if (-not [string]::IsNullOrWhiteSpace($dst) -or [string]::IsNullOrWhiteSpace($src)) { continue }
                $suspicious = $rxExt.IsMatch($src) -and (Test-BHUserWritablePath -Path $src -Rx $rxUser)
                $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Autoeliminacion' -Technique 'BORRADO_AL_REINICIAR' -Severity $(if ($suspicious) { 'Media' } else { 'Baja' }) -Mitre 'T1070.004' -Target (ConvertTo-BHPrintablePath $src) -Detail 'Windows borrara este archivo en el proximo reinicio (borrado programado). Si es un ejecutable o script de usuario, es una forma tipica de autoeliminarse. Recuperelo con [17] antes de reiniciar.' -SignalGroup $(if ($suspicious) { 'SELF_DELETE_TRACES' } else { '' })))
            }
        }
    }
    catch {
        $null = Write-BHError -Code 'BH-1408' -AutoResolveCode -Domain 'Registry' -Context 'PendingFileRenameOperations' -ErrorObject $_ -SilentConsole -AuditModule 'rootkit' -TargetArtifact 'Session Manager' -RecordIncompleteCoverage
    }

    # 2. Programas ejecutados que ya no existen (BAM/DAM y Compatibility Assistant)
    $executedNames = @{}
    foreach ($bamRoot in @('HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings', 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\UserSettings')) {
        if (-not (Test-Path -LiteralPath $bamRoot)) { continue }
        $errs = $null
        foreach ($sidKey in @(Get-ChildItem -LiteralPath $bamRoot -ErrorAction SilentlyContinue -ErrorVariable errs)) {
            foreach ($vn in @($sidKey.GetValueNames())) {
                if ($vn -notmatch '^\\Device\\') { continue }
                $path = ConvertFrom-BHKernelPath -RawPath $vn -DeviceMap $devMap
                $leafName = ($path -split '\\')[-1]
                $whenUtc = ''
                $raw = $sidKey.GetValue($vn, $null)
                if ($raw -is [byte[]] -and $raw.Length -ge 8) {
                    try { $whenUtc = [DateTime]::FromFileTimeUtc([BitConverter]::ToInt64($raw, 0)).ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { $whenUtc = '' }
                }
                $executedNames[$leafName.ToUpperInvariant()] = $whenUtc
                if ($path -match '^\\Device\\') { continue }
                $exists = if ($native) { [BunnyHunter.Native.PathTools]::Exists($path) } else { Test-Path -LiteralPath $path }
                if ($exists) { continue }
                $suspicious = (Test-BHUserWritablePath -Path $path -Rx $rxUser) -and -not $rxNoise.IsMatch($path)
                $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Autoeliminacion' -Technique 'EJECUTADO_Y_DESAPARECIDO' -Severity $(if ($suspicious) { 'Media' } else { 'Baja' }) -Mitre 'T1070.004' -Target (ConvertTo-BHPrintablePath $path) -Detail ("Windows registro que este programa se ejecuto{0}, pero ya no existe en disco." -f $(if ($whenUtc) { ' el ' + $whenUtc } else { '' })) -SignalGroup $(if ($suspicious) { 'SELF_DELETE_TRACES' } else { '' }) -TimestampUtc $whenUtc))
            }
        }
        if (@($errs).Count -gt 0) {
            $null = Write-BHError -Code 'BH-2004' -Context ("BAM: {0} clave(s) no legibles" -f @($errs).Count) -SilentConsole -AuditModule 'rootkit' -TargetArtifact $bamRoot -RecordIncompleteCoverage
        }
    }
    $pca = 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store'
    if (Test-Path -LiteralPath $pca) {
        $k = Get-Item -LiteralPath $pca -ErrorAction SilentlyContinue
        if ($null -ne $k) {
            foreach ($vn in @($k.GetValueNames())) {
                if ($vn -notmatch '^[A-Za-z]:\\') { continue }
                $executedNames[(($vn -split '\\')[-1]).ToUpperInvariant()] = ''
                $exists = if ($native) { [BunnyHunter.Native.PathTools]::Exists($vn) } else { Test-Path -LiteralPath $vn }
                if ($exists) { continue }
                $suspicious = (Test-BHUserWritablePath -Path $vn -Rx $rxUser) -and -not $rxNoise.IsMatch($vn)
                $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Autoeliminacion' -Technique 'EJECUTADO_Y_DESAPARECIDO' -Severity $(if ($suspicious) { 'Media' } else { 'Baja' }) -Mitre 'T1070.004' -Target (ConvertTo-BHPrintablePath $vn) -Detail 'El Asistente de compatibilidad registro la ejecucion de este programa, que ya no existe en disco.' -SignalGroup $(if ($suspicious) { 'SELF_DELETE_TRACES' } else { '' })))
            }
        }
    }

    # 3. Prefetch (nombres de ejecutables lanzados) para corroborar borrados del diario USN
    $prefetchNames = @{}
    $pfDir = Join-Path -Path $(if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }) -ChildPath 'Prefetch'
    try {
        foreach ($pf in @(Get-ChildItem -LiteralPath $pfDir -Filter '*.pf' -File -ErrorAction Stop)) {
            $m = [regex]::Match($pf.Name, '^(.+)-[0-9A-F]{8}\.pf$')
            if ($m.Success) { $prefetchNames[$m.Groups[1].Value.ToUpperInvariant()] = $pf.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') }
        }
    }
    catch {
        $null = Write-BHError -Code 'BH-1302' -AutoResolveCode -Context ("Prefetch: {0}" -f $pfDir) -ErrorObject $_ -SilentConsole -AuditModule 'rootkit' -TargetArtifact $pfDir -RecordIncompleteCoverage
    }

    # 4. Diario USN: ejecutables y scripts borrados, y diario recreado
    if (-not $Script:BHSession.IsAdmin) {
        $null = Write-BHError -Code 'BH-2004' -Context 'Diario USN (borrados recientes)' -SilentConsole -AuditModule 'rootkit' -TargetArtifact 'USN' -RecordIncompleteCoverage
    }
    elseif (-not $native) {
        Add-BHIncompleteCoverageRecord -Target 'Diario USN' -Reason 'NO VERIFICADO: componente nativo no disponible' -Module 'rootkit'
    }
    else {
        $drive = ([string]$(if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }))[0]
        try {
            $vol = [BunnyHunter.Native.UsnJournal]::OpenVolume($drive)
            try { $jinfo = [BunnyHunter.Native.UsnJournal]::Query($vol) } finally { $vol.Dispose() }
            $installUtc = $null
            try { $installUtc = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).InstallDate.ToUniversalTime() } catch { $installUtc = $null }
            $recentDays = [int]$Catalog['UsnRecentJournalDays']
            if ($jinfo.CreatedUtc -ne [datetime]::MinValue -and $jinfo.CreatedUtc -gt (Get-Date).ToUniversalTime().AddDays(-$recentDays) -and $null -ne $installUtc -and $installUtc -lt (Get-Date).ToUniversalTime().AddDays(-30)) {
                $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Antiforense' -Technique 'DIARIO_USN_RECREADO' -Severity 'Media' -Mitre 'T1070' -Target ("Diario USN de {0}: creado {1:yyyy-MM-dd HH:mm} UTC" -f $drive, $jinfo.CreatedUtc) -Detail ("El diario de cambios del disco se creo hace menos de {0} dias en un Windows instalado el {1:yyyy-MM-dd}: alguien lo borro (fsutil usn deletejournal) o se reinicio por un fallo." -f $recentDays, $installUtc) -SignalGroup 'ANTI_FORENSICS' -TimestampUtc ($jinfo.CreatedUtc.ToString('yyyy-MM-ddTHH:mm:ssZ'))))
            }
            $records = [BunnyHunter.Native.UsnJournal]::Read($drive, [uint32]0x200, [int]$Catalog['UsnMaxRecords'], [int]$Catalog['UsnTimeBudgetSeconds'] * 1000)
            $quiet = 0
            foreach ($r in $records) {
                $fname = [string]$r.FileName
                if (-not $rxExt.IsMatch($fname)) { continue }
                $parent = if ($r.ParentPath) { [string]$r.ParentPath } else { ("{0}:\<carpeta borrada>" -f $drive) }
                $full = Join-Path -Path $parent -ChildPath $fname
                $upper = $fname.ToUpperInvariant()
                $ranPf = $prefetchNames.ContainsKey($upper)
                $ranBam = $executedNames.ContainsKey($upper)
                $whenUtc = $r.TimestampUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
                if (($ranPf -or $ranBam) -and -not $rxNoise.IsMatch($full + '\')) {
                    $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Autoeliminacion' -Technique 'EJECUTADO_Y_BORRADO' -Severity 'Alta' -Mitre 'T1070.004' -Target (ConvertTo-BHPrintablePath $full) -Detail ("Se ejecuto (consta en {0}) y se borro el {1}. Puede que aun se pueda recuperar con [17] (MFT o copias sombra)." -f $(if ($ranPf) { 'Prefetch' } else { 'BAM' }), $whenUtc) -SignalGroup 'SELF_DELETE_TRACES' -TimestampUtc $whenUtc))
                }
                elseif ((Test-BHUserWritablePath -Path ($full) -Rx $rxUser) -and -not $rxNoise.IsMatch($full + '\')) {
                    $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Autoeliminacion' -Technique 'EJECUTABLE_BORRADO' -Severity 'Baja' -Mitre 'T1070.004' -Target (ConvertTo-BHPrintablePath $full) -Detail ("Ejecutable o script borrado el {0} en una carpeta de usuario (sin prueba de que se ejecutara)." -f $whenUtc) -TimestampUtc $whenUtc))
                }
                else { $quiet++ }
            }
            Write-BHAuditEntry -Module 'rootkit' -Function 'Get-BHSelfDeleteFindings' -ActionRequested 'Leer borrados del diario USN' -Status 'Completed' -Result ("Borrados leidos={0} | Descartados por ruido o ruta={1} | Diario creado={2:yyyy-MM-dd}" -f $records.Count, $quiet, $jinfo.CreatedUtc)
        }
        catch {
            $null = Write-BHError -Code 'BH-2006' -AutoResolveCode -Context ("Diario USN de {0}:" -f $drive) -ErrorObject $_ -SilentConsole -AuditModule 'rootkit' -TargetArtifact ("USN {0}:" -f $drive) -RecordIncompleteCoverage
        }
    }

    # 5. Registros de eventos vaciados y cambios de la directiva de auditoria
    foreach ($q in @(
            @{ LogName = 'Security'; Id = 1102; Tech = 'REGISTRO_SEGURIDAD_BORRADO'; Sev = 'Alta'; Text = 'Se vacio el registro de Seguridad' }
            @{ LogName = 'System'; Id = 104; Tech = 'REGISTRO_EVENTOS_BORRADO'; Sev = 'Alta'; Text = 'Se vacio un registro de eventos' }
            @{ LogName = 'Security'; Id = 4719; Tech = 'AUDITORIA_MODIFICADA'; Sev = 'Media'; Text = 'Se cambio la directiva de auditoria del sistema' }
        )) {
        try {
            foreach ($ev in @(Get-WinEvent -FilterHashtable @{ LogName = $q.LogName; Id = $q.Id } -MaxEvents 25 -ErrorAction Stop)) {
                $whenUtc = $ev.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                $who = ''
                try { $xmlEv = [xml]$ev.ToXml(); $who = (@($xmlEv.Event.UserData.ChildNodes | ForEach-Object { $_.SubjectUserName }) + @($xmlEv.Event.EventData.Data | Where-Object { $_.Name -eq 'SubjectUserName' } | ForEach-Object { $_.'#text' }) | Where-Object { $_ } | Select-Object -First 1) } catch { $who = '' }
                $channel = ''
                if ($q.Id -eq 104) { try { $channel = [string]$ev.Properties[2].Value } catch { $channel = '' } }
                $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Antiforense' -Technique $q.Tech -Severity $q.Sev -Mitre 'T1070.001' -Target ("{0} (evento {1}) {2}" -f $q.LogName, $q.Id, $channel).Trim() -Detail ("{0} el {1}{2}." -f $q.Text, $whenUtc, $(if ($who) { ' por ' + $who } else { '' })) -SignalGroup 'ANTI_FORENSICS' -TimestampUtc $whenUtc))
            }
        }
        catch {
            if ([string]$_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound' -and $_.Exception.Message -notmatch '(?i)No events were found|No se encontraron eventos|no hay eventos') {
                $null = Write-BHError -Code 'BH-1506' -AutoResolveCode -Domain 'Events' -Context ("{0} ({1})" -f $q.LogName, $q.Id) -ErrorObject $_ -SilentConsole -AuditModule 'rootkit' -TargetArtifact ("Eventos {0} {1}" -f $q.LogName, $q.Id) -RecordIncompleteCoverage
            }
        }
    }
    return @($out)
}

function Get-BHLogicBombTaskFindings {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][hashtable]$Catalog)

    $out = New-Object System.Collections.Generic.List[object]
    $rxUser = [regex]$Catalog['UserWritablePathRegex']
    $minFuture = (Get-Date).AddHours([int]$Catalog['FutureTriggerMinHours'])
    $lolbins = '(?i)\b(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|msiexec|certutil|bitsadmin|forfiles|conhost|curl|wmic)(\.exe)?\b'
    $destructiveCodes = @('DISK_WIPE', 'BACKUP_DESTRUCTION', 'SECURITY_TAMPERING', 'SELF_DELETE', 'ANTI_FORENSICS', 'DOWNLOAD_CRADLE', 'LOGIC_BOMB', 'AMSI_BYPASS', 'MEMORY_INJECTION')
    foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
        $name = ([string]$t.TaskPath + [string]$t.TaskName)
        $actText = (@($t.Actions | ForEach-Object {
                    $ex = $_.PSObject.Properties['Execute']; $ar = $_.PSObject.Properties['Arguments']
                    ("{0} {1}" -f $(if ($null -ne $ex) { $ex.Value } else { '' }), $(if ($null -ne $ar) { $ar.Value } else { '' })).Trim()
                }) -join ' ; ')
        if ([string]::IsNullOrWhiteSpace($actText)) { $actText = '(accion COM u otra sin linea de comandos)' }
        $expanded = [System.Environment]::ExpandEnvironmentVariables($actText)
        $behaviors = @()
        if (Get-Command -Name 'Get-BHScriptBehaviors' -ErrorAction SilentlyContinue) {
            # Get-BHScriptBehaviors devuelve la lista envuelta (return , $lista): se asigna antes de filtrar
            $behList = Get-BHScriptBehaviors -Text $expanded
            $behaviors = @($behList | Where-Object { $null -ne $_ -and $destructiveCodes -contains $_.Code })
        }
        $suspAction = ($rxUser.IsMatch($expanded) -or $expanded -match $lolbins -or $behaviors.Count -gt 0)
        if ([string]$t.TaskPath -match '(?i)^\\Microsoft\\' -and -not $rxUser.IsMatch($expanded) -and $behaviors.Count -eq 0) { continue }
        $behText = if ($behaviors.Count -gt 0) { ' Acciones detectadas: ' + ((@($behaviors | ForEach-Object { $_.Description }) | Select-Object -Unique) -join '; ') + '.' } else { '' }

        foreach ($tr in @($t.Triggers)) {
            if ($null -eq $tr) { continue }
            $cls = [string]$tr.CimClass.CimClassName
            $startProp = $tr.PSObject.Properties['StartBoundary']
            $start = $null
            if ($null -ne $startProp -and -not [string]::IsNullOrWhiteSpace([string]$startProp.Value)) { try { $start = [datetime]::Parse([string]$startProp.Value) } catch { $start = $null } }
            $repProp = $tr.PSObject.Properties['Repetition']
            $repeats = ($null -ne $repProp -and $null -ne $repProp.Value -and -not [string]::IsNullOrWhiteSpace([string]$repProp.Value.Interval))
            if ($cls -eq 'MSFT_TaskTimeTrigger' -and $null -ne $start -and $start -gt $minFuture -and -not $repeats) {
                $sev = if ($behaviors.Count -gt 0) { 'Alta' } elseif ($suspAction) { 'Alta' } else { 'Baja' }
                $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Bomba logica' -Technique 'TAREA_DISPARO_DIFERIDO' -Severity $sev -Mitre 'T1053.005' -Target $name -Detail ("Tarea con un unico disparo programado para el {0:yyyy-MM-dd HH:mm} que ejecutara: {1}.{2}" -f $start, $actText, $behText) -Evidence $actText -SignalGroup $(if ($sev -ne 'Baja') { 'LOGIC_BOMB' } else { '' }) -TimestampUtc ($start.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))))
            }
            elseif ($cls -eq 'MSFT_TaskEventTrigger' -and $suspAction) {
                $sub = $tr.PSObject.Properties['Subscription']
                $subText = if ($null -ne $sub) { ([string]$sub.Value -replace '\s+', ' ') } else { '' }
                $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Bomba logica' -Technique 'TAREA_DISPARO_POR_EVENTO' -Severity $(if ($behaviors.Count -gt 0) { 'Alta' } else { 'Media' }) -Mitre 'T1053.005' -Target $name -Detail ("Tarea que espera a un evento del sistema para ejecutar: {0}.{1}" -f $actText, $behText) -Evidence $subText -SignalGroup 'LOGIC_BOMB'))
            }
            elseif ($cls -eq 'MSFT_TaskTrigger' -and $suspAction -and $null -ne $start -and $start -gt $minFuture) {
                $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Bomba logica' -Technique 'TAREA_CALENDARIO_FUTURO' -Severity $(if ($behaviors.Count -gt 0) { 'Alta' } else { 'Media' }) -Mitre 'T1053.005' -Target $name -Detail ("Tarea de calendario (mensual u otra) que empieza el {0:yyyy-MM-dd} y ejecutara: {1}.{2}" -f $start, $actText, $behText) -Evidence $actText -SignalGroup 'LOGIC_BOMB'))
            }
        }
        $del = $t.Settings.PSObject.Properties['DeleteExpiredTaskAfter']
        if ($null -ne $del -and -not [string]::IsNullOrWhiteSpace([string]$del.Value) -and $suspAction) {
            $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Autoeliminacion' -Technique 'TAREA_SE_AUTOBORRA' -Severity 'Media' -Mitre 'T1070' -Target $name -Detail ("La tarea se borra sola cuando caduca ({0}) y ejecuta: {1}." -f $del.Value, $actText) -Evidence $actText -SignalGroup 'SELF_DELETE_TRACES'))
        }
        $hid = $t.Settings.PSObject.Properties['Hidden']
        if ($null -ne $hid -and $hid.Value -eq $true -and $suspAction) {
            $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Ocultacion' -Technique 'TAREA_MARCADA_OCULTA' -Severity 'Media' -Mitre 'T1564' -Target $name -Detail ("Tarea marcada como oculta que ejecuta: {0}." -f $actText) -Evidence $actText -SignalGroup 'SCAN_EVASION'))
        }
    }
    return @($out)
}

function Get-BHLogicBombWmiFindings {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][hashtable]$Catalog)

    $out = New-Object System.Collections.Generic.List[object]
    $timeRx = '(?i)__TimerEvent|Win32_LocalTime|Win32_UTCTime|Win32_CurrentTime|SystemUpTime|__AbsoluteTimerInstruction|__IntervalTimerInstruction'
    $bindings = @()
    try { $bindings = @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__FilterToConsumerBinding' -ErrorAction Stop) }
    catch {
        $null = Write-BHError -Code 'BH-1401' -AutoResolveCode -Context 'WMI root\subscription (__FilterToConsumerBinding)' -ErrorObject $_ -SilentConsole -AuditModule 'rootkit' -TargetArtifact 'root\subscription' -RecordIncompleteCoverage
        return @()
    }
    $filters = @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__EventFilter' -ErrorAction SilentlyContinue)
    foreach ($b in $bindings) {
        $fRef = $b.Filter
        $cRef = $b.Consumer
        $fName = if ($null -ne $fRef) { [string]$fRef.Name } else { '' }
        $cClass = if ($null -ne $cRef) { [string]$cRef.CimClass.CimClassName } else { '' }
        $cName = if ($null -ne $cRef) { [string]$cRef.Name } else { '' }
        if ($cClass -eq 'NTEventLogEventConsumer' -and $fName -eq 'SCM Event Log Filter') { continue }
        $f = @($filters | Where-Object { [string]$_.Name -eq $fName } | Select-Object -First 1)
        $query = if ($f.Count -gt 0) { [string]$f[0].Query } else { '' }
        $timed = ($query -match $timeRx)
        $active = ($cClass -in @('CommandLineEventConsumer', 'ActiveScriptEventConsumer'))
        if (-not $active -and -not $timed) { continue }
        $sev = if ($active -and $timed) { 'Alta' } elseif ($active) { 'Media' } else { 'Baja' }
        $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Bomba logica' -Technique $(if ($timed) { 'WMI_DISPARO_POR_TIEMPO' } else { 'WMI_DISPARO_POR_EVENTO' }) -Severity $sev -Mitre 'T1546.003' -Target ("Filtro '{0}' -> {1} '{2}'" -f $fName, $cClass, $cName) -Detail $(if ($timed) { 'Suscripcion WMI que lanza codigo cuando se cumple una condicion de fecha u hora: no deja proceso ni archivo hasta que se dispara.' } else { 'Suscripcion WMI que lanza codigo al ocurrir un evento del sistema.' }) -Evidence $query -SignalGroup $(if ($sev -ne 'Baja') { 'LOGIC_BOMB' } else { '' })))
    }
    foreach ($ns in @('root\subscription', 'root\cimv2')) {
        foreach ($cls in @('__AbsoluteTimerInstruction', '__IntervalTimerInstruction')) {
            foreach ($ti in @(Get-CimInstance -Namespace $ns -ClassName $cls -ErrorAction SilentlyContinue)) {
                $when = if ($cls -eq '__AbsoluteTimerInstruction') { [string]$ti.EventDateTime } else { ("cada {0} ms" -f $ti.IntervalBetweenEvents) }
                $out.Add((New-BHLowLevelFinding -Module 'rootkit' -Category 'Bomba logica' -Technique 'WMI_TEMPORIZADOR' -Severity 'Media' -Mitre 'T1546.003' -Target ("{0}:{1} '{2}'" -f $ns, $cls, $ti.TimerId) -Detail ("Temporizador WMI registrado ({0}). Solo hace algo si un filtro lo usa; revise las suscripciones de esta lista." -f $when) -SignalGroup 'LOGIC_BOMB'))
            }
        }
    }
    return @($out)
}

function Get-BHRootkitAndLogicBombFindings {
    <#
    .SYNOPSIS
        Opcion [16] (segunda parte) y paso de AUTO: rootkits, autoeliminacion y bombas logicas.
    #>
    [CmdletBinding()]
    param()

    Write-BHAuditEntry -Module 'rootkit' -Function 'Get-BHRootkitAndLogicBombFindings' -ActionRequested 'Buscar rootkits, autoeliminacion y bombas logicas (Solo Lectura)' -Status 'Started'
    $all = New-Object System.Collections.Generic.List[object]
    $sevOrder = @{ 'Alta' = 0; 'Media' = 1; 'Baja' = 2 }
    try {
        if ($Script:BHSession.UseSyntheticData) {
            $syn = Get-BHSyntheticState
            if ($null -ne $syn -and $syn.PSObject.Properties.Match('RootkitFindings').Count -gt 0) {
                foreach ($s in @($syn.RootkitFindings)) { if ($null -ne $s) { $all.Add($s) } }
            }
        }
        else {
            $cat = Get-BHEvasionCatalog
            $sources = @(
                @{ Name = 'Vista cruzada de procesos'; Run = { Get-BHRootkitProcessFindings -Catalog $cat } }
                @{ Name = 'Vista cruzada de controladores'; Run = { Get-BHRootkitDriverFindings -Catalog $cat } }
                @{ Name = 'Vista cruzada de tareas (Tarrask)'; Run = { Get-BHRootkitTaskFindings -Catalog $cat } }
                @{ Name = 'Registro invisible (nombres con nulo)'; Run = { Get-BHRootkitRegistryNullFindings -Catalog $cat } }
                @{ Name = 'Vista cruzada de archivos con la MFT'; Run = { Get-BHRawNtfsCrossViewFindings -Catalog $cat } }
                @{ Name = 'Autoeliminacion y antiforense'; Run = { Get-BHSelfDeleteFindings -Catalog $cat } }
                @{ Name = 'Tareas con disparo diferido (bomba logica)'; Run = { Get-BHLogicBombTaskFindings -Catalog $cat } }
                @{ Name = 'Disparadores WMI (bomba logica)'; Run = { Get-BHLogicBombWmiFindings -Catalog $cat } }
            )
            foreach ($src in $sources) {
                Write-Host ("[i] Rootkits y bombas logicas: {0}..." -f $src.Name) -ForegroundColor DarkCyan
                try {
                    foreach ($f in @(& $src.Run)) { if ($null -ne $f) { $all.Add($f) } }
                }
                catch {
                    $null = Write-BHError -Code 'BH-2005' -AutoResolveCode -Context $src.Name -ErrorObject $_ -SilentConsole -AuditModule 'rootkit' -AuditFunction 'Get-BHRootkitAndLogicBombFindings' -AuditAction ("Consultar fuente '{0}'" -f $src.Name) -AuditStatus 'Skipped' -TargetArtifact ("Rootkit: {0}" -f $src.Name) -RecordIncompleteCoverage
                }
            }
        }

        $findings = @($all | Sort-Object -Property @{ Expression = { $sevOrder[[string]$_.Severity] } }, Category, Target)
        $Script:BHSession.RootkitFindings = $findings
        $null = Export-BHTxtAndCsv -Data $findings -BaseName '21_RootkitLogicBomb' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'rootkit'
        Show-BHLowLevelSummary -Title 'ROOTKITS, AUTOBORRADO Y BOMBAS LOGICAS' -Findings $findings
        Write-BHAuditEntry -Module 'rootkit' -Function 'Get-BHRootkitAndLogicBombFindings' -ActionRequested 'Buscar rootkits, autoeliminacion y bombas logicas' -Status 'Completed' -Result ("Hallazgos: {0} (Alta={1})" -f $findings.Count, @($findings | Where-Object { $_.Severity -eq 'Alta' }).Count)
        return $findings
    }
    catch {
        $null = Write-BHError -Code 'BH-2005' -AutoResolveCode -ErrorObject $_ -AuditModule 'rootkit' -AuditFunction 'Get-BHRootkitAndLogicBombFindings' -AuditAction 'Buscar rootkits, autoeliminacion y bombas logicas' -AuditStatus 'Failed' -RecordIncompleteCoverage
        $Script:BHSession.RootkitFindings = @()
        return @()
    }
}

function Invoke-BHAntiEvasionAndRootkitInvestigation {
    # Opcion [16] del menu y paso de AUTO
    [CmdletBinding()]
    param()
    Write-BHSectionHeader -Title 'OPCION [16] - ANTIEVASION, ROOTKITS, AUTOBORRADO Y BOMBAS LOGICAS' -Subtitle 'Solo lectura. Lo que no se pueda comprobar queda como NO VERIFICADO en la cobertura del informe.'
    if (-not $Script:BHSession.IsAdmin -and -not $Script:BHSession.UseSyntheticData) {
        Write-Host '[!] Sin Administrador no se pueden revisar los controladores del nucleo, el diario USN, la MFT en bruto ni el registro de Seguridad: quedaran como NO VERIFICADO.' -ForegroundColor Yellow
    }
    $null = Get-BHScanEvasionFindings
    $null = Get-BHRootkitAndLogicBombFindings
}
