#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'packettools' de BunnyHunter (DFIR Toolkit) - Scapy y herramientas de paquetes de red.
.DESCRIPTION
    Responde a la pregunta "se ha lanzado en este equipo algo como Scapy?" separando cuatro niveles de prueba:
      EN EJECUCION : proceso vivo de la herramienta, o proceso con una biblioteca de captura cargada.
      EJECUTADO    : rastro de ejecucion pasada (Prefetch, BAM, UserAssist, historiales, eventos, archivos
                     que la propia herramienta crea al arrancar).
      INSTALADO    : paquete, instalador o script presente, SIN prueba de que se haya ejecutado.
      CAPACIDAD    : controlador de captura o adaptador en modo promiscuo; no identifica a quien lo usa.
    Son herramientas de doble uso: los hallazgos son informativos y no alteran las 14 senales ni las
    63 categorias. Solo lectura: no ejecuta Python, no importa modulos y no abre archivos en la nube.
#>

function Get-BHPacketToolsCatalog {
    [CmdletBinding()]
    param()

    $catalogPath = Join-Path -Path $Script:BHSession.ProjectRoot -ChildPath 'config\PacketToolsCatalog.psd1'
    try {
        if (-not (Test-Path -LiteralPath $catalogPath -PathType Leaf)) {
            throw ("Archivo no encontrado: {0}" -f $catalogPath)
        }
        $cat = Import-PowerShellDataFile -LiteralPath $catalogPath -ErrorAction Stop
        if ($null -eq $cat -or -not $cat.ContainsKey('Tools')) {
            throw ("Clave Tools ausente en {0}" -f $catalogPath)
        }
        return $cat
    }
    catch {
        Invoke-BHThrowError `
            -Code 'BH-1111' `
            -Context $catalogPath `
            -ErrorObject $_ `
            -AuditModule 'packettools' `
            -AuditFunction 'Get-BHPacketToolsCatalog' `
            -AuditAction 'Cargar config\PacketToolsCatalog.psd1' `
            -TargetArtifact $catalogPath
    }
}

function Get-BHExecutableBaseName {
    <# Nombre de ejecutable sin ruta ni extension, tolerante a rutas de dispositivo y texto no valido como ruta. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$PathOrName
    )

    $leaf = ($PathOrName.Trim().Trim('"', "'") -split '[\\/]')[-1]
    return ($leaf -replace '(?i)\.(exe|com|py|pyw|cmd|bat)$', '')
}

function Find-BHPacketToolByExecutable {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$PathOrName,

        [Parameter(Mandatory = $true)]
        [hashtable]$Catalog
    )

    $base = Get-BHExecutableBaseName -PathOrName $PathOrName
    if ([string]::IsNullOrWhiteSpace($base)) { return $null }
    foreach ($tool in $Catalog.Tools) {
        if (-not [string]::IsNullOrEmpty($tool.ExePattern) -and $base -imatch $tool.ExePattern) {
            return $tool
        }
    }
    return $null
}

function Find-BHPacketToolInCommand {
    <#
    .SYNOPSIS
        Identifica la herramienta lanzada por una linea de comandos.
    .DESCRIPTION
        Solo considera el programa invocado o los argumentos de un interprete (python, wsl...). Una orden que
        simplemente menciona la palabra (un 'echo', un buscador, un editor) no cuenta como ejecucion.
        Devuelve @{ Tool; IsInstall } o $null.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$CommandLine,

        [Parameter(Mandatory = $true)]
        [hashtable]$Catalog
    )

    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }

    # Cada orden de una linea compuesta ('cd x; python y' / 'a && b' / 'a | b') se evalua por separado,
    # pero sin partir dentro de comillas: python -c "import x; y()"
    foreach ($segment in [regex]::Matches($CommandLine, '(?:"[^"]*"|''[^'']*''|[^;&|"''])+')) {
        $text = $segment.Value.Trim()
        $m = [regex]::Match($text, '^(?:(?:sudo|start|start-process|\.)\s+)?(?:"(?<exe>[^"]+)"|''(?<exe>[^'']+)''|(?<exe>\S+))\s*(?<rest>.*)$', [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, Singleline')
        if (-not $m.Success) { continue }
        $program = $m.Groups['exe'].Value
        $rest = $m.Groups['rest'].Value
        $base = Get-BHExecutableBaseName -PathOrName $program

        $direct = Find-BHPacketToolByExecutable -PathOrName $program -Catalog $Catalog
        if ($null -ne $direct) {
            return @{ Tool = $direct; IsInstall = $false }
        }

        $isPip = ($base -imatch '^pip[0-9.]*$')
        if (-not $isPip -and $base -inotmatch $Catalog.InterpreterPattern) { continue }
        $isInstall = ($isPip -or $rest -imatch '(^|\s)pip[0-9.]*\s+(install|download)\b')
        if ($isInstall -and $rest -inotmatch '\b(install|download)\b') { continue }

        foreach ($tool in $Catalog.Tools) {
            foreach ($module in $tool.PyModules) {
                $mod = [regex]::Escape($module)
                $pattern = if ($isInstall) {
                    "(?i)(^|[\s""'=])$mod($|[\s""'=<>\[])"
                } else {
                    # -m modulo | import/from modulo | scripts del paquete (scapy, scapy.exe)
                    "(?i)(-m\s+$mod(\.|\s|$)|\b(import|from)\s+$mod\b)"
                }
                if ($rest -match $pattern) { return @{ Tool = $tool; IsInstall = $isInstall } }
            }
            if (-not $isInstall -and -not [string]::IsNullOrEmpty($tool.ExePattern)) {
                # 'wsl sudo scapy', 'python C:\...\Scripts\scapy': primer argumento que no sea opcion
                foreach ($argToken in @(($rest -split '\s+') | Where-Object { $_ -and $_ -notmatch '^-' -and $_ -notin @('sudo', 'run', '--') } | Select-Object -First 1)) {
                    if ((Get-BHExecutableBaseName -PathOrName $argToken) -imatch $tool.ExePattern) {
                        return @{ Tool = $tool; IsInstall = $false }
                    }
                }
            }
        }
    }
    return $null
}

function New-BHPacketToolFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$ToolName,
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)]
        [ValidateSet('EN EJECUCION', 'EJECUTADO', 'INSTALADO', 'CAPACIDAD')]
        [string]$EvidenceLevel,
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][string]$Artifact,
        [string]$UserProfile = '',
        [string]$TimestampUtc = '',
        [string]$Detail = '',
        [string]$Sha256 = ''
    )

    $cleanDetail = ConvertTo-BHSanitizedText -InputText $Detail
    if ($cleanDetail.Length -gt 400) { $cleanDetail = $cleanDetail.Substring(0, 400) + '...' }
    return [PSCustomObject]@{
        ToolName      = $ToolName
        Category      = $Category
        EvidenceLevel = $EvidenceLevel
        Source        = $Source
        Artifact      = $Artifact
        UserProfile   = $UserProfile
        TimestampUtc  = $TimestampUtc
        Detail        = $cleanDetail
        Sha256        = $Sha256
    }
}

function ConvertFrom-BHFileTimeBytes {
    <# FILETIME de 8 bytes a texto UTC; cadena vacia si el valor es nulo o no es una fecha verosimil. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowNull()][byte[]]$Bytes,
        [int]$Offset = 0
    )

    if ($null -eq $Bytes -or $Bytes.Length -lt ($Offset + 8)) { return '' }
    $ticks = [System.BitConverter]::ToInt64($Bytes, $Offset)
    if ($ticks -le 0) { return '' }
    try {
        $dt = [datetime]::FromFileTimeUtc($ticks)
    }
    catch { return '' }
    if ($dt.Year -lt 2000 -or $dt.Year -gt 2200) { return '' }
    return $dt.ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function Get-BHPacketScriptCapabilities {
    <# Analisis estatico (solo texto) de un script Python: que podria hacer con paquetes de red. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$ScriptText
    )

    $rules = @(
        @{ Label = 'envio de paquetes fabricados'; Pattern = '\b(send|sendp|sendpfast|sr|sr1|srp|srp1|srloop|srploop|srflood)\s*\(' }
        @{ Label = 'captura de trafico (sniff)'; Pattern = '\b(sniff|AsyncSniffer)\s*\(' }
        @{ Label = 'posible suplantacion ARP'; Pattern = 'ARP\s*\([^)]*\bop\s*=\s*(2\b|[\\"'']+is-at)' }
        @{ Label = 'posible SYN scan o inundacion SYN'; Pattern = 'TCP\s*\([^)]*\bflags\s*=\s*[\\"'']+S[\\"'']' }
        @{ Label = 'direccion de origen falsificada'; Pattern = 'RandIP\s*\(|\bIP\s*\([^)]*\bsrc\s*=' }
        @{ Label = 'respuestas DNS fabricadas'; Pattern = '\bDNSRR\s*\(' }
        @{ Label = 'desautenticacion Wi-Fi'; Pattern = '\bDot11Deauth\b' }
        @{ Label = 'envio en bucle'; Pattern = '\bloop\s*=\s*(1|True)\b|\b(srflood|sendpfast)\s*\(' }
    )
    $found = @(foreach ($r in $rules) { if ($ScriptText -cmatch $r.Pattern) { $r.Label } })
    return $found
}

function Get-BHUserProfileRoots {
    [CmdletBinding()]
    param()

    $roots = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($k in @(Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction Stop)) {
            if ($k.PSChildName -notmatch '^S-1-(5-21|12-1)-') { continue }
            $p = [string]$k.GetValue('ProfileImagePath', '')
            if (-not [string]::IsNullOrWhiteSpace($p) -and [System.IO.Directory]::Exists($p) -and -not $roots.Contains($p)) { $roots.Add($p) }
        }
    }
    catch {
        Add-BHIncompleteCoverageRecord -Target 'ProfileList' -Reason $_.Exception.Message -Module 'packettools'
    }
    if ($roots.Count -eq 0 -and $env:USERPROFILE) { $roots.Add($env:USERPROFILE) }
    return @($roots)
}

function Get-BHLivePacketToolProcesses {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][hashtable]$Catalog)

    $cimById = @{}
    try {
        foreach ($cp in @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)) { $cimById[[int]$cp.ProcessId] = $cp }
    }
    catch {
        Add-BHIncompleteCoverageRecord -Target 'Win32_Process (herramientas de paquetes)' -Reason $_.Exception.Message -Module 'packettools'
    }

    foreach ($procId in @($cimById.Keys)) {
        if ($procId -eq $PID) { continue }
        $cp = $cimById[$procId]
        $hit = Find-BHPacketToolInCommand -CommandLine ([string]$cp.CommandLine) -Catalog $Catalog
        $tool = if ($null -ne $hit -and -not $hit.IsInstall) { $hit.Tool } else { Find-BHPacketToolByExecutable -PathOrName ([string]$cp.Name) -Catalog $Catalog }
        if ($null -eq $tool) { continue }
        $started = if ($null -ne $cp.CreationDate) { ([datetime]$cp.CreationDate).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' }
        New-BHPacketToolFinding -ToolName $tool.Name -Category $tool.Category -EvidenceLevel 'EN EJECUCION' -Source 'Proceso activo' `
            -Artifact ("PID {0}: {1}" -f $procId, $(if ($cp.ExecutablePath) { $cp.ExecutablePath } else { $cp.Name })) -TimestampUtc $started -Detail ([string]$cp.CommandLine)
    }

    # Biblioteca de captura cargada: delata a quien captura o inyecta aunque el ejecutable este renombrado
    $unreadable = 0
    foreach ($gp in @(Get-Process -ErrorAction SilentlyContinue)) {
        if ($gp.Id -le 4) { continue }
        $libs = @()
        try {
            $libs = @($gp.Modules | Where-Object { $null -ne $_ -and $_.ModuleName -imatch $Catalog.CaptureLibraryPattern } | ForEach-Object { [string]$_.FileName })
        }
        catch { $unreadable++; continue }
        if ($libs.Count -eq 0) { continue }
        $cmd = if ($cimById.ContainsKey([int]$gp.Id)) { [string]$cimById[[int]$gp.Id].CommandLine } else { '' }
        $isPython = ($gp.ProcessName -imatch $Catalog.InterpreterPattern)
        $name = if ($isPython) { 'Python con biblioteca de captura (patron de Scapy)' } else { 'Proceso con biblioteca de captura cargada' }
        $started = ''
        try { $started = $gp.StartTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { $started = '' }
        New-BHPacketToolFinding -ToolName $name -Category 'Captura o inyeccion en curso' -EvidenceLevel 'EN EJECUCION' -Source 'Biblioteca cargada en memoria' `
            -Artifact ("PID {0}: {1}" -f $gp.Id, $gp.ProcessName) -TimestampUtc $started -Detail ("Bibliotecas: {0} | Orden: {1}" -f ($libs -join ', '), $cmd)
    }
    if ($unreadable -gt 0) {
        Add-BHIncompleteCoverageRecord -Target 'Modulos cargados por proceso' -Reason ("{0} proceso(s) no permiten listar sus bibliotecas (protegidos o sin elevacion)." -f $unreadable) -Module 'packettools'
    }
}

function Get-BHPacketToolExecutionHistory {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][hashtable]$Catalog)

    # 1) Prefetch (requiere elevacion)
    $sysRootPt = if (-not [string]::IsNullOrWhiteSpace($env:SystemRoot)) { $env:SystemRoot } else { 'C:\Windows' }
    $prefetchDir = Join-Path -Path $sysRootPt -ChildPath 'Prefetch'
    try {
        foreach ($pf in (New-Object System.IO.DirectoryInfo($prefetchDir)).GetFiles('*.pf')) {
            $exeName = $pf.Name -replace '(?i)-[0-9A-F]{8}\.pf$', ''
            $tool = Find-BHPacketToolByExecutable -PathOrName $exeName -Catalog $Catalog
            if ($null -eq $tool) { continue }
            New-BHPacketToolFinding -ToolName $tool.Name -Category $tool.Category -EvidenceLevel 'EJECUTADO' -Source 'Prefetch' -Artifact $pf.FullName `
                -TimestampUtc $pf.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') -Detail ("{0}: Windows registro su ejecucion (fecha aproximada de la ultima)." -f $exeName)
        }
    }
    catch {
        $null = Write-BHError -Code 'BH-1302' -AutoResolveCode -Context ("Prefetch: {0}" -f $prefetchDir) -ErrorObject $_ -SilentConsole -AuditModule 'packettools' -TargetArtifact $prefetchDir -RecordIncompleteCoverage
    }

    # 2) BAM: ruta completa y ultima ejecucion por usuario
    $bamRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings'
    try {
        foreach ($sidKey in @(Get-ChildItem -Path $bamRoot -ErrorAction Stop)) {
            foreach ($valueName in $sidKey.GetValueNames()) {
                $tool = Find-BHPacketToolByExecutable -PathOrName $valueName -Catalog $Catalog
                if ($null -eq $tool) { continue }
                $raw = $sidKey.GetValue($valueName)
                $when = if ($raw -is [byte[]]) { ConvertFrom-BHFileTimeBytes -Bytes $raw } else { '' }
                New-BHPacketToolFinding -ToolName $tool.Name -Category $tool.Category -EvidenceLevel 'EJECUTADO' -Source 'Registro BAM' -Artifact $valueName `
                    -UserProfile $sidKey.PSChildName -TimestampUtc $when -Detail 'Ultima ejecucion registrada por el moderador de actividad en segundo plano.'
            }
        }
    }
    catch {
        $null = Write-BHError -Code 'BH-1408' -AutoResolveCode -Domain 'Registry' -Context $bamRoot -ErrorObject $_ -SilentConsole -AuditModule 'packettools' -TargetArtifact $bamRoot -RecordIncompleteCoverage
    }

    # 3) UserAssist: programas lanzados desde el Explorador (solo perfiles con sesion cargada)
    foreach ($hive in @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' })) {
        $uaRoot = ("Registry::HKEY_USERS\{0}\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist" -f $hive.PSChildName)
        foreach ($uaKey in @(Get-ChildItem -Path $uaRoot -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -eq 'Count' })) {
            $uaNames = try { @($uaKey.GetValueNames()) } catch { $null = Write-BHError -Code 'BH-1408' -AutoResolveCode -Domain 'Registry' -Context $uaKey.PSPath -ErrorObject $_ -SilentConsole -AuditModule 'packettools' -TargetArtifact $uaKey.PSPath -RecordIncompleteCoverage; @() }
            foreach ($encodedName in $uaNames) {
                $decoded = -join ($encodedName.ToCharArray() | ForEach-Object {
                        $c = [int]$_
                        if (($c -ge 65 -and $c -le 77) -or ($c -ge 97 -and $c -le 109)) { [char]($c + 13) }
                        elseif (($c -ge 78 -and $c -le 90) -or ($c -ge 110 -and $c -le 122)) { [char]($c - 13) }
                        else { [char]$c }
                    })
                $tool = Find-BHPacketToolByExecutable -PathOrName $decoded -Catalog $Catalog
                if ($null -eq $tool) { continue }
                $raw = try { $uaKey.GetValue($encodedName) } catch { $null }
                $runs = 0; $when = ''
                if ($raw -is [byte[]] -and $raw.Length -ge 68) {
                    $runs = [System.BitConverter]::ToInt32($raw, 4)
                    $when = ConvertFrom-BHFileTimeBytes -Bytes $raw -Offset 60
                }
                if ($runs -le 0 -and $when -eq '') { continue }
                New-BHPacketToolFinding -ToolName $tool.Name -Category $tool.Category -EvidenceLevel 'EJECUTADO' -Source 'Registro UserAssist' -Artifact $decoded `
                    -UserProfile $hive.PSChildName -TimestampUtc $when -Detail ("Ejecuciones registradas: {0}" -f $runs)
            }
        }
    }

    # 4) Eventos de creacion de procesos: Seguridad 4688 (si la auditoria esta activa) y Sysmon 1 (si esta instalado)
    $eventSources = @(
        @{ Log = 'Security'; Id = 4688; Image = 5; Command = 8 }
        @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; Image = 4; Command = 10 }
    )
    if (Get-Command -Name 'Get-WinEvent' -ErrorAction SilentlyContinue) {
        foreach ($es in $eventSources) {
            try {
                $evs = @(Get-WinEvent -FilterHashtable @{ LogName = $es.Log; Id = $es.Id } -MaxEvents 3000 -ErrorAction Stop)
            }
            catch {
                # Sin Sysmon o sin eventos coincidentes no es error; el acceso denegado o servicio detenido si es falta de cobertura
                $fq = [string]$_.FullyQualifiedErrorId
                if ($fq -notmatch 'NoMatchingEventsFound' -and ($_.Exception.Message -notmatch 'No events were found|No se encontraron eventos|The specified channel could not be found|No se encontro el canal')) {
                    $null = Write-BHError -Code 'BH-1506' -AutoResolveCode -Domain 'Events' -Context ("{0} ({1})" -f $es.Log, $es.Id) -ErrorObject $_ -SilentConsole -AuditModule 'packettools' -TargetArtifact ("Eventos {0} ({1})" -f $es.Log, $es.Id) -RecordIncompleteCoverage
                }
                continue
            }
            foreach ($ev in $evs) {
                $image = if ($ev.Properties.Count -gt $es.Image) { [string]$ev.Properties[$es.Image].Value } else { '' }
                $cmd = if ($ev.Properties.Count -gt $es.Command) { [string]$ev.Properties[$es.Command].Value } else { '' }
                $hit = Find-BHPacketToolInCommand -CommandLine $cmd -Catalog $Catalog
                $tool = if ($null -ne $hit -and -not $hit.IsInstall) { $hit.Tool } else { Find-BHPacketToolByExecutable -PathOrName $image -Catalog $Catalog }
                if ($null -eq $tool) { continue }
                $evTs = if ($null -ne $ev.TimeCreated) { ([datetime]$ev.TimeCreated).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' }
                $artLabel = if (-not [string]::IsNullOrWhiteSpace($image)) { $image } else { ("Evento {0} ({1})" -f $es.Log, $es.Id) }
                New-BHPacketToolFinding -ToolName $tool.Name -Category $tool.Category -EvidenceLevel 'EJECUTADO' -Source ("Evento {0} {1}" -f $es.Log, $es.Id) -Artifact $artLabel `
                    -TimestampUtc $evTs -Detail $cmd
            }
        }
    }
    else {
        $null = Write-BHError -Code 'BH-1010' -Context 'Get-WinEvent' -SilentConsole -AuditModule 'packettools' -TargetArtifact 'Eventos 4688/Sysmon' -RecordIncompleteCoverage
    }
}

function Get-BHPacketToolUserTraces {
    <# Historiales, rastros por perfil, paquetes Python y scripts. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Catalog,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$ProfileRoots,
        [int]$MaxScripts = 6000
    )

    $sitePackages = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $addSite = {
        param([string]$Pattern)
        foreach ($d in @(Get-Item -Path $Pattern -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer })) { $null = $sitePackages.Add($d.FullName) }
    }

    # Interpretes de todo el equipo: rutas habituales y registro PEP 514
    foreach ($base in @("$env:SystemDrive\Python*", "$env:ProgramFiles\Python*", "${env:ProgramFiles(x86)}\Python*", "$env:ProgramData\Anaconda3", "$env:ProgramData\Miniconda3")) {
        & $addSite ($base + '\Lib\site-packages')
    }
    foreach ($regRoot in @('HKLM:\SOFTWARE\Python', 'HKLM:\SOFTWARE\WOW6432Node\Python', 'HKCU:\Software\Python')) {
        # Estructura fija Compania\Version\InstallPath: acceso directo, porque -Recurse llega a tardar minutos en HKCU
        foreach ($company in @(Get-ChildItem -Path $regRoot -ErrorAction SilentlyContinue)) {
            $subTags = try { @($company.GetSubKeyNames()) } catch { @() }
            foreach ($tag in $subTags) {
                $ipKey = $null
                try { $ipKey = $company.OpenSubKey("$tag\InstallPath") } catch { $ipKey = $null }
                if ($null -eq $ipKey) { continue }
                try {
                    $installDir = [string]$ipKey.GetValue('', '')
                    if (-not [string]::IsNullOrWhiteSpace($installDir)) { & $addSite (Join-Path -Path $installDir -ChildPath 'Lib\site-packages') }
                }
                catch { Write-Verbose ("No se pudo leer clave PEP 514 {0}: {1}" -f $tag, $_.Exception.Message) }
                finally { try { $ipKey.Close() } catch { Write-Verbose 'Error cerrando subclave PEP 514' } }
            }
        }
    }

    $scriptModules = (@($Catalog.Tools | ForEach-Object { $_.PyModules } | Where-Object { $_ } | ForEach-Object { [regex]::Escape($_) }) -join '|')
    $importRegex = New-Object System.Text.RegularExpressions.Regex ("(?m)^[\s""]*(?:from|import)\s+(?<mod>$scriptModules)\b")
    $scriptsSeen = 0
    $scriptCapReached = $false
    $cloudSkipped = 0
    $historyCommands = New-Object System.Collections.Generic.List[object]
    $scriptHits = New-Object System.Collections.Generic.List[object]

    foreach ($root in $ProfileRoots) {
        $user = Split-Path -Path $root -Leaf
        try { $null = [System.IO.Directory]::GetDirectories($root) }
        catch {
            Add-BHIncompleteCoverageRecord -Target $root -Reason ("Perfil no accesible: {0}" -f $_.Exception.Message) -Module 'packettools'
            continue
        }

        # 1) Archivos que la herramienta crea al ejecutarse (uno por herramienta: el mas especifico)
        foreach ($tool in $Catalog.Tools) {
            foreach ($rel in $tool.UserTraces) {
                $tracePath = Join-Path -Path $root -ChildPath $rel
                $item = Get-Item -LiteralPath $tracePath -Force -ErrorAction SilentlyContinue
                if ($null -eq $item) { continue }
                New-BHPacketToolFinding -ToolName $tool.Name -Category $tool.Category -EvidenceLevel 'EJECUTADO' -Source 'Rastro creado por la herramienta' -Artifact $item.FullName `
                    -UserProfile $user -TimestampUtc $item.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') -Detail 'Archivo o carpeta que la herramienta genera al usarse; la fecha es su ultima modificacion.'
                break
            }
        }

        # 2) Historial de consola de PowerShell y de la consola interactiva de Python (solo se guardan las lineas coincidentes)
        $historyFiles = @()
        $psHistDir = Join-Path -Path $root -ChildPath 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine'
        if ([System.IO.Directory]::Exists($psHistDir)) {
            $historyFiles += @(Get-ChildItem -LiteralPath $psHistDir -Filter '*_history.txt' -File -ErrorAction SilentlyContinue | ForEach-Object { @{ Path = $_.FullName; Python = $false; Item = $_ } })
        }
        $pyHist = Get-Item -LiteralPath (Join-Path -Path $root -ChildPath '.python_history') -Force -ErrorAction SilentlyContinue
        if ($null -ne $pyHist) { $historyFiles += @{ Path = $pyHist.FullName; Python = $true; Item = $pyHist } }

        foreach ($hf in $historyFiles) {
            if (([int]$hf.Item.Attributes -band 0x441000) -ne 0) {
                $cloudSkipped++
                continue
            }
            if ($hf.Item.Length -gt 20MB) {
                Add-BHIncompleteCoverageRecord -Target $hf.Path -Reason ("Historial demasiado grande ({0:N1} MB > 20 MB); omitido para preservar memoria." -f ($hf.Item.Length / 1MB)) -Module 'packettools'
                continue
            }
            $histLines = @()
            try { $histLines = @([System.IO.File]::ReadAllLines($hf.Path)) }
            catch {
                $null = Write-BHError -Code 'BH-1302' -AutoResolveCode -Context $hf.Path -ErrorObject $_ -SilentConsole -AuditModule 'packettools' -TargetArtifact $hf.Path -RecordIncompleteCoverage
                continue
            }
            $modified = $hf.Item.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
            $seenLines = New-Object 'System.Collections.Generic.HashSet[string]'
            for ($i = 0; $i -lt $histLines.Count; $i++) {
                $line = $histLines[$i].Trim()
                if ($line -eq '') { continue }
                $tool = $null; $isInstall = $false
                if ($hf.Python) {
                    $im = $importRegex.Match($line)
                    if ($im.Success) { $tool = @($Catalog.Tools | Where-Object { $_.PyModules -contains $im.Groups['mod'].Value })[0] }
                }
                else {
                    if ($line -imatch '\.pyw?\b') { $historyCommands.Add(@{ Line = $line; File = $hf.Path; Number = ($i + 1); User = $user; Modified = $modified }) }
                    $hit = Find-BHPacketToolInCommand -CommandLine $line -Catalog $Catalog
                    if ($null -ne $hit) { $tool = $hit.Tool; $isInstall = $hit.IsInstall }
                }
                if ($null -eq $tool -or -not $seenLines.Add($line)) { continue }
                New-BHPacketToolFinding -ToolName $tool.Name -Category $tool.Category -EvidenceLevel $(if ($isInstall) { 'INSTALADO' } else { 'EJECUTADO' }) `
                    -Source $(if ($hf.Python) { 'Historial de Python' } elseif ($isInstall) { 'Historial de PowerShell (instalacion)' } else { 'Historial de PowerShell' }) `
                    -Artifact ("{0}:{1}" -f $hf.Path, ($i + 1)) -UserProfile $user `
                    -Detail ("Orden tecleada (sin fecha propia; historial modificado {0}): {1}" -f $modified, $line)
            }
        }

        # 3) Ubicaciones de site-packages del perfil
        foreach ($rel in @('AppData\Local\Programs\Python\Python*\Lib\site-packages', 'AppData\Roaming\Python\Python*\site-packages', 'AppData\Local\Python\*\Lib\site-packages',
                'AppData\Local\Packages\PythonSoftwareFoundation.Python*\LocalCache\local-packages\Python*\site-packages',
                'anaconda3\Lib\site-packages', 'miniconda3\Lib\site-packages', 'anaconda3\envs\*\Lib\site-packages', 'miniconda3\envs\*\Lib\site-packages',
                'pipx\venvs\*\Lib\site-packages', '.virtualenvs\*\Lib\site-packages')) {
            & $addSite (Join-Path -Path $root -ChildPath $rel)
        }

        # 4) Scripts Python del usuario que usan estas bibliotecas (y entornos virtuales que aparezcan por el camino)
        foreach ($rel in @('Desktop', 'Documents', 'Downloads', 'OneDrive', 'AppData\Local\Temp')) {
            if ($scriptCapReached) { break }
            $scanRoot = Join-Path -Path $root -ChildPath $rel
            if (-not [System.IO.Directory]::Exists($scanRoot)) { continue }
            $dirs = @((New-Object System.IO.DirectoryInfo($scanRoot))) + @(Get-BHSafeDirectoryTree -RootPath $scanRoot -MaxDepth 6 -ModuleName 'packettools')
            foreach ($dir in $dirs) {
                if ($dir.FullName -imatch '\\(site-packages|node_modules|__pycache__)(\\|$)') {
                    if ($dir.Name -ieq 'site-packages') { $null = $sitePackages.Add($dir.FullName) }
                    continue
                }
                $pyFiles = @()
                try { $pyFiles = @($dir.GetFiles() | Where-Object { $_.Extension -imatch '^\.(py|pyw|ipynb)$' -and $_.Length -lt 1MB }) } catch { continue }
                foreach ($pyFile in $pyFiles) {
                    if ($scriptsSeen -ge $MaxScripts) { $scriptCapReached = $true; break }
                    # Archivos solo en la nube (Offline / RecallOnOpen / RecallOnDataAccess): leerlos provocaria una descarga
                    if (([int]$pyFile.Attributes -band 0x441000) -ne 0) { $cloudSkipped++; continue }
                    $scriptsSeen++
                    $text = ''
                    try { $text = [System.IO.File]::ReadAllText($pyFile.FullName) } catch { continue }
                    $im = $importRegex.Match($text)
                    if (-not $im.Success) { continue }
                    $tool = @($Catalog.Tools | Where-Object { $_.PyModules -contains $im.Groups['mod'].Value })[0]
                    $scriptHits.Add(@{ File = $pyFile; Tool = $tool; User = $user; Capabilities = @(Get-BHPacketScriptCapabilities -ScriptText $text) })
                }
                if ($scriptCapReached) { break }
            }
        }
    }

    foreach ($sh in $scriptHits) {
        # Un script es prueba de ejecucion solo si el historial contiene una orden que lo lanza
        $fileName = [regex]::Escape($sh.File.Name)
        $launch = @($historyCommands | Where-Object { $_.User -eq $sh.User -and $_.Line -imatch "(^|[;&|]\s*|\b)(python[0-9.]*|pythonw|py|ipython|wsl)(\.exe)?[""']?\s.*(^|[\\/\s""'])$fileName([\s""']|$)|^[.&\s""']*[^\s""']*$fileName([\s""']|$)" } | Select-Object -Last 1)
        $capText = if ($sh.Capabilities.Count -gt 0) { 'Capacidades en el codigo: ' + ($sh.Capabilities -join ', ') } else { 'Importa la biblioteca; sin funciones de envio o captura reconocidas.' }
        $hash = ''
        try { $hash = [string](Get-FileHash -LiteralPath $sh.File.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $hash = '' }
        $common = @{ ToolName = $sh.Tool.Name; Category = $sh.Tool.Category; Artifact = $sh.File.FullName; UserProfile = $sh.User; Sha256 = $hash }
        if ($launch.Count -gt 0) {
            New-BHPacketToolFinding @common -EvidenceLevel 'EJECUTADO' -Source 'Script lanzado segun historial' `
                -Detail ("{0} | Orden tecleada en {1}:{2} (nombre coincidente; historial modificado {3}): {4}" -f $capText, $launch[0].File, $launch[0].Number, $launch[0].Modified, $launch[0].Line)
        }
        else {
            New-BHPacketToolFinding @common -EvidenceLevel 'INSTALADO' -Source 'Script Python en disco' -TimestampUtc $sh.File.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') -Detail $capText
        }
    }

    # 5) Paquetes Python instalados
    foreach ($site in $sitePackages) {
        foreach ($tool in $Catalog.Tools) {
            foreach ($module in $tool.PyModules) {
                $modDir = Join-Path -Path $site -ChildPath $module
                if (-not [System.IO.Directory]::Exists($modDir)) { continue }
                $dist = @(Get-ChildItem -LiteralPath $site -Directory -Filter ("{0}-*.dist-info" -f $module) -ErrorAction SilentlyContinue | Select-Object -First 1)
                $modCreatedUtc = try { [System.IO.Directory]::GetCreationTimeUtc($modDir).ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { '' }
                New-BHPacketToolFinding -ToolName $tool.Name -Category $tool.Category -EvidenceLevel 'INSTALADO' -Source 'Paquete Python' -Artifact $modDir `
                    -TimestampUtc $modCreatedUtc `
                    -Detail ("{0}; la presencia del paquete no demuestra que se haya usado." -f $(if ($dist.Count -gt 0) { $dist[0].Name -replace '\.dist-info$', '' } else { 'Version no determinada' }))
            }
        }
    }

    if ($scriptCapReached) {
        Add-BHIncompleteCoverageRecord -Target 'Scripts Python de usuario' -Reason ("Busqueda acotada a {0} scripts; el resto no se examino." -f $MaxScripts) -Module 'packettools'
    }
    if ($cloudSkipped -gt 0) {
        $null = Write-BHError -Code 'BH-1309' -Context ("{0} archivo(s) de usuario/Python solo en la nube" -f $cloudSkipped) -SilentConsole -AuditModule 'packettools' -TargetArtifact 'Scripts Python en la nube' -RecordIncompleteCoverage
    }
}

function Get-BHPacketCaptureCapability {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][hashtable]$Catalog)

    try {
        # ServiceController.GetDevices responde al instante; Win32_SystemDriver tarda varios segundos
        Add-Type -AssemblyName System.ServiceProcess -ErrorAction Stop
        foreach ($drv in @([System.ServiceProcess.ServiceController]::GetDevices() | Where-Object { $_.ServiceName -imatch $Catalog.CaptureDriverPattern })) {
            $imagePath = [string](Get-ItemProperty -LiteralPath ("HKLM:\SYSTEM\CurrentControlSet\Services\{0}" -f $drv.ServiceName) -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ImagePath -ErrorAction SilentlyContinue)
            $startTypeStr = if ($drv.PSObject.Properties.Match('StartType').Count -gt 0) { [string]$drv.StartType } else { 'Unknown' }
            New-BHPacketToolFinding -ToolName ("Controlador de captura: {0}" -f $drv.ServiceName) -Category 'Captura o inyeccion' -EvidenceLevel 'CAPACIDAD' -Source 'Controlador de red' `
                -Artifact $(if ($imagePath) { $imagePath } else { $drv.ServiceName }) -Detail ("{0} | Estado={1} | Inicio={2}. Permite capturar o inyectar tramas; suele cargarse al arrancar, no prueba uso." -f $drv.DisplayName, $drv.Status, $startTypeStr)
        }
    }
    catch {
        $null = Write-BHError -Code 'BH-1507' -AutoResolveCode -Context 'Controladores de captura' -ErrorObject $_ -SilentConsole -AuditModule 'packettools' -TargetArtifact 'Controladores de captura' -RecordIncompleteCoverage
    }

    if (Get-Command -Name 'Get-NetAdapter' -ErrorAction SilentlyContinue) {
        try {
            foreach ($na in @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.PSObject.Properties.Match('PromiscuousMode').Count -gt 0 -and $_.PromiscuousMode -eq $true })) {
                New-BHPacketToolFinding -ToolName 'Adaptador en modo promiscuo' -Category 'Captura o inyeccion' -EvidenceLevel 'CAPACIDAD' -Source 'Adaptador de red' `
                    -Artifact ([string]$na.Name) -Detail ("{0}: recibe tramas no dirigidas al equipo. Tambien lo activan hipervisores y puentes de red." -f $na.InterfaceDescription)
            }
        }
        catch {
            $null = Write-BHError -Code 'BH-1507' -AutoResolveCode -Context 'Modo promiscuo de adaptadores' -ErrorObject $_ -SilentConsole -AuditModule 'packettools' -TargetArtifact 'Modo promiscuo de adaptadores' -RecordIncompleteCoverage
        }
    }
    else {
        $null = Write-BHError -Code 'BH-1010' -Context 'Get-NetAdapter' -SilentConsole -AuditModule 'packettools' -TargetArtifact 'Modo promiscuo de adaptadores' -RecordIncompleteCoverage
    }

    # Dentro de WSL pueden usarse estas herramientas sin dejar rastro en Windows: se declara como punto ciego
    $distros = @(Get-ChildItem -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.GetValue('DistributionName', '') } | Where-Object { $_ })
    if ($distros.Count -gt 0) {
        Add-BHIncompleteCoverageRecord -Target ("WSL: {0}" -f ($distros -join ', ')) -Reason 'El interior de las distribuciones Linux no se inspecciona; una herramienta usada ahi puede no constar.' -Module 'packettools'
    }
}

function Get-BHPacketToolFindings {
    [CmdletBinding()]
    param()

    Write-BHAuditEntry -Module 'packettools' -Function 'Get-BHPacketToolFindings' -ActionRequested 'Buscar rastros de Scapy y herramientas de paquetes de red (Solo Lectura)' -Status 'Started'

    $levelOrder = @{ 'EN EJECUCION' = 0; 'EJECUTADO' = 1; 'INSTALADO' = 2; 'CAPACIDAD' = 3 }
    $all = New-Object System.Collections.Generic.List[object]

    try {
        if ($Script:BHSession.UseSyntheticData) {
            $syn = Get-BHSyntheticState
            if ($null -ne $syn -and $syn.PSObject.Properties.Match('PacketToolFindings').Count -gt 0) {
                foreach ($s in @($syn.PacketToolFindings)) { $all.Add($s) }
            }
        }
        else {
            $catalog = Get-BHPacketToolsCatalog
            # Cada fuente se aisla: un fallo en una no impide consultar las demas
            $sources = @(
                @{ Name = 'Procesos activos'; Run = { Get-BHLivePacketToolProcesses -Catalog $catalog } }
                @{ Name = 'Historial de ejecucion'; Run = { Get-BHPacketToolExecutionHistory -Catalog $catalog } }
                @{ Name = 'Rastros por usuario'; Run = { Get-BHPacketToolUserTraces -Catalog $catalog -ProfileRoots @(Get-BHUserProfileRoots) } }
                @{ Name = 'Capacidad de captura'; Run = { Get-BHPacketCaptureCapability -Catalog $catalog } }
            )
            foreach ($src in $sources) {
                try {
                    foreach ($f in @(& $src.Run)) { if ($null -ne $f) { $all.Add($f) } }
                }
                catch {
                    $null = Write-BHError `
                        -Code 'BH-1507' `
                        -AutoResolveCode `
                        -Context $src.Name `
                        -ErrorObject $_ `
                        -SilentConsole `
                        -AuditModule 'packettools' `
                        -AuditFunction 'Get-BHPacketToolFindings' `
                        -AuditAction ("Consultar fuente '{0}'" -f $src.Name) `
                        -AuditStatus 'Skipped' `
                        -TargetArtifact ("Herramientas de paquetes: {0}" -f $src.Name) `
                        -RecordIncompleteCoverage
                }
            }
        }

        $findings = @($all | Sort-Object -Property @{ Expression = { $levelOrder[[string]$_.EvidenceLevel] } }, ToolName, @{ Expression = { [string]$_.TimestampUtc }; Descending = $true })
        $Script:BHSession.PacketToolFindings = $findings
        $null = Export-BHTxtAndCsv -Data $findings -BaseName '19_PacketTools' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'packettools'

        Write-BHAuditEntry -Module 'packettools' -Function 'Get-BHPacketToolFindings' -ActionRequested 'Buscar rastros de Scapy y herramientas de paquetes de red' -Status 'Completed' -Result ("Hallazgos: {0}" -f $findings.Count)
        return $findings
    }
    catch {
        $null = Write-BHError `
            -Code 'BH-1507' `
            -AutoResolveCode `
            -ErrorObject $_ `
            -AuditModule 'packettools' `
            -AuditFunction 'Get-BHPacketToolFindings' `
            -AuditAction 'Buscar rastros de Scapy y herramientas de paquetes de red' `
            -AuditStatus 'Failed' `
            -RecordIncompleteCoverage
        $Script:BHSession.PacketToolFindings = @()
        return @()
    }
}
