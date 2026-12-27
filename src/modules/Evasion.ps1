#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'evasion' de BunnyHunter (DFIR Toolkit) - Proteccion contra la evasion del escaneo.
.DESCRIPTION
    Busca lo que hace que un escaner (incluido el propio BunnyHunter) no vea un archivo o un dato:
      - Nombres que Windows o PowerShell manejan mal: reservados (CON, NUL...), con punto o espacio final,
        con caracteres invisibles, de control bidireccional (RTLO) u homoglifos, con comodines, de doble
        extension, rutas de mas de 260 caracteres y carpetas que distinguen mayusculas.
      - Flujos alternativos NTFS (ADS) con ejecutables, scripts o datos voluminosos.
      - Ejecutables o scripts disfrazados con otra extension, en la Papelera o con marcas de tiempo imposibles.
      - Carpetas que ni un administrador puede abrir (punto ciego deliberado).
      - Configuracion que ciega al antivirus, a AMSI o a los registros de eventos, herramientas de analisis
        bloqueadas (IFEO, DisallowRun) y dominios de seguridad desviados en el archivo hosts.
    Los archivos se recorren con el componente nativo y el prefijo \\?\ (sin normalizar nombres) y sin seguir
    uniones ni enlaces. Solo lectura: no se abre ningun archivo en la nube ni se ejecuta nada.
    Todo lo que no se pudo revisar queda en la cobertura incompleta como NO VERIFICADO.
#>

function Get-BHFileExtensionSafe {
    # Extension sin usar System.IO.Path (que falla con algunos caracteres de los nombres trampa)
    param([string]$Name)
    $clean = $Name.TrimEnd('.', ' ')
    $m = [regex]::Match($clean, '\.[^.\\]{1,16}$')
    if ($m.Success) { return $m.Value.ToLowerInvariant() }
    return ''
}

function Add-BHEvasionFinding {
    param(
        [System.Collections.Generic.List[object]]$List,
        [hashtable]$Counters,
        [int]$MaxPerType,
        [object]$Finding
    )
    $key = [string]$Finding.Technique
    if (-not $Counters.ContainsKey($key)) { $Counters[$key] = 0 }
    $Counters[$key]++
    if ($Counters[$key] -le $MaxPerType) { $List.Add($Finding) }
}

function Get-BHEvasionFileSystemFindings {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Catalog
    )

    $out = New-Object System.Collections.Generic.List[object]
    if (-not (Import-BHNative)) {
        Add-BHIncompleteCoverageRecord -Target 'Recorrido de archivos antievasion' -Reason ("NO VERIFICADO: componente nativo no disponible ({0})" -f $Script:BHNativeState.Reason) -Module 'evasion'
        return @()
    }

    $limits = $Catalog['Limits']
    $maxPerType = [int]$limits['MaxFindingsPerType']
    $counters = @{}
    $isAdmin = [bool]$Script:BHSession.IsAdmin
    $execExt = @($Catalog['ExecutableExtensions'])
    $scriptExt = @($Catalog['ScriptExtensions'])
    $rxReserved = [regex]$Catalog['ReservedNameRegex']
    $rxBidi = [regex]$Catalog['BidiCharRegex']
    $rxInvisible = [regex]$Catalog['InvisibleCharRegex']
    $rxHomoglyph = [regex]$Catalog['HomoglyphCharRegex']
    $rxWildcard = [regex]$Catalog['WildcardCharRegex']
    $rxDoubleExt = [regex]$Catalog['DoubleExtensionRegex']
    $rxBenignAds = [regex]$Catalog['BenignStreamRegex']
    $rxScriptHead = [regex]$Catalog['ScriptHeadRegex']
    $rxSysDirs = [regex]$Catalog['SystemBinaryDirsRegex']
    $rxDenied = [regex]$Catalog['ExpectedDeniedRegex']
    $rxUserWritable = [regex]$Catalog['UserWritablePathRegex']
    $sysNames = @($Catalog['SystemBinaryNames'] | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $maxPath = [int]$Catalog['MaxPathLength']
    $adsMin = [long]$Catalog['AdsSuspiciousMinBytes']
    $mediaDisguise = @('.jpg', '.jpeg', '.png', '.gif', '.bmp', '.ico', '.mp3', '.mp4', '.avi', '.wav', '.pdf', '.docx', '.xlsx', '.pptx')
    $nowUtc = (Get-Date).ToUniversalTime()

    # Zonas a recorrer: globales y de cada perfil de usuario
    $roots = New-Object System.Collections.Generic.List[object]
    foreach ($g in @($Catalog['GlobalHotPaths'])) {
        $p = Resolve-BHPathTemplate -Template ([string]$g.Path)
        if ([BunnyHunter.Native.PathTools]::Exists($p)) { $roots.Add(@{ Path = $p.TrimEnd('\'); Depth = [int]$g.Depth }) }
    }
    foreach ($prof in @(Get-BHProfileDirectories)) {
        foreach ($s in @($Catalog['ProfileHotPaths'])) {
            $p = Join-Path -Path $prof -ChildPath ([string]$s.Sub)
            if ([BunnyHunter.Native.PathTools]::Exists($p)) { $roots.Add(@{ Path = $p; Depth = [int]$s.Depth }) }
        }
    }

    $totalWatch = [System.Diagnostics.Stopwatch]::StartNew()
    $totalBudgetMs = [int]$limits['TotalTimeBudgetSeconds'] * 1000
    $cloudSkipped = 0
    $entriesSeen = 0
    foreach ($root in $roots) {
        if ($totalWatch.ElapsedMilliseconds -gt $totalBudgetMs) {
            $null = Write-BHError -Code 'BH-2008' -Context ("Recorrido antievasion: tiempo total agotado antes de '{0}'" -f $root.Path) -SilentConsole -AuditModule 'evasion' -TargetArtifact $root.Path -RecordIncompleteCoverage
            continue
        }
        $res = [BunnyHunter.Native.DirectoryWalker]::Walk($root.Path, $root.Depth, [int]$limits['MaxEntriesPerRoot'], [int]$limits['TimeBudgetSecondsPerRoot'] * 1000, $true, [int]$limits['HeadBytes'], [long]$limits['HeadMaxFileSizeMB'] * 1MB)
        $entriesSeen += $res.Entries.Count
        if ($res.Truncated) {
            $null = Write-BHError -Code 'BH-2008' -Context ("'{0}' recorrido de forma parcial (limite de {1})" -f $root.Path, $res.TruncatedReason) -SilentConsole -AuditModule 'evasion' -TargetArtifact $root.Path -RecordIncompleteCoverage
        }

        # Carpetas que no se pudieron abrir: punto ciego
        $deniedQuiet = 0
        foreach ($f in $res.Failures) {
            $fp = [string]$f.Path
            if ($f.Win32Error -eq 5 -and $isAdmin -and -not $rxDenied.IsMatch($fp)) {
                Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Punto ciego' -Technique 'CARPETA_INACCESIBLE' -Severity $(if ($rxUserWritable.IsMatch($fp + '\')) { 'Media' } else { 'Baja' }) -Mitre 'T1222.001' -Target (ConvertTo-BHPrintablePath $fp) -Detail 'Ni siquiera un administrador puede abrir esta carpeta: su contenido no se ha analizado. Un permiso de denegacion puesto a proposito sirve para esconder archivos del escaner.' -SignalGroup 'SCAN_EVASION' -Verification 'NO VERIFICADO')
            }
            else { $deniedQuiet++ }
        }
        if ($deniedQuiet -gt 0) {
            $null = Write-BHError -Code 'BH-2003' -Context ("{0} carpeta(s) no se pudieron abrir dentro de '{1}' (primera: {2})" -f $deniedQuiet, $root.Path, (ConvertTo-BHPrintablePath ([string]$res.Failures[0].Path))) -SilentConsole -AuditModule 'evasion' -TargetArtifact $root.Path -RecordIncompleteCoverage
        }

        # Nombres que solo se distinguen por mayusculas en la misma carpeta
        $byLower = @{}
        foreach ($e in $res.Entries) {
            $k = ([string]$e.ParentPath + '|' + [string]$e.Name).ToLowerInvariant()
            if ($byLower.ContainsKey($k)) { $byLower[$k]++ } else { $byLower[$k] = 1 }
        }
        foreach ($k in @($byLower.Keys | Where-Object { $byLower[$_] -gt 1 })) {
            $parts = $k.Split('|')
            Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Nombres enganosos' -Technique 'MAYUSCULAS_DUPLICADAS' -Severity 'Alta' -Mitre 'T1564' -Target (ConvertTo-BHPrintablePath ($parts[0] + '\' + $parts[1])) -Detail ("Hay {0} entradas que solo se diferencian en mayusculas: la carpeta distingue mayusculas y casi todas las herramientas de Windows solo veran una." -f $byLower[$k]) -SignalGroup 'SCAN_EVASION')
        }

        foreach ($e in $res.Entries) {
            $name = [string]$e.Name
            $full = [string]$e.FullPath
            $shown = ConvertTo-BHPrintablePath $full
            $ext = Get-BHFileExtensionSafe -Name $name
            $isExec = ($execExt -contains $ext)
            $isScript = ($scriptExt -contains $ext)
            $head = $e.Head
            $isPe = ($null -ne $head -and $head.Length -ge 2 -and $head[0] -eq 0x4D -and $head[1] -eq 0x5A)
            $headText = if ($null -ne $head -and $head.Length -gt 0) { [System.Text.Encoding]::ASCII.GetString($head) } else { '' }
            $risky = ($isExec -or $isScript -or $isPe)
            if ($e.CloudPlaceholder) { $cloudSkipped++ }

            if ($rxReserved.IsMatch($name.TrimEnd('.', ' '))) {
                Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Nombres enganosos' -Technique 'NOMBRE_RESERVADO' -Severity 'Alta' -Mitre 'T1564' -Target $shown -Detail 'Nombre reservado de dispositivo (CON, NUL, AUX...): el Explorador, cmd y muchas herramientas no pueden abrirlo ni borrarlo.' -SignalGroup 'SCAN_EVASION')
            }
            if ($name.EndsWith('.') -or $name.EndsWith(' ')) {
                Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Nombres enganosos' -Technique 'PUNTO_ESPACIO_FINAL' -Severity 'Alta' -Mitre 'T1564' -Target $shown -Detail 'El nombre termina en punto o espacio: Windows lo recorta al abrirlo y las herramientas normales no lo encuentran.' -SignalGroup 'SCAN_EVASION')
            }
            if ($rxBidi.IsMatch($name)) {
                Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Nombres enganosos' -Technique 'CONTROL_BIDIRECCIONAL' -Severity 'Alta' -Mitre 'T1036.002' -Target $shown -Detail 'El nombre contiene caracteres de control de direccion del texto (RTLO): se muestra una extension distinta de la real.' -SignalGroup 'SCAN_EVASION')
            }
            if ($rxInvisible.IsMatch($name)) {
                Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Nombres enganosos' -Technique 'CARACTER_INVISIBLE' -Severity $(if ($risky) { 'Alta' } else { 'Media' }) -Mitre 'T1036' -Target $shown -Detail 'El nombre contiene caracteres invisibles: parece igual a otro archivo pero no lo es.' -SignalGroup 'SCAN_EVASION')
            }
            if ($name -match '[A-Za-z]' -and $rxHomoglyph.IsMatch($name)) {
                Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Nombres enganosos' -Technique 'HOMOGLIFO' -Severity $(if ($risky) { 'Alta' } else { 'Media' }) -Mitre 'T1036' -Target $shown -Detail 'El nombre mezcla letras latinas con letras de otro alfabeto que se ven iguales (cirilico, griego o de ancho completo).' -SignalGroup 'SCAN_EVASION')
            }
            if ($name -match '[*?]') {
                Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Nombres enganosos' -Technique 'COMODIN_EN_NOMBRE' -Severity 'Alta' -Mitre 'T1564' -Target $shown -Detail 'El nombre contiene * o ?, que Windows no permite crear por la via normal: se creo a bajo nivel para que nadie pueda abrirlo.' -SignalGroup 'SCAN_EVASION')
            }
            elseif ($risky -and $rxWildcard.IsMatch($name)) {
                Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Nombres enganosos' -Technique 'COMODIN_POWERSHELL' -Severity 'Media' -Mitre 'T1564' -Target $shown -Detail 'Ejecutable o script con [ ] o ` en el nombre: muchas herramientas de PowerShell lo interpretan como comodin y no lo ven.' -SignalGroup 'SCAN_EVASION')
            }
            if ($rxDoubleExt.IsMatch($name.TrimEnd('.', ' '))) {
                Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Nombres enganosos' -Technique 'DOBLE_EXTENSION' -Severity 'Alta' -Mitre 'T1036.007' -Target $shown -Detail 'Doble extension: aparenta ser un documento o imagen pero se ejecuta.' -SignalGroup 'SCAN_EVASION')
            }
            if ($risky -and $full.Length -gt $maxPath) {
                Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Nombres enganosos' -Technique 'RUTA_LARGA' -Severity 'Media' -Mitre 'T1564' -Target $shown -Detail ("Ejecutable o script en una ruta de {0} caracteres: las herramientas limitadas a 260 no llegan a el." -f $full.Length) -SignalGroup 'SCAN_EVASION')
            }

            # Nombre de binario del sistema fuera de su carpeta
            if ($ext -eq '.exe' -and -not $e.IsDirectory) {
                $lname = $name.ToLowerInvariant()
                if ($sysNames -contains $lname) {
                    if (-not $rxSysDirs.IsMatch($full)) {
                        Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Suplantacion' -Technique 'SUPLANTA_BINARIO_SISTEMA' -Severity 'Alta' -Mitre 'T1036.005' -Target $shown -Detail ("'{0}' es el nombre de un componente de Windows, pero esta fuera de las carpetas del sistema." -f $name) -SignalGroup 'SCAN_EVASION')
                    }
                }
                elseif ($lname.Length -ge 9) {
                    foreach ($sn in $sysNames) {
                        $d = Get-BHEditDistance -A $lname -B $sn
                        if ($d -ge 1 -and $d -le 2) {
                            Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Suplantacion' -Technique 'IMITA_BINARIO_SISTEMA' -Severity $(if ($d -eq 1) { 'Alta' } else { 'Media' }) -Mitre 'T1036.005' -Target $shown -Detail ("'{0}' se parece a '{1}' (diferencia de {2} letra(s)): imitacion de un componente de Windows." -f $name, $sn, $d) -SignalGroup 'SCAN_EVASION')
                            break
                        }
                    }
                }
            }

            # Contenido que no coincide con la extension
            if ($isPe -and -not $isExec -and -not $e.IsDirectory) {
                $sev = if ($ext -in @('', '.tmp', '.bin', '.dat', '.db', '.cache')) { 'Media' } else { 'Alta' }
                Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Disfraz de tipo' -Technique 'EJECUTABLE_DISFRAZADO' -Severity $sev -Mitre 'T1036.008' -Target $shown -Detail ("Es un ejecutable de Windows (cabecera MZ) pero su extension es '{0}': los escaneres que filtran por extension lo saltan." -f $(if ($ext) { $ext } else { '(ninguna)' })) -SignalGroup 'SCAN_EVASION')
            }
            elseif (-not $isScript -and ($mediaDisguise -contains $ext) -and $headText -ne '' -and $rxScriptHead.IsMatch($headText)) {
                Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Disfraz de tipo' -Technique 'SCRIPT_DISFRAZADO' -Severity 'Media' -Mitre 'T1036.008' -Target $shown -Detail ("Empieza como un script pero tiene extension '{0}'." -f $ext) -SignalGroup 'SCAN_EVASION')
            }

            # Ocultos de sistema, Papelera y marcas de tiempo imposibles
            $hiddenSystem = (($e.Attributes -band 0x2) -ne 0) -and (($e.Attributes -band 0x4) -ne 0)
            if ($risky -and $hiddenSystem -and -not $e.IsDirectory -and $rxUserWritable.IsMatch($full)) {
                Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Ocultacion' -Technique 'OCULTO_DE_SISTEMA' -Severity 'Media' -Mitre 'T1564.001' -Target $shown -Detail 'Ejecutable o script con atributos Oculto y Sistema en una carpeta de usuario: no se ve ni con "mostrar archivos ocultos".' -SignalGroup 'SCAN_EVASION')
            }
            if ($risky -and -not $e.IsDirectory -and $full -match '(?i)\\\$Recycle\.Bin\\') {
                Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Ocultacion' -Technique 'EJECUTABLE_EN_PAPELERA' -Severity 'Media' -Mitre 'T1564' -Target $shown -Detail 'Ejecutable o script dentro de la Papelera de reciclaje, una carpeta que muchos escaneres saltan.' -SignalGroup 'SCAN_EVASION')
            }
            if ($risky -and $e.CreationUtc -ne [datetime]::MinValue -and ($e.CreationUtc -gt $nowUtc.AddDays(1) -or $e.CreationUtc.Year -lt 1995)) {
                Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Marcas de tiempo' -Technique 'FECHA_IMPOSIBLE' -Severity 'Media' -Mitre 'T1070.006' -Target $shown -Detail ("Fecha de creacion imposible ({0:yyyy-MM-dd HH:mm} UTC): la saca de la linea de tiempo del analisis." -f $e.CreationUtc) -SignalGroup 'SCAN_EVASION' -TimestampUtc ($e.CreationUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')))
            }

            # Uniones o enlaces que llevan a otro volumen o a una ruta de red
            # 2684354572 = 0xA000000C (enlace simbolico) y 2684354563 = 0xA0000003 (union); en decimal porque
            # PowerShell lee esos literales hexadecimales como Int32 negativos
            if ($e.IsReparsePoint -and ([long]$e.ReparseTag -eq 2684354572 -or [long]$e.ReparseTag -eq 2684354563)) {
                $target = [BunnyHunter.Native.PathTools]::ResolveFinalPath($full)
                if ($null -ne $target -and ($target -match '^\\\\' -or ($target.Length -ge 2 -and $full.Length -ge 2 -and $target.Substring(0, 2) -ne $full.Substring(0, 2)))) {
                    Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Redireccion' -Technique 'ENLACE_A_OTRO_VOLUMEN' -Severity 'Media' -Mitre 'T1564' -Target $shown -Detail ("Union o enlace simbolico que lleva a '{0}': un escaner que lo siga sale de la zona revisada y uno que no lo siga no ve el destino." -f (ConvertTo-BHPrintablePath $target)) -SignalGroup 'SCAN_EVASION')
                }
            }

            # Flujos alternativos (ADS)
            if ($null -ne $e.Streams) {
                foreach ($st in $e.Streams) {
                    $sn = [string]$st.Name
                    if ($rxBenignAds.IsMatch($sn)) { continue }
                    $stTarget = ConvertTo-BHPrintablePath ($full + ':' + $sn)
                    $stHead = $null
                    try { $stHead = [BunnyHunter.Native.PathTools]::ReadHead($full + ':' + $sn, 64, $false) } catch { $stHead = $null }
                    $stPe = ($null -ne $stHead -and $stHead.Length -ge 2 -and $stHead[0] -eq 0x4D -and $stHead[1] -eq 0x5A)
                    $stScript = ($null -ne $stHead -and $stHead.Length -gt 0 -and $rxScriptHead.IsMatch([System.Text.Encoding]::ASCII.GetString($stHead)))
                    if ($stPe -or $stScript) {
                        Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Flujos alternativos (ADS)' -Technique 'ADS_EJECUTABLE' -Severity 'Alta' -Mitre 'T1564.004' -Target $stTarget -Detail ("Flujo alternativo con un {0} ({1} bytes) escondido dentro de otro archivo o carpeta." -f $(if ($stPe) { 'ejecutable' } else { 'script' }), $st.Size) -SignalGroup 'SCAN_EVASION')
                    }
                    elseif ($e.IsDirectory -and $st.Size -gt 0) {
                        Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Flujos alternativos (ADS)' -Technique 'ADS_EN_CARPETA' -Severity 'Alta' -Mitre 'T1564.004' -Target $stTarget -Detail ("Flujo de datos de {0} bytes pegado a una carpeta: Windows no lo muestra en ningun sitio." -f $st.Size) -SignalGroup 'SCAN_EVASION')
                    }
                    elseif ($st.Size -ge $adsMin) {
                        Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Flujos alternativos (ADS)' -Technique 'ADS_VOLUMINOSO' -Severity 'Media' -Mitre 'T1564.004' -Target $stTarget -Detail ("Flujo alternativo desconocido de {0} bytes." -f $st.Size) -SignalGroup 'SCAN_EVASION')
                    }
                    else {
                        Add-BHEvasionFinding -List $out -Counters $counters -MaxPerType $maxPerType -Finding (New-BHLowLevelFinding -Module 'evasion' -Category 'Flujos alternativos (ADS)' -Technique 'ADS_DESCONOCIDO' -Severity 'Baja' -Mitre 'T1564.004' -Target $stTarget -Detail ("Flujo alternativo pequeno y desconocido ({0} bytes)." -f $st.Size))
                    }
                }
            }
        }
    }

    foreach ($k in @($counters.Keys)) {
        if ($counters[$k] -gt $maxPerType) {
            Add-BHIncompleteCoverageRecord -Target ("Antievasion: {0}" -f $k) -Reason ("{0} coincidencias; solo se listan las primeras {1}" -f $counters[$k], $maxPerType) -Module 'evasion'
        }
    }
    if ($cloudSkipped -gt 0) {
        $null = Write-BHError -Code 'BH-1309' -Context ("{0} archivo(s) solo en la nube no se abrieron en el recorrido antievasion" -f $cloudSkipped) -SilentConsole -AuditModule 'evasion' -TargetArtifact 'Archivos en la nube' -RecordIncompleteCoverage
    }
    Write-BHAuditEntry -Module 'evasion' -Function 'Get-BHEvasionFileSystemFindings' -ActionRequested 'Recorrido nativo de zonas de riesgo' -Status 'Completed' -Result ("Zonas={0} | Entradas={1} | Hallazgos={2}" -f $roots.Count, $entriesSeen, $out.Count)
    return @($out)
}

function Get-BHOtherAntivirusNames {
    # Antivirus de terceros registrados en el Centro de seguridad (si los hay, Defender desactivado es normal)
    $names = @()
    try {
        $names = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName 'AntiVirusProduct' -ErrorAction Stop | ForEach-Object { [string]$_.displayName } | Where-Object { $_ -and $_ -notmatch '(?i)windows defender|microsoft defender' })
    }
    catch {
        Write-Verbose ("SecurityCenter2 no disponible: {0}" -f $_.Exception.Message)
    }
    return @($names)
}

function Get-BHEvasionRegistryFindings {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Catalog
    )

    $out = New-Object System.Collections.Generic.List[object]
    $otherAv = @(Get-BHOtherAntivirusNames)
    foreach ($chk in @($Catalog['RegistryChecks'])) {
        $path = [string]$chk.Path
        $name = [string]$chk.Name
        $value = $null
        try {
            if (-not (Test-Path -LiteralPath $path)) { continue }
            $item = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
            $prop = $item.PSObject.Properties[$name]
            if ($null -eq $prop) { continue }
            $value = $prop.Value
        }
        catch {
            $null = Write-BHError -Code 'BH-1408' -AutoResolveCode -Domain 'Registry' -Context ("{0}\{1}" -f $path, $name) -ErrorObject $_ -SilentConsole -AuditModule 'evasion' -TargetArtifact $path -RecordIncompleteCoverage
            continue
        }
        $bad = $false
        if ($chk.ContainsKey('Equals')) {
            foreach ($b in @($chk['Equals'])) { if ([string]$value -eq [string]$b) { $bad = $true } }
        }
        elseif ($chk.ContainsKey('LessThan')) {
            $num = 0L
            if ([long]::TryParse([string]$value, [ref]$num) -and $num -gt 0 -and $num -lt [long]$chk['LessThan']) { $bad = $true }
        }
        if (-not $bad) { continue }
        $sev = [string]$chk.Severity
        $detail = [string]$chk.Description
        if ($otherAv.Count -gt 0 -and $path -match '(?i)Windows Defender|\\WinDefend|\\WdFilter|\\WdBoot') {
            $sev = 'Baja'
            $detail = ("{0}. Hay otro antivirus registrado ({1}), con el que es normal que Defender este desactivado." -f $detail, ($otherAv -join ', '))
        }
        $out.Add((New-BHLowLevelFinding -Module 'evasion' -Category 'Configuracion que ciega' -Technique 'REGISTRO_DEBILITA_DEFENSA' -Severity $sev -Mitre ([string]$chk.Technique) -Target ("{0}\{1} = {2}" -f $path, $name, $value) -Detail $detail -SignalGroup 'ANTI_ANALYSIS'))
    }

    # AMSI: Defender en marcha pero sin su proveedor registrado = scripts sin analizar
    try {
        $provRoot = 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers'
        $providers = if (Test-Path -LiteralPath $provRoot) { @(Get-ChildItem -LiteralPath $provRoot -ErrorAction Stop | ForEach-Object { $_.PSChildName.ToUpperInvariant() }) } else { @() }
        $defenderRunning = @(Get-Process -Name 'MsMpEng' -ErrorAction SilentlyContinue).Count -gt 0
        $guid = ([string]$Catalog['AmsiDefenderProviderGuid']).ToUpperInvariant()
        if ($defenderRunning -and $providers -notcontains $guid) {
            $out.Add((New-BHLowLevelFinding -Module 'evasion' -Category 'Configuracion que ciega' -Technique 'AMSI_SIN_PROVEEDOR' -Severity 'Alta' -Mitre 'T1562.001' -Target $provRoot -Detail 'Defender esta en marcha pero su proveedor AMSI no esta registrado: los scripts de PowerShell, VBScript y JScript se ejecutan sin analizar.' -SignalGroup 'ANTI_ANALYSIS'))
        }
        foreach ($pg in $providers) {
            $clsid = ("HKLM:\SOFTWARE\Classes\CLSID\{0}\InprocServer32" -f $pg)
            if (-not (Test-Path -LiteralPath $clsid)) { continue }
            $dll = [System.Environment]::ExpandEnvironmentVariables([string](Get-Item -LiteralPath $clsid -ErrorAction Stop).GetValue(''))
            $dll = $dll.Trim('"')
            if ($dll -and -not [BunnyHunter.Native.PathTools]::Exists($dll)) {
                $out.Add((New-BHLowLevelFinding -Module 'evasion' -Category 'Configuracion que ciega' -Technique 'AMSI_PROVEEDOR_ROTO' -Severity 'Media' -Mitre 'T1562.001' -Target ("{0} -> {1}" -f $pg, $dll) -Detail 'Proveedor AMSI registrado cuya DLL no existe: el analisis de scripts falla en silencio.' -SignalGroup 'ANTI_ANALYSIS'))
            }
        }
    }
    catch {
        $null = Write-BHError -Code 'BH-2002' -AutoResolveCode -Context 'Proveedores AMSI' -ErrorObject $_ -SilentConsole -AuditModule 'evasion' -TargetArtifact 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -RecordIncompleteCoverage
    }
    return @($out)
}

function Get-BHEvasionDefenderFindings {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Catalog
    )

    $out = New-Object System.Collections.Generic.List[object]
    if (-not (Get-Command -Name 'Get-MpPreference' -ErrorAction SilentlyContinue)) {
        $null = Write-BHError -Code 'BH-1010' -Context 'Get-MpPreference' -SilentConsole -AuditModule 'evasion' -TargetArtifact 'Defender:MpPreference' -RecordIncompleteCoverage
        return @()
    }
    $mp = Get-MpPreference -ErrorAction Stop
    $otherAv = @(Get-BHOtherAntivirusNames)
    foreach ($chk in @($Catalog['DefenderPreferenceChecks'])) {
        $p = $mp.PSObject.Properties[[string]$chk.Name]
        if ($null -ne $p -and $p.Value -eq $true) {
            $sev = if ($otherAv.Count -gt 0) { 'Baja' } else { [string]$chk.Severity }
            $out.Add((New-BHLowLevelFinding -Module 'evasion' -Category 'Configuracion que ciega' -Technique 'DEFENDER_ZONA_SIN_ANALIZAR' -Severity $sev -Mitre 'T1562.001' -Target ("Defender: {0} = True" -f $chk.Name) -Detail ("Defender tiene activado '{0}', que deja una parte del equipo sin analizar.{1}" -f $chk.Name, $(if ($otherAv.Count -gt 0) { ' Hay otro antivirus registrado: ' + ($otherAv -join ', ') } else { '' })) -SignalGroup 'ANTI_ANALYSIS'))
        }
    }
    $allowVals = @($Catalog['DefenderAllowActionValues'] | ForEach-Object { [int]$_ })
    foreach ($an in @('LowThreatDefaultAction', 'ModerateThreatDefaultAction', 'HighThreatDefaultAction', 'SevereThreatDefaultAction', 'UnknownThreatDefaultAction')) {
        $p = $mp.PSObject.Properties[$an]
        if ($null -ne $p -and $null -ne $p.Value -and ([int]$p.Value) -in $allowVals) {
            $out.Add((New-BHLowLevelFinding -Module 'evasion' -Category 'Configuracion que ciega' -Technique 'DEFENDER_PERMITE_AMENAZAS' -Severity 'Alta' -Mitre 'T1562.001' -Target ("Defender: {0} = {1}" -f $an, $p.Value) -Detail 'Defender esta configurado para permitir o ignorar las amenazas de ese nivel: las detecta pero no hace nada.' -SignalGroup 'ANTI_ANALYSIS'))
        }
    }
    $ids = $mp.PSObject.Properties['ThreatIDDefaultAction_Ids']
    $acts = $mp.PSObject.Properties['ThreatIDDefaultAction_Actions']
    if ($null -ne $ids -and $null -ne $acts -and $null -ne $ids.Value -and $null -ne $acts.Value) {
        $idList = @($ids.Value); $actList = @($acts.Value)
        for ($i = 0; $i -lt [Math]::Min($idList.Count, $actList.Count); $i++) {
            if (([int]$actList[$i]) -in $allowVals) {
                $out.Add((New-BHLowLevelFinding -Module 'evasion' -Category 'Configuracion que ciega' -Technique 'DEFENDER_PERMITE_AMENAZA_CONCRETA' -Severity 'Alta' -Mitre 'T1562.001' -Target ("Defender: amenaza {0} -> accion {1}" -f $idList[$i], $actList[$i]) -Detail 'Una amenaza concreta esta marcada como permitida: Defender la reconoce y la deja actuar.' -SignalGroup 'ANTI_ANALYSIS'))
            }
        }
    }
    $ipEx = $mp.PSObject.Properties['ExclusionIpAddress']
    if ($null -ne $ipEx -and $null -ne $ipEx.Value -and @($ipEx.Value).Count -gt 0) {
        $out.Add((New-BHLowLevelFinding -Module 'evasion' -Category 'Configuracion que ciega' -Technique 'DEFENDER_EXCLUSION_IP' -Severity 'Media' -Mitre 'T1562.001' -Target ("Defender: ExclusionIpAddress = {0}" -f (@($ipEx.Value) -join ', ')) -Detail 'El trafico con esas direcciones no lo inspecciona la proteccion de red de Defender.' -SignalGroup 'ANTI_ANALYSIS'))
    }
    return @($out)
}

function Get-BHEvasionToolBlockFindings {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Catalog
    )

    $out = New-Object System.Collections.Generic.List[object]
    $tools = @($Catalog['AnalysisToolNames'] | ForEach-Object { ([string]$_).ToLowerInvariant() })

    # IFEO: un 'Debugger' en una herramienta de analisis impide abrirla (se lanza otra cosa en su lugar)
    foreach ($ifeoRoot in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')) {
        if (-not (Test-Path -LiteralPath $ifeoRoot)) { continue }
        $errs = $null
        foreach ($k in @(Get-ChildItem -LiteralPath $ifeoRoot -ErrorAction SilentlyContinue -ErrorVariable errs)) {
            $exe = ([string]$k.PSChildName).ToLowerInvariant() -replace '\.exe$', ''
            if ($tools -notcontains $exe) { continue }
            $dbg = [string]$k.GetValue('Debugger', '')
            if ($dbg) {
                $out.Add((New-BHLowLevelFinding -Module 'evasion' -Category 'Bloqueo de herramientas' -Technique 'IFEO_BLOQUEA_HERRAMIENTA' -Severity 'Alta' -Mitre 'T1562.001' -Target ("{0}\{1}" -f $ifeoRoot, $k.PSChildName) -Detail ("Al abrir '{0}' Windows lanza en su lugar '{1}': impide usar esa herramienta de analisis o seguridad." -f $k.PSChildName, $dbg) -Evidence $dbg -SignalGroup 'ANTI_ANALYSIS'))
            }
        }
        if (@($errs).Count -gt 0) {
            Add-BHIncompleteCoverageRecord -Target $ifeoRoot -Reason ("{0} subclave(s) IFEO no accesibles" -f @($errs).Count) -Module 'evasion'
        }
    }
    # SilentProcessExit: lanza un programa cada vez que se cierra una herramienta
    $spe = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit'
    if (Test-Path -LiteralPath $spe) {
        foreach ($k in @(Get-ChildItem -LiteralPath $spe -ErrorAction SilentlyContinue)) {
            $mon = [string]$k.GetValue('MonitorProcess', '')
            if ($mon) {
                $out.Add((New-BHLowLevelFinding -Module 'evasion' -Category 'Bloqueo de herramientas' -Technique 'SILENT_PROCESS_EXIT' -Severity 'Media' -Mitre 'T1546.012' -Target ("{0}\{1}" -f $spe, $k.PSChildName) -Detail ("Cuando '{0}' termina, Windows lanza '{1}'." -f $k.PSChildName, $mon) -Evidence $mon -SignalGroup 'ANTI_ANALYSIS'))
            }
        }
    }
    # DisallowRun: lista de programas prohibidos
    foreach ($dr in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun')) {
        if (-not (Test-Path -LiteralPath $dr)) { continue }
        $key = Get-Item -LiteralPath $dr -ErrorAction SilentlyContinue
        if ($null -eq $key) { continue }
        foreach ($vn in @($key.GetValueNames())) {
            $prog = ([string]$key.GetValue($vn, '')).ToLowerInvariant() -replace '\.exe$', ''
            if ($tools -contains $prog) {
                $out.Add((New-BHLowLevelFinding -Module 'evasion' -Category 'Bloqueo de herramientas' -Technique 'DISALLOWRUN_HERRAMIENTA' -Severity 'Alta' -Mitre 'T1562.001' -Target ("{0}\{1} = {2}" -f $dr, $vn, $key.GetValue($vn, '')) -Detail 'Una directiva prohibe abrir esta herramienta de analisis o seguridad.' -SignalGroup 'ANTI_ANALYSIS'))
            }
        }
    }
    return @($out)
}

function Get-BHEvasionHostsFindings {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Catalog
    )

    $out = New-Object System.Collections.Generic.List[object]
    $hostsPath = Join-Path -Path $(if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }) -ChildPath 'System32\drivers\etc\hosts'
    if (-not (Test-Path -LiteralPath $hostsPath -PathType Leaf)) { return @() }
    $rx = [regex]$Catalog['HostsSecurityDomainRegex']
    $n = 0
    foreach ($line in [System.IO.File]::ReadAllLines($hostsPath)) {
        $n++
        $t = ($line -replace '#.*$', '').Trim()
        if (-not $t) { continue }
        $parts = @($t -split '\s+')
        if ($parts.Count -lt 2) { continue }
        foreach ($h in $parts[1..($parts.Count - 1)]) {
            if ($rx.IsMatch($h) -and $h -notmatch '(?i)^(localhost|localhost\.localdomain)$') {
                $out.Add((New-BHLowLevelFinding -Module 'evasion' -Category 'Configuracion que ciega' -Technique 'HOSTS_DESVIA_SEGURIDAD' -Severity 'Alta' -Mitre 'T1562.001' -Target ("{0} (linea {1})" -f $hostsPath, $n) -Detail ("El archivo hosts envia '{0}' a {1}: corta las actualizaciones o consultas de seguridad." -f $h, $parts[0]) -Evidence $t -SignalGroup 'ANTI_ANALYSIS'))
            }
        }
    }
    return @($out)
}

function Get-BHScanEvasionFindings {
    <#
    .SYNOPSIS
        Opcion [16] (primera parte) y paso de AUTO: proteccion contra la evasion del escaneo.
    #>
    [CmdletBinding()]
    param()

    Write-BHAuditEntry -Module 'evasion' -Function 'Get-BHScanEvasionFindings' -ActionRequested 'Buscar tecnicas de evasion del escaneo (Solo Lectura)' -Status 'Started'
    $all = New-Object System.Collections.Generic.List[object]
    $sevOrder = @{ 'Alta' = 0; 'Media' = 1; 'Baja' = 2 }
    try {
        if ($Script:BHSession.UseSyntheticData) {
            $syn = Get-BHSyntheticState
            if ($null -ne $syn -and $syn.PSObject.Properties.Match('ScanEvasionFindings').Count -gt 0) {
                foreach ($s in @($syn.ScanEvasionFindings)) { if ($null -ne $s) { $all.Add($s) } }
            }
        }
        else {
            $cat = Get-BHEvasionCatalog
            $sources = @(
                @{ Name = 'Nombres, flujos y extensiones (recorrido nativo)'; Run = { Get-BHEvasionFileSystemFindings -Catalog $cat } }
                @{ Name = 'Configuracion de Microsoft Defender'; Run = { Get-BHEvasionDefenderFindings -Catalog $cat } }
                @{ Name = 'Directivas, ETW, AMSI y registros de eventos'; Run = { Get-BHEvasionRegistryFindings -Catalog $cat } }
                @{ Name = 'Herramientas de analisis bloqueadas'; Run = { Get-BHEvasionToolBlockFindings -Catalog $cat } }
                @{ Name = 'Archivo hosts'; Run = { Get-BHEvasionHostsFindings -Catalog $cat } }
            )
            foreach ($src in $sources) {
                Write-Host ("[i] Antievasion: {0}..." -f $src.Name) -ForegroundColor DarkCyan
                try {
                    foreach ($f in @(& $src.Run)) { if ($null -ne $f) { $all.Add($f) } }
                }
                catch {
                    $null = Write-BHError -Code 'BH-2002' -AutoResolveCode -Context $src.Name -ErrorObject $_ -SilentConsole -AuditModule 'evasion' -AuditFunction 'Get-BHScanEvasionFindings' -AuditAction ("Consultar fuente '{0}'" -f $src.Name) -AuditStatus 'Skipped' -TargetArtifact ("Antievasion: {0}" -f $src.Name) -RecordIncompleteCoverage
                }
            }
        }

        $findings = @($all | Sort-Object -Property @{ Expression = { $sevOrder[[string]$_.Severity] } }, Category, Target)
        $Script:BHSession.ScanEvasionFindings = $findings
        $null = Export-BHTxtAndCsv -Data $findings -BaseName '20_ScanEvasion' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'evasion'
        Show-BHLowLevelSummary -Title 'ANTIEVASION DEL ESCANEO' -Findings $findings
        Write-BHAuditEntry -Module 'evasion' -Function 'Get-BHScanEvasionFindings' -ActionRequested 'Buscar tecnicas de evasion del escaneo' -Status 'Completed' -Result ("Hallazgos: {0} (Alta={1})" -f $findings.Count, @($findings | Where-Object { $_.Severity -eq 'Alta' }).Count)
        return $findings
    }
    catch {
        $null = Write-BHError -Code 'BH-2002' -AutoResolveCode -ErrorObject $_ -AuditModule 'evasion' -AuditFunction 'Get-BHScanEvasionFindings' -AuditAction 'Buscar tecnicas de evasion del escaneo' -AuditStatus 'Failed' -RecordIncompleteCoverage
        $Script:BHSession.ScanEvasionFindings = @()
        return @()
    }
}

function Show-BHLowLevelSummary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $false)][AllowEmptyCollection()][object[]]$Findings = @()
    )
    $hi = @($Findings | Where-Object { $_.Severity -eq 'Alta' }).Count
    $me = @($Findings | Where-Object { $_.Severity -eq 'Media' }).Count
    $lo = @($Findings | Where-Object { $_.Severity -eq 'Baja' }).Count
    Write-Host ("[{0}] Hallazgos: {1} (Alta {2}, Media {3}, Baja {4})" -f $Title, @($Findings).Count, $hi, $me, $lo) -ForegroundColor $(if ($hi -gt 0) { 'Red' } elseif ($me -gt 0) { 'Yellow' } else { 'Green' })
    foreach ($f in @($Findings | Where-Object { $_.Severity -ne 'Baja' } | Select-Object -First 15)) {
        Write-Host ("   [{0}] {1}: {2}" -f $f.Severity, $f.Technique, $f.Target) -ForegroundColor $(if ($f.Severity -eq 'Alta') { 'Red' } else { 'Yellow' })
    }
    if (@($Findings).Count -eq 0) {
        Write-Host '   Sin hallazgos. Revise la cobertura incompleta del informe: lo que no se pudo revisar NO esta verificado.' -ForegroundColor Gray
    }
}
