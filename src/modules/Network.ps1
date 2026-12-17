#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'network' de BunnyHunter (DFIR Toolkit) - Investigacion de red, TCP y DNS.
.DESCRIPTION
    Recopila conexiones TCP activas o en escucha (direccion local y remota, puertos,
    PID asociado, proceso relacionado y estado de conexion) e informacion de cache DNS.
    Presta atencion a los puertos vigilados de config\BunnyHunter.Config.psd1 (ForensicIndicators.TargetPortsTCP)
    sin considerarlos maliciosos unicamente por su numero.
#>

function Get-BHNetworkConnections {
    [CmdletBinding()]
    param()

    Write-BHAuditEntry `
        -Module 'network' `
        -Function 'Get-BHNetworkConnections' `
        -ActionRequested 'Recopilar conexiones TCP y correlacionar con PID/proceso y puertos de interes del caso' `
        -Status 'Started'

    $connList = New-Object System.Collections.Generic.List[PSObject]

    try {
        if ($Script:BHSession.UseSyntheticData) {
            $syn = Get-BHSyntheticState
            if ($null -ne $syn -and $null -ne $syn.NetworkConnections) {
                # El escenario sintetico es autocontenido: la calificacion de foco (IsTargetPortFocus) la define
                # el propio JSON, independientemente de los puertos vigilados de la configuracion local.
                foreach ($c in $syn.NetworkConnections) {
                    $connList.Add([PSCustomObject]$c)
                }
                $Script:BHSession.NetworkConnections = @($connList)
                $null = Export-BHTxtAndCsv -Data @($connList) -BaseName '07_NetworkTCP' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'network'

                Write-BHAuditEntry `
                    -Module 'network' `
                    -Function 'Get-BHNetworkConnections' `
                    -ActionRequested 'Recopilar conexiones TCP (Modo Sintetico)' `
                    -Status 'Completed' `
                    -Result ("Conexiones TCP cargadas: {0}" -f $connList.Count)
                return @($connList)
            }
            Invoke-BHThrowError -Code 'BH-1109' -Context 'Seccion NetworkConnections ausente en el JSON sintetico' -AuditModule 'network' -AuditFunction 'Get-BHNetworkConnections' -AuditAction 'Recopilar conexiones TCP (Modo Sintetico)'
        }

        if (-not (Get-Command -Name 'Get-NetTCPConnection' -ErrorAction SilentlyContinue)) {
            $null = Write-BHError -Code 'BH-1010' -Context 'Get-NetTCPConnection' -AuditModule 'network' -AuditFunction 'Get-BHNetworkConnections' -AuditAction 'Consultar conexiones TCP' -AuditStatus 'Skipped' -TargetArtifact 'Network:TCP' -RecordIncompleteCoverage
            $Script:BHSession.NetworkConnections = @()
            $null = Export-BHTxtAndCsv -Data @() -BaseName '07_NetworkTCP' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'network'
            return @()
        }

        $tcpConns = @(Get-NetTCPConnection -ErrorAction Stop)
        $svcPidMap = @{}
        $pidPortsMap = @{}
        try {
            $activeSvcs = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop | Where-Object { $_.ProcessId -gt 0 })
            foreach ($as in $activeSvcs) {
                $sPid = [int]$as.ProcessId
                if (-not $svcPidMap.ContainsKey($sPid)) {
                    $svcPidMap[$sPid] = New-Object System.Collections.Generic.List[string]
                }
                $svcPidMap[$sPid].Add([string]$as.Name)
            }
        } catch {
            $null = Write-BHError `
                -Code 'BH-1401' `
                -AutoResolveCode `
                -Context 'WMI:Win32_Service (correlacion TCP)' `
                -ErrorObject $_ `
                -SilentConsole `
                -AuditModule 'network' `
                -AuditFunction 'Get-BHNetworkConnections' `
                -AuditAction 'Mapear servicios a PIDs via Win32_Service' `
                -AuditStatus 'Skipped' `
                -TargetArtifact 'WMI:Win32_Service' `
                -RecordIncompleteCoverage
        }

        # Mapa previo de todos los puertos por PID para detectar cambio dinamico de puerto (Port-Hopping)
        foreach ($tPre in $tcpConns) {
            $pIdPre = [int]$tPre.OwningProcess
            if (-not $pidPortsMap.ContainsKey($pIdPre)) {
                $pidPortsMap[$pIdPre] = New-Object System.Collections.Generic.List[int]
            }
            if ($tPre.LocalPort -gt 0 -and (-not $pidPortsMap[$pIdPre].Contains([int]$tPre.LocalPort))) {
                $pidPortsMap[$pIdPre].Add([int]$tPre.LocalPort)
            }
            if ($tPre.RemotePort -gt 0 -and (-not $pidPortsMap[$pIdPre].Contains([int]$tPre.RemotePort))) {
                $pidPortsMap[$pIdPre].Add([int]$tPre.RemotePort)
            }
        }

        # Cache de firmas por ruta (antes se verificaba Authenticode una vez por cada socket)
        $netSigCache = @{}

        # Puertos vigilados (config\BunnyHunter.Config.psd1 -> ForensicIndicators.TargetPortsTCP) e IOCs de red externos
        $activeTargetPorts = @(Get-BHTargetPorts)
        $iocEndpoints = @(Get-BHExternalIocValues -Category 'NetworkEndpoints' | ForEach-Object { ([string]$_).ToLowerInvariant() })
        $iocNetNames = @(Get-BHIocNameSet)
        $netPathUnreadableCount = 0

        foreach ($tcp in $tcpConns) {
            $owningPid = [int]$tcp.OwningProcess
            $procName  = 'Unknown_Or_Hidden_From_CLI'
            $procPath  = ''
            $pathUnreadable = $false
            $isHiddenProc = $false
            try {
                $pObj = Get-Process -Id $owningPid -ErrorAction Stop
                if ($null -ne $pObj) {
                    $procName = [string]$pObj.ProcessName
                    try {
                        if ($pObj.PSObject.Properties.Match('Path').Count -gt 0 -and $pObj.Path) {
                            $procPath = [string]$pObj.Path
                        }
                        elseif ($owningPid -gt 4) {
                            $pathUnreadable = $true
                            $netPathUnreadableCount++
                        }
                    }
                    catch {
                        $procPath = ''
                        $pathUnreadable = $true
                        $netPathUnreadableCount++
                    }
                }
            }
            catch {
                $errMsg = $_.Exception.Message
                $isAccessDenied = ($_.Exception -is [System.UnauthorizedAccessException]) -or 
                                  ($errMsg -imatch 'access is denied|acceso denegado')
                if ($owningPid -gt 4 -and (-not $isAccessDenied)) {
                    if (-not $svcPidMap.ContainsKey($owningPid)) {
                        # Re-verificacion anti-carrera: si el PID existe en WMI o su socket ya no existe,
                        # el proceso simplemente arranco/termino entre consultas (no esta oculto).
                        $inWmi = $false
                        try { $inWmi = (@(Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId = {0}" -f $owningPid) -ErrorAction Stop | Where-Object { [int]$_.ProcessId -eq $owningPid }).Count -gt 0) } catch { $inWmi = $false }
                        $socketAlive = $false
                        try { $socketAlive = (@(Get-NetTCPConnection -OwningProcess $owningPid -ErrorAction Stop | Where-Object { [int]$_.OwningProcess -eq $owningPid }).Count -gt 0) } catch { $socketAlive = $false }
                        $isHiddenProc = ((-not $inWmi) -and $socketAlive)
                    }
                }
                $procName = if ($isAccessDenied) { 'Protected_System_Process' } else { 'Unknown_Or_NotFound' }
                $pathUnreadable = $true
                Add-BHIncompleteCoverageRecord -Target ("PID:{0}" -f $owningPid) -Reason $errMsg -Module 'network'
                Write-BHAuditEntry `
                    -Module 'network' `
                    -Function 'Get-BHNetworkConnections' `
                    -ActionRequested ("Consultar proceso PID {0}" -f $owningPid) `
                    -Status 'Skipped' `
                    -SkippedOperation ("Lectura de proceso PID {0}" -f $owningPid) `
                    -CancelOrDecisionReason $errMsg
            }

            $hostedServices = if ($svcPidMap.ContainsKey($owningPid)) { ($svcPidMap[$owningPid] -join ', ') } else { '' }
            $isDockerOrAiProc = ($procName -imatch 'docker|vpnkit|containerd|wsl|ollama|localai|llama' -or $hostedServices -imatch 'docker|wsl')

            # Comprobar firma digital del binario del proceso si la ruta esta disponible
            $isSigned = $false
            $sigInspectError = $false
            if (-not [string]::IsNullOrWhiteSpace($procPath) -and (Test-BHPath -LiteralPath $procPath -PathType Leaf)) {
                $sigCacheKey = $procPath.ToLowerInvariant()
                if ($netSigCache.ContainsKey($sigCacheKey)) {
                    $isSigned = [bool]$netSigCache[$sigCacheKey]
                }
                else {
                    try {
                        $sigObj = Get-AuthenticodeSignature -LiteralPath $procPath -ErrorAction Stop
                        if ($null -ne $sigObj -and $sigObj.Status -eq 'Valid') {
                            $isSigned = $true
                        }
                        $netSigCache[$sigCacheKey] = $isSigned
                    }
                    catch {
                        $isSigned = $false
                        $sigInspectError = $true
                        $null = Write-BHError -Code 'BH-1602' -AutoResolveCode -Context $procPath -ErrorObject $_ -SilentConsole -AuditModule 'network' -TargetArtifact $procPath -RecordIncompleteCoverage
                    }
                }
            }

            $isSuspiciousPath = (-not [string]::IsNullOrWhiteSpace($procPath)) -and ($procPath -imatch 'AppData\\Roaming|ProgramData|\\Temp\\')
            $isSignedServiceInProgramFiles = ($procPath -imatch 'Program Files|C:\\Windows\\System32') -and ($isSigned -or $procName -imatch '^(svchost|System|csrss|services|lsass)$')
            # No marcar como binario sin firma si simplemente no pudimos leer su ruta por falta de elevacion o fallo de CryptSvc
            $isUnsigned = (-not $isSigned) -and (-not $pathUnreadable) -and (-not $sigInspectError) -and (-not [string]::IsNullOrWhiteSpace($procPath)) -and (-not ($procName -imatch '^(System|Idle|Protected_System_Process|svchost)$'))

            $isMasqueraded = (
                ($procName -imatch '^svchost' -and (-not [string]::IsNullOrWhiteSpace($procPath)) -and $procPath -notmatch '(?i)^C:\\Windows\\System32\\svchost\.exe$') -or
                (Test-BHBrowserMasqueradePath -Path $procPath) -or
                $isSuspiciousPath -or
                ($iocNetNames.Count -gt 0 -and (($iocNetNames -contains ($procName + '.exe').ToLowerInvariant()) -or ($iocNetNames -contains $procName.ToLowerInvariant()))) -or
                $isHiddenProc
            )

            $localPort  = [int]$tcp.LocalPort
            $remotePort = [int]$tcp.RemotePort
            $dockerAiPorts = @(2375, 2376, 11434, 8000, 5000)

            $isCasePort = ($activeTargetPorts.Count -gt 0) -and (($localPort -in $activeTargetPorts) -or ($remotePort -in $activeTargetPorts))

            # En un puerto vigilado, la senal solo cuenta si el proceso esta sin firmar, enmascarado o en ruta sospechosa.
            # Un puerto 8080 de un servicio firmado en Program Files NO debe sumar.
            $isQualifiedCaseSignal = $isCasePort -and ($isUnsigned -or $isMasqueraded -or $isSuspiciousPath) -and (-not $isSignedServiceInProgramFiles)
            # En 443 (trafico web legitimo masivo) solo califican procesos ocultos o enmascarados SIN firma valida:
            # una aplicacion firmada instalada en AppData (Zoom, Spotify...) no es C2 por usar HTTPS.
            $isWebPortTarget = ($localPort -eq 443 -or $remotePort -eq 443) -and ($isHiddenProc -or ($isMasqueraded -and -not $isSigned))
            $remoteAddrStr = ([string]$tcp.RemoteAddress).ToLowerInvariant()
            $isIocEndpoint = ($iocEndpoints.Count -gt 0) -and (($iocEndpoints -contains $remoteAddrStr) -or ($iocEndpoints -contains ("{0}:{1}" -f $remoteAddrStr, $remotePort)))
            if ($isIocEndpoint -and $null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('ExternalIocMatches').Count -gt 0) {
                $Script:BHSession.ExternalIocMatches += [PSCustomObject]@{ IocType = 'NetworkEndpoint'; IocValue = ("{0}:{1}" -f $remoteAddrStr, $remotePort); MatchedArtifact = ("PID {0} {1}" -f $owningPid, $procName); Source = 'network' }
            }
            $isTargetPort = $isQualifiedCaseSignal -or $isWebPortTarget -or $isIocEndpoint

            $allPidPortsStr = if ($pidPortsMap.ContainsKey($owningPid)) { ($pidPortsMap[$owningPid] -join ', ') } else { [string]$localPort }

            $noteParts = New-Object System.Collections.Generic.List[string]
            if ($isHiddenProc) {
                $noteParts.Add('ALERTA ENGANO GUI/CLI: Socket TCP activo pertenece a un PID invisible para Get-Process (posible proceso oculto/rootkit).')
            }
            if ($isMasqueraded) {
                $noteParts.Add(("CAZA DE PUERTO DINAMICO (PORT-HOPPING): Proceso sospechoso '{0}' en '{1}' mantiene activos los puertos [{2}]. La contramedida bloqueara el binario y su servicio en TODOS los puertos (1-65535)." -f $procName, $procPath, $allPidPortsStr))
            }
            if ($isDockerOrAiProc -or ($localPort -in $dockerAiPorts) -or ($remotePort -in $dockerAiPorts)) {
                $noteParts.Add(("CANAL DOCKER / IA LOCAL DETECTADO: Proceso '{0}' en puerto {1}->{2} (funciona en red interna/localhost incluso sin Internet)." -f $procName, $localPort, $remotePort))
            }
            if (-not [string]::IsNullOrWhiteSpace($hostedServices)) {
                $noteParts.Add(("Servicio(s) asociado(s) al PID: [{0}]." -f $hostedServices))
            }
            if ($isIocEndpoint) {
                $noteParts.Add('COINCIDENCIA CON IOC DE RED EXTERNO (direccion/puerto remoto incluido en el fichero de IOCs del analista).')
            }
            if ($isSignedServiceInProgramFiles) {
                $noteParts.Add('Servicio o aplicacion firmada en Program Files/System32; actividad legitima descartada para C2.')
            } elseif ($isQualifiedCaseSignal -or $isWebPortTarget) {
                $noteParts.Add('Puerto foco calificado (puerto vigilado o 443 con proceso sin firmar, enmascarado o en ruta anomala).')
            }
            if ($noteParts.Count -eq 0) {
                $noteParts.Add('Conexion TCP estandar')
            }

            $connList.Add([PSCustomObject]@{
                Protocol           = 'TCP'
                LocalAddress       = [string]$tcp.LocalAddress
                LocalPort          = $localPort
                RemoteAddress      = [string]$tcp.RemoteAddress
                RemotePort         = $remotePort
                State              = [string]$tcp.State
                OwningPID          = $owningPid
                ProcessName        = if (-not [string]::IsNullOrWhiteSpace($hostedServices)) { ("{0} [Svc:{1}]" -f $procName, $hostedServices) } else { $procName }
                ProcessPath        = $procPath
                IsTargetPortFocus   = [bool]$isTargetPort
                AnalyticalNote     = ($noteParts -join ' ')
            })
        }

        if ((-not (Test-BHIsAdmin)) -and $netPathUnreadableCount -gt 0) {
            $null = Write-BHError `
                -Code 'BH-1008' `
                -Context ("{0} conexion(es) TCP pertenecen a procesos cuya ruta requiere elevacion" -f $netPathUnreadableCount) `
                -SilentConsole `
                -AuditModule 'network' `
                -TargetArtifact 'Network:ProcessPaths' `
                -RecordIncompleteCoverage
        }

        $Script:BHSession.NetworkConnections = @($connList)
        $null = Export-BHTxtAndCsv -Data @($connList) -BaseName '07_NetworkTCP' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'network'

        Write-BHAuditEntry `
            -Module 'network' `
            -Function 'Get-BHNetworkConnections' `
            -ActionRequested 'Recopilar conexiones TCP y correlacionar con PID/proceso' `
            -Status 'Completed' `
            -Result ("Conexiones TCP inventariadas: {0}" -f $connList.Count)

        return @($connList)
    }
    catch {
        $errInfo = Write-BHError `
            -Code 'BH-1501' `
            -AutoResolveCode `
            -Domain 'Network' `
            -ErrorObject $_ `
            -SilentConsole `
            -AuditModule 'network' `
            -AuditFunction 'Get-BHNetworkConnections' `
            -AuditAction 'Recopilar conexiones TCP' `
            -AuditStatus 'Failed' `
            -RecordIncompleteCoverage
        throw ("{0} Que hacer: {1} (Ver {2})" -f $errInfo.DisplayLine, $errInfo.Action, $errInfo.DocAnchor)
    }
}

function Get-BHDnsCache {
    [CmdletBinding()]
    param()

    Write-BHAuditEntry `
        -Module 'network' `
        -Function 'Get-BHDnsCache' `
        -ActionRequested 'Consultar cache local de resolucion DNS' `
        -Status 'Started'

    $dnsList = New-Object System.Collections.Generic.List[PSObject]

    try {
        if ($Script:BHSession.UseSyntheticData) {
            $syn = Get-BHSyntheticState
            if ($null -ne $syn -and $null -ne $syn.DnsCacheEntries) {
                foreach ($d in $syn.DnsCacheEntries) {
                    $dnsList.Add([PSCustomObject]$d)
                }
                $Script:BHSession.DnsCacheEntries = @($dnsList)
                $null = Export-BHTxtAndCsv -Data @($dnsList) -BaseName '08_DnsCache' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'network'

                Write-BHAuditEntry `
                    -Module 'network' `
                    -Function 'Get-BHDnsCache' `
                    -ActionRequested 'Consultar cache DNS (Modo Sintetico)' `
                    -Status 'Completed' `
                    -Result ("Entradas DNS cargadas: {0}" -f $dnsList.Count)
                return @($dnsList)
            }
            Invoke-BHThrowError -Code 'BH-1109' -Context 'Seccion DnsCacheEntries ausente en el JSON sintetico' -AuditModule 'network' -AuditFunction 'Get-BHDnsCache' -AuditAction 'Consultar cache DNS (Modo Sintetico)'
        }

        if (Get-Command -Name 'Get-DnsClientCache' -ErrorAction SilentlyContinue) {
            $entries = try {
                @(Get-DnsClientCache -ErrorAction Stop)
            }
            catch {
                $null = Write-BHError -Code 'BH-1502' -AutoResolveCode -Domain 'Network' -Context 'Network:DnsClientCache' -ErrorObject $_ -SilentConsole -AuditModule 'network' -TargetArtifact 'Network:DnsClientCache' -RecordIncompleteCoverage
                @()
            }
            foreach ($e in $entries) {
                $ttlVal = [int64]0
                [void][int64]::TryParse([string]$e.TimeToLive, [ref]$ttlVal)
                $dnsList.Add([PSCustomObject]@{
                    EntryName  = [string]$e.Entry
                    RecordType = [string]$e.Type
                    Data       = [string]$e.Data
                    TimeToLive = $ttlVal
                    Status     = [string]$e.Status
                })
            }
        }
        else {
            $null = Write-BHError -Code 'BH-1010' -Context 'Get-DnsClientCache' -SilentConsole -AuditModule 'network' -TargetArtifact 'Network:DnsClientCache' -RecordIncompleteCoverage
        }

        $Script:BHSession.DnsCacheEntries = @($dnsList)
        $null = Export-BHTxtAndCsv -Data @($dnsList) -BaseName '08_DnsCache' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'network'

        Write-BHAuditEntry `
            -Module 'network' `
            -Function 'Get-BHDnsCache' `
            -ActionRequested 'Consultar cache local de resolucion DNS' `
            -Status 'Completed' `
            -Result ("Entradas DNS recopiladas: {0}" -f $dnsList.Count)

        return @($dnsList)
    }
    catch {
        $null = Write-BHError `
            -Code 'BH-1502' `
            -AutoResolveCode `
            -Domain 'Network' `
            -ErrorObject $_ `
            -AuditModule 'network' `
            -AuditFunction 'Get-BHDnsCache' `
            -AuditAction 'Consultar cache local de resolucion DNS' `
            -AuditStatus 'Failed' `
            -RecordIncompleteCoverage
        return @()
    }
}

function Invoke-BHNetworkAndFirewallInvestigation {
    [CmdletBinding()]
    param()

    $cfgPorts = @(Get-BHTargetPorts)
    $targetPortStr = if ($cfgPorts.Count -gt 0) {
        ($cfgPorts -join ', ')
    } else {
        'sin puertos vigilados configurados'
    }

    Write-BHSectionHeader -Title 'OPCION [4] - RED, CONEXIONES TCP, DNS Y FIREWALL' -Subtitle ("Analisis de solo lectura de sockets TCP (foco: {0}), DNS y reglas de firewall" -f $targetPortStr)

    $conns = @(try { Get-BHNetworkConnections } catch { $null = Write-BHError -Code 'BH-1501' -AutoResolveCode -Domain 'Network' -ErrorObject $_ -AuditOption '4' -AuditModule 'network' -AuditFunction 'Invoke-BHNetworkAndFirewallInvestigation' -AuditAction 'Recopilar conexiones TCP' -AuditStatus 'Failed' -RecordIncompleteCoverage; @() })
    $dns   = @(try { Get-BHDnsCache }           catch { $null = Write-BHError -Code 'BH-1502' -AutoResolveCode -Domain 'Network' -ErrorObject $_ -AuditOption '4' -AuditModule 'network' -AuditFunction 'Invoke-BHNetworkAndFirewallInvestigation' -AuditAction 'Consultar cache DNS' -AuditStatus 'Failed' -RecordIncompleteCoverage; @() })
    $fw    = try { Get-BHFirewallState }        catch { $null = Write-BHError -Code 'BH-1503' -AutoResolveCode -Domain 'Firewall' -ErrorObject $_ -AuditOption '4' -AuditModule 'firewall' -AuditFunction 'Invoke-BHNetworkAndFirewallInvestigation' -AuditAction 'Consultar Firewall' -AuditStatus 'Failed' -RecordIncompleteCoverage; [PSCustomObject]@{ Profiles = @(); Rules = @() } }
    $packetTools = @(try { Get-BHPacketToolFindings } catch { $null = Write-BHError -Code 'BH-1507' -AutoResolveCode -ErrorObject $_ -AuditOption '4' -AuditModule 'packettools' -AuditFunction 'Invoke-BHNetworkAndFirewallInvestigation' -AuditAction 'Consultar herramientas de paquetes' -AuditStatus 'Failed' -RecordIncompleteCoverage; @() })

    Write-Host ("[+] Conexiones TCP registradas : {0}" -f @($conns).Count) -ForegroundColor Green
    Write-Host ("[+] Entradas cache DNS         : {0}" -f @($dns).Count) -ForegroundColor Green
    Write-Host ("[+] Reglas de firewall foco    : {0}" -f @($fw.Rules).Count) -ForegroundColor Green

    $focusConns = @($conns | Where-Object { $_.IsTargetPortFocus -eq $true })
    if ($focusConns.Count -gt 0) {
        Write-Host ("`n--- Conexiones TCP calificadas como foco (puertos vigilados: {0}) ---" -f $targetPortStr) -ForegroundColor Yellow
        $focusConns | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningPID, ProcessName | Format-Table -AutoSize | Out-Host
    }

    $ranTools = @($packetTools | Where-Object { $_.EvidenceLevel -in @('EN EJECUCION', 'EJECUTADO') })
    Write-Host ("[+] Herramientas de paquetes   : {0} hallazgo(s), {1} con prueba de ejecucion" -f $packetTools.Count, $ranTools.Count) -ForegroundColor $(if ($ranTools.Count -gt 0) { 'Yellow' } else { 'Green' })
    if ($packetTools.Count -gt 0) {
        Write-Host "`n--- Scapy y herramientas de paquetes (doble uso: no implica malware) ---" -ForegroundColor Yellow
        $packetTools | Select-Object EvidenceLevel, ToolName, Source, TimestampUtc, Artifact -First 25 | Format-Table -AutoSize -Wrap | Out-Host
    }

    return [PSCustomObject]@{
        Connections = $conns
        DnsCache    = $dns
        Firewall    = $fw
        PacketTools = $packetTools
    }
}
