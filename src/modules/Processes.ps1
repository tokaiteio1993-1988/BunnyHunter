#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'processes' de BunnyHunter (DFIR Toolkit) - Adquisicion y analisis de procesos.
.DESCRIPTION
    Enumera procesos en ejecucion incluyendo nombre, PID, ruta, linea de comandos,
    usuario propietario, proceso padre (PPID), fecha de inicio y firma digital.
    Destaca elementos de interes (binarios sin firma, rutas camufladas, IOCs) sin presuponer maliciosidad.
#>

function Get-BHProcesses {
    [CmdletBinding()]
    param()

    Write-BHAuditEntry `
        -Module 'processes' `
        -Function 'Get-BHProcesses' `
        -ActionRequested 'Enumerar procesos activos, linea de comandos, PPID, usuario y firmas digitales' `
        -Status 'Started'

    $processList = New-Object System.Collections.Generic.List[PSObject]

    try {
        if ($Script:BHSession.UseSyntheticData) {
            $syn = Get-BHSyntheticState
            if ($null -ne $syn -and $null -ne $syn.Processes) {
                foreach ($p in $syn.Processes) {
                    $processList.Add([PSCustomObject]$p)
                }
                $Script:BHSession.Processes = @($processList)
                $null = Export-BHTxtAndCsv -Data @($processList) -BaseName '03_Processes' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'processes'

                Write-BHAuditEntry `
                    -Module 'processes' `
                    -Function 'Get-BHProcesses' `
                    -ActionRequested 'Enumerar procesos activos (Modo Sintetico)' `
                    -Status 'Completed' `
                    -Result ("Procesos cargados: {0}" -f $processList.Count)
                return @($processList)
            }
            Invoke-BHThrowError -Code 'BH-1109' -Context 'Seccion Processes ausente en el JSON sintetico' -AuditModule 'processes' -AuditFunction 'Get-BHProcesses' -AuditAction 'Enumerar procesos activos (Modo Sintetico)'
        }

        $wmiProcs = try {
            @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
        }
        catch {
            $errWmi = Write-BHError -Code 'BH-1401' -AutoResolveCode -Context 'WMI:Win32_Process' -ErrorObject $_ -SilentConsole -AuditModule 'processes' -AuditFunction 'Get-BHProcesses' -AuditAction 'Consultar Win32_Process' -AuditStatus 'Failed' -TargetArtifact 'WMI:Win32_Process' -RecordIncompleteCoverage
            throw ("{0} Que hacer: {1} (Ver {2})" -f $errWmi.DisplayLine, $errWmi.Action, $errWmi.DocAnchor)
        }
        $pidMap = @{}
        foreach ($wp in $wmiProcs) {
            $pidMap[[int]$wp.ProcessId] = [string]$wp.Name
        }

        # Pre-cargar todos los PIDs que mantienen actividad TCP en cualquier puerto (caza por comportamiento aunque cambie de nombre y ruta)
        $activeTcpPids = @{}
        try {
            if (Get-Command -Name 'Get-NetTCPConnection' -ErrorAction SilentlyContinue) {
                foreach ($tc in @(Get-NetTCPConnection -ErrorAction Stop)) {
                    $activeTcpPids[[int]$tc.OwningProcess] = $true
                }
            }
            else {
                $null = Write-BHError -Code 'BH-1010' -Context 'Get-NetTCPConnection' -SilentConsole -AuditModule 'processes' -TargetArtifact 'Network:TCP' -RecordIncompleteCoverage
            }
        } catch {
            $null = Write-BHError -Code 'BH-1501' -AutoResolveCode -Domain 'Network' -Context 'Pre-carga TCP en procesos' -ErrorObject $_ -SilentConsole -AuditModule 'processes' -AuditFunction 'Get-BHProcesses' -AuditAction 'Pre-cargar conexiones TCP activas' -AuditStatus 'Skipped' -TargetArtifact 'Get-NetTCPConnection' -RecordIncompleteCoverage
        }

        $iocProcNames = @(Get-BHExternalIocValues -Category 'ProcessNames' | ForEach-Object { ([string]$_).ToLowerInvariant() })
        $ownerDeniedCount = 0
        $pathHiddenCount = 0

        foreach ($wp in $wmiProcs) {
            $procId   = [int]$wp.ProcessId
            $parentId = [int]$wp.ParentProcessId
            $parentName = if ($pidMap.ContainsKey($parentId)) { $pidMap[$parentId] } else { 'NonExistentOrExited' }
            $exePath  = [string]$wp.ExecutablePath
            $cmdLine  = [string]$wp.CommandLine
            if ($procId -gt 4 -and [string]::IsNullOrWhiteSpace($exePath)) { $pathHiddenCount++ }

            $ownerUser = 'Unavailable (Requires Elevation or System Process)'
            try {
                $ownerRes = Invoke-CimMethod -InputObject $wp -MethodName GetOwner -ErrorAction Stop
                if ($null -ne $ownerRes -and $ownerRes.User) {
                    $ownerUser = ("{0}\{1}" -f $ownerRes.Domain, $ownerRes.User)
                }
            }
            catch {
                $ownerDeniedCount++
                Write-Verbose ("Sin permisos para leer propietario del proceso: {0}" -f $_.Exception.Message)
                if (Get-Command -Name 'Add-BHIncompleteCoverageRecord' -ErrorAction SilentlyContinue) {
                    Add-BHIncompleteCoverageRecord -Target ("PID {0} ({1})" -f $procId, $wp.Name) -Reason ("Permiso denegado para consultar GetOwner: {0}" -f $_.Exception.Message) -Module 'processes'
                }
            }

            $startTimeUtc = 'Unavailable'
            if ($null -ne $wp.CreationDate) {
                try { $startTimeUtc = ([datetime]$wp.CreationDate).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { $startTimeUtc = 'Unavailable' }
            }

            $sigInfo = if (-not [string]::IsNullOrWhiteSpace($exePath)) {
                Get-BHFileSignatureInfo -FilePath $exePath
            } else {
                [PSCustomObject]@{
                    Status        = 'NoExecutablePath'
                    SignerSubject = ''
                }
            }

            $selfCheck = if (Get-Command -Name 'Test-BHIsTrustedSelfOrImpostor' -ErrorAction SilentlyContinue) {
                Test-BHIsTrustedSelfOrImpostor -CandidatePid $procId -FilePath $exePath -CommandLine $cmdLine
            } else {
                [PSCustomObject]@{ IsTrustedSelf = ($procId -eq [int]$PID); IsCamouflagedImpostor = $false; ImpostorAlertNote = '' }
            }

            $isUnsignedBinary = ($sigInfo.Status -notin @('Valid', 'InspectionError', 'NoExecutablePath') -and $procId -gt 4 -and (-not $selfCheck.IsTrustedSelf) -and -not [string]::IsNullOrWhiteSpace($exePath))
            $hasTcpActivity   = $activeTcpPids.ContainsKey($procId)
            $touchesRegOrCmd  = ((-not $selfCheck.IsTrustedSelf) -and ($cmdLine -imatch 'reg(\.exe)?\s+(add|delete)|Add-MpPreference|Set-MpPreference|ExclusionPath|\.cmd\b|\.bat\b|sc(\.exe)?\s+config'))
            $isBrowserMasqPath = (Test-BHBrowserMasqueradePath -Path $exePath)
            $isIocProcessName = ($iocProcNames.Count -gt 0 -and ($iocProcNames -contains ([string]$wp.Name).ToLowerInvariant()))

            # Caza por comportamiento, ausencia de firma y deteccion de impostores (excluyendo unicamente al propio $PID verificado).
            # Los navegadores legitimos (Program Files / AppData\Local) no se marcan; solo carpetas de navegador en AppData\Roaming.
            $isForensicHighlight = if ($selfCheck.IsTrustedSelf) {
                $false
            } else {
                (
                    $selfCheck.IsCamouflagedImpostor -or
                    $isUnsignedBinary -or
                    $touchesRegOrCmd -or
                    $isIocProcessName -or
                    $isBrowserMasqPath
                )
            }

            $obsNote = 'Proceso estandar firmado'
            if ($selfCheck.IsTrustedSelf) {
                $obsNote = 'Proceso anfitrion verificado criptograficamente en RAM (Sesion actual de la herramienta forense).'
            }
            elseif ($selfCheck.IsCamouflagedImpostor) {
                $obsNote = $selfCheck.ImpostorAlertNote
            }
            elseif ($isIocProcessName) {
                $obsNote = ("COINCIDENCIA CON IOC EXTERNO: nombre de proceso '{0}' incluido en el fichero de IOCs del analista." -f $wp.Name)
                if ($null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('ExternalIocMatches').Count -gt 0) {
                    $Script:BHSession.ExternalIocMatches += [PSCustomObject]@{ IocType = 'ProcessName'; IocValue = [string]$wp.Name; MatchedArtifact = ("PID {0} {1}" -f $procId, $exePath); Source = 'processes' }
                }
            }
            elseif ($isBrowserMasqPath) {
                $obsNote = 'ALERTA TROYANO CAMUFLADO: Ejecutable corriendo desde una carpeta de navegador en AppData\Roaming (ubicacion no legitima para navegadores).'
            }
            elseif ($isUnsignedBinary -and ($hasTcpActivity -or $touchesRegOrCmd)) {
                $obsNote = '[CANDIDATO PRINCIPAL 2o MALWARE (.EXE SIN FIRMA + ACTIVIDAD TCP / REGISTRO)] Proceso sin firma digital que mantiene comunicaciones TCP y/o modifica el Registro/Defender (independientemente de su nombre o carpeta actual).'
            }
            elseif ($isUnsignedBinary) {
                $obsNote = '[EJECUTABLE SIN FIRMA DETECTADO] Proceso en ejecucion sin firma Authenticode valida; su carpeta actual ha sido anadida automaticamente al barrido de archivos y hashes.'
            }
            elseif ($isForensicHighlight) {
                $obsNote = 'Coincide con indicador de interes o actividad de script .cmd / Registro (requiere verificacion)'
            }

            $processList.Add([PSCustomObject]@{
                ProcessName        = [string]$wp.Name
                PID                = $procId
                ParentPID          = $parentId
                ParentProcessName  = $parentName
                ExecutablePath     = $exePath
                CommandLine        = $cmdLine
                Owner              = $ownerUser
                StartTimeUtc       = $startTimeUtc
                SignatureStatus    = $sigInfo.Status
                SignerSubject      = $sigInfo.SignerSubject
                ForensicFocusInterest = [bool]$isForensicHighlight
                ObservationNote    = $obsNote
            })
        }

        if ((-not (Test-BHIsAdmin)) -and ($ownerDeniedCount -gt 0 -or $pathHiddenCount -gt 0)) {
            $null = Write-BHError `
                -Code 'BH-1008' `
                -Context ("Procesos sin ruta visible={0}, propietarios restringidos={1}" -f $pathHiddenCount, $ownerDeniedCount) `
                -AuditModule 'processes' `
                -AuditFunction 'Get-BHProcesses' `
                -AuditAction 'Cobertura parcial de procesos sin elevacion' `
                -AuditStatus 'Skipped' `
                -TargetArtifact 'Processes:Elevation' `
                -RecordIncompleteCoverage
        }

        # Comparacion Cruzada Anti-Engano GUI/CLI: Verificar si existen PIDs con sockets TCP o Servicios que se ocultan de Win32_Process
        try {
            $netPids = @()
            if (Get-Command -Name 'Get-NetTCPConnection' -ErrorAction SilentlyContinue) {
                $netPids = @(Get-NetTCPConnection -ErrorAction Stop | Select-Object -ExpandProperty OwningProcess -Unique)
            }
            foreach ($np in $netPids) {
                $npInt = [int]$np
                if ($npInt -gt 4 -and (-not $pidMap.ContainsKey($npInt))) {
                    # Re-verificacion anti-carrera: la tabla TCP se lee segundos despues de Win32_Process.
                    # Un proceso que arranco (o termino) entre ambas lecturas NO es un proceso oculto.
                    # Solo se alerta si el socket sigue activo y el PID sigue invisible para WMI y Get-Process.
                    $visibleNow = $false
                    try {
                        if (@(Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId = {0}" -f $npInt) -ErrorAction Stop | Where-Object { [int]$_.ProcessId -eq $npInt }).Count -gt 0) { $visibleNow = $true }
                    } catch { $visibleNow = $false }
                    if (-not $visibleNow) {
                        try { $null = Get-Process -Id $npInt -ErrorAction Stop; $visibleNow = $true } catch { $visibleNow = $false }
                    }
                    if ($visibleNow) { continue }
                    $stillHasSocket = $false
                    try { $stillHasSocket = (@(Get-NetTCPConnection -OwningProcess $npInt -ErrorAction Stop | Where-Object { [int]$_.OwningProcess -eq $npInt }).Count -gt 0) } catch { $stillHasSocket = $false }
                    if (-not $stillHasSocket) { continue }
                    $processList.Add([PSCustomObject]@{
                        ProcessName        = '[PROCESO_OCULTO_DE_GUI_CLI]'
                        PID                = $npInt
                        ParentPID          = 0
                        ParentProcessName  = 'HiddenOrHooked'
                        ExecutablePath     = 'Unknown (Hidden from Win32_Process API)'
                        CommandLine        = 'Detectado mediante socket TCP activo sin entrada en Win32_Process'
                        Owner              = 'Unknown'
                        StartTimeUtc       = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                        SignatureStatus    = 'HiddenProcess'
                        SignerSubject      = ''
                        ForensicFocusInterest = $true
                        ObservationNote    = 'ALERTA MAXIMA ANTI-ROOTKIT: Este PID mantiene conexiones de red activas pero se oculta de la lista de procesos estandar.'
                    })
                }
            }
        } catch {
            $null = Write-BHError `
                -Code 'BH-1501' `
                -AutoResolveCode `
                -Domain 'Network' `
                -Context 'Cross-view sockets TCP vs Win32_Process' `
                -ErrorObject $_ `
                -SilentConsole `
                -AuditModule 'processes' `
                -AuditFunction 'Get-BHProcesses' `
                -AuditAction 'Detectar sockets huerfanos / procesos ocultos de Win32_Process' `
                -AuditStatus 'Skipped' `
                -TargetArtifact 'Processes:TcpCrossView' `
                -RecordIncompleteCoverage
        }

        $Script:BHSession.Processes = @($processList)
        $null = Export-BHTxtAndCsv -Data @($processList) -BaseName '03_Processes' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'processes'

        Write-BHAuditEntry `
            -Module 'processes' `
            -Function 'Get-BHProcesses' `
            -ActionRequested 'Enumerar procesos activos, linea de comandos, PPID, usuario y firmas digitales' `
            -Status 'Completed' `
            -Result ("Procesos inventariados: {0}" -f $processList.Count)

        return @($processList)
    }
    catch {
        $errInfo = Write-BHError `
            -Code 'BH-1404' `
            -AutoResolveCode `
            -ErrorObject $_ `
            -SilentConsole `
            -AuditModule 'processes' `
            -AuditFunction 'Get-BHProcesses' `
            -AuditAction 'Enumerar procesos activos' `
            -AuditStatus 'Failed'
        throw ("{0} Que hacer: {1} (Ver {2})" -f $errInfo.DisplayLine, $errInfo.Action, $errInfo.DocAnchor)
    }
}

function Invoke-BHProcessesServicesPersistence {
    [CmdletBinding()]
    param()

    Write-BHSectionHeader -Title 'OPCION [3] - PROCESOS, SERVICIOS, CONTROLADORES Y PERSISTENCIA' -Subtitle 'Adquisicion de solo lectura de ejecucion activa y mecanismos de autoarranque'

    $procs   = @(try { Get-BHProcesses }   catch { $null = Write-BHError -Code 'BH-1404' -AutoResolveCode -ErrorObject $_ -AuditOption '3' -AuditModule 'processes' -AuditFunction 'Invoke-BHProcessesServicesPersistence' -AuditAction 'Recopilar procesos' -AuditStatus 'Failed' -RecordIncompleteCoverage; @() })
    $svcs    = @(try { Get-BHServices }    catch { $null = Write-BHError -Code 'BH-1405' -AutoResolveCode -ErrorObject $_ -AuditOption '3' -AuditModule 'services' -AuditFunction 'Invoke-BHProcessesServicesPersistence' -AuditAction 'Recopilar servicios' -AuditStatus 'Failed' -RecordIncompleteCoverage; @() })
    $drivers = @(try { Get-BHDrivers }     catch { $null = Write-BHError -Code 'BH-1406' -AutoResolveCode -ErrorObject $_ -AuditOption '3' -AuditModule 'services' -AuditFunction 'Invoke-BHProcessesServicesPersistence' -AuditAction 'Recopilar controladores' -AuditStatus 'Failed' -RecordIncompleteCoverage; @() })
    $pers    = @(try { Get-BHPersistence } catch { $null = Write-BHError -Code 'BH-1407' -AutoResolveCode -ErrorObject $_ -AuditOption '3' -AuditModule 'persistence' -AuditFunction 'Invoke-BHProcessesServicesPersistence' -AuditAction 'Recopilar persistencia' -AuditStatus 'Failed' -RecordIncompleteCoverage; @() })

    Write-Host ("[+] Procesos recopilados      : {0}" -f @($procs).Count) -ForegroundColor Green
    Write-Host ("[+] Servicios recopilados     : {0}" -f @($svcs).Count) -ForegroundColor Green
    Write-Host ("[+] Controladores recopilados : {0}" -f @($drivers).Count) -ForegroundColor Green
    Write-Host ("[+] Entradas de persistencia  : {0}" -f @($pers).Count) -ForegroundColor Green

    $focusProcs = @($procs | Where-Object { $_.ForensicFocusInterest -eq $true })
    if ($focusProcs.Count -gt 0) {
        Write-Host "`n--- Procesos de interes forense ---" -ForegroundColor Yellow
        $focusProcs | Select-Object ProcessName, PID, ParentPID, Owner, SignatureStatus, ExecutablePath | Format-Table -AutoSize | Out-Host
    }

    $focusPers = @($pers | Where-Object { $_.ForensicFocusInterest -eq $true -or -not $_.TargetFileExists })
    if ($focusPers.Count -gt 0) {
        Write-Host "`n--- Entradas de persistencia de interes / binarios ausentes ---" -ForegroundColor Yellow
        $focusPers | Select-Object Mechanism, EntryName, TargetFileExists, SignatureStatus, CommandOrPath | Format-Table -AutoSize | Out-Host
    }

    return [PSCustomObject]@{
        Processes   = $procs
        Services    = $svcs
        Drivers     = $drivers
        Persistence = $pers
    }
}

function Invoke-BHRealTimeMonitor {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [int]$Cycles = 10,

        [Parameter(Mandatory = $false)]
        [int]$IntervalSeconds = 2
    )

    if ($Cycles -lt 1) { $Cycles = 1 }
    if ($IntervalSeconds -lt 1) { $IntervalSeconds = 1 }

    Write-BHSectionHeader -Title 'RADAR EN TIEMPO REAL (ANTI-EVASION / PROCESOS, SERVICIOS, PUERTOS TCP Y BLINDAJE)' -Subtitle 'Vigilancia activa en vivo de todo lo que hace el malware sin permitir que modifique el script'

    Write-BHAuditEntry `
        -OptionSelected 'RT' `
        -Module 'processes' `
        -Function 'Invoke-BHRealTimeMonitor' `
        -ActionRequested ("Iniciar monitorizacion en tiempo real ({0} ciclos x {1}s)" -f $Cycles, $IntervalSeconds) `
        -Status 'Started'

    $rtEvents = New-Object System.Collections.Generic.List[PSObject]
    $rtExported = $false
    $rtWarnedFlags = @{}

    try {
        if ($Script:BHSession.UseSyntheticData) {
            $nowUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            $rtEvents.Add([PSCustomObject]@{
                TimestampUtc = $nowUtc
                EventType    = 'RT_SELF_INTEGRITY'
                Entity       = 'BunnyHunter.ps1 + 20 Modulos'
                Details      = 'Integridad SHA-256 de todos los scripts verificada en RAM; cero alteraciones.'
            })
            $rtEvents.Add([PSCustomObject]@{
                TimestampUtc = $nowUtc
                EventType    = 'RT_SVC_PORT_MONITOR'
                Entity       = 'Service: NetSyncCacheSvc (PID 6124 -> netsync_host.exe)'
                Details      = 'Servicio no firmado activo manteniendo sockets TCP en puertos 4444 (Listen), 8080, 443 y 9001.'
            })
            $rtEvents.Add([PSCustomObject]@{
                TimestampUtc = $nowUtc
                EventType    = 'RT_BROWSER_MASQUERADE_WATCH'
                Entity       = 'C:\Users\usuario_estandar\AppData\Roaming\Microsoft\EdgeUpdate\edge_update.exe'
                Details      = 'Vigilancia activa sobre carpeta de navegador camuflada y script env_refresh.cmd.'
            })

            Write-Host "[+] [MODO SINTETICO] Eventos del Radar en Tiempo Real capturados:" -ForegroundColor Green
            $rtEvents | Format-Table -AutoSize | Out-Host
            $null = Export-BHTxtAndCsv -Data @($rtEvents) -BaseName '03B_RealTimeMonitorEvents' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'processes'
            $rtExported = $true
            Write-BHAuditEntry -OptionSelected 'RT' -Module 'processes' -Function 'Invoke-BHRealTimeMonitor' -ActionRequested 'Finalizar ciclo de monitorizacion en tiempo real (Modo Sintetico)' -Status 'Completed' -Result ("Eventos capturados: {0}" -f $rtEvents.Count)
            return @($rtEvents)
        }

        Write-Host ("[i] Capturando linea base instantanea de Procesos, Servicios, Puertos TCP y Exclusiones...") -ForegroundColor Cyan
        $baseProcs = @{}
        $initProcs = try {
            @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
        }
        catch {
            $rtWarnedFlags['Win32_Process'] = $true
            $null = Write-BHError -Code 'BH-1401' -AutoResolveCode -Context 'RT:Win32_Process' -ErrorObject $_ -AuditOption 'RT' -AuditModule 'processes' -TargetArtifact 'Win32_Process' -RecordIncompleteCoverage
            @()
        }
        foreach ($p in $initProcs) {
            $baseProcs[[int]$p.ProcessId] = ("{0} | {1}" -f $p.Name, $p.CommandLine)
        }

        $baseSvcs = @{}
        $initSvcs = try {
            @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)
        }
        catch {
            $rtWarnedFlags['Win32_Service'] = $true
            $null = Write-BHError -Code 'BH-1401' -AutoResolveCode -Context 'RT:Win32_Service' -ErrorObject $_ -AuditOption 'RT' -AuditModule 'processes' -TargetArtifact 'Win32_Service' -RecordIncompleteCoverage
            @()
        }
        foreach ($s in $initSvcs) {
            $baseSvcs[[string]$s.Name] = ("{0} | {1} | {2}" -f $s.State, $s.StartMode, $s.PathName)
        }

        $baseConns = @{}
        $hasTcpCmd = [bool](Get-Command -Name 'Get-NetTCPConnection' -ErrorAction SilentlyContinue)
        if ($hasTcpCmd) {
            $initConns = try {
                @(Get-NetTCPConnection -ErrorAction Stop)
            }
            catch {
                $rtWarnedFlags['Get-NetTCPConnection'] = $true
                $null = Write-BHError -Code 'BH-1501' -AutoResolveCode -Domain 'Network' -Context 'RT:Get-NetTCPConnection' -ErrorObject $_ -AuditOption 'RT' -AuditModule 'processes' -TargetArtifact 'Get-NetTCPConnection' -RecordIncompleteCoverage
                @()
            }
            foreach ($c in $initConns) {
                $cKey = ("{0}:{1}->{2}:{3}:{4}:{5}" -f $c.LocalAddress, $c.LocalPort, $c.RemoteAddress, $c.RemotePort, $c.State, $c.OwningProcess)
                $baseConns[$cKey] = $true
            }
        }
        else {
            $null = Write-BHError -Code 'BH-1010' -Context 'Get-NetTCPConnection' -AuditOption 'RT' -AuditModule 'processes' -TargetArtifact 'Get-NetTCPConnection' -RecordIncompleteCoverage
        }

        for ($cIdx = 1; $cIdx -le $Cycles; $cIdx++) {
            Start-Sleep -Seconds $IntervalSeconds
            $ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

            # 1. Verificar integridad en vivo de los archivos de BunnyHunter en cada ciclo
            try {
                $selfCheck = Test-BHSelfIntegrityLive
                if (-not $selfCheck.IntegrityIntact) {
                    $rtEvents.Add([PSCustomObject]@{
                        TimestampUtc = $ts
                        EventType    = 'RT_ALERT_SCRIPT_TAMPER'
                        Entity       = 'BunnyHunter Files'
                        Details      = ($selfCheck.TamperedFiles -join ' | ')
                    })
                }
            }
            catch {
                if (-not $rtWarnedFlags.ContainsKey('SelfIntegrity')) {
                    $rtWarnedFlags['SelfIntegrity'] = $true
                    $null = Write-BHError -Code 'BH-1808' -AutoResolveCode -Context 'RT:Test-BHSelfIntegrityLive' -ErrorObject $_ -AuditOption 'RT' -AuditModule 'processes' -TargetArtifact 'SelfIntegrity' -RecordIncompleteCoverage
                }
            }

            # 2. Detectar nuevos procesos creados o terminados (conservar $baseProcs si falla la consulta)
            $pollProcsOk = $true
            $pollProcs = try {
                @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
            }
            catch {
                $pollProcsOk = $false
                if (-not $rtWarnedFlags.ContainsKey('Win32_Process')) {
                    $rtWarnedFlags['Win32_Process'] = $true
                    $null = Write-BHError -Code 'BH-1401' -AutoResolveCode -Context 'RT:Win32_Process' -ErrorObject $_ -AuditOption 'RT' -AuditModule 'processes' -TargetArtifact 'Win32_Process' -RecordIncompleteCoverage
                }
                @()
            }
            if ($pollProcsOk) {
                $currProcs = @{}
                foreach ($p in $pollProcs) {
                    $procPid = [int]$p.ProcessId
                    $pDesc = ("{0} | {1}" -f $p.Name, $p.CommandLine)
                    $currProcs[$procPid] = $pDesc
                    if (-not $baseProcs.ContainsKey($procPid)) {
                        $msg = ("NUEVO PROCESO: PID={0} PPID={1} Nombre={2} Cmd='{3}'" -f $procPid, $p.ParentProcessId, $p.Name, $p.CommandLine)
                        Write-Host ("[{0}] [RT-PROC-SPAWN] {1}" -f $ts, $msg) -ForegroundColor Yellow
                        $rtEvents.Add([PSCustomObject]@{ TimestampUtc = $ts; EventType = 'RT_PROC_SPAWN'; Entity = ("PID {0} ({1})" -f $procPid, $p.Name); Details = $msg })
                    }
                }
                $baseProcs = $currProcs
            }

            # 3. Detectar cambios en servicios o aparicion de servicios nuevos
            $pollSvcs = try {
                @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)
            }
            catch {
                if (-not $rtWarnedFlags.ContainsKey('Win32_Service')) {
                    $rtWarnedFlags['Win32_Service'] = $true
                    $null = Write-BHError -Code 'BH-1401' -AutoResolveCode -Context 'RT:Win32_Service' -ErrorObject $_ -AuditOption 'RT' -AuditModule 'processes' -TargetArtifact 'Win32_Service' -RecordIncompleteCoverage
                }
                @()
            }
            foreach ($s in $pollSvcs) {
                $sName = [string]$s.Name
                $sDesc = ("{0} | {1} | {2}" -f $s.State, $s.StartMode, $s.PathName)
                if (-not $baseSvcs.ContainsKey($sName)) {
                    $msg = ("NUEVO SERVICIO CREADO EN VIVO: {0} ({1}) -> {2}" -f $sName, $s.DisplayName, $s.PathName)
                    Write-Host ("[{0}] [RT-SVC-NEW] {1}" -f $ts, $msg) -ForegroundColor Red
                    $rtEvents.Add([PSCustomObject]@{ TimestampUtc = $ts; EventType = 'RT_SVC_NEW'; Entity = $sName; Details = $msg })
                }
                elseif ($baseSvcs[$sName] -ne $sDesc) {
                    $msg = ("CAMBIO EN SERVICIO: {0} Antes=[{1}] Ahora=[{2}]" -f $sName, $baseSvcs[$sName], $sDesc)
                    Write-Host ("[{0}] [RT-SVC-CHANGE] {1}" -f $ts, $msg) -ForegroundColor Yellow
                    $rtEvents.Add([PSCustomObject]@{ TimestampUtc = $ts; EventType = 'RT_SVC_CHANGE'; Entity = $sName; Details = $msg })
                }
                $baseSvcs[$sName] = $sDesc
            }

            # 4. Detectar nuevas conexiones TCP o puertos abiertos en tiempo real (conservar $baseConns si falla)
            if ($hasTcpCmd) {
                $pollConnsOk = $true
                $pollConns = try {
                    @(Get-NetTCPConnection -ErrorAction Stop)
                }
                catch {
                    $pollConnsOk = $false
                    if (-not $rtWarnedFlags.ContainsKey('Get-NetTCPConnection')) {
                        $rtWarnedFlags['Get-NetTCPConnection'] = $true
                        $null = Write-BHError -Code 'BH-1501' -AutoResolveCode -Domain 'Network' -Context 'RT:Get-NetTCPConnection' -ErrorObject $_ -AuditOption 'RT' -AuditModule 'processes' -TargetArtifact 'Get-NetTCPConnection' -RecordIncompleteCoverage
                    }
                    @()
                }
                if ($pollConnsOk) {
                    $currConns = @{}
                    foreach ($c in $pollConns) {
                        $cKey = ("{0}:{1}->{2}:{3}:{4}:{5}" -f $c.LocalAddress, $c.LocalPort, $c.RemoteAddress, $c.RemotePort, $c.State, $c.OwningProcess)
                        $currConns[$cKey] = $true
                        if (-not $baseConns.ContainsKey($cKey)) {
                            $msg = ("NUEVO SOCKET TCP: {0}:{1} -> {2}:{3} [{4}] PID={5}" -f $c.LocalAddress, $c.LocalPort, $c.RemoteAddress, $c.RemotePort, $c.State, $c.OwningProcess)
                            Write-Host ("[{0}] [RT-TCP-NEW] {1}" -f $ts, $msg) -ForegroundColor Cyan
                            $rtEvents.Add([PSCustomObject]@{ TimestampUtc = $ts; EventType = 'RT_TCP_NEW'; Entity = ("PID {0}" -f $c.OwningProcess); Details = $msg })
                        }
                    }
                    $baseConns = $currConns
                }
            }
        }

        $null = Export-BHTxtAndCsv -Data @($rtEvents) -BaseName '03B_RealTimeMonitorEvents' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'processes'
        $rtExported = $true

        Write-BHAuditEntry `
            -OptionSelected 'RT' `
            -Module 'processes' `
            -Function 'Invoke-BHRealTimeMonitor' `
            -ActionRequested 'Finalizar ciclo de monitorizacion en tiempo real' `
            -Status 'Completed' `
            -Result ("Eventos en vivo capturados: {0}" -f $rtEvents.Count)

        return @($rtEvents)
    }
    catch {
        $null = Write-BHError `
            -Code 'BH-1409' `
            -AutoResolveCode `
            -ErrorObject $_ `
            -AuditOption 'RT' `
            -AuditModule 'processes' `
            -AuditFunction 'Invoke-BHRealTimeMonitor' `
            -AuditAction 'Monitorizacion en tiempo real' `
            -AuditStatus 'Failed'
        return @($rtEvents)
    }
    finally {
        if (-not $rtExported -and $null -ne $Script:BHSession -and $rtEvents.Count -gt 0) {
            try { $null = Export-BHTxtAndCsv -Data @($rtEvents) -BaseName '03B_RealTimeMonitorEvents' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'processes' } catch { Write-Verbose 'No se pudieron exportar eventos RT parciales.' }
        }
    }
}
