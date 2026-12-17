#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'events' de BunnyHunter (DFIR Toolkit) - Adquisicion de eventos de Windows.
.DESCRIPTION
    Consulta de solo lectura sobre los registros de eventos de Sistema (servicios y
    controladores), Seguridad (cuando sea accesible) y Microsoft Defender Operational.
#>

function Get-BHEventScriptTexts {
    <#
    .SYNOPSIS
        Texto integro de los bloques de PowerShell registrados (4104) y lineas de comandos de 4688.
        Es la unica huella del malware sin archivo. Se excluyen los scripts de la propia herramienta.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [int]$MaxEvents = 400
    )

    $result = New-Object System.Collections.Generic.List[PSObject]
    if (-not (Get-Command -Name 'Get-WinEvent' -ErrorAction SilentlyContinue)) {
        $null = Write-BHError -Code 'BH-1010' -Context 'Get-WinEvent' -SilentConsole -AuditModule 'events' -TargetArtifact 'Eventos 4104/4688' -RecordIncompleteCoverage
        return @()
    }
    try {
        $blocks = @{}
        $order = New-Object System.Collections.Generic.List[string]
        # Level 3 = bloques que Windows marco como sospechosos (se registran aunque no haya directiva de auditoria)
        $raw = New-Object System.Collections.Generic.List[object]
        foreach ($f in @(@{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; Level = 3 }, @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104 })) {
            try { foreach ($e in @(Get-WinEvent -FilterHashtable $f -MaxEvents $MaxEvents -ErrorAction Stop)) { $raw.Add($e) } }
            catch {
                if ([string]$_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
                    $null = Write-BHError -Code 'BH-1506' -AutoResolveCode -Domain 'Events' -Context 'Eventos 4104 de PowerShell' -ErrorObject $_ -SilentConsole -AuditModule 'events' -TargetArtifact 'Eventos 4104 de PowerShell' -RecordIncompleteCoverage
                }
            }
        }
        $seenRec = @{}
        foreach ($e in $raw) {
            if ($seenRec.ContainsKey($e.RecordId) -or $e.Properties.Count -lt 5) { continue }
            $seenRec[$e.RecordId] = $true
            $path = [string]$e.Properties[4].Value
            if ($path -ne '' -and $path.StartsWith($Script:BHSession.ProjectRoot, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            $id = [string]$e.Properties[3].Value
            if (-not $blocks.ContainsKey($id)) {
                $blocks[$id] = @{ Parts = @{}; Total = [int]$e.Properties[1].Value; Time = $e.TimeCreated; Path = $path; Level = [string]$e.LevelDisplayName }
                $order.Add($id)
            }
            $blocks[$id].Parts[[int]$e.Properties[0].Value] = [string]$e.Properties[2].Value
        }
        foreach ($id in $order) {
            $b = $blocks[$id]
            $text = (@($b.Parts.Keys | Sort-Object | ForEach-Object { $b.Parts[$_] }) -join '')
            if ([string]::IsNullOrWhiteSpace($text)) { continue }
            $partial = if ($b.Parts.Count -lt $b.Total) { ' (incompleto)' } else { '' }
            $bTimeUtc = if ($null -ne $b.Time) { ([datetime]$b.Time).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' }
            $bTimeShort = if ($null -ne $b.Time) { ([datetime]$b.Time).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') } else { 'SinFecha' }
            $result.Add([PSCustomObject]@{
                EventId = 4104; TimeCreatedUtc = $bTimeUtc; Level = $b.Level
                Source = ("Evento 4104 {0}{1} {2}" -f $bTimeShort, $partial, $b.Path).Trim(); Text = $text
            })
        }
    }
    catch {
        $null = Write-BHError -Code 'BH-1506' -AutoResolveCode -Domain 'Events' -Context 'Eventos 4104 de PowerShell' -ErrorObject $_ -SilentConsole -AuditModule 'events' -TargetArtifact 'Eventos 4104 de PowerShell' -RecordIncompleteCoverage
    }

    try {
        foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688 } -MaxEvents $MaxEvents -ErrorAction Stop)) {
            if ($e.Properties.Count -lt 9) { continue }
            $cl = [string]$e.Properties[8].Value
            if ([string]::IsNullOrWhiteSpace($cl)) { continue }
            $eTimeUtc = if ($null -ne $e.TimeCreated) { ([datetime]$e.TimeCreated).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' }
            $eTimeShort = if ($null -ne $e.TimeCreated) { ([datetime]$e.TimeCreated).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') } else { 'SinFecha' }
            $result.Add([PSCustomObject]@{
                EventId = 4688; TimeCreatedUtc = $eTimeUtc; Level = [string]$e.LevelDisplayName
                Source = ("Evento 4688 {0}" -f $eTimeShort); Text = $cl
            })
        }
    }
    catch {
        if ([string]$_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
            $null = Write-BHError -Code 'BH-1506' -AutoResolveCode -Domain 'Events' -Context 'Eventos Security 4688' -ErrorObject $_ -SilentConsole -AuditModule 'events' -TargetArtifact 'Eventos Security 4688' -RecordIncompleteCoverage
        }
    }
    return @($result)
}

function Get-BHEventFindings {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [int]$MaxEventsPerChannel = 50
    )

    Write-BHAuditEntry `
        -Module 'events' `
        -Function 'Get-BHEventFindings' `
        -ActionRequested 'Consultar eventos de Sistema, Seguridad y Microsoft Defender (Solo Lectura)' `
        -Status 'Started'

    $eventList = New-Object System.Collections.Generic.List[PSObject]

    try {
        if ($Script:BHSession.UseSyntheticData) {
            $syn = Get-BHSyntheticState
            if ($null -ne $syn -and $null -ne $syn.EventFindings) {
                foreach ($ev in $syn.EventFindings) {
                    $eventList.Add([PSCustomObject]$ev)
                }
                $Script:BHSession.EventFindings = @($eventList)
                $null = Export-BHTxtAndCsv -Data @($eventList) -BaseName '15_EventLogs' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'events'

                Write-BHAuditEntry `
                    -Module 'events' `
                    -Function 'Get-BHEventFindings' `
                    -ActionRequested 'Consultar eventos de Windows (Modo Sintetico)' `
                    -Status 'Completed' `
                    -Result ("Eventos cargados: {0}" -f $eventList.Count)
                return @($eventList)
            }
            Invoke-BHThrowError -Code 'BH-1109' -Context 'Seccion EventFindings ausente en el JSON sintetico' -AuditModule 'events' -AuditFunction 'Get-BHEventFindings' -AuditAction 'Consultar eventos de Windows (Modo Sintetico)'
        }

        if (-not (Get-Command -Name 'Get-WinEvent' -ErrorAction SilentlyContinue)) {
            $null = Write-BHError -Code 'BH-1010' -Context 'Get-WinEvent' -AuditModule 'events' -AuditFunction 'Get-BHEventFindings' -AuditAction 'Consultar eventos de Windows' -AuditStatus 'Skipped' -TargetArtifact 'EventLog' -RecordIncompleteCoverage
            $Script:BHSession.EventFindings = @()
            $null = Export-BHTxtAndCsv -Data @() -BaseName '15_EventLogs' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'events'
            return @()
        }

        $channels = @(
            @{ LogName = 'System'; IDs = @(7045, 7036, 7000, 7009, 219) },
            @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; IDs = @(1116, 1117, 5001, 5004, 5007, 5013) },
            @{ LogName = 'Security'; IDs = @(4688, 4697, 4624, 4672) }
        )

        foreach ($ch in $channels) {
            try {
                $filter = @{
                    LogName = $ch.LogName
                    Id      = $ch.IDs
                }
                $winEvents = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEventsPerChannel -ErrorAction Stop)
                foreach ($we in $winEvents) {
                    $msgSingleLine = ([string]$we.Message) -replace '[\r\n]+', ' '
                    if ($msgSingleLine.Length -gt 400) {
                        $msgSingleLine = $msgSingleLine.Substring(0, 400) + '...'
                    }

                    $weTimeUtc = if ($null -ne $we.TimeCreated) { ([datetime]$we.TimeCreated).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' }
                    $eventList.Add([PSCustomObject]@{
                        TimeCreatedUtc = $weTimeUtc
                        LogChannel     = [string]$we.LogName
                        EventId        = [int]$we.Id
                        LevelDisplay   = [string]$we.LevelDisplayName
                        ProviderName   = [string]$we.ProviderName
                        MessageSummary = $msgSingleLine
                    })
                }
            }
            catch {
                $fqId = [string]$_.FullyQualifiedErrorId
                if ($fqId -match 'NoMatchingEventsFound' -or $_.Exception.Message -imatch 'No events were found|No se encontraron eventos') {
                    Write-BHAuditEntry `
                        -Module 'events' `
                        -Function 'Get-BHEventFindings' `
                        -ActionRequested ("Consultar canal de eventos '{0}'" -f $ch.LogName) `
                        -Status 'Skipped' `
                        -SkippedOperation ("Lectura de canal {0}" -f $ch.LogName) `
                        -CancelOrDecisionReason 'Sin eventos coincidentes en el canal.'
                }
                else {
                    $null = Write-BHError `
                        -Code 'BH-1506' `
                        -AutoResolveCode `
                        -Domain 'Events' `
                        -Context $ch.LogName `
                        -ErrorObject $_ `
                        -SilentConsole `
                        -AuditModule 'events' `
                        -AuditFunction 'Get-BHEventFindings' `
                        -AuditAction ("Consultar canal de eventos '{0}'" -f $ch.LogName) `
                        -AuditStatus 'Skipped' `
                        -TargetArtifact ("EventLog:{0}" -f $ch.LogName) `
                        -RecordIncompleteCoverage
                }
            }
        }

        $Script:BHSession.EventScriptTexts = @(Get-BHEventScriptTexts)
        foreach ($es in @($Script:BHSession.EventScriptTexts | Where-Object { $_.EventId -eq 4104 } | Select-Object -First 100)) {
            $eventList.Add([PSCustomObject]@{
                TimeCreatedUtc = $es.TimeCreatedUtc
                LogChannel     = 'Microsoft-Windows-PowerShell/Operational'
                EventId        = 4104
                LevelDisplay   = $es.Level
                ProviderName   = 'Microsoft-Windows-PowerShell'
                MessageSummary = (($es.Text.Substring(0, [Math]::Min(400, $es.Text.Length))) -replace '[\r\n]+', ' ')
            })
        }

        $Script:BHSession.EventFindings = @($eventList)
        $null = Export-BHTxtAndCsv -Data @($eventList) -BaseName '15_EventLogs' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'events'

        Write-BHAuditEntry `
            -Module 'events' `
            -Function 'Get-BHEventFindings' `
            -ActionRequested 'Consultar eventos de Sistema, Seguridad y Microsoft Defender' `
            -Status 'Completed' `
            -Result ("Eventos recopilados: {0}" -f $eventList.Count)

        return @($eventList)
    }
    catch {
        $null = Write-BHError `
            -Code 'BH-1506' `
            -AutoResolveCode `
            -Domain 'Events' `
            -ErrorObject $_ `
            -AuditModule 'events' `
            -AuditFunction 'Get-BHEventFindings' `
            -AuditAction 'Consultar eventos de Windows' `
            -AuditStatus 'Failed' `
            -RecordIncompleteCoverage
        return @()
    }
}
