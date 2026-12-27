#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'defender' de BunnyHunter (DFIR Toolkit) - Auditoria de Microsoft Defender.
.DESCRIPTION
    Consulta de solo lectura sobre el estado de proteccion de Microsoft Defender,
    exclusiones configuradas (rutas, procesos, extensiones), historial de detecciones
    y posibles alteraciones persistentes de configuracion. Nunca desactiva ni modifica Defender.
#>

function Get-BHDefenderExclusionRisk {
    <#
    .SYNOPSIS
        Explica por que una exclusion de Defender es peligrosa. Cadena vacia si no se reconoce ningun motivo.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Type,

        [Parameter(Mandatory = $true)]
        [string]$Value
    )

    $val = [System.Environment]::ExpandEnvironmentVariables($Value.Trim().Trim('"'))
    if ($Type -eq 'ExclusionExtension') {
        if ($val.TrimStart('*').TrimStart('.') -imatch '^(exe|dll|sys|scr|com|cmd|bat|ps1|psm1|vbs|vbe|js|jse|wsf|hta|lnk|msi|jar|\*)$') { return 'Defender no mira ningun archivo ejecutable o script de esa extension, este donde este.' }
        return ''
    }
    if ($Type -eq 'ExclusionPath' -and $val -imatch '^(\*|[A-Z]:\\?\*?|[A-Z]:\\(Windows|Windows\\System32|Users|ProgramData|Program Files|Program Files \(x86\))\\?\*?)$') { return 'Deja sin analizar una unidad entera o una carpeta principal de Windows.' }
    if ($Type -in @('ExclusionPath', 'ExclusionProcess')) {
        if (($val -split '[\\/]')[-1] -imatch '^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|msbuild|installutil|explorer|svchost)(\.exe)?$') { return 'Excluye un programa de Windows que el malware usa para ejecutar su codigo.' }
        if ($val -match $Script:BHUserWritablePathRegex) { return 'Esta en una carpeta donde cualquier programa puede escribir sin ser administrador.' }
    }
    return ''
}

function Get-BHDefenderState {
    [CmdletBinding()]
    param()

    Write-BHAuditEntry `
        -Module 'defender' `
        -Function 'Get-BHDefenderState' `
        -ActionRequested 'Consultar estado de proteccion, exclusiones e historial de Microsoft Defender (Solo Lectura)' `
        -Status 'Started'

    $exclusionsList = New-Object System.Collections.Generic.List[PSObject]
    $threatsList    = New-Object System.Collections.Generic.List[PSObject]
    $statusObj      = $null

    try {
        if ($Script:BHSession.UseSyntheticData) {
            $syn = Get-BHSyntheticState
            if ($null -ne $syn) {
                if ($null -ne $syn.DefenderStatus) {
                    $statusObj = [PSCustomObject]$syn.DefenderStatus
                }
                if ($null -ne $syn.DefenderExclusions) {
                    foreach ($ex in $syn.DefenderExclusions) { $exclusionsList.Add([PSCustomObject]$ex) }
                }
                if ($null -ne $syn.DefenderThreats) {
                    foreach ($th in $syn.DefenderThreats) { $threatsList.Add([PSCustomObject]$th) }
                }

                $Script:BHSession.DefenderStatus     = $statusObj
                $Script:BHSession.DefenderExclusions = @($exclusionsList)
                $Script:BHSession.DefenderThreats    = @($threatsList)

                if ($null -ne $statusObj) {
                    $null = Export-BHTxtAndCsv -Data @($statusObj) -BaseName '11_DefenderStatus' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'defender'
                }
                $null = Export-BHTxtAndCsv -Data @($exclusionsList) -BaseName '12_DefenderExclusions' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'defender'
                $null = Export-BHTxtAndCsv -Data @($threatsList) -BaseName '13_DefenderThreats' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'defender'

                Write-BHAuditEntry `
                    -Module 'defender' `
                    -Function 'Get-BHDefenderState' `
                    -ActionRequested 'Consultar estado de Microsoft Defender (Modo Sintetico)' `
                    -Status 'Completed' `
                    -Result ("Exclusiones={0} | Amenazas historicas={1}" -f $exclusionsList.Count, $threatsList.Count)

                return [PSCustomObject]@{
                    Status     = $statusObj
                    Exclusions = @($exclusionsList)
                    Threats    = @($threatsList)
                }
            }
            Invoke-BHThrowError -Code 'BH-1109' -Context 'Seccion Defender ausente en el JSON sintetico' -AuditModule 'defender' -AuditFunction 'Get-BHDefenderState' -AuditAction 'Consultar estado de Microsoft Defender (Modo Sintetico)'
        }

        if (Get-Command -Name 'Get-MpComputerStatus' -ErrorAction SilentlyContinue) {
            $mpStatus = try {
                Get-MpComputerStatus -ErrorAction Stop
            }
            catch {
                $null = Write-BHError -Code 'BH-1504' -AutoResolveCode -Domain 'Defender' -Context 'Defender:MpComputerStatus' -ErrorObject $_ -SilentConsole -AuditModule 'defender' -TargetArtifact 'Defender:MpComputerStatus' -RecordIncompleteCoverage
                $null
            }
            if ($null -ne $mpStatus) {
                $getProp = {
                    param($Obj, [string]$PropName, $Fallback)
                    if ($Obj.PSObject.Properties.Match($PropName).Count -gt 0 -and $null -ne $Obj.$PropName) { return $Obj.$PropName }
                    return $Fallback
                }
                $statusObj = [PSCustomObject]@{
                    AMServiceEnabled             = [bool](& $getProp $mpStatus 'AMServiceEnabled' $false)
                    AntispywareEnabled           = [bool](& $getProp $mpStatus 'AntispywareEnabled' $false)
                    AntivirusEnabled             = [bool](& $getProp $mpStatus 'AntivirusEnabled' $false)
                    BehaviorMonitorEnabled       = [bool](& $getProp $mpStatus 'BehaviorMonitorEnabled' $false)
                    IoavProtectionEnabled        = [bool](& $getProp $mpStatus 'IoavProtectionEnabled' $false)
                    RealTimeProtectionEnabled    = [bool](& $getProp $mpStatus 'RealTimeProtectionEnabled' $false)
                    IsTamperProtected            = [bool](& $getProp $mpStatus 'IsTamperProtected' $false)
                    AntivirusSignatureLastUpdated= [string](& $getProp $mpStatus 'AntivirusSignatureLastUpdated' '')
                    QuickScanAge                 = [string](& $getProp $mpStatus 'QuickScanAge' '')
                    FullScanAge                  = [string](& $getProp $mpStatus 'FullScanAge' '')
                }
            }
        }
        else {
            $null = Write-BHError -Code 'BH-1010' -Context 'Get-MpComputerStatus' -SilentConsole -AuditModule 'defender' -TargetArtifact 'Defender:MpComputerStatus' -RecordIncompleteCoverage
        }

        $mpPref = $null
        $defExclAdminWarned = $false
        if (Get-Command -Name 'Get-MpPreference' -ErrorAction SilentlyContinue) {
            $mpPref = try {
                Get-MpPreference -ErrorAction Stop
            }
            catch {
                $null = Write-BHError -Code 'BH-1504' -AutoResolveCode -Domain 'Defender' -Context 'Defender:MpPreference' -ErrorObject $_ -SilentConsole -AuditModule 'defender' -TargetArtifact 'Defender:MpPreference' -RecordIncompleteCoverage
                $null
            }
            if ($null -ne $mpPref) {
                $exclDefs = @(
                    @{ Prop = 'ExclusionPath';      Note = 'Exclusion de ruta activa; verificar si fue creada por el administrador o mediante alteracion no autorizada.' },
                    @{ Prop = 'ExclusionProcess';   Note = 'Exclusion de proceso activa.' },
                    @{ Prop = 'ExclusionExtension'; Note = 'Exclusion de extension activa.' },
                    @{ Prop = 'ExclusionIpAddress'; Note = 'Exclusion de direccion IP activa.' }
                )
                foreach ($ed in $exclDefs) {
                    if ($mpPref.PSObject.Properties.Match($ed.Prop).Count -eq 0) { continue }
                    foreach ($ev in @($mpPref.($ed.Prop))) {
                        if ([string]::IsNullOrWhiteSpace($ev)) { continue }
                        if ($ev -imatch 'Must be an administrator|debe ser administrador') {
                            if (-not $defExclAdminWarned) {
                                $defExclAdminWarned = $true
                                $null = Write-BHError -Code 'BH-1505' -Context ("Defender:{0}" -f $ed.Prop) -TechnicalDetail $ev -AuditModule 'defender' -AuditFunction 'Get-BHDefenderState' -AuditAction 'Leer exclusiones de Microsoft Defender' -AuditStatus 'Skipped' -TargetArtifact ("Defender:{0}" -f $ed.Prop) -RecordIncompleteCoverage
                            }
                            else {
                                Add-BHIncompleteCoverageRecord -Target ("Defender:{0}" -f $ed.Prop) -Reason ("[BH-1505] {0}" -f $ev) -Module 'defender'
                            }
                        }
                        else {
                            $exclusionsList.Add([PSCustomObject]@{
                                ExclusionType  = $ed.Prop
                                ExclusionValue = [string]$ev
                                Source         = 'Get-MpPreference'
                                AnalyticalNote = $ed.Note
                            })
                        }
                    }
                }
            }
        }
        else {
            $null = Write-BHError -Code 'BH-1010' -Context 'Get-MpPreference' -SilentConsole -AuditModule 'defender' -TargetArtifact 'Defender:MpPreference' -RecordIncompleteCoverage
        }

        # Segunda fuente: el Registro. Una exclusion que esta en el Registro pero que Defender no devuelve
        # delata una respuesta manipulada, y es la unica fuente si Get-MpPreference falla.
        $exclSeen = @{}
        foreach ($known in $exclusionsList) { $exclSeen[("{0}|{1}" -f $known.ExclusionType, $known.ExclusionValue).ToLowerInvariant()] = $true }
        $cmdletAnswered = ($null -ne $mpPref -and -not $defExclAdminWarned)
        $exclSubkeys = @{ 'Paths' = 'ExclusionPath'; 'Processes' = 'ExclusionProcess'; 'Extensions' = 'ExclusionExtension'; 'IpAddresses' = 'ExclusionIpAddress' }
        foreach ($exclRoot in @('HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions')) {
            foreach ($subName in $exclSubkeys.Keys) {
                $exclKey = ("{0}\{1}" -f $exclRoot, $subName)
                if (-not (Test-BHPath -LiteralPath $exclKey)) { continue }
                try {
                    foreach ($regName in @((Get-Item -LiteralPath $exclKey -ErrorAction Stop).GetValueNames())) {
                        if ([string]::IsNullOrWhiteSpace($regName)) { continue }
                        $seenKey = ("{0}|{1}" -f $exclSubkeys[$subName], $regName).ToLowerInvariant()
                        if ($exclSeen.ContainsKey($seenKey)) { continue }
                        $exclSeen[$seenKey] = $true
                        $regNote = if ($cmdletAnswered) { 'ALERTA: esta en el Registro pero Defender no la muestra; puede ser una exclusion oculta o una directiva que no se aplica. Revisar a mano.' } else { 'Exclusion leida del Registro; Defender no dio su lista.' }
                        $exclusionsList.Add([PSCustomObject]@{
                            ExclusionType  = $exclSubkeys[$subName]
                            ExclusionValue = [string]$regName
                            Source         = ("Registro: {0}" -f $exclKey)
                            AnalyticalNote = $regNote
                        })
                    }
                }
                catch {
                    $null = Write-BHError -Code 'BH-1408' -AutoResolveCode -Domain 'Registry' -Context $exclKey -ErrorObject $_ -SilentConsole -AuditModule 'defender' -TargetArtifact $exclKey -RecordIncompleteCoverage
                }
            }
        }
        foreach ($exItem in $exclusionsList) {
            $risk = Get-BHDefenderExclusionRisk -Type $exItem.ExclusionType -Value $exItem.ExclusionValue
            if ($risk) { $exItem.AnalyticalNote = ("SOSPECHOSA: {0} {1}" -f $risk, $exItem.AnalyticalNote) }
        }

        if (Get-Command -Name 'Get-MpThreatDetection' -ErrorAction SilentlyContinue) {
            $detections = try {
                @(Get-MpThreatDetection -ErrorAction Stop)
            }
            catch {
                $null = Write-BHError -Code 'BH-1504' -AutoResolveCode -Domain 'Defender' -Context 'Defender:MpThreatDetection' -ErrorObject $_ -SilentConsole -AuditModule 'defender' -TargetArtifact 'Defender:MpThreatDetection' -RecordIncompleteCoverage
                @()
            }
            foreach ($d in $detections) {
                $resList = if ($d.PSObject.Properties.Match('Resources').Count -gt 0 -and $null -ne $d.Resources) { (($d.Resources | ForEach-Object { [string]$_ }) -join '; ') } else { '' }
                $threatsList.Add([PSCustomObject]@{
                    DetectionID          = if ($d.PSObject.Properties.Match('DetectionID').Count -gt 0) { [string]$d.DetectionID } else { '' }
                    ThreatID             = if ($d.PSObject.Properties.Match('ThreatID').Count -gt 0) { [string]$d.ThreatID } else { '' }
                    ProcessName          = if ($d.PSObject.Properties.Match('ProcessName').Count -gt 0) { [string]$d.ProcessName } else { '' }
                    DomainUser           = if ($d.PSObject.Properties.Match('DomainUser').Count -gt 0) { [string]$d.DomainUser } else { '' }
                    InitialDetectionTime = if ($d.PSObject.Properties.Match('InitialDetectionTime').Count -gt 0) { [string]$d.InitialDetectionTime } else { '' }
                    Resources            = $resList
                })
            }
        }
        else {
            $null = Write-BHError -Code 'BH-1010' -Context 'Get-MpThreatDetection' -SilentConsole -AuditModule 'defender' -TargetArtifact 'Defender:MpThreatDetection' -RecordIncompleteCoverage
        }

        $Script:BHSession.DefenderStatus     = $statusObj
        $Script:BHSession.DefenderExclusions = @($exclusionsList)
        $Script:BHSession.DefenderThreats    = @($threatsList)

        if ($null -ne $statusObj) {
            $null = Export-BHTxtAndCsv -Data @($statusObj) -BaseName '11_DefenderStatus' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'defender'
        }
        $null = Export-BHTxtAndCsv -Data @($exclusionsList) -BaseName '12_DefenderExclusions' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'defender'
        $null = Export-BHTxtAndCsv -Data @($threatsList) -BaseName '13_DefenderThreats' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'defender'

        Write-BHAuditEntry `
            -Module 'defender' `
            -Function 'Get-BHDefenderState' `
            -ActionRequested 'Consultar estado de proteccion, exclusiones e historial de Microsoft Defender' `
            -Status 'Completed' `
            -Result ("Exclusiones={0} | Detecciones={1}" -f $exclusionsList.Count, $threatsList.Count)

        return [PSCustomObject]@{
            Status     = $statusObj
            Exclusions = @($exclusionsList)
            Threats    = @($threatsList)
        }
    }
    catch {
        $null = Write-BHError `
            -Code 'BH-1504' `
            -AutoResolveCode `
            -Domain 'Defender' `
            -ErrorObject $_ `
            -AuditModule 'defender' `
            -AuditFunction 'Get-BHDefenderState' `
            -AuditAction 'Consultar estado de Microsoft Defender' `
            -AuditStatus 'Failed' `
            -RecordIncompleteCoverage
        return [PSCustomObject]@{
            Status     = $null
            Exclusions = @()
            Threats    = @()
        }
    }
}
