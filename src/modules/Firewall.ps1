#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'firewall' de BunnyHunter (DFIR Toolkit) - Consulta de estado y reglas de Windows Firewall.
.DESCRIPTION
    Consulta de solo lectura de los perfiles de Windows Firewall (Domain, Private, Public)
    y reglas relevantes relacionadas con puertos o ejecutables del caso. No modifica reglas.
#>

function Get-BHFirewallState {
    [CmdletBinding()]
    param()

    Write-BHAuditEntry `
        -Module 'firewall' `
        -Function 'Get-BHFirewallState' `
        -ActionRequested 'Consultar perfiles y reglas de Windows Firewall (Solo Lectura)' `
        -Status 'Started'

    $profilesList = New-Object System.Collections.Generic.List[PSObject]
    $rulesList    = New-Object System.Collections.Generic.List[PSObject]

    try {
        if ($Script:BHSession.UseSyntheticData) {
            $syn = Get-BHSyntheticState
            if ($null -ne $syn) {
                if ($null -ne $syn.FirewallProfiles) {
                    foreach ($p in $syn.FirewallProfiles) { $profilesList.Add([PSCustomObject]$p) }
                }
                if ($null -ne $syn.FirewallRules) {
                    foreach ($r in $syn.FirewallRules) { $rulesList.Add([PSCustomObject]$r) }
                }
                $Script:BHSession.FirewallProfiles = @($profilesList)
                $Script:BHSession.FirewallRules    = @($rulesList)
                $null = Export-BHTxtAndCsv -Data @($profilesList) -BaseName '09_FirewallProfiles' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'firewall'
                $null = Export-BHTxtAndCsv -Data @($rulesList) -BaseName '10_FirewallRules' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'firewall'

                Write-BHAuditEntry `
                    -Module 'firewall' `
                    -Function 'Get-BHFirewallState' `
                    -ActionRequested 'Consultar perfiles y reglas de Windows Firewall (Modo Sintetico)' `
                    -Status 'Completed' `
                    -Result ("Perfiles={0} | Reglas={1}" -f $profilesList.Count, $rulesList.Count)

                return [PSCustomObject]@{
                    Profiles = @($profilesList)
                    Rules    = @($rulesList)
                }
            }
            Invoke-BHThrowError -Code 'BH-1109' -Context 'Seccion Firewall ausente en el JSON sintetico' -AuditModule 'firewall' -AuditFunction 'Get-BHFirewallState' -AuditAction 'Consultar perfiles y reglas de Windows Firewall (Modo Sintetico)'
        }

        if (Get-Command -Name 'Get-NetFirewallProfile' -ErrorAction SilentlyContinue) {
            $fwProfiles = try {
                @(Get-NetFirewallProfile -ErrorAction Stop)
            }
            catch {
                $null = Write-BHError -Code 'BH-1503' -AutoResolveCode -Domain 'Firewall' -Context 'Firewall:Profiles' -ErrorObject $_ -SilentConsole -AuditModule 'firewall' -TargetArtifact 'Firewall:Profiles' -RecordIncompleteCoverage
                @()
            }
            foreach ($fwp in $fwProfiles) {
                $profilesList.Add([PSCustomObject]@{
                    ProfileName           = [string]$fwp.Name
                    Enabled               = [string]$fwp.Enabled
                    DefaultInboundAction  = [string]$fwp.DefaultInboundAction
                    DefaultOutboundAction = [string]$fwp.DefaultOutboundAction
                })
            }
        }
        else {
            $null = Write-BHError -Code 'BH-1010' -Context 'Get-NetFirewallProfile' -SilentConsole -AuditModule 'firewall' -TargetArtifact 'Firewall:Profiles' -RecordIncompleteCoverage
        }

        if (Get-Command -Name 'Get-NetFirewallRule' -ErrorAction SilentlyContinue) {
            # Se evaluan TODAS las reglas habilitadas (antes solo las 150 primeras) y se cruzan con sus filtros
            # reales de aplicacion y puerto (antes solo se buscaba texto en DisplayName).
            $enabledRules = try {
                @(Get-NetFirewallRule -Enabled True -ErrorAction Stop)
            }
            catch {
                $null = Write-BHError -Code 'BH-1503' -AutoResolveCode -Domain 'Firewall' -Context 'Firewall:Rules' -ErrorObject $_ -SilentConsole -AuditModule 'firewall' -TargetArtifact 'Firewall:Rules' -RecordIncompleteCoverage
                @()
            }
            $appFilterMap = @{}
            $portFilterMap = @{}
            try {
                foreach ($af in @(Get-NetFirewallApplicationFilter -All -ErrorAction Stop)) {
                    $appFilterMap[[string]$af.InstanceID] = [string]$af.Program
                }
            }
            catch {
                $null = Write-BHError -Code 'BH-1503' -AutoResolveCode -Domain 'Firewall' -Context 'Firewall:ApplicationFilters' -ErrorObject $_ -SilentConsole -AuditModule 'firewall' -TargetArtifact 'Firewall:ApplicationFilters' -RecordIncompleteCoverage
            }
            try {
                foreach ($pf in @(Get-NetFirewallPortFilter -All -ErrorAction Stop)) {
                    $portFilterMap[[string]$pf.InstanceID] = ("{0}/{1}" -f (@($pf.LocalPort) -join ','), (@($pf.RemotePort) -join ','))
                }
            }
            catch {
                $null = Write-BHError -Code 'BH-1503' -AutoResolveCode -Domain 'Firewall' -Context 'Firewall:PortFilters' -ErrorObject $_ -SilentConsole -AuditModule 'firewall' -TargetArtifact 'Firewall:PortFilters' -RecordIncompleteCoverage
            }

            $targetPortsList = @(Get-BHTargetPorts | ForEach-Object { [string]$_ })
            $fwIocNames = @(Get-BHIocNameSet)
            $suspPathPattern = '(?i)\\temp\\|\\appdata\\|\\downloads\\|\\users\\public\\'
            foreach ($r in $enabledRules) {
                try {
                    $ruleId = [string]$r.Name
                    $program = if ($appFilterMap.ContainsKey($ruleId)) { $appFilterMap[$ruleId] } else { '' }
                    $ports = if ($portFilterMap.ContainsKey($ruleId)) { $portFilterMap[$ruleId] } else { '' }
                    $portTokens = @($ports -split '[,/]' | Where-Object { $_ -match '^\d+$' })
                $fwIocNames = @(Get-BHIocNameSet)
                    $progLeaf = ''
                    if (-not [string]::IsNullOrWhiteSpace($program)) {
                        try { $progLeaf = [System.IO.Path]::GetFileName($program).ToLowerInvariant() } catch { $progLeaf = ($program -split '[\\/]')[-1].ToLowerInvariant() }
                    }
                    $matchesPath = ($program -imatch $suspPathPattern) -or ($fwIocNames.Count -gt 0 -and ($progLeaf -ne '') -and ($fwIocNames -contains $progLeaf))
                    $matchesPort = ($targetPortsList.Count -gt 0 -and @($portTokens | Where-Object { $_ -in $targetPortsList }).Count -gt 0)
                    if ($matchesPath -or $matchesPort) {
                        $rulesList.Add([PSCustomObject]@{
                            RuleName    = $ruleId
                            DisplayName = [string]$r.DisplayName
                            Direction   = [string]$r.Direction
                            Action      = [string]$r.Action
                            Profile     = [string]$r.Profile
                            Enabled     = [string]$r.Enabled
                            Program     = $program
                            Ports       = $ports
                            MatchReason = $(if ($matchesPath -and $matchesPort) { 'RutaSospechosa+PuertoCaso' } elseif ($matchesPath) { 'RutaSospechosa' } else { 'PuertoCaso' })
                        })
                    }
                }
                catch {
                    $null = Write-BHError -Code 'BH-1503' -AutoResolveCode -Domain 'Firewall' -Context ("Regla Firewall: {0}" -f $r.Name) -ErrorObject $_ -SilentConsole -AuditModule 'firewall' -TargetArtifact ("FirewallRule:{0}" -f $r.Name) -RecordIncompleteCoverage
                }
            }
        }
        else {
            $null = Write-BHError -Code 'BH-1010' -Context 'Get-NetFirewallRule' -SilentConsole -AuditModule 'firewall' -TargetArtifact 'Firewall:Rules' -RecordIncompleteCoverage
        }

        $Script:BHSession.FirewallProfiles = @($profilesList)
        $Script:BHSession.FirewallRules    = @($rulesList)
        $null = Export-BHTxtAndCsv -Data @($profilesList) -BaseName '09_FirewallProfiles' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'firewall'
        $null = Export-BHTxtAndCsv -Data @($rulesList) -BaseName '10_FirewallRules' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'firewall'

        Write-BHAuditEntry `
            -Module 'firewall' `
            -Function 'Get-BHFirewallState' `
            -ActionRequested 'Consultar perfiles y reglas de Windows Firewall' `
            -Status 'Completed' `
            -Result ("Perfiles={0} | Reglas destacadas={1}" -f $profilesList.Count, $rulesList.Count)

        return [PSCustomObject]@{
            Profiles = @($profilesList)
            Rules    = @($rulesList)
        }
    }
    catch {
        $null = Write-BHError `
            -Code 'BH-1503' `
            -AutoResolveCode `
            -Domain 'Firewall' `
            -ErrorObject $_ `
            -AuditModule 'firewall' `
            -AuditFunction 'Get-BHFirewallState' `
            -AuditAction 'Consultar perfiles y reglas de Windows Firewall' `
            -AuditStatus 'Failed' `
            -RecordIncompleteCoverage
        return [PSCustomObject]@{
            Profiles = @()
            Rules    = @()
        }
    }
}
