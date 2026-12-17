#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'registry' de BunnyHunter (DFIR Toolkit) - Consultas de solo lectura sobre el Registro.
.DESCRIPTION
    Inspecciona en modo de solo lectura claves del Registro vinculadas a politicas de
    Microsoft Defender, banderas de compatibilidad AppCompat (p. ej. RUNASADMIN forzado sobre
    binarios en rutas de usuario), Image File Execution Options (IFEO) e historial de dispositivos USB.
#>

function Get-BHRegistryFindings {
    [CmdletBinding()]
    param()

    Write-BHAuditEntry `
        -Module 'registry' `
        -Function 'Get-BHRegistryFindings' `
        -ActionRequested 'Consultar claves del Registro relevantes para Defender, AppCompat y USBSTOR (Solo Lectura)' `
        -Status 'Started'

    $regFindings = New-Object System.Collections.Generic.List[PSObject]

    try {
        if ($Script:BHSession.UseSyntheticData) {
            $syn = Get-BHSyntheticState
            if ($null -ne $syn -and $null -ne $syn.RegistryFindings) {
                foreach ($rf in $syn.RegistryFindings) {
                    $regFindings.Add([PSCustomObject]$rf)
                }
                $Script:BHSession.RegistryFindings = @($regFindings)
                $null = Export-BHTxtAndCsv -Data @($regFindings) -BaseName '14_RegistryFindings' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'registry'

                Write-BHAuditEntry `
                    -Module 'registry' `
                    -Function 'Get-BHRegistryFindings' `
                    -ActionRequested 'Consultar claves del Registro (Modo Sintetico)' `
                    -Status 'Completed' `
                    -Result ("Hallazgos de Registro cargados: {0}" -f $regFindings.Count)
                return @($regFindings)
            }
            Invoke-BHThrowError -Code 'BH-1109' -Context 'Seccion RegistryFindings ausente en el JSON sintetico' -AuditModule 'registry' -AuditFunction 'Get-BHRegistryFindings' -AuditAction 'Consultar claves del Registro (Modo Sintetico)'
        }

        $targetKeys = @(
            @{ Category = 'DefenderPolicy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' },
            @{ Category = 'DefenderRealTimePolicy'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' },
            @{ Category = 'AppCompatLayers_HKCU'; Path = 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers' },
            @{ Category = 'AppCompatLayers_HKLM'; Path = 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers' }
        )

        foreach ($tk in $targetKeys) {
            $kPath = $tk.Path
            if (Test-BHPath -LiteralPath $kPath) {
                try {
                    $props = Get-ItemProperty -LiteralPath $kPath -ErrorAction Stop
                    if ($null -eq $props) { continue }
                    foreach ($p in $props.PSObject.Properties) {
                        if ($p.Name -notin @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) {
                            $regFindings.Add([PSCustomObject]@{
                                Category       = $tk.Category
                                KeyPath        = $kPath
                                ValueName      = [string]$p.Name
                                ValueData      = [string]$p.Value
                                AnalyticalNote = 'Valor leido en modo de solo lectura'
                            })
                        }
                    }
                }
                catch {
                    $null = Write-BHError `
                        -Code 'BH-1408' `
                        -AutoResolveCode `
                        -Domain 'Registry' `
                        -Context $kPath `
                        -ErrorObject $_ `
                        -SilentConsole `
                        -AuditModule 'registry' `
                        -AuditFunction 'Get-BHRegistryFindings' `
                        -AuditAction ("Leer clave '{0}'" -f $kPath) `
                        -AuditStatus 'Skipped' `
                        -TargetArtifact $kPath `
                        -RecordIncompleteCoverage
                }
            }
        }

        # Historial USBSTOR (dispositivos de almacenamiento USB conectados al equipo)
        $usbStorPath = 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR'
        if (Test-BHPath -LiteralPath $usbStorPath) {
            try {
                $usbClasses = Get-ChildItem -LiteralPath $usbStorPath -ErrorAction Stop
                foreach ($uc in $usbClasses) {
                    $regFindings.Add([PSCustomObject]@{
                        Category       = 'USBSTOR_History'
                        KeyPath        = $usbStorPath
                        ValueName      = $uc.PSChildName
                        ValueData      = 'Dispositivo de almacenamiento USB registrado en el sistema'
                        AnalyticalNote = 'Historial de dispositivo USB; por si solo no es indicio de malware (requiere actividad en unidad extraible).'
                    })
                }
            }
            catch {
                $null = Write-BHError `
                    -Code 'BH-1408' `
                    -AutoResolveCode `
                    -Domain 'Registry' `
                    -Context $usbStorPath `
                    -ErrorObject $_ `
                    -SilentConsole `
                    -AuditModule 'registry' `
                    -AuditFunction 'Get-BHRegistryFindings' `
                    -AuditAction ("Enumerar dispositivos USB en '{0}'" -f $usbStorPath) `
                    -AuditStatus 'Skipped' `
                    -TargetArtifact $usbStorPath `
                    -RecordIncompleteCoverage
            }
        }

        # IOCs de Registro externos (-ExternalIocFilePath): la ruta puede ser una clave o 'clave\valor'
        foreach ($iocKey in @(Get-BHExternalIocValues -Category 'RegistryKeys')) {
            $psKey = [string]$iocKey
            $psKey = $psKey -replace '^(?i)HKEY_LOCAL_MACHINE\\', 'HKLM:\' -replace '^(?i)HKEY_CURRENT_USER\\', 'HKCU:\' -replace '^(?i)HKEY_CLASSES_ROOT\\', 'HKCR:\' -replace '^(?i)HKEY_USERS\\', 'Registry::HKEY_USERS\'
            $psKey = $psKey -replace '^(?i)(HKLM|HKCU)\\', '$1:\' -replace '^(?i)HKU:?\\', 'Registry::HKEY_USERS\' -replace '^(?i)HKCR:\\', 'Registry::HKEY_CLASSES_ROOT\'
            $matchKind = ''
            $matchData = ''
            try {
                if (Test-BHPath -LiteralPath $psKey) {
                    $matchKind = 'Clave presente'
                }
                else {
                    $parentKey = Split-Path -Parent $psKey
                    $leafName = Split-Path -Leaf $psKey
                    if (-not [string]::IsNullOrWhiteSpace($parentKey) -and (Test-BHPath -LiteralPath $parentKey)) {
                        $parentProps = Get-ItemProperty -LiteralPath $parentKey -ErrorAction Stop
                        if ($null -ne $parentProps) {
                            $leafProp = $parentProps.PSObject.Properties[$leafName]
                            if ($null -ne $leafProp) {
                                $matchKind = 'Valor presente'
                                $matchData = [string]$leafProp.Value
                            }
                        }
                    }
                }
            }
            catch {
                $null = Write-BHError -Code 'BH-1408' -AutoResolveCode -Domain 'Registry' -Context ("IOC de Registro: {0}" -f $psKey) -ErrorObject $_ -SilentConsole -AuditModule 'registry' -TargetArtifact $psKey -RecordIncompleteCoverage
            }
            if (-not [string]::IsNullOrWhiteSpace($matchKind)) {
                $regFindings.Add([PSCustomObject]@{
                    Category       = 'ExternalIOC_RegistryMatch'
                    KeyPath        = $psKey
                    ValueName      = $matchKind
                    ValueData      = $matchData
                    AnalyticalNote = 'COINCIDENCIA CON IOC DE REGISTRO EXTERNO del fichero de IOCs del analista.'
                })
                if ($Script:BHSession.PSObject.Properties.Match('ExternalIocMatches').Count -gt 0) {
                    $Script:BHSession.ExternalIocMatches += [PSCustomObject]@{ IocType = 'RegistryKey'; IocValue = [string]$iocKey; MatchedArtifact = $psKey; Source = 'registry' }
                }
            }
        }

        $Script:BHSession.RegistryFindings = @($regFindings)
        $null = Export-BHTxtAndCsv -Data @($regFindings) -BaseName '14_RegistryFindings' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'registry'

        Write-BHAuditEntry `
            -Module 'registry' `
            -Function 'Get-BHRegistryFindings' `
            -ActionRequested 'Consultar claves del Registro relevantes' `
            -Status 'Completed' `
            -Result ("Entradas de Registro recopiladas: {0}" -f $regFindings.Count)

        return @($regFindings)
    }
    catch {
        $errInfo = Write-BHError `
            -Code 'BH-1408' `
            -AutoResolveCode `
            -Domain 'Registry' `
            -ErrorObject $_ `
            -SilentConsole `
            -AuditModule 'registry' `
            -AuditFunction 'Get-BHRegistryFindings' `
            -AuditAction 'Consultar claves del Registro' `
            -AuditStatus 'Failed' `
            -RecordIncompleteCoverage
        throw ("{0} Que hacer: {1} (Ver {2})" -f $errInfo.DisplayLine, $errInfo.Action, $errInfo.DocAnchor)
    }
}

function Invoke-BHRegistryAndDefenderInvestigation {
    [CmdletBinding()]
    param()

    Write-BHSectionHeader -Title 'OPCION [5] - REGISTRO DE WINDOWS, MICROSOFT DEFENDER Y EVENTOS' -Subtitle 'Inspeccion de solo lectura de politicas, exclusiones de Defender y registros de eventos'

    $reg  = @(try { Get-BHRegistryFindings } catch { $null = Write-BHError -Code 'BH-1408' -AutoResolveCode -Domain 'Registry' -ErrorObject $_ -AuditOption '5' -AuditModule 'registry' -AuditFunction 'Invoke-BHRegistryAndDefenderInvestigation' -AuditAction 'Consultar claves del Registro' -AuditStatus 'Failed' -RecordIncompleteCoverage; @() })
    $def  = try { Get-BHDefenderState }      catch { $null = Write-BHError -Code 'BH-1504' -AutoResolveCode -Domain 'Defender' -ErrorObject $_ -AuditOption '5' -AuditModule 'defender' -AuditFunction 'Invoke-BHRegistryAndDefenderInvestigation' -AuditAction 'Consultar Microsoft Defender' -AuditStatus 'Failed' -RecordIncompleteCoverage; [PSCustomObject]@{ Status = $null; Exclusions = @(); Threats = @() } }
    $evts = @(try { Get-BHEventFindings }    catch { $null = Write-BHError -Code 'BH-1506' -AutoResolveCode -Domain 'Events' -ErrorObject $_ -AuditOption '5' -AuditModule 'events' -AuditFunction 'Invoke-BHRegistryAndDefenderInvestigation' -AuditAction 'Consultar eventos de Windows' -AuditStatus 'Failed' -RecordIncompleteCoverage; @() })

    Write-Host ("[+] Hallazgos en el Registro   : {0}" -f @($reg).Count) -ForegroundColor Green
    Write-Host ("[+] Exclusiones en Defender    : {0}" -f @($def.Exclusions).Count) -ForegroundColor Green
    Write-Host ("[+] Eventos relevantes         : {0}" -f @($evts).Count) -ForegroundColor Green

    if ($null -ne $def.Status) {
        Write-Host "`n--- Estado de Microsoft Defender ---" -ForegroundColor Yellow
        $def.Status | Format-List * | Out-Host
    }

    if (@($def.Exclusions).Count -gt 0) {
        Write-Host "--- Exclusiones configuradas en Microsoft Defender ---" -ForegroundColor Yellow
        $def.Exclusions | Format-Table -AutoSize | Out-Host
    }

    return [PSCustomObject]@{
        Registry = $reg
        Defender = $def
        Events   = $evts
    }
}
