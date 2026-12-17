#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'verification' de BunnyHunter (DFIR Toolkit) - Verificacion posterior e integridad.
.DESCRIPTION
    Realiza comprobaciones de solo lectura posteriores a la investigacion o a las acciones
    autorizadas de contencion/remediacion, verificando la integridad del paquete ZIP de
    evidencias, el manifiesto forense, el estado de Microsoft Defender y el estado de las
    propuestas registradas.
#>

function Invoke-BHPostVerification {
    [CmdletBinding()]
    param()

    Write-BHSectionHeader -Title 'OPCION [13] - VERIFICACION POSTERIOR DE INTEGRIDAD Y ESTADO' -Subtitle 'Comprobacion de solo lectura de paquetes forenses, Defender y acciones registradas'

    Write-BHAuditEntry `
        -OptionSelected '13' `
        -Module 'verification' `
        -Function 'Invoke-BHPostVerification' `
        -ActionRequested 'Ejecutar verificacion posterior de integridad de evidencias y estado de sesion' `
        -Status 'Started'

    $checks = New-Object System.Collections.Generic.List[PSObject]

    try {
        # 1. Verificacion de paquete de evidencias y manifiesto
        $pack = $Script:BHSession.LastPreservationPack
        if ($null -eq $pack) {
            $checks.Add([PSCustomObject]@{
                CheckName   = 'Integridad SHA-256 Paquete ZIP de Evidencias'
                Target      = 'Preservation ZIP'
                Passed      = $false
                Details     = 'Aun no se ha generado el paquete ZIP en esta sesion (ejecute Opcion [7]).'
            })
        }
        elseif (-not [string]::IsNullOrWhiteSpace([string]$pack.ZipPackagePath) -and (Test-Path -LiteralPath $pack.ZipPackagePath -PathType Leaf)) {
            $recalcZip = Get-BHFileSha256 -FilePath $pack.ZipPackagePath -ModuleName 'verification'
            $zipOk = ($recalcZip.Success -and ($recalcZip.Sha256 -eq $pack.ZipPackageSha256))
            $checks.Add([PSCustomObject]@{
                CheckName   = 'Integridad SHA-256 Paquete ZIP de Evidencias'
                Target      = $pack.ZipPackagePath
                Passed      = [bool]$zipOk
                Details     = ("Esperado={0} | Actual={1}" -f $pack.ZipPackageSha256, $recalcZip.Sha256)
            })
            if (-not [string]::IsNullOrWhiteSpace([string]$pack.ManifestJsonPath) -and (Test-Path -LiteralPath $pack.ManifestJsonPath -PathType Leaf)) {
                $recalcMan = Get-BHFileSha256 -FilePath $pack.ManifestJsonPath -ModuleName 'verification'
                $manOk = ($recalcMan.Success -and ($recalcMan.Sha256 -eq $pack.ManifestSha256))
                $checks.Add([PSCustomObject]@{
                    CheckName   = 'Integridad SHA-256 Manifiesto Forense JSON'
                    Target      = $pack.ManifestJsonPath
                    Passed      = [bool]$manOk
                    Details     = ("Esperado={0} | Actual={1}" -f $pack.ManifestSha256, $recalcMan.Sha256)
                })
            }
            else {
                $checks.Add([PSCustomObject]@{
                    CheckName   = 'Integridad SHA-256 Manifiesto Forense JSON'
                    Target      = ([string]$pack.ManifestJsonPath)
                    Passed      = $false
                    Details     = '[BH-1914] El manifiesto forense fue movido o eliminado tras generarse.'
                })
            }
        }
        else {
            $checks.Add([PSCustomObject]@{
                CheckName   = 'Integridad SHA-256 Paquete ZIP de Evidencias'
                Target      = ([string]$pack.ZipPackagePath)
                Passed      = $false
                Details     = '[BH-1914] El paquete ZIP generado previamente fue movido o eliminado de disco.'
            })
        }

        # 2. Verificacion de las 63 categorias de malware
        $catCount = @($Script:BHSession.ClassificationResults).Count
        $checks.Add([PSCustomObject]@{
            CheckName   = 'Cobertura de Clasificacion Determinista (63 Categorias)'
            Target      = 'ClassificationResults'
            Passed      = ($catCount -eq 63)
            Details     = ("Categorias evaluadas en memoria: {0} / 63" -f $catCount)
        })

        # 3. Verificacion de propuestas de contencion/remediacion
        $propCount = @($Script:BHSession.ResponseProposals).Count
        $authCount = @($Script:BHSession.ResponseProposals | Where-Object { $_.AuthorizationState -like 'Authorized*' }).Count
        $checks.Add([PSCustomObject]@{
            CheckName   = 'Control de Autorizacion de Respuesta'
            Target      = 'ResponseProposals'
            Passed      = $true
            Details     = ("Propuestas registradas: {0} | Autorizadas explicitamente: {1}" -f $propCount, $authCount)
        })

        # 4. Verificacion Criptografica de Auto-Integridad de BunnyHunter (Anti-Modificacion del Script)
        if (Get-Command -Name 'Test-BHSelfIntegrityLive' -ErrorAction SilentlyContinue) {
            $selfCheck = Test-BHSelfIntegrityLive
            $checks.Add([PSCustomObject]@{
                CheckName   = 'Blindaje Anti-Modificacion de Archivos del Script (SHA-256 en RAM)'
                Target      = 'BunnyHunter .ps1/.psd1'
                Passed      = [bool]$selfCheck.IntegrityIntact
                Details     = ("Archivos sellados verificados: {0} | Alteraciones={1}" -f $selfCheck.CheckedCount, $selfCheck.TamperedFiles.Count)
            })
        }

        # 5. Estado real de las acciones de respuesta aplicadas (solo si se aplico alguna en modo real)
        if (-not $Script:BHSession.UseSyntheticData) {
            $createdRules = @($Script:BHSession.CreatedFirewallRules)
            if ($createdRules.Count -gt 0) {
                $missingRules = New-Object System.Collections.Generic.List[string]
                foreach ($rn in $createdRules) {
                    $found = @()
                    try { $found = @(Get-NetFirewallRule -DisplayName $rn -ErrorAction Stop | Where-Object { [string]$_.Enabled -eq 'True' }) } catch { $found = @() }
                    if ($found.Count -eq 0) { $missingRules.Add([string]$rn) }
                }
                $checks.Add([PSCustomObject]@{
                    CheckName   = 'Reglas de Firewall de Contencion Presentes y Activas (Grupo BunnyHunter)'
                    Target      = 'CreatedFirewallRules'
                    Passed      = ($missingRules.Count -eq 0)
                    Details     = ("Reglas registradas={0} | Ausentes o deshabilitadas={1} {2}" -f $createdRules.Count, $missingRules.Count, ($missingRules -join ', '))
                })
            }

            $disabledBins = @(if ($Script:BHSession.PSObject.Properties.Match('DisabledBinaries').Count -gt 0) { @($Script:BHSession.DisabledBinaries) } else { @() })
            if ($disabledBins.Count -gt 0) {
                $reactivated = @($disabledBins | Where-Object {
                    (-not [string]::IsNullOrWhiteSpace([string]$_.OriginalPath) -and (Test-Path -LiteralPath $_.OriginalPath)) -or
                    ([string]::IsNullOrWhiteSpace([string]$_.DisabledPath) -or -not (Test-Path -LiteralPath $_.DisabledPath))
                })
                $checks.Add([PSCustomObject]@{
                    CheckName   = 'Binarios Desactivados (.disabled) Siguen Neutralizados'
                    Target      = 'DisabledBinaries'
                    Passed      = ($reactivated.Count -eq 0)
                    Details     = ("Desactivados={0} | Reaparecidos o ausentes={1} {2}" -f $disabledBins.Count, $reactivated.Count, (($reactivated | ForEach-Object { $_.OriginalPath }) -join ', '))
                })
            }

            $revertPaths = @(if ($Script:BHSession.PSObject.Properties.Match('LastRevertScriptPaths').Count -gt 0) { @($Script:BHSession.LastRevertScriptPaths) } else { @() })
            $remRegCount = if ($Script:BHSession.PSObject.Properties.Match('RemovedRegistryValues').Count -gt 0) { @($Script:BHSession.RemovedRegistryValues).Count } else { 0 }
            $remDefCount = if ($Script:BHSession.PSObject.Properties.Match('RemovedDefenderExclusions').Count -gt 0) { @($Script:BHSession.RemovedDefenderExclusions).Count } else { 0 }
            $anyChange = ($createdRules.Count -gt 0 -or @($Script:BHSession.DisabledServices).Count -gt 0 -or @($Script:BHSession.DisabledTasks).Count -gt 0 -or $disabledBins.Count -gt 0 -or $remRegCount -gt 0 -or $remDefCount -gt 0)
            if ($anyChange) {
                $revertOk = (@($revertPaths | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) -and (Test-Path -LiteralPath $_ -PathType Leaf) }).Count -gt 0)
                $checks.Add([PSCustomObject]@{
                    CheckName   = 'Script de Reversion Disponible'
                    Target      = 'Revert-BHContainment.ps1'
                    Passed      = $revertOk
                    Details     = $(if ($revertOk) { ($revertPaths -join ' | ') } else { 'No se encontro el script de reversion pese a existir cambios aplicados' })
                })
            }
        }

        $Script:BHSession.VerificationResults = @($checks)
        $null = Export-BHTxtAndCsv -Data @($checks) -BaseName '20_PostVerification' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'verification'

        $checks | Format-Table -AutoSize | Out-Host

        $failedChecks = @($checks | Where-Object { $_.Passed -ne $true })
        if ($failedChecks.Count -gt 0) {
            $failSummary = ($failedChecks | ForEach-Object { $_.CheckName }) -join '; '
            $null = Write-BHError -Code 'BH-1913' -Context ("{0} comprobacion(es) fallidas: {1}" -f $failedChecks.Count, $failSummary)
        }

        $verAuditStatus = if ($failedChecks.Count -eq 0) { 'Completed' } else { 'NO APLICADO' }
        Write-BHAuditEntry `
            -OptionSelected '13' `
            -Module 'verification' `
            -Function 'Invoke-BHPostVerification' `
            -ActionRequested 'Completar verificacion posterior' `
            -Status $verAuditStatus `
            -Result ("Comprobaciones ejecutadas={0} | Fallidas={1}" -f $checks.Count, $failedChecks.Count)

        return @($checks)
    }
    catch {
        $errInfo = Write-BHError `
            -Code 'BH-1913' `
            -AutoResolveCode `
            -ErrorObject $_ `
            -SilentConsole `
            -AuditOption '13' `
            -AuditModule 'verification' `
            -AuditFunction 'Invoke-BHPostVerification' `
            -AuditAction 'Ejecutar verificacion posterior' `
            -AuditStatus 'Failed'
        throw ("{0} Que hacer: {1} (Ver {2})" -f $errInfo.DisplayLine, $errInfo.Action, $errInfo.DocAnchor)
    }
}
