#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'report' de BunnyHunter (DFIR Toolkit) - Generador de Informe HTML autonomo (29 secciones).
.DESCRIPTION
    Construye un informe HTML profesional, completamente autonomo y sin dependencias de Internet,
    que incluye las 29 secciones, hashes de integridad, evaluacion de las
    63 categorias de malware, evidencias cifradas/no evaluables y la auditoria completa
    distinguiendo acciones propuestas, autorizadas, iniciadas, completadas, fallidas,
    canceladas y omitidas.
#>

function ConvertTo-BHHtmlEncoded {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [object]$Value
    )

    if ($null -eq $Value) {
        return ''
    }
    $text = [string]$Value
    return [System.Net.WebUtility]::HtmlEncode($text)
}

function ConvertTo-BHHtmlTable {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyCollection()]
        [object[]]$Items,

        [Parameter(Mandatory = $true)]
        [string[]]$Properties,

        [Parameter(Mandatory = $false)]
        [string]$EmptyMessage = 'Sin registros disponibles en esta seccion (ejecute el modulo correspondiente o verifique limitaciones).',

        # Archivo con los datos completos, relativo a la carpeta de la sesion (ej. acquisition/03_Processes.csv)
        [Parameter(Mandatory = $false)]
        [string]$FullDataFile = '',

        [Parameter(Mandatory = $false)]
        [int]$MaxRows = 200,

        [Parameter(Mandatory = $false)]
        [int]$MaxCellLength = 4000
    )

    $list = @($Items | Where-Object { $null -ne $_ })
    if ($list.Count -eq 0) {
        return ("<div class='empty-box'>{0}</div>" -f (ConvertTo-BHHtmlEncoded -Value $EmptyMessage))
    }

    $sb = New-Object System.Text.StringBuilder
    if ($list.Count -gt $MaxRows) {
        $linkHtml = if ($FullDataFile -ne '' -and (Test-Path -LiteralPath (Join-Path -Path $Script:BHSession.SessionRoot -ChildPath $FullDataFile))) { ("<a href='../{0}'>{0}</a>" -f (ConvertTo-BHHtmlEncoded -Value $FullDataFile)) } else { 'la carpeta acquisition de la sesion' }
        $null = $sb.AppendFormat("<p>Se muestran las primeras {0} filas de {1}. Datos completos: {2}.</p>", $MaxRows, $list.Count, $linkHtml)
        $list = @($list | Select-Object -First $MaxRows)
    }
    $null = $sb.AppendLine("<div class='table-wrap'><table><thead><tr>")
    foreach ($prop in $Properties) {
        $null = $sb.AppendFormat("<th>{0}</th>", (ConvertTo-BHHtmlEncoded -Value $prop))
    }
    $null = $sb.AppendLine("</tr></thead><tbody>")

    foreach ($row in $list) {
        $null = $sb.AppendLine("<tr>")
        foreach ($prop in $Properties) {
            $val = ''
            if ($null -ne $row -and $row.PSObject.Properties.Match($prop).Count -gt 0) {
                $val = $row.$prop
            }
            $strVal = if ($null -eq $val) { '' } elseif ($val -is [array]) { (@($val) -join '; ').Trim() } else { ([string]$val).Trim() }
            if ($Script:BHSession.RedactSensitiveData) { $strVal = Invoke-BHRedaction -Text $strVal }
            if ($strVal.Length -gt $MaxCellLength) {
                $fullRef = if ($row.PSObject.Properties.Match('FullTextFile').Count -gt 0) { [string]$row.FullTextFile } elseif ($FullDataFile -ne '') { $FullDataFile } else { 'carpeta acquisition' }
                $strVal = ("{0} [... recortado: {1} caracteres en total. Texto completo en {2}]" -f $strVal.Substring(0, $MaxCellLength), $strVal.Length, $fullRef)
            }
            if ([string]::IsNullOrWhiteSpace($strVal) -or $strVal -in @('Unavailable', 'Unknown', 'N/A', 'Unavailable (Requires Elevation or System Process)')) {
                $reasonText = if ($prop -imatch 'SignerSubject|CertificateThumbprint') {
                    'El archivo carece de certificado Authenticode o no se encuentra en la ruta original'
                } elseif ($prop -imatch 'Sha256|SizeBytes|Pe') {
                    'Archivo ausente en la ruta original (movido/borrado) o no es un ejecutable PE'
                } elseif ($prop -imatch 'Owner|StartTimeUtc') {
                    'Restriccion de permisos del proceso del sistema o proceso finalizado'
                } elseif ($prop -imatch 'ErrorMessage|SkippedOperation|CancelOrDecisionReason') {
                    'No aplica en esta operacion (sin error ni cancelacion)'
                } else {
                    'Dato ausente en origen o imposible de determinar con las fuentes locales'
                }
                $null = $sb.AppendFormat("<td><span class='badge-unverified'>NO VERIFICADO</span> <small style='color:#94a3b8;display:block;'>Por que: {0}</small></td>", (ConvertTo-BHHtmlEncoded -Value $reasonText))
            }
            elseif ($strVal -imatch 'NO APLICADO') {
                $null = $sb.AppendFormat("<td><span class='badge-unverified' style='border-color:#f87171;color:#fecaca;'>NO APLICADO</span> {0}</td>", (ConvertTo-BHHtmlEncoded -Value $strVal))
            }
            elseif ($strVal -imatch 'NO VERIFICADO|No evaluable|FileNotFound|MissingOnDisk') {
                $null = $sb.AppendFormat("<td><span class='badge-unverified'>NO VERIFICADO</span> {0}</td>", (ConvertTo-BHHtmlEncoded -Value $strVal))
            }
            else {
                $null = $sb.AppendFormat("<td>{0}</td>", (ConvertTo-BHHtmlEncoded -Value $strVal))
            }
        }
        $null = $sb.AppendLine("</tr>")
    }
    $null = $sb.AppendLine("</tbody></table></div>")
    return $sb.ToString()
}

function New-BHHtmlReport {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $false)]
        [string]$OutputHtmlPath = '',

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [System.Security.SecureString]$SecurePassword = $null
    )

    if (-not $PSCmdlet.ShouldProcess($OutputHtmlPath, "Generar informe HTML forense autonomo")) {
        return [PSCustomObject]@{
            HtmlPath    = $OutputHtmlPath
            Sha256      = ''
            Encrypted   = $false
            Status      = 'WhatIf'
        }
    }

    Write-BHSectionHeader -Title 'OPCION [9] - GENERAR INFORME HTML FORENSE COMPLETO (CIFRADO BHV2 + SOLO LECTURA)' -Subtitle 'Compilacion autonoma offline con los 29 apartados, barrera +R, contenedor AES-256+HMAC (BHV2) y hashes SHA-256'

    Write-BHAuditEntry `
        -OptionSelected '9' `
        -Module 'report' `
        -Function 'New-BHHtmlReport' `
        -ActionRequested 'Generar informe HTML autonomo con las 29 secciones' `
        -Status 'Started'

    try {
        # Si estamos en modo sintetico y aun no se han poblado las estructuras, cargarlas
        if ($Script:BHSession.UseSyntheticData -and (@($Script:BHSession.ClassificationResults).Count -eq 0)) {
            $null = Invoke-BHMalwareClassification
        }
        if ($Script:BHSession.UseSyntheticData -and -not $Script:BHSession.NoPreservation -and ($null -eq $Script:BHSession.LastPreservationPack)) {
            $null = Invoke-BHEvidencePreservation
        }

        if ([string]::IsNullOrWhiteSpace($OutputHtmlPath)) {
            $OutputHtmlPath = Join-Path -Path $Script:BHSession.ReportsDir -ChildPath 'BunnyHunter_IR_Report.html'
        }
        $outParentDir = Split-Path -Parent $OutputHtmlPath
        if (-not [string]::IsNullOrWhiteSpace($outParentDir) -and (-not (Test-Path -LiteralPath $outParentDir -PathType Container))) {
            try { $null = New-Item -Path $outParentDir -ItemType Directory -Force -ErrorAction Stop }
            catch { Invoke-BHThrowError -Code 'BH-1901' -Context $outParentDir -ErrorObject $_ -AuditOption '9' -AuditModule 'report' -AuditFunction 'New-BHHtmlReport' -AuditAction 'Crear carpeta destino del informe HTML' -TargetArtifact $OutputHtmlPath }
        }
        if (-not $Script:BHSession.UseSyntheticData -and @($Script:BHSession.ClassificationResults).Count -eq 0 -and @($Script:BHSession.Processes).Count -eq 0 -and @($Script:BHSession.AnalyzedFiles).Count -eq 0) {
            Write-Host "[!] Aviso: generando informe HTML sin datos de adquisicion ni clasificacion previos; ejecute [1]-[8] o [AUTO] para poblar todas las secciones." -ForegroundColor Yellow
        }

        $generatedAtUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        $inv            = $Script:BHSession.SystemInventory
        $entryVec       = @($Script:BHSession.EntryVectorFindings)
        $procs          = @($Script:BHSession.Processes)
        $svcs           = @($Script:BHSession.Services)
        $drivers        = @($Script:BHSession.Drivers)
        $pers           = @($Script:BHSession.PersistenceItems)
        $conns          = @($Script:BHSession.NetworkConnections)
        $dns            = @($Script:BHSession.DnsCacheEntries)
        $packetTools    = @($Script:BHSession.PacketToolFindings)
        $evasionFind    = if ($Script:BHSession.PSObject.Properties.Match('ScanEvasionFindings').Count -gt 0) { @($Script:BHSession.ScanEvasionFindings | Where-Object { $null -ne $_ }) } else { @() }
        $rootkitFind    = if ($Script:BHSession.PSObject.Properties.Match('RootkitFindings').Count -gt 0) { @($Script:BHSession.RootkitFindings | Where-Object { $null -ne $_ }) } else { @() }
        $recoveredRep   = if ($Script:BHSession.PSObject.Properties.Match('RecoveredFiles').Count -gt 0) { @($Script:BHSession.RecoveredFiles | Where-Object { $null -ne $_ }) } else { @() }
        $fwProfiles     = @($Script:BHSession.FirewallProfiles)
        $fwRules        = @($Script:BHSession.FirewallRules)
        $defStatus      = $Script:BHSession.DefenderStatus
        $defExcl        = @($Script:BHSession.DefenderExclusions)
        $defThreats     = @($Script:BHSession.DefenderThreats)
        $regFindings    = @($Script:BHSession.RegistryFindings)
        $evts           = @($Script:BHSession.EventFindings)
        $files          = @($Script:BHSession.AnalyzedFiles)
        $encArtifacts   = @($Script:BHSession.EncryptedArtifacts)
        $pack           = $Script:BHSession.LastPreservationPack
        $corrs          = @($Script:BHSession.Correlations)
        $timeline       = @($Script:BHSession.TimelineEvents)
        $class63        = @($Script:BHSession.ClassificationResults)
        $respProposals  = @($Script:BHSession.ResponseProposals)
        $omittedSteps   = if ($null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('OmittedSteps').Count -gt 0) { @($Script:BHSession.OmittedSteps) } else { @() }
        $incompCoverage = @(if ($null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('IncompleteCoverage').Count -gt 0) { @($Script:BHSession.IncompleteCoverage) } else { @() })

        $manifestSha256 = if ($null -ne $pack -and $pack.ManifestSha256) { $pack.ManifestSha256 } else { 'No generado en esta sesion' }
        $zipSha256      = if ($null -ne $pack -and $pack.ZipPackageSha256) { $pack.ZipPackageSha256 } else { 'No generado en esta sesion' }
        $zipPathStr     = if ($null -ne $pack -and $pack.ZipPackagePath) { $pack.ZipPackagePath } else { 'N/A' }
        $preservedItems = if ($null -ne $pack -and $pack.Items) { @($pack.Items) } else { @($Script:BHSession.PreservedEvidence) }

        # Registrar entrada previa de compilacion para que quede incluida en la tabla de auditoria del HTML
        Write-BHAuditEntry `
            -OptionSelected '9' `
            -Module 'report' `
            -Function 'New-BHHtmlReport' `
            -ActionRequested ("Compilar 29 secciones e integridad en '{0}'" -f $OutputHtmlPath) `
            -Status 'Completed' `
            -Result ("ManifestSHA256={0} | ZipSHA256={1} | Categorias={2}" -f $manifestSha256, $zipSha256, $class63.Count) `
            -TargetArtifact $OutputHtmlPath

        $auditEntries   = @(Get-BHAuditEntries)

        $suspiciousProcs = @($procs | Where-Object { $_.ForensicFocusInterest -eq $true -or $_.SignatureStatus -ne 'Valid' })
        if ($suspiciousProcs.Count -eq 0) { $suspiciousProcs = $procs }

        $focusSvcs    = @($svcs | Where-Object { $_.ForensicFocusInterest -eq $true })
        if ($focusSvcs.Count -eq 0) { $focusSvcs = $svcs }

        $focusDrivers = @($drivers | Where-Object { $_.ForensicFocusInterest -eq $true })
        if ($focusDrivers.Count -eq 0) { $focusDrivers = $drivers }

        $techCss = ''
        if (Get-Command -Name 'Get-BHTechnicianCss' -ErrorAction SilentlyContinue) {
            try { $techCss = Get-BHTechnicianCss }
            catch { $null = Write-BHError -Code 'BH-1902' -AutoResolveCode -Context 'CSS de secciones 28-29' -ErrorObject $_ -SilentConsole -AuditOption '9' -AuditModule 'report' -TargetArtifact 'ReportAnnex:CSS' -RecordIncompleteCoverage }
        }
        $html = New-Object System.Text.StringBuilder
        $null = $html.AppendLine("<!DOCTYPE html>")
        $null = $html.AppendLine("<html lang='es'><head><meta charset='UTF-8'>")
        $null = $html.AppendLine("<meta name='viewport' content='width=device-width, initial-scale=1.0'>")
        $null = $html.AppendLine("<meta http-equiv='Content-Security-Policy' content=`"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'`">")
        $null = $html.AppendFormat("<title>BunnyHunter (DFIR Toolkit) - Informe Forense {0}</title>`r`n", (ConvertTo-BHHtmlEncoded -Value $Script:BHSession.CaseId))
        $null = $html.AppendLine(@"
<style>
    :root {
        --bg: #0f172a; --panel: #1e293b; --border: #334155; --text: #f1f5f9;
        --muted: #94a3b8; --accent: #38bdf8; --warn: #fbbf24; --danger: #f87171; --ok: #4ade80;
    }
    * { box-sizing: border-box; }
    body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 24px; line-height: 1.55; }
    .container { max-width: 1440px; margin: 0 auto; }
    .cover { background: linear-gradient(135deg, #0f172a 0%, #1e3a8a 100%); border: 1px solid var(--accent); border-radius: 10px; padding: 32px; margin-bottom: 28px; }
    .cover h1 { margin: 0 0 8px 0; font-size: 2rem; color: var(--accent); }
    .cover .subtitle { font-size: 1.1rem; color: var(--muted); margin-bottom: 20px; }
    .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; margin-top: 16px; }
    .meta-card { background: rgba(15, 23, 42, 0.75); border: 1px solid var(--border); padding: 12px 16px; border-radius: 6px; }
    .meta-card .label { font-size: 0.8rem; text-transform: uppercase; color: var(--muted); }
    .meta-card .value { font-size: 0.98rem; font-weight: 600; color: var(--text); word-break: break-all; }
    section { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 22px; margin-bottom: 22px; }
    section h2 { margin-top: 0; color: var(--accent); border-bottom: 1px solid var(--border); padding-bottom: 8px; font-size: 1.25rem; }
    section h3 { color: #e2e8f0; margin-top: 18px; font-size: 1.05rem; }
    .alert-warn { background: rgba(251, 191, 36, 0.12); border-left: 4px solid var(--warn); padding: 12px 16px; border-radius: 4px; margin: 12px 0; color: #fef3c7; }
    .alert-danger { background: rgba(248, 113, 113, 0.12); border-left: 4px solid var(--danger); padding: 12px 16px; border-radius: 4px; margin: 12px 0; color: #fee2e2; }
    .alert-info { background: rgba(56, 189, 248, 0.12); border-left: 4px solid var(--accent); padding: 12px 16px; border-radius: 4px; margin: 12px 0; color: #e0f2fe; }
    .table-wrap { overflow-x: auto; margin-top: 10px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
    th, td { border: 1px solid var(--border); padding: 8px 10px; text-align: left; vertical-align: top; }
    th { background: #0f172a; color: var(--accent); font-weight: 600; }
    tr:nth-child(even) { background: rgba(15, 23, 42, 0.4); }
    .empty-box { padding: 12px; background: rgba(15, 23, 42, 0.5); border: 1px dashed var(--border); color: var(--muted); border-radius: 4px; }
    code { font-family: Consolas, monospace; background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #38bdf8; overflow-wrap: anywhere; }
    .badge-unverified { display: inline-block; background: rgba(251, 191, 36, 0.2); border: 1px solid #fbbf24; color: #fde68a; font-weight: 700; font-size: 0.74rem; padding: 2px 6px; border-radius: 4px; margin-right: 4px; }
    ul { margin: 8px 0; padding-left: 22px; }
    li { margin-bottom: 6px; }
$techCss
</style>
</head><body><div class='container'>
"@)

        # SECCION 1, 2 y 3: PORTADA, IDENTIFICADOR DEL CASO Y FECHA DE GENERACION
        $null = $html.AppendFormat(@"
<div class='cover' id='sec-1'>
    <h1>[1] BUNNYHUNTER (DFIR Toolkit) &mdash; Informe Pericial de Investigacion y Respuesta a Incidentes</h1>
    <div class='subtitle'>Herramienta Forense Autonoma para Windows PowerShell 5.1 | Adquisicion de Solo Lectura, Preservacion y Clasificacion Determinista</div>
    <div class='meta-grid'>
        <div class='meta-card' id='sec-2'><div class='label'>[2] Identificador del Caso</div><div class='value'>{0}</div></div>
        <div class='meta-card'><div class='label'>Identificador de Sesion</div><div class='value'>{1}</div></div>
        <div class='meta-card' id='sec-3'><div class='label'>[3] Fecha de Generacion (UTC)</div><div class='value'>{2}</div></div>
        <div class='meta-card'><div class='label'>SHA-256 Manifiesto Forense</div><div class='value'>{3}</div></div>
        <div class='meta-card'><div class='label'>SHA-256 Paquete ZIP Evidencias</div><div class='value'>{4}</div></div>
        <div class='meta-card'><div class='label'>Modo de Adquisicion</div><div class='value'>{5}</div></div>
        <div class='meta-card'><div class='label'>Perfil de Caso</div><div class='value'>{6}</div></div>
    </div>
    <div class='alert-danger' style='margin-top:18px;'>
        <strong>ADVERTENCIA FORENSE DE INTEGRIDAD:</strong> La auditoria y los resultados generados dentro de un sistema potencialmente comprometido (especialmente ante sospecha de controlador en modo kernel o rootkit) no constituyen por si solos una prueba inalterable. Se recomienda contrastar el paquete ZIP y sus hashes SHA-256 desde un entorno externo confiable.
    </div>
</div>
"@,
            (ConvertTo-BHHtmlEncoded -Value $Script:BHSession.CaseId),
            (ConvertTo-BHHtmlEncoded -Value $Script:BHSession.SessionId),
            (ConvertTo-BHHtmlEncoded -Value $generatedAtUtc),
            (ConvertTo-BHHtmlEncoded -Value $manifestSha256),
            (ConvertTo-BHHtmlEncoded -Value $zipSha256),
            (ConvertTo-BHHtmlEncoded -Value $(if ($Script:BHSession.UseSyntheticData) { 'Datos Sinteticos / Demostracion Offline' } else { 'Adquisicion Local en Vivo (Solo Lectura)' })),
            (ConvertTo-BHHtmlEncoded -Value $Script:BHSession.CaseProfileName)
        )

        # Datos derivados para las secciones narrativas (todo calculado a partir de la sesion, nada fijo)
        $configPortsRep = @(Get-BHTargetPorts)

        $observedSigs = @{}
        if (Get-Command -Name 'Get-BHObservedSignals' -ErrorAction SilentlyContinue) {
            try { $observedSigs = Get-BHObservedSignals } catch { $observedSigs = @{} }
        }
        $behavioralSigKeys = @($observedSigs.Keys | Where-Object { $_ -notin @('SIG_WINDOWS_TARGET', 'SIG_USERLAND_EXECUTION') } | Sort-Object)
        $rankedCats = @($class63 | Where-Object { [int]$_.CompatibilityScore -gt 0 } | Sort-Object -Property @{ Expression = { [int]$_.CompatibilityScore }; Descending = $true }, CategoryId)
        $maxScore = if ($rankedCats.Count -gt 0) { [int]$rankedCats[0].CompatibilityScore } else { 0 }
        $focusConnsRep = @($conns | Where-Object { $_.PSObject.Properties.Match('IsTargetPortFocus').Count -gt 0 -and $_.IsTargetPortFocus -eq $true })
        # Puertos significativos: remotos y locales en escucha (se omiten puertos efimeros locales de conexiones salientes)
        $focusPortsRep = @($focusConnsRep | ForEach-Object { if ([string]$_.State -eq 'Listen') { [int]$_.LocalPort } else { [int]$_.RemotePort } } | Where-Object { $_ -gt 0 } | Select-Object -Unique | Sort-Object)

        $missingPersRep = @($pers | Where-Object { $_.PSObject.Properties.Match('TargetFileExists').Count -gt 0 -and $_.TargetFileExists -eq $false })
        $iocMatchesRep = @(if ($Script:BHSession.PSObject.Properties.Match('ExternalIocMatches').Count -gt 0) { @($Script:BHSession.ExternalIocMatches) } else { @() })

        $deobfAll    = @($Script:BHSession.DeobfuscatedScripts | Where-Object { $null -ne $_ })
        $obfScripts  = @($deobfAll | Where-Object { $_.IsObfuscated })
        $openScripts = @($deobfAll | Where-Object { $_.PSObject.Properties.Match('UnresolvedIndicators').Count -gt 0 -and @($_.UnresolvedIndicators).Count -gt 0 })
        # Puertos remotos no habituales en conexiones hacia fuera del equipo
        $commonPorts = @(20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 853, 993, 995, 3478, 5222, 5223, 5228)
        $unusualConns = @($conns | Where-Object {
            [string]$_.State -notin @('Listen', 'Bound') -and [int]$_.RemotePort -gt 0 -and [int]$_.RemotePort -notin $commonPorts -and [string]$_.RemoteAddress -notmatch '^(127\.|0\.0\.0\.0|::1?$|fe80)'
        })
        $unusualPorts = @($unusualConns | ForEach-Object { [int]$_.RemotePort } | Sort-Object -Unique)
        $susProcCount = @($procs | Where-Object { $_.ForensicFocusInterest -eq $true }).Count
        $susSvcCount  = @($svcs | Where-Object { $_.ForensicFocusInterest -eq $true }).Count
        $susPersCount = @($pers | Where-Object { $_.ForensicFocusInterest -eq $true }).Count
        $obfPaths = @{}
        foreach ($oa in @($deobfAll | Where-Object { $_.IsObfuscated -or $_.BehaviorScore -ge 15 })) { $obfPaths[([string]$oa.SourceIdentifier).ToLowerInvariant()] = $true }
        $susFileCount = @($files | Where-Object { $_.ExistsOnDisk -eq $true -and $_.SignatureStatus -ne 'Valid' -and (($_.PSObject.Properties.Match('IsPE').Count -gt 0 -and $_.IsPE) -or $obfPaths.ContainsKey(([string]$_.FullPath).ToLowerInvariant())) }).Count
        $techHtml = ''
        if (Get-Command -Name 'New-BHTechnicianSectionHtml' -ErrorAction SilentlyContinue) {
            try { $techHtml = New-BHTechnicianSectionHtml }
            catch {
                $errAnnex = Write-BHError -Code 'BH-1902' -AutoResolveCode -Context 'Renderizado de secciones 28-29' -ErrorObject $_ -AuditOption '9' -AuditModule 'reportannex' -AuditFunction 'New-BHTechnicianSectionHtml' -AuditAction 'Generar secciones de tecnico y anexos' -AuditStatus 'Skipped' -TargetArtifact 'ReportAnnex' -RecordIncompleteCoverage
                $techHtml = ("<section id='sec-28'><h2>[28-29] Observaciones y Anexos</h2><div class='alert-warn'>{0}</div></section>`r`n" -f (ConvertTo-BHHtmlEncoded -Value $errAnnex.DisplayLine))
            }
        }

        # SECCION 4: RESUMEN EJECUTIVO
        $execSummaryItems = New-Object System.Collections.Generic.List[string]
        $execSummaryItems.Add(("Puertos vigilados configurados: <strong>{0}</strong>. Fuentes adquiridas: {1} procesos, {2} servicios, {3} drivers, {4} entradas de persistencia, {5} conexiones TCP y {6} archivos analizados." -f $(if ($configPortsRep.Count -gt 0) { ($configPortsRep -join ', ') } else { 'ninguno' }), $procs.Count, $svcs.Count, $drivers.Count, $pers.Count, $conns.Count, $files.Count))
        $execSummaryItems.Add(("Elementos de interes: <strong>{0}</strong> procesos, <strong>{1}</strong> servicios, <strong>{2}</strong> entradas de persistencia y <strong>{3}</strong> archivos sin firma valida o con comportamiento relevante." -f $susProcCount, $susSvcCount, $susPersCount, $susFileCount))
        if ($obfScripts.Count -gt 0) {
            $execSummaryItems.Add(("Scripts o comandos ofuscados: <strong>{0}</strong>; resueltos por completo: {1}; NO VERIFICADOS por resolucion parcial: <strong>{2}</strong> (ver 15.3)." -f $obfScripts.Count, @($obfScripts | Where-Object { @($_.UnresolvedIndicators).Count -eq 0 }).Count, @($obfScripts | Where-Object { @($_.UnresolvedIndicators).Count -gt 0 }).Count))
        }
        $execSummaryItems.Add(("Exclusiones de Microsoft Defender: <strong>{0}</strong>." -f $defExcl.Count))
        if ($unusualPorts.Count -gt 0) {
            $execSummaryItems.Add(("Conexiones a puertos remotos no habituales: <strong>{0}</strong> (puertos {1}). El numero de puerto, por si solo, no indica malware." -f $unusualConns.Count, ((@($unusualPorts | Select-Object -First 15) -join ', ') + $(if ($unusualPorts.Count -gt 15) { '...' } else { '' }))))
        }
        if ($behavioralSigKeys.Count -gt 0) {
            $execSummaryItems.Add(("Senales de comportamiento observadas ({0}): <code>{1}</code>." -f $behavioralSigKeys.Count, (ConvertTo-BHHtmlEncoded -Value ($behavioralSigKeys -join ', '))))
        } else {
            $execSummaryItems.Add($(if ($class63.Count -eq 0) { 'NO VERIFICADO: la clasificacion no se ha ejecutado en esta sesion (opcion [8]).' } else { 'No se observo ninguna senal de comportamiento malicioso en las fuentes adquiridas. No equivale a demostrar que el equipo este limpio.' }))
        }
        if ($rankedCats.Count -gt 1) {
            $execSummaryItems.Add(("Categorias mas compatibles: {0}." -f ((@($rankedCats | Select-Object -First 5) | ForEach-Object { "{0} ({1}/100)" -f (ConvertTo-BHHtmlEncoded -Value $_.CategoryName), [int]$_.CompatibilityScore }) -join '; ')))
        }
        if ($rankedCats.Count -gt 0) {
            $execSummaryItems.Add(("Categoria con mayor compatibilidad determinista: <strong>{0} ({1}/100, {2}, confianza {3})</strong>." -f (ConvertTo-BHHtmlEncoded -Value $rankedCats[0].CategoryName), $maxScore, (ConvertTo-BHHtmlEncoded -Value $rankedCats[0].CompatibilityLabel), (ConvertTo-BHHtmlEncoded -Value $rankedCats[0].ConfidenceLevel)))
        }
        if ($focusConnsRep.Count -gt 0) {
            $execSummaryItems.Add(("Conexiones TCP calificadas como foco: {0} (puertos implicados: {1}); ningun puerto se considera malicioso solo por su numero." -f $focusConnsRep.Count, (ConvertTo-BHHtmlEncoded -Value ($focusPortsRep -join ', '))))
        }
        $ranPacketTools = @($packetTools | Where-Object { $_.EvidenceLevel -in @('EN EJECUCION', 'EJECUTADO') })
        if ($ranPacketTools.Count -gt 0) {
            $execSummaryItems.Add(("Herramientas de paquetes de red con prueba de ejecucion: <strong>{0}</strong> (doble uso; ver 12.5)." -f (ConvertTo-BHHtmlEncoded -Value (@($ranPacketTools | ForEach-Object { $_.ToolName } | Select-Object -Unique) -join ', '))))
        }
        if ($missingPersRep.Count -gt 0) {
            $execSummaryItems.Add(("Entradas de persistencia cuyo binario no existe en la ruta indicada: {0}." -f $missingPersRep.Count))
        }
        $evHigh = @($evasionFind | Where-Object { [string]$_.Severity -eq 'Alta' })
        if ($evasionFind.Count -gt 0) {
            $execSummaryItems.Add(("Tecnicas de evasion del escaneo: <strong>{0}</strong> hallazgo(s), {1} de gravedad Alta (ver 13.3)." -f $evasionFind.Count, $evHigh.Count))
        }
        $rkHigh = @($rootkitFind | Where-Object { [string]$_.Severity -eq 'Alta' })
        if ($rootkitFind.Count -gt 0) {
            $execSummaryItems.Add(("Rootkits, autoborrado y bombas logicas: <strong>{0}</strong> hallazgo(s), {1} de gravedad Alta: {2} (ver 13.4)." -f $rootkitFind.Count, $rkHigh.Count, (ConvertTo-BHHtmlEncoded -Value ((@($rkHigh | ForEach-Object { $_.Technique } | Select-Object -Unique)) -join ', '))))
        }
        if ($recoveredRep.Count -gt 0) {
            $execSummaryItems.Add(("Archivos recuperados por ruta en esta sesion: {0} (ver 13.5)." -f $recoveredRep.Count))
        }
        if ($iocMatchesRep.Count -gt 0) {
            $execSummaryItems.Add(("Coincidencias con IOCs externos del analista: {0}." -f $iocMatchesRep.Count))
        }
        if ($incompCoverage.Count -gt 0) {
            $execSummaryItems.Add(("Cobertura incompleta: {0} fuente(s) o ruta(s) no evaluables (ver 5.1); la ausencia de senales en ellas no equivale a ausencia de malware." -f $incompCoverage.Count))
        }
        $execSummaryHtml = ($execSummaryItems | ForEach-Object { "<li>$_</li>" }) -join ''

        $null = $html.AppendFormat(@"
<section id='sec-4'>
    <h2>[4] Resumen Ejecutivo</h2>
    <p>El presente informe documenta la investigacion forense ejecutada mediante <strong>BunnyHunter (DFIR Toolkit)</strong>. Todos los resultados de este resumen se calculan a partir de las evidencias adquiridas en la sesion:</p>
    <ul>{1}</ul>
    {2}
    {0}
</section>
"@, $(if (@($omittedSteps).Count -gt 0) {
        $omittedLis = (@($omittedSteps) | ForEach-Object { "<li>" + (ConvertTo-BHHtmlEncoded -Value $_) + "</li>" }) -join ''
        "<div class='alert-danger' style='margin-top:14px;'><strong>ADVERTENCIA DE EJECUCION AUTOMATICA:</strong> Se omitieron los siguientes pasos durante el flujo [AUTO] por ausencia de funciones requeridas:<ul>$omittedLis</ul></div>"
    } else { '' }), $execSummaryHtml, $(
        $symptoms = @(Get-BHCaseProfileValue -Field 'ReportedSymptoms')
        if ($symptoms.Count -gt 0) {
            "<h3>4.1 Indicios comunicados por el usuario (perfil " + (ConvertTo-BHHtmlEncoded -Value $Script:BHSession.CaseProfileName) + ")</h3><div class='alert-warn'>Datos aportados por el usuario, no comprobados por la herramienta: <span class='badge-unverified'>NO VERIFICADO</span></div><ul>" + ((@($symptoms) | ForEach-Object { "<li>" + (ConvertTo-BHHtmlEncoded -Value $_) + "</li>" }) -join '') + "</ul>"
        } else { '' }))

        # SECCION 5: ESTADO GENERAL DE LA INVESTIGACION
        $null = $html.AppendFormat(@"
<section id='sec-5'>
    <h2>[5] Estado General de la Investigacion</h2>
    <div class='meta-grid'>
        <div class='meta-card'><div class='label'>Procesos Analizados</div><div class='value'>{0}</div></div>
        <div class='meta-card'><div class='label'>Servicios y Controladores</div><div class='value'>{1} servicios / {2} drivers</div></div>
        <div class='meta-card'><div class='label'>Entradas de Persistencia</div><div class='value'>{3}</div></div>
        <div class='meta-card'><div class='label'>Conexiones TCP Evaluadas</div><div class='value'>{4}</div></div>
        <div class='meta-card'><div class='label'>Archivos Analizados (SHA-256)</div><div class='value'>{5}</div></div>
        <div class='meta-card'><div class='label'>Evidencias Cifradas / No Evaluables</div><div class='value'>{6}</div></div>
        <div class='meta-card'><div class='label'>Categorias Evaluadas</div><div class='value'>{7} / 63</div></div>
        <div class='meta-card'><div class='label'>Entradas de Auditoria</div><div class='value'>{8}</div></div>
    </div>
    <h3>5.1 Cobertura de Adquisicion e Inspeccion (Rutas No Evaluables)</h3>
    <p>Registro de artefactos, rutas o consultas que no pudieron evaluarse por ausencia en disco, permisos insuficientes o errores de lectura:</p>
    {9}
</section>
"@, $procs.Count, $svcs.Count, $drivers.Count, $pers.Count, $conns.Count, $files.Count, $encArtifacts.Count, $class63.Count, $auditEntries.Count,
    (ConvertTo-BHHtmlTable -Items $incompCoverage -Properties @('Target','Reason','Module','Status','Timestamp') -EmptyMessage 'Cobertura de adquisicion completa: 0 rutas o artefactos inaccesibles en esta sesion.'))

        # SECCION 6: INFORMACION DEL EQUIPO
        $invList = if ($null -ne $inv) { @($inv) } else { @() }
        $null = $html.AppendFormat("<section id='sec-6'><h2>[6] Informacion del Equipo</h2>{0}</section>`r`n",
            (ConvertTo-BHHtmlTable -Items $invList -Properties @('ComputerName','CurrentUser','IsElevatedAdmin','OsCaption','OsVersion','OsBuildNumber','OsArchitecture','LastBootUpTimeUtc','BootupState','RemovableMediaNow','PowerShellVersion'))
        )

        # SECCION 7: CRONOLOGIA DEL INCIDENTE
        $null = $html.AppendFormat("<section id='sec-7'><h2>[7] Cronologia del Incidente</h2><div class='alert-info'>Nota: La proximidad temporal entre eventos (correlacion temporal) se distingue explicitamente de la causalidad demostrada.</div>{0}</section>`r`n",
            (ConvertTo-BHHtmlTable -Items $timeline -Properties @('TimestampUtc','Source','Artifact','Description','EvidenceType'))
        )

        # SECCION 8: POSIBLES VECTORES DE ENTRADA
        $null = $html.AppendFormat("<section id='sec-8'><h2>[8] Posibles Vectores de Entrada</h2><p>Se evaluan de forma independiente los artefactos localizados en rutas de descarga, adjuntos, escritorio, temporales, rutas dinamicas, recursos compartidos SMB y vecinos LAN. Su presencia no demuestra por si sola el vector de entrada.</p>{0}</section>`r`n",
            (ConvertTo-BHHtmlTable -Items $entryVec -FullDataFile 'acquisition/02_EntryVectorFindings.csv' -Properties @('ArtifactName','Category','FullPath','Extension','SizeBytes','CreationTimeUtc','LastWriteTimeUtc','Sha256','SignatureStatus','AnalyticalNote'))
        )

        # SECCION 9: PROCESOS SOSPECHOSOS
        $null = $html.AppendFormat("<section id='sec-9'><h2>[9] Procesos Sospechosos y de Interes Forense</h2>{0}</section>`r`n",
            (ConvertTo-BHHtmlTable -Items $suspiciousProcs -FullDataFile 'acquisition/03_Processes.csv' -Properties @('ProcessName','PID','ParentPID','ParentProcessName','Owner','StartTimeUtc','SignatureStatus','SignerSubject','ExecutablePath','CommandLine','ObservationNote'))
        )

        # SECCION 10: SERVICIOS Y CONTROLADORES
        $null = $html.AppendFormat("<section id='sec-10'><h2>[10] Servicios y Controladores (Drivers)</h2><h3>10.1 Servicios de Interes</h3>{0}<h3>10.2 Controladores (.sys) Evaluados</h3>{1}</section>`r`n",
            (ConvertTo-BHHtmlTable -Items $focusSvcs -Properties @('ServiceName','DisplayName','State','StartMode','StartAccount','BinaryExists','SignatureStatus','SignerSubject','ResolvedBinaryPath','Dependencies')),
            (ConvertTo-BHHtmlTable -Items $focusDrivers -Properties @('DriverName','DisplayName','State','StartMode','DriverType','BinaryExists','SignatureStatus','SignerSubject','ResolvedBinaryPath','AnalyticalNote'))
        )

        # SECCION 11: PERSISTENCIA
        $null = $html.AppendFormat("<section id='sec-11'><h2>[11] Persistencia (Run, RunOnce, Inicio, Tareas, Winlogon, IFEO y desktop.ini)</h2>{0}</section>`r`n",
            (ConvertTo-BHHtmlTable -Items $pers -FullDataFile 'acquisition/06_Persistence.csv' -Properties @('Mechanism','Location','EntryName','CommandOrPath','TargetFileExists','SignatureStatus','ForensicFocusInterest','AnalyticalNote'))
        )

        # SECCION 12: CONEXIONES DE RED E INSPECCION DE CANALES IA/LLM
        $aiIndicators = @()
        if (@(Microsoft.PowerShell.Core\Get-Command -Name 'Find-BHAiC2AndPromptInjectionIndicators').Count -gt 0) {
            try { $aiIndicators = @(Find-BHAiC2AndPromptInjectionIndicators) }
            catch {
                $null = Write-BHError -Code 'BH-1508' -AutoResolveCode -Context 'Seccion 12.4 IA/LLM' -ErrorObject $_ -SilentConsole -AuditOption '9' -AuditModule 'report' -TargetArtifact 'Report:AiIndicators' -RecordIncompleteCoverage
                $aiIndicators = @()
            }
        }
        $portsTitle = if ($configPortsRep.Count -gt 0) { ("Puertos Vigilados ({0})" -f ($configPortsRep -join ', ')) } elseif ($unusualPorts.Count -gt 0) { ('Puertos no habituales detectados ({0})' -f (@($unusualPorts | Select-Object -First 12) -join ', ')) } else { 'Puertos no habituales detectados: ninguno' }
        $null = $html.AppendFormat("<section id='sec-12'><h2>[12] Conexiones de Red, {5}, DNS, Firewall y Deteccion C2 por IA</h2><div class='alert-warn'>Principio Pericial: Ningun puerto TCP se considera malicioso unicamente por su numero; solo califica en combinacion con el proceso propietario (firma, ruta, visibilidad).</div><h3>12.1 Conexiones TCP</h3>{0}<h3>12.2 Cache DNS</h3>{1}<h3>12.3 Perfiles y Reglas de Firewall</h3>{2}{3}<h3>12.4 Deteccion de Comunicaciones con IA / LLM e Intentos de Prompt Injection</h3><div class='alert-info'>El motor de BunnyHunter evalua reglas estaticas, cabeceras binarias PE, entropia de Shannon y cruces WMI/Registro sin enviar el contenido de los archivos analizados a un modelo de lenguaje externo.</div>{4}<h3>12.5 Scapy y Herramientas de Paquetes de Red</h3><div class='alert-info'>Herramientas de doble uso: informan al analista y <strong>no suman</strong> en las 63 categorias. EN EJECUCION = proceso vivo; EJECUTADO = rastro de uso pasado; INSTALADO = presente sin prueba de uso; CAPACIDAD = controlador o adaptador que permite capturar.</div>{6}</section>`r`n",
            (ConvertTo-BHHtmlTable -Items $conns -FullDataFile 'acquisition/07_NetworkTCP.csv' -Properties @('Protocol','LocalAddress','LocalPort','RemoteAddress','RemotePort','State','OwningPID','ProcessName','ProcessPath','IsTargetPortFocus','AnalyticalNote')),
            (ConvertTo-BHHtmlTable -Items $dns -Properties @('EntryName','RecordType','Data','TimeToLive','Status')),
            (ConvertTo-BHHtmlTable -Items $fwProfiles -Properties @('ProfileName','Enabled','DefaultInboundAction','DefaultOutboundAction')),
            (ConvertTo-BHHtmlTable -Items $fwRules -Properties @('RuleName','DisplayName','Direction','Action','Profile','Enabled')),
            (ConvertTo-BHHtmlTable -Items $aiIndicators -Properties @('IndicatorType','Source','Evidence','RiskNote') -EmptyMessage 'No se detectaron dominios ni tokens de APIs de IA/LLM en esta muestra.'),
            (ConvertTo-BHHtmlEncoded -Value $portsTitle),
            (ConvertTo-BHHtmlTable -Items $packetTools -Properties @('EvidenceLevel','ToolName','Category','Source','TimestampUtc','UserProfile','Artifact','Detail','Sha256') -EmptyMessage 'Sin rastros de estas herramientas en las fuentes consultadas (vea 5.1: una fuente inaccesible no equivale a ausencia).')
        )

        # SECCION 13: CAMBIOS DE CONFIGURACION
        $null = $html.AppendFormat("<section id='sec-13'><h2>[13] Configuracion, Eventos, Antievasion, Rootkits y Bombas Logicas</h2><h3>13.1 Hallazgos en el Registro (Politicas de Defender, AppCompat, USBSTOR, IOCs)</h3>{0}<h3>13.2 Eventos de Sistema, Seguridad y Servicios/Controladores</h3>{1}<h3>13.3 Antievasion del Escaneo</h3><div class='alert-info'>Nombres, flujos alternativos (ADS), disfraces de tipo, carpetas inaccesibles y configuracion que ciega al antivirus o a los registros. Los caracteres invisibles se muestran como &lt;U+XXXX&gt;. Un hallazgo marcado NO VERIFICADO es un punto ciego: no se pudo revisar su contenido.</div>{2}<h3>13.4 Rootkits, Autoborrado y Bombas Logicas</h3><div class='alert-info'>Vista cruzada: lo que una forma de mirar el sistema muestra y otra oculta. Incluye procesos y controladores sin archivo en disco, tareas escondidas (Tarrask), valores del Registro con caracter nulo, archivos que la MFT tiene y Windows niega, programas ejecutados que ya no existen, registros de eventos vaciados y cargas programadas para una fecha o evento.</div>{3}<h3>13.5 Archivos Recuperados por Ruta</h3><div class='alert-info'>Cada carpeta de recuperacion contiene recuperacion.json con los metodos probados, los SHA-256 y las marcas de tiempo de la API y de la MFT. Las copias de ejecutables y scripts llevan la extension .bhbloqueado.</div>{4}</section>`r`n",
            (ConvertTo-BHHtmlTable -Items $regFindings -Properties @('Category','KeyPath','ValueName','ValueData','AnalyticalNote')),
            (ConvertTo-BHHtmlTable -Items $evts -FullDataFile 'acquisition/15_EventLogs.csv' -Properties @('TimeCreatedUtc','LogChannel','EventId','LevelDisplay','ProviderName','MessageSummary')),
            (ConvertTo-BHHtmlTable -Items $evasionFind -FullDataFile 'acquisition/20_ScanEvasion.csv' -Properties @('Severity','Category','Technique','Mitre','Target','Detail','Verification') -EmptyMessage 'Sin hallazgos de evasion en las zonas revisadas (vea 5.1: una zona no revisada no equivale a limpia).'),
            (ConvertTo-BHHtmlTable -Items $rootkitFind -FullDataFile 'acquisition/21_RootkitLogicBomb.csv' -Properties @('Severity','Category','Technique','Mitre','Target','Detail','TimestampUtc','Evidence') -EmptyMessage 'Sin discrepancias entre vistas ni rastros de autoborrado o bombas logicas (vea 5.1 para lo que necesitaba Administrador).'),
            (ConvertTo-BHHtmlTable -Items $recoveredRep -Properties @('OriginalPath','Status','PrimaryMethod','Sha256','Bytes','Copies','OutputFolder','Notes') -EmptyMessage 'No se recupero ningun archivo en esta sesion (opcion [17]).')
        )

        # SECCION 14: INFORMACION DE DEFENDER
        $defStatusList = if ($null -ne $defStatus) { @($defStatus) } else { @() }
        $null = $html.AppendFormat("<section id='sec-14'><h2>[14] Informacion de Microsoft Defender</h2><h3>14.1 Estado de Proteccion</h3>{0}<h3>14.2 Exclusiones Configuradas</h3>{1}<h3>14.3 Historial de Amenazas</h3>{2}</section>`r`n",
            (ConvertTo-BHHtmlTable -Items $defStatusList -Properties @('AMServiceEnabled','AntivirusEnabled','RealTimeProtectionEnabled','BehaviorMonitorEnabled','IoavProtectionEnabled','IsTamperProtected','AntivirusSignatureLastUpdated')),
            (ConvertTo-BHHtmlTable -Items $defExcl -Properties @('ExclusionType','ExclusionValue','Source','AnalyticalNote')),
            (ConvertTo-BHHtmlTable -Items $defThreats -Properties @('DetectionID','ThreatID','ProcessName','DomainUser','InitialDetectionTime','Resources'))
        )

        # SECCION 15: ARCHIVOS ANALIZADOS, RUTAS DINAMICAS Y SCRIPTS .CMD DESOFUSCADOS
        $dynFindings  = @($Script:BHSession.DynamicPathFindings)
        $deobfScripts = @($Script:BHSession.DeobfuscatedScripts)
        $null = $html.AppendFormat("<section id='sec-15'><h2>[15] Archivos Analizados (Metadatos, Cabeceras PE, Anti-Timestomping Ponderado por Familias, Rutas Dinamicas y Desofuscacion .CMD)</h2><div class='alert-info'><strong>Explicacion Tecnica y Criterio Anti-Timestomping por Familias de Senales:</strong> Se presenta el analisis profundo de archivos sospechosos capturados por BunnyHunter. Para evitar falsos positivos habituales (archivos extraidos de ZIP o procedentes de FAT/USB donde concurren creacion posterior a modificacion, subsegundos en cero y fecha antigua), las senales se agrupan en familias: las senales de copia/extraccion (<code>FAM_COPY_EXTRACTION</code>) suman como maximo 1 punto en total. Solo se senala <code>[POSIBLE TIMESTOMPING]</code> si se detecta un indicador fuerte (<code>FAM_SYSTEM_CLONE</code> clonando kernel32.dll/cmd.exe, o <code>FAM_PE_TIMESTOMP</code> con compilacion PE posterior a modificacion NTFS) o al menos 2 familias de senales independientes.<br/><br/><strong>Nota Forense de Neutralidad:</strong> Los indicadores temporales constituyen anomalias heuristicas de investigacion y NO constituyen prueba concluyente por si solos.<br/><br/><strong>Limitacion Tecnica Documentada:</strong> En PowerShell 5.1 / Win32 API de usuario, la comparacion cruzada entre los atributos NTFS <code>`$STANDARD_INFORMATION</code> y <code>`$FILE_NAME</code> no es viable sin lectura directa del volumen en crudo (acceso a <code>`$MFT</code> mediante <code>FSCTL_GET_NTFS_FILE_RECORD</code> con privilegios directos de disco).</div><h3>15.1 Tabla Principal de Archivos Analizados y Verificacion Anti-Timestomping</h3>{0}<h3>15.2 Artefactos Cazados en Rutas Dinamicas, Exclusiones de Defender y Sin Firma Digital</h3>{1}<h3>15.3 Scripts y Lineas de Comandos Desofuscados (sin ejecutar nada)</h3><div class='alert-info'>ObfuscationScore mide cuanto se esconde el codigo; BehaviorScore, lo que hace una vez resuelto. Si ResolutionStatus indica <span class='badge-unverified'>NO VERIFICADO</span>, parte del codigo no se ha podido abrir y <strong>no debe darse por limpio</strong>.</div>{2}</section>`r`n",
            (ConvertTo-BHHtmlTable -Items $files -FullDataFile 'acquisition/16_AnalyzedFiles.csv' -Properties @('FileName','EvidenceRole','FullPath','ExistsOnDisk','SizeBytes','CreationTimeUtc','LastWriteTimeUtc','PeCompileTimeUtc','TimestampManipulated','TimestompDetail','DetectedRealType','Extension','SignatureStatus','SignerSubject','PeArchitecture','PeSubsystem','PeSectionNames','ShannonEntropy','PackingOrObfuscationHint')),
            (ConvertTo-BHHtmlTable -Items $dynFindings -Properties @('Category','ArtifactName','FullPath','Extension','SizeBytes','CreationTimeUtc','LastWriteTimeUtc','Sha256','SignatureStatus','AnalyticalNote') -EmptyMessage 'NO VERIFICADO: No se registraron artefactos adicionales en rutas dinamicas durante esta sesion.'),
            (ConvertTo-BHHtmlTable -Items $deobfScripts -Properties @('SourceIdentifier','IsObfuscated','ObfuscationScore','BehaviorScore','ResolutionStatus','UnresolvedIndicators','TechniquesDetected','RemoteAccessTokens','ExtractedUrls','ExtractedPaths','ExtractedDefenderTamper','DeobfuscatedText','FullTextFile') -FullDataFile 'acquisition/16_DeobfuscatedScripts.csv' -EmptyMessage 'No se encontraron scripts ni comandos con ofuscacion o comportamiento relevante en las fuentes analizadas.')
        )

        # SECCION 16: HASHES SHA-256
        $null = $html.AppendFormat("<section id='sec-16'><h2>[16] Inventario de Hashes SHA-256</h2>{0}</section>`r`n",
            (ConvertTo-BHHtmlTable -Items $files -FullDataFile 'acquisition/16_AnalyzedFiles.csv' -Properties @('FileName','EvidenceRole','ExistsOnDisk','SizeBytes','Sha256','SignatureStatus','CertificateThumbprint','FullPath'))
        )

        # SECCION 17: EVIDENCIAS PRESERVADAS
        $null = $html.AppendFormat("<section id='sec-17'><h2>[17] Evidencias Preservadas y Cadena de Custodia</h2><p><strong>Paquete ZIP:</strong> <code>{0}</code> | <strong>SHA-256 ZIP:</strong> <code>{1}</code> | <strong>SHA-256 Manifiesto:</strong> <code>{2}</code></p>{3}</section>`r`n",
            (ConvertTo-BHHtmlEncoded -Value $zipPathStr),
            (ConvertTo-BHHtmlEncoded -Value $zipSha256),
            (ConvertTo-BHHtmlEncoded -Value $manifestSha256),
            (ConvertTo-BHHtmlTable -Items $preservedItems -Properties @('ItemNumber','EvidenceRole','FileName','OriginalReportedPath','PreservedCopyPath','SizeBytes','OriginalSha256','PreservedCopySha256','HashMatchVerified','PreservationResult','ErrorOrObservation'))
        )

        # SECCION 18: EVIDENCIAS CIFRADAS O NO EVALUABLES
        $null = $html.AppendFormat("<section id='sec-18'><h2>[18] Evidencias Cifradas o No Evaluables</h2><div class='alert-warn'>Las evidencias cifradas (contenedores o capturas cifradas aportadas al caso) han sido registradas y preservadas bit a bit sin alterar el archivo original ni intentar romper su contrasena.</div>{0}</section>`r`n",
            (ConvertTo-BHHtmlTable -Items $encArtifacts -Properties @('ArtifactId','FileName','FullPath','SizeBytes','ContainerSha256','DetectedContainerType','ContentInspectable','EvaluationStatus','PasswordCrackingAttempt','OriginalFileModified','ForensicDeclaration'))
        )

        # SECCION 19: CORRELACIONES
        $null = $html.AppendFormat("<section id='sec-19'><h2>[19] Correlaciones Multi-Fuente (Temporal vs. Causalidad)</h2>{0}</section>`r`n",
            (ConvertTo-BHHtmlTable -Items $corrs -Properties @('CorrelationId','Domain','PrimaryEntity','SecondaryEntity','RelationshipNature','CausalityAssessment','ConfidenceLevel'))
        )

        # SECCION 20 y 21: CLASIFICACION DE LAS 63 CATEGORIAS Y PUNTUACIONES DE COMPATIBILIDAD
        $null = $html.AppendFormat("<section id='sec-20'><h2>[20] Clasificacion Determinista de las 63 Categorias de Malware y [21] Puntuaciones de Compatibilidad</h2><div class='alert-warn' id='sec-21'><strong>IMPORTANTE:</strong> Las puntuaciones entre 0 y 100 expresan exclusivamente el grado de compatibilidad determinista con los indicios observados y <strong>NO representan probabilidades estadisticas reales</strong>. Cuando los datos son insuficientes se indica expresamente &laquo;No evaluable&raquo;.</div><div class='alert-info'><strong>AVISO SOBRE MAPEO MITRE ATT&CK:</strong> El mapeo de tecnicas y tacticas MITRE ATT&CK incluido en este informe es puramente heuristico y orientativo, generado en modo offline sin conexion externa con attack.mitre.org. Estado: PENDIENTE DE VALIDAR CONTRA ATTACK.MITRE.ORG. Debe ser cotejado manualmente por el equipo de respuesta ante incidentes.</div>{0}</section>`r`n",
            (ConvertTo-BHHtmlTable -Items $class63 -Properties @('CategoryId','CategoryName','TechnicalFamily','MitreTechniqueId','MitreTechniqueName','MitreTactic','CompatibilityScore','CompatibilityLabel','ConfidenceLevel'))
        )

        # SECCION 22 y 23: EVIDENCIAS FAVORABLES, CONTRARIAS, AUSENTES Y NIVEL DE CONFIANZA
        $null = $html.AppendFormat("<section id='sec-22'><h2>[22] Evidencias Favorables, Contrarias y Ausentes y [23] Nivel de Confianza por Categoria</h2><div id='sec-23'></div>{0}</section>`r`n",
            (ConvertTo-BHHtmlTable -Items $class63 -Properties @('CategoryId','CategoryName','CompatibilityScore','ConfidenceLevel','IndependentSignalsCount','FavorableEvidence','ContraryEvidence','AbsentEvidence','Evaluability'))
        )

        # SECCION 24: MATRIZ DE ELEMENTOS NO VERIFICADOS Y LIMITACIONES (calculada a partir de la sesion)
        $unverifiedList = New-Object System.Collections.Generic.List[PSObject]
        foreach ($mp in @($missingPersRep | Select-Object -First 25)) {
            $unverifiedList.Add([PSCustomObject]@{
                ItemOrHypothesis  = ("Binario de persistencia ausente: {0} ({1})" -f $mp.CommandOrPath, $mp.EntryName)
                VerificationState = 'NO VERIFICADO (En ruta original)'
                WhyExplanation    = 'El archivo referenciado por el mecanismo de inicio no existe en la ruta indicada (movido, eliminado o ruta no resoluble). No puede analizarse su binario; correlacionar con eventos, exclusiones de Defender y artefactos sin firma.'
            })
        }
        foreach ($hy in @(Get-BHCaseProfileValue -Field 'Hypotheses')) {
            $unverifiedList.Add([PSCustomObject]@{ ItemOrHypothesis = ("[Perfil {0}] {1}" -f $Script:BHSession.CaseProfileName, $hy.Item); VerificationState = [string]$hy.State; WhyExplanation = [string]$hy.Why })
        }
        foreach ($os in @($openScripts | Select-Object -First 40)) {
            $unverifiedList.Add([PSCustomObject]@{
                ItemOrHypothesis  = ("Codigo no resuelto por completo: {0}" -f $os.SourceIdentifier)
                VerificationState = 'NO VERIFICADO'
                WhyExplanation    = ("{0}. No debe darse por limpio: analicelo en un entorno aislado." -f (@($os.UnresolvedIndicators) -join '; '))
            })
        }
        foreach ($ea in $encArtifacts) {
            $unverifiedList.Add([PSCustomObject]@{
                ItemOrHypothesis  = ("Contenido interno de evidencia cifrada: {0}" -f $ea.FileName)
                VerificationState = 'NO VERIFICADO (No Evaluable sin clave)'
                WhyExplanation    = 'El contenido esta cifrado; se preserva intacto con su SHA-256 sin intentar romper la contrasena.'
            })
        }
        if ($incompCoverage.Count -gt 0) {
            $unverifiedList.Add([PSCustomObject]@{
                ItemOrHypothesis  = ("Fuentes con cobertura incompleta ({0} registros)" -f $incompCoverage.Count)
                VerificationState = 'NO VERIFICADO'
                WhyExplanation    = 'Permisos insuficientes, rutas inaccesibles o errores de lectura (detalle en la seccion 5.1). Ejecutar como Administrador mejora la cobertura.'
            })
        }
        if (@($corrs | Where-Object { $_.Domain -eq 'Vector de Entrada e Hipotesis de Propagacion' -and [string]$_.ConfidenceLevel -notmatch '^N/A' }).Count -gt 0) {
            $unverifiedList.Add([PSCustomObject]@{
                ItemOrHypothesis  = 'Propagacion entre equipos (medio fisico compartido vs. movimiento lateral)'
                VerificationState = 'NO VERIFICADO'
                WhyExplanation    = 'Los indicios locales no demuestran propagacion automatica; requiere comparar hashes y seriales USB entre equipos.'
            })
        }
        if (@($aiIndicators).Count -gt 0) {
            $unverifiedList.Add([PSCustomObject]@{
                ItemOrHypothesis  = 'Uso de contenedor Docker o comunicacion con IA local/remota'
                VerificationState = 'NO VERIFICADO (Inspeccion Preventiva)'
                WhyExplanation    = 'Se detectaron componentes Docker/IA, pero mientras no se vincule un contenedor o payload al proceso sospechoso pueden ser software legitimo.'
            })
        }
        if (-not $Script:BHSession.IsAdmin -and -not $Script:BHSession.UseSyntheticData) {
            $unverifiedList.Add([PSCustomObject]@{
                ItemOrHypothesis  = 'Telemetria completa del sistema'
                VerificationState = 'NO CONCLUYENTE'
                WhyExplanation    = 'La sesion no se ejecuto como Administrador: propietarios de procesos del sistema, algunas claves HKLM, eventos de Seguridad y exclusiones de Defender pueden no ser visibles.'
            })
        }
        if ($unverifiedList.Count -eq 0) {
            $unverifiedList.Add([PSCustomObject]@{
                ItemOrHypothesis  = 'Sin elementos pendientes de verificacion registrados'
                VerificationState = 'N/A'
                WhyExplanation    = 'No se registraron binarios ausentes, evidencias cifradas ni fuentes inaccesibles en esta sesion.'
            })
        }
        $null = $html.AppendFormat(@"
<section id='sec-24'>
    <h2>[24] Matriz de Elementos &laquo;NO VERIFICADOS&raquo; y Limitaciones Forenses (con Explicacion del Porque)</h2>
    <div class='alert-warn'>
        <strong>Rigor Pericial (&laquo;NO VERIFICADO&raquo;):</strong> Cualquier dato, atributo o hipotesis que el script no pueda confirmar de forma concluyente con evidencia empirica local se etiqueta como <span class='badge-unverified'>NO VERIFICADO</span> explicando el motivo tecnico.
    </div>
    {0}
</section>
"@, (ConvertTo-BHHtmlTable -Items @($unverifiedList) -Properties @('ItemOrHypothesis','VerificationState','WhyExplanation')))

        # SECCION 25: CONCLUSIONES TECNICAS (calculadas a partir de la clasificacion y las senales reales)
        $conclusionItems = New-Object System.Collections.Generic.List[string]
        if ($class63.Count -eq 0) {
            $conclusionItems.Add('<span class="badge-unverified">NO VERIFICADO</span> <strong>Datos insuficientes:</strong> la clasificacion no se ha ejecutado en esta sesion.')
        }
        elseif ($rankedCats.Count -gt 0) {
            $topText = (@($rankedCats | Select-Object -First 5) | ForEach-Object {
                ("{0} ({1}/100, {2}, confianza {3}, senales independientes {4})" -f (ConvertTo-BHHtmlEncoded -Value $_.CategoryName), [int]$_.CompatibilityScore, (ConvertTo-BHHtmlEncoded -Value $_.CompatibilityLabel), (ConvertTo-BHHtmlEncoded -Value $_.ConfidenceLevel), $_.IndependentSignalsCount)
            }) -join '; '
            $conclusionItems.Add(("<strong>Hipotesis con mayor compatibilidad determinista:</strong> {0}." -f $topText))
        }
        else {
            $conclusionItems.Add('<strong>Sin hipotesis de malware compatibles:</strong> ninguna categoria obtiene puntuacion con las senales observadas en esta sesion. No equivale a demostrar que el equipo este limpio.')
        }
        if ($behavioralSigKeys.Count -gt 0) {
            $sigLines = ($behavioralSigKeys | ForEach-Object { "<code>" + (ConvertTo-BHHtmlEncoded -Value $_) + "</code>" }) -join ', '
            $conclusionItems.Add(("<strong>Senales que sustentan la evaluacion:</strong> {0}. Las citas exactas (rutas y SHA-256) figuran en la seccion 22." -f $sigLines))
        }
        if ($openScripts.Count -gt 0) {
            $conclusionItems.Add(("<strong>Codigo sin abrir:</strong> {0} script(s) o comando(s) no se han podido resolver por completo (seccion 24). Son el primer candidato para el analisis en laboratorio." -f $openScripts.Count))
        }
        if ($focusConnsRep.Count -gt 0) {
            $conclusionItems.Add(("<strong>Red:</strong> {0} conexion(es) foco requieren correlacion con capturas de trafico y el PID propietario antes de confirmar mando y control." -f $focusConnsRep.Count))
        }
        $conclusionItems.Add('<strong>Independencia de indicios:</strong> no se da por confirmado que todos los artefactos pertenezcan a una unica amenaza; las puntuaciones son compatibilidad heuristica, no probabilidad.')
        if ($incompCoverage.Count -gt 0 -or (-not $Script:BHSession.IsAdmin -and -not $Script:BHSession.UseSyntheticData)) {
            $conclusionItems.Add('<strong>Limitacion de cobertura:</strong> parte de la telemetria no fue accesible (ver secciones 5.1 y 24); un resultado bajo no descarta compromiso en esas fuentes.')
        }
        $null = $html.AppendFormat("<section id='sec-25'><h2>[25] Conclusiones Tecnicas</h2><ol>{0}</ol></section>`r`n", (($conclusionItems | ForEach-Object { "<li>$_</li>" }) -join ''))

        # SECCION 26: RECOMENDACIONES (condicionadas a los hallazgos)
        $recItems = New-Object System.Collections.Generic.List[string]
        $recItems.Add('<strong>Custodia Externa:</strong> extraer el paquete ZIP de evidencias, su manifiesto SHA-256 y este informe a un repositorio forense de solo lectura fuera del equipo, y verificar los hashes desde una estacion limpia.')
        $hasKernelOrAvTamper = ($observedSigs.ContainsKey('SIG_SUSPICIOUS_DRIVER') -or ($observedSigs.ContainsKey('SIG_DEFENDER_TAMPERING') -and $observedSigs['SIG_DEFENDER_TAMPERING'].IsStrong))
        if ($hasKernelOrAvTamper) {
            $recItems.Add('<strong>Evaluacion de Reinstalacion Limpia:</strong> hay indicios de driver no confiable y/o manipulacion de Microsoft Defender en rutas escribibles; tras preservar las evidencias, la opcion mas fiable es reinstalar Windows desde medios oficiales (no se puede prometer una eliminacion total en caliente).')
        }
        if ($focusConnsRep.Count -gt 0) {
            $recItems.Add(("<strong>Analisis de Red Offline:</strong> revisar en capturas de trafico los flujos de las {0} conexion(es) foco (puertos {1}) y aislar el equipo en VLAN/switch antes de cualquier contencion." -f $focusConnsRep.Count, (ConvertTo-BHHtmlEncoded -Value ($focusPortsRep -join ', '))))
        }
        if ($behavioralSigKeys.Count -gt 0) {
            $recItems.Add('<strong>Analisis en Laboratorio:</strong> estudiar las muestras preservadas (sin firma, empaquetadas o desofuscadas) en una VM/sandbox aislada.')
        }
        if ($observedSigs.ContainsKey('SIG_USB_TRACES')) {
            $recItems.Add('<strong>Higiene de Medios Extraibles:</strong> analizar desde una estacion limpia las unidades extraibles implicadas antes de conectarlas a otros equipos.')
        }
        if ($missingPersRep.Count -gt 0) {
            $recItems.Add(("<strong>Persistencia Huerfana:</strong> documentar y, tras preservar, retirar de forma reversible las {0} entradas de inicio que apuntan a binarios inexistentes." -f $missingPersRep.Count))
        }
        if ($behavioralSigKeys.Count -eq 0) {
            $recItems.Add('<strong>Sin Contencion Necesaria:</strong> no se observaron senales de comportamiento malicioso; no se recomiendan acciones de contencion ni remediacion. Mantener monitorizacion y, si persisten los sintomas, repetir la adquisicion como Administrador.')
        }
        $null = $html.AppendFormat("<section id='sec-26'><h2>[26] Recomendaciones de Respuesta y Recuperacion</h2><ol>{0}</ol></section>`r`n", (($recItems | ForEach-Object { "<li>$_</li>" }) -join ''))

        $auditSummary = @($auditEntries | Group-Object -Property Module, Status | Sort-Object Name | ForEach-Object { [PSCustomObject]@{ Modulo = $_.Group[0].Module; Estado = $_.Group[0].Status; Eventos = $_.Count } })
        $auditIssues = @($auditEntries | Where-Object { $_.Status -in @('Failed', 'Skipped', 'Cancelled', 'NO APLICADO') } | ForEach-Object {
            [PSCustomObject]@{ SequenceId = $_.SequenceId; TimestampUtc = $_.TimestampUtc; Module = $_.Module; Status = $_.Status; ActionRequested = $_.ActionRequested; Incidencia = (@($_.ErrorMessage, $_.SkippedOperation, $_.CancelOrDecisionReason) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }) -join ' | ' }
        })

        # SECCION 27: AUDITORIA COMPLETA DE OPERACIONES
        $null = $html.AppendFormat(@"
<section id='sec-27'>
    <h2>[27] Auditoria Completa de Operaciones de BunnyHunter</h2>
    <div class='alert-info'>
        <strong>Trazabilidad Completa:</strong> Se detallan todas las operaciones realizadas por el programa, diferenciando entre acciones <code>Proposed</code> (propuestas), <code>Authorized</code> (autorizadas), <code>Started</code> (iniciadas), <code>Completed</code> (completadas), <code>Failed</code> (fallidas), <code>Skipped</code> (omitidas) y <code>Cancelled</code> (canceladas). No se ocultan errores ni se almacenan secretos o contrasenas.
    </div>
    <h3>27.1 Propuestas y Decisiones de Contencion / Remediacion</h3>
    {0}
    <h3>27.2 Resumen de la Bitacora ({1} eventos)</h3>
    <p>Bitacora integra: <a href='../audit/audit_log.txt'>audit/audit_log.txt</a> (tambien en CSV y JSONL).</p>
    {2}
    <h3>27.3 Errores, Fallos y Operaciones Omitidas</h3>
    {3}
</section>
"@,
            (ConvertTo-BHHtmlTable -Items $respProposals -Properties @('ProposalId','Phase','TargetArtifact','ProblemDetected','JustificationEvidence','ProposedChange','Risks','WindowsImpact','SafeAlternative','AuthorizationState','AnalystDecisionReason','ExecutionStatus') -EmptyMessage 'No se han ejecutado ni autorizado acciones de contencion o remediacion en esta sesion (Modo de Investigacion de Solo Lectura activo).'),
            $auditEntries.Count,
            (ConvertTo-BHHtmlTable -Items $auditSummary -Properties @('Modulo','Estado','Eventos')),
            (ConvertTo-BHHtmlTable -Items $auditIssues -FullDataFile 'audit/audit_log.csv' -Properties @('SequenceId','TimestampUtc','Module','Status','ActionRequested','Incidencia') -EmptyMessage 'Sin errores, fallos ni operaciones omitidas.')
        )

        # SECCIONES 28 y 29: OBSERVACIONES DEL TECNICO Y ANEXOS
        $null = $html.Append($techHtml)

        $null = $html.AppendLine("</div></body></html>")

        # Si existia un informe previo bloqueado en Solo Lectura (+R), desbloquear temporalmente con verificacion para escribir el nuevo
        if (Microsoft.PowerShell.Management\Test-Path -LiteralPath $OutputHtmlPath -PathType Leaf) {
            $null = Set-BHVerifiedFileAttribute -FilePath $OutputHtmlPath -ResetToNormal -ModuleName 'report'
        }

        # El informe se mantiene en ASCII puro, pero los caracteres no ASCII de los datos (rutas con acentos,
        # n con tilde, otros alfabetos) se convierten en entidades numericas HTML en vez de perderse como '?'.
        $htmlText = $html.ToString()
        $asciiText = [regex]::Replace($htmlText, '[\uD800-\uDBFF][\uDC00-\uDFFF]|[^\x00-\x7F]', [System.Text.RegularExpressions.MatchEvaluator] {
            param($m)
            if ($m.Value.Length -eq 2) { return ('&#{0};' -f [char]::ConvertToUtf32($m.Value[0], $m.Value[1])) }
            $code = [int]$m.Value[0]
            if ($code -ge 0xD800 -and $code -le 0xDFFF) { return '&#65533;' }
            return ('&#{0};' -f $code)
        })
        $rawHtmlBytes = [System.Text.Encoding]::ASCII.GetBytes($asciiText)
        try {
            [System.IO.File]::WriteAllBytes($OutputHtmlPath, $rawHtmlBytes)
        }
        catch {
            Invoke-BHThrowError -Code 'BH-1901' -Context $OutputHtmlPath -ErrorObject $_ -AuditOption '9' -AuditModule 'report' -AuditFunction 'New-BHHtmlReport' -AuditAction ("Escribir informe HTML en '{0}'" -f $OutputHtmlPath) -TargetArtifact $OutputHtmlPath
        }

        # Aplicar barrera Solo Lectura (+R) verificada, generar contenedor cifrado BHV2 (.html.aes)
        # y comprobar consistencia de escritura en disco (Script vs Get-FileHash local)
        $lockVerify = Lock-BHFileAndVerifyWindowsHash `
            -FilePath $OutputHtmlPath `
            -ExpectedRawBytes $rawHtmlBytes `
            -SecurePassword $SecurePassword

        $Script:BHSession.LastHtmlReportPath = $OutputHtmlPath

        Write-Host ""
        Write-Host "==============================================================================" -ForegroundColor Cyan
        Write-Host " REGISTRO DE INTEGRIDAD Y CONTENEDOR CIFRADO BHV2 DEL INFORME HTML" -ForegroundColor Cyan
        Write-Host "==============================================================================" -ForegroundColor Cyan
        Write-Host ("[+] Informe HTML (+R Barrera Uso) : {0} (Verificado={1})" -f $OutputHtmlPath, $lockVerify.ReadOnlyLocked) -ForegroundColor $(if ($lockVerify.ReadOnlyLocked) { 'Green' } else { 'Yellow' })
        Write-Host ("[+] Contenedor Cifrado BHV2 (+R)  : {0}" -f $lockVerify.EncryptedVaultPath) -ForegroundColor $(if ([string]::IsNullOrWhiteSpace($lockVerify.EncryptedVaultPath)) { 'Yellow' } else { 'Green' })
        Write-Host ("[+] Archivo Testigo de Hash (+R)  : {0}" -f $lockVerify.WitnessFilePath) -ForegroundColor Green
        Write-Host ("------------------------------------------------------------------------------") -ForegroundColor DarkGray
        Write-Host ("[+] SHA-256 en RAM (Origen)       : {0}" -f $lockVerify.ExpectedRamSha256) -ForegroundColor White
        Write-Host ("[+] SHA-256 Calculado por Script  : {0}" -f $lockVerify.ScriptDiskSha256) -ForegroundColor Cyan
        Write-Host ("[+] SHA-256 Get-FileHash Local    : {0}" -f $lockVerify.WindowsNativeSha256) -ForegroundColor Cyan
        Write-Host ("[+] Consistencia Escritura Local  : {0} (Misma maquina; valide desde estacion externa)" -f $lockVerify.HashesMatch) -ForegroundColor $(if ($lockVerify.HashesMatch) { 'Green' } else { 'Red' })
        Write-Host ("[+] SHA-256 Contenedor BHV2       : {0}" -f $lockVerify.EncryptedVaultSha256) -ForegroundColor Yellow
        Write-Host ("------------------------------------------------------------------------------") -ForegroundColor DarkGray
        Write-Host ("    Nota: El atributo +R es una barrera operativa (cualquier admin hace attrib -r).") -ForegroundColor Gray
        Write-Host ("    Comando para comprobar el hash desde otro equipo:") -ForegroundColor Gray
        Write-Host ("    certutil -hashfile ""{0}"" SHA256" -f $OutputHtmlPath) -ForegroundColor White
        Write-Host "==============================================================================" -ForegroundColor Cyan

        $finalRepStatus = if ($lockVerify.HashesMatch -and $lockVerify.ReadOnlyLocked) { 'Completed' } else { 'NO APLICADO' }
        Write-BHAuditEntry `
            -OptionSelected '9' `
            -Module 'report' `
            -Function 'New-BHHtmlReport' `
            -ActionRequested 'Finalizar escritura, barrera +R verificada, cifrado BHV2 (AES-256+HMAC) y comprobacion SHA-256' `
            -Status $finalRepStatus `
            -Result ("Ruta={0} | ScriptSHA256={1} | WinSHA256={2} | Match={3} | ReadOnlyVerified={4} | VaultBHV2={5}" -f $OutputHtmlPath, $lockVerify.ScriptDiskSha256, $lockVerify.WindowsNativeSha256, $lockVerify.HashesMatch, $lockVerify.ReadOnlyLocked, $lockVerify.EncryptedVaultPath) `
            -TargetArtifact $OutputHtmlPath

        return [PSCustomObject]@{
            ReportPath              = $OutputHtmlPath
            ReportSha256            = $lockVerify.ScriptDiskSha256
            WindowsNativeSha256     = $lockVerify.WindowsNativeSha256
            HashesMatch             = $lockVerify.HashesMatch
            ReadOnlyLocked          = $lockVerify.ReadOnlyLocked
            CountermeasureTriggered = $lockVerify.CountermeasureTriggered
            EncryptedVaultPath      = $lockVerify.EncryptedVaultPath
            EncryptedVaultSha256    = $lockVerify.EncryptedVaultSha256
            WitnessFilePath         = $lockVerify.WitnessFilePath
            GeneratedUtc            = $generatedAtUtc
        }
    }
    catch {
        $errInfo = Write-BHError `
            -Code 'BH-1901' `
            -AutoResolveCode `
            -Context $OutputHtmlPath `
            -ErrorObject $_ `
            -SilentConsole `
            -AuditOption '9' `
            -AuditModule 'report' `
            -AuditFunction 'New-BHHtmlReport' `
            -AuditAction 'Generar informe HTML autonomo' `
            -AuditStatus 'Failed' `
            -TargetArtifact $OutputHtmlPath
        throw ("{0} Que hacer: {1} (Ver {2})" -f $errInfo.DisplayLine, $errInfo.Action, $errInfo.DocAnchor)
    }
}
