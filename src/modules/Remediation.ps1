#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'remediation' de BunnyHunter (DFIR Toolkit) - Remediacion autorizada y plan de recuperacion.
.DESCRIPTION
    Disena y presenta procedimientos controlados de remediacion respaldados por evidencias de la sesion,
    aplicando el flujo de 12 pasos. Politica del manual tecnico: "desactivacion sin borrado"
    (renombrado cautelar a .disabled en su misma carpeta, retirada reversible de valores de Registro
    y exclusiones, sin borrar ni sobrescribir evidencias) y generacion del script de reversion
    Revert-BHContainment.ps1 tras cada intervencion.
    Evalua explicitamente si, ante manipulacion profunda de Windows, controladores sospechosos (.sys)
    o alteracion de Microsoft Defender, la opcion mas fiable es preservar las evidencias y realizar una
    reinstalacion limpia desde medios confiables, sin prometer nunca una eliminacion total en caliente.
#>

$Script:BHUserWritablePathRegex = '(?i)\\AppData\\|\\Temp\\|\\Downloads\\|\\Desktop\\|\\Users\\Public\\|\\ProgramData\\(?!Microsoft\\)|^[A-Z]:\\Users\\[^\\]+\\?$'

function Get-BHRemediationProposals {
    [CmdletBinding()]
    param()

    $proposals = New-Object System.Collections.Generic.List[PSObject]

    # REM-001: Entradas Run/RunOnce huerfanas (binario inexistente en la ruta indicada)
    $orphanRuns = @($Script:BHSession.PersistenceItems | Where-Object {
        $null -ne $_ -and $_.Mechanism -eq 'Registry_Run_RunOnce' -and
        $_.PSObject.Properties.Match('TargetFileExists').Count -gt 0 -and $_.TargetFileExists -eq $false
    })
    if ($orphanRuns.Count -gt 0) {
        $orphanText = ($orphanRuns | ForEach-Object { "{0}\{1} -> {2}" -f $_.Location, $_.EntryName, $_.CommandOrPath }) -join ' | '
        $proposals.Add([PSCustomObject]@{
            ProposalId            = 'REM-001'
            Phase                 = 'Remediation'
            TargetArtifact        = $orphanText
            ProblemDetected       = ("{0} entrada(s) de inicio Run/RunOnce apuntan a binarios que no existen en la ruta indicada." -f $orphanRuns.Count)
            JustificationEvidence = 'Persistencia registrada con TargetFileExists=False (ver seccion 11 y correlaciones de persistencia huerfana).'
            ProposedChange        = 'Guardar el valor original de cada entrada para su reversion y retirar unicamente esos valores del Registro.'
            Risks                 = 'Bajo: el binario de destino no existe; si la entrada era legitima (ruta no resuelta), el script de reversion la recrea.'
            WindowsImpact         = 'Ningun impacto sobre el inicio de sesion de Windows.'
            SafeAlternative       = 'Desmarcar temporalmente las entradas con Sysinternals Autoruns tras exportar el estado.'
            AuthorizationState    = 'Proposed'
            AnalystDecisionReason = 'Pendiente de decision'
            ExecutionStatus       = 'NotExecuted'
        })
    }

    # REM-002: Exclusiones de Defender sospechosas (rutas escribibles por el usuario o creadas por scripts analizados).
    # Las exclusiones en rutas de sistema o sin relacion con la sesion se consideran posiblemente legitimas y NO se proponen.
    $suspExcl = @(Get-BHSuspiciousDefenderExclusions)
    if ($suspExcl.Count -gt 0) {
        $exclText = ($suspExcl | ForEach-Object { "{0}={1}" -f $_.ExclusionType, $_.ExclusionValue }) -join ' | '
        $proposals.Add([PSCustomObject]@{
            ProposalId            = 'REM-002'
            Phase                 = 'Remediation'
            TargetArtifact        = ("Exclusiones de Microsoft Defender sospechosas: {0}" -f $exclText)
            ProblemDetected       = 'Exclusiones de Defender en rutas escribibles por el usuario o creadas por scripts ofuscados analizados, que impiden el escaneo de las rutas de interes.'
            JustificationEvidence = 'Get-MpPreference / Registro de exclusiones y directivas extraidas por la desofuscacion estatica.'
            ProposedChange        = 'Retirar exclusivamente las exclusiones listadas (Remove-MpPreference) sin desactivar Defender. Las exclusiones en rutas de sistema no se tocan.'
            Risks                 = 'Al retirar la exclusion, Defender puede poner en cuarentena artefactos de esas carpetas: ejecutar SOLO DESPUES de la preservacion forense (Opcion [7]).'
            WindowsImpact         = 'Positivo para la seguridad de Windows; no afecta negativamente al sistema operativo.'
            SafeAlternative       = 'Revisar y retirar las exclusiones desde la consola de directivas tras asegurar el paquete ZIP.'
            AuthorizationState    = 'Proposed'
            AnalystDecisionReason = 'Pendiente de decision'
            ExecutionStatus       = 'NotExecuted'
        })
    }

    # REM-003: DLLs sin firma valida en rutas escribibles y banderas AppCompat (HKCU) forzadas sobre binarios en rutas de usuario
    $suspDlls = @(Get-BHRemediationDllTargets)
    $userAppCompat = @($Script:BHSession.RegistryFindings | Where-Object { $_.Category -eq 'AppCompatLayers_HKCU' -and [string]$_.ValueName -match $Script:BHUserWritablePathRegex })
    if ($suspDlls.Count -gt 0 -or $userAppCompat.Count -gt 0) {
        $dllText = if ($suspDlls.Count -gt 0) { ($suspDlls | ForEach-Object { $_.FullPath }) -join '; ' } else { 'Ninguna' }
        $proposals.Add([PSCustomObject]@{
            ProposalId            = 'REM-003'
            Phase                 = 'Remediation'
            TargetArtifact        = ("DLLs: {0} | Valores AppCompat sobre binarios de usuario (HKCU): {1}" -f $dllText, $userAppCompat.Count)
            ProblemDetected       = ("{0} DLL(s) sin firma valida en rutas escribibles o del vector de descarga y {1} bandera(s) AppCompat forzadas sobre binarios en rutas de usuario." -f $suspDlls.Count, $userAppCompat.Count)
            JustificationEvidence = 'Analisis estatico de archivos (firma, ruta, entropia) y hallazgos de Registro AppCompatFlags\Layers.'
            ProposedChange        = 'Desactivar cada DLL renombrandola a .disabled en su misma carpeta (sin borrarla ni moverla) y retirar las banderas AppCompat sobre binarios en rutas de usuario guardando su valor para la reversion.'
            Risks                 = 'Si alguna DLL pertenece a software legitimo sin firmar, dicho software dejara de cargarla hasta revertir.'
            WindowsImpact         = 'Ningun impacto en componentes del sistema operativo.'
            SafeAlternative       = 'Desinstalar el software asociado y reinstalarlo desde su origen oficial tras verificar el hash del instalador.'
            AuthorizationState    = 'Proposed'
            AnalystDecisionReason = 'Pendiente de decision'
            ExecutionStatus       = 'NotExecuted'
        })
    }

    # REM-004: Artefactos en carpetas de navegador camufladas y scripts ofuscados presentes en disco
    $dynTargets = @(Get-BHRemediationCamouflageTargets)
    if ($dynTargets.Count -gt 0) {
        $targetSummary = ($dynTargets | ForEach-Object { $_ }) -join '; '
        $proposals.Add([PSCustomObject]@{
            ProposalId            = 'REM-004'
            Phase                 = 'Remediation'
            TargetArtifact        = ("Artefactos camuflados / scripts ofuscados ({0}): {1}" -f $dynTargets.Count, $targetSummary)
            ProblemDetected       = 'Binarios en carpetas de navegador dentro de AppData\Roaming y/o scripts con ofuscacion detectada por el analizador estatico.'
            JustificationEvidence = 'Correlaciones de camuflaje en carpeta de navegador y desofuscacion estatica de scripts (seccion 15).'
            ProposedChange        = 'Desactivar cada artefacto renombrandolo a .disabled en su misma carpeta tras su preservacion forense (sin borrar ni mover evidencias).'
            Risks                 = 'Bajo: los navegadores legitimos residen en Program Files y AppData\Local; los scripts listados presentan ofuscacion.'
            WindowsImpact         = 'Nulo sobre el sistema operativo o sobre la instalacion legitima de los navegadores.'
            SafeAlternative       = 'Preservar evidencias en ZIP (Opcion [7]) y realizar reinstalacion limpia del sistema.'
            AuthorizationState    = 'Proposed'
            AnalystDecisionReason = 'Pendiente de decision'
            ExecutionStatus       = 'NotExecuted'
        })
    }

    return @($proposals)
}

function Get-BHSuspiciousDefenderExclusions {
    [CmdletBinding()]
    param()

    $scriptDirectives = (@($Script:BHSession.DeobfuscatedScripts | Where-Object { $null -ne $_ -and $_.PSObject.Properties.Match('ExtractedDefenderTamper').Count -gt 0 } | ForEach-Object { @($_.ExtractedDefenderTamper) }) -join "`n")
    $result = New-Object System.Collections.Generic.List[PSObject]
    foreach ($ex in @($Script:BHSession.DefenderExclusions)) {
        if ($null -eq $ex -or [string]::IsNullOrWhiteSpace([string]$ex.ExclusionValue)) { continue }
        # Las que solo estan en el Registro no se quitan con Remove-MpPreference: se daria por hecho un cambio que no ocurre
        if ($ex.PSObject.Properties.Match('Source').Count -gt 0 -and [string]$ex.Source -like 'Registro: *') { continue }
        $val = [string]$ex.ExclusionValue
        $inScripts = (-not [string]::IsNullOrWhiteSpace($scriptDirectives)) -and ($scriptDirectives.IndexOf($val, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
        $inWritable = ($ex.ExclusionType -eq 'ExclusionPath' -or $ex.ExclusionType -eq 'ExclusionProcess') -and ($val -match $Script:BHUserWritablePathRegex)
        if ($inScripts -or $inWritable) {
            $result.Add($ex)
        }
    }
    return @($result)
}

function Get-BHRemediationDllTargets {
    [CmdletBinding()]
    param()

    return @($Script:BHSession.AnalyzedFiles | Where-Object {
        $null -ne $_ -and $_.PSObject.Properties.Match('Extension').Count -gt 0 -and $_.Extension -ieq '.dll' -and
        $_.SignatureStatus -ne 'Valid' -and $_.ExistsOnDisk -and
        ($_.FullPath -match $Script:BHUserWritablePathRegex)
    })
}

function Get-BHRemediationCamouflageTargets {
    [CmdletBinding()]
    param()

    $paths = New-Object System.Collections.Generic.List[string]
    foreach ($f in @($Script:BHSession.AnalyzedFiles)) {
        if ($null -eq $f -or -not $f.ExistsOnDisk) { continue }
        $isBrowserMasq = (Test-BHBrowserMasqueradePath -Path ([string]$f.FullPath))
        if ($isBrowserMasq -and $f.SignatureStatus -ne 'Valid' -and -not $paths.Contains([string]$f.FullPath)) {
            $paths.Add([string]$f.FullPath)
        }
    }
    foreach ($ds in @($Script:BHSession.DeobfuscatedScripts)) {
        if ($null -eq $ds -or -not $ds.IsObfuscated) { continue }
        $src = [string]$ds.SourceIdentifier
        if ($src -match '^[A-Za-z]:\\' -and -not $paths.Contains($src)) {
            $paths.Add($src)
        }
    }
    return @($paths)
}

function Disable-BHFileByRename {
    <#
    .SYNOPSIS
        Desactiva un archivo renombrandolo a <nombre>.disabled en su MISMA carpeta (politica "desactivacion sin borrado").
        Nunca sobrescribe: si ya existe el destino se usa <nombre>.disabled.N. Registra el cambio para la reversion.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath
    )

    if (-not $PSCmdlet.ShouldProcess($FilePath, 'Desactivar archivo renombrandolo a .disabled')) {
        return [PSCustomObject]@{ Target = $FilePath; Verified = $true; Status = 'WhatIf'; ErrorMessage = '' }
    }
    if (-not (Microsoft.PowerShell.Management\Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return [PSCustomObject]@{ Target = $FilePath; Verified = $false; Status = 'NO APLICADO'; ErrorMessage = 'Archivo no encontrado en disco' }
    }

    $hashBefore = Get-BHFileSha256 -FilePath $FilePath -ModuleName 'remediation'
    $dest = ("{0}.disabled" -f $FilePath)
    $suffix = 1
    while (Microsoft.PowerShell.Management\Test-Path -LiteralPath $dest) {
        $dest = ("{0}.disabled.{1}" -f $FilePath, $suffix)
        $suffix++
    }
    try {
        Microsoft.PowerShell.Management\Move-Item -LiteralPath $FilePath -Destination $dest -Force -ErrorAction Stop
        $ok = (-not (Microsoft.PowerShell.Management\Test-Path -LiteralPath $FilePath -PathType Leaf)) -and (Microsoft.PowerShell.Management\Test-Path -LiteralPath $dest -PathType Leaf)
        if ($ok) {
            $Script:BHSession.DisabledBinaries += [PSCustomObject]@{
                OriginalPath = $FilePath
                DisabledPath = $dest
                Sha256       = $hashBefore.Sha256
                DisabledUtc  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            }
        }
        else {
            $null = Write-BHError -Code 'BH-1909' -Context ("Verificacion de renombrado fallida para '{0}'" -f $FilePath)
        }
        Write-BHAuditEntry -Module 'remediation' -Function 'Disable-BHFileByRename' -ActionRequested ("Desactivar '{0}' renombrando a '{1}'" -f $FilePath, $dest) -Status $(if ($ok) { 'Completed' } else { 'NO APLICADO' }) -Result ("SHA256={0} | Verified={1}" -f $hashBefore.Sha256, $ok) -TargetArtifact $FilePath
        return [PSCustomObject]@{ Target = $FilePath; Verified = [bool]$ok; Status = $(if ($ok) { 'Completed' } else { 'NO APLICADO' }); ErrorMessage = $(if ($ok) { '' } else { 'Verificacion de renombrado fallida' }) }
    }
    catch {
        $errRen = Write-BHError -Code 'BH-1909' -AutoResolveCode -Domain 'Response' -Context $FilePath -ErrorObject $_ -AuditModule 'remediation' -AuditFunction 'Disable-BHFileByRename' -AuditAction ("Desactivar '{0}'" -f $FilePath) -AuditStatus 'NO APLICADO' -TargetArtifact $FilePath
        return [PSCustomObject]@{ Target = $FilePath; Verified = $false; Status = 'NO APLICADO'; ErrorMessage = $errRen.DisplayLine }
    }
}

function Remove-BHRegistryValueWithBackup {
    <#
    .SYNOPSIS
        Retira un valor de Registro guardando nombre, datos y tipo para que Revert-BHContainment.ps1 pueda recrearlo.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string]$KeyPath,

        [Parameter(Mandatory = $true)]
        [string]$ValueName
    )

    if (-not $PSCmdlet.ShouldProcess(("{0}\{1}" -f $KeyPath, $ValueName), 'Retirar valor de Registro con copia de seguridad')) {
        return [PSCustomObject]@{ Target = $ValueName; Verified = $true; Status = 'WhatIf'; ErrorMessage = '' }
    }
    try {
        $keyItem = Microsoft.PowerShell.Management\Get-Item -LiteralPath $KeyPath -ErrorAction Stop
        if (@($keyItem.GetValueNames()) -notcontains $ValueName) {
            return [PSCustomObject]@{ Target = ("{0}\{1}" -f $KeyPath, $ValueName); Verified = $false; Status = 'NO APLICADO'; ErrorMessage = 'El valor no existe' }
        }
        $kind = [string]$keyItem.GetValueKind($ValueName)
        $data = $keyItem.GetValue($ValueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $dataStr = if ($data -is [array]) { ($data -join "`n") } else { [string]$data }

        Microsoft.PowerShell.Management\Remove-ItemProperty -LiteralPath $KeyPath -Name $ValueName -ErrorAction Stop
        $after = Microsoft.PowerShell.Management\Get-Item -LiteralPath $KeyPath -ErrorAction Stop
        $ok = (@($after.GetValueNames()) -notcontains $ValueName)
        if ($ok) {
            $Script:BHSession.RemovedRegistryValues += [PSCustomObject]@{
                KeyPath   = $KeyPath
                ValueName = $ValueName
                ValueData = $dataStr
                ValueKind = $kind
            }
        }
        Write-BHAuditEntry -Module 'remediation' -Function 'Remove-BHRegistryValueWithBackup' -ActionRequested ("Retirar valor '{0}' de '{1}' (copia para reversion)" -f $ValueName, $KeyPath) -Status $(if ($ok) { 'Completed' } else { 'NO APLICADO' }) -Result ("Tipo={0} | Datos={1}" -f $kind, $dataStr) -TargetArtifact $KeyPath
        return [PSCustomObject]@{ Target = ("{0}\{1}" -f $KeyPath, $ValueName); Verified = [bool]$ok; Status = $(if ($ok) { 'Completed' } else { 'NO APLICADO' }); ErrorMessage = $(if ($ok) { '' } else { 'El valor sigue presente' }) }
    }
    catch {
        $errReg = Write-BHError -Code 'BH-1910' -AutoResolveCode -Domain 'Registry' -Context ("{0}\{1}" -f $KeyPath, $ValueName) -ErrorObject $_ -AuditModule 'remediation' -AuditFunction 'Remove-BHRegistryValueWithBackup' -AuditAction ("Retirar valor '{0}' de '{1}'" -f $ValueName, $KeyPath) -AuditStatus 'NO APLICADO' -TargetArtifact $KeyPath
        return [PSCustomObject]@{ Target = ("{0}\{1}" -f $KeyPath, $ValueName); Verified = $false; Status = 'NO APLICADO'; ErrorMessage = $errReg.DisplayLine }
    }
}

function Show-BHCleanReinstallAssessment {
    [CmdletBinding()]
    param()

    # Evaluacion calculada a partir de las senales observadas en la sesion
    $signals = @{}
    if (Get-Command -Name 'Get-BHObservedSignals' -ErrorAction SilentlyContinue) {
        try { $signals = Get-BHObservedSignals } catch { $signals = @{} }
    }
    $deepIndicators = New-Object System.Collections.Generic.List[string]
    if ($signals.ContainsKey('SIG_SUSPICIOUS_DRIVER')) {
        $deepIndicators.Add(("Controlador(es) en modo kernel sin firma valida o fuera de System32\drivers: {0}" -f $signals['SIG_SUSPICIOUS_DRIVER'].EvidenceText))
    }
    if ($signals.ContainsKey('SIG_DEFENDER_TAMPERING')) {
        $deepIndicators.Add(("Alteracion de Microsoft Defender: {0}" -f $signals['SIG_DEFENDER_TAMPERING'].EvidenceText))
    }
    $orphans = @($Script:BHSession.PersistenceItems | Where-Object { $null -ne $_ -and $_.PSObject.Properties.Match('TargetFileExists').Count -gt 0 -and $_.TargetFileExists -eq $false })
    if ($orphans.Count -gt 0) {
        $deepIndicators.Add(("{0} entrada(s) de persistencia con binario ausente (posible borrado o movimiento posterior a la ejecucion)." -f $orphans.Count))
    }

    Write-Host ""
    Write-Host "==============================================================================" -ForegroundColor Red
    Write-Host " EVALUACION DE COMPROMISO PROFUNDO Y RECUPERACION CONFIABLE" -ForegroundColor Red
    Write-Host "==============================================================================" -ForegroundColor Red
    if ($deepIndicators.Count -gt 0) {
        Write-Host " [!] ADVERTENCIA PERICIAL - Indicios observados en esta sesion:" -ForegroundColor Yellow
        $n = 1
        foreach ($di in $deepIndicators) {
            Write-Host ("     {0}. {1}" -f $n, $di) -ForegroundColor White
            $n++
        }
    }
    else {
        Write-Host " [i] No se observaron indicios de compromiso profundo (driver no confiable, manipulacion" -ForegroundColor Green
        Write-Host "     de Defender ni persistencia huerfana) en las fuentes adquiridas de esta sesion." -ForegroundColor Green
    }
    Write-Host " [!] NO SE PUEDE PROMETER UNA ELIMINACION TOTAL DEL MALWARE EN CALIENTE." -ForegroundColor Yellow
    Write-Host " RECOMENDACION: preservar y exportar las evidencias (Opciones [7] y [14]) antes de cualquier" -ForegroundColor White
    Write-Host " cambio. Ante compromiso en modo kernel o de Defender, la opcion mas fiable es la" -ForegroundColor White
    Write-Host " REINSTALACION LIMPIA DE WINDOWS desde medios oficiales confiables." -ForegroundColor White
    Write-Host "==============================================================================" -ForegroundColor Red
}

function Invoke-BHAuthorizedRemediation {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $false)]
        [switch]$PlanOnly
    )

    if (-not $PSCmdlet.ShouldProcess("RemediationActions", "Ejecutar plan de remediacion controlada")) {
        return @()
    }

    # Politica del manual: en modo real la remediacion exige sesion iniciada con -AllowResponseActions
    if (-not $PlanOnly -and -not $Script:BHSession.UseSyntheticData -and -not $Script:BHSession.AllowResponseActions) {
        $null = Write-BHError -Code 'BH-1203' -Context 'Opcion [12] Remediacion autorizada' -AuditOption '12' -AuditModule 'remediation' -AuditFunction 'Invoke-BHAuthorizedRemediation' -AuditAction 'Remediacion autorizada' -AuditStatus 'Skipped'
        return @()
    }

    Write-BHSectionHeader -Title 'OPCION [12] - REMEDIACION AUTORIZADA Y PLAN DE RECUPERACION' -Subtitle 'Desactivacion sin borrado (.disabled) y reversible. No elimina evidencias ni promete desinfeccion total.'

    Write-BHAuditEntry `
        -OptionSelected '12' `
        -Module 'remediation' `
        -Function 'Invoke-BHAuthorizedRemediation' `
        -ActionRequested 'Presentar plan de remediacion controlada y evaluacion de reinstalacion limpia' `
        -Status 'Started'

    try {
        if (-not $PlanOnly -and -not $Script:BHSession.UseSyntheticData -and -not (Test-BHIsAdmin)) {
            $null = Write-BHError -Code 'BH-1008' -Context 'Remediacion [12] en modo real requiere privilegios de Administrador'
        }

        $proposals = @(Get-BHRemediationProposals)
        if ($proposals.Count -eq 0) {
            $null = Write-BHError `
                -Code 'BH-1915' `
                -Context 'No hay propuestas de remediacion respaldadas por evidencias en la sesion' `
                -AuditOption '12' `
                -AuditModule 'remediation' `
                -AuditFunction 'Invoke-BHAuthorizedRemediation' `
                -AuditAction 'Evaluar propuestas de remediacion' `
                -AuditStatus 'Skipped'
            return @()
        }

        Show-BHCleanReinstallAssessment

        if ($null -eq $Script:BHSession.LastPreservationPack) {
            $null = Write-BHError -Code 'BH-1915' -Context 'No se ha ejecutado la preservacion forense [7] antes de remediar'
        }

        foreach ($prop in $proposals) {
            $existing = @($Script:BHSession.ResponseProposals | Where-Object { $_.ProposalId -eq $prop.ProposalId })
            if ($existing.Count -eq 0) {
                $Script:BHSession.ResponseProposals += $prop
            }

            if ($PlanOnly) {
                Write-Host ("[PLAN] {0}: {1}" -f $prop.ProposalId, $prop.ProposedChange) -ForegroundColor Cyan
                continue
            }

            $authorized = Request-BHControlledActionAuthorization -Proposal $prop
            if (-not $authorized) { continue }

            Write-BHAuditEntry `
                -OptionSelected '12' `
                -Module 'remediation' `
                -Function 'Invoke-BHAuthorizedRemediation' `
                -ActionRequested ("Ejecutar remediacion autorizada {0}" -f $prop.ProposalId) `
                -Status 'Started' `
                -TargetArtifact $prop.TargetArtifact

            if ($Script:BHSession.UseSyntheticData) {
                $prop.ExecutionStatus = 'SimulatedSuccess_SyntheticMode'
                Write-Host ("[+] [MODO SINTETICO] Remediacion {0} simulada correctamente sin alterar el sistema." -f $prop.ProposalId) -ForegroundColor Green
                $Script:BHSession.ResponseActions += $prop
                Write-BHAuditEntry `
                    -OptionSelected '12' `
                    -Module 'remediation' `
                    -Function 'Invoke-BHAuthorizedRemediation' `
                    -ActionRequested ("Completar y verificar remediacion {0}" -f $prop.ProposalId) `
                    -Status 'Completed' `
                    -Result ("Estado final: {0}" -f $prop.ExecutionStatus) `
                    -TargetArtifact $prop.TargetArtifact
                continue
            }

            $stepResults = New-Object System.Collections.Generic.List[PSObject]
            try {
                switch ($prop.ProposalId) {
                    'REM-001' {
                        foreach ($orph in @($Script:BHSession.PersistenceItems | Where-Object { $null -ne $_ -and $_.Mechanism -eq 'Registry_Run_RunOnce' -and $_.PSObject.Properties.Match('TargetFileExists').Count -gt 0 -and $_.TargetFileExists -eq $false })) {
                            $stepResults.Add((Remove-BHRegistryValueWithBackup -KeyPath ([string]$orph.Location) -ValueName ([string]$orph.EntryName)))
                        }
                    }
                    'REM-002' {
                        if (-not (Get-Command -Name 'Remove-MpPreference' -ErrorAction SilentlyContinue)) {
                            $errMpCmd = Write-BHError -Code 'BH-1010' -Context 'Remove-MpPreference' -AuditOption '12' -AuditModule 'remediation' -AuditFunction 'Invoke-BHAuthorizedRemediation' -AuditAction 'Retirar exclusiones de Defender' -AuditStatus 'NO APLICADO'
                            $stepResults.Add([PSCustomObject]@{ Target = 'Defender:Remove-MpPreference'; Verified = $false; Status = 'NO APLICADO'; ErrorMessage = $errMpCmd.DisplayLine })
                        }
                        else {
                            foreach ($exObj in @(Get-BHSuspiciousDefenderExclusions)) {
                                try {
                                    switch ([string]$exObj.ExclusionType) {
                                        'ExclusionProcess'   { Remove-MpPreference -ExclusionProcess $exObj.ExclusionValue -ErrorAction Stop }
                                        'ExclusionExtension' { Remove-MpPreference -ExclusionExtension $exObj.ExclusionValue -ErrorAction Stop }
                                        'ExclusionIpAddress' { Remove-MpPreference -ExclusionIpAddress $exObj.ExclusionValue -ErrorAction Stop }
                                        default              { Remove-MpPreference -ExclusionPath $exObj.ExclusionValue -ErrorAction Stop }
                                    }
                                    $mpAfter = Get-MpPreference -ErrorAction Stop
                                    $currentList = switch ([string]$exObj.ExclusionType) {
                                        'ExclusionProcess'   { @($mpAfter.ExclusionProcess) }
                                        'ExclusionExtension' { @($mpAfter.ExclusionExtension) }
                                        'ExclusionIpAddress' { if ($mpAfter.PSObject.Properties.Match('ExclusionIpAddress').Count -gt 0) { @($mpAfter.ExclusionIpAddress) } else { @() } }
                                        default              { @($mpAfter.ExclusionPath) }
                                    }
                                    $stillPresent = ($currentList -contains $exObj.ExclusionValue)
                                    if (-not $stillPresent) {
                                        $Script:BHSession.RemovedDefenderExclusions += $exObj
                                        $stepResults.Add([PSCustomObject]@{ Target = $exObj.ExclusionValue; Verified = $true; Status = 'Completed'; ErrorMessage = '' })
                                    }
                                    else {
                                        $errStill = Write-BHError -Code 'BH-1911' -Context ("Exclusion '{0}' sigue activa (Tamper Protection o GPO)" -f $exObj.ExclusionValue)
                                        $stepResults.Add([PSCustomObject]@{ Target = $exObj.ExclusionValue; Verified = $false; Status = 'NO APLICADO'; ErrorMessage = $errStill.DisplayLine })
                                    }
                                }
                                catch {
                                    $errDefRem = Write-BHError -Code 'BH-1911' -AutoResolveCode -Domain 'Defender' -Context ([string]$exObj.ExclusionValue) -ErrorObject $_
                                    $stepResults.Add([PSCustomObject]@{ Target = $exObj.ExclusionValue; Verified = $false; Status = 'NO APLICADO'; ErrorMessage = $errDefRem.DisplayLine })
                                }
                            }
                        }
                    }
                    'REM-003' {
                        foreach ($dllFile in @(Get-BHRemediationDllTargets)) {
                            $stepResults.Add((Disable-BHFileByRename -FilePath ([string]$dllFile.FullPath)))
                        }
                        $appCompatKey = 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers'
                        if (Microsoft.PowerShell.Management\Test-Path -LiteralPath $appCompatKey) {
                            $acItem = Microsoft.PowerShell.Management\Get-Item -LiteralPath $appCompatKey -ErrorAction Stop
                            foreach ($valName in @($acItem.GetValueNames() | Where-Object { $_ -match $Script:BHUserWritablePathRegex })) {
                                $stepResults.Add((Remove-BHRegistryValueWithBackup -KeyPath $appCompatKey -ValueName $valName))
                            }
                        }
                    }
                    'REM-004' {
                        foreach ($dtPath in @(Get-BHRemediationCamouflageTargets)) {
                            $stepResults.Add((Disable-BHFileByRename -FilePath $dtPath))
                        }
                    }
                }
            }
            catch {
                $stepResults.Add([PSCustomObject]@{ Target = $prop.ProposalId; Verified = $false; Status = 'NO APLICADO'; ErrorMessage = $_.Exception.Message })
            }

            # Manual tecnico 11.2: cada intervencion actualiza Revert-BHContainment.ps1 con el estado modificado
            $revertRes = Write-BHRevertScript
            if ($null -ne $revertRes -and @($revertRes.Paths).Count -gt 0 -and $Script:BHSession.PSObject.Properties.Match('LastRevertScriptPaths').Count -gt 0) {
                $Script:BHSession.LastRevertScriptPaths = @($revertRes.Paths)
            }
            elseif ($null -eq $revertRes -or @($revertRes.Paths).Count -eq 0) {
                $null = Write-BHError -Code 'BH-1912' -Context 'Revert-BHContainment.ps1 tras remediacion [12]'
            }

            $subTotal = $stepResults.Count
            $subVerified = @($stepResults | Where-Object { $_.Verified -eq $true }).Count
            $failed = @($stepResults | Where-Object { $_.Verified -ne $true })
            if ($subTotal -gt 0 -and $failed.Count -eq 0) {
                $prop.ExecutionStatus = ("Completed (Verificados {0}/{1})" -f $subVerified, $subTotal)
                Write-Host ("[+] Remediacion {0} completada y verificada ({1}/{2})." -f $prop.ProposalId, $subVerified, $subTotal) -ForegroundColor Green
                $finalStatus = 'Completed'
            }
            else {
                $errDetail = if ($failed.Count -gt 0) { (($failed | ForEach-Object { "{0} ({1})" -f $_.Target, $_.ErrorMessage }) -join ' | ') } else { 'Ningun objetivo existente para aplicar la accion' }
                $prop.ExecutionStatus = ("NO APLICADO ({0}/{1} verificados): {2}" -f $subVerified, $subTotal, $errDetail)
                Write-Host ("[NO APLICADO] Remediacion {0}: {1}" -f $prop.ProposalId, $prop.ExecutionStatus) -ForegroundColor Red
                $finalStatus = 'NO APLICADO'
            }
            if ($null -ne $revertRes) {
                Write-Host ("[+] Script de reversion: {0}" -f (@($revertRes.Paths) -join ' | ')) -ForegroundColor Cyan
            }
            $Script:BHSession.ResponseActions += $prop
            Write-BHAuditEntry `
                -OptionSelected '12' `
                -Module 'remediation' `
                -Function 'Invoke-BHAuthorizedRemediation' `
                -ActionRequested ("Ejecutar y verificar remediacion {0}" -f $prop.ProposalId) `
                -Status $finalStatus `
                -Result $prop.ExecutionStatus `
                -TargetArtifact $prop.TargetArtifact
        }

        return $proposals
    }
    catch {
        $errInfo = Write-BHError `
            -Code 'BH-1909' `
            -AutoResolveCode `
            -Domain 'Response' `
            -ErrorObject $_ `
            -SilentConsole `
            -AuditOption '12' `
            -AuditModule 'remediation' `
            -AuditFunction 'Invoke-BHAuthorizedRemediation' `
            -AuditAction 'Ejecutar modulo de remediacion autorizada' `
            -AuditStatus 'Failed'
        throw ("{0} Que hacer: {1} (Ver {2})" -f $errInfo.DisplayLine, $errInfo.Action, $errInfo.DocAnchor)
    }
}
