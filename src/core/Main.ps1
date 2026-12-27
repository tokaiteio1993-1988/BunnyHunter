#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Controlador principal y menu interactivo de BunnyHunter (DFIR Toolkit).
.DESCRIPTION
    Gestiona el estado de sesion, presenta el menu de 17 opciones + salida,
    valida entradas, captura excepciones y despacha las invocaciones hacia cada modulo
    manteniendo separacion estricta entre investigacion de solo lectura y respuesta controlada.
#>

$Script:BHSession = $null

function Initialize-BunnyHunterSession {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot,

        [Parameter(Mandatory = $false)]
        [string]$OutputBaseDir = '',

        [Parameter(Mandatory = $false)]
        [switch]$UseSyntheticData,

        [Parameter(Mandatory = $false)]
        [string]$SyntheticDataPath = '',

        [Parameter(Mandatory = $false)]
        [string]$ExpectedScriptSha256 = '',

        [Parameter(Mandatory = $false)]
        [string]$ReferenceHashFilePath = '',

        [Parameter(Mandatory = $false)]
        [string]$ExternalIocFilePath = '',

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [System.Security.SecureString]$VaultPassword = $null,

        [Parameter(Mandatory = $false)]
        [switch]$AllowResponseActions,

        [Parameter(Mandatory = $false)]
        [string]$CaseProfile = 'Default',

        [Parameter(Mandatory = $false)]
        [int]$MaxPreservationSizeMB = 0,

        [Parameter(Mandatory = $false)]
        [switch]$NoPreservation
    )

    $timestampTag = (Get-Date).ToUniversalTime().ToString('yyyyMMdd_HHmmss')
    $shortGuid = ([guid]::NewGuid().ToString('N')).Substring(0, 8).ToUpperInvariant()
    $sessionId = ("BH_DFIR_{0}_{1}" -f $timestampTag, $shortGuid)

    if ([string]::IsNullOrWhiteSpace($OutputBaseDir)) {
        $OutputBaseDir = Join-Path -Path $ProjectRoot -ChildPath 'output'
    }
    $sessionRoot = Join-Path -Path $OutputBaseDir -ChildPath ("Session_{0}_{1}" -f $timestampTag, $shortGuid)

    $acqDir  = Join-Path -Path $sessionRoot -ChildPath 'acquisition'
    $presDir = Join-Path -Path $sessionRoot -ChildPath 'preservation'
    $repDir  = Join-Path -Path $sessionRoot -ChildPath 'reports'

    foreach ($dir in @($sessionRoot, $acqDir, $presDir, $repDir)) {
        if (-not (Test-Path -LiteralPath $dir)) {
            try {
                $null = New-Item -Path $dir -ItemType Directory -Force -ErrorAction Stop
            }
            catch {
                $errCode = if (Get-Command -Name 'Resolve-BHExceptionCode' -ErrorAction SilentlyContinue) { Resolve-BHExceptionCode -ErrorObject $_ -DefaultCode 'BH-1204' } else { 'BH-1204' }
                Invoke-BHThrowError -Code $errCode -Context $dir -ErrorObject $_
            }
        }
    }

    $configPath = Join-Path -Path $ProjectRoot -ChildPath 'config\BunnyHunter.Config.psd1'
    $configLoadErr = $null
    $configData = @{}
    if (Test-Path -LiteralPath $configPath) {
        try {
            $loadedCfg = Import-PowerShellDataFile -Path $configPath
            if ($loadedCfg -is [System.Collections.IDictionary]) {
                $configData = $loadedCfg
            }
            else {
                $configLoadErr = 'Raiz de BunnyHunter.Config.psd1 no es una tabla hash'
            }
        }
        catch {
            $configLoadErr = $_.Exception.Message
        }
    }
    else {
        $configLoadErr = ("Archivo no encontrado: {0}" -f $configPath)
    }

    if ([string]::IsNullOrWhiteSpace($SyntheticDataPath)) {
        $SyntheticDataPath = Join-Path -Path $ProjectRoot -ChildPath 'tests\SyntheticData\MockSystemState.json'
    }

    # Las muestras simuladas son obligatorias en modo sintetico: sin ellas los modulos leerian el equipo real
    if ($UseSyntheticData -and -not (Test-Path -LiteralPath $SyntheticDataPath -PathType Leaf)) {
        Invoke-BHThrowError -Code 'BH-1108' -Context $SyntheticDataPath
    }
    if ($UseSyntheticData) {
        try {
            $rawSynCheck = Get-Content -LiteralPath $SyntheticDataPath -Raw -Encoding UTF8 -ErrorAction Stop
            $null = ($rawSynCheck | ConvertFrom-Json -ErrorAction Stop)
        }
        catch {
            Invoke-BHThrowError -Code 'BH-1109' -Context $SyntheticDataPath -ErrorObject $_
        }
    }

    $effMaxMb = $MaxPreservationSizeMB
    if ($effMaxMb -le 0) { $effMaxMb = if ($configData.ContainsKey('MaxPreservationSizeMB')) { [int]$configData['MaxPreservationSizeMB'] } else { 50 } }
    $redactOn = if ($configData.ContainsKey('RedactSensitiveData')) { [bool]$configData['RedactSensitiveData'] } else { $true }

    $null = Initialize-BHAudit -SessionId $sessionId -OutputRoot $sessionRoot

    $selfDefenseObj = $null
    if (Get-Command -Name 'Invoke-BHSelfDefenseAndAntiTamper' -ErrorAction Stop) {
        $selfDefenseObj = Invoke-BHSelfDefenseAndAntiTamper `
            -ProjectRoot $ProjectRoot `
            -ExpectedScriptSha256 $ExpectedScriptSha256 `
            -ReferenceHashFilePath $ReferenceHashFilePath
    }

    $Script:BHSession = [PSCustomObject]@{
        SessionId             = $sessionId
        CaseId                = ("CASE-BH-{0}" -f $shortGuid)
        ProjectRoot           = $ProjectRoot
        SessionRoot           = $sessionRoot
        OutputRoot            = $sessionRoot
        AcquisitionDir        = $acqDir
        PreservationDir       = $presDir
        ReportsDir            = $repDir
        Config                = $configData
        ExternalIocs          = $null
        ExternalIocFilePath   = $ExternalIocFilePath
        ExternalIocMatches    = @()
        UseSyntheticData      = [bool]$UseSyntheticData
        SyntheticDataPath     = $SyntheticDataPath
        ExpectedScriptSha256  = $ExpectedScriptSha256
        ReferenceHashFilePath = $ReferenceHashFilePath
        StartedAtUtc          = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        IsAdmin               = (Test-BHIsAdmin)
        AllowResponseActions  = [bool]$AllowResponseActions
        VaultPassword         = $VaultPassword
        SelfDefenseStatus     = $selfDefenseObj
        CreatedFirewallRules  = @()
        DisabledServices      = @()
        DisabledTasks         = @()
        DisabledBinaries      = @()
        RemovedRegistryValues = @()
        RemovedDefenderExclusions = @()
        RemovableDriveLetters = $null
        LastRevertScriptPaths = @()
        IncompleteCoverage    = @()
        OmittedSteps          = @()

        # Almacenes de resultados en memoria para correlacion, clasificacion e informe HTML
        SystemInventory       = $null
        EntryVectorFindings   = @()
        DynamicPathFindings   = @()
        DeobfuscatedScripts   = @()
        Processes             = @()
        Services              = @()
        Drivers               = @()
        PersistenceItems      = @()
        NetworkConnections    = @()
        DnsCacheEntries       = @()
        PacketToolFindings    = @()
        ScanEvasionFindings   = @()
        RootkitFindings       = @()
        RecoveredFiles        = @()
        FirewallProfiles      = @()
        FirewallRules         = @()
        DefenderStatus        = $null
        DefenderExclusions    = @()
        DefenderThreats       = @()
        RegistryFindings      = @()
        EventFindings         = @()
        AnalyzedFiles         = @()
        EncryptedArtifacts    = @()
        PreservedEvidence     = @()
        LastPreservationPack  = $null
        Correlations          = @()
        TimelineEvents        = @()
        ClassificationResults = @()
        ResponseProposals     = @()
        ResponseActions       = @()
        VerificationResults   = @()
        LastHtmlReportPath    = ''
        EventScriptTexts      = @()
        CaseProfileName       = 'Default'
        CaseProfile           = @{}
        MaxPreservationSizeMB = $effMaxMb
        NoPreservation        = [bool]$NoPreservation
        RedactSensitiveData   = $redactOn
        TechnicianName        = ''
        TechnicianNotes       = @()
        AnnexDir              = (Join-Path -Path $sessionRoot -ChildPath 'annexes')
    }
    $null = Set-BHCaseProfile -Name $CaseProfile

    if ($null -ne $configLoadErr -and (Get-Command -Name 'Write-BHError' -ErrorAction SilentlyContinue)) {
        $null = Write-BHError -Code 'BH-1101' -Context $configPath -TechnicalDetail $configLoadErr -AuditOption 'INIT' -AuditModule 'main' -AuditFunction 'Initialize-BunnyHunterSession' -AuditAction 'Cargar config\BunnyHunter.Config.psd1' -AuditStatus 'Skipped' -TargetArtifact $configPath -RecordIncompleteCoverage
    }
    if ((Test-Path -LiteralPath 'variable:Script:BHErrorCatalogLoadFailed') -and $Script:BHErrorCatalogLoadFailed -and (Get-Command -Name 'Write-BHError' -ErrorAction SilentlyContinue)) {
        $null = Write-BHError -Code 'BH-1114' -AuditOption 'INIT' -AuditModule 'main' -AuditFunction 'Initialize-BunnyHunterSession' -AuditAction 'Cargar config\ErrorCatalog.psd1' -AuditStatus 'Skipped'
    }

    Write-BHAuditEntry `
        -OptionSelected 'INIT' `
        -Module 'main' `
        -Function 'Initialize-BunnyHunterSession' `
        -ActionRequested 'Inicializar contexto de sesion de BunnyHunter (DFIR Toolkit)' `
        -Status 'Completed' `
        -Result ("SessionId={0} | CaseId={1} | SyntheticMode={2} | Admin={3} | PuertosVigilados={4} | AllowResponseActions={5}" -f $sessionId, $Script:BHSession.CaseId, $Script:BHSession.UseSyntheticData, $Script:BHSession.IsAdmin, ((Get-BHTargetPorts) -join ','), $Script:BHSession.AllowResponseActions)

    # Carga de IOCs externos DESPUES de inicializar auditoria y sesion (antes se perdia su registro de auditoria
    # y la cobertura incompleta al limpiarse la bitacora en Initialize-BHAudit).
    if (-not [string]::IsNullOrWhiteSpace($ExternalIocFilePath) -and (Get-Command -Name 'Import-BHExternalIocFile' -ErrorAction SilentlyContinue)) {
        $externalIocData = Import-BHExternalIocFile -IocFilePath $ExternalIocFilePath
        if ($null -ne $externalIocData -and $externalIocData.Success) {
            $Script:BHSession.ExternalIocs = $externalIocData.SanitizedIocs
        }
        else {
            $null = Write-BHError -Code 'BH-1106' -Context ("{0} (la sesion continua sin IOCs externos)" -f $ExternalIocFilePath) -SilentConsole
        }
    }

    return $Script:BHSession
}

function Get-BHCaseProfileCatalog {
    [CmdletBinding()]
    param()
    if (-not (Test-Path -LiteralPath 'variable:Script:BHSession') -or $null -eq $Script:BHSession) {
        return @{ Default = @{} }
    }
    $profPath = Join-Path -Path $Script:BHSession.ProjectRoot -ChildPath 'config\CaseProfiles.psd1'
    if (-not (Test-Path -LiteralPath $profPath -PathType Leaf)) {
        $null = Write-BHError -Code 'BH-1102' -Context $profPath -AuditModule 'main' -AuditFunction 'Get-BHCaseProfileCatalog' -AuditAction 'Cargar perfiles de caso' -AuditStatus 'Skipped' -TargetArtifact $profPath -RecordIncompleteCoverage
        return @{ Default = @{} }
    }
    try {
        $data = Import-PowerShellDataFile -LiteralPath $profPath
        if ($null -eq $data -or -not $data.ContainsKey('Profiles') -or -not ($data['Profiles'] -is [System.Collections.IDictionary])) {
            $null = Write-BHError -Code 'BH-1102' -Context ("Falta la clave Profiles en {0}" -f $profPath) -AuditModule 'main' -AuditFunction 'Get-BHCaseProfileCatalog' -AuditAction 'Cargar perfiles de caso' -AuditStatus 'Skipped' -TargetArtifact $profPath -RecordIncompleteCoverage
            return @{ Default = @{} }
        }
        return $data['Profiles']
    }
    catch {
        $null = Write-BHError -Code 'BH-1102' -Context $profPath -ErrorObject $_ -AuditModule 'main' -AuditFunction 'Get-BHCaseProfileCatalog' -AuditAction 'Cargar perfiles de caso' -AuditStatus 'Skipped' -TargetArtifact $profPath -RecordIncompleteCoverage
        return @{ Default = @{} }
    }
}

function Set-BHCaseProfile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name
    )
    $catalog = Get-BHCaseProfileCatalog
    $match = @($catalog.Keys | Where-Object { $_ -ieq $Name })
    if ($match.Count -eq 0) {
        $null = Write-BHError -Code 'BH-1103' -Context ("Perfil '{0}'; disponibles: {1}" -f $Name, ((@($catalog.Keys) | Sort-Object) -join ', '))
        $match = @('Default')
    }
    $Script:BHSession.CaseProfileName = [string]$match[0]
    $Script:BHSession.CaseProfile = if ($catalog.ContainsKey($match[0])) { $catalog[$match[0]] } else { @{} }
    Write-BHAuditEntry -Module 'main' -Function 'Set-BHCaseProfile' -ActionRequested 'Seleccionar perfil de caso' -Status 'Completed' -Result ("Perfil={0}" -f $Script:BHSession.CaseProfileName)
    return $Script:BHSession.CaseProfileName
}

function Get-BHCaseProfileValue {
    # Lista de valores de un campo del perfil activo (vacia si no existe)
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Field
    )
    if ($null -eq $Script:BHSession -or $Script:BHSession.PSObject.Properties.Match('CaseProfile').Count -eq 0) { return @() }
    $cp = $Script:BHSession.CaseProfile
    if ($null -eq $cp -or -not $cp.ContainsKey($Field) -or $null -eq $cp[$Field]) { return @() }
    return @($cp[$Field])
}

function Invoke-BHTechnicianEntry {
    # Opcion [15]: observaciones del tecnico y anexos. Los archivos se copian a la carpeta annexes de la sesion.
    [CmdletBinding()]
    param()

    Write-BHSectionHeader -Title 'OPCION [15] - OBSERVACIONES DEL TECNICO Y ANEXOS' -Subtitle 'Tambien se pueden anadir despues desde el propio informe HTML (secciones 28 y 29)'
    $name = Read-Host 'Nombre del tecnico (Enter para dejarlo como esta)'
    if (-not [string]::IsNullOrWhiteSpace($name)) { $Script:BHSession.TechnicianName = $name.Trim() }
    Write-Host 'Escriba una observacion por linea. Linea vacia para terminar.' -ForegroundColor Cyan
    while ($true) {
        $obs = Read-Host 'Observacion'
        if ([string]::IsNullOrWhiteSpace($obs)) { break }
        $Script:BHSession.TechnicianNotes += [PSCustomObject]@{ TimestampUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); Text = $obs.Trim() }
    }
    Write-Host 'Ruta de cada anexo (nmap, Procmon, capturas...). Linea vacia para terminar.' -ForegroundColor Cyan
    while ($true) {
        $ap = (Read-Host 'Anexo').Trim().Trim('"')
        if ([string]::IsNullOrWhiteSpace($ap)) { break }
        $null = Add-BHAnnex -FilePath $ap
    }
    Write-Host '[+] Genere el informe con [9] para incluirlos.' -ForegroundColor Green
}

function Add-BHAnnex {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath
    )
    if (-not (Test-Path -LiteralPath 'variable:Script:BHSession') -or $null -eq $Script:BHSession) {
        $null = Write-BHError -Code 'BH-1201' -Context 'Add-BHAnnex'
        return $false
    }
    if (-not (Test-BHPath -LiteralPath $FilePath -PathType Leaf)) {
        $null = Write-BHError -Code 'BH-1208' -Context ("Archivo no encontrado: {0}" -f $FilePath) -AuditOption '15' -AuditModule 'main' -AuditFunction 'Add-BHAnnex' -AuditAction ("Adjuntar anexo '{0}'" -f $FilePath) -AuditStatus 'Failed' -TargetArtifact $FilePath
        return $false
    }
    try {
        $null = New-Item -Path $Script:BHSession.AnnexDir -ItemType Directory -Force -ErrorAction Stop
        $leaf = [System.IO.Path]::GetFileName($FilePath)
        $dest = Join-Path -Path $Script:BHSession.AnnexDir -ChildPath $leaf
        $n = 1
        while (Test-Path -LiteralPath $dest) { $n++; $dest = Join-Path -Path $Script:BHSession.AnnexDir -ChildPath ("{0}_{1}{2}" -f [System.IO.Path]::GetFileNameWithoutExtension($leaf), $n, [System.IO.Path]::GetExtension($leaf)) }
        Copy-Item -LiteralPath $FilePath -Destination $dest -ErrorAction Stop
        $hA = Get-BHFileSha256 -FilePath $FilePath -ModuleName 'main'
        $hB = Get-BHFileSha256 -FilePath $dest -ModuleName 'main'
        $okCopy = ($hA.Success -and $hB.Success -and $hA.Sha256 -eq $hB.Sha256)
        if (-not $okCopy) {
            try { if (Test-Path -LiteralPath $dest -PathType Leaf) { Remove-Item -LiteralPath $dest -Force -ErrorAction Stop } } catch { Write-Verbose $_.Exception.Message }
            $null = Write-BHError -Code 'BH-1208' -Context ("Fallo la verificacion SHA-256 al copiar '{0}'; copia descartada" -f $leaf) -AuditOption '15' -AuditModule 'main' -AuditFunction 'Add-BHAnnex' -AuditAction ("Adjuntar anexo '{0}'" -f $leaf) -AuditStatus 'Failed' -TargetArtifact $dest
            return $false
        }
        Write-BHAuditEntry -OptionSelected '15' -Module 'main' -Function 'Add-BHAnnex' -ActionRequested ("Adjuntar anexo '{0}'" -f $leaf) -Status 'Completed' -Result ("SHA256={0}" -f $hB.Sha256) -TargetArtifact $dest
        Write-Host ("[+] Anexo copiado y verificado=True: {0}" -f $dest) -ForegroundColor Green
        return $true
    }
    catch {
        $null = Write-BHError -Code 'BH-1208' -AutoResolveCode -Context $FilePath -ErrorObject $_ -AuditOption '15' -AuditModule 'main' -AuditFunction 'Add-BHAnnex' -AuditAction ("Adjuntar anexo '{0}'" -f $FilePath) -AuditStatus 'Failed' -TargetArtifact $FilePath
        return $false
    }
}

function Get-BHSyntheticState {
    [CmdletBinding()]
    param()

    if (-not (Test-Path -LiteralPath 'variable:Script:BHSession') -or $null -eq $Script:BHSession) {
        Invoke-BHThrowError -Code 'BH-1201' -Context 'Get-BHSyntheticState'
    }
    $synPath = [string]$Script:BHSession.SyntheticDataPath
    if ([string]::IsNullOrWhiteSpace($synPath) -or -not (Test-Path -LiteralPath $synPath -PathType Leaf)) {
        Invoke-BHThrowError -Code 'BH-1108' -Context $synPath -AuditModule 'main' -AuditFunction 'Get-BHSyntheticState' -AuditAction 'Leer escenario sintetico JSON' -TargetArtifact $synPath
    }
    try {
        $rawJson = Get-Content -LiteralPath $synPath -Raw -Encoding UTF8 -ErrorAction Stop
        $parsed = ($rawJson | ConvertFrom-Json -ErrorAction Stop)
        if ($null -eq $parsed) {
            Invoke-BHThrowError -Code 'BH-1109' -Context ("JSON vacio: {0}" -f $synPath) -AuditModule 'main' -AuditFunction 'Get-BHSyntheticState' -AuditAction 'Analizar escenario sintetico JSON' -TargetArtifact $synPath
        }
        return $parsed
    }
    catch {
        if ($_.Exception.Message -match '\[BH-\d{4}\]') { throw }
        Invoke-BHThrowError -Code 'BH-1109' -Context $synPath -ErrorObject $_ -AuditModule 'main' -AuditFunction 'Get-BHSyntheticState' -AuditAction 'Analizar escenario sintetico JSON' -TargetArtifact $synPath
    }
}

function Show-BunnyHunterMenu {
    [CmdletBinding()]
    param()

    $modeLabel = if ($Script:BHSession.UseSyntheticData) { 'DATOS SINTETICOS (OFFLINE/SIMULACION)' } else { 'SISTEMA LOCAL (SOLO LECTURA)' }
    $privLabel = if ($Script:BHSession.IsAdmin) { 'Administrador' } else { 'Usuario Estandar (Visibilidad Parcial)' }

    Write-Host ""
    Write-Host "==============================================================================" -ForegroundColor Cyan
    Write-Host "                     BUNNYHUNTER - DFIR Toolkit (PowerShell 5.1)                  " -ForegroundColor Cyan
    Write-Host "        Herramienta Forense de Investigacion y Respuesta a Incidentes         " -ForegroundColor Gray
    Write-Host "==============================================================================" -ForegroundColor Cyan
    Write-Host (" Sesion : {0}   | Caso : {1}" -f $Script:BHSession.SessionId, $Script:BHSession.CaseId) -ForegroundColor DarkCyan
    Write-Host (" Modo   : {0}   | Nivel: {1}" -f $modeLabel, $privLabel) -ForegroundColor DarkCyan
    Write-Host "------------------------------------------------------------------------------" -ForegroundColor DarkGray
    Write-Host " [1]  Investigacion inicial del sistema" -ForegroundColor White
    Write-Host " [2]  Investigacion del posible vector de entrada" -ForegroundColor White
    Write-Host " [3]  Procesos, servicios y persistencia" -ForegroundColor White
    Write-Host " [4]  Red, conexiones TCP, firewall y herramientas de paquetes (Scapy...)" -ForegroundColor White
    Write-Host " [5]  Registro de Windows y Microsoft Defender" -ForegroundColor White
    Write-Host " [6]  Archivos sospechosos, firmas y hashes" -ForegroundColor White
    Write-Host " [7]  Preservacion y empaquetado de evidencias" -ForegroundColor White
    Write-Host " [8]  Clasificacion de posibles tipos de malware" -ForegroundColor White
    Write-Host " [9]  Generar informe HTML" -ForegroundColor White
    Write-Host " [10] Consultar auditoria de operaciones" -ForegroundColor White
    $mitigationTag = if ($Script:BHSession.AllowResponseActions) { '' } else { ' (bloqueada: requiere -AllowResponseActions)' }
    Write-Host (" [11] Contencion controlada{0}" -f $mitigationTag) -ForegroundColor Yellow
    Write-Host (" [12] Remediacion autorizada{0}" -f $mitigationTag) -ForegroundColor Yellow
    Write-Host " [13] Verificacion posterior" -ForegroundColor Yellow
    Write-Host " [14] Exportar evidencias" -ForegroundColor Green
    Write-Host " [15] Observaciones del tecnico y anexos (nmap, Procmon, capturas...)" -ForegroundColor Green
    Write-Host " [16] Antievasion del escaneo, rootkits, autoborrado y bombas logicas" -ForegroundColor White
    Write-Host " [17] Recuperar archivos por ruta (bloqueados, ocultos o borrados)" -ForegroundColor Green
    $autoTag = if ($Script:BHSession.NoPreservation) { 'SIN copia de evidencias (-NoPreservation)' } else { ('INCLUYE copiar evidencias y crear el ZIP (max. {0} MB por archivo)' -f $Script:BHSession.MaxPreservationSizeMB) }
    Write-Host (" [AUTO] Investigacion Completa [1 a 9]; {0}" -f $autoTag) -ForegroundColor Green
    Write-Host (" [PERFIL] Cambiar perfil de caso (actual: {0})" -f $Script:BHSession.CaseProfileName) -ForegroundColor White
    Write-Host " [RT] Radar en Tiempo Real (Procesos, Servicios, TCP y Blindaje)" -ForegroundColor Cyan
    Write-Host " [BLINDAR] Activar modo Solo Lectura (+R) y Contrasena en el equipo infectado" -ForegroundColor Magenta

    Write-Host " [0]  Salir" -ForegroundColor Gray
    Write-Host "==============================================================================" -ForegroundColor Cyan
}

function Invoke-BunnyHunterMenuOption {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Selection,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [System.Security.SecureString]$ReportSecurePassword = $null
    )

    # Verificar en cada operacion que el malware no haya modificado ningun archivo del script
    if (Get-Command -Name 'Test-BHSelfIntegrityLive' -ErrorAction SilentlyContinue) {
        $null = Test-BHSelfIntegrityLive
    }

    $trimmed = $Selection.Trim().ToUpperInvariant()
    $validOptions = @('0','1','2','3','4','5','6','7','8','9','10','11','12','13','14','15','16','17','RT','BLINDAR','AUTO','PERFIL')

    if ($validOptions -notcontains $trimmed) {
        $null = Write-BHError `
            -Code 'BH-1202' `
            -Context ("Entrada='{0}'" -f $trimmed) `
            -AuditOption $trimmed `
            -AuditModule 'main' `
            -AuditFunction 'Invoke-BunnyHunterMenuOption' `
            -AuditAction ("Seleccion de menu invalida: '{0}'" -f $trimmed) `
            -AuditStatus 'Skipped'
        return $true
    }

    if ($null -ne $Script:BHAuditState) {
        $Script:BHAuditState.CurrentOption = $trimmed
    }

    # Politica del manual tecnico: las opciones de mitigacion [11] y [12] exigen arrancar la sesion
    # con -AllowResponseActions ademas de la doble confirmacion interactiva AUTORIZAR / SI ESTOY SEGURO.
    if ($trimmed -in @('11', '12') -and ($null -eq $Script:BHSession -or -not $Script:BHSession.AllowResponseActions)) {
        $null = Write-BHError `
            -Code 'BH-1203' `
            -Context ("Opcion [{0}]" -f $trimmed) `
            -AuditOption $trimmed `
            -AuditModule 'main' `
            -AuditFunction 'Invoke-BunnyHunterMenuOption' `
            -AuditAction ("Opcion [{0}] de mitigacion solicitada" -f $trimmed) `
            -AuditStatus 'Skipped'
        return $true
    }

    $opSw = [System.Diagnostics.Stopwatch]::StartNew()
    if ($trimmed -ne '0' -and (Get-Command -Name 'Show-BHOperationEtaBanner' -ErrorAction SilentlyContinue)) {
        Show-BHOperationEtaBanner -OptionCode $trimmed -OperationTitle ("Ejecucion de Opcion [{0}]" -f $trimmed)
    }

    try {
        switch ($trimmed) {
            '1' {
                Write-BHAuditEntry -OptionSelected '1' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [1] Investigacion inicial del sistema' -Status 'Started'
                if (Get-Command -Name 'Invoke-BHSystemInventory' -ErrorAction SilentlyContinue) {
                    $null = Invoke-BHSystemInventory
                } else {
                    Write-Host "[i] Modulo 'inventory' pendiente de carga." -ForegroundColor Yellow
                }
            }
            '2' {
                Write-BHAuditEntry -OptionSelected '2' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [2] Investigacion del posible vector de entrada' -Status 'Started'
                if (Get-Command -Name 'Invoke-BHEntryVectorInvestigation' -ErrorAction SilentlyContinue) {
                    $null = Invoke-BHEntryVectorInvestigation
                } else {
                    Write-Host "[i] Modulo de vector de entrada pendiente de carga." -ForegroundColor Yellow
                }
            }
            '3' {
                Write-BHAuditEntry -OptionSelected '3' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [3] Procesos, servicios y persistencia' -Status 'Started'
                if (Get-Command -Name 'Invoke-BHProcessesServicesPersistence' -ErrorAction SilentlyContinue) {
                    $null = Invoke-BHProcessesServicesPersistence
                } else {
                    Write-Host "[i] Modulos 'processes', 'services' y 'persistence' pendientes de carga." -ForegroundColor Yellow
                }
            }
            '4' {
                Write-BHAuditEntry -OptionSelected '4' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [4] Red, conexiones TCP y firewall' -Status 'Started'
                if (Get-Command -Name 'Invoke-BHNetworkAndFirewallInvestigation' -ErrorAction SilentlyContinue) {
                    $null = Invoke-BHNetworkAndFirewallInvestigation
                } else {
                    Write-Host "[i] Modulos 'network' y 'firewall' pendientes de carga." -ForegroundColor Yellow
                }
            }
            '5' {
                Write-BHAuditEntry -OptionSelected '5' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [5] Registro de Windows y Microsoft Defender' -Status 'Started'
                if (Get-Command -Name 'Invoke-BHRegistryAndDefenderInvestigation' -ErrorAction SilentlyContinue) {
                    $null = Invoke-BHRegistryAndDefenderInvestigation
                } else {
                    Write-Host "[i] Modulos 'registry', 'defender' y 'events' pendientes de carga." -ForegroundColor Yellow
                }
            }
            '6' {
                Write-BHAuditEntry -OptionSelected '6' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [6] Archivos sospechosos, firmas y hashes' -Status 'Started'
                if (Get-Command -Name 'Invoke-BHSuspiciousFilesAnalysis' -ErrorAction SilentlyContinue) {
                    $null = Invoke-BHSuspiciousFilesAnalysis
                } else {
                    Write-Host "[i] Modulo 'files' pendiente de carga." -ForegroundColor Yellow
                }
            }
            '7' {
                Write-BHAuditEntry -OptionSelected '7' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [7] Preservacion y empaquetado de evidencias' -Status 'Started'
                if (Get-Command -Name 'Invoke-BHEvidencePreservation' -ErrorAction SilentlyContinue) {
                    $null = Invoke-BHEvidencePreservation
                } else {
                    Write-Host "[i] Modulos 'evidence' y 'archive' pendientes de carga." -ForegroundColor Yellow
                }
            }
            '8' {
                Write-BHAuditEntry -OptionSelected '8' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [8] Clasificacion de posibles tipos de malware' -Status 'Started'
                if (Get-Command -Name 'Invoke-BHMalwareClassification' -ErrorAction SilentlyContinue) {
                    $null = Invoke-BHMalwareClassification
                } else {
                    Write-Host "[i] Modulos 'correlation' y 'classification' pendientes de carga." -ForegroundColor Yellow
                }
            }
            '9' {
                Write-BHAuditEntry -OptionSelected '9' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [9] Generar informe HTML' -Status 'Started'
                if (Get-Command -Name 'New-BHHtmlReport' -ErrorAction SilentlyContinue) {
                    $effReportPassword = if ($null -ne $ReportSecurePassword) { $ReportSecurePassword } elseif ($null -ne $Script:BHSession -and $null -ne $Script:BHSession.VaultPassword) { $Script:BHSession.VaultPassword } else { $null }
                    if ($null -ne $effReportPassword) {
                        $null = New-BHHtmlReport -SecurePassword $effReportPassword
                    } else {
                        $null = New-BHHtmlReport
                    }
                } else {
                    Write-Host "[i] Modulo 'report' pendiente de carga." -ForegroundColor Yellow
                }
            }
            '10' {
                Show-BHAuditLog -Last 100
            }
            '11' {
                Write-BHAuditEntry -OptionSelected '11' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [11] Contencion controlada' -Status 'Started'
                if (Get-Command -Name 'Invoke-BHControlledContainment' -ErrorAction SilentlyContinue) {
                    $null = Invoke-BHControlledContainment
                } else {
                    Write-Host "[i] Modulo 'containment' bloqueado por seguridad hasta completar investigacion." -ForegroundColor Yellow
                }
            }
            '12' {
                Write-BHAuditEntry -OptionSelected '12' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [12] Remediacion autorizada' -Status 'Started'
                if (Get-Command -Name 'Invoke-BHAuthorizedRemediation' -ErrorAction SilentlyContinue) {
                    $null = Invoke-BHAuthorizedRemediation
                } else {
                    Write-Host "[i] Modulo 'remediation' bloqueado por seguridad hasta completar investigacion." -ForegroundColor Yellow
                }
            }
            '13' {
                Write-BHAuditEntry -OptionSelected '13' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [13] Verificacion posterior' -Status 'Started'
                if (Get-Command -Name 'Invoke-BHPostVerification' -ErrorAction SilentlyContinue) {
                    $null = Invoke-BHPostVerification
                } else {
                    Write-Host "[i] Modulo 'verification' pendiente de carga." -ForegroundColor Yellow
                }
            }
            '14' {
                Write-BHAuditEntry -OptionSelected '14' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [14] Exportar evidencias' -Status 'Started'
                if (Get-Command -Name 'Export-BHEvidenceSummary' -ErrorAction SilentlyContinue) {
                    $null = Export-BHEvidenceSummary
                } else {
                    Write-Host "[i] Modulo de exportacion de evidencias pendiente de carga." -ForegroundColor Yellow
                }
            }
            '15' { Invoke-BHTechnicianEntry }
            'PERFIL' {
                $names = @((Get-BHCaseProfileCatalog).Keys | Sort-Object)
                Write-Host ('Perfiles disponibles: {0}' -f ($names -join ', ')) -ForegroundColor Cyan
                $chosen = Read-Host 'Perfil'
                if (-not [string]::IsNullOrWhiteSpace($chosen)) {
                    Write-Host ('[+] Perfil activo: {0}' -f (Set-BHCaseProfile -Name $chosen.Trim())) -ForegroundColor Green
                }
            }
            'RT' {
                Write-BHAuditEntry -OptionSelected 'RT' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [RT] Radar en Tiempo Real' -Status 'Started'
                if (Get-Command -Name 'Invoke-BHRealTimeMonitor' -ErrorAction SilentlyContinue) {
                    $null = Invoke-BHRealTimeMonitor
                }
            }
            'BLINDAR' {
                Write-BHAuditEntry -OptionSelected 'BLINDAR' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [BLINDAR] Activar Solo Lectura y Contrasena en equipo infectado' -Status 'Started'
                if (Get-Command -Name 'Enable-BHTargetVmReadOnlyShield' -ErrorAction SilentlyContinue) {
                    $null = Enable-BHTargetVmReadOnlyShield -ProjectRoot $Script:BHSession.ProjectRoot -InteractiveSetup
                }
            }
            '16' {
                Write-BHAuditEntry -OptionSelected '16' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [16] Antievasion, rootkits, autoborrado y bombas logicas' -Status 'Started'
                if (Get-Command -Name 'Invoke-BHAntiEvasionAndRootkitInvestigation' -ErrorAction SilentlyContinue) {
                    $null = Invoke-BHAntiEvasionAndRootkitInvestigation
                } else {
                    Write-Host "[i] Modulos 'evasion' y 'rootkit' pendientes de carga." -ForegroundColor Yellow
                }
            }
            '17' {
                Write-BHAuditEntry -OptionSelected '17' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [17] Recuperar archivos por ruta' -Status 'Started'
                if (Get-Command -Name 'Invoke-BHFileRecoveryMenu' -ErrorAction SilentlyContinue) {
                    Invoke-BHFileRecoveryMenu
                } else {
                    Write-Host "[i] Modulo 'recovery' pendiente de carga." -ForegroundColor Yellow
                }
            }
            'AUTO' {
                Write-BHAuditEntry -OptionSelected 'AUTO' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Opcion [AUTO] Investigacion Completa [1 a 9] con Calculo de ETA en vivo' -Status 'Started'
                $autoSteps = @(
                    @{ Id = '1'; Name = 'Inventario inicial del sistema'; Cmd = 'Invoke-BHSystemInventory' },
                    @{ Id = '2'; Name = 'Vector de entrada, rutas camufladas, Timestomping y propagacion Red/USB'; Cmd = 'Invoke-BHEntryVectorInvestigation' },
                    @{ Id = '3'; Name = 'Procesos, servicios y persistencia (Detector Mentiras GUI/CLI)'; Cmd = 'Invoke-BHProcessesServicesPersistence' },
                    @{ Id = '4'; Name = 'Red TCP, Port-Hopping, Docker/IA local, Firewall y herramientas de paquetes (Scapy...)'; Cmd = 'Invoke-BHNetworkAndFirewallInvestigation' },
                    @{ Id = '5'; Name = 'Registro de Windows y Microsoft Defender'; Cmd = 'Invoke-BHRegistryAndDefenderInvestigation' },
                    @{ Id = '6'; Name = 'Archivos sospechosos, cabeceras PE, Timestomping y desofuscacion .cmd'; Cmd = 'Invoke-BHSuspiciousFilesAnalysis' },
                    @{ Id = '16'; Name = 'Antievasion del escaneo, rootkits, autoborrado y bombas logicas'; Cmd = 'Invoke-BHAntiEvasionAndRootkitInvestigation' },
                    @{ Id = '7'; Name = 'Preservacion forense y empaquetado ZIP con SHA-256'; Cmd = 'Invoke-BHEvidencePreservation' },
                    @{ Id = '8'; Name = 'Correlacion multi-fuente y clasificacion de 63 categorias'; Cmd = 'Invoke-BHMalwareClassification' },
                    @{ Id = '9'; Name = 'Informe HTML (+R barrera de uso), boveda AES-256+HMAC y hashes SHA-256'; Cmd = 'New-BHHtmlReport' }
                )

                if ($Script:BHSession.NoPreservation) {
                    $autoSteps = @($autoSteps | Where-Object { $_.Id -ne '7' })
                    Write-Host '[i] -NoPreservation activo: no se copiaran evidencias ni se creara el ZIP (paso 7 omitido).' -ForegroundColor Yellow
                    Write-BHAuditEntry -OptionSelected 'AUTO' -Module 'main' -Function 'Invoke-BunnyHunterMenuOption' -ActionRequested 'Paso automatico [7] Preservacion' -Status 'Skipped' -SkippedOperation 'Preservacion de evidencias' -CancelOrDecisionReason 'Desactivada por el analista con -NoPreservation'
                }
                else {
                    Write-Host ('[i] AUTO INCLUYE LA PRESERVACION: se copiaran los archivos sospechosos (max. {0} MB cada uno) y se creara un ZIP. Use -NoPreservation para evitarlo.' -f $Script:BHSession.MaxPreservationSizeMB) -ForegroundColor Yellow
                }

                # Validacion previa obligatoria de existencia de cada funcion del flujo automatico
                $missingStepCmds = @()
                foreach ($st in $autoSteps) {
                    if (-not (Get-Command -Name $st.Cmd -ErrorAction SilentlyContinue)) {
                        $missingStepCmds += $st
                    }
                }
                if ($missingStepCmds.Count -gt 0) {
                    foreach ($m in $missingStepCmds) {
                        $null = Write-BHError `
                            -Code 'BH-1206' `
                            -Context ("Paso [{0}] {1} ({2})" -f $m.Id, $m.Name, $m.Cmd) `
                            -AuditOption 'AUTO' `
                            -AuditModule 'main' `
                            -AuditFunction 'Invoke-BunnyHunterMenuOption' `
                            -AuditAction ("Ejecucion de paso automatico [{0}] '{1}'" -f $m.Id, $m.Name) `
                            -AuditStatus 'NO APLICADO' `
                            -TargetArtifact $m.Cmd

                        if ($null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('OmittedSteps').Count -gt 0) {
                            $Script:BHSession.OmittedSteps += ("Paso omitido: {0} ({1})" -f $m.Cmd, $m.Name)
                        }
                    }
                }

                $stepIdx = 0
                foreach ($st in $autoSteps) {
                    $stepIdx++
                    if (@($missingStepCmds | Where-Object { $_.Cmd -eq $st.Cmd }).Count -gt 0) {
                        continue
                    }
                    if (Get-Command -Name 'Write-BHProgressWithEta' -ErrorAction SilentlyContinue) {
                        Write-BHProgressWithEta -Activity 'BunnyHunter (DFIR Toolkit) - Investigacion Forense Completa' -CurrentStepName $st.Name -CurrentStepIndex $stepIdx -TotalSteps $autoSteps.Count -Stopwatch $opSw -DefaultTotalEstimateSeconds 305
                    }
                    try {
                        $effReportPassword = if ($null -ne $ReportSecurePassword) { $ReportSecurePassword } elseif ($null -ne $Script:BHSession -and $null -ne $Script:BHSession.VaultPassword) { $Script:BHSession.VaultPassword } else { $null }
                        if ($st.Cmd -eq 'New-BHHtmlReport' -and $null -ne $effReportPassword) {
                            $null = New-BHHtmlReport -SecurePassword $effReportPassword
                        } elseif (Get-Command -Name $st.Cmd -ErrorAction SilentlyContinue) {
                            $null = & $st.Cmd
                        }
                    }
                    catch {
                        $null = Write-BHError `
                            -Code 'BH-1209' `
                            -AutoResolveCode `
                            -Context ("Paso AUTO [{0}] {1}" -f $st.Id, $st.Name) `
                            -ErrorObject $_ `
                            -AuditOption 'AUTO' `
                            -AuditModule 'main' `
                            -AuditFunction 'Invoke-BunnyHunterMenuOption' `
                            -AuditAction ("Ejecucion paso AUTO [{0}] {1}" -f $st.Id, $st.Name) `
                            -AuditStatus 'Failed' `
                            -TargetArtifact $st.Cmd `
                            -RecordIncompleteCoverage
                        if ($null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('OmittedSteps').Count -gt 0) {
                            $Script:BHSession.OmittedSteps += ("Paso con error en AUTO [{0}]: {1}" -f $st.Id, $st.Name)
                        }
                    }
                    if (Get-Command -Name 'Optimize-BHMemoryFootprint' -ErrorAction SilentlyContinue) {
                        Optimize-BHMemoryFootprint
                    }
                }
                Write-Progress -Activity 'BunnyHunter (DFIR Toolkit) - Investigacion Forense Completa' -Completed
            }
            '0' {
                $opSw.Stop()
                Complete-BHAuditSession
                Write-Host "[+] Cerrando BunnyHunter (DFIR Toolkit). Bitacora de auditoria sellada." -ForegroundColor Green
                return $false
            }
        }
        if (Get-Command -Name 'Optimize-BHMemoryFootprint' -ErrorAction SilentlyContinue) {
            Optimize-BHMemoryFootprint
        }
        $opSw.Stop()
        Write-Host (" [RELOJ ETA] Operacion [{0}] completada en {1} segundos." -f $trimmed, [Math]::Round($opSw.Elapsed.TotalSeconds, 2)) -ForegroundColor Green
    }
    catch {
        $opSw.Stop()
        $null = Write-BHError `
            -Code 'BH-1209' `
            -AutoResolveCode `
            -Context ("Opcion [{0}]" -f $trimmed) `
            -ErrorObject $_ `
            -AuditOption $trimmed `
            -AuditModule 'main' `
            -AuditFunction 'Invoke-BunnyHunterMenuOption' `
            -AuditAction ("Ejecucion de opcion [{0}]" -f $trimmed) `
            -AuditStatus 'Failed'
    }

    return $true
}

function Start-BunnyHunter {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot,

        [Parameter(Mandatory = $false)]
        [switch]$UseSyntheticData,

        [Parameter(Mandatory = $false)]
        [string]$SyntheticDataPath = '',

        [Parameter(Mandatory = $false)]
        [string]$ExpectedScriptSha256 = '',

        [Parameter(Mandatory = $false)]
        [string]$ReferenceHashFilePath = '',

        [Parameter(Mandatory = $false)]
        [string]$ExternalIocFilePath = '',

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [System.Security.SecureString]$VaultPassword = $null,

        [Parameter(Mandatory = $false)]
        [switch]$AllowResponseActions,

        [Parameter(Mandatory = $false)]
        [string]$CaseProfile = 'Default',

        [Parameter(Mandatory = $false)]
        [int]$MaxPreservationSizeMB = 0,

        [Parameter(Mandatory = $false)]
        [switch]$NoPreservation
    )

    if (-not $PSCmdlet.ShouldProcess("BunnyHunter Session", "Iniciar sesion forense de BunnyHunter")) {
        return
    }

    $null = Initialize-BunnyHunterSession `
        -ProjectRoot $ProjectRoot `
        -UseSyntheticData:$UseSyntheticData `
        -SyntheticDataPath $SyntheticDataPath `
        -ExpectedScriptSha256 $ExpectedScriptSha256 `
        -ReferenceHashFilePath $ReferenceHashFilePath `
        -ExternalIocFilePath $ExternalIocFilePath `
        -VaultPassword $VaultPassword `
        -AllowResponseActions:$AllowResponseActions `
        -CaseProfile $CaseProfile `
        -MaxPreservationSizeMB $MaxPreservationSizeMB `
        -NoPreservation:$NoPreservation


    $keepRunning = $true
    while ($keepRunning) {
        Show-BunnyHunterMenu
        $userChoice = Read-Host 'Seleccione una opcion [0-17, AUTO, RT, PERFIL]'
        $keepRunning = Invoke-BunnyHunterMenuOption -Selection $userChoice
    }
}
