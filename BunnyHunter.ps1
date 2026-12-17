#Requires -Version 5.1
<#
.SYNOPSIS
    BunnyHunter (DFIR Toolkit) - Herramienta Forense de Investigacion y Respuesta a Incidentes.
.DESCRIPTION
    Punto de entrada principal de BunnyHunter para Windows PowerShell 5.1.
    Importa los modulos de forma segura sin ejecutar ninguna accion automatica sobre
    el sistema al iniciar. Todas las operaciones de investigacion son de solo lectura.
.PARAMETER UseSyntheticData
    Si se especifica, BunnyHunter opera sobre el escenario de laboratorio sintetico (tests\SyntheticData) sin consultar las APIs en vivo del sistema operativo anfitrion.
.PARAMETER SyntheticDataPath
    Ruta opcional al archivo JSON de estado sintetico.
.PARAMETER NoInteractiveMenu
    Carga todos los modulos e inicializa la sesion sin entrar en el bucle Read-Host
    (util para automatizacion de informes de demostracion o pruebas).
.PARAMETER ExpectedScriptSha256
    Hash SHA-256 de referencia externo esperado para BunnyHunter.ps1 (ej. anotado desde estacion limpia).
.PARAMETER ReferenceHashFilePath
    Ruta a un fichero externo de hashes SHA-256 de referencia (ej. en USB de solo lectura)
    para validar la integridad de todos los modulos antes y durante la ejecucion.
.PARAMETER CaseProfile
    Perfil de caso de config\CaseProfiles.psd1. Por defecto, Default (generico).
.PARAMETER MaxPreservationSizeMB
    Tamano maximo de copia integra por archivo. Los mayores se guardan como huella parcial (PartialPreservation).
.PARAMETER NoPreservation
    La opcion [AUTO] no copia evidencias ni crea el ZIP.
.PARAMETER Update
    Descarga y aplica la ultima version oficial desde GitHub (tambien admite /update).
.PARAMETER ForceUpdate
    Fuerza la reescritura de los archivos aunque coincidan con la version remota.
.PARAMETER CheckUpdateOnly
    Comprueba si hay una version mas reciente en GitHub sin modificar archivos en disco.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$UseSyntheticData,

    [Parameter(Mandatory = $false)]
    [string]$SyntheticDataPath = '',

    [Parameter(Mandatory = $false)]
    [switch]$NoInteractiveMenu,

    [Parameter(Mandatory = $false)]
    [string]$ExpectedScriptSha256 = '',

    [Parameter(Mandatory = $false)]
    [string]$ReferenceHashFilePath = '',

    [Parameter(Mandatory = $false)]
    [string]$ExternalIocFilePath = '',

    [Parameter(Mandatory = $false)]
    [AllowNull()]
    [System.Security.SecureString]$VaultPassword = $null,

    # Habilita las opciones de mitigacion [11] Contencion y [12] Remediacion (siguen exigiendo AUTORIZAR).
    # Sin este parametro la sesion es estrictamente de solo lectura.
    [Parameter(Mandatory = $false)]
    [switch]$AllowResponseActions,

    [Parameter(Mandatory = $false)]
    [string]$CaseProfile = 'Default',

    [Parameter(Mandatory = $false)]
    [ValidateRange(0, 102400)]
    [int]$MaxPreservationSizeMB = 0,

    [Parameter(Mandatory = $false)]
    [switch]$NoPreservation,

    [Parameter(Mandatory = $false)]
    [switch]$Update,

    [Parameter(Mandatory = $false)]
    [switch]$ForceUpdate,

    [Parameter(Mandatory = $false)]
    [switch]$CheckUpdateOnly,

    [Parameter(Mandatory = $false, Position = 0, ValueFromRemainingArguments = $true)]
    [string[]]$CommandArgs = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Script:BHProjectRoot = $PSScriptRoot

$effectiveUpdate = [bool]$Update
$effectiveForceUpdate = [bool]$ForceUpdate
$effectiveCheckUpdateOnly = [bool]$CheckUpdateOnly

foreach ($rawArg in @($CommandArgs)) {
    if ([string]::IsNullOrWhiteSpace($rawArg)) { continue }
    $normArg = $rawArg.Trim().ToLowerInvariant()
    switch ($normArg) {
        '/update'       { $effectiveUpdate = $true }
        '-update'       { $effectiveUpdate = $true }
        '--update'      { $effectiveUpdate = $true }
        'update'        { $effectiveUpdate = $true }
        '/force'        { $effectiveForceUpdate = $true }
        '--force'       { $effectiveForceUpdate = $true }
        '/check-update' { $effectiveCheckUpdateOnly = $true }
        '--check-update'{ $effectiveCheckUpdateOnly = $true }
        default {
            $argErr = ("Argumento no reconocido: '{0}'. Use -Update o /update para actualizar BunnyHunter." -f $rawArg)
            Write-Host $argErr -ForegroundColor Red
            throw $argErr
        }
    }
}

if ($effectiveUpdate -or $effectiveCheckUpdateOnly) {
    $errorsScript = Join-Path -Path $Script:BHProjectRoot -ChildPath 'src\core\Errors.ps1'
    if (Test-Path -LiteralPath $errorsScript -PathType Leaf) {
        . $errorsScript
    }
    $updaterScript = Join-Path -Path $Script:BHProjectRoot -ChildPath 'src\core\Updater.ps1'
    if (-not (Test-Path -LiteralPath $updaterScript -PathType Leaf)) {
        $updErr = ("[BH-1001] Archivo critico del nucleo no encontrado: {0}. Que hacer: Verifique que la carpeta del proyecto este completa y vuelva a descargar el repositorio. (Ver ERRORS.md#bh-1001)" -f $updaterScript)
        Write-Host $updErr -ForegroundColor Red
        throw $updErr
    }
    . $updaterScript
    $null = Invoke-BHSelfUpdate -ProjectRoot $Script:BHProjectRoot -Force:$effectiveForceUpdate -CheckOnly:$effectiveCheckUpdateOnly -OfflineGuard:$UseSyntheticData
    return
}

# 0. Calculo de linea base (Baseline SHA-256 y Authenticode) ANTES de cargar los modulos
$Script:BHPreloadHashBaseline       = @{}
$Script:BHPreloadAuthenticodeStatus = @{}
$Script:BHPreloadTamperAlerts       = New-Object System.Collections.Generic.List[string]

$preloadCandidates = @(Microsoft.PowerShell.Management\Get-ChildItem -Path $Script:BHProjectRoot -Include '*.ps1','*.psd1' -File -Recurse -Force | Where-Object { $_.FullName -notmatch '\\(output|tools|tests)(\\|$)' })
$preloadSha = [System.Security.Cryptography.SHA256]::Create()
try {
    foreach ($pf in $preloadCandidates) {
        try {
            $pStream = New-Object System.IO.FileStream(
                $pf.FullName,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)
            )
            try {
                $pBytes = $preloadSha.ComputeHash($pStream)
                $pHex   = ([System.BitConverter]::ToString($pBytes)).Replace('-', '').ToUpperInvariant()
                $Script:BHPreloadHashBaseline[$pf.FullName] = $pHex
            }
            finally {
                $pStream.Dispose()
            }
        }
        catch {
            $Script:BHPreloadTamperAlerts.Add(("[BH-1003] Error al calcular baseline previo a carga para '{0}': {1}" -f $pf.FullName, $_.Exception.Message))
        }

        try {
            $aSig = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $pf.FullName -ErrorAction Stop
            $Script:BHPreloadAuthenticodeStatus[$pf.FullName] = [string]$aSig.Status
            if ($aSig.Status -notin @('Valid', 'NotSigned')) {
                $Script:BHPreloadTamperAlerts.Add(("[BH-1004] Firma Authenticode invalida antes de cargar modulo '{0}': Status={1}" -f $pf.FullName, $aSig.Status))
            }
        }
        catch {
            $Script:BHPreloadAuthenticodeStatus[$pf.FullName] = 'InspectionError'
        }
    }
}
finally {
    $preloadSha.Dispose()
}

if (-not [string]::IsNullOrWhiteSpace($ExpectedScriptSha256)) {
    $cleanExpected = ($ExpectedScriptSha256.Trim() -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    $entryFullPath = Join-Path -Path $Script:BHProjectRoot -ChildPath 'BunnyHunter.ps1'
    $actualEntryHash = if ($Script:BHPreloadHashBaseline.ContainsKey($entryFullPath)) { $Script:BHPreloadHashBaseline[$entryFullPath] } else { '' }
    if ($cleanExpected.Length -ne 64 -or $actualEntryHash -ne $cleanExpected) {
        $Script:BHPreloadTamperAlerts.Add(("[BH-1808] DISCREPANCIA DE HASH DE REFERENCIA EXTERNO en BunnyHunter.ps1: Esperado='{0}' vs Actual='{1}'" -f $ExpectedScriptSha256, $actualEntryHash))
    }
}

# 1. Carga ordenada del nucleo (Core)
$coreFiles = @(
    'src\core\Audit.ps1',
    'src\core\Errors.ps1',
    'src\core\Common.ps1',
    'src\core\Deobfuscation.ps1',
    'src\core\Updater.ps1',
    'src\core\Main.ps1'
)

foreach ($relPath in $coreFiles) {
    $fullPath = Join-Path -Path $Script:BHProjectRoot -ChildPath $relPath
    if (Test-Path -LiteralPath $fullPath) {
        . $fullPath
    }
    else {
        $coreErr = ("[BH-1001] Archivo critico del nucleo no encontrado: {0}. Que hacer: Verifique que la carpeta del proyecto este completa y vuelva a descargar el repositorio. (Ver ERRORS.md#bh-1001)" -f $fullPath)
        Write-Host $coreErr -ForegroundColor Red
        throw $coreErr
    }
}

# 2. Carga ordenada de los modulos de BunnyHunter (sin auto-ejecucion)
$moduleFiles = @(
    'src\modules\Inventory.ps1',
    'src\modules\Processes.ps1',
    'src\modules\Services.ps1',
    'src\modules\Persistence.ps1',
    'src\modules\PacketTools.ps1',
    'src\modules\Network.ps1',
    'src\modules\Firewall.ps1',
    'src\modules\Defender.ps1',
    'src\modules\Registry.ps1',
    'src\modules\Events.ps1',
    'src\modules\Files.ps1',
    'src\modules\Evidence.ps1',
    'src\modules\Archive.ps1',
    'src\modules\Correlation.ps1',
    'src\modules\Classification.ps1',
    'src\modules\ReportAnnex.ps1',
    'src\modules\Report.ps1',
    'src\modules\Containment.ps1',
    'src\modules\Remediation.ps1',
    'src\modules\Verification.ps1'
)

foreach ($relMod in $moduleFiles) {
    $fullModPath = Join-Path -Path $Script:BHProjectRoot -ChildPath $relMod
    if (Test-Path -LiteralPath $fullModPath) {
        . $fullModPath
    }
    else {
        # Un modulo ausente no se calcula en el baseline previo: se avisa expresamente en vez de omitirlo en silencio
        $Script:BHPreloadTamperAlerts.Add(("[BH-1002] Modulo esperado no encontrado en disco (funcionalidad omitida): {0}" -f $fullModPath))
    }
}

# 3. Inicio controlado (nunca ejecuta modulos de investigacion ni remediacion al arrancar)
try {
    if ($NoInteractiveMenu) {
        $null = Initialize-BunnyHunterSession `
            -ProjectRoot $Script:BHProjectRoot `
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
    }
    else {
        Start-BunnyHunter `
            -ProjectRoot $Script:BHProjectRoot `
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
    }
}
catch {
    if (Get-Command -Name 'Write-BHError' -ErrorAction SilentlyContinue) {
        $null = Write-BHError -Code 'BH-1209' -AutoResolveCode -Context 'Inicio de BunnyHunter' -ErrorObject $_
    }
    else {
        Write-Host ("[BH-1209] Error al iniciar BunnyHunter: {0} (Ver ERRORS.md#bh-1209)" -f $_.Exception.Message) -ForegroundColor Red
    }
    throw
}

