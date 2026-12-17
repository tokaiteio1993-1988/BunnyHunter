#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Motor centralizado de codigos y mensajes de error para BunnyHunter (DFIR Toolkit).
.DESCRIPTION
    Carga config\ErrorCatalog.psd1 (con respaldo interno), clasifica excepciones .NET/CIM/Win32
    desenvolviendo ActionPreferenceStopException, muestra mensajes claros en espanol (codigo
    BH-XXXX + descripcion + accion recomendada + referencia a ERRORS.md) y conserva el detalle
    tecnico saneado en la bitacora audit\ y en cobertura incompleta.
#>

$Script:BHErrorCatalogCache = $null
$Script:BHErrorCatalogLoadFailed = $false

function Get-BHBuiltinErrorFallback {
    [CmdletBinding()]
    param()

    return @{
        'BH-1001' = @{ Category = 'Arranque y entorno'; Severity = 'Critical'; Title = 'Archivo critico del nucleo no encontrado'; Message = 'Falta un archivo esencial de src\core\ y BunnyHunter no puede iniciar.'; Action = 'Verifique que la carpeta del proyecto este completa.' }
        'BH-1114' = @{ Category = 'Configuracion y catalogos'; Severity = 'Warning'; Title = 'Catalogo de errores no disponible'; Message = 'No se pudo cargar config\ErrorCatalog.psd1; se usan los mensajes minimos integrados.'; Action = 'Restaure config\ErrorCatalog.psd1 desde una copia integra del repositorio.' }
        'BH-1209' = @{ Category = 'Sesion y menu'; Severity = 'Error'; Title = 'Error inesperado'; Message = 'Se produjo un error inesperado durante la operacion.'; Action = 'Revise el detalle tecnico en audit\audit_log.txt y consulte ERRORS.md.' }
    }
}

function Get-BHErrorCatalog {
    [CmdletBinding()]
    param(
        [switch]$ForceReload
    )

    if (-not $ForceReload -and $null -ne $Script:BHErrorCatalogCache) {
        return $Script:BHErrorCatalogCache
    }

    $root = ''
    if (Test-Path -LiteralPath 'variable:Script:BHProjectRoot') {
        $root = [string]$Script:BHProjectRoot
    }
    if ([string]::IsNullOrWhiteSpace($root) -and (Test-Path -LiteralPath 'variable:Script:BHSession') -and $null -ne $Script:BHSession) {
        if ($Script:BHSession.PSObject.Properties.Match('ProjectRoot').Count -gt 0) {
            $root = [string]$Script:BHSession.ProjectRoot
        }
    }
    if ([string]::IsNullOrWhiteSpace($root)) {
        $root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    }

    $catPath = Join-Path -Path $root -ChildPath 'config\ErrorCatalog.psd1'
    if (Test-Path -LiteralPath $catPath -PathType Leaf) {
        try {
            $data = Import-PowerShellDataFile -LiteralPath $catPath
            if ($null -ne $data -and $data.ContainsKey('Errors') -and $data['Errors'] -is [System.Collections.IDictionary]) {
                $Script:BHErrorCatalogCache = $data['Errors']
                $Script:BHErrorCatalogLoadFailed = $false
                return $Script:BHErrorCatalogCache
            }
        }
        catch {
            $Script:BHErrorCatalogLoadFailed = $true
            Write-Verbose ("No se pudo cargar ErrorCatalog.psd1: {0}" -f $_.Exception.Message)
        }
    }
    else {
        $Script:BHErrorCatalogLoadFailed = $true
    }

    $Script:BHErrorCatalogCache = Get-BHBuiltinErrorFallback
    return $Script:BHErrorCatalogCache
}

function Get-BHUnwrappedException {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [object]$ErrorObject
    )

    if ($null -eq $ErrorObject) { return $null }

    $ex = $null
    if ($ErrorObject -is [System.Management.Automation.ErrorRecord]) {
        $ex = $ErrorObject.Exception
    }
    elseif ($ErrorObject -is [System.Exception]) {
        $ex = $ErrorObject
    }
    else {
        return $null
    }

    # En PowerShell 5.1, -ErrorAction Stop envuelve errores no terminantes en ActionPreferenceStopException
    $guard = 0
    while ($null -ne $ex -and $guard -lt 8) {
        $guard++
        if ($ex -is [System.Management.Automation.ActionPreferenceStopException]) {
            if ($null -ne $ex.ErrorRecord -and $null -ne $ex.ErrorRecord.Exception) {
                $ex = $ex.ErrorRecord.Exception
                continue
            }
        }
        if ($ex -is [System.Reflection.TargetInvocationException] -and $null -ne $ex.InnerException) {
            $ex = $ex.InnerException
            continue
        }
        break
    }

    return $ex
}

function Resolve-BHExceptionCode {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [object]$ErrorObject,

        [Parameter(Mandatory = $false)]
        [string]$DefaultCode = 'BH-1209',

        [Parameter(Mandatory = $false)]
        [ValidateSet('General', 'Registry', 'Network', 'Firewall', 'Defender', 'Events', 'Crypto', 'Deobfuscation', 'Preservation', 'Response', 'Config')]
        [string]$Domain = 'General'
    )

    $ex = Get-BHUnwrappedException -ErrorObject $ErrorObject
    $msg = if ($null -ne $ex) { [string]$ex.Message } elseif ($null -ne $ErrorObject) { [string]$ErrorObject } else { '' }
    $fqid = if ($ErrorObject -is [System.Management.Automation.ErrorRecord]) { [string]$ErrorObject.FullyQualifiedErrorId } else { '' }

    # 1. Si el mensaje ya incluye un codigo [BH-XXXX], respetarlo
    $codeMatch = [regex]::Match($msg, '\[(BH-\d{4})\]')
    if ($codeMatch.Success) {
        return $codeMatch.Groups[1].Value
    }

    # 2. Restricciones de entorno (.NET / FIPS / CLM / Host no interactivo)
    if ($msg -imatch 'ConstrainedLanguage|CannotInvokeMethod.*Constrained|CreateInstance.*Constrained|Only core types are supported') {
        return 'BH-1005'
    }
    if ($msg -imatch 'Rfc2898DeriveBytes' -and $msg -imatch 'overload|argument count|sobrecarga|no se encontro') {
        return 'BH-1006'
    }
    if ($msg -imatch 'FIPS|Windows Platform FIPS') {
        return 'BH-1007'
    }
    if ($msg -imatch 'Read-Host' -or $fqid -imatch 'HostException|NonInteractive' -or ($msg -imatch 'non-interactive|no interactiv')) {
        return 'BH-1011'
    }
    if ($ex -is [System.Management.Automation.CommandNotFoundException] -or $fqid -imatch 'CommandNotFoundException') {
        return 'BH-1010'
    }

    # 3. Excepciones criptograficas y de regex
    if ($ex -is [System.Text.RegularExpressions.RegexMatchTimeoutException]) {
        return 'BH-1606'
    }
    if ($ex -is [System.Security.Cryptography.CryptographicException]) {
        return 'BH-1805'
    }

    # 4. Errores de rutas, permisos, bloqueos y disco
    if ($ex -is [System.IO.PathTooLongException] -or $msg -imatch 'PathTooLong|too long|demasiado larga|260') {
        return 'BH-1304'
    }
    if ($ex -is [System.ArgumentException] -and $msg -imatch 'Illegal characters in path|caracteres no validos|invalid characters') {
        return 'BH-1305'
    }

    $hresult = if ($null -ne $ex -and $ex.PSObject.Properties.Match('HResult').Count -gt 0) { [int]$ex.HResult } else { 0 }
    if ($hresult -in @(-2147024784, -2147024857) -or $msg -imatch 'There is not enough space|not enough space on the disk|espacio suficiente en el disco|disk full|media is write protected|protegido contra escritura') {
        return 'BH-1306'
    }
    if ($hresult -in @(-2147024864, -2147024863) -or $msg -imatch 'being used by another process|sharing violation|siendo utilizado por otro proceso|lock violation') {
        return 'BH-1303'
    }

    $isAccessDenied = ($ex -is [System.UnauthorizedAccessException]) -or
                      ($ex -is [System.Security.SecurityException]) -or
                      ($hresult -eq -2147024891) -or
                      ($msg -imatch 'Access is denied|Acceso denegado|Requested registry access is not allowed|no esta permitido el acceso solicitado al registro|UnauthorizedAccess')
    if ($isAccessDenied) {
        switch ($Domain) {
            'Registry' { return 'BH-1408' }
            'Defender' { return 'BH-1504' }
            'Events'   { return 'BH-1506' }
            'Firewall' { return 'BH-1503' }
            'Response' { return 'BH-1008' }
            default    { return 'BH-1302' }
        }
    }

    $isNotFound = ($ex -is [System.IO.FileNotFoundException]) -or
                  ($ex -is [System.IO.DirectoryNotFoundException]) -or
                  ($ex -is [System.Management.Automation.ItemNotFoundException]) -or
                  ($ex -is [System.IO.DriveNotFoundException])
    if ($isNotFound) {
        if ($Domain -eq 'Registry') { return 'BH-1408' }
        if ($Domain -eq 'Config') { return $DefaultCode }
        return 'BH-1301'
    }

    # 5. Errores CIM / WMI
    $typeName = if ($null -ne $ex) { $ex.GetType().FullName } else { '' }
    if ($typeName -imatch 'CimException|ManagementException' -or $msg -imatch 'Winmgmt|0x800410|Invalid namespace|espacio de nombres no valido|RPC server is unavailable') {
        switch ($Domain) {
            'Firewall' { return 'BH-1503' }
            'Defender' { return 'BH-1504' }
            'Network'  { return 'BH-1501' }
            default    { return 'BH-1401' }
        }
    }

    return $DefaultCode
}

function Get-BHErrorInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Code,

        [Parameter(Mandatory = $false)]
        [string]$Context = '',

        [Parameter(Mandatory = $false)]
        [string]$TechnicalDetail = ''
    )

    $catalog = Get-BHErrorCatalog
    $normCode = $Code.Trim().ToUpperInvariant()
    $entry = if ($catalog.ContainsKey($normCode)) {
        $catalog[$normCode]
    }
    elseif ($catalog.ContainsKey('BH-1209')) {
        $catalog['BH-1209']
    }
    else {
        @{
            Category = 'General'
            Severity = 'Error'
            Title    = 'Error operativo'
            Message  = 'Se produjo un error durante la operacion.'
            Action   = 'Consulte audit\audit_log.txt y ERRORS.md.'
        }
    }

    $safeContext = $Context
    $safeDetail  = $TechnicalDetail
    if (Get-Command -Name 'ConvertTo-BHSanitizedText' -ErrorAction SilentlyContinue) {
        if (-not [string]::IsNullOrWhiteSpace($safeContext)) { $safeContext = ConvertTo-BHSanitizedText -InputText $safeContext }
        if (-not [string]::IsNullOrWhiteSpace($safeDetail))  { $safeDetail  = ConvertTo-BHSanitizedText -InputText $safeDetail }
    }

    $msgText = [string]$entry.Message
    if (-not [string]::IsNullOrWhiteSpace($safeContext)) {
        $msgText = ("{0} ({1})" -f $msgText.TrimEnd('.'), $safeContext)
    }

    $docAnchor = ("ERRORS.md#{0}" -f $normCode.ToLowerInvariant())
    $displayLine = ("[{0}] {1}" -f $normCode, $msgText)
    $actionLine  = ("    Que hacer: {0} (Ver {1})" -f [string]$entry.Action, $docAnchor)
    $auditText   = if (-not [string]::IsNullOrWhiteSpace($safeDetail)) {
        ("[{0}] {1} | Detalle tecnico: {2}" -f $normCode, $msgText, $safeDetail)
    }
    else {
        $displayLine
    }

    return [PSCustomObject]@{
        Code            = $normCode
        Category        = [string]$entry.Category
        Severity        = [string]$entry.Severity
        Title           = [string]$entry.Title
        Message         = $msgText
        Action          = [string]$entry.Action
        DocAnchor       = $docAnchor
        DisplayLine     = $displayLine
        ActionLine      = $actionLine
        AuditText       = $auditText
        TechnicalDetail = $safeDetail
    }
}

function New-BHFormattedErrorString {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Code,

        [Parameter(Mandatory = $false)]
        [string]$Context = '',

        [Parameter(Mandatory = $false)]
        [string]$TechnicalDetail = ''
    )

    $info = Get-BHErrorInfo -Code $Code -Context $Context -TechnicalDetail $TechnicalDetail
    return ("{0} Que hacer: {1} (Ver {2})" -f $info.DisplayLine, $info.Action, $info.DocAnchor)
}

function Write-BHError {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Code,

        [Parameter(Mandatory = $false)]
        [string]$Context = '',

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [object]$ErrorObject = $null,

        [Parameter(Mandatory = $false)]
        [string]$TechnicalDetail = '',

        [Parameter(Mandatory = $false)]
        [ValidateSet('General', 'Registry', 'Network', 'Firewall', 'Defender', 'Events', 'Crypto', 'Deobfuscation', 'Preservation', 'Response', 'Config')]
        [string]$Domain = 'General',

        [Parameter(Mandatory = $false)]
        [switch]$AutoResolveCode,

        [Parameter(Mandatory = $false)]
        [switch]$SilentConsole,

        [Parameter(Mandatory = $false)]
        [string]$AuditOption = '',

        [Parameter(Mandatory = $false)]
        [string]$AuditModule = '',

        [Parameter(Mandatory = $false)]
        [string]$AuditFunction = '',

        [Parameter(Mandatory = $false)]
        [string]$AuditAction = '',

        [Parameter(Mandatory = $false)]
        [ValidateSet('Failed', 'Skipped', 'Cancelled', 'NO APLICADO')]
        [string]$AuditStatus = 'Failed',

        [Parameter(Mandatory = $false)]
        [string]$TargetArtifact = '',

        [Parameter(Mandatory = $false)]
        [switch]$RecordIncompleteCoverage
    )

    $effCode = $Code
    if ($AutoResolveCode -and $null -ne $ErrorObject) {
        $effCode = Resolve-BHExceptionCode -ErrorObject $ErrorObject -DefaultCode $Code -Domain $Domain
    }

    $rawTech = $TechnicalDetail
    if ([string]::IsNullOrWhiteSpace($rawTech) -and $null -ne $ErrorObject) {
        $unwrapped = Get-BHUnwrappedException -ErrorObject $ErrorObject
        if ($null -ne $unwrapped) {
            $rawTech = ("{0}: {1}" -f $unwrapped.GetType().Name, $unwrapped.Message)
        }
        else {
            $rawTech = [string]$ErrorObject
        }
    }

    $info = Get-BHErrorInfo -Code $effCode -Context $Context -TechnicalDetail $rawTech

    if (-not $SilentConsole) {
        $color = switch ($info.Severity) {
            'Critical' { 'Red' }
            'Error'    { 'Red' }
            default    { 'Yellow' }
        }
        try {
            Write-Host $info.DisplayLine -ForegroundColor $color
            Write-Host $info.ActionLine -ForegroundColor DarkGray
        }
        catch {
            Write-Verbose $info.DisplayLine
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($AuditModule) -and (Get-Command -Name 'Write-BHAuditEntry' -ErrorAction SilentlyContinue)) {
        $fnName = if ([string]::IsNullOrWhiteSpace($AuditFunction)) { 'Write-BHError' } else { $AuditFunction }
        $actTxt = if ([string]::IsNullOrWhiteSpace($AuditAction)) { $info.Title } else { $AuditAction }
        try {
            if ($AuditStatus -eq 'Skipped' -or $AuditStatus -eq 'Cancelled') {
                Write-BHAuditEntry `
                    -OptionSelected $AuditOption `
                    -Module $AuditModule `
                    -Function $fnName `
                    -ActionRequested $actTxt `
                    -Status $AuditStatus `
                    -SkippedOperation $actTxt `
                    -CancelOrDecisionReason $info.AuditText `
                    -TargetArtifact $TargetArtifact
            }
            else {
                Write-BHAuditEntry `
                    -OptionSelected $AuditOption `
                    -Module $AuditModule `
                    -Function $fnName `
                    -ActionRequested $actTxt `
                    -Status $AuditStatus `
                    -ErrorMessage $info.AuditText `
                    -TargetArtifact $TargetArtifact
            }
        }
        catch {
            Write-Verbose ("Error secundario al registrar auditoria: {0}" -f $_.Exception.Message)
        }
    }

    if ($RecordIncompleteCoverage -and (Get-Command -Name 'Add-BHIncompleteCoverageRecord' -ErrorAction SilentlyContinue)) {
        $covTarget = if ([string]::IsNullOrWhiteSpace($TargetArtifact)) { if ([string]::IsNullOrWhiteSpace($Context)) { $info.Title } else { $Context } } else { $TargetArtifact }
        $covMod = if ([string]::IsNullOrWhiteSpace($AuditModule)) { 'general' } else { $AuditModule }
        try {
            Add-BHIncompleteCoverageRecord -Target $covTarget -Reason $info.AuditText -Module $covMod
        }
        catch {
            Write-Verbose ("Error secundario al registrar cobertura incompleta: {0}" -f $_.Exception.Message)
        }
    }

    return $info
}

function Invoke-BHThrowError {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Code,

        [Parameter(Mandatory = $false)]
        [string]$Context = '',

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [object]$ErrorObject = $null,

        [Parameter(Mandatory = $false)]
        [string]$TechnicalDetail = '',

        [Parameter(Mandatory = $false)]
        [string]$AuditOption = '',

        [Parameter(Mandatory = $false)]
        [string]$AuditModule = '',

        [Parameter(Mandatory = $false)]
        [string]$AuditFunction = '',

        [Parameter(Mandatory = $false)]
        [string]$AuditAction = '',

        [Parameter(Mandatory = $false)]
        [string]$TargetArtifact = ''
    )

    $info = Write-BHError `
        -Code $Code `
        -Context $Context `
        -ErrorObject $ErrorObject `
        -TechnicalDetail $TechnicalDetail `
        -SilentConsole `
        -AuditOption $AuditOption `
        -AuditModule $AuditModule `
        -AuditFunction $AuditFunction `
        -AuditAction $AuditAction `
        -AuditStatus 'Failed' `
        -TargetArtifact $TargetArtifact

    throw ("{0} Que hacer: {1} (Ver {2})" -f $info.DisplayLine, $info.Action, $info.DocAnchor)
}
