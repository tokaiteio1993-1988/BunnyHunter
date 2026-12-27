#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Carga del componente nativo de solo lectura (src\native\BunnyHunterNative.cs) y utilidades comunes
    de los modulos 'evasion', 'rootkit' y 'recovery'.
.DESCRIPTION
    El codigo C# se compila en memoria solo cuando un modulo lo necesita, y solo si su SHA-256 coincide con
    la linea base calculada al arrancar BunnyHunter (si alguien lo cambia durante la sesion, no se carga).
    Si no se puede cargar, las comprobaciones de bajo nivel se declaran NO VERIFICADO; nunca como limpias.
#>

$Script:BHNativeState = $null
$Script:BHEvasionCatalog = $null

function Import-BHNative {
    [CmdletBinding()]
    param()

    if ($null -ne $Script:BHNativeState) { return [bool]$Script:BHNativeState.Loaded }
    $state = [PSCustomObject]@{ Loaded = $false; Reason = ''; Sha256 = '' }
    $Script:BHNativeState = $state

    $root = if ((Test-Path -LiteralPath 'variable:Script:BHProjectRoot') -and -not [string]::IsNullOrWhiteSpace([string]$Script:BHProjectRoot)) { [string]$Script:BHProjectRoot } else { Split-Path -Parent (Split-Path -Parent $PSScriptRoot) }
    $csPath = Join-Path -Path $root -ChildPath 'src\native\BunnyHunterNative.cs'
    try {
        if ('BunnyHunter.Native.NtfsReader' -as [type]) {
            $state.Loaded = $true
            return $true
        }
        if ($ExecutionContext.SessionState.LanguageMode -ne [System.Management.Automation.PSLanguageMode]::FullLanguage) {
            throw ("PowerShell esta en modo de lenguaje {0}: no se permite compilar el componente nativo" -f $ExecutionContext.SessionState.LanguageMode)
        }
        if (-not (Test-Path -LiteralPath $csPath -PathType Leaf)) {
            throw ("Archivo no encontrado: {0}" -f $csPath)
        }
        $csFull = (Get-Item -LiteralPath $csPath -Force).FullName
        $bytes = [System.IO.File]::ReadAllBytes($csFull)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $state.Sha256 = ([System.BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '') }
        finally { $sha.Dispose() }

        # Se compilan exactamente los bytes cuyo hash se comprobo, no una segunda lectura del disco
        if ((Test-Path -LiteralPath 'variable:Script:BHPreloadHashBaseline') -and $null -ne $Script:BHPreloadHashBaseline -and $Script:BHPreloadHashBaseline.ContainsKey($csFull)) {
            if ([string]$Script:BHPreloadHashBaseline[$csFull] -ne $state.Sha256) {
                throw ("El componente nativo ha cambiado desde el arranque (esperado {0}, actual {1}); no se carga" -f $Script:BHPreloadHashBaseline[$csFull], $state.Sha256)
            }
        }
        $source = [System.Text.Encoding]::ASCII.GetString($bytes)
        Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop
        $state.Loaded = $true
        if (Get-Command -Name 'Write-BHAuditEntry' -ErrorAction SilentlyContinue) {
            Write-BHAuditEntry -Module 'native' -Function 'Import-BHNative' -ActionRequested 'Compilar componente nativo de solo lectura' -Status 'Completed' -Result ("SHA256={0}" -f $state.Sha256) -TargetArtifact $csFull
        }
    }
    catch {
        $state.Reason = $_.Exception.Message
        if (Get-Command -Name 'Write-BHError' -ErrorAction SilentlyContinue) {
            $null = Write-BHError -Code 'BH-2001' -Context $csPath -ErrorObject $_ -AuditModule 'native' -AuditFunction 'Import-BHNative' -AuditAction 'Compilar componente nativo' -AuditStatus 'Failed' -TargetArtifact $csPath -RecordIncompleteCoverage
        }
    }
    return [bool]$state.Loaded
}

function Get-BHEvasionCatalog {
    [CmdletBinding()]
    param()

    if ($null -ne $Script:BHEvasionCatalog) { return $Script:BHEvasionCatalog }
    $catalogPath = Join-Path -Path $Script:BHSession.ProjectRoot -ChildPath 'config\EvasionSignatures.psd1'
    try {
        if (-not (Test-Path -LiteralPath $catalogPath -PathType Leaf)) { throw ("Archivo no encontrado: {0}" -f $catalogPath) }
        $cat = Import-PowerShellDataFile -LiteralPath $catalogPath -ErrorAction Stop
        foreach ($k in @('GlobalHotPaths', 'ProfileHotPaths', 'Limits', 'RegistryChecks', 'PseudoProcessNames')) {
            if (-not $cat.ContainsKey($k)) { throw ("Clave {0} ausente en {1}" -f $k, $catalogPath) }
        }
        $Script:BHEvasionCatalog = $cat
        return $cat
    }
    catch {
        Invoke-BHThrowError -Code 'BH-2009' -Context $catalogPath -ErrorObject $_ -AuditModule 'evasion' -AuditFunction 'Get-BHEvasionCatalog' -AuditAction 'Cargar config\EvasionSignatures.psd1' -TargetArtifact $catalogPath
    }
}

function Resolve-BHPathTemplate {
    # Sustituye %SystemDrive%, %SystemRoot% y demas variables de entorno de una ruta del catalogo
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Template
    )
    $sysDrive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
    $sysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
    $p = $Template -replace '(?i)%SystemDrive%', $sysDrive.Replace('$', '$$') -replace '(?i)%SystemRoot%', $sysRoot.Replace('$', '$$')
    return [System.Environment]::ExpandEnvironmentVariables($p)
}

function Get-BHProfileDirectories {
    # Carpetas de perfil reales (ProfileList), no solo la del usuario que ejecuta la herramienta
    [CmdletBinding()]
    param()
    if (Get-Command -Name 'Get-BHUserProfileRoots' -ErrorAction SilentlyContinue) {
        return @(Get-BHUserProfileRoots)
    }
    $out = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction Stop)) {
            if ($k.PSChildName -notmatch '^S-1-5-21-') { continue }
            $pp = [string]$k.GetValue('ProfileImagePath', '')
            if ($pp -and (Test-Path -LiteralPath $pp -PathType Container)) { $out.Add($pp) }
        }
    }
    catch {
        Add-BHIncompleteCoverageRecord -Target 'ProfileList' -Reason $_.Exception.Message -Module 'native'
    }
    if ($out.Count -eq 0 -and $env:USERPROFILE) { $out.Add($env:USERPROFILE) }
    return @($out)
}

function New-BHLowLevelFinding {
    # Formato comun de los hallazgos de los modulos 'evasion' y 'rootkit'
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Module,
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][string]$Technique,
        [Parameter(Mandatory = $true)][ValidateSet('Alta', 'Media', 'Baja')][string]$Severity,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Target,
        [Parameter(Mandatory = $true)][string]$Detail,
        [string]$Mitre = '',
        [string]$Evidence = '',
        [ValidateSet('', 'SCAN_EVASION', 'ANTI_ANALYSIS', 'ROOTKIT_HIDING', 'SELF_DELETE_TRACES', 'ANTI_FORENSICS', 'LOGIC_BOMB')][string]$SignalGroup = '',
        [string]$TimestampUtc = '',
        [string]$Verification = 'Verificado'
    )
    return [PSCustomObject]@{
        Module       = $Module
        Category     = $Category
        Technique    = $Technique
        Severity     = $Severity
        Mitre        = $Mitre
        Target       = $Target
        Detail       = $Detail
        Evidence     = $Evidence
        SignalGroup  = $SignalGroup
        TimestampUtc = $TimestampUtc
        Verification = $Verification
    }
}

function ConvertTo-BHPrintablePath {
    # Muestra los caracteres invisibles o de control como <U+XXXX> para que el analista los vea
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Text
    )
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $Text.ToCharArray()) {
        $code = [int]$ch
        if ($code -lt 32 -or ($code -ge 0x7F -and $code -le 0x9F) -or ($code -ge 0x200B -and $code -le 0x200F) -or ($code -ge 0x202A -and $code -le 0x202E) -or ($code -ge 0x2060 -and $code -le 0x2069) -or $code -in @(0xFEFF, 0x3164, 0x2800, 0x115F, 0x1160, 0x00AD, 0x061C, 0x180E)) {
            $null = $sb.AppendFormat('<U+{0:X4}>', $code)
        }
        else {
            $null = $sb.Append($ch)
        }
    }
    return $sb.ToString()
}

function Get-BHEditDistance {
    # Distancia de Levenshtein acotada (para nombres que imitan binarios del sistema)
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$A,
        [Parameter(Mandatory = $true)][string]$B
    )
    $a1 = $A.ToLowerInvariant(); $b1 = $B.ToLowerInvariant()
    if ([Math]::Abs($a1.Length - $b1.Length) -gt 2) { return 99 }
    $prev = New-Object int[] ($b1.Length + 1)
    $cur = New-Object int[] ($b1.Length + 1)
    for ($j = 0; $j -le $b1.Length; $j++) { $prev[$j] = $j }
    for ($i = 1; $i -le $a1.Length; $i++) {
        $cur[0] = $i
        for ($j = 1; $j -le $b1.Length; $j++) {
            $cost = if ($a1[$i - 1] -eq $b1[$j - 1]) { 0 } else { 1 }
            $cur[$j] = [Math]::Min([Math]::Min($prev[$j] + 1, $cur[$j - 1] + 1), $prev[$j - 1] + $cost)
        }
        $tmp = $prev; $prev = $cur; $cur = $tmp
    }
    return $prev[$b1.Length]
}
