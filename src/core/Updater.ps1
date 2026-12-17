#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo de actualizacion oficial de BunnyHunter desde GitHub.
.DESCRIPTION
    Descarga de forma explicita la ultima release oficial (o la rama main si no hay
    releases publicadas) desde https://github.com/tokaiteio1993-1988/BunnyHunter.
    Valida URLs HTTPS permitidas, protege contra ZipSlip y binarios compilados,
    comprueba los hashes de docs\file_manifest.sha256, realiza copia de seguridad
    con reversion automatica y conserva intactas las carpetas output\ y .git\.
#>

function Get-BHUpdateConfig {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$ProjectRoot = ''
    )

    if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
        if (Test-Path -LiteralPath 'variable:Script:BHProjectRoot') {
            $ProjectRoot = [string]$Script:BHProjectRoot
        }
        else {
            $ProjectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
        }
    }

    $localVersion = '0.0.0'
    $cfgPath = Join-Path -Path $ProjectRoot -ChildPath 'config\BunnyHunter.Config.psd1'
    if (Test-Path -LiteralPath $cfgPath -PathType Leaf) {
        try {
            $cfg = Import-PowerShellDataFile -LiteralPath $cfgPath
            if ($null -ne $cfg -and $cfg.ContainsKey('Version') -and -not [string]::IsNullOrWhiteSpace([string]$cfg['Version'])) {
                $localVersion = [string]$cfg['Version']
            }
        }
        catch {
            Write-Verbose ("No se pudo leer la version local: {0}" -f $_.Exception.Message)
        }
    }

    return [PSCustomObject]@{
        ProjectRoot         = $ProjectRoot
        RepoUrl             = 'https://github.com/tokaiteio1993-1988/BunnyHunter'
        RepoOwner           = 'tokaiteio1993-1988'
        RepoName            = 'BunnyHunter'
        DefaultBranch       = 'main'
        LocalVersion        = $localVersion
        AllowedHosts        = @('github.com', 'api.github.com', 'codeload.github.com', 'objects.githubusercontent.com')
        ForbiddenExtensions = @('.exe', '.dll', '.sys', '.com', '.msi', '.scr', '.cpl', '.ocx')
    }
}

function Test-BHAllowedUpdateUrl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Url,

        [Parameter(Mandatory = $false)]
        [string[]]$AllowedHosts = @('github.com', 'api.github.com', 'codeload.github.com', 'objects.githubusercontent.com')
    )

    if ([string]::IsNullOrWhiteSpace($Url)) { return $false }

    $uri = $null
    if (-not [System.Uri]::TryCreate($Url.Trim(), [System.UriKind]::Absolute, [ref]$uri)) {
        return $false
    }
    if ($uri.Scheme -ne 'https') {
        return $false
    }

    $hostLower = $uri.Host.ToLowerInvariant()
    return ($AllowedHosts -contains $hostLower)
}

function Invoke-BHThrowUpdateError {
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
        [string]$TargetArtifact = ''
    )

    if (Get-Command -Name 'Write-BHError' -ErrorAction SilentlyContinue) {
        $info = Write-BHError `
            -Code $Code `
            -Context $Context `
            -ErrorObject $ErrorObject `
            -TechnicalDetail $TechnicalDetail `
            -AuditModule 'updater' `
            -AuditFunction 'Invoke-BHSelfUpdate' `
            -AuditAction 'Actualizacion desde GitHub' `
            -TargetArtifact $TargetArtifact
        throw $info.DisplayLine
    }

    $detail = if (-not [string]::IsNullOrWhiteSpace($TechnicalDetail)) {
        $TechnicalDetail
    }
    elseif ($null -ne $ErrorObject) {
        if ($ErrorObject -is [System.Management.Automation.ErrorRecord]) { $ErrorObject.Exception.Message }
        elseif ($ErrorObject -is [System.Exception]) { $ErrorObject.Message }
        else { [string]$ErrorObject }
    }
    else {
        ''
    }

    $msg = if ([string]::IsNullOrWhiteSpace($detail)) {
        ("[{0}] {1}" -f $Code, $Context)
    }
    else {
        ("[{0}] {1} ({2})" -f $Code, $Context, $detail)
    }
    Write-Host $msg -ForegroundColor Red
    throw $msg
}

function Get-BHLatestReleaseInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$LocalVersion,

        [Parameter(Mandatory = $false)]
        [string]$Branch = 'main'
    )

    $cfg = Get-BHUpdateConfig
    $apiUrl = ("https://api.github.com/repos/{0}/{1}/releases/latest" -f $cfg.RepoOwner, $cfg.RepoName)
    $fallbackUrl = ("https://github.com/{0}/{1}/archive/refs/heads/{2}.zip" -f $cfg.RepoOwner, $cfg.RepoName, $Branch)

    try {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    }
    catch {
        Write-Verbose ("No se pudo ajustar SecurityProtocol: {0}" -f $_.Exception.Message)
    }

    $headers = @{
        'User-Agent' = ("BunnyHunter-Updater/{0}" -f $LocalVersion)
        'Accept'     = 'application/vnd.github+json'
    }

    try {
        $release = Invoke-RestMethod -Uri $apiUrl -Headers $headers -TimeoutSec 20 -UseBasicParsing -ErrorAction Stop
        if ($null -ne $release) {
            $hasTag = ($release.PSObject.Properties.Match('tag_name').Count -gt 0)
            $hasZip = ($release.PSObject.Properties.Match('zipball_url').Count -gt 0)
            if ($hasTag -and $hasZip) {
                $tagName = [string]$release.tag_name
                $zipballUrl = [string]$release.zipball_url
                if (-not [string]::IsNullOrWhiteSpace($tagName) -and (Test-BHAllowedUpdateUrl -Url $zipballUrl -AllowedHosts $cfg.AllowedHosts)) {
                    return [PSCustomObject]@{
                        Source        = ("Release {0}" -f $tagName)
                        RemoteVersion = ($tagName -replace '^[vV]', '')
                        DownloadUrl   = $zipballUrl
                        IsRelease     = $true
                    }
                }
            }
        }
    }
    catch {
        $statusCode = $null
        if ($null -ne $_.Exception -and $null -ne $_.Exception.PSObject.Properties['Response'] -and $null -ne $_.Exception.Response) {
            try { $statusCode = [int]$_.Exception.Response.StatusCode } catch { $statusCode = $null }
        }
        if ($statusCode -in @(403, 404)) {
            return [PSCustomObject]@{
                Source        = ("Rama {0}" -f $Branch)
                RemoteVersion = ''
                DownloadUrl   = $fallbackUrl
                IsRelease     = $false
            }
        }
        throw ("[BH-1916] Error consultando GitHub API ({0}): {1}" -f $apiUrl, $_.Exception.Message)
    }

    return [PSCustomObject]@{
        Source        = ("Rama {0}" -f $Branch)
        RemoteVersion = ''
        DownloadUrl   = $fallbackUrl
        IsRelease     = $false
    }
}

function Expand-BHUpdateArchiveSafe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ZipPath,

        [Parameter(Mandatory = $true)]
        [string]$DestinationDir
    )

    if (-not (Test-Path -LiteralPath $ZipPath -PathType Leaf)) {
        throw ("[BH-1917] Archivo ZIP de actualizacion no encontrado: {0}" -f $ZipPath)
    }

    $cfg = Get-BHUpdateConfig
    Add-Type -AssemblyName System.IO.Compression.FileSystem

    $null = New-Item -Path $DestinationDir -ItemType Directory -Force
    $destFull = [System.IO.Path]::GetFullPath($DestinationDir)
    if (-not $destFull.EndsWith([System.IO.Path]::DirectorySeparatorChar)) {
        $destFull += [System.IO.Path]::DirectorySeparatorChar
    }

    $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($entry in $zip.Entries) {
            $relEntry = ([string]$entry.FullName).Replace('/', '\').TrimStart('\')
            if ([string]::IsNullOrWhiteSpace($relEntry)) { continue }
            if ([System.IO.Path]::IsPathRooted($relEntry)) {
                throw ("[BH-1917] Ruta absoluta no permitida en paquete ZIP: {0}" -f $entry.FullName)
            }

            $targetPath = [System.IO.Path]::GetFullPath((Join-Path -Path $destFull -ChildPath $relEntry))
            $destBaseNoSlash = $destFull.TrimEnd([System.IO.Path]::DirectorySeparatorChar)
            if (-not $targetPath.StartsWith($destFull, [System.StringComparison]::OrdinalIgnoreCase) -and -not $targetPath.Equals($destBaseNoSlash, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw ("[BH-1917] Ruta fuera de destino detectada en paquete ZIP (ZipSlip): {0}" -f $entry.FullName)
            }

            if ([string]::IsNullOrEmpty($entry.Name)) {
                $null = New-Item -Path $targetPath -ItemType Directory -Force
                continue
            }

            $ext = [System.IO.Path]::GetExtension($entry.Name).ToLowerInvariant()
            if ($cfg.ForbiddenExtensions -contains $ext) {
                throw ("[BH-1917] Extension binaria no permitida en paquete fuente ({0}): {1}" -f $ext, $entry.FullName)
            }

            $parentDir = Split-Path -Parent $targetPath
            if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir -PathType Container)) {
                $null = New-Item -Path $parentDir -ItemType Directory -Force
            }

            $inStream = $entry.Open()
            try {
                $outStream = [System.IO.File]::Open($targetPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                try {
                    $inStream.CopyTo($outStream)
                }
                finally {
                    $outStream.Dispose()
                }
            }
            finally {
                $inStream.Dispose()
            }
        }
    }
    finally {
        $zip.Dispose()
    }

    $extractedRoot = ''
    if (Test-Path -LiteralPath (Join-Path -Path $destFull -ChildPath 'BunnyHunter.ps1') -PathType Leaf) {
        $extractedRoot = $destFull.TrimEnd([System.IO.Path]::DirectorySeparatorChar)
    }
    else {
        $subDirs = @(Get-ChildItem -LiteralPath $destFull -Directory -Force | Where-Object { Test-Path -LiteralPath (Join-Path -Path $_.FullName -ChildPath 'BunnyHunter.ps1') -PathType Leaf })
        if ($subDirs.Count -eq 1) {
            $extractedRoot = $subDirs[0].FullName
        }
        else {
            throw '[BH-1917] El paquete ZIP no contiene una estructura valida de BunnyHunter (falta BunnyHunter.ps1).'
        }
    }

    foreach ($reqRel in @('config\BunnyHunter.Config.psd1', 'src\core\Main.ps1')) {
        if (-not (Test-Path -LiteralPath (Join-Path -Path $extractedRoot -ChildPath $reqRel) -PathType Leaf)) {
            throw ("[BH-1917] Paquete incompleto: falta {0}" -f $reqRel)
        }
    }

    return $extractedRoot
}

function Test-BHUpdatePackageManifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ExtractedRoot
    )

    $manifestPath = Join-Path -Path $ExtractedRoot -ChildPath 'docs\file_manifest.sha256'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        return 0
    }

    $rootFull = [System.IO.Path]::GetFullPath($ExtractedRoot)
    if (-not $rootFull.EndsWith([System.IO.Path]::DirectorySeparatorChar)) {
        $rootFull += [System.IO.Path]::DirectorySeparatorChar
    }

    $lines = Get-Content -LiteralPath $manifestPath -ErrorAction Stop
    $verified = 0
    foreach ($rawLine in $lines) {
        if ([string]::IsNullOrWhiteSpace($rawLine)) { continue }
        $m = [regex]::Match($rawLine, '^([0-9A-Fa-f]{64})\s{2}(.+)$')
        if (-not $m.Success) {
            throw ("[BH-1918] Linea invalida en docs\file_manifest.sha256: {0}" -f $rawLine)
        }

        $expectedHash = $m.Groups[1].Value.ToUpperInvariant()
        $relNorm = $m.Groups[2].Value.Trim().Replace('/', '\').TrimStart('\')
        $targetFull = [System.IO.Path]::GetFullPath((Join-Path -Path $rootFull -ChildPath $relNorm))
        if (-not $targetFull.StartsWith($rootFull, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw ("[BH-1918] Ruta fuera de raiz en manifiesto: {0}" -f $relNorm)
        }
        if (-not (Test-Path -LiteralPath $targetFull -PathType Leaf)) {
            throw ("[BH-1918] Archivo declarado en manifiesto ausente en el paquete: {0}" -f $relNorm)
        }

        $actualHash = (Get-FileHash -LiteralPath $targetFull -Algorithm SHA256).Hash.ToUpperInvariant()
        if ($actualHash -ne $expectedHash) {
            throw ("[BH-1918] Discrepancia SHA-256 en paquete descargado para {0}: esperado {1}, actual {2}" -f $relNorm, $expectedHash, $actualHash)
        }
        $verified++
    }

    return $verified
}

function Invoke-BHSelfUpdate {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$ProjectRoot = '',

        [Parameter(Mandatory = $false)]
        [string]$Branch = 'main',

        [Parameter(Mandatory = $false)]
        [switch]$Force,

        [Parameter(Mandatory = $false)]
        [switch]$CheckOnly,

        [Parameter(Mandatory = $false)]
        [string]$LocalPackagePath = '',

        [Parameter(Mandatory = $false)]
        [switch]$OfflineGuard
    )

    $cfg = Get-BHUpdateConfig -ProjectRoot $ProjectRoot
    $rootFull = [System.IO.Path]::GetFullPath($cfg.ProjectRoot)
    if (-not $rootFull.EndsWith([System.IO.Path]::DirectorySeparatorChar)) {
        $rootFull += [System.IO.Path]::DirectorySeparatorChar
    }

    $workRoot = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('BunnyHunter_Update_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $stagingDir = Join-Path -Path $workRoot -ChildPath 'staging'
    $backupDir = Join-Path -Path $workRoot -ChildPath 'backup'
    $null = New-Item -Path $stagingDir -ItemType Directory -Force
    $null = New-Item -Path $backupDir -ItemType Directory -Force

    try {
        $sourceLabel = ''
        $remoteVersion = ''
        $zipPath = ''

        if (-not [string]::IsNullOrWhiteSpace($LocalPackagePath)) {
            if (-not (Test-Path -LiteralPath $LocalPackagePath -PathType Leaf)) {
                Invoke-BHThrowUpdateError -Code 'BH-1917' -Context 'Paquete de actualizacion local no encontrado' -TechnicalDetail $LocalPackagePath -TargetArtifact $LocalPackagePath
            }
            $zipPath = $LocalPackagePath
            $sourceLabel = ("Paquete local ({0})" -f (Split-Path -Leaf $LocalPackagePath))
        }
        else {
            if ($OfflineGuard) {
                Invoke-BHThrowUpdateError -Code 'BH-1916' -Context 'Actualizacion remota bloqueada en modo sintetico/offline' -TechnicalDetail 'Use -LocalPackagePath o ejecute sin -UseSyntheticData' -TargetArtifact $cfg.RepoUrl
            }

            Write-Host ("[i] Consultando ultima version oficial en {0}..." -f $cfg.RepoUrl) -ForegroundColor Cyan
            try {
                $relInfo = Get-BHLatestReleaseInfo -LocalVersion $cfg.LocalVersion -Branch $Branch
            }
            catch {
                Invoke-BHThrowUpdateError -Code 'BH-1916' -Context 'Error al consultar GitHub' -ErrorObject $_ -TargetArtifact $cfg.RepoUrl
            }

            if (-not (Test-BHAllowedUpdateUrl -Url $relInfo.DownloadUrl -AllowedHosts $cfg.AllowedHosts)) {
                Invoke-BHThrowUpdateError -Code 'BH-1916' -Context 'URL de descarga fuera de los dominios oficiales permitidos' -TechnicalDetail $relInfo.DownloadUrl -TargetArtifact $relInfo.DownloadUrl
            }

            $sourceLabel = $relInfo.Source
            $remoteVersion = $relInfo.RemoteVersion
            $zipPath = Join-Path -Path $workRoot -ChildPath 'bunnyhunter_update.zip'

            Write-Host ("[i] Descargando paquete ({0})..." -f $sourceLabel) -ForegroundColor Cyan
            $dlHeaders = @{ 'User-Agent' = ("BunnyHunter-Updater/{0}" -f $cfg.LocalVersion) }
            try {
                Invoke-WebRequest -Uri $relInfo.DownloadUrl -OutFile $zipPath -Headers $dlHeaders -TimeoutSec 60 -UseBasicParsing -ErrorAction Stop
            }
            catch {
                Invoke-BHThrowUpdateError -Code 'BH-1916' -Context 'Fallo la descarga del paquete ZIP desde GitHub' -ErrorObject $_ -TargetArtifact $relInfo.DownloadUrl
            }
        }

        $extractedRoot = ''
        try {
            $extractedRoot = Expand-BHUpdateArchiveSafe -ZipPath $zipPath -DestinationDir $stagingDir
        }
        catch {
            Invoke-BHThrowUpdateError -Code 'BH-1917' -Context 'Paquete ZIP invalido o inseguro' -ErrorObject $_ -TargetArtifact $zipPath
        }

        $verifiedCount = 0
        try {
            $verifiedCount = Test-BHUpdatePackageManifest -ExtractedRoot $extractedRoot
        }
        catch {
            Invoke-BHThrowUpdateError -Code 'BH-1918' -Context 'Fallo la verificacion SHA-256 del paquete descargado' -ErrorObject $_ -TargetArtifact $extractedRoot
        }

        if ([string]::IsNullOrWhiteSpace($remoteVersion)) {
            $newCfgPath = Join-Path -Path $extractedRoot -ChildPath 'config\BunnyHunter.Config.psd1'
            if (Test-Path -LiteralPath $newCfgPath -PathType Leaf) {
                try {
                    $newCfg = Import-PowerShellDataFile -LiteralPath $newCfgPath
                    if ($null -ne $newCfg -and $newCfg.ContainsKey('Version')) {
                        $remoteVersion = [string]$newCfg['Version']
                    }
                }
                catch {
                    $remoteVersion = $cfg.LocalVersion
                }
            }
        }
        if ([string]::IsNullOrWhiteSpace($remoteVersion)) { $remoteVersion = $cfg.LocalVersion }

        $extractedFull = [System.IO.Path]::GetFullPath($extractedRoot)
        if (-not $extractedFull.EndsWith([System.IO.Path]::DirectorySeparatorChar)) {
            $extractedFull += [System.IO.Path]::DirectorySeparatorChar
        }

        $candidateFiles = New-Object System.Collections.Generic.List[object]
        foreach ($srcFile in @(Get-ChildItem -LiteralPath $extractedRoot -Recurse -File -Force)) {
            $rel = $srcFile.FullName.Substring($extractedFull.Length)
            if ($rel -match '^(?:\.git|output)(?:\\|$)') { continue }
            $leaf = $srcFile.Name
            if ($leaf -eq '.env' -or $leaf -eq 'Revert-BHContainment.ps1' -or $leaf -like '*.private.psd1' -or $leaf -like '*.aes') { continue }

            $dstPath = Join-Path -Path $rootFull -ChildPath $rel
            $exists = Test-Path -LiteralPath $dstPath -PathType Leaf
            $changed = $true
            if ($exists) {
                $srcHash = (Get-FileHash -LiteralPath $srcFile.FullName -Algorithm SHA256).Hash
                $dstHash = (Get-FileHash -LiteralPath $dstPath -Algorithm SHA256).Hash
                $changed = ($srcHash -ne $dstHash)
            }
            $candidateFiles.Add([PSCustomObject]@{
                RelativePath = $rel
                SourcePath   = $srcFile.FullName
                DestPath     = $dstPath
                Exists       = $exists
                Changed      = $changed
            })
        }

        $changedList = @($candidateFiles | Where-Object { $_.Changed })
        if ($changedList.Count -eq 0 -and -not $Force) {
            Write-Host ("[+] BunnyHunter ya esta actualizado (version {0}, origen: {1}, {2} archivos verificados con SHA-256)." -f $cfg.LocalVersion, $sourceLabel, $verifiedCount) -ForegroundColor Green
            return [PSCustomObject]@{
                Updated               = $false
                AlreadyUpToDate       = $true
                UpdateAvailable       = $false
                LocalVersion          = $cfg.LocalVersion
                RemoteVersion         = $remoteVersion
                Source                = $sourceLabel
                VerifiedManifestFiles = $verifiedCount
                PendingFiles          = 0
                FilesUpdated          = 0
                FilesAdded            = 0
            }
        }

        if ($CheckOnly) {
            Write-Host ("[i] Actualizacion disponible ({0}): version local {1} -> remota {2} ({3} archivo(s) con cambios; {4} verificados con SHA-256)." -f $sourceLabel, $cfg.LocalVersion, $remoteVersion, $changedList.Count, $verifiedCount) -ForegroundColor Yellow
            return [PSCustomObject]@{
                Updated               = $false
                AlreadyUpToDate       = $false
                UpdateAvailable       = $true
                LocalVersion          = $cfg.LocalVersion
                RemoteVersion         = $remoteVersion
                Source                = $sourceLabel
                VerifiedManifestFiles = $verifiedCount
                PendingFiles          = $changedList.Count
                FilesUpdated          = 0
                FilesAdded            = 0
            }
        }

        $toApply = if ($Force) { @($candidateFiles) } else { $changedList }
        $backedUp = New-Object System.Collections.Generic.List[object]
        $createdNew = New-Object System.Collections.Generic.List[string]
        $updatedCount = 0
        $addedCount = 0

        try {
            foreach ($item in $toApply) {
                $dstParent = Split-Path -Parent $item.DestPath
                if (-not (Test-Path -LiteralPath $dstParent -PathType Container)) {
                    $null = New-Item -Path $dstParent -ItemType Directory -Force
                }

                if ($item.Exists) {
                    $bakPath = Join-Path -Path $backupDir -ChildPath $item.RelativePath
                    $bakParent = Split-Path -Parent $bakPath
                    if (-not (Test-Path -LiteralPath $bakParent -PathType Container)) {
                        $null = New-Item -Path $bakParent -ItemType Directory -Force
                    }
                    Copy-Item -LiteralPath $item.DestPath -Destination $bakPath -Force
                    $dstInfo = Get-Item -LiteralPath $item.DestPath -Force
                    $wasReadOnly = $dstInfo.IsReadOnly
                    if ($wasReadOnly) { $dstInfo.IsReadOnly = $false }
                    $backedUp.Add([PSCustomObject]@{ DestPath = $item.DestPath; BackupPath = $bakPath; WasReadOnly = $wasReadOnly })
                    Copy-Item -LiteralPath $item.SourcePath -Destination $item.DestPath -Force
                    $updatedCount++
                }
                else {
                    Copy-Item -LiteralPath $item.SourcePath -Destination $item.DestPath -Force
                    $createdNew.Add($item.DestPath)
                    $addedCount++
                }
            }
        }
        catch {
            $applyErr = $_
            foreach ($newFile in $createdNew) {
                try {
                    if (Test-Path -LiteralPath $newFile -PathType Leaf) {
                        $nf = Get-Item -LiteralPath $newFile -Force
                        if ($nf.IsReadOnly) { $nf.IsReadOnly = $false }
                        Remove-Item -LiteralPath $newFile -Force
                    }
                }
                catch { Write-Verbose ("Rollback: no se pudo borrar {0}" -f $newFile) }
            }
            foreach ($bak in $backedUp) {
                try {
                    if (Test-Path -LiteralPath $bak.DestPath -PathType Leaf) {
                        $df = Get-Item -LiteralPath $bak.DestPath -Force
                        if ($df.IsReadOnly) { $df.IsReadOnly = $false }
                    }
                    Copy-Item -LiteralPath $bak.BackupPath -Destination $bak.DestPath -Force
                    if ($bak.WasReadOnly) {
                        (Get-Item -LiteralPath $bak.DestPath -Force).IsReadOnly = $true
                    }
                }
                catch { Write-Verbose ("Rollback: no se pudo restaurar {0}" -f $bak.DestPath) }
            }
            Invoke-BHThrowUpdateError -Code 'BH-1919' -Context 'Error al aplicar los archivos de actualizacion (se revirtieron los cambios)' -ErrorObject $applyErr -TargetArtifact $cfg.ProjectRoot
        }

        Write-Host ("[+] Actualizacion completada ({0}): {1} -> {2}" -f $sourceLabel, $cfg.LocalVersion, $remoteVersion) -ForegroundColor Green
        Write-Host ("    Archivos verificados SHA-256: {0} | Actualizados: {1} | Nuevos: {2}" -f $verifiedCount, $updatedCount, $addedCount) -ForegroundColor Gray
        Write-Host "    Las carpetas output\ y .git\ se han conservado intactas." -ForegroundColor Gray

        return [PSCustomObject]@{
            Updated               = $true
            AlreadyUpToDate       = $false
            UpdateAvailable       = $true
            LocalVersion          = $cfg.LocalVersion
            RemoteVersion         = $remoteVersion
            Source                = $sourceLabel
            VerifiedManifestFiles = $verifiedCount
            PendingFiles          = $changedList.Count
            FilesUpdated          = $updatedCount
            FilesAdded            = $addedCount
        }
    }
    finally {
        try {
            if (Test-Path -LiteralPath $workRoot -PathType Container) {
                Get-ChildItem -LiteralPath $workRoot -Recurse -File -Force | ForEach-Object {
                    if ($_.IsReadOnly) { $_.IsReadOnly = $false }
                }
                Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        catch {
            Write-Verbose ("No se pudo limpiar la carpeta temporal {0}: {1}" -f $workRoot, $_.Exception.Message)
        }
    }
}
