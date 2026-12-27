#Requires -Version 5.1
Set-StrictMode -Version Latest

if (-not (Test-Path 'variable:Script:BHSelfHashBaseline') -or $null -eq $Script:BHSelfHashBaseline) {
    $Script:BHSelfHashBaseline = @{}
}
if ((Test-Path 'variable:Script:BHPreloadHashBaseline') -and $null -ne $Script:BHPreloadHashBaseline) {
    foreach ($preloadKvp in $Script:BHPreloadHashBaseline.GetEnumerator()) {
        $Script:BHSelfHashBaseline[$preloadKvp.Key] = $preloadKvp.Value
    }
}

$Script:BHTrustedGeneratedOutputs  = @{}
$Script:BHShieldPasswordSalt       = $null
$Script:BHShieldPasswordVerifier   = $null
$Script:BHShieldPasswordIterations = 210000
$Script:BHReadOnlyShieldArmed      = $false

<#
.SYNOPSIS
    Funciones auxiliares seguras de solo lectura para BunnyHunter (DFIR Toolkit).
.DESCRIPTION
    Proporciona utilidades para exportacion dual TXT/CSV, calculo de hashes SHA-256,
    inspeccion estatica de cabeceras PE y Magic Bytes, calculo de entropia de Shannon
    y verificacion de firmas Authenticode sin ejecutar muestras ni alterar archivos.
#>

function Write-BHSectionHeader {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Title,

        [Parameter(Mandatory = $false)]
        [string]$Subtitle = ''
    )

    Write-Host ""
    Write-Host ("=" * 78) -ForegroundColor Cyan
    Write-Host (" [BunnyHunter | DFIR Toolkit] {0}" -f $Title) -ForegroundColor Cyan
    if (-not [string]::IsNullOrWhiteSpace($Subtitle)) {
        Write-Host (" {0}" -f $Subtitle) -ForegroundColor Gray
    }
    Write-Host ("=" * 78) -ForegroundColor Cyan
}

function Test-BHIsAdmin {
    [CmdletBinding()]
    param()

    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

function Export-BHTxtAndCsv {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$Data,

        [Parameter(Mandatory = $true)]
        [string]$BaseName,

        [Parameter(Mandatory = $true)]
        [string]$DestinationDir,

        [Parameter(Mandatory = $false)]
        [string]$ModuleName = 'common'
    )

    try {
        if (-not (Test-Path -LiteralPath $DestinationDir)) {
            $null = New-Item -Path $DestinationDir -ItemType Directory -Force -ErrorAction Stop
        }

        $csvPath = Join-Path -Path $DestinationDir -ChildPath ("{0}.csv" -f $BaseName)
        $txtPath = Join-Path -Path $DestinationDir -ChildPath ("{0}.txt" -f $BaseName)

        $items = @($Data)
        foreach ($outF in @($csvPath, $txtPath)) {
            if (Test-Path -LiteralPath $outF -PathType Leaf) {
                $null = Set-BHVerifiedFileAttribute -FilePath $outF -ResetToNormal -ModuleName $ModuleName
            }
        }
        if ($items.Count -gt 0) {
            $items | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding ASCII -ErrorAction Stop
            $txtContent = ($items | Format-List * | Out-String -Width 4096)
            Set-Content -LiteralPath $txtPath -Value $txtContent -Encoding ASCII -ErrorAction Stop
        }
        else {
            Set-Content -LiteralPath $csvPath -Value '"Status","Message"' -Encoding ASCII -ErrorAction Stop
            Add-Content -LiteralPath $csvPath -Value '"Empty","Sin registros encontrados durante la consulta"' -Encoding ASCII -ErrorAction Stop
            Set-Content -LiteralPath $txtPath -Value 'Sin registros encontrados durante la consulta.' -Encoding ASCII -ErrorAction Stop
        }

        Register-BHTrustedOutputArtifact -FilePath $csvPath
        Register-BHTrustedOutputArtifact -FilePath $txtPath

        if (Get-Command -Name 'Write-BHAuditEntry' -ErrorAction SilentlyContinue) {
            Write-BHAuditEntry `
                -Module $ModuleName `
                -Function 'Export-BHTxtAndCsv' `
                -ActionRequested ("Exportar resultados '{0}' a TXT y CSV" -f $BaseName) `
                -Status 'Completed' `
                -Result ("CSV: {0} | TXT: {1} ({2} elementos)" -f $csvPath, $txtPath, $items.Count) `
                -TargetArtifact $csvPath
        }

        return [PSCustomObject]@{
            CsvPath   = $csvPath
            TxtPath   = $txtPath
            ItemCount = $items.Count
        }
    }
    catch {
        $null = Write-BHError `
            -Code 'BH-1307' `
            -AutoResolveCode `
            -Context ("Archivo '{0}' en '{1}'" -f $BaseName, $DestinationDir) `
            -ErrorObject $_ `
            -AuditModule $ModuleName `
            -AuditFunction 'Export-BHTxtAndCsv' `
            -AuditAction ("Exportar resultados '{0}' a TXT y CSV" -f $BaseName) `
            -AuditStatus 'Failed' `
            -TargetArtifact $DestinationDir `
            -RecordIncompleteCoverage
        return $null
    }
}

function Import-BHExternalIocFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [Alias('FilePath')]
        [string]$IocFilePath,

        [Parameter(Mandatory = $false)]
        [int64]$MaxFileSizeBytes = 5242880
    )

    $rejectedList = New-Object System.Collections.Generic.List[PSObject]
    $sanitizedIocs = @{
        Sha256Hashes     = New-Object System.Collections.Generic.List[string]
        FilePaths        = New-Object System.Collections.Generic.List[string]
        ProcessNames     = New-Object System.Collections.Generic.List[string]
        RegistryKeys     = New-Object System.Collections.Generic.List[string]
        NetworkEndpoints = New-Object System.Collections.Generic.List[string]
        Metadata         = @{}
    }

    if (-not (Test-BHPath -LiteralPath $IocFilePath -PathType Leaf)) {
        $null = Write-BHError `
            -Code 'BH-1104' `
            -Context $IocFilePath `
            -AuditModule 'common' `
            -AuditFunction 'Import-BHExternalIocFile' `
            -AuditAction ("Cargar fichero IOC externo '{0}'" -f $IocFilePath) `
            -AuditStatus 'Failed' `
            -TargetArtifact $IocFilePath `
            -RecordIncompleteCoverage

        return [PSCustomObject]@{
            Success           = $false
            IocFilePath       = $IocFilePath
            ValidIocsCount    = 0
            RejectedIocsCount = 0
            RejectedDetails   = @()
            SanitizedIocs     = $sanitizedIocs
        }
    }

    $fi = $null
    $iocExt = ''
    try {
        $fi = Get-Item -LiteralPath $IocFilePath -Force -ErrorAction Stop
        $iocExt = [System.IO.Path]::GetExtension($IocFilePath).ToLowerInvariant()
    }
    catch {
        $errInfo = Write-BHError -Code 'BH-1106' -AutoResolveCode -Context $IocFilePath -ErrorObject $_ -AuditModule 'common' -AuditFunction 'Import-BHExternalIocFile' -AuditAction ("Leer metadatos de fichero IOC '{0}'" -f $IocFilePath) -AuditStatus 'Failed' -TargetArtifact $IocFilePath -RecordIncompleteCoverage
        return [PSCustomObject]@{
            Success           = $false
            IocFilePath       = $IocFilePath
            ValidIocsCount    = 0
            RejectedIocsCount = 1
            RejectedDetails   = @([PSCustomObject]@{ Item = $IocFilePath; Category = 'File'; Reason = $errInfo.AuditText })
            SanitizedIocs     = $sanitizedIocs
        }
    }

    if ($fi.Length -gt $MaxFileSizeBytes) {
        $rejReason = ("Tamano de fichero de IOCs ({0} bytes) supera el maximo permitido ({1} bytes)" -f $fi.Length, $MaxFileSizeBytes)
        $null = Write-BHError -Code 'BH-1105' -Context $rejReason -AuditModule 'common' -AuditFunction 'Import-BHExternalIocFile' -AuditAction ("Cargar fichero IOC externo '{0}'" -f $IocFilePath) -AuditStatus 'Failed' -TargetArtifact $IocFilePath -RecordIncompleteCoverage

        return [PSCustomObject]@{
            Success           = $false
            IocFilePath       = $IocFilePath
            ValidIocsCount    = 0
            RejectedIocsCount = 1
            RejectedDetails   = @([PSCustomObject]@{ Item = $IocFilePath; Category = 'File'; Reason = $rejReason })
            SanitizedIocs     = $sanitizedIocs
        }
    }

    if ($iocExt -ne '.psd1') {
        $rejReason = 'El fichero de IOCs debe tener extension declarativa .psd1'
        $null = Write-BHError -Code 'BH-1105' -Context ("Extension='{0}'" -f $iocExt) -AuditModule 'common' -AuditFunction 'Import-BHExternalIocFile' -AuditAction ("Cargar fichero IOC '{0}'" -f $IocFilePath) -AuditStatus 'Failed' -TargetArtifact $IocFilePath -RecordIncompleteCoverage
        return [PSCustomObject]@{
            Success           = $false
            IocFilePath       = $IocFilePath
            ValidIocsCount    = 0
            RejectedIocsCount = 1
            RejectedDetails   = @([PSCustomObject]@{ Item = $IocFilePath; Category = 'FileExtension'; Reason = $rejReason })
            SanitizedIocs     = $sanitizedIocs
        }
    }

    $rawContent = $null
    try {
        # Carga estrictamente declarativa con Import-PowerShellDataFile (NUNCA Invoke-Expression ni dot-sourcing)
        $rawContent = Microsoft.PowerShell.Utility\Import-PowerShellDataFile -LiteralPath $IocFilePath -ErrorAction Stop
    }
    catch {
        $errInfo = Write-BHError -Code 'BH-1106' -Context $IocFilePath -ErrorObject $_ -AuditModule 'common' -AuditFunction 'Import-BHExternalIocFile' -AuditAction ("Cargar fichero IOC '{0}'" -f $IocFilePath) -AuditStatus 'Failed' -TargetArtifact $IocFilePath -RecordIncompleteCoverage
        return [PSCustomObject]@{
            Success           = $false
            IocFilePath       = $IocFilePath
            ValidIocsCount    = 0
            RejectedIocsCount = 1
            RejectedDetails   = @([PSCustomObject]@{ Item = $IocFilePath; Category = 'Parse'; Reason = $errInfo.AuditText })
            SanitizedIocs     = $sanitizedIocs
        }
    }

    if ($rawContent -isnot [System.Collections.IDictionary]) {
        $fmtErr = 'El contenido del archivo .psd1 no es una tabla hash valida'
        $null = Write-BHError -Code 'BH-1106' -Context $fmtErr -AuditModule 'common' -AuditFunction 'Import-BHExternalIocFile' -AuditAction ("Cargar fichero IOC '{0}'" -f $IocFilePath) -AuditStatus 'Failed' -TargetArtifact $IocFilePath -RecordIncompleteCoverage
        return [PSCustomObject]@{
            Success           = $false
            IocFilePath       = $IocFilePath
            ValidIocsCount    = 0
            RejectedIocsCount = 1
            RejectedDetails   = @([PSCustomObject]@{ Item = $IocFilePath; Category = 'Format'; Reason = $fmtErr })
            SanitizedIocs     = $sanitizedIocs
        }
    }

    $allowedKeys = @('Sha256Hashes', 'FilePaths', 'ProcessNames', 'RegistryKeys', 'NetworkEndpoints', 'Metadata')
    $validCount = 0

    foreach ($k in $rawContent.Keys) {
        $kStr = [string]$k
        if ($kStr -notin $allowedKeys) {
            $rej = [PSCustomObject]@{
                Item     = $kStr
                Category = 'UnknownCategory'
                Reason   = ("Tipo de IOC no permitido o desconocido: '{0}' (Permitidos: {1})" -f $kStr, ($allowedKeys -join ', '))
            }
            $rejectedList.Add($rej)
            continue
        }

        $val = $rawContent[$k]

        if ($kStr -eq 'Metadata') {
            if ($val -is [System.Collections.IDictionary]) {
                foreach ($mK in $val.Keys) {
                    $sanitizedIocs.Metadata[[string]$mK] = [string]$val[$mK]
                }
            }
            continue
        }

        $items = @()
        if ($val -is [System.Collections.IEnumerable] -and $val -isnot [string]) {
            $items = @($val)
        } elseif ($null -ne $val) {
            $items = @([string]$val)
        }

        foreach ($it in $items) {
            if ($null -eq $it) { continue }
            $strVal = ([string]$it).Trim()
            if ([string]::IsNullOrEmpty($strVal)) { continue }

            $isValid = $true
            $failReason = ''

            switch ($kStr) {
                'Sha256Hashes' {
                    if ($strVal -match '^[a-fA-F0-9]{64}$') {
                        $sanitizedIocs.Sha256Hashes.Add($strVal.ToUpperInvariant())
                        $validCount++
                    } else {
                        $isValid = $false
                        $failReason = 'Hash SHA-256 no cumple el formato estricto de 64 caracteres hexadecimales'
                    }
                }
                'FilePaths' {
                    if ($strVal -match '[\x00-\x1F\x7F]') {
                        $isValid = $false
                        $failReason = 'Ruta de archivo contiene caracteres de control ASCII no permitidos'
                    } elseif ($strVal.Length -lt 2) {
                        $isValid = $false
                        $failReason = 'Ruta de archivo demasiado corta o invalida'
                    } else {
                        $sanitizedIocs.FilePaths.Add($strVal)
                        $validCount++
                    }
                }
                'ProcessNames' {
                    if ($strVal -match '[\x00-\x1F\x7F\\/:]' -or $strVal -notmatch '^[a-zA-Z0-9_\-\.]+$') {
                        $isValid = $false
                        $failReason = 'Nombre de proceso contiene caracteres no permitidos (solo alfanumericos, puntos, guiones)'
                    } else {
                        $sanitizedIocs.ProcessNames.Add($strVal.ToLowerInvariant())
                        $validCount++
                    }
                }
                'RegistryKeys' {
                    if ($strVal -match '[\x00-\x1F\x7F]') {
                        $isValid = $false
                        $failReason = 'Clave de registro contiene caracteres de control no permitidos'
                    } elseif ($strVal -notmatch '^(?i)(HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKCR|HKEY_CLASSES_ROOT|HKU|HKEY_USERS)(:\\|\\)') {
                        $isValid = $false
                        $failReason = 'Clave de registro no comienza con un hive valido (HKLM, HKCU, etc.)'
                    } else {
                        $sanitizedIocs.RegistryKeys.Add($strVal)
                        $validCount++
                    }
                }
                'NetworkEndpoints' {
                    if ($strVal -match '[\x00-\x1F\x7F\s]') {
                        $isValid = $false
                        $failReason = 'Endpoint de red contiene espacios o caracteres de control'
                    } else {
                        $sanitizedIocs.NetworkEndpoints.Add($strVal.ToLowerInvariant())
                        $validCount++
                    }
                }
            }

            if (-not $isValid) {
                $rejectedList.Add([PSCustomObject]@{
                    Item     = $strVal
                    Category = $kStr
                    Reason   = $failReason
                })
            }
        }
    }

    $finalSanitized = @{
        Sha256Hashes     = @($sanitizedIocs.Sha256Hashes)
        FilePaths        = @($sanitizedIocs.FilePaths)
        ProcessNames     = @($sanitizedIocs.ProcessNames)
        RegistryKeys     = @($sanitizedIocs.RegistryKeys)
        NetworkEndpoints = @($sanitizedIocs.NetworkEndpoints)
        Metadata         = $sanitizedIocs.Metadata
    }

    if ((Test-Path -LiteralPath 'variable:Script:BHSession') -and $null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('ExternalIocs').Count -gt 0) {
        $Script:BHSession.ExternalIocs = $finalSanitized
    }

    if (Get-Command -Name 'Write-BHAuditEntry' -ErrorAction SilentlyContinue) {
        Write-BHAuditEntry `
            -Module 'common' `
            -Function 'Import-BHExternalIocFile' `
            -ActionRequested ("Carga y validacion de fichero IOC '{0}'" -f $IocFilePath) `
            -Status 'Completed' `
            -Result ("Validos={0} | Rechazados={1}" -f $validCount, $rejectedList.Count) `
            -TargetArtifact $IocFilePath
    }

    if ($rejectedList.Count -gt 0) {
        $null = Write-BHError -Code 'BH-1107' -Context ("{0} rechazados en '{1}'" -f $rejectedList.Count, $IocFilePath) -AuditModule 'common' -TargetArtifact $IocFilePath -RecordIncompleteCoverage
    }

    return [PSCustomObject]@{
        Success           = $true
        IocFilePath       = $IocFilePath
        ValidIocsCount    = $validCount
        RejectedIocsCount = $rejectedList.Count
        RejectedDetails   = @($rejectedList)
        SanitizedIocs     = $finalSanitized
    }
}

function Get-BHFileSha256 {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $false)]
        [string]$ModuleName = 'files',

        [Parameter(Mandatory = $false)]
        [switch]$NoAuditLog
    )

    $existsLeaf = $false
    if ($FilePath.Length -lt 248) {
        $existsLeaf = Test-BHPath -LiteralPath $FilePath -PathType Leaf
    }
    else {
        $existsLeaf = $true
    }
    if (-not $existsLeaf) {
        if (-not $NoAuditLog -and (Get-Command -Name 'Write-BHAuditEntry' -ErrorAction SilentlyContinue)) {
            Write-BHAuditEntry `
                -Module $ModuleName `
                -Function 'Get-BHFileSha256' `
                -ActionRequested ("Calcular SHA-256 de '{0}'" -f $FilePath) `
                -Status 'Skipped' `
                -SkippedOperation 'Calculo SHA-256' `
                -CancelOrDecisionReason '[BH-1301] El archivo no existe en la ruta especificada' `
                -TargetArtifact $FilePath
        }

        return [PSCustomObject]@{
            FilePath     = $FilePath
            Success      = $false
            Sha256       = $null
            ErrorMessage = 'FileNotFound'
        }
    }

    $stream = $null
    $sha256 = $null
    try {
        # Lectura compartida avanzada (ReadWrite + Delete) para extraer el hash incluso si el malware
        # mantiene el archivo bloqueado en ejecucion o preparado para moverse/borrarse
        $shareFlags = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        try {
            $stream = New-Object System.IO.FileStream(
                $FilePath,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                $shareFlags
            )
        }
        catch {
            $firstErr = $_
            # Fallback por ruta cruda Win32 (\\?\) para rutas largas o bloqueos de ruta estandar
            $rawWin32Path = if ($FilePath.StartsWith('\\?\')) {
                $FilePath
            } elseif ($FilePath.StartsWith('\\')) {
                '\\?\UNC\' + $FilePath.TrimStart('\')
            } elseif ($FilePath -match '^[A-Za-z]:\\') {
                '\\?\' + $FilePath
            } else {
                ''
            }
            if ([string]::IsNullOrWhiteSpace($rawWin32Path)) { throw $firstErr }
            try {
                $stream = New-Object System.IO.FileStream(
                    $rawWin32Path,
                    [System.IO.FileMode]::Open,
                    [System.IO.FileAccess]::Read,
                    $shareFlags
                )
            }
            catch {
                throw $firstErr
            }
        }
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        $hashBytes = $sha256.ComputeHash($stream)
        $hashHex = ([System.BitConverter]::ToString($hashBytes)).Replace('-', '').ToUpperInvariant()

        if (-not $NoAuditLog -and (Get-Command -Name 'Write-BHAuditEntry' -ErrorAction SilentlyContinue)) {
            Write-BHAuditEntry `
                -Module $ModuleName `
                -Function 'Get-BHFileSha256' `
                -ActionRequested ("Calcular SHA-256 de '{0}'" -f $FilePath) `
                -Status 'Completed' `
                -Result ("SHA-256={0}" -f $hashHex) `
                -TargetArtifact $FilePath
        }

        return [PSCustomObject]@{
            FilePath     = $FilePath
            Success      = $true
            Sha256       = $hashHex
            ErrorMessage = ''
        }
    }
    catch {
        $errInfo = if (Get-Command -Name 'Write-BHError' -ErrorAction SilentlyContinue) {
            Write-BHError -Code 'BH-1601' -AutoResolveCode -Context $FilePath -ErrorObject $_ -SilentConsole -AuditModule $(if ($NoAuditLog) { '' } else { $ModuleName }) -AuditFunction 'Get-BHFileSha256' -AuditAction ("Calcular SHA-256 de '{0}'" -f $FilePath) -AuditStatus 'Failed' -TargetArtifact $FilePath
        } else { $null }
        $errMsgOut = if ($null -ne $errInfo) { $errInfo.AuditText } else { $_.Exception.Message }

        return [PSCustomObject]@{
            FilePath     = $FilePath
            Success      = $false
            Sha256       = $null
            ErrorMessage = $errMsgOut
        }
    }
    finally {
        if ($null -ne $sha256) { $sha256.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}



if (-not (Get-Variable -Name 'BHSigCache' -Scope Script -ErrorAction SilentlyContinue)) {
    $Script:BHSigCache = @{}
}

function Get-BHFileSignatureInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath
    )

    if ([string]::IsNullOrWhiteSpace($FilePath) -or -not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return [PSCustomObject]@{
            Status            = 'FileNotFound'
            StatusMessage     = 'El archivo no se encuentra en disco'
            SignerSubject     = ''
            SignerIssuer      = ''
            Thumbprint        = ''
            NotBefore         = ''
            NotAfter          = ''
            IsOSBinary        = $false
        }
    }

    $cleanPath = $FilePath.ToLowerInvariant()
    if ($null -ne $Script:BHSigCache -and $Script:BHSigCache.ContainsKey($cleanPath)) {
        return $Script:BHSigCache[$cleanPath]
    }

    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $FilePath -ErrorAction Stop
        $signerSubject = ''
        $signerIssuer  = ''
        $thumbprint    = ''
        $notBefore     = ''
        $notAfter      = ''

        if ($null -ne $sig.SignerCertificate) {
            $signerSubject = [string]$sig.SignerCertificate.Subject
            $signerIssuer  = [string]$sig.SignerCertificate.Issuer
            $thumbprint    = [string]$sig.SignerCertificate.Thumbprint
            $notBefore     = $sig.SignerCertificate.NotBefore.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            $notAfter      = $sig.SignerCertificate.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        }

        $isOsBin = $false
        if ($sig.PSObject.Properties.Match('IsOSBinary').Count -gt 0) {
            $isOsBin = [bool]$sig.IsOSBinary
        }

        $sigResult = [PSCustomObject]@{
            Status            = [string]$sig.Status
            StatusMessage     = [string]$sig.StatusMessage
            SignerSubject     = $signerSubject
            SignerIssuer      = $signerIssuer
            Thumbprint        = $thumbprint
            NotBefore         = $notBefore
            NotAfter          = $notAfter
            IsOSBinary        = $isOsBin
        }

        if ($null -ne $Script:BHSigCache) {
            $Script:BHSigCache[$cleanPath] = $sigResult
        }
        return $sigResult
    }
    catch {
        $sigErrInfo = if (Get-Command -Name 'Write-BHError' -ErrorAction SilentlyContinue) {
            Write-BHError -Code 'BH-1602' -AutoResolveCode -Context $FilePath -ErrorObject $_ -SilentConsole -AuditModule 'common' -TargetArtifact $FilePath -RecordIncompleteCoverage
        } else { $null }
        $errResult = [PSCustomObject]@{
            Status            = 'InspectionError'
            StatusMessage     = $(if ($null -ne $sigErrInfo) { $sigErrInfo.AuditText } else { $_.Exception.Message })
            SignerSubject     = ''
            SignerIssuer      = ''
            Thumbprint        = ''
            NotBefore         = ''
            NotAfter          = ''
            IsOSBinary        = $false
        }
        return $errResult
    }
}

$Script:BHUseFastEntropy = $false
try {
    if ('BunnyHunter.Optimization.FastEntropy' -as [type]) {
        $Script:BHUseFastEntropy = $true
    }
    elseif ($ExecutionContext.SessionState.LanguageMode -eq [System.Management.Automation.PSLanguageMode]::FullLanguage) {
        $csharpEntropy = @'
using System;
using System.IO;

namespace BunnyHunter.Optimization
{
    public static class FastEntropy
    {
        public static double ComputeEntropy(string filePath, int maxSampleBytes)
        {
            if (maxSampleBytes <= 0 || !File.Exists(filePath)) return 0.0;
            byte[] buffer = new byte[maxSampleBytes];
            int bytesRead = 0;
            using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                bytesRead = fs.Read(buffer, 0, maxSampleBytes);
            }
            if (bytesRead <= 0) return 0.0;
            int[] freq = new int[256];
            for (int i = 0; i < bytesRead; i++)
            {
                freq[buffer[i]]++;
            }
            double entropy = 0.0;
            double total = (double)bytesRead;
            for (int b = 0; b < 256; b++)
            {
                if (freq[b] > 0)
                {
                    double p = (double)freq[b] / total;
                    entropy -= p * (Math.Log(p) / 0.6931471805599453);
                }
            }
            return Math.Round(entropy, 4);
        }
    }
}
'@
        Add-Type -TypeDefinition $csharpEntropy -ErrorAction Stop
        $Script:BHUseFastEntropy = $true
    }
}
catch {
    $Script:BHUseFastEntropy = $false
    Write-Verbose ("[BH-1012] FastEntropy C# no disponible, usando PowerShell puro: {0}" -f $_.Exception.Message)
}

function Get-BHShannonEntropy {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $false)]
        [int]$MaxSampleBytes = 1048576
    )

    if ($MaxSampleBytes -le 0 -or -not (Test-BHPath -LiteralPath $FilePath -PathType Leaf)) {
        return $null
    }

    if ($Script:BHUseFastEntropy) {
        try {
            return [BunnyHunter.Optimization.FastEntropy]::ComputeEntropy($FilePath, $MaxSampleBytes)
        }
        catch {
            if (Get-Command -Name 'Write-BHError' -ErrorAction SilentlyContinue) {
                $null = Write-BHError -Code 'BH-1012' -Context $FilePath -ErrorObject $_ -SilentConsole -AuditModule 'common' -TargetArtifact $FilePath -RecordIncompleteCoverage
            }
        }
    }

    $stream = $null
    try {
        $shareFlags = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        $stream = New-Object System.IO.FileStream(
            $FilePath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            $shareFlags
        )
        $lengthToRead = [int][Math]::Min($stream.Length, [long]$MaxSampleBytes)
        if ($lengthToRead -le 0) {
            return 0.0
        }

        $buffer = New-Object byte[] $lengthToRead
        $bytesRead = $stream.Read($buffer, 0, $lengthToRead)
        if ($bytesRead -le 0) {
            return 0.0
        }

        $freq = New-Object int[] 256
        for ($i = 0; $i -lt $bytesRead; $i++) {
            $freq[$buffer[$i]]++
        }

        $entropy = 0.0
        for ($b = 0; $b -lt 256; $b++) {
            if ($freq[$b] -gt 0) {
                $p = [double]$freq[$b] / [double]$bytesRead
                $entropy -= $p * ([Math]::Log($p, 2.0))
            }
        }

        return [Math]::Round($entropy, 4)
    }
    catch {
        if (Get-Command -Name 'Write-BHError' -ErrorAction SilentlyContinue) {
            $null = Write-BHError -Code 'BH-1603' -AutoResolveCode -Context ("Entropia de '{0}'" -f $FilePath) -ErrorObject $_ -SilentConsole -AuditModule 'common' -TargetArtifact $FilePath -RecordIncompleteCoverage
        }
        return $null
    }
    finally {
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Get-BHFileMagicAndPeInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath
    )

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return [PSCustomObject]@{
            DetectedType       = 'FileNotFound'
            MagicHex           = ''
            IsPE               = $false
            PeArchitecture     = 'N/A'
            PeSubsystem        = 'N/A'
            PeCharacteristics  = 'N/A'
            PeSectionNames     = ''
            PeCompileTimeUtc   = 'N/A'
            LooksEncrypted     = $false
        }
    }

    $stream = $null
    try {
        $stream = New-Object System.IO.FileStream(
            $FilePath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)
        )
        $headerLen = [int][Math]::Min($stream.Length, 4096L)
        if ($stream.Length -gt 4096) {
            # Cabecera PE desplazada a proposito: se amplia la lectura hasta cubrirla (maximo 1 MB)
            $probe = New-Object byte[] 64
            if ($stream.Read($probe, 0, 64) -eq 64 -and $probe[0] -eq 0x4D -and $probe[1] -eq 0x5A) {
                $probeOff = [long][System.BitConverter]::ToInt32($probe, 0x3C)
                if ($probeOff -gt 2048 -and $probeOff -lt 1040000) { $headerLen = [int][Math]::Min($stream.Length, $probeOff + 8192) }
            }
            $null = $stream.Seek(0, [System.IO.SeekOrigin]::Begin)
        }
        if ($headerLen -eq 0) {
            return [PSCustomObject]@{
                DetectedType       = 'EmptyFile'
                MagicHex           = ''
                IsPE               = $false
                PeArchitecture     = 'N/A'
                PeSubsystem        = 'N/A'
                PeCharacteristics  = 'N/A'
                PeSectionNames     = ''
                PeCompileTimeUtc   = 'N/A'
                LooksEncrypted     = $false
            }
        }

        $buf = New-Object byte[] $headerLen
        $readCount = $stream.Read($buf, 0, $headerLen)
        $magicCount = [Math]::Min($readCount, 8)
        $magicHex = ([System.BitConverter]::ToString($buf, 0, $magicCount)).Replace('-', ' ')

        $detectedType = 'UnknownBinaryOrText'
        $isPe = $false
        $peArch = 'N/A'
        $peSub = 'N/A'
        $peChars = 'N/A'
        $peCompileUtc = 'N/A'
        $sectionNames = New-Object System.Collections.Generic.List[string]
        $looksEncrypted = $false

        if ($readCount -ge 2 -and $buf[0] -eq 0x4D -and $buf[1] -eq 0x5A) {
            $detectedType = 'PE_DOS_Executable (MZ)'
            if ($readCount -ge 64) {
                $peOffset = [System.BitConverter]::ToInt32($buf, 0x3C)
                if ($peOffset -ge 0 -and ($peOffset + 24) -le $readCount) {
                    if ($buf[$peOffset] -eq 0x50 -and $buf[$peOffset + 1] -eq 0x45 -and $buf[$peOffset + 2] -eq 0x00 -and $buf[$peOffset + 3] -eq 0x00) {
                        $isPe = $true
                        $machine = [System.BitConverter]::ToUInt16($buf, $peOffset + 4)
                        $numSections = [System.BitConverter]::ToUInt16($buf, $peOffset + 6)
                        $timeDateStamp = [System.BitConverter]::ToUInt32($buf, $peOffset + 8)
                        if ($timeDateStamp -gt 0) {
                            try {
                                $epoch = New-Object System.DateTime(1970, 1, 1, 0, 0, 0, [System.DateTimeKind]::Utc)
                                $peCompileUtc = $epoch.AddSeconds([double]$timeDateStamp).ToString('yyyy-MM-ddTHH:mm:ssZ')
                            }
                            catch {
                                $peCompileUtc = 'N/A'
                            }
                        }
                        $sizeOptHeader = [System.BitConverter]::ToUInt16($buf, $peOffset + 20)
                        $characteristics = [System.BitConverter]::ToUInt16($buf, $peOffset + 22)

                        $peArch = switch ($machine) {
                            0x014c { 'x86 (I386)' }
                            0x8664 { 'x64 (AMD64)' }
                            0xAA64 { 'ARM64' }
                            default { ("0x{0:X4}" -f $machine) }
                        }

                        $charFlags = New-Object System.Collections.Generic.List[string]
                        if (($characteristics -band 0x0002) -ne 0) { $charFlags.Add('ExecutableImage') }
                        if (($characteristics -band 0x2000) -ne 0) {
                            $charFlags.Add('DLL')
                            $detectedType = 'PE_DLL_Library'
                        } else {
                            $detectedType = 'PE_Executable_Or_Driver'
                        }
                        $peChars = ($charFlags -join ', ')

                        $optHeaderOffset = $peOffset + 24
                        if (($optHeaderOffset + 70) -le $readCount) {
                            $subsystem = [System.BitConverter]::ToUInt16($buf, $optHeaderOffset + 68)
                            $peSub = switch ($subsystem) {
                                1 { 'Native (Driver/Kernel)' }
                                2 { 'Windows_GUI' }
                                3 { 'Windows_CUI (Console)' }
                                default { ("Subsystem_{0}" -f $subsystem) }
                            }
                            if ($subsystem -eq 1) {
                                $detectedType = 'PE_Native_System_Driver (.sys)'
                            }
                        }

                        $firstSectionOffset = $optHeaderOffset + $sizeOptHeader
                        for ($s = 0; $s -lt [Math]::Min([int]$numSections, 16); $s++) {
                            $secOffset = $firstSectionOffset + ($s * 40)
                            if (($secOffset + 8) -le $readCount) {
                                $secNameBytes = $buf[$secOffset..($secOffset + 7)] | Where-Object { $_ -ne 0 }
                                if ($secNameBytes) {
                                    $secName = [System.Text.Encoding]::ASCII.GetString([byte[]]$secNameBytes).Trim()
                                    if (-not [string]::IsNullOrWhiteSpace($secName)) {
                                        $sectionNames.Add($secName)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        elseif ($readCount -ge 4 -and $buf[0] -eq 0x50 -and $buf[1] -eq 0x4B -and $buf[2] -eq 0x03 -and $buf[3] -eq 0x04) {
            $detectedType = 'ZIP_Archive (PK)'
            if ($readCount -ge 8 -and (($buf[6] -band 0x01) -ne 0)) {
                $looksEncrypted = $true
                $detectedType = 'ZIP_Archive_Encrypted'
            }
        }
        elseif ($readCount -ge 6 -and $buf[0] -eq 0x52 -and $buf[1] -eq 0x61 -and $buf[2] -eq 0x72 -and $buf[3] -eq 0x21) {
            $detectedType = 'RAR_Archive (Rar!)'
        }
        elseif ($readCount -ge 4 -and $buf[0] -eq 0x50 -and $buf[1] -eq 0x4D -and $buf[2] -eq 0x4C -and $buf[3] -eq 0x5F) {
            $detectedType = 'Procmon_Log (PML_)'
        }
        elseif ($readCount -ge 4 -and (
            ($buf[0] -eq 0xD4 -and $buf[1] -eq 0xC3 -and $buf[2] -eq 0xB2 -and $buf[3] -eq 0xA1) -or
            ($buf[0] -eq 0x0A -and $buf[1] -eq 0x0D -and $buf[2] -eq 0x0D -and $buf[3] -eq 0x0A)
        )) {
            $detectedType = 'PacketCapture_PCAP_Or_PCAPNG'
        }
        else {
            # Verificar si es texto imprimible (ej. .cmd, .ini, .txt)
            $printable = 0
            $sampleCheck = [Math]::Min($readCount, 512)
            for ($k = 0; $k -lt $sampleCheck; $k++) {
                $b = $buf[$k]
                if ($b -eq 9 -or $b -eq 10 -or $b -eq 13 -or ($b -ge 32 -and $b -le 126) -or $b -ge 160) {
                    $printable++
                }
            }
            if ($sampleCheck -gt 0 -and ([double]$printable / [double]$sampleCheck) -ge 0.85) {
                $detectedType = 'Text_Or_Script_File'
            }
        }

        return [PSCustomObject]@{
            DetectedType       = $detectedType
            MagicHex           = $magicHex
            IsPE               = $isPe
            PeArchitecture     = $peArch
            PeSubsystem        = $peSub
            PeCharacteristics  = $peChars
            PeSectionNames     = ($sectionNames -join ', ')
            PeCompileTimeUtc   = $peCompileUtc
            LooksEncrypted     = $looksEncrypted
        }
    }
    catch {
        return [PSCustomObject]@{
            DetectedType       = 'HeaderReadError'
            MagicHex           = ''
            IsPE               = $false
            PeArchitecture     = 'N/A'
            PeSubsystem        = 'N/A'
            PeCharacteristics  = 'N/A'
            PeSectionNames     = ''
            PeCompileTimeUtc   = 'N/A'
            LooksEncrypted     = $false
        }
    }
    finally {
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Set-BHVerifiedFileAttribute {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $false)]
        [System.IO.FileAttributes]$AddFlags = [System.IO.FileAttributes]::ReadOnly,

        [Parameter(Mandatory = $false)]
        [switch]$ResetToNormal,

        [Parameter(Mandatory = $false)]
        [string]$ModuleName = 'common'
    )

    if (-not $PSCmdlet.ShouldProcess($FilePath, ("Modificar atributos de archivo (AddFlags={0}, ResetToNormal={1})" -f $AddFlags, $ResetToNormal))) {
        return [PSCustomObject]@{
            FilePath        = $FilePath
            Verified        = $true
            Status          = 'WhatIf'
            FinalAttributes = ''
            ErrorMessage    = ''
        }
    }

    if (-not (Microsoft.PowerShell.Management\Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        Write-BHAuditEntry `
            -Module $ModuleName `
            -Function 'Set-BHVerifiedFileAttribute' `
            -ActionRequested ("Cambiar atributos de archivo en '{0}'" -f $FilePath) `
            -Status 'NO APLICADO' `
            -ErrorMessage 'El archivo no existe en disco' `
            -TargetArtifact $FilePath
        return [PSCustomObject]@{
            FilePath        = $FilePath
            Verified        = $false
            Status          = 'NO APLICADO'
            FinalAttributes = ''
            ErrorMessage    = 'FileNotFound'
        }
    }

    try {
        $itemBefore = Microsoft.PowerShell.Management\Get-Item -LiteralPath $FilePath -Force -ErrorAction Stop
        if ($ResetToNormal) {
            $itemBefore.Attributes = [System.IO.FileAttributes]::Normal
        }
        else {
            $itemBefore.Attributes = ($itemBefore.Attributes -bor $AddFlags)
        }

        $itemAfter = Microsoft.PowerShell.Management\Get-Item -LiteralPath $FilePath -Force -ErrorAction Stop
        $verified = if ($ResetToNormal) {
            (($itemAfter.Attributes -band [System.IO.FileAttributes]::ReadOnly) -eq 0) -and
            (($itemAfter.Attributes -band [System.IO.FileAttributes]::Hidden) -eq 0) -and
            (($itemAfter.Attributes -band [System.IO.FileAttributes]::System) -eq 0)
        }
        else {
            (($itemAfter.Attributes -band $AddFlags) -eq $AddFlags)
        }

        $finalStatus = if ($verified) { 'Completed' } else { 'NO APLICADO' }
        $unverifiedReason = ''
        if (-not $verified) {
            $unverifiedReason = ("Atributos actuales: {0}" -f $itemAfter.Attributes)
            $null = Write-BHError -Code 'BH-1310' -Context ("{0} ({1})" -f $FilePath, $unverifiedReason) -AuditModule $ModuleName -AuditFunction 'Set-BHVerifiedFileAttribute' -AuditAction ("Aplicar y verificar atributos ({0}) en '{1}'" -f $(if ($ResetToNormal) { 'Normal' } else { $AddFlags }), $FilePath) -AuditStatus 'NO APLICADO' -TargetArtifact $FilePath
        }
        elseif (Get-Command -Name 'Write-BHAuditEntry' -ErrorAction SilentlyContinue) {
            Write-BHAuditEntry `
                -Module $ModuleName `
                -Function 'Set-BHVerifiedFileAttribute' `
                -ActionRequested ("Aplicar y verificar atributos ({0}) en '{1}'" -f $(if ($ResetToNormal) { 'Normal' } else { $AddFlags }), $FilePath) `
                -Status $finalStatus `
                -Result ("Verified={0} | Attributes={1}" -f $verified, $itemAfter.Attributes) `
                -TargetArtifact $FilePath
        }

        return [PSCustomObject]@{
            FilePath        = $FilePath
            Verified        = [bool]$verified
            Status          = $finalStatus
            FinalAttributes = [string]$itemAfter.Attributes
            ErrorMessage    = $unverifiedReason
        }
    }
    catch {
        $errInfo = Write-BHError -Code 'BH-1310' -AutoResolveCode -Context $FilePath -ErrorObject $_ -AuditModule $ModuleName -AuditFunction 'Set-BHVerifiedFileAttribute' -AuditAction ("Aplicar y verificar atributos en '{0}'" -f $FilePath) -AuditStatus 'NO APLICADO' -TargetArtifact $FilePath

        return [PSCustomObject]@{
            FilePath        = $FilePath
            Verified        = $false
            Status          = 'NO APLICADO'
            FinalAttributes = ''
            ErrorMessage    = $errInfo.AuditText
        }
    }
}

function Import-BHReferenceHashMap {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ReferenceHashFilePath
    )

    $map = @{}
    if ([string]::IsNullOrWhiteSpace($ReferenceHashFilePath) -or (-not (Test-BHPath -LiteralPath $ReferenceHashFilePath -PathType Leaf))) {
        return $map
    }

    try {
        $rawText = Microsoft.PowerShell.Management\Get-Content -LiteralPath $ReferenceHashFilePath -Raw -Encoding UTF8 -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($rawText)) {
            return $map
        }

        $trimmedRaw = $rawText.Trim()
        if ($trimmedRaw.StartsWith('{') -or $trimmedRaw.StartsWith('[')) {
            $jsonObj = $trimmedRaw | Microsoft.PowerShell.Utility\ConvertFrom-Json -ErrorAction Stop
            foreach ($item in @($jsonObj)) {
                if ($null -eq $item) { continue }
                if ($item.PSObject.Properties.Match('Sha256').Count -gt 0 -and $item.PSObject.Properties.Match('Path').Count -gt 0) {
                    $hVal = ([string]$item.Sha256).Trim().ToUpperInvariant()
                    if ($hVal -match '^[0-9A-F]{64}$') {
                        $map[[string]$item.Path] = $hVal
                    }
                }
                else {
                    foreach ($prop in $item.PSObject.Properties) {
                        if ($prop.Value -is [string] -and $prop.Value -match '^[0-9A-Fa-f]{64}$') {
                            $map[$prop.Name] = $prop.Value.ToUpperInvariant()
                        }
                    }
                }
            }
            return $map
        }

        $lines = $rawText -split "`r?`n"
        foreach ($line in $lines) {
            $cleanLine = $line.Trim()
            if ([string]::IsNullOrWhiteSpace($cleanLine) -or $cleanLine.StartsWith('#')) { continue }
            if ($cleanLine -match '^([0-9A-Fa-f]{64})\s+\*?(.+)$') {
                $h = $Matches[1].ToUpperInvariant()
                $p = $Matches[2].Trim().Trim('"', '''')
                $map[$p] = $h
            }
            elseif ($cleanLine -match '^([^=,;]+)[=,;]\s*([0-9A-Fa-f]{64})$') {
                $p = $Matches[1].Trim().Trim('"', '''')
                $h = $Matches[2].ToUpperInvariant()
                $map[$p] = $h
            }
        }
        return $map
    }
    catch {
        $null = Write-BHError -Code 'BH-1809' -AutoResolveCode -Context $ReferenceHashFilePath -ErrorObject $_ -AuditModule 'common' -AuditFunction 'Import-BHReferenceHashMap' -AuditAction ("Leer manifiesto externo '{0}'" -f $ReferenceHashFilePath) -AuditStatus 'Failed' -TargetArtifact $ReferenceHashFilePath -RecordIncompleteCoverage
        return @{}
    }
}

function Invoke-BHSelfDefenseAndAntiTamper {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot,

        [Parameter(Mandatory = $false)]
        [string]$ExpectedScriptSha256 = '',

        [Parameter(Mandatory = $false)]
        [string]$ReferenceHashFilePath = ''
    )

    $alerts = New-Object System.Collections.Generic.List[string]
    $sanitizedPathsCount = 0

    if ((Test-Path 'variable:Script:BHPreloadTamperAlerts') -and $null -ne $Script:BHPreloadTamperAlerts) {
        foreach ($pa in $Script:BHPreloadTamperAlerts) {
            $alerts.Add($pa)
            Microsoft.PowerShell.Utility\Write-Warning ("[AUTODEFENSA PRE-CARGA] {0}" -f $pa)
        }
    }

    try {
        # 1. Proteccion contra secuestro de PSModulePath (regex acotada a segmentos reales de directorio)
        if (-not [string]::IsNullOrWhiteSpace($env:PSModulePath)) {
            $rawModPaths = $env:PSModulePath -split ';'
            $safeModPaths = New-Object System.Collections.Generic.List[string]
            $suspModRegex = '(^|[\\\/])(temp|tmp|downloads)([\\\/]|$)|appdata[\\\/]roaming[\\\/](?!microsoft[\\\/]windowspowershell)'
            foreach ($mp in $rawModPaths) {
                if ([string]::IsNullOrWhiteSpace($mp)) { continue }
                if ($mp -imatch $suspModRegex) {
                    $msg = ("Ruta sospechosa eliminada de PSModulePath en memoria: '{0}'" -f $mp)
                    $alerts.Add($msg)
                    $sanitizedPathsCount++
                    Microsoft.PowerShell.Utility\Write-Warning ("[AUTODEFENSA] {0}" -f $msg)
                }
                else {
                    $safeModPaths.Add($mp)
                }
            }
            if ($sanitizedPathsCount -gt 0) {
                $env:PSModulePath = ($safeModPaths -join ';')
            }
        }

        # 2. Deteccion de Function/Alias Shadowing mediante llamadas calificadas por modulo y Get-Command -All (avisa sin borrar a ciegas)
        $criticalCmdlets = @(
            'Get-ChildItem', 'Get-Item', 'Get-ItemProperty', 'Get-Content',
            'Get-CimInstance', 'Get-AuthenticodeSignature', 'Get-FileHash', 'Test-Path',
            'Get-NetTCPConnection', 'Get-MpPreference', 'Get-MpComputerStatus', 'Get-WinEvent'
        )
        foreach ($cmdName in $criticalCmdlets) {
            $stdModules = @('Microsoft.PowerShell.Core', 'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Security', 'NetTCPIP', 'Defender', 'Storage', 'DnsClient', 'ConfigDefender')
            try {
                $allMatches = @(Microsoft.PowerShell.Core\Get-Command -Name $cmdName -All -ErrorAction Stop)
                foreach ($m in $allMatches) {
                    if ($m.CommandType -in @('Alias', 'Function', 'Filter')) {
                        if ($m.ModuleName -and $stdModules -contains $m.ModuleName) {
                            continue
                        }
                        $cleanDef = if ($m.Definition.Length -gt 60) { $m.Definition.Substring(0, 57) + '...' } else { $m.Definition }
                        $shadowMsg = ("ALERTA DE SUPLANTACION DE CMDLET: '{0}' tiene {1} sombra en sesion (Modulo: '{2}', Definicion: {3}). Se recomienda usar llamadas calificadas por modulo." -f $cmdName, $m.CommandType, $m.ModuleName, $cleanDef)
                        $alerts.Add($shadowMsg)
                        Microsoft.PowerShell.Utility\Write-Warning ("[AUTODEFENSA] {0}" -f $shadowMsg)
                    }
                }
            }
            catch {
                # El cmdlet opcional (ej. Defender en ediciones Server sin feature) puede no existir; comprobar directamente proveedores Function/Alias
                if (Microsoft.PowerShell.Management\Test-Path -LiteralPath ("Alias:\{0}" -f $cmdName)) {
                    $alItem = Microsoft.PowerShell.Management\Get-Item -LiteralPath ("Alias:\{0}" -f $cmdName) -ErrorAction Stop
                    $shadowMsg = ("ALERTA DE SUPLANTACION DE CMDLET: Alias '{0}' detectado apuntando a '{1}'." -f $cmdName, $alItem.Definition)
                    $alerts.Add($shadowMsg)
                    Microsoft.PowerShell.Utility\Write-Warning ("[AUTODEFENSA] {0}" -f $shadowMsg)
                }
                if (Microsoft.PowerShell.Management\Test-Path -LiteralPath ("Function:\{0}" -f $cmdName)) {
                    $shadowMsg = ("ALERTA DE SUPLANTACION DE CMDLET: Funcion sombra '{0}' detectada en Function:\." -f $cmdName)
                    $alerts.Add($shadowMsg)
                    Microsoft.PowerShell.Utility\Write-Warning ("[AUTODEFENSA] {0}" -f $shadowMsg)
                }
            }
        }

        # 2B. Verificar los alias reales de PowerShell (gci, ls, dir, gi, gp, gc, cat, type) con Get-Command -All
        $expectedAliases = @{
            'gci'  = 'Get-ChildItem'
            'ls'   = 'Get-ChildItem'
            'dir'  = 'Get-ChildItem'
            'gi'   = 'Get-Item'
            'gp'   = 'Get-ItemProperty'
            'gc'   = 'Get-Content'
            'cat'  = 'Get-Content'
            'type' = 'Get-Content'
        }
        foreach ($alKey in $expectedAliases.Keys) {
            $expectedTarget = $expectedAliases[$alKey]
            try {
                $alAll = @(Microsoft.PowerShell.Core\Get-Command -Name $alKey -All -ErrorAction Stop)
                foreach ($alCmd in $alAll) {
                    if ($alCmd.CommandType -in @('Function', 'Filter')) {
                        $alWarn = ("ALERTA DE SUPLANTACION DE ALIAS: El alias estandar '{0}' esta oculto por una {1}." -f $alKey, $alCmd.CommandType)
                        $alerts.Add($alWarn)
                        Microsoft.PowerShell.Utility\Write-Warning ("[AUTODEFENSA] {0}" -f $alWarn)
                    }
                    elseif ($alCmd.CommandType -eq 'Alias' -and $alCmd.Definition -ne $expectedTarget) {
                        $alWarn = ("ALERTA DE REDIRECCION DE ALIAS: El alias '{0}' apunta a '{1}' en lugar de '{2}'." -f $alKey, $alCmd.Definition, $expectedTarget)
                        $alerts.Add($alWarn)
                        Microsoft.PowerShell.Utility\Write-Warning ("[AUTODEFENSA] {0}" -f $alWarn)
                    }
                }
            }
            catch {
                Write-Verbose ("Alias '{0}' no presente en la sesion: {1}" -f $alKey, $_.Exception.Message)
            }
        }

        # 3. Inspeccion de solo lectura de Command Processor AutoRun usando cmdlets calificados por modulo
        $cmdProcKeys = @(
            'HKCU:\SOFTWARE\Microsoft\Command Processor',
            'HKLM:\SOFTWARE\Microsoft\Command Processor',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Command Processor'
        )
        foreach ($cpk in $cmdProcKeys) {
            if (Microsoft.PowerShell.Management\Test-Path -LiteralPath $cpk) {
                try {
                    $cpProp = Microsoft.PowerShell.Management\Get-ItemProperty -LiteralPath $cpk -ErrorAction Stop
                    if ($null -ne $cpProp -and $cpProp.PSObject.Properties.Match('AutoRun').Count -gt 0 -and (-not [string]::IsNullOrWhiteSpace([string]$cpProp.AutoRun))) {
                        $arMsg = ("ALERTA CRITICA: Detectado hook persistente en '{0}\AutoRun' = '{1}' (se ejecuta al abrir cmd.exe)" -f $cpk, $cpProp.AutoRun)
                        $alerts.Add($arMsg)
                        Microsoft.PowerShell.Utility\Write-Warning ("[AUTODEFENSA] {0}" -f $arMsg)
                    }
                }
                catch {
                    Write-Verbose ("No se pudo leer clave Command Processor '{0}': {1}" -f $cpk, $_.Exception.Message)
                }
            }
        }

        # 4. Verificacion de baseline SHA-256 (calculado antes de cargar modulos), firma Authenticode y hashes de referencia externos
        $ownScripts = @(Microsoft.PowerShell.Management\Get-ChildItem -Path $ProjectRoot -Include '*.ps1','*.psd1','*.cs' -File -Recurse -Force -ErrorAction Stop | Where-Object { $_.FullName -notmatch '\\output(\\|$)' })
        $verifiedCount = 0
        $signedCount   = 0
        $validSigCount = 0

        $hasPreload = ((Test-Path 'variable:Script:BHPreloadHashBaseline') -and $null -ne $Script:BHPreloadHashBaseline -and $Script:BHPreloadHashBaseline.Count -gt 0)
        if (-not $hasPreload) {
            $Script:BHSelfHashBaseline = @{}
        }

        foreach ($os in $ownScripts) {
            if ($os.Length -gt 0) {
                $hObj = Get-BHFileSha256 -FilePath $os.FullName -ModuleName 'common'
                if ($hObj.Success) {
                    if ($hasPreload -and $Script:BHPreloadHashBaseline.ContainsKey($os.FullName)) {
                        $preloadHash = $Script:BHPreloadHashBaseline[$os.FullName]
                        if ($hObj.Sha256 -ne $preloadHash) {
                            $modAlert = ("ALTERACION ENTRE PRE-CARGA Y SESION: '{0}' cambio de SHA-256 ({1} -> {2})" -f $os.FullName, $preloadHash, $hObj.Sha256)
                            $alerts.Add($modAlert)
                            Microsoft.PowerShell.Utility\Write-Warning ("[AUTODEFENSA] {0}" -f $modAlert)
                        }
                        $Script:BHSelfHashBaseline[$os.FullName] = $preloadHash
                    }
                    else {
                        $Script:BHSelfHashBaseline[$os.FullName] = $hObj.Sha256
                    }
                    $verifiedCount++
                }

                $sigInfo = Get-BHFileSignatureInfo -FilePath $os.FullName
                if ($sigInfo.Status -notin @('NotSigned', 'FileNotFound', 'NotSupportedFileFormat')) {
                    $signedCount++
                    if ($sigInfo.Status -eq 'Valid') {
                        $validSigCount++
                    }
                    else {
                        $sigAlert = ("FIRMA AUTHENTICODE INVALIDA en script '{0}': Status={1} ({2})" -f $os.Name, $sigInfo.Status, $sigInfo.StatusMessage)
                        $alerts.Add($sigAlert)
                        Microsoft.PowerShell.Utility\Write-Warning ("[AUTODEFENSA] {0}" -f $sigAlert)
                    }
                }
            }
        }

        # 4B. Comprobacion contra -ExpectedScriptSha256 y/o -ReferenceHashFilePath externo
        $externalRefVerified = $false
        if (-not [string]::IsNullOrWhiteSpace($ExpectedScriptSha256)) {
            $cleanExp = ($ExpectedScriptSha256.Trim() -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
            $entryScriptPath = Join-Path -Path $ProjectRoot -ChildPath 'BunnyHunter.ps1'
            $liveEntryObj = Get-BHFileSha256 -FilePath $entryScriptPath -ModuleName 'common'
            if ($cleanExp.Length -eq 64 -and $liveEntryObj.Success -and $liveEntryObj.Sha256 -eq $cleanExp) {
                $externalRefVerified = $true
            }
            else {
                $expAlert = ("FALLO DE INTEGRIDAD CONTRA -ExpectedScriptSha256: Esperado='{0}' | Actual='{1}'" -f $ExpectedScriptSha256, $liveEntryObj.Sha256)
                if (-not $alerts.Contains($expAlert)) {
                    $alerts.Add($expAlert)
                    Microsoft.PowerShell.Utility\Write-Warning ("[AUTODEFENSA] {0}" -f $expAlert)
                }
                $externalRefVerified = $false
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($ReferenceHashFilePath)) {
            if (-not (Microsoft.PowerShell.Management\Test-Path -LiteralPath $ReferenceHashFilePath -PathType Leaf)) {
                $refMissing = ("Fichero de hashes de referencia externo no encontrado: '{0}'" -f $ReferenceHashFilePath)
                $alerts.Add($refMissing)
                Microsoft.PowerShell.Utility\Write-Warning ("[AUTODEFENSA] {0}" -f $refMissing)
            }
            else {
                $refMap = Import-BHReferenceHashMap -ReferenceHashFilePath $ReferenceHashFilePath
                if ($refMap.Count -eq 0) {
                    $alerts.Add(("El fichero de hashes de referencia '{0}' no contiene entradas SHA-256 validas." -f $ReferenceHashFilePath))
                }
                else {
                    $refMismatchCount = 0
                    foreach ($refKvp in $refMap.GetEnumerator()) {
                        $refKey  = $refKvp.Key
                        $refHash = $refKvp.Value
                        $candidateFull = if ([System.IO.Path]::IsPathRooted($refKey)) { $refKey } else { Join-Path -Path $ProjectRoot -ChildPath $refKey }
                        $matchScript = @($ownScripts | Where-Object {
                            $_.FullName -ieq $candidateFull -or $_.Name -ieq $refKey
                        } | Select-Object -First 1)

                        if ($matchScript.Count -eq 0 -and (Microsoft.PowerShell.Management\Test-Path -LiteralPath $candidateFull -PathType Leaf)) {
                            # Archivo del proyecto que no es script (README, manual, JSON...): no esta en el baseline, se calcula ahora
                            $liveRefObj = Get-BHFileSha256 -FilePath $candidateFull -ModuleName 'common'
                            if (-not $liveRefObj.Success -or $liveRefObj.Sha256 -ne $refHash) {
                                $refMismatchCount++
                                $mAlert = ("DISCREPANCIA CONTRA FICHERO DE HASHES EXTERNO en '{0}': Referencia={1} | Actual={2}" -f $refKey, $refHash, $liveRefObj.Sha256)
                                $alerts.Add($mAlert)
                                Microsoft.PowerShell.Utility\Write-Warning ("[AUTODEFENSA] {0}" -f $mAlert)
                            }
                        }
                        elseif ($matchScript.Count -eq 0) {
                            $refMismatchCount++
                            $mAlert = ("Archivo listado en referencia externa no existe en el proyecto: '{0}'" -f $refKey)
                            $alerts.Add($mAlert)
                            Microsoft.PowerShell.Utility\Write-Warning ("[AUTODEFENSA] {0}" -f $mAlert)
                        }
                        else {
                            $actualHash = $Script:BHSelfHashBaseline[$matchScript[0].FullName]
                            if ($actualHash -ne $refHash) {
                                $refMismatchCount++
                                $mAlert = ("DISCREPANCIA CONTRA FICHERO DE HASHES EXTERNO en '{0}': Referencia={1} | Actual={2}" -f $refKey, $refHash, $actualHash)
                                $alerts.Add($mAlert)
                                Microsoft.PowerShell.Utility\Write-Warning ("[AUTODEFENSA] {0}" -f $mAlert)
                            }
                        }
                    }
                    $externalRefVerified = ($refMismatchCount -eq 0)
                }
            }
        }

        $authSummary = if ($signedCount -eq 0) {
            'NoSignedScripts (Scripts sin firma Authenticode)'
        } else {
            ("Signed={0}/{1} | Valid={2}" -f $signedCount, $verifiedCount, $validSigCount)
        }

        $statusSummary = if ($alerts.Count -eq 0) {
            ("Autodefensa verificada: {0} scripts con baseline previo a carga, Authenticode=[{1}], ExternalRefVerified={2}." -f $verifiedCount, $authSummary, $externalRefVerified)
        } else {
            ("Autodefensa detecto {0} alerta(s): {1}" -f $alerts.Count, ($alerts -join ' | '))
        }

        Write-BHAuditEntry `
            -OptionSelected 'INIT' `
            -Module 'common' `
            -Function 'Invoke-BHSelfDefenseAndAntiTamper' `
            -ActionRequested 'Verificar autodefensa del script (PSModulePath, cmdlets/alias con Get-Command -All, AutoRun, Authenticode y baseline SHA-256)' `
            -Status $(if ($alerts.Count -eq 0) { 'Completed' } else { 'Failed' }) `
            -Result $statusSummary

        return [PSCustomObject]@{
            SelfDefenseActive         = $true
            PreloadBaselineUsed       = [bool]$hasPreload
            VerifiedScriptFiles       = $verifiedCount
            SignedScriptFiles         = $signedCount
            ValidSignatureFiles       = $validSigCount
            AuthenticodeStatus        = $authSummary
            ExternalReferenceVerified = [bool]$externalRefVerified
            SanitizedModulePaths      = $sanitizedPathsCount
            TamperAlerts              = @($alerts)
            Summary                   = $statusSummary
        }
    }
    catch {
        Write-BHAuditEntry `
            -OptionSelected 'INIT' `
            -Module 'common' `
            -Function 'Invoke-BHSelfDefenseAndAntiTamper' `
            -ActionRequested 'Verificar autodefensa del script' `
            -Status 'Failed' `
            -ErrorMessage $_.Exception.Message

        return [PSCustomObject]@{
            SelfDefenseActive         = $false
            PreloadBaselineUsed       = $false
            VerifiedScriptFiles       = 0
            SignedScriptFiles         = 0
            ValidSignatureFiles       = 0
            AuthenticodeStatus        = 'Error'
            ExternalReferenceVerified = $false
            SanitizedModulePaths      = 0
            TamperAlerts              = @($_.Exception.Message)
            Summary                   = 'Error parcial en verificacion de autodefensa'
        }
    }
}

# Invoke-BHScriptDeobfuscation y su motor residen en src\core\Deobfuscation.ps1

function Test-BHConstantTimeEquals {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [byte[]]$Left,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [byte[]]$Right
    )

    if ($null -eq $Left -or $null -eq $Right) {
        return $false
    }
    $diff = $Left.Length -bxor $Right.Length
    $minLen = [Math]::Min($Left.Length, $Right.Length)
    for ($i = 0; $i -lt $minLen; $i++) {
        $diff = $diff -bor ($Left[$i] -bxor $Right[$i])
    }
    return ($diff -eq 0)
}

function Clear-BHByteArray {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [byte[]]$Buffer
    )

    if ($null -ne $Buffer -and $Buffer.Length -gt 0) {
        [System.Array]::Clear($Buffer, 0, $Buffer.Length)
    }
}

function ConvertFrom-BHPasswordInputToBytes {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [System.Security.SecureString]$SecurePassword = $null,

        [Parameter(Mandatory = $false)]
        [string]$PromptMessage = 'Introduzca la contrasena'
    )

    $effectiveSecure = $SecurePassword
    if ($null -eq $effectiveSecure) {
        try {
            $effectiveSecure = Read-Host -Prompt $PromptMessage -AsSecureString
        }
        catch {
            Invoke-BHThrowError -Code 'BH-1011' -Context $PromptMessage -ErrorObject $_ -AuditModule 'common' -AuditFunction 'ConvertFrom-BHPasswordInputToBytes' -AuditAction 'Solicitar contrasena interactiva'
        }
    }

    if ($null -ne $effectiveSecure) {
        $bstr = [System.IntPtr]::Zero
        $chars = $null
        try {
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($effectiveSecure)
            $charLen = [System.Runtime.InteropServices.Marshal]::ReadInt32($bstr, -4) / 2
            if ($charLen -le 0) {
                return , (New-Object byte[] 0)
            }
            $chars = New-Object char[] $charLen
            [System.Runtime.InteropServices.Marshal]::Copy($bstr, $chars, 0, $charLen)
            $outBytes = [System.Text.Encoding]::UTF8.GetBytes($chars)
            return , $outBytes
        }
        catch {
            $errCode = Resolve-BHExceptionCode -ErrorObject $_ -DefaultCode 'BH-1805' -Domain 'Crypto'
            Invoke-BHThrowError -Code $errCode -Context 'Lectura de SecureString en memoria' -ErrorObject $_ -AuditModule 'common' -AuditFunction 'ConvertFrom-BHPasswordInputToBytes' -AuditAction 'Convertir SecureString a bytes'
        }
        finally {
            if ($null -ne $chars -and $chars.Length -gt 0) {
                [System.Array]::Clear($chars, 0, $chars.Length)
            }
            if ($bstr -ne [System.IntPtr]::Zero) {
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            }
        }
    }

    return , (New-Object byte[] 0)
}

function Invoke-BHPbkdf2DeriveBytes {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [byte[]]$PasswordBytes,

        [Parameter(Mandatory = $true)]
        [byte[]]$SaltBytes,

        [Parameter(Mandatory = $true)]
        [int]$Iterations,

        [Parameter(Mandatory = $true)]
        [int]$OutputByteCount,

        [Parameter(Mandatory = $false)]
        [switch]$BypassMinChecksForTesting
    )

    if (-not $BypassMinChecksForTesting) {
        if ($Iterations -lt 200000) {
            Invoke-BHThrowError -Code 'BH-1802' -Context ("Iteraciones solicitadas={0}" -f $Iterations) -AuditModule 'common' -AuditFunction 'Invoke-BHPbkdf2DeriveBytes' -AuditAction 'Validar iteraciones PBKDF2'
        }
        if ($null -eq $SaltBytes -or $SaltBytes.Length -lt 16) {
            Invoke-BHThrowError -Code 'BH-1802' -Context 'Salt menor de 16 bytes' -AuditModule 'common' -AuditFunction 'Invoke-BHPbkdf2DeriveBytes' -AuditAction 'Validar longitud de salt PBKDF2'
        }
    }

    $kdf = $null
    try {
        $kdf = [System.Security.Cryptography.Rfc2898DeriveBytes]::new(
            $PasswordBytes,
            $SaltBytes,
            $Iterations,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256
        )
        return , $kdf.GetBytes($OutputByteCount)
    }
    catch {
        $errCode = Resolve-BHExceptionCode -ErrorObject $_ -DefaultCode 'BH-1805' -Domain 'Crypto'
        Invoke-BHThrowError -Code $errCode -Context 'Derivacion PBKDF2-HMAC-SHA256' -ErrorObject $_ -AuditModule 'common' -AuditFunction 'Invoke-BHPbkdf2DeriveBytes' -AuditAction 'Derivar clave PBKDF2-SHA256'
    }
    finally {
        if ($null -ne $kdf) { $kdf.Dispose() }
    }
}

function Set-BHShieldPasswordVerifier {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [System.Security.SecureString]$SecurePassword = $null,

        [Parameter(Mandatory = $false)]
        [int]$Iterations = 210000
    )

    if (-not $PSCmdlet.ShouldProcess("BHShieldPasswordVerifier", "Configurar verificador de contrasena del blindaje con PBKDF2")) {
        return $true
    }

    $pwdBytes = $null
    $rng = $null
    try {
        $pwdBytes = ConvertFrom-BHPasswordInputToBytes -SecurePassword $SecurePassword -PromptMessage 'Introduzca la contrasena del blindaje para esta sesion'
        if ($null -eq $pwdBytes -or $pwdBytes.Length -eq 0) {
            return $false
        }

        $salt = New-Object byte[] 16
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($salt)

        $verifier = Invoke-BHPbkdf2DeriveBytes -PasswordBytes $pwdBytes -SaltBytes $salt -Iterations $Iterations -OutputByteCount 32
        $Script:BHShieldPasswordSalt       = $salt
        $Script:BHShieldPasswordVerifier   = $verifier
        $Script:BHShieldPasswordIterations = $Iterations
        return $true
    }
    finally {
        Clear-BHByteArray -Buffer $pwdBytes
        if ($null -ne $rng) { $rng.Dispose() }
    }
}

function Test-BHShieldPasswordVerifier {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [System.Security.SecureString]$SecurePassword = $null
    )

    if ($null -eq $Script:BHShieldPasswordVerifier -or $null -eq $Script:BHShieldPasswordSalt) {
        return $true
    }

    $pwdBytes = $null
    $candidateVerifier = $null
    try {
        $pwdBytes = ConvertFrom-BHPasswordInputToBytes -SecurePassword $SecurePassword -PromptMessage 'Introduzca la contrasena maestra para desbloquear'
        if ($null -eq $pwdBytes -or $pwdBytes.Length -eq 0) {
            return $false
        }
        $candidateVerifier = Invoke-BHPbkdf2DeriveBytes `
            -PasswordBytes $pwdBytes `
            -SaltBytes $Script:BHShieldPasswordSalt `
            -Iterations $Script:BHShieldPasswordIterations `
            -OutputByteCount 32

        return (Test-BHConstantTimeEquals -Left $candidateVerifier -Right $Script:BHShieldPasswordVerifier)
    }
    finally {
        Clear-BHByteArray -Buffer $pwdBytes
        Clear-BHByteArray -Buffer $candidateVerifier
    }
}

function Test-BHSelfIntegrityLive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$ExpectedScriptSha256 = '',

        [Parameter(Mandatory = $false)]
        [string]$ReferenceHashFilePath = ''
    )

    if ($null -eq $Script:BHSelfHashBaseline -or $Script:BHSelfHashBaseline.Count -eq 0) {
        return [PSCustomObject]@{
            IntegrityIntact           = $true
            TamperedFiles             = @()
            CheckedCount              = 0
            ExternalReferenceVerified = $false
        }
    }

    $tampered = New-Object System.Collections.Generic.List[string]
    $checked  = 0

    foreach ($kvp in $Script:BHSelfHashBaseline.GetEnumerator()) {
        $scriptPath   = $kvp.Key
        $expectedHash = $kvp.Value
        $checked++

        if (-not (Microsoft.PowerShell.Management\Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
            $tampered.Add(("ARCHIVO ELIMINADO EN DISCO: {0}" -f $scriptPath))
            continue
        }

        # Sin entrada de auditoria por archivo: la comprobacion se repite en cada opcion del menu
        # y solo las discrepancias se registran (al final de esta funcion).
        $currentHashObj = Get-BHFileSha256 -FilePath $scriptPath -ModuleName 'common' -NoAuditLog
        if (-not $currentHashObj.Success -or $currentHashObj.Sha256 -ne $expectedHash) {
            $tampered.Add(("MODIFICACION NO AUTORIZADA DETECTADA EN SCRIPT: {0} (Hash baseline={1} | Hash actual={2})" -f $scriptPath, $expectedHash, $currentHashObj.Sha256))
            $null = Set-BHVerifiedFileAttribute -FilePath $scriptPath -AddFlags ([System.IO.FileAttributes]::ReadOnly) -ModuleName 'common'
        }
    }

    $hasSessionVar = (Test-Path -LiteralPath 'variable:Script:BHSession') -and ($null -ne $Script:BHSession)
    $hasProjRootVar = (Test-Path -LiteralPath 'variable:Script:BHProjectRoot') -and (-not [string]::IsNullOrWhiteSpace([string]$Script:BHProjectRoot))

    $extVerified = $false
    $effExpected = if (-not [string]::IsNullOrWhiteSpace($ExpectedScriptSha256)) {
        $ExpectedScriptSha256
    } elseif ($hasSessionVar -and $Script:BHSession.PSObject.Properties.Match('ExpectedScriptSha256').Count -gt 0) {
        [string]$Script:BHSession.ExpectedScriptSha256
    } else {
        ''
    }

    if (-not [string]::IsNullOrWhiteSpace($effExpected)) {
        $cleanExp = ($effExpected.Trim() -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
        $projRoot = if ($hasSessionVar -and $Script:BHSession.ProjectRoot) { $Script:BHSession.ProjectRoot } elseif ($hasProjRootVar) { $Script:BHProjectRoot } else { '' }
        if (-not [string]::IsNullOrWhiteSpace($projRoot)) {
            $entryPath = Join-Path -Path $projRoot -ChildPath 'BunnyHunter.ps1'
            $entryHashObj = Get-BHFileSha256 -FilePath $entryPath -ModuleName 'common' -NoAuditLog
            if ($cleanExp.Length -eq 64 -and $entryHashObj.Success -and $entryHashObj.Sha256 -eq $cleanExp) {
                $extVerified = $true
            }
            else {
                $tampered.Add(("DISCREPANCIA CONTRA -ExpectedScriptSha256 EN BunnyHunter.ps1: Esperado={0} | Actual={1}" -f $effExpected, $entryHashObj.Sha256))
                $extVerified = $false
            }
        }
    }

    $effRefFile = if (-not [string]::IsNullOrWhiteSpace($ReferenceHashFilePath)) {
        $ReferenceHashFilePath
    } elseif ($hasSessionVar -and $Script:BHSession.PSObject.Properties.Match('ReferenceHashFilePath').Count -gt 0) {
        [string]$Script:BHSession.ReferenceHashFilePath
    } else {
        ''
    }

    if (-not [string]::IsNullOrWhiteSpace($effRefFile)) {
        if (-not (Test-BHPath -LiteralPath $effRefFile -PathType Leaf)) {
            $tampered.Add(("Fichero externo de hashes no accesible: {0}" -f $effRefFile))
            $extVerified = $false
        }
        else {
            $refMap = Import-BHReferenceHashMap -ReferenceHashFilePath $effRefFile
            $projRoot = if ($hasSessionVar -and $Script:BHSession.ProjectRoot) { $Script:BHSession.ProjectRoot } elseif ($hasProjRootVar) { $Script:BHProjectRoot } else { '' }
            $refFailures = 0
            foreach ($rKvp in $refMap.GetEnumerator()) {
                try {
                    $targetPath = if ([System.IO.Path]::IsPathRooted($rKvp.Key)) { $rKvp.Key } else { Join-Path -Path $projRoot -ChildPath $rKvp.Key }
                    $liveObj = Get-BHFileSha256 -FilePath $targetPath -ModuleName 'common' -NoAuditLog
                    if (-not $liveObj.Success -or $liveObj.Sha256 -ne $rKvp.Value) {
                        $refFailures++
                        $tampered.Add(("DISCREPANCIA CONTRA FICHERO DE REFERENCIA EXTERNO en '{0}': Esperado={1} | Actual={2}" -f $rKvp.Key, $rKvp.Value, $liveObj.Sha256))
                    }
                }
                catch {
                    $refFailures++
                    $tampered.Add(("Error al comprobar entrada '{0}' del manifiesto externo: {1}" -f $rKvp.Key, $_.Exception.Message))
                }
            }
            $extVerified = ($refMap.Count -gt 0 -and $refFailures -eq 0)
        }
    }

    if ($tampered.Count -gt 0) {
        $null = Write-BHError `
            -Code 'BH-1808' `
            -Context ("{0} incidencia(s): {1}" -f $tampered.Count, ($tampered -join ' | ')) `
            -AuditModule 'common' `
            -AuditFunction 'Test-BHSelfIntegrityLive' `
            -AuditAction 'Verificacion en vivo de integridad SHA-256 de los archivos del propio script' `
            -AuditStatus 'Failed'
    }

    return [PSCustomObject]@{
        IntegrityIntact           = ($tampered.Count -eq 0)
        TamperedFiles             = @($tampered)
        CheckedCount              = $checked
        ExternalReferenceVerified = [bool]$extVerified
    }
}

function Enable-BHTargetVmReadOnlyShield {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot,

        [Parameter(Mandatory = $false)]
        [switch]$InteractiveSetup,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [System.Security.SecureString]$SecurePassword = $null
    )

    $hasSessionVar = (Test-Path -LiteralPath 'variable:Script:BHSession') -and ($null -ne $Script:BHSession)
    if ($hasSessionVar -and $Script:BHSession.UseSyntheticData -and (-not $InteractiveSetup)) {
        return $false
    }

    Write-Host ""
    Write-Host "=== BLINDAJE SOLO LECTURA (+R) Y VERIFICADOR PBKDF2 EN SESION ===" -ForegroundColor Cyan
    Write-Host " [AVISO DE HONESTIDAD TECNICA]: El atributo de solo lectura (+R) es una barrera" -ForegroundColor Yellow
    Write-Host " de uso frente a ediciones accidentales, NO una proteccion real frente a un" -ForegroundColor Yellow
    Write-Host " atacante o proceso con privilegios (cualquier usuario/admin puede hacer attrib -r)." -ForegroundColor Yellow

    if ($InteractiveSetup) {
        try {
            $pwdOk = $false
            if ($null -eq $SecurePassword) {
                $ans = Read-Host "Desea activar la barrera ReadOnly (+R) y configurar contrasena PBKDF2 en sesion? [Escriba 'BLINDAR' o pulse Enter para omitir]"
                if ($ans -cne 'BLINDAR') {
                    Write-Host "[i] Blindaje +R omitido por el operador." -ForegroundColor Yellow
                    return $false
                }
                $secInput = Read-Host -Prompt "Introduzca la contrasena de desbloqueo de sesion (PBKDF2 con salt aleatorio)" -AsSecureString
                $pwdOk = Set-BHShieldPasswordVerifier -SecurePassword $secInput
            }
            else {
                $pwdOk = Set-BHShieldPasswordVerifier -SecurePassword $SecurePassword
            }

            if (-not $pwdOk) {
                $null = Write-BHError -Code 'BH-1801' -Context 'Configuracion de contrasena en [BLINDAR]' -AuditModule 'common' -AuditFunction 'Enable-BHTargetVmReadOnlyShield' -AuditAction 'Configurar verificador PBKDF2' -AuditStatus 'Cancelled'
            }

            $ownFiles = @(Microsoft.PowerShell.Management\Get-ChildItem -LiteralPath $ProjectRoot -File -Recurse -Force -ErrorAction Stop | Where-Object { $_.Extension -in @('.ps1', '.psd1', '.cs') -and $_.FullName -notmatch '\\output(\\|$)' })
            $lockedCount = 0
            $failedCount = 0
            foreach ($of in $ownFiles) {
                $attrRes = Set-BHVerifiedFileAttribute -FilePath $of.FullName -AddFlags ([System.IO.FileAttributes]::ReadOnly) -ModuleName 'common'
                if ($attrRes.Verified) {
                    $lockedCount++
                }
                else {
                    $failedCount++
                }
            }
            $Script:BHReadOnlyShieldArmed = ($lockedCount -gt 0 -and $failedCount -eq 0)
            $auditStat = if ($failedCount -eq 0 -and $lockedCount -gt 0) { 'Completed' } else { 'NO APLICADO' }

            if (Get-Command -Name 'Write-BHAuditEntry' -ErrorAction SilentlyContinue) {
                Write-BHAuditEntry `
                    -Module 'common' `
                    -Function 'Enable-BHTargetVmReadOnlyShield' `
                    -ActionRequested 'Activar barrera Solo Lectura (+R) y verificador PBKDF2 con salt en memoria' `
                    -Status $auditStat `
                    -Result ("Archivos verificados +R: {0}/{1} | Fallidos: {2} | PBKDF2 configurado: {3}" -f $lockedCount, $ownFiles.Count, $failedCount, ($null -ne $Script:BHShieldPasswordVerifier))
            }

            if ($auditStat -eq 'Completed') {
                $pwdLabel = if ($null -ne $Script:BHShieldPasswordVerifier) { 'con verificador PBKDF2 en RAM' } else { 'sin verificador PBKDF2 (contrasena vacia)' }
                Write-Host ("[+] Barrera +R activada y verificada en {0} archivos ({1})." -f $lockedCount, $pwdLabel) -ForegroundColor Green
            }
            else {
                $null = Write-BHError -Code 'BH-1810' -Context ("No se pudo aplicar +R en {0} archivo(s)" -f $failedCount)
            }
            return ($auditStat -eq 'Completed')
        }
        catch {
            $null = Write-BHError -Code 'BH-1810' -AutoResolveCode -Context $ProjectRoot -ErrorObject $_ -AuditModule 'common' -AuditFunction 'Enable-BHTargetVmReadOnlyShield' -AuditAction 'Activar blindaje +R' -AuditStatus 'Failed'
            return $false
        }
    }

    return $false
}

function Request-BHWritePasswordUnlock {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$OperationDescription,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [System.Security.SecureString]$SecurePassword = $null
    )

    if ($null -eq $Script:BHShieldPasswordVerifier -or $null -eq $Script:BHShieldPasswordSalt) {
        return $true
    }

    Write-Host ""
    Write-Host ("[PROTECCION POR CONTRASENA PBKDF2] La operacion '{0}' requiere la contrasena de la sesion." -f $OperationDescription) -ForegroundColor Yellow

    $verified = $false
    try {
        $verified = Test-BHShieldPasswordVerifier -SecurePassword $SecurePassword
    }
    catch {
        $null = Write-BHError -Code 'BH-1807' -AutoResolveCode -Context $OperationDescription -ErrorObject $_ -AuditModule 'common' -AuditFunction 'Request-BHWritePasswordUnlock' -AuditAction ("Verificacion PBKDF2 para '{0}'" -f $OperationDescription) -AuditStatus 'Cancelled'
        return $false
    }

    if ($verified) {
        if (Get-Command -Name 'Write-BHAuditEntry' -ErrorAction SilentlyContinue) {
            Write-BHAuditEntry `
                -Module 'common' `
                -Function 'Request-BHWritePasswordUnlock' `
                -ActionRequested ("Verificacion PBKDF2 en tiempo constante para '{0}'" -f $OperationDescription) `
                -Status 'Completed' `
                -Result 'Verificador PBKDF2 comprobado en tiempo constante correctamente'
        }
        return $true
    }
    else {
        $null = Write-BHError -Code 'BH-1807' -Context $OperationDescription -AuditModule 'common' -AuditFunction 'Request-BHWritePasswordUnlock' -AuditAction ("Verificacion PBKDF2 para '{0}'" -f $OperationDescription) -AuditStatus 'Cancelled'
        return $false
    }
}

function Protect-BHFileWithPassword {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourceFilePath,

        [Parameter(Mandatory = $true)]
        [string]$OutputEncryptedPath,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [System.Security.SecureString]$SecurePassword = $null,

        [Parameter(Mandatory = $false)]
        [int]$Iterations = 210000
    )

    if (-not (Test-BHPath -LiteralPath $SourceFilePath -PathType Leaf)) {
        Invoke-BHThrowError -Code 'BH-1301' -Context ("Archivo origen para cifrar: {0}" -f $SourceFilePath) -AuditModule 'common' -AuditFunction 'Protect-BHFileWithPassword' -AuditAction 'Cifrar archivo en formato BHV2' -TargetArtifact $SourceFilePath
    }
    if ($Iterations -lt 200000) {
        Invoke-BHThrowError -Code 'BH-1802' -Context ("Iteraciones={0}" -f $Iterations) -AuditModule 'common' -AuditFunction 'Protect-BHFileWithPassword' -AuditAction 'Cifrar archivo en formato BHV2' -TargetArtifact $SourceFilePath
    }

    $aes      = $null
    $hmac     = $null
    $rng      = $null
    $pwdBytes = $null
    $keyMat   = $null
    $aesKey   = $null
    $hmacKey  = $null
    try {
        $pwdBytes = ConvertFrom-BHPasswordInputToBytes `
            -SecurePassword $SecurePassword `
            -PromptMessage ("Introduzca la contrasena para cifrar '{0}'" -f [System.IO.Path]::GetFileName($OutputEncryptedPath))

        if ($null -eq $pwdBytes -or $pwdBytes.Length -eq 0) {
            Invoke-BHThrowError -Code 'BH-1801' -Context $OutputEncryptedPath -AuditModule 'common' -AuditFunction 'Protect-BHFileWithPassword' -AuditAction 'Solicitar contrasena para cifrar' -TargetArtifact $OutputEncryptedPath
        }

        $plainBytes = $null
        $srcFs = New-Object System.IO.FileStream($SourceFilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        try {
            $plainBytes = New-Object byte[] ([int]$srcFs.Length)
            $rOff = 0
            while ($rOff -lt $plainBytes.Length) {
                $rRead = $srcFs.Read($plainBytes, $rOff, $plainBytes.Length - $rOff)
                if ($rRead -le 0) { break }
                $rOff += $rRead
            }
        }
        finally {
            $srcFs.Dispose()
        }
        $salt = New-Object byte[] 16
        $iv   = New-Object byte[] 16
        $rng  = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($salt)
        $rng.GetBytes($iv)

        # Derivar 64 bytes mediante PBKDF2-SHA256 (>=200.000 iteraciones): 32B clave AES-256 + 32B clave HMAC-SHA256 separadas
        $keyMat  = Invoke-BHPbkdf2DeriveBytes -PasswordBytes $pwdBytes -SaltBytes $salt -Iterations $Iterations -OutputByteCount 64
        $aesKey  = New-Object byte[] 32
        $hmacKey = New-Object byte[] 32
        [System.Array]::Copy($keyMat, 0,  $aesKey,  0, 32)
        [System.Array]::Copy($keyMat, 32, $hmacKey, 0, 32)

        $aes = [System.Security.Cryptography.Aes]::Create()
        $aes.KeySize   = 256
        $aes.BlockSize = 128
        $aes.Mode      = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding   = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key       = $aesKey
        $aes.IV        = $iv

        $encryptor = $aes.CreateEncryptor()
        try {
            $cipherBytes = $encryptor.TransformFinalBlock($plainBytes, 0, $plainBytes.Length)
        }
        finally {
            $encryptor.Dispose()
        }

        # Formato BHV2 (Encrypt-then-MAC):
        # 'BHV2' (4B) + Iterations Int32 LE (4B) + Salt (16B) + IV (16B) + Ciphertext (NB) + HMAC-SHA256 (32B)
        $magicBytes = [System.Text.Encoding]::ASCII.GetBytes('BHV2')
        $iterBytes  = [System.BitConverter]::GetBytes([int]$Iterations)
        $authenticatedLen = 4 + 4 + 16 + 16 + $cipherBytes.Length
        $finalBytes = New-Object byte[] ($authenticatedLen + 32)

        [System.Array]::Copy($magicBytes,  0, $finalBytes, 0,  4)
        [System.Array]::Copy($iterBytes,   0, $finalBytes, 4,  4)
        [System.Array]::Copy($salt,        0, $finalBytes, 8,  16)
        [System.Array]::Copy($iv,          0, $finalBytes, 24, 16)
        [System.Array]::Copy($cipherBytes, 0, $finalBytes, 40, $cipherBytes.Length)

        $hmac = New-Object System.Security.Cryptography.HMACSHA256(,$hmacKey)
        $macBytes = $hmac.ComputeHash($finalBytes, 0, $authenticatedLen)
        [System.Array]::Copy($macBytes, 0, $finalBytes, $authenticatedLen, 32)

        if (Microsoft.PowerShell.Management\Test-Path -LiteralPath $OutputEncryptedPath -PathType Leaf) {
            $null = Set-BHVerifiedFileAttribute -FilePath $OutputEncryptedPath -ResetToNormal -ModuleName 'common'
        }

        [System.IO.File]::WriteAllBytes($OutputEncryptedPath, $finalBytes)
        $attrRes = Set-BHVerifiedFileAttribute -FilePath $OutputEncryptedPath -AddFlags ([System.IO.FileAttributes]::ReadOnly) -ModuleName 'common'
        $encHash = Get-BHFileSha256 -FilePath $OutputEncryptedPath -ModuleName 'common'
        Register-BHTrustedOutputArtifact -FilePath $OutputEncryptedPath

        if (Get-Command -Name 'Write-BHAuditEntry' -ErrorAction SilentlyContinue) {
            Write-BHAuditEntry `
                -Module 'common' `
                -Function 'Protect-BHFileWithPassword' `
                -ActionRequested ("Cifrar en formato BHV2 (AES-256-CBC + HMAC-SHA256 Encrypt-then-MAC, PBKDF2={0}): '{1}'" -f $Iterations, $OutputEncryptedPath) `
                -Status $(if ($attrRes.Verified -and $encHash.Success) { 'Completed' } else { 'NO APLICADO' }) `
                -Result ("EncryptedPath={0} | Format=BHV2 | Iterations={1} | SHA256={2} | ReadOnlyVerified={3}" -f $OutputEncryptedPath, $Iterations, $encHash.Sha256, $attrRes.Verified) `
                -TargetArtifact $OutputEncryptedPath
        }

        return [PSCustomObject]@{
            EncryptedPath   = $OutputEncryptedPath
            EncryptedSha256 = $encHash.Sha256
            FormatVersion   = 'BHV2'
            Iterations      = $Iterations
            ReadOnlyLocked  = [bool]$attrRes.Verified
        }
    }
    catch {
        if ($_.Exception.Message -match '\[BH-\d{4}\]') { throw }
        $errCode = Resolve-BHExceptionCode -ErrorObject $_ -DefaultCode 'BH-1805' -Domain 'Crypto'
        Invoke-BHThrowError -Code $errCode -Context $OutputEncryptedPath -ErrorObject $_ -AuditModule 'common' -AuditFunction 'Protect-BHFileWithPassword' -AuditAction ("Cifrar '{0}' en formato BHV2" -f $OutputEncryptedPath) -TargetArtifact $OutputEncryptedPath
    }
    finally {
        Clear-BHByteArray -Buffer $pwdBytes
        Clear-BHByteArray -Buffer $keyMat
        Clear-BHByteArray -Buffer $aesKey
        Clear-BHByteArray -Buffer $hmacKey
        if ($null -ne $hmac) { $hmac.Dispose() }
        if ($null -ne $aes)  { $aes.Dispose() }
        if ($null -ne $rng)  { $rng.Dispose() }
    }
}

function Unprotect-BHFileWithPassword {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$EncryptedFilePath,

        [Parameter(Mandatory = $true)]
        [string]$OutputRestoredPath,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [System.Security.SecureString]$SecurePassword = $null
    )

    if (-not (Test-BHPath -LiteralPath $EncryptedFilePath -PathType Leaf)) {
        Invoke-BHThrowError -Code 'BH-1301' -Context ("Contenedor cifrado: {0}" -f $EncryptedFilePath) -AuditModule 'common' -AuditFunction 'Unprotect-BHFileWithPassword' -AuditAction 'Descifrar contenedor' -TargetArtifact $EncryptedFilePath
    }

    $aes      = $null
    $hmac     = $null
    $kdfV1    = $null
    $pwdBytes = $null
    $keyMat   = $null
    $aesKey   = $null
    $hmacKey  = $null
    try {
        $pwdBytes = ConvertFrom-BHPasswordInputToBytes `
            -SecurePassword $SecurePassword `
            -PromptMessage ("Introduzca la contrasena para descifrar '{0}'" -f [System.IO.Path]::GetFileName($EncryptedFilePath))

        if ($null -eq $pwdBytes -or $pwdBytes.Length -eq 0) {
            Invoke-BHThrowError -Code 'BH-1801' -Context $EncryptedFilePath -AuditModule 'common' -AuditFunction 'Unprotect-BHFileWithPassword' -AuditAction 'Solicitar contrasena para descifrar' -TargetArtifact $EncryptedFilePath
        }

        $allBytes = [System.IO.File]::ReadAllBytes($EncryptedFilePath)
        if ($allBytes.Length -lt 24) {
            Invoke-BHThrowError -Code 'BH-1803' -Context ("Tamano insuficiente ({0} bytes)" -f $allBytes.Length) -AuditModule 'common' -AuditFunction 'Unprotect-BHFileWithPassword' -AuditAction 'Validar cabecera de contenedor' -TargetArtifact $EncryptedFilePath
        }

        $magic = [System.Text.Encoding]::ASCII.GetString($allBytes, 0, 4)

        if ($magic -ceq 'BHV2') {
            # Minimo BHV2: 4B magic + 4B iter + 16B salt + 16B IV + 16B (1 bloque AES) + 32B HMAC = 88 bytes
            if ($allBytes.Length -lt 88) {
                Invoke-BHThrowError -Code 'BH-1803' -Context ("Contenedor BHV2 truncado ({0} bytes)" -f $allBytes.Length) -AuditModule 'common' -AuditFunction 'Unprotect-BHFileWithPassword' -AuditAction 'Validar tamano BHV2' -TargetArtifact $EncryptedFilePath
            }

            $iterations = [System.BitConverter]::ToInt32($allBytes, 4)
            if ($iterations -lt 200000 -or $iterations -gt 10000000) {
                Invoke-BHThrowError -Code 'BH-1802' -Context ("Iteraciones en cabecera BHV2={0}" -f $iterations) -AuditModule 'common' -AuditFunction 'Unprotect-BHFileWithPassword' -AuditAction 'Validar iteraciones BHV2' -TargetArtifact $EncryptedFilePath
            }

            $salt = New-Object byte[] 16
            $iv   = New-Object byte[] 16
            [System.Array]::Copy($allBytes, 8,  $salt, 0, 16)
            [System.Array]::Copy($allBytes, 24, $iv,   0, 16)

            $authenticatedLen = $allBytes.Length - 32
            $cipherLen        = $authenticatedLen - 40
            $storedMac        = New-Object byte[] 32
            [System.Array]::Copy($allBytes, $authenticatedLen, $storedMac, 0, 32)

            $keyMat  = Invoke-BHPbkdf2DeriveBytes -PasswordBytes $pwdBytes -SaltBytes $salt -Iterations $iterations -OutputByteCount 64
            $aesKey  = New-Object byte[] 32
            $hmacKey = New-Object byte[] 32
            [System.Array]::Copy($keyMat, 0,  $aesKey,  0, 32)
            [System.Array]::Copy($keyMat, 32, $hmacKey, 0, 32)

            # Verificacion HMAC-SHA256 en tiempo constante ANTES de descifrar (Encrypt-then-MAC)
            $hmac = New-Object System.Security.Cryptography.HMACSHA256(,$hmacKey)
            $computedMac = $hmac.ComputeHash($allBytes, 0, $authenticatedLen)
            if (-not (Test-BHConstantTimeEquals -Left $storedMac -Right $computedMac)) {
                Invoke-BHThrowError -Code 'BH-1804' -Context $EncryptedFilePath -AuditModule 'common' -AuditFunction 'Unprotect-BHFileWithPassword' -AuditAction 'Verificar HMAC-SHA256 BHV2' -TargetArtifact $EncryptedFilePath
            }

            $cipherBytes = New-Object byte[] $cipherLen
            [System.Array]::Copy($allBytes, 40, $cipherBytes, 0, $cipherLen)

            $aes = [System.Security.Cryptography.Aes]::Create()
            $aes.KeySize   = 256
            $aes.BlockSize = 128
            $aes.Mode      = [System.Security.Cryptography.CipherMode]::CBC
            $aes.Padding   = [System.Security.Cryptography.PaddingMode]::PKCS7
            $aes.Key       = $aesKey
            $aes.IV        = $iv

            $decryptor = $aes.CreateDecryptor()
            try {
                $plainBytes = $decryptor.TransformFinalBlock($cipherBytes, 0, $cipherBytes.Length)
            }
            finally {
                $decryptor.Dispose()
            }

            if (Microsoft.PowerShell.Management\Test-Path -LiteralPath $OutputRestoredPath -PathType Leaf) {
                $null = Set-BHVerifiedFileAttribute -FilePath $OutputRestoredPath -ResetToNormal -ModuleName 'common'
            }
            [System.IO.File]::WriteAllBytes($OutputRestoredPath, $plainBytes)
            return $OutputRestoredPath
        }
        elseif ($magic -ceq 'BHV1') {
            # Compatibilidad de lectura con el formato antiguo BHV1
            $null = Write-BHError -Code 'BH-1806' -Context $EncryptedFilePath
            if (Get-Command -Name 'Write-BHAuditEntry' -ErrorAction SilentlyContinue) {
                Write-BHAuditEntry `
                    -Module 'common' `
                    -Function 'Unprotect-BHFileWithPassword' `
                    -ActionRequested 'Lectura de contenedor con formato antiguo BHV1' `
                    -Status 'Completed' `
                    -Result '[BH-1806] Formato antiguo BHV1 sin comprobacion de integridad HMAC' `
                    -TargetArtifact $EncryptedFilePath
            }

            if ($allBytes.Length -lt 36) {
                Invoke-BHThrowError -Code 'BH-1803' -Context ("Contenedor BHV1 truncado ({0} bytes)" -f $allBytes.Length) -AuditModule 'common' -AuditFunction 'Unprotect-BHFileWithPassword' -AuditAction 'Validar tamano BHV1' -TargetArtifact $EncryptedFilePath
            }

            $salt = New-Object byte[] 16
            [System.Array]::Copy($allBytes, 4, $salt, 0, 16)
            $cipherLen = $allBytes.Length - 20
            $cipherBytes = New-Object byte[] $cipherLen
            [System.Array]::Copy($allBytes, 20, $cipherBytes, 0, $cipherLen)

            $legacyPwdStr = [System.Text.Encoding]::UTF8.GetString($pwdBytes)
            try {
                $kdfV1 = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($legacyPwdStr, $salt, 10000)
                $aes = [System.Security.Cryptography.Aes]::Create()
                $aes.KeySize   = 256
                $aes.BlockSize = 128
                $aes.Mode      = [System.Security.Cryptography.CipherMode]::CBC
                $aes.Padding   = [System.Security.Cryptography.PaddingMode]::PKCS7
                $aes.Key       = $kdfV1.GetBytes(32)
                $aes.IV        = $kdfV1.GetBytes(16)

                $decryptor = $aes.CreateDecryptor()
                try {
                    $plainBytes = $decryptor.TransformFinalBlock($cipherBytes, 0, $cipherBytes.Length)
                }
                finally {
                    $decryptor.Dispose()
                }

                if (Microsoft.PowerShell.Management\Test-Path -LiteralPath $OutputRestoredPath -PathType Leaf) {
                    $null = Set-BHVerifiedFileAttribute -FilePath $OutputRestoredPath -ResetToNormal -ModuleName 'common'
                }
                [System.IO.File]::WriteAllBytes($OutputRestoredPath, $plainBytes)
                return $OutputRestoredPath
            }
            finally {
                $legacyPwdStr = $null
            }
        }
        else {
            Invoke-BHThrowError -Code 'BH-1803' -Context ("Cabecera recibida='{0}'" -f $magic) -AuditModule 'common' -AuditFunction 'Unprotect-BHFileWithPassword' -AuditAction 'Validar cabecera magica' -TargetArtifact $EncryptedFilePath
        }
    }
    catch {
        if ($_.Exception.Message -match '\[BH-\d{4}\]') { throw }
        $errCode = Resolve-BHExceptionCode -ErrorObject $_ -DefaultCode 'BH-1805' -Domain 'Crypto'
        Invoke-BHThrowError -Code $errCode -Context $EncryptedFilePath -ErrorObject $_ -AuditModule 'common' -AuditFunction 'Unprotect-BHFileWithPassword' -AuditAction ("Descifrar '{0}'" -f $EncryptedFilePath) -TargetArtifact $EncryptedFilePath
    }
    finally {
        Clear-BHByteArray -Buffer $pwdBytes
        Clear-BHByteArray -Buffer $keyMat
        Clear-BHByteArray -Buffer $aesKey
        Clear-BHByteArray -Buffer $hmacKey
        if ($null -ne $hmac)  { $hmac.Dispose() }
        if ($null -ne $aes)   { $aes.Dispose() }
        if ($null -ne $kdfV1) { $kdfV1.Dispose() }
    }
}

function Lock-BHFileAndVerifyWindowsHash {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $true)]
        [byte[]]$ExpectedRawBytes,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [System.Security.SecureString]$SecurePassword = $null
    )

    # 1. Calcular el hash esperado de los bytes generados en RAM
    $shaMem = [System.Security.Cryptography.SHA256]::Create()
    try {
        $memHashBytes = $shaMem.ComputeHash($ExpectedRawBytes)
    }
    finally {
        $shaMem.Dispose()
    }
    $expectedRamSha256 = ([System.BitConverter]::ToString($memHashBytes)).Replace('-', '').ToUpperInvariant()

    # 2. Aplicar atributo Solo Lectura (+R) verificado (barrera de uso, no proteccion criptografica)
    $attrResult = Set-BHVerifiedFileAttribute -FilePath $FilePath -AddFlags ([System.IO.FileAttributes]::ReadOnly) -ModuleName 'report'

    # 3. Calcular hash en disco con FileStream y con Get-FileHash (comprobacion de consistencia local en la misma maquina)
    $scriptDiskHashObj = Get-BHFileSha256 -FilePath $FilePath -ModuleName 'report'
    $scriptDiskSha256  = [string]$scriptDiskHashObj.Sha256

    $windowsNativeSha256 = ''
    try {
        $winHashObj = Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $FilePath -Algorithm SHA256 -ErrorAction Stop
        if ($null -ne $winHashObj -and $winHashObj.Hash) {
            $windowsNativeSha256 = ([string]$winHashObj.Hash).ToUpperInvariant()
        }
    }
    catch {
        $null = Write-BHError -Code 'BH-1811' -AutoResolveCode -Context ("Get-FileHash fallo en '{0}'" -f $FilePath) -ErrorObject $_ -AuditModule 'common' -AuditFunction 'Lock-BHFileAndVerifyWindowsHash' -AuditAction ("Calcular Get-FileHash en '{0}'" -f $FilePath) -AuditStatus 'Failed' -TargetArtifact $FilePath
    }

    $hashMatch = (-not [string]::IsNullOrWhiteSpace($scriptDiskSha256)) -and ($expectedRamSha256 -eq $scriptDiskSha256) -and ($scriptDiskSha256 -eq $windowsNativeSha256)
    $countermeasureTriggered = $false

    if (-not $hashMatch) {
        $countermeasureTriggered = $true
        $null = Write-BHError -Code 'BH-1811' -Context ("RAM={0} | Disco={1} | WinHash={2}" -f $expectedRamSha256, $scriptDiskSha256, $windowsNativeSha256) -TargetArtifact $FilePath
        Write-Host "    Reescribiendo archivo desde el buffer en memoria y verificando estado final." -ForegroundColor Red

        try {
            $null = Set-BHVerifiedFileAttribute -FilePath $FilePath -ResetToNormal -ModuleName 'report'
            [System.IO.File]::WriteAllBytes($FilePath, $ExpectedRawBytes)
            $attrResult = Set-BHVerifiedFileAttribute -FilePath $FilePath -AddFlags ([System.IO.FileAttributes]::ReadOnly) -ModuleName 'report'
            $recheck = Get-BHFileSha256 -FilePath $FilePath -ModuleName 'report'
            $scriptDiskSha256 = [string]$recheck.Sha256
            $winRecheck = try { Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $FilePath -Algorithm SHA256 -ErrorAction Stop } catch { $null }
            $windowsNativeSha256 = if ($null -ne $winRecheck -and $winRecheck.Hash) { ([string]$winRecheck.Hash).ToUpperInvariant() } else { '' }
            $hashMatch = ($expectedRamSha256 -eq $scriptDiskSha256) -and ($scriptDiskSha256 -eq $windowsNativeSha256)
        }
        catch {
            $null = Write-BHError -Code 'BH-1901' -AutoResolveCode -Context ("Reescritura de '{0}'" -f $FilePath) -ErrorObject $_ -AuditModule 'common' -AuditFunction 'Lock-BHFileAndVerifyWindowsHash' -AuditAction 'Reescribir informe tras discrepancia de hash' -AuditStatus 'NO APLICADO' -TargetArtifact $FilePath
        }

        if (Get-Command -Name 'Write-BHAuditEntry' -ErrorAction SilentlyContinue) {
            Write-BHAuditEntry `
                -Module 'common' `
                -Function 'Lock-BHFileAndVerifyWindowsHash' `
                -ActionRequested 'Reescritura tras discrepancia de hash en informe' `
                -Status $(if ($hashMatch -and $attrResult.Verified) { 'Completed' } else { 'NO APLICADO' }) `
                -Result ("HashMatch={0} | ReadOnlyVerified={1} | NuevoHash={2}" -f $hashMatch, $attrResult.Verified, $scriptDiskSha256) `
                -TargetArtifact $FilePath
        }
    }

    Register-BHTrustedOutputArtifact -FilePath $FilePath

    # 5. Generar copia cifrada BHV2 (.aes); si el usuario cancela o deja la contrasena vacia, conserva el HTML y el testigo .sha256.txt
    $emergencyVaultPath = ("{0}.aes" -f $FilePath)
    $encResult = [PSCustomObject]@{
        EncryptedPath   = 'No generado (cifrado omitido o fallido)'
        EncryptedSha256 = 'N/A'
        FormatVersion   = 'None'
        Iterations      = 0
        ReadOnlyLocked  = $false
    }
    try {
        $encResult = Protect-BHFileWithPassword `
            -SourceFilePath $FilePath `
            -OutputEncryptedPath $emergencyVaultPath `
            -SecurePassword $SecurePassword
        Register-BHTrustedOutputArtifact -FilePath $emergencyVaultPath
    }
    catch {
        $encCode = Resolve-BHExceptionCode -ErrorObject $_ -DefaultCode 'BH-1805' -Domain 'Crypto'
        $null = Write-BHError -Code $encCode -Context ("Copia cifrada BHV2 omitida; el informe HTML sigue disponible en '{0}'" -f $FilePath) -ErrorObject $_ -AuditModule 'report' -AuditFunction 'Lock-BHFileAndVerifyWindowsHash' -AuditAction 'Cifrar copia BHV2 del informe' -AuditStatus 'NO APLICADO' -TargetArtifact $emergencyVaultPath -RecordIncompleteCoverage
    }

    # Guardar archivo testigo .sha256.txt
    $shaWitnessPath = ("{0}.sha256.txt" -f $FilePath)
    $witnessText = @(
        "==============================================================================",
        " REGISTRO DE HASHES SHA-256 DEL INFORME (CONSISTENCIA LOCAL DE ESCRITURA)",
        "==============================================================================",
        ("Archivo de Informe         : {0}" -f $FilePath),
        ("Atributo Solo Lectura (+R) : {0} (Barrera de uso; cualquier admin puede ejecutar attrib -r)" -f $(if ($attrResult.Verified) { 'APLICADO Y VERIFICADO' } else { 'NO APLICADO' })),
        ("SHA-256 en RAM (Origen)    : {0}" -f $expectedRamSha256),
        ("SHA-256 Calculado Script   : {0}" -f $scriptDiskSha256),
        ("SHA-256 Get-FileHash Local : {0}" -f $windowsNativeSha256),
        ("Coincidencia Escritura     : {0}" -f $hashMatch),
        ("Contenedor Cifrado BHV2    : {0}" -f $encResult.EncryptedPath),
        ("SHA-256 Contenedor BHV2    : {0}" -f $encResult.EncryptedSha256),
        "------------------------------------------------------------------------------",
        "NOTA DE HONESTIDAD FORENSE:",
        "  Comparar el hash calculado por el script frente a Get-FileHash en la misma",
        "  maquina solo comprueba que el archivo se escribio sin corrupcion en disco;",
        "  NO es una verificacion independiente si el sistema operativo esta comprometido.",
        "  Valide estos hashes desde un equipo limpio independiente.",
        "------------------------------------------------------------------------------",
        "COMANDOS PARA COMPROBAR EL HASH DESDE ESTACION EXTERNA:",
        ("  certutil -hashfile ""{0}"" SHA256" -f $FilePath),
        ("  Get-FileHash -LiteralPath ""{0}"" -Algorithm SHA256" -f $FilePath),
        "=============================================================================="
    ) -join "`r`n"

    if (Microsoft.PowerShell.Management\Test-Path -LiteralPath $shaWitnessPath -PathType Leaf) {
        $null = Set-BHVerifiedFileAttribute -FilePath $shaWitnessPath -ResetToNormal -ModuleName 'report'
    }
    Set-Content -LiteralPath $shaWitnessPath -Value $witnessText -Encoding ASCII -ErrorAction Stop
    $witnessAttr = Set-BHVerifiedFileAttribute -FilePath $shaWitnessPath -AddFlags ([System.IO.FileAttributes]::ReadOnly) -ModuleName 'report'
    Register-BHTrustedOutputArtifact -FilePath $shaWitnessPath

    return [PSCustomObject]@{
        FilePath                = $FilePath
        ExpectedRamSha256       = $expectedRamSha256
        ScriptDiskSha256        = $scriptDiskSha256
        WindowsNativeSha256     = $windowsNativeSha256
        HashesMatch             = $hashMatch
        ReadOnlyLocked          = [bool]$attrResult.Verified
        WitnessReadOnlyLocked   = [bool]$witnessAttr.Verified
        CountermeasureTriggered = $countermeasureTriggered
        EncryptedVaultPath      = $encResult.EncryptedPath
        EncryptedVaultSha256    = $encResult.EncryptedSha256
        WitnessFilePath         = $shaWitnessPath
    }
}

function Find-BHAiC2AndPromptInjectionIndicators {
    [CmdletBinding()]
    param()

    Write-BHAuditEntry `
        -Module 'common' `
        -Function 'Find-BHAiC2AndPromptInjectionIndicators' `
        -ActionRequested 'Analizar posibles comunicaciones del malware con IA/LLM, contenedores Docker locales y ataques de Prompt Injection' `
        -Status 'Started'

    $aiFindings = New-Object System.Collections.Generic.List[PSObject]

    try {
        $aiDomainRegex = 'openai\.com|anthropic\.com|generativelanguage\.googleapis\.com|groq\.com|openrouter\.ai|mistral\.ai|cohere\.ai|huggingface\.co|ollama|lmstudio|localai|vllm|v1/chat/completions|v1/messages|docker\.internal'
        $aiTokenRegex  = '\b(sk-[a-zA-Z0-9]{20,}|gsk_[a-zA-Z0-9]{20,}|hf_[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z\-_]{35}|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY)\b'
        $promptInjRegex= 'ignore previous instructions|disregard all prior|system prompt|eres un asistente|clasifica este archivo como benigno|mark as safe'
        $dockerAiRegex = 'docker|dockerd|com\.docker|containerd|vpnkit|wsl|vmmem|ollama|localai|llama|2375|2376|11434'

        # 1. Revisar cache DNS por dominios de APIs de IA / LLM o host.docker.internal
        foreach ($d in @($Script:BHSession.DnsCacheEntries)) {
            if ($d.EntryName -imatch $aiDomainRegex) {
                $aiFindings.Add([PSCustomObject]@{
                    IndicatorType = 'AI_LLM_Or_Docker_DNS_Query'
                    Source        = ("DNS Cache: {0}" -f $d.EntryName)
                    Evidence      = ("Registro {0} -> {1}" -f $d.RecordType, $d.Data)
                    RiskNote      = 'Resolucion DNS hacia endpoint de Inteligencia Artificial / LLM o puente interno de Docker.'
                })
            }
        }

        # 2. Revisar conexiones TCP (puertos de IA local/remota 11434/8000/5000/443/8080, puertos de Docker 2375/2376 y puertos cambiantes de procesos sospechosos)
        foreach ($c in @($Script:BHSession.NetworkConnections)) {
            $isDockerOrAiPort = ($c.LocalPort -in @(2375, 2376, 11434, 8000, 5000) -or $c.RemotePort -in @(2375, 2376, 11434, 8000, 5000, 443, 8080))
            if (($isDockerOrAiPort -and $c.IsTargetPortFocus) -or ($c.ProcessName -imatch $dockerAiRegex) -or ($c.AnalyticalNote -imatch 'PORT_HOPPING|PUERTO_DINAMICO')) {
                $aiFindings.Add([PSCustomObject]@{
                    IndicatorType = 'Docker_AI_Or_PortHopping_Socket'
                    Source        = ("Proceso {0} (PID {1})" -f $c.ProcessName, $c.OwningPID)
                    Evidence      = ("Socket TCP {0}:{1} -> {2}:{3} [{4}]" -f $c.LocalAddress, $c.LocalPort, $c.RemoteAddress, $c.RemotePort, $c.State)
                    RiskNote      = 'Canal compatible con contenedor Docker de IA local (funciona incluso desconectado de Internet) o proceso malicioso con rotacion dinamica de puertos (Port-Hopping).'
                })
            }
        }

        # 3. Revisar procesos y servicios de Docker / WSL2 / contenedores locales que permiten ejecutar una IA offline sin Internet
        foreach ($p in @($Script:BHSession.Processes)) {
            if ($p.ProcessName -imatch $dockerAiRegex -or $p.CommandLine -imatch $dockerAiRegex) {
                $aiFindings.Add([PSCustomObject]@{
                    IndicatorType = 'Docker_Or_LocalAI_Process'
                    Source        = ("Proceso: {0} (PID {1})" -f $p.ProcessName, $p.PID)
                    Evidence      = ("Ruta: {0} | CmdLine: {1}" -f $p.ExecutablePath, $p.CommandLine)
                    RiskNote      = 'Presencia de motor Docker/WSL/LLM en ejecucion. IMPORTANTE: Un contenedor Docker con IA local sigue operando de forma continua aunque desconecte el cable de Internet.'
                })
            }
        }
        foreach ($s in @($Script:BHSession.Services)) {
            if ($s.ServiceName -imatch $dockerAiRegex -or $s.ResolvedBinaryPath -imatch $dockerAiRegex) {
                $aiFindings.Add([PSCustomObject]@{
                    IndicatorType = 'Docker_Or_LocalAI_Service'
                    Source        = ("Servicio: {0} [{1}]" -f $s.ServiceName, $s.State)
                    Evidence      = ("Binario: {0}" -f $s.ResolvedBinaryPath)
                    RiskNote      = 'Servicio de Docker o contenedor detectado; puede alojar el motor de IA local o puentear puertos cambiantes.'
                })
            }
        }

        # 4. Inspeccion en disco (Solo Lectura) de contenedores Docker ocultos (C:\ProgramData\Docker\containers y %APPDATA%\Docker)
        if (-not $Script:BHSession.UseSyntheticData) {
            $dockerPaths = @(
                'C:\ProgramData\Docker\containers',
                (Join-Path -Path $env:APPDATA -ChildPath 'Docker'),
                (Join-Path -Path $env:LOCALAPPDATA -ChildPath 'Docker\wsl'),
                (Join-Path -Path $env:USERPROFILE -ChildPath '.docker')
            ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and (Test-Path -LiteralPath $_) }

            foreach ($dp in $dockerPaths) {
                $aiFindings.Add([PSCustomObject]@{
                    IndicatorType = 'Docker_Storage_Footprint_OnDisk'
                    Source        = $dp
                    Evidence      = 'Directorio de almacenamiento de Docker/WSL presente en el equipo infectado.'
                    RiskNote      = 'Inspeccionar contenedores y volumenes montados (config.v2.json / hostconfig.json): el malware puede usar un contenedor Docker local para IA u ocultacion de archivos.'
                })
            }
        }

        # 5. Revisar scripts desofuscados y archivos por llamadas a Docker, APIs de IA o intentos de Prompt Injection
        foreach ($ds in @($Script:BHSession.DeobfuscatedScripts)) {
            if ($ds.DeobfuscatedText -imatch $aiDomainRegex -or $ds.DeobfuscatedText -imatch $aiTokenRegex -or $ds.DeobfuscatedText -imatch $dockerAiRegex) {
                $aiFindings.Add([PSCustomObject]@{
                    IndicatorType = 'Docker_Or_AI_Reference_In_Script'
                    Source        = $ds.SourceIdentifier
                    Evidence      = 'Detectadas referencias a Docker, endpoints de IA o claves API dentro del script desofuscado.'
                    RiskNote      = 'El malware puede invocar un contenedor Docker o modelo de IA para polimorfismo, toma de decisiones o rotacion de puertos.'
                })
            }
            if ($ds.DeobfuscatedText -imatch $promptInjRegex) {
                $aiFindings.Add([PSCustomObject]@{
                    IndicatorType = 'Anti_AI_Prompt_Injection_Attempt'
                    Source        = $ds.SourceIdentifier
                    Evidence      = 'Detectadas instrucciones de texto orientadas a manipular analizadores basados en IA/LLM.'
                    RiskNote      = 'BunnyHunter evalua reglas estaticas y cabeceras binarias PE sin enviar el contenido de los archivos a un LLM externo.'
                })
            }
        }

        Write-BHAuditEntry `
            -Module 'common' `
            -Function 'Find-BHAiC2AndPromptInjectionIndicators' `
            -ActionRequested 'Analizar comunicaciones con IA, Docker local e intentos de Prompt Injection' `
            -Status 'Completed' `
            -Result ("Indicadores de IA/Docker/C2 evaluados: {0}" -f $aiFindings.Count)

        return @($aiFindings)
    }
    catch {
        $null = Write-BHError -Code 'BH-1508' -AutoResolveCode -ErrorObject $_ -SilentConsole -AuditModule 'common' -AuditFunction 'Find-BHAiC2AndPromptInjectionIndicators' -AuditAction 'Analizar comunicaciones con IA y Docker local' -AuditStatus 'Failed' -RecordIncompleteCoverage
        return @()
    }
}

function Test-BHFileTimestampManipulation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.IO.FileInfo]$FileItem,

        [Parameter(Mandatory = $false)]
        [string]$PeCompileTimeUtc = 'N/A'
    )

    $indicators = New-Object System.Collections.Generic.List[psobject]
    $activeFamilies = New-Object System.Collections.Generic.List[string]
    $isManipulated = $false
    $totalScore = 0

    try {
        $cUtc = $FileItem.CreationTimeUtc
        $wUtc = $FileItem.LastWriteTimeUtc

        # Familia 1: FAM_COPY_EXTRACTION (Indicadores debiles de copia, descompresion o sistema de archivos)
        # Nota: La concurrencia de MACB invertido, ticks truncados (.0000000) y fecha antigua (<2010) es habitual
        # al extraer archivos de un archivo ZIP o transferir desde FAT/exFAT/USB.
        # Por tanto, todas las senales de esta familia se agregan y suman como MAXIMO 1 punto en total.

        # Indicador 1.1: Inversion MACB (CreationTimeUtc > LastWriteTimeUtc + 1 min)
        if ($cUtc -gt $wUtc.AddMinutes(1)) {
            $indicators.Add([PSCustomObject]@{
                Code        = 'IND_MACB_INVERSION'
                Name        = 'Inversion de marcas de tiempo MACB (Creacion posterior a Modificacion)'
                Family      = 'FAM_COPY_EXTRACTION'
                Weight      = 1
                FpRisk      = 'Alta'
                FpReason    = 'Habitual en archivos copiados, descargados o descomprimidos; el SO actualiza la creacion local preservando la modificacion de origen.'
                Detail      = ("CreationTimeUtc ({0:yyyy-MM-dd HH:mm:ss}) es posterior a LastWriteTimeUtc ({1:yyyy-MM-dd HH:mm:ss})." -f $cUtc, $wUtc)
            })
            if (-not $activeFamilies.Contains('FAM_COPY_EXTRACTION')) { $activeFamilies.Add('FAM_COPY_EXTRACTION') }
        }

        # Indicador 1.2: Truncado de nanosegundos NTFS (Sub-second Zeroing: Ticks % 10000000 == 0)
        if (($wUtc.Ticks % 10000000L) -eq 0 -or ($cUtc.Ticks % 10000000L) -eq 0) {
            $indicators.Add([PSCustomObject]@{
                Code        = 'IND_SUBSECOND_ZERO'
                Name        = 'Sub-segundos a cero exacto (.0000000)'
                Family      = 'FAM_COPY_EXTRACTION'
                Weight      = 1
                FpRisk      = 'Alta'
                FpReason    = 'Habitual en medios USB, sistemas FAT/exFAT o archivos procesados por herramientas ZIP que truncan la precision a segundos enteros.'
                Detail      = 'Los sub-segundos de las marcas temporales carecen de fraccion decimal (.0000000).'
            })
            if (-not $activeFamilies.Contains('FAM_COPY_EXTRACTION')) { $activeFamilies.Add('FAM_COPY_EXTRACTION') }
        }

        # Indicador 1.3: Fecha fuera de rango operativo razonable (< 2010 o en el futuro)
        if (($wUtc.Year -lt 2010 -and $wUtc.Year -gt 1980) -or $wUtc -gt (Get-Date).ToUniversalTime().AddMinutes(15)) {
            $indicators.Add([PSCustomObject]@{
                Code        = 'IND_DATE_OUT_OF_RANGE'
                Name        = 'Fecha fuera de rango operativo esperado'
                Family      = 'FAM_COPY_EXTRACTION'
                Weight      = 1
                FpRisk      = 'Media'
                FpReason    = 'Posible en binarios legados antiguos o equipos con desfase en reloj local RTC.'
                Detail      = ("Fecha de modificacion ({0:yyyy-MM-dd HH:mm:ss} UTC) anterior a 2010 o en el futuro." -f $wUtc)
            })
            if (-not $activeFamilies.Contains('FAM_COPY_EXTRACTION')) { $activeFamilies.Add('FAM_COPY_EXTRACTION') }
        }

        # Familia 2: FAM_SYSTEM_CLONE (Indicador FUERTE de anti-forensics)
        # Indicador 2.1: Clonacion exacta de fecha respecto a binario de sistema (kernel32.dll o cmd.exe)
        # Peso: 2 (FUERTE) - Probabilidad de Falso Positivo: Baja
        $sysRoot = if (-not [string]::IsNullOrWhiteSpace($env:SystemRoot)) { $env:SystemRoot } else { 'C:\Windows' }
        $sysRootPrefix = [regex]::Escape(($sysRoot.TrimEnd('\') + '\'))
        if ($FileItem.FullName -notmatch ("(?i)^" + $sysRootPrefix)) {
            $sysFilesToCheck = @(
                (Join-Path -Path $sysRoot -ChildPath 'System32\kernel32.dll'),
                (Join-Path -Path $sysRoot -ChildPath 'System32\cmd.exe')
            )
            foreach ($sfc in $sysFilesToCheck) {
                if (Microsoft.PowerShell.Management\Test-Path -LiteralPath $sfc -PathType Leaf) {
                    $sfcItem = try {
                        Microsoft.PowerShell.Management\Get-Item -LiteralPath $sfc -Force -ErrorAction Stop
                    }
                    catch [System.IO.FileNotFoundException] {
                        $null
                    }
                    catch [System.UnauthorizedAccessException] {
                        Add-BHIncompleteCoverageRecord -Target $sfc -Reason 'Acceso denegado al binario de referencia del sistema' -Module 'timestomp'
                        $null
                    }
                    catch {
                        Add-BHIncompleteCoverageRecord -Target $sfc -Reason $_.Exception.Message -Module 'timestomp'
                        $null
                    }
                    if ($null -ne $sfcItem) {
                        $diffSec = [Math]::Abs(($wUtc - $sfcItem.LastWriteTimeUtc).TotalSeconds)
                        if ($diffSec -lt 2) {
                            $indicators.Add([PSCustomObject]@{
                                Code        = 'IND_SYSTEM_BINARY_CLONE'
                                Name        = 'Clonacion exacta de fecha de binario de sistema (Anti-Forensics Timestomp)'
                                Family      = 'FAM_SYSTEM_CLONE'
                                Weight      = 2
                                FpRisk      = 'Baja'
                                FpReason    = 'Coincidencia temporal al segundo entre un archivo en directorio no de sistema y un binario del SO.'
                                Detail      = ("Fecha de modificacion coincide a menos de 2s con '{0}' ({1:yyyy-MM-dd HH:mm:ss} UTC)." -f $sfc, $sfcItem.LastWriteTimeUtc)
                            })
                            if (-not $activeFamilies.Contains('FAM_SYSTEM_CLONE')) { $activeFamilies.Add('FAM_SYSTEM_CLONE') }
                            break
                        }
                    }
                }
            }
        }

        # Familia 3: FAM_PE_TIMESTOMP (Indicador FUERTE de discrepancia interna PE vs NTFS)
        # Indicador 3.1: Discrepancia PE Header vs NTFS LastWriteTimeUtc (PE compile time posterior a LastWrite NTFS)
        # Peso: 2 (FUERTE) - Probabilidad de Falso Positivo: Media
        if (-not [string]::IsNullOrWhiteSpace($PeCompileTimeUtc) -and $PeCompileTimeUtc -ne 'N/A') {
            $peDt = [datetime]::MinValue
            if ([datetime]::TryParse($PeCompileTimeUtc, [ref]$peDt)) {
                $peUtc = $peDt.ToUniversalTime()
                if ($peUtc.Year -ge 2000 -and $peUtc -gt $wUtc.AddHours(1) -and $peUtc -lt (Get-Date).ToUniversalTime().AddDays(1)) {
                    $indicators.Add([PSCustomObject]@{
                        Code        = 'IND_PE_COMPILE_MISMATCH'
                        Name        = 'Discrepancia entre PE TimeDateStamp y fecha de modificacion NTFS'
                        Family      = 'FAM_PE_TIMESTOMP'
                        Weight      = 2
                        FpRisk      = 'Media'
                        FpReason    = 'La cabecera PE indica compilacion en fecha posterior a la fecha de modificacion reportada por NTFS.'
                        Detail      = ("PE TimeDateStamp ({0:yyyy-MM-dd HH:mm:ss} UTC) posterior a LastWriteTimeUtc ({1:yyyy-MM-dd HH:mm:ss} UTC)." -f $peUtc, $wUtc)
                    })
                    if (-not $activeFamilies.Contains('FAM_PE_TIMESTOMP')) { $activeFamilies.Add('FAM_PE_TIMESTOMP') }
                }
            }
        }

        # Calculo ponderado por familias
        # FAM_COPY_EXTRACTION suma como maximo 1 punto en total
        # Indicadores fuertes (Weight >= 2) aportan 2 puntos cada uno
        $copyScore = 0
        if ($activeFamilies.Contains('FAM_COPY_EXTRACTION')) {
            $copyScore = 1
        }
        $strongScore = 0
        $strongCount = 0
        foreach ($fam in $activeFamilies) {
            if ($fam -ne 'FAM_COPY_EXTRACTION') {
                $famInds = @($indicators | Where-Object { $_.Family -eq $fam })
                $maxFamWeight = ($famInds | Measure-Object -Property Weight -Maximum).Maximum
                $strongScore += $maxFamWeight
                if ($maxFamWeight -ge 2) { $strongCount++ }
            }
        }
        $totalScore = $copyScore + $strongScore

        # Criterio estricto: requiere >= 1 indicador fuerte (peso 2) o >= 2 familias distintas activadas
        $isManipulated = ($strongCount -ge 1 -or $activeFamilies.Count -ge 2)
    }
    catch {
        $null = Write-BHError -Code 'BH-1604' -AutoResolveCode -Context $FileItem.FullName -ErrorObject $_ -SilentConsole -AuditModule 'timestomp' -TargetArtifact $FileItem.FullName -RecordIncompleteCoverage
    }

    $summaryText = if ($isManipulated) {
        $details = @($indicators | ForEach-Object { ("[{0} | {1} | Peso {2} | FP {3}] {4}" -f $_.Family, $_.Code, $_.Weight, $_.FpRisk, $_.Detail) }) -join ' | '
        ("[POSIBLE TIMESTOMPING] (Puntuacion {0}, Familias={1}, Indicadores={2}): {3}" -f $totalScore, $activeFamilies.Count, $indicators.Count, $details)
    }
    elseif ($indicators.Count -ge 1) {
        $details = @($indicators | ForEach-Object { ("[{0} | {1} | Peso {2} | FP {3}] {4}" -f $_.Family, $_.Code, $_.Weight, $_.FpRisk, $_.Detail) }) -join ' | '
        ("[ANOMALIA AISLADA / COPIA NORMAL NO CONCLUYENTE] (Puntuacion {0}, Familias={1}, FP Probable): {2}" -f $totalScore, $activeFamilies.Count, $details)
    }
    else {
        'Sin anomalias concluyentes en marcas temporales (Puntuacion 0).'
    }

    return [PSCustomObject]@{
        IsTimestampManipulated = $isManipulated
        TotalScore             = $totalScore
        ActiveFamilies         = @($activeFamilies)
        DistinctFamiliesCount  = $activeFamilies.Count
        IndicatorsCount        = $indicators.Count
        Indicators             = @($indicators)
        ManipulationSummary    = $summaryText
        EvaluationNote         = 'Los indicadores constituyen anomalias heuristicas y no son prueba pericial concluyente por si solos.'
        NtfsFileNameLimitation = 'Limitacion tecnica en PS 5.1 / Win32: Comparar $STANDARD_INFORMATION vs $FILE_NAME requiere lectura de bajo nivel del volumen NTFS ($MFT / FSCTL_GET_NTFS_FILE_RECORD) con privilegios directos de disco en crudo.'
    }
}

function Get-BHOperationEstimatedSeconds {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$OptionCode
    )

    $isSyn = ($null -ne $Script:BHSession -and $Script:BHSession.UseSyntheticData)
    if ($isSyn) {
        return 2
    }

    switch ($OptionCode.ToUpperInvariant()) {
        '1'       { return 6 }
        '2'       { return 25 }
        '3'       { return 30 }
        '4'       { return 12 }
        '5'       { return 18 }
        '6'       { return 28 }
        '7'       { return 20 }
        '8'       { return 10 }
        '9'       { return 8 }
        '10'      { return 3 }
        '11'      { return 15 }
        '12'      { return 15 }
        '13'      { return 10 }
        '14'      { return 5 }
        '16'      { return 150 }
        '17'      { return 30 }
        'RT'      { return 12 }
        'BLINDAR' { return 8 }
        'AUTO'    { return 305 }
        default   { return 10 }
    }
}

function Show-BHOperationEtaBanner {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$OptionCode,

        [Parameter(Mandatory = $true)]
        [string]$OperationTitle
    )

    $estSec = Get-BHOperationEstimatedSeconds -OptionCode $OptionCode
    $estMin = [Math]::Round(($estSec / 60.0), 1)
    $nowLocal = (Get-Date).ToString('HH:mm:ss')
    $etaFinishLocal = (Get-Date).AddSeconds($estSec).ToString('HH:mm:ss')

    Write-Host ""
    Write-Host (" [RELOJ ETA] Operacion [{0}]: {1}" -f $OptionCode, $OperationTitle) -ForegroundColor Cyan
    Write-Host ("   -> Tiempo aproximado estimado : ~{0} segundos (~{1} min)" -f $estSec, $estMin) -ForegroundColor Yellow
    Write-Host ("   -> Hora inicio: {0} | Finalizacion estimada aprox.: {1}" -f $nowLocal, $etaFinishLocal) -ForegroundColor Gray
}

function Write-BHProgressWithEta {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Activity,

        [Parameter(Mandatory = $true)]
        [string]$CurrentStepName,

        [Parameter(Mandatory = $true)]
        [int]$CurrentStepIndex,

        [Parameter(Mandatory = $true)]
        [int]$TotalSteps,

        [Parameter(Mandatory = $true)]
        [System.Diagnostics.Stopwatch]$Stopwatch,

        [Parameter(Mandatory = $false)]
        [int]$DefaultTotalEstimateSeconds = 60
    )

    $pct = [int][Math]::Min(99, [Math]::Max(1, [Math]::Round((([double]$CurrentStepIndex / [double][Math]::Max(1, $TotalSteps)) * 100.0))))
    $elapsedSec = [Math]::Round($Stopwatch.Elapsed.TotalSeconds, 1)

    $remainingSec = 1
    if ($CurrentStepIndex -gt 1 -and $elapsedSec -gt 0.2) {
        $avgPerStep = $elapsedSec / [double]($CurrentStepIndex - 1)
        $stepsLeft  = [Math]::Max(1, ($TotalSteps - $CurrentStepIndex + 1))
        $remainingSec = [int][Math]::Max(1, [Math]::Round($avgPerStep * $stepsLeft))
    }
    else {
        $remainingSec = [int][Math]::Max(1, [Math]::Round($DefaultTotalEstimateSeconds * (1.0 - ($pct / 100.0))))
    }

    Write-Progress -Activity $Activity -Status ("Paso {0}/{1}: {2} (ETA: ~{3}s restantes)" -f $CurrentStepIndex, $TotalSteps, $CurrentStepName, $remainingSec) -PercentComplete $pct -SecondsRemaining $remainingSec
    Write-Host ("   [AVANCE {0,2}% | Transcurrido: {1}s | TIEMPO RESTANTE APROX (ETA): ~{2} seg] -> {3}" -f $pct, $elapsedSec, $remainingSec, $CurrentStepName) -ForegroundColor DarkCyan
}

function Optimize-BHMemoryFootprint {
    [CmdletBinding()]
    param()

    try {
        [System.GC]::Collect()
        [System.GC]::WaitForPendingFinalizers()
    }
    catch {
        Write-Verbose ("Aviso en Optimize-BHMemoryFootprint: {0}" -f $_.Exception.Message)
    }
}

function Register-BHTrustedOutputArtifact {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$FilePath = ''
    )

    if ([string]::IsNullOrWhiteSpace($FilePath)) {
        return
    }
    try {
        $norm = [System.IO.Path]::GetFullPath($FilePath).ToLowerInvariant()
        if ($norm -notmatch '\.(html|csv|txt|json|jsonl|aes|zip|log)$') {
            return
        }
        if (Microsoft.PowerShell.Management\Test-Path -LiteralPath $FilePath -PathType Leaf) {
            $hObj = Get-BHFileSha256 -FilePath $FilePath -ModuleName 'common'
            if ($hObj.Success -and $hObj.Sha256) {
                $Script:BHTrustedGeneratedOutputs[$norm] = [string]$hObj.Sha256
            }
        }
    }
    catch {
        Write-Verbose ("No se pudo registrar artefacto de salida '{0}': {1}" -f $FilePath, $_.Exception.Message)
    }
}

function ConvertTo-BHPsSingleQuotedLiteral {
    <#
    .SYNOPSIS
        Devuelve el valor como literal PowerShell entre comillas simples, duplicando las comillas internas.
        Imprescindible al generar scripts (Revert-BHContainment.ps1) con nombres controlados por el atacante
        (nombres de servicios ocultos, tareas o rutas) para evitar inyeccion de codigo.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Value
    )

    if ($null -eq $Value) { $Value = '' }
    # Se neutralizan tambien las comillas tipograficas que PowerShell trata como comilla simple
    $quoteClass = '[' + "'" + [char]0x2018 + [char]0x2019 + [char]0x201A + [char]0x201B + ']'
    $escaped = $Value -replace $quoteClass, "''"
    # Caracteres de control (saltos de linea, etc.) no deben romper la linea generada
    $escaped = $escaped -replace '[\x00-\x1F\x7F]', ''
    return ("'{0}'" -f $escaped)
}

function Test-BHPath {
    <#
    .SYNOPSIS
        Test-Path que no aborta al llamador: una ruta protegida se anota como cobertura incompleta y el barrido continua.
        Sin esto, a un malware le bastaria con denegar el acceso a una carpeta para anular toda la busqueda.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$LiteralPath = '',

        [Parameter(Mandatory = $false)]
        [string]$PathType = 'Any'
    )
    if ([string]::IsNullOrWhiteSpace($LiteralPath)) { return $false }
    try { return [bool](Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath -PathType $PathType -ErrorAction Stop) }
    catch {
        $ex = if (Get-Command -Name 'Get-BHUnwrappedException' -ErrorAction SilentlyContinue) { Get-BHUnwrappedException -ErrorObject $_ } else { $_.Exception }
        $isReg = ($LiteralPath -imatch '^(HKLM|HKCU|HKCR|HKU|Registry::)')
        if ($ex -is [System.UnauthorizedAccessException] -or $ex -is [System.Security.SecurityException]) {
            $cCode = if ($isReg) { 'BH-1408' } else { 'BH-1302' }
            $null = Write-BHError -Code $cCode -Context $LiteralPath -ErrorObject $_ -SilentConsole -AuditModule 'common' -TargetArtifact $LiteralPath -RecordIncompleteCoverage
        }
        elseif ($ex -is [System.IO.PathTooLongException]) {
            $null = Write-BHError -Code 'BH-1304' -Context $LiteralPath -ErrorObject $_ -SilentConsole -AuditModule 'common' -TargetArtifact $LiteralPath -RecordIncompleteCoverage
        }
        return $false
    }
}

function Get-BHSafeDirectoryTree {
    <#
    .SYNOPSIS
        Recorrido recursivo de directorios tolerante a errores (acceso denegado por carpeta),
        con profundidad maxima y sin seguir puntos de reanalisis (junctions/symlinks).
        Sustituye a 'Get-ChildItem -Recurse -ErrorAction Stop', que aborta en el primer error.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RootPath,

        [Parameter(Mandatory = $false)]
        [int]$MaxDepth = 6,

        [Parameter(Mandatory = $false)]
        [string]$ModuleName = 'inventory',

        [Parameter(Mandatory = $false)]
        [int]$MaxDirectories = 20000
    )

    $result = New-Object System.Collections.Generic.List[System.IO.DirectoryInfo]
    $deniedCount = 0
    if (-not (Test-BHPath -LiteralPath $RootPath -PathType Container)) {
        return @()
    }

    $queue = New-Object System.Collections.Generic.Queue[object]
    try {
        $queue.Enqueue(@((New-Object System.IO.DirectoryInfo($RootPath)), 0))
    }
    catch {
        $null = Write-BHError -Code 'BH-1308' -AutoResolveCode -Context $RootPath -ErrorObject $_ -SilentConsole -AuditModule $ModuleName -TargetArtifact $RootPath -RecordIncompleteCoverage
        return @()
    }
    while ($queue.Count -gt 0 -and $result.Count -lt $MaxDirectories) {
        $pair = $queue.Dequeue()
        $dirInfo = $pair[0]
        $depth = [int]$pair[1]
        if ($depth -ge $MaxDepth) { continue }
        $children = @()
        try {
            $children = @($dirInfo.GetDirectories())
        }
        catch {
            $deniedCount++
            continue
        }
        foreach ($child in $children) {
            try {
                if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                $result.Add($child)
                $queue.Enqueue(@($child, ($depth + 1)))
            }
            catch {
                $deniedCount++
                continue
            }
        }
    }

    if ($deniedCount -gt 0) {
        $null = Write-BHError -Code 'BH-1308' -Context ("{0} subcarpeta(s) inaccesibles en '{1}'" -f $deniedCount, $RootPath) -SilentConsole -AuditModule $ModuleName -TargetArtifact $RootPath -RecordIncompleteCoverage
    }
    if ($result.Count -ge $MaxDirectories) {
        $null = Write-BHError -Code 'BH-1308' -Context ("Limite de {0} directorios alcanzado en '{1}'" -f $MaxDirectories, $RootPath) -SilentConsole -AuditModule $ModuleName -TargetArtifact $RootPath -RecordIncompleteCoverage
    }
    return @($result)
}

$Script:BHRemovableDriveQueryFailed = $false

function Get-BHRemovableDriveLetters {
    <#
    .SYNOPSIS
        Devuelve las letras de unidad extraibles reales (DriveType 2) del equipo en modo real.
        Devuelve $null si no puede determinarse (modo sintetico o fallo WMI) para que el llamador
        aplique el criterio documentado de reserva ([D-Z]:\).
    #>
    [CmdletBinding()]
    param()

    $hasSession = (Test-Path -LiteralPath 'variable:Script:BHSession') -and ($null -ne $Script:BHSession)
    if ($hasSession -and $Script:BHSession.UseSyntheticData) {
        return $null
    }
    if ($hasSession -and $Script:BHSession.PSObject.Properties.Match('RemovableDriveLetters').Count -gt 0 -and $null -ne $Script:BHSession.RemovableDriveLetters) {
        return @($Script:BHSession.RemovableDriveLetters)
    }
    if ($Script:BHRemovableDriveQueryFailed) {
        return $null
    }
    try {
        $letters = @(CimCmdlets\Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType = 2' -ErrorAction Stop | ForEach-Object { ([string]$_.DeviceID).TrimEnd(':').ToUpperInvariant() })
        if ($hasSession -and $Script:BHSession.PSObject.Properties.Match('RemovableDriveLetters').Count -gt 0) {
            $Script:BHSession.RemovableDriveLetters = $letters
        }
        return $letters
    }
    catch {
        $Script:BHRemovableDriveQueryFailed = $true
        $null = Write-BHError -Code 'BH-1401' -AutoResolveCode -Context 'Win32_LogicalDisk (tipo de unidad)' -ErrorObject $_ -SilentConsole -AuditModule 'classification' -TargetArtifact 'Win32_LogicalDisk' -RecordIncompleteCoverage
        return $null
    }
}

function Test-BHPathOnRemovableDrive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyString()]
        [string]$Path = ''
    )

    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -notmatch '^([A-Za-z]):\\') {
        return $false
    }
    $letter = $Matches[1].ToUpperInvariant()
    $removable = Get-BHRemovableDriveLetters
    if ($null -eq $removable) {
        # Criterio documentado de reserva (modo sintetico / sin WMI): unidades [D-Z]:\
        return ($letter -match '^[D-Z]$')
    }
    return (@($removable) -contains $letter)
}

function Test-BHBrowserMasqueradePath {
    <#
    .SYNOPSIS
        Indica si una ruta esta dentro de una carpeta con nombre de navegador en AppData\Roaming
        (Chrome, Chromium, Edge/EdgeUpdate, Brave, Opera, Vivaldi). Los navegadores legitimos se instalan en
        Program Files o AppData\Local; ninguno aloja ejecutables en AppData\Roaming, por lo que es una ubicacion
        tipica de camuflaje. Firefox se excluye porque su perfil legitimo reside en AppData\Roaming\Mozilla.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyString()]
        [string]$Path = ''
    )

    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    if ($Path -imatch '\\Program Files( \(x86\))?\\') { return $false }
    return ($Path -imatch '\\AppData\\Roaming\\(.*\\)?(Google\\Chrome|Chrome|Chromium|Microsoft\\Edge|Microsoft\\EdgeUpdate|EdgeUpdate|BraveSoftware|Opera Software|Vivaldi)(\\|$)')
}

function Get-BHTargetPorts {
    <#
    .SYNOPSIS
        Puertos TCP vigilados: los de config\BunnyHunter.Config.psd1 mas los del perfil de caso activo.
        Un puerto vigilado solo califica como foco si el proceso propietario esta sin firmar, enmascarado,
        oculto o en ruta de usuario; nunca por el numero de puerto por si solo. Lista vacia = triaje agnostico.
    #>
    [CmdletBinding()]
    param()

    $candidates = New-Object System.Collections.Generic.List[object]
    $hasSess = (Test-Path -LiteralPath 'variable:Script:BHSession') -and ($null -ne $Script:BHSession)
    if ($hasSess -and $Script:BHSession.PSObject.Properties.Match('Config').Count -gt 0 -and $Script:BHSession.Config -is [System.Collections.IDictionary]) {
        $cfg = $Script:BHSession.Config
        if ($cfg.Contains('ForensicIndicators') -and $cfg['ForensicIndicators'] -is [System.Collections.IDictionary] -and $cfg['ForensicIndicators'].Contains('TargetPortsTCP')) {
            foreach ($p in @($cfg['ForensicIndicators']['TargetPortsTCP'])) { $candidates.Add($p) }
        }
    }
    if (Get-Command -Name 'Get-BHCaseProfileValue' -ErrorAction SilentlyContinue) {
        foreach ($p in @(Get-BHCaseProfileValue -Field 'TargetPortsTCP')) { $candidates.Add($p) }
    }
    $ports = New-Object System.Collections.Generic.List[int]
    foreach ($p in $candidates) {
        $pInt = 0
        if ([int]::TryParse([string]$p, [ref]$pInt) -and $pInt -gt 0 -and $pInt -le 65535 -and -not $ports.Contains($pInt)) {
            $ports.Add($pInt)
        }
    }
    return @($ports)
}

function Test-BHLuhnNumber {
    param([string]$Digits)
    $sum = 0; $alt = $false
    for ($i = $Digits.Length - 1; $i -ge 0; $i--) {
        $d = [int]$Digits[$i] - 48
        if ($alt) { $d *= 2; if ($d -gt 9) { $d -= 9 } }
        $sum += $d; $alt = -not $alt
    }
    return (($sum % 10) -eq 0)
}

function Invoke-BHRedaction {
    <#
    .SYNOPSIS
        Tapa datos personales y secretos en el TEXTO DEL INFORME. Nunca modifica las evidencias preservadas ni los CSV.
        Los tokens de conexion de malware no se tapan: son indicadores de compromiso y se marcan como [IoC].
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Text
    )

    if ([string]::IsNullOrEmpty($Text) -or $Text.Length -lt 5) { return $Text }
    $ic = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    $r = $Text
    # Claves y secretos en JSON (navegadores, aplicaciones)
    $r = [regex]::Replace($r, '(\\?"(?:[\w.\-]*(?:encrypted_key|app_bound|password|passwd|secret|token|cookie|private_key|client_key|api_?key|session_?key|credential|signature|hash_key)[\w.\-]*)\\?"\s*:\s*\\?")[^"\\]{4,}', '$1[OCULTO]', $ic)
    $r = [regex]::Replace($r, '(\\?"(?!sha|md5|hash\\?")[\w.\-]{1,60}\\?"\s*:\s*\\?")(?:[A-Za-z0-9+/_\-]{80,}={0,2}|[0-9a-f]{80,})(?=\\?")', '$1[OCULTO]', $ic)
    # Contrasenas en lineas de comandos y cadenas de conexion
    $r = [regex]::Replace($r, '((?<![\w])(?:/|--?)(?:pass|password|passwd|pwd|contrasena|rp|userpass)(?:[:=]|\s+)["'']?)(?![-/])[^\s"''<>&|;]+', '$1[OCULTO]', $ic)
    $r = [regex]::Replace($r, '((?<![\w\-/])(?:password|passwd|pwd|pass|contrasena)\s*[:=]\s*["'']?)(?!\[OCULTO)[^\s"''<>&|;,]{2,}', '$1[OCULTO]', $ic)
    $r = [regex]::Replace($r, '((?<=\s)-p\s+["'']?)(?![\d:,.\-]+(?:["''\s]|$))(?![-/])[^\s"''<>&|;]+', '$1[OCULTO]', [System.Text.RegularExpressions.RegexOptions]::None)
    $r = [regex]::Replace($r, '(\b(?:7z[ar]?|rar|unrar|winrar|mysql|mysqldump|plink|pscp|sshpass)(?:\.exe)?\b[^\r\n]*?\s-h?p)(?!\s|\[)[^\s"''<>&|;]+', '$1[OCULTO]', $ic)
    $r = [regex]::Replace($r, '(\bnet(?:\.exe)?\s+user\s+\S+\s+)(?![/\[])[^\s&|]+', '$1[OCULTO]', $ic)
    $r = [regex]::Replace($r, '(://[^\s/:@]{1,80}:)[^\s/@]{1,120}(@)', '$1[OCULTO]$2')
    # Correos y tarjetas
    $r = [regex]::Replace($r, '(?<![\w.])[\w.+\-]{1,64}@(?:[\w\-]{1,63}\.){1,5}[A-Za-z]{2,24}\b', '[CORREO OCULTO]')
    $r = [regex]::Replace($r, '(?<![\w.\-])(?:\d[ \-]?){12,18}\d(?![\w\-])', [System.Text.RegularExpressions.MatchEvaluator] {
        param($m)
        $d = $m.Value -replace '\D', ''
        if ($d -match '^[3-6]' -and $d.Length -ge 13 -and (Test-BHLuhnNumber $d)) { return '[TARJETA OCULTA]' }
        return $m.Value
    })
    # Tokens de conexion: indicador de compromiso, visible y marcado
    $r = [regex]::Replace($r, '((?<![\w\-])--?(?:token|auth-?token|auth-?key|access-?key|setup-?key|connect-?key|enroll-?key)[=\s]+["'']?)([^\s"''<>&|\[]{6,})(?!\s*\[IoC\])', '$1$2 [IoC]', $ic)
    return $r
}
function Get-BHExternalIocSet {
    <#
    .SYNOPSIS
        Devuelve los IOCs externos cargados (o $null). Centraliza el acceso para los modulos de adquisicion.
    #>
    [CmdletBinding()]
    param()

    if (-not (Test-Path -LiteralPath 'variable:Script:BHSession') -or $null -eq $Script:BHSession -or $Script:BHSession.PSObject.Properties.Match('ExternalIocs').Count -eq 0) {
        return $null
    }
    return $Script:BHSession.ExternalIocs
}

function Get-BHExternalIocValues {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('Sha256Hashes', 'FilePaths', 'ProcessNames', 'RegistryKeys', 'NetworkEndpoints')]
        [string]$Category
    )

    $set = Get-BHExternalIocSet
    if ($null -eq $set) { return @() }
    if ($set -is [System.Collections.IDictionary]) {
        if ($set.Contains($Category) -and $null -ne $set[$Category]) { return @($set[$Category]) }
        return @()
    }
    if ($set.PSObject.Properties.Match($Category).Count -gt 0 -and $null -ne $set.$Category) {
        return @($set.$Category)
    }
    return @()
}

function Get-BHIocNameSet {
    <#
    .SYNOPSIS
        Nombres (en minusculas) de procesos y de archivos procedentes de los IOCs externos: ProcessNames y el
        nombre de archivo de cada FilePaths. Sustituye a las listas de nombres fijos de un caso concreto.
    #>
    [CmdletBinding()]
    param()

    $names = New-Object System.Collections.Generic.List[string]
    foreach ($pn in @(Get-BHExternalIocValues -Category 'ProcessNames')) {
        if (-not [string]::IsNullOrWhiteSpace([string]$pn)) { $names.Add(([string]$pn).ToLowerInvariant()) }
    }
    foreach ($fp in @(Get-BHExternalIocValues -Category 'FilePaths')) {
        $leaf = try { [System.IO.Path]::GetFileName([string]$fp) } catch { '' }
        if (-not [string]::IsNullOrWhiteSpace($leaf)) { $names.Add($leaf.ToLowerInvariant()) }
    }
    return @($names | Select-Object -Unique)
}

function Write-BHRevertScript {
    <#
    .SYNOPSIS
        Genera (o regenera) Revert-BHContainment.ps1 a partir del ESTADO REALMENTE MODIFICADO en la sesion
        (reglas creadas, servicios con su tipo de inicio y estado previos, tareas deshabilitadas, binarios
        renombrados a .disabled, valores de Registro y exclusiones de Defender retirados).
        Cada paso es independiente (try/catch propio): un fallo no impide revertir el resto.
        Todos los valores se escriben como literales escapados (sin riesgo de inyeccion).
        Se escribe en la carpeta de sesion y como copia en output\Revert-BHContainment.ps1.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$ExtraDestinationDir = ''
    )

    if (-not (Test-Path -LiteralPath 'variable:Script:BHSession') -or $null -eq $Script:BHSession) { return $null }
    $q = { param($v) ConvertTo-BHPsSingleQuotedLiteral -Value ([string]$v) }

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('#Requires -Version 5.1')
    $lines.Add('# Script de reversion generado por BunnyHunter (DFIR Toolkit) a partir del estado modificado en la sesion.')
    $lines.Add(('# Caso: {0} | Sesion: {1} | Generado (UTC): {2}' -f $Script:BHSession.CaseId, $Script:BHSession.SessionId, (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')))
    $lines.Add('# Ejecutar en PowerShell elevado. Cada paso es independiente; los errores se muestran y se continua.')
    $lines.Add('$ErrorActionPreference = ''Continue''')
    $lines.Add('function Invoke-BHRevertStep { param([string]$Name, [scriptblock]$Action) try { & $Action; Write-Host (''[OK] '' + $Name) -ForegroundColor Green } catch { Write-Host (''[ERROR] '' + $Name + '': '' + $_.Exception.Message) -ForegroundColor Red } }')
    $lines.Add('')
    $lines.Add('# 1. Reglas de Windows Firewall creadas por BunnyHunter')
    $lines.Add('Invoke-BHRevertStep -Name ''Eliminar reglas del grupo BunnyHunter'' -Action { if (@(Get-NetFirewallRule -Group ''BunnyHunter'' -ErrorAction SilentlyContinue).Count -gt 0) { Remove-NetFirewallRule -Group ''BunnyHunter'' -ErrorAction Stop } }')
    foreach ($rName in @($Script:BHSession.CreatedFirewallRules)) {
        $lines.Add(('# Regla registrada: {0}' -f ([string]$rName -replace '[\x00-\x1F\x7F]', '')))
    }

    $lines.Add('')
    $lines.Add('# 2. Servicios: restaurar tipo de inicio previo y arrancar solo los que estaban en ejecucion')
    foreach ($ds in @($Script:BHSession.DisabledServices)) {
        if ($null -eq $ds) { continue }
        $prevStart = if ($ds.PSObject.Properties.Match('PreviousStartType').Count -gt 0 -and $ds.PreviousStartType) { [string]$ds.PreviousStartType } else { 'Manual' }
        if ($prevStart -notin @('Automatic', 'Manual', 'Disabled', 'Boot', 'System')) { $prevStart = 'Manual' }
        if ($prevStart -in @('Boot', 'System')) { $prevStart = 'Automatic' }
        $wasRunning = ($ds.PSObject.Properties.Match('PreviousStatus').Count -gt 0 -and [string]$ds.PreviousStatus -eq 'Running')
        $svcLit = & $q $ds.ServiceName
        $lines.Add(('Invoke-BHRevertStep -Name {0} -Action {{ Set-Service -Name {1} -StartupType {2} -ErrorAction Stop }}' -f (& $q ('Restaurar inicio de servicio ' + $ds.ServiceName)), $svcLit, $prevStart))
        if ($wasRunning) {
            $lines.Add(('Invoke-BHRevertStep -Name {0} -Action {{ Start-Service -Name {1} -ErrorAction Stop }}' -f (& $q ('Arrancar servicio ' + $ds.ServiceName)), $svcLit))
        }
    }

    $lines.Add('')
    $lines.Add('# 3. Tareas programadas deshabilitadas por BunnyHunter (solo las que estaban habilitadas)')
    foreach ($dt in @($Script:BHSession.DisabledTasks)) {
        if ($null -eq $dt) { continue }
        $tPath = if ($dt.PSObject.Properties.Match('TaskPath').Count -gt 0 -and $dt.TaskPath) { [string]$dt.TaskPath } else { '\' }
        $lines.Add(('Invoke-BHRevertStep -Name {0} -Action {{ Enable-ScheduledTask -TaskName {1} -TaskPath {2} -ErrorAction Stop | Out-Null }}' -f (& $q ('Habilitar tarea ' + $tPath + $dt.TaskName)), (& $q $dt.TaskName), (& $q $tPath)))
    }

    $lines.Add('')
    $lines.Add('# 4. Binarios desactivados (renombrados a .disabled): restaurar su nombre original')
    $disabledBins = @(if ($Script:BHSession.PSObject.Properties.Match('DisabledBinaries').Count -gt 0) { @($Script:BHSession.DisabledBinaries) } else { @() })
    foreach ($db in $disabledBins) {
        if ($null -eq $db) { continue }
        $lines.Add(('Invoke-BHRevertStep -Name {0} -Action {{ if (Test-Path -LiteralPath {1}) {{ throw ''Ya existe un archivo en la ruta original'' }}; Move-Item -LiteralPath {2} -Destination {1} -ErrorAction Stop }}' -f (& $q ('Restaurar ' + $db.OriginalPath)), (& $q $db.OriginalPath), (& $q $db.DisabledPath)))
    }

    $lines.Add('')
    $lines.Add('# 5. Valores de Registro retirados (Run/RunOnce, AppCompat): recrear con su valor original')
    $removedRegs = @(if ($Script:BHSession.PSObject.Properties.Match('RemovedRegistryValues').Count -gt 0) { @($Script:BHSession.RemovedRegistryValues) } else { @() })
    foreach ($rv in $removedRegs) {
        if ($null -eq $rv) { continue }
        $kindLit = if ([string]$rv.ValueKind -in @('String', 'ExpandString', 'DWord', 'QWord', 'MultiString', 'Binary')) { [string]$rv.ValueKind } else { 'String' }
        $lines.Add(('Invoke-BHRevertStep -Name {0} -Action {{ New-ItemProperty -LiteralPath {1} -Name {2} -Value {3} -PropertyType {4} -Force -ErrorAction Stop | Out-Null }}' -f (& $q ('Recrear valor ' + $rv.KeyPath + '\' + $rv.ValueName)), (& $q $rv.KeyPath), (& $q $rv.ValueName), (& $q $rv.ValueData), $kindLit))
    }

    $lines.Add('')
    $lines.Add('# 6. Exclusiones de Microsoft Defender retiradas: volver a anadirlas (solo si se confirma que eran legitimas)')
    $removedExcl = @(if ($Script:BHSession.PSObject.Properties.Match('RemovedDefenderExclusions').Count -gt 0) { @($Script:BHSession.RemovedDefenderExclusions) } else { @() })
    foreach ($ex in $removedExcl) {
        if ($null -eq $ex) { continue }
        $param = switch ([string]$ex.ExclusionType) { 'ExclusionProcess' { 'ExclusionProcess' } 'ExclusionExtension' { 'ExclusionExtension' } 'ExclusionIpAddress' { 'ExclusionIpAddress' } default { 'ExclusionPath' } }
        $lines.Add(('# Invoke-BHRevertStep -Name {0} -Action {{ Add-MpPreference -{1} {2} -ErrorAction Stop }}' -f (& $q ('Restaurar exclusion ' + $ex.ExclusionValue)), $param, (& $q $ex.ExclusionValue)))
    }
    if ($removedExcl.Count -gt 0) {
        $lines.Add('# (Las lineas de exclusiones estan comentadas a proposito: reintroducir una exclusion puede volver a ocultar malware.)')
    }

    $scriptText = ($lines -join "`r`n")
    $written = New-Object System.Collections.Generic.List[string]
    $targets = New-Object System.Collections.Generic.List[string]
    $targets.Add((Join-Path -Path $Script:BHSession.SessionRoot -ChildPath 'Revert-BHContainment.ps1'))
    $outputBase = Split-Path -Parent $Script:BHSession.SessionRoot
    if (-not [string]::IsNullOrWhiteSpace($outputBase)) {
        $targets.Add((Join-Path -Path $outputBase -ChildPath 'Revert-BHContainment.ps1'))
    }
    if (-not [string]::IsNullOrWhiteSpace($ExtraDestinationDir)) {
        $targets.Add((Join-Path -Path $ExtraDestinationDir -ChildPath 'Revert-BHContainment.ps1'))
    }
    foreach ($t in $targets) {
        try {
            if (Microsoft.PowerShell.Management\Test-Path -LiteralPath $t -PathType Leaf) {
                $null = Set-BHVerifiedFileAttribute -FilePath $t -ResetToNormal -ModuleName 'containment'
            }
            Set-Content -LiteralPath $t -Value $scriptText -Encoding ASCII -ErrorAction Stop
            $written.Add($t)
        }
        catch {
            $null = Write-BHError -Code 'BH-1912' -AutoResolveCode -Context $t -ErrorObject $_ -SilentConsole -AuditModule 'containment' -AuditFunction 'Write-BHRevertScript' -AuditAction ("Escribir script de reversion '{0}'" -f $t) -AuditStatus 'Failed' -TargetArtifact $t
        }
    }

    if ($written.Count -eq 0) {
        $null = Write-BHError -Code 'BH-1912' -Context 'Ninguna ubicacion de salida permitio escribir Revert-BHContainment.ps1' -AuditModule 'containment' -AuditFunction 'Write-BHRevertScript' -AuditAction 'Generar script de reversion' -AuditStatus 'Failed'
    }
    elseif (Get-Command -Name 'Write-BHAuditEntry' -ErrorAction SilentlyContinue) {
        Write-BHAuditEntry `
            -Module 'containment' `
            -Function 'Write-BHRevertScript' `
            -ActionRequested 'Generar script de reversion a partir del estado modificado en la sesion' `
            -Status 'Completed' `
            -Result ("Rutas={0} | Reglas={1} | Servicios={2} | Tareas={3} | Binarios={4} | Registro={5} | Exclusiones={6}" -f ($written -join '; '), @($Script:BHSession.CreatedFirewallRules).Count, @($Script:BHSession.DisabledServices).Count, @($Script:BHSession.DisabledTasks).Count, $disabledBins.Count, $removedRegs.Count, $removedExcl.Count)
    }

    return [PSCustomObject]@{
        Paths      = @($written)
        ScriptText = $scriptText
    }
}

function Add-BHIncompleteCoverageRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Target,

        [Parameter(Mandatory = $true)]
        [string]$Reason,

        [Parameter(Mandatory = $false)]
        [Alias('ModuleName')]
        [string]$Module = 'acquisition'
    )

    if ((Test-Path -LiteralPath 'variable:Script:BHSession') -and $null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('IncompleteCoverage').Count -gt 0) {
        $entry = [PSCustomObject]@{
            Target    = $Target
            Reason    = $Reason
            Module    = $Module
            Status    = 'No Evaluable'
            Timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        }
        $Script:BHSession.IncompleteCoverage += $entry
    }
}

function Test-BHIsTrustedSelfOrImpostor {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [int]$CandidatePid = -1,

        [Parameter(Mandatory = $false)]
        [string]$FilePath = '',

        [Parameter(Mandatory = $false)]
        [string]$CommandLine = ''
    )

    # Verificacion de identidad de procesos y artefactos propios:
    # 1. Proceso propio: unicamente el PID de la sesion actual ($PID).
    # 2. Scripts propios: aquellos registrados en $Script:BHSelfHashBaseline cuyo SHA-256 en disco coincida.
    # 3. Archivos de salida propios: lista blanca estricta (.html, .csv, .txt, .json, .jsonl, .aes, .zip, .log, .sha256.txt)
    #    generados y registrados durante la sesion en $Script:BHTrustedGeneratedOutputs con coincidencia de hash SHA-256
    #    (o archivos de bitacora de auditoria activa en $Script:BHAuditState). Cualquier otro archivo en OutputRoot/SessionRoot
    #    o ProjectRoot es marcado como sospechoso.

    $selfNameToken  = 'bunnyhunter'
    $isTrustedSelf  = $false
    $isImpostorTrap = $false
    $trapReason     = ''

    # A. Evaluacion de Proceso en Ejecucion
    if ($CandidatePid -gt 0) {
        if ($CandidatePid -eq [int]$PID) {
            return [PSCustomObject]@{
                IsTrustedSelf         = $true
                IsCamouflagedImpostor = $false
                ImpostorAlertNote     = ''
            }
        }

        $projRootNorm = if ((Test-Path -LiteralPath 'variable:Script:BHSession') -and $null -ne $Script:BHSession -and $Script:BHSession.ProjectRoot) { [string]$Script:BHSession.ProjectRoot } else { '' }
        if (($FilePath -and $FilePath.ToLowerInvariant().Contains($selfNameToken)) -or
            ($CommandLine -and $CommandLine.ToLowerInvariant().Contains($selfNameToken)) -or
            ($projRootNorm -and $FilePath -and $FilePath.StartsWith($projRootNorm, [System.StringComparison]::OrdinalIgnoreCase))) {
            $isImpostorTrap = $true
            $trapReason     = '[ALERTA DE SUPLANTACION: Proceso externo ejecutandose con el nombre o desde el directorio de BunnyHunter]'
        }
    }

    # B. Evaluacion de Archivo en Disco por Hash SHA-256 y Lista Blanca
    if (-not [string]::IsNullOrWhiteSpace($FilePath)) {
        try {
            $normPath = [System.IO.Path]::GetFullPath($FilePath).ToLowerInvariant()

            # 1) Verificar contra el baseline de scripts ($Script:BHSelfHashBaseline)
            foreach ($kvp in $Script:BHSelfHashBaseline.GetEnumerator()) {
                if ([System.IO.Path]::GetFullPath($kvp.Key).ToLowerInvariant() -eq $normPath) {
                    $liveHash = Get-BHFileSha256 -FilePath $FilePath -ModuleName 'common'
                    if ($liveHash.Success -and ($liveHash.Sha256 -eq $kvp.Value)) {
                        return [PSCustomObject]@{
                            IsTrustedSelf         = $true
                            IsCamouflagedImpostor = $false
                            ImpostorAlertNote     = ''
                        }
                    }
                    else {
                        return [PSCustomObject]@{
                            IsTrustedSelf         = $false
                            IsCamouflagedImpostor = $true
                            ImpostorAlertNote     = '[ALERTA DE INTEGRIDAD: Archivo del script modificado en disco; el SHA-256 actual no coincide con el baseline]'
                        }
                    }
                }
            }

            # 2) Lista blanca de artefactos de salida generados y registrados en la sesion con su hash SHA-256
            $whitelistedExtRegex = '\.(html|csv|txt|json|jsonl|aes|zip|log)$'
            if ($Script:BHTrustedGeneratedOutputs.ContainsKey($normPath)) {
                if ($normPath -notmatch $whitelistedExtRegex) {
                    return [PSCustomObject]@{
                        IsTrustedSelf         = $false
                        IsCamouflagedImpostor = $true
                        ImpostorAlertNote     = '[ALERTA DE SEGURIDAD: Archivo en registro de salida con extension fuera de la lista blanca permitida]'
                    }
                }
                $expectedOutHash = $Script:BHTrustedGeneratedOutputs[$normPath]
                $liveOutHashObj  = Get-BHFileSha256 -FilePath $FilePath -ModuleName 'common'
                if ($liveOutHashObj.Success -and ($liveOutHashObj.Sha256 -eq $expectedOutHash)) {
                    return [PSCustomObject]@{
                        IsTrustedSelf         = $true
                        IsCamouflagedImpostor = $false
                        ImpostorAlertNote     = ''
                    }
                }
                else {
                    return [PSCustomObject]@{
                        IsTrustedSelf         = $false
                        IsCamouflagedImpostor = $true
                        ImpostorAlertNote     = '[ALERTA DE INTEGRIDAD: Archivo de salida generado en sesion fue modificado posteriormente (SHA-256 no coincide)]'
                    }
                }
            }

            # Permitir los 3 archivos de bitacora de auditoria activa de la sesion actual si coinciden en ruta exacta y extension permitida
            if ((Test-Path -LiteralPath 'variable:Script:BHAuditState') -and $null -ne $Script:BHAuditState) {
                $auditPaths = @(
                    $Script:BHAuditState.JsonlPath,
                    $Script:BHAuditState.CsvPath,
                    $Script:BHAuditState.TxtPath
                ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { [System.IO.Path]::GetFullPath($_).ToLowerInvariant() }
                if ($auditPaths -contains $normPath -and ($normPath -match $whitelistedExtRegex)) {
                    return [PSCustomObject]@{
                        IsTrustedSelf         = $true
                        IsCamouflagedImpostor = $false
                        ImpostorAlertNote     = ''
                    }
                }
            }

            # 3) Cualquier otro archivo dentro de SessionRoot / OutputRoot NO registrado con su hash es sospechoso
            $sessionOutDirs = New-Object System.Collections.Generic.List[string]
            if ((Test-Path -LiteralPath 'variable:Script:BHSession') -and $null -ne $Script:BHSession) {
                if ($Script:BHSession.PSObject.Properties.Match('SessionRoot').Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($Script:BHSession.SessionRoot)) {
                    $sessionOutDirs.Add(([System.IO.Path]::GetFullPath($Script:BHSession.SessionRoot).ToLowerInvariant().TrimEnd('\') + '\'))
                }
                if ($Script:BHSession.PSObject.Properties.Match('OutputRoot').Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($Script:BHSession.OutputRoot)) {
                    $oNorm = ([System.IO.Path]::GetFullPath($Script:BHSession.OutputRoot).ToLowerInvariant().TrimEnd('\') + '\')
                    if (-not $sessionOutDirs.Contains($oNorm)) { $sessionOutDirs.Add($oNorm) }
                }
                if ($Script:BHSession.PSObject.Properties.Match('ProjectRoot').Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($Script:BHSession.ProjectRoot)) {
                    $baseOut = ([System.IO.Path]::GetFullPath((Join-Path -Path $Script:BHSession.ProjectRoot -ChildPath 'output')).ToLowerInvariant().TrimEnd('\') + '\')
                    if (-not $sessionOutDirs.Contains($baseOut)) { $sessionOutDirs.Add($baseOut) }
                }
            }

            foreach ($outDirPrefix in $sessionOutDirs) {
                if ($normPath.StartsWith($outDirPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                    return [PSCustomObject]@{
                        IsTrustedSelf         = $false
                        IsCamouflagedImpostor = $true
                        ImpostorAlertNote     = '[ALERTA DE SEGURIDAD: Archivo en directorio de salida no registrado en la lista blanca de la sesion]'
                    }
                }
            }

            # 4) Si esta dentro de ProjectRoot (fuera de tests\SyntheticData y docs) o usa el nombre de la herramienta sin estar en el baseline
            if ((Test-Path -LiteralPath 'variable:Script:BHSession') -and $null -ne $Script:BHSession -and $Script:BHSession.ProjectRoot) {
                $pRoot = ([System.IO.Path]::GetFullPath($Script:BHSession.ProjectRoot).ToLowerInvariant().TrimEnd('\') + '\')
                $synRoot = ([System.IO.Path]::GetFullPath((Join-Path -Path $Script:BHSession.ProjectRoot -ChildPath 'tests\SyntheticData')).ToLowerInvariant().TrimEnd('\') + '\')
                if ($normPath.StartsWith($pRoot, [System.StringComparison]::OrdinalIgnoreCase) -and (-not $normPath.StartsWith($synRoot, [System.StringComparison]::OrdinalIgnoreCase))) {
                    if ($normPath -match '\.(exe|dll|sys|cmd|bat|vbs|ps1|psd1)$') {
                        $isImpostorTrap = $true
                        $trapReason     = '[ALERTA DE SUPLANTACION: Ejecutable o script no registrado dentro del directorio del proyecto]'
                    }
                }
            }
            if (-not $isImpostorTrap -and ([System.IO.Path]::GetFileName($normPath).Contains($selfNameToken))) {
                $isImpostorTrap = $true
                $trapReason     = '[ALERTA DE SUPLANTACION: Archivo no registrado utiliza el nombre de BunnyHunter]'
            }
        }
        catch {
            Write-Verbose ("Error en Test-BHIsTrustedSelfOrImpostor para '{0}': {1}" -f $FilePath, $_.Exception.Message)
        }
    }

    return [PSCustomObject]@{
        IsTrustedSelf         = $isTrustedSelf
        IsCamouflagedImpostor = $isImpostorTrap
        ImpostorAlertNote     = $trapReason
    }
}

function ConvertTo-BHAnonymizedForensicText {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [AllowEmptyString()]
        [string]$InputText,

        [Parameter(Mandatory = $false)]
        [hashtable]$CustomReplacements = @{}
    )

    process {
        if ([string]::IsNullOrEmpty($InputText)) {
            return $InputText
        }

        $text = $InputText

        # 1. Perfil (ruta completa primero), host y usuario.
        # Host y usuario se sustituyen solo como "palabra" completa (no alfanumerico a ambos lados) para no
        # corromper texto que los contenga como subcadena (ej. usuario 'user' dentro de 'superuser').
        $ignoreCase = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
        if ($env:USERPROFILE) {
            $text = [regex]::Replace($text, [regex]::Escape($env:USERPROFILE), 'C:\Users\ANONYMIZED_USER', $ignoreCase)
        }
        if ($env:COMPUTERNAME) {
            $text = [regex]::Replace($text, ('(?<![A-Za-z0-9])' + [regex]::Escape($env:COMPUTERNAME) + '(?![A-Za-z0-9])'), 'ANONYMIZED_HOST', $ignoreCase)
        }
        if ($env:USERNAME) {
            $text = [regex]::Replace($text, ('(?<![A-Za-z0-9])' + [regex]::Escape($env:USERNAME) + '(?![A-Za-z0-9])'), 'ANONYMIZED_USER', $ignoreCase)
        }

        # 2. BIOS Serial y MachineGuid (Get-CimInstance pertenece al modulo CimCmdlets)
        try {
            $bios = CimCmdlets\Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
            if ($bios -and $bios.SerialNumber -and $bios.SerialNumber.Trim() -and $bios.SerialNumber.Trim().Length -gt 3 -and $bios.SerialNumber.Trim() -notin @('None', 'Default string', 'To be filled by O.E.M.')) {
                $text = [regex]::Replace($text, [regex]::Escape($bios.SerialNumber.Trim()), 'ANON_BIOS_SERIAL', $ignoreCase)
            }
        } catch {
            Write-Verbose ("[BH-1401] Fallo al consultar BIOS Serial en anonimizacion: {0}" -f $_.Exception.Message)
        }

        try {
            $mGuidProp = Microsoft.PowerShell.Management\Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction Stop
            if ($null -ne $mGuidProp -and $mGuidProp.MachineGuid) {
                $text = [regex]::Replace($text, [regex]::Escape([string]$mGuidProp.MachineGuid), '00000000-0000-0000-0000-000000000000', $ignoreCase)
            }
        } catch {
            Write-Verbose ("[BH-1408] Fallo al consultar MachineGuid en anonimizacion: {0}" -f $_.Exception.Message)
        }

        # 2b. Formato de identificadores GUID / MachineGuid genericos
        $text = [regex]::Replace($text, '\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b', '00000000-0000-0000-0000-000000000000')

        # 3. Direcciones MAC (00:11:22:33:44:55 o 00-11-22-33-44-55)
        $text = [regex]::Replace($text, '\b[0-9A-Fa-f]{2}([-:])[0-9A-Fa-f]{2}\1[0-9A-Fa-f]{2}\1[0-9A-Fa-f]{2}\1[0-9A-Fa-f]{2}\1[0-9A-Fa-f]{2}\b', '00:11:22:33:44:55')

        # 4. Direcciones IPv6: forma completa (8 grupos) o comprimida con '::' y al menos un grupo inicial.
        # No se tocan horas (HH:mm:ss) ni secuencias de solo 2-3 grupos sin '::'.
        $ipv6Full = '(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}'
        $ipv6Comp = '[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6}::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})?'
        $text = [regex]::Replace($text, ('(?<![0-9A-Za-z:.])(?:' + $ipv6Full + '|' + $ipv6Comp + ')(?:%[0-9A-Za-z]+)?(?![0-9A-Za-z:])'), 'fe80::1')

        # 5. Direcciones IPv4 privadas y reales (respetando 0.0.0.0, 127.0.0.1 y 255.255.255.255)
        $text = [regex]::Replace($text, '\b(?!127\.0\.0\.1|0\.0\.0\.0|255\.255\.255\.255)(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b', '10.0.0.1')

        # 6. Dispositivos USB y seriales (USBSTOR\Disk... o USB\VID_... )
        $text = [regex]::Replace($text, '(?i)(USBSTOR\\Disk&Ven_[^&\\<"\r\n]+&Prod_[^&\\<"\r\n]+&Rev_[^&\\<"\r\n]+\\)([^\s\\<"&]+)', '${1}ANON_USB_SERIAL')
        $text = [regex]::Replace($text, '(?i)(USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}\\)([^\s\\<"&]+)', '${1}ANON_USB_DEVICE')

        # 7. SSIDs de redes inalambricas (ej. "SSID 1 : RedCasa" o "SSID: MiWifi")
        $text = [regex]::Replace($text, '(?i)(SSID(?:\s+\d+)?\s*:\s*)([^\r\n,]+)', '${1}ANON_SSID')

        # 8. Software de usuario instalado fuera de Program Files / Windows (ej. AppData\Local\NombreApp)
        # Solo se sustituye el primer segmento (nombre de la aplicacion); el resto de la ruta se conserva intacto.
        $text = [regex]::Replace($text, '(?i)(AppData\\(?:Local|Roaming|LocalLow)\\)(?!ANON_USER_SOFTWARE)([A-Za-z0-9_\-\. ]+)(?=\\|$|[\s"''<;,])', '${1}ANON_USER_SOFTWARE')

        # 9. Reemplazos adicionales explicitos
        if ($null -ne $CustomReplacements) {
            foreach ($k in $CustomReplacements.Keys) {
                if (-not [string]::IsNullOrEmpty($k)) {
                    $repVal = ([string]$CustomReplacements[$k]).Replace('$', '$$')
                    $text = [regex]::Replace($text, [regex]::Escape([string]$k), $repVal, $ignoreCase)
                }
            }
        }

        return $text
    }
}
