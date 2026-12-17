#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'archive' de BunnyHunter (DFIR Toolkit) - Preservacion forense y empaquetado ZIP.
.DESCRIPTION
    Ejecuta el procedimiento formal de preservacion forense en 8 pasos:
    1. Seleccionar evidencias.
    2. Calcular sus hashes SHA-256 en origen.
    3. Copiarlas a un directorio de preservacion sin modificar el original.
    4. Verificar que los hashes SHA-256 de las copias coinciden con el original.
    5. Crear un archivo ZIP con las copias verificadas.
    6. Calcular el SHA-256 del paquete ZIP.
    7. Generar un manifiesto completo con todos los archivos y hashes.
    8. Registrar cualquier error de lectura, ausencia o copia.
#>

$Script:BHZipCompressionAvailable = $false
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    $Script:BHZipCompressionAvailable = $true
}
catch {
    $Script:BHZipCompressionAvailable = $false
    if (Get-Command -Name 'Write-BHError' -ErrorAction SilentlyContinue) {
        $null = Write-BHError -Code 'BH-1704' -AutoResolveCode -Context 'Carga de System.IO.Compression.FileSystem' -ErrorObject $_ -AuditModule 'archive' -AuditFunction 'Load-ArchiveModule' -AuditAction 'Cargar ensamblado ZIP' -AuditStatus 'Failed'
    }
}

function Test-BHSideloadingCandidate {
    <#
    .SYNOPSIS
        Indica si un binario firmado esta en una ruta de usuario junto a ejecutables o DLL sin firma valida
        (patron de DLL sideloading: un programa legitimo usado para cargar una DLL hostil).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath
    )
    if ($FilePath -notmatch '(?i)\\(AppData|Temp|Downloads|ProgramData|Public|Desktop)\\') { return $false }
    try {
        $dir = [System.IO.Path]::GetDirectoryName($FilePath)
        $siblings = @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction Stop | Where-Object { $_.Extension -in @('.exe', '.dll', '.ocx', '.cpl') -and $_.FullName -ine $FilePath } | Select-Object -First 80)
        foreach ($s in $siblings) { if ((Get-BHFileSignatureInfo -FilePath $s.FullName).Status -ne 'Valid') { return $true } }
    }
    catch { return $false }
    return $false
}

function Save-BHPartialFingerprint {
    <#
    .SYNOPSIS
        Huella parcial de un archivo demasiado grande: primeros y ultimos 2 MB, cabecera PE, secciones, imports y firma.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $true)]
        [string]$DestinationDir,

        [Parameter(Mandatory = $true)]
        [string]$Prefix,

        [Parameter(Mandatory = $false)]
        [object]$FileProfile = $null
    )
    $chunkSize = 2097152
    $written = New-Object System.Collections.Generic.List[string]
    $hashes = @{}
    $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $fs = New-Object System.IO.FileStream($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
    try {
        $total = $fs.Length
        foreach ($part in @('primeros_2MB', 'ultimos_2MB')) {
            $len = [int][Math]::Min($total, $chunkSize)
            $null = $fs.Seek($(if ($part -eq 'primeros_2MB') { 0 } else { $total - $len }), [System.IO.SeekOrigin]::Begin)
            $buf = New-Object byte[] $len
            $off = 0
            while ($off -lt $len) { $r = $fs.Read($buf, $off, $len - $off); if ($r -le 0) { break }; $off += $r }
            $dest = Join-Path -Path $DestinationDir -ChildPath ("{0}.{1}.bin" -f $Prefix, $part)
            [System.IO.File]::WriteAllBytes($dest, $buf)
            $written.Add($dest)
            $hashes[$part] = (Get-BHFileSha256 -FilePath $dest -ModuleName 'archive').Sha256
        }
    }
    finally { $fs.Dispose() }
    $sig = Get-BHFileSignatureInfo -FilePath $FilePath
    $layout = Get-BHPeLayout -FilePath $FilePath -IncludeImports
    $meta = [PSCustomObject]@{
        OriginalPath = $FilePath
        SizeBytes    = $total
        ChunkSha256  = $hashes
        Signature    = [PSCustomObject]@{ Status = $sig.Status; Subject = $sig.SignerSubject; Issuer = $sig.SignerIssuer; Thumbprint = $sig.Thumbprint }
        PeLayout     = $layout
    }
    $metaPath = Join-Path -Path $DestinationDir -ChildPath ("{0}.huella.json" -f $Prefix)
    [System.IO.File]::WriteAllText($metaPath, ($meta | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
    $written.Add($metaPath)
    return [PSCustomObject]@{ Files = @($written); Layout = $layout }
}

function Invoke-BHEvidencePreservation {
    [CmdletBinding()]
    param()

    Write-BHSectionHeader -Title 'OPCION [7] - PRESERVACION Y EMPAQUETADO FORENSE DE EVIDENCIAS' -Subtitle 'Copia verificada por doble hash SHA-256, creacion de paquete ZIP y emision de manifiesto'

    Write-BHAuditEntry `
        -OptionSelected '7' `
        -Module 'archive' `
        -Function 'Invoke-BHEvidencePreservation' `
        -ActionRequested 'Iniciar flujo de preservacion forense de evidencias en 8 pasos' `
        -Status 'Started'

    try {
        # Si aun no se ha ejecutado el analisis de archivos [6], ejecutarlo para poblar evidencias
        if (@($Script:BHSession.AnalyzedFiles).Count -eq 0) {
            $null = Invoke-BHSuspiciousFilesAnalysis
        }

        $stagingDir = Join-Path -Path $Script:BHSession.PreservationDir -ChildPath 'staging'
        if (Test-Path -LiteralPath $stagingDir) {
            try {
                Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction Stop
            } catch {
                $null = Write-BHError -Code 'BH-1705' -AutoResolveCode -Context ("Limpiar staging '{0}'" -f $stagingDir) -ErrorObject $_ -SilentConsole -AuditOption '7' -AuditModule 'archive' -AuditFunction 'Invoke-BHEvidencePreservation' -AuditAction ("Limpiar staging '{0}'" -f $stagingDir) -AuditStatus 'Skipped' -TargetArtifact $stagingDir -RecordIncompleteCoverage
            }
        }
        try {
            $null = New-Item -Path $stagingDir -ItemType Directory -Force -ErrorAction Stop
            $acqStageDir = Join-Path -Path $stagingDir -ChildPath 'acquisition_logs'
            $null = New-Item -Path $acqStageDir -ItemType Directory -Force -ErrorAction Stop
        }
        catch {
            Invoke-BHThrowError -Code 'BH-1705' -Context $stagingDir -ErrorObject $_ -AuditOption '7' -AuditModule 'archive' -AuditFunction 'Invoke-BHEvidencePreservation' -AuditAction 'Crear directorio de staging' -TargetArtifact $stagingDir
        }
        if (Test-Path -LiteralPath $Script:BHSession.AcquisitionDir) {
            try {
                $acqFiles = @(Get-ChildItem -LiteralPath $Script:BHSession.AcquisitionDir -File -ErrorAction Stop)
                foreach ($af in $acqFiles) {
                    try {
                        Copy-Item -LiteralPath $af.FullName -Destination (Join-Path -Path $acqStageDir -ChildPath $af.Name) -Force -ErrorAction Stop
                    } catch {
                        Write-BHAuditEntry `
                            -Module 'archive' `
                            -Function 'Invoke-BHEvidencePreservation' `
                            -ActionRequested ("Copiar log de adquisicion '{0}' a staging" -f $af.Name) `
                            -Status 'Failed' `
                            -ErrorMessage $_.Exception.Message
                    }
                }
            } catch {
                Write-BHAuditEntry `
                    -Module 'archive' `
                    -Function 'Invoke-BHEvidencePreservation' `
                    -ActionRequested 'Enumerar logs de adquisicion' `
                    -Status 'Failed' `
                    -ErrorMessage $_.Exception.Message
            }
        }

        $manifestItems = New-Object System.Collections.Generic.List[PSObject]
        $itemIndex = 0

        foreach ($fileProf in @($Script:BHSession.AnalyzedFiles)) {
            $itemIndex++
            $sourcePathToRead = $fileProf.FullPath

            # En modo sintetico, apuntar a la muestra inerte dentro de tests/SyntheticData/Samples si existe
            if ($Script:BHSession.UseSyntheticData -and $fileProf.PSObject.Properties.Match('RelativeSamplePath').Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($fileProf.RelativeSamplePath)) {
                $candidateSample = Join-Path -Path $Script:BHSession.ProjectRoot -ChildPath $fileProf.RelativeSamplePath
                if (Test-Path -LiteralPath $candidateSample -PathType Leaf) {
                    $sourcePathToRead = $candidateSample
                }
            }

            if (-not (Test-Path -LiteralPath $sourcePathToRead -PathType Leaf)) {
                Write-BHAuditEntry `
                    -OptionSelected '7' `
                    -Module 'archive' `
                    -Function 'Invoke-BHEvidencePreservation' `
                    -ActionRequested ("Preservar archivo '{0}'" -f $fileProf.FullPath) `
                    -Status 'Skipped' `
                    -SkippedOperation 'Copia y verificacion de archivo' `
                    -CancelOrDecisionReason 'El archivo original no se encuentra en la ruta indicada (binario ausente en disco)' `
                    -TargetArtifact $fileProf.FullPath

                $manifestItems.Add([PSCustomObject]@{
                    ItemNumber              = $itemIndex
                    EvidenceRole            = $fileProf.EvidenceRole
                    FileName                = $fileProf.FileName
                    OriginalReportedPath    = $fileProf.FullPath
                    PreservedCopyPath       = 'N/A (Source File Missing)'
                    SizeBytes               = 0
                    OriginalSha256          = 'N/A'
                    PreservedCopySha256     = 'N/A'
                    HashMatchVerified       = $false
                    IsEncryptedOrUnreadable = [bool]$fileProf.IsEncryptedOrUnreadable
                    PreservationResult      = 'MissingOnDisk_RecordedInManifest'
                    ErrorOrObservation      = 'Archivo referenciado en indicios/persistencia pero no hallado en la ruta durante la adquisicion.'
                })
                continue
            }

            # Limite 1: Ficheros con firma digital valida de fabricante de confianza se omiten de la copia fisica
            $isValidSig = ($fileProf.PSObject.Properties.Match('SignatureStatus').Count -gt 0 -and $fileProf.SignatureStatus -eq 'Valid')
            $sideloadRisk = $isValidSig -and (Test-BHSideloadingCandidate -FilePath $sourcePathToRead)
            if ($isValidSig -and -not $sideloadRisk) {
                $origHashRes = Get-BHFileSha256 -FilePath $sourcePathToRead -ModuleName 'archive'
                $fSize = try { (Get-Item -LiteralPath $sourcePathToRead -Force -ErrorAction Stop).Length } catch { if ($fileProf.PSObject.Properties.Match('SizeBytes').Count -gt 0) { [long]$fileProf.SizeBytes } else { [long]0 } }
                $manifestItems.Add([PSCustomObject]@{
                    ItemNumber              = $itemIndex
                    EvidenceRole            = $fileProf.EvidenceRole
                    FileName                = $fileProf.FileName
                    OriginalReportedPath    = $fileProf.FullPath
                    PreservedCopyPath       = 'N/A (Omitted: Valid Signature)'
                    SizeBytes               = [long]$fSize
                    OriginalSha256          = if ($origHashRes.Success) { $origHashRes.Sha256 } else { 'Error' }
                    PreservedCopySha256     = 'N/A'
                    HashMatchVerified       = $false
                    IsEncryptedOrUnreadable = [bool]$fileProf.IsEncryptedOrUnreadable
                    SignerSubject           = [string]$fileProf.SignerSubject
                    PreservationResult      = 'OmittedFromStaging_ValidSignature'
                    ErrorOrObservation      = 'Archivo firmado digitalmente por fabricante de confianza; omitido de la boveda fisica para evitar almacenamiento redundante.'
                })
                continue
            }

            # Limite 2: por encima de MaxPreservationSizeMB se guarda una huella parcial en lugar de la copia integra
            $fileActualSize = [long]-1
            try { $fileActualSize = [long](Get-Item -LiteralPath $sourcePathToRead -Force -ErrorAction Stop).Length }
            catch {
                $errSz = Write-BHError -Code 'BH-1301' -AutoResolveCode -Context $sourcePathToRead -ErrorObject $_ -AuditOption '7' -AuditModule 'archive' -AuditFunction 'Invoke-BHEvidencePreservation' -AuditAction ("Acceder a archivo '{0}' para preservacion" -f $fileProf.FileName) -AuditStatus 'Failed' -TargetArtifact $sourcePathToRead -RecordIncompleteCoverage
                $manifestItems.Add([PSCustomObject]@{
                    ItemNumber              = $itemIndex
                    EvidenceRole            = $fileProf.EvidenceRole
                    FileName                = $fileProf.FileName
                    OriginalReportedPath    = $fileProf.FullPath
                    PreservedCopyPath       = 'N/A (Source Unavailable)'
                    SizeBytes               = 0
                    OriginalSha256          = 'N/A'
                    PreservedCopySha256     = 'N/A'
                    HashMatchVerified       = $false
                    IsEncryptedOrUnreadable = [bool]$fileProf.IsEncryptedOrUnreadable
                    PreservationResult      = 'ReadOrCopyError'
                    ErrorOrObservation      = $errSz.DisplayLine
                })
                continue
            }
            $maxPresMb = [int]$Script:BHSession.MaxPreservationSizeMB
            if ($fileActualSize -gt ([long]$maxPresMb * 1MB)) {
                $partial = $null
                $partialError = ''
                $partPrefix = ("{0:D2}_{1}" -f $itemIndex, ($fileProf.FileName -replace '[^\w\.\-]', '_'))
                try { $partial = Save-BHPartialFingerprint -FilePath $sourcePathToRead -DestinationDir $stagingDir -Prefix $partPrefix -FileProfile $fileProf }
                catch {
                    $errPart = Write-BHError -Code 'BH-1703' -AutoResolveCode -Context $fileProf.FileName -ErrorObject $_ -AuditOption '7' -AuditModule 'archive' -AuditFunction 'Invoke-BHEvidencePreservation' -AuditAction ("Guardar huella parcial de '{0}'" -f $fileProf.FileName) -AuditStatus 'Failed' -TargetArtifact $sourcePathToRead -RecordIncompleteCoverage
                    $partialError = $errPart.DisplayLine
                    # Limpiar fragmentos huerfanos si la huella parcial fallo a medias
                    foreach ($orphan in @(Get-ChildItem -LiteralPath $stagingDir -Filter ("{0}.*" -f $partPrefix) -File -ErrorAction SilentlyContinue)) {
                        try { Remove-Item -LiteralPath $orphan.FullName -Force -ErrorAction SilentlyContinue } catch { Write-Verbose 'No se pudo limpiar fragmento parcial' }
                    }
                }
                $origHashRes = Get-BHFileSha256 -FilePath $sourcePathToRead -ModuleName 'archive'
                if ($null -ne $partial) {
                    Write-BHAuditEntry `
                        -OptionSelected '7' `
                        -Module 'archive' `
                        -Function 'Invoke-BHEvidencePreservation' `
                        -ActionRequested ("Guardar huella parcial de '{0}'" -f $fileProf.FileName) `
                        -Status 'Completed' `
                        -Result ("SHA256={0} | Tamano={1}" -f $origHashRes.Sha256, $fileActualSize) `
                        -TargetArtifact $sourcePathToRead
                }
                $manifestItems.Add([PSCustomObject]@{
                    ItemNumber              = $itemIndex
                    EvidenceRole            = $fileProf.EvidenceRole
                    FileName                = $fileProf.FileName
                    OriginalReportedPath    = $fileProf.FullPath
                    PreservedCopyPath       = if ($null -ne $partial) { ($partial.Files -join '; ') } else { 'N/A (Copy Failed)' }
                    SizeBytes               = [long]$fileActualSize
                    OriginalSha256          = if ($origHashRes.Success) { $origHashRes.Sha256 } else { 'Error' }
                    PreservedCopySha256     = 'N/A'
                    HashMatchVerified       = $false
                    IsEncryptedOrUnreadable = [bool]$fileProf.IsEncryptedOrUnreadable
                    SignerSubject           = [string]$fileProf.SignerSubject
                    PreservationResult      = if ($null -ne $partial) { 'PartialPreservation' } else { 'ReadOrCopyError' }
                    ErrorOrObservation      = if ($null -ne $partial) { ("Archivo de {0} MB, por encima del limite de {1} MB: se guardan sus primeros y ultimos 2 MB, la estructura PE, las importaciones y la firma. Conserve el original." -f [Math]::Round($fileActualSize / 1MB, 2), $maxPresMb) } else { $partialError }
                })
                continue
            }

            # Limite 3: Solo copiar si tiene al menos una senal de comportamiento o foco pericial
            $hasBehavioralSignal = (
                ($fileProf.PSObject.Properties.Match('TimestampManipulated').Count -gt 0 -and $fileProf.TimestampManipulated -eq $true) -or
                ($fileProf.PSObject.Properties.Match('IsObfuscated').Count -gt 0 -and $fileProf.IsObfuscated -eq $true) -or
                ($fileProf.PSObject.Properties.Match('ShannonEntropy').Count -gt 0 -and $null -ne $fileProf.ShannonEntropy -and [double]$fileProf.ShannonEntropy -ge 7.20) -or
                ($fileProf.PSObject.Properties.Match('IsEncryptedOrUnreadable').Count -gt 0 -and $fileProf.IsEncryptedOrUnreadable -eq $true) -or
                ($fileProf.PSObject.Properties.Match('ForensicFocusInterest').Count -gt 0 -and $fileProf.ForensicFocusInterest -eq $true) -or
                ($fileProf.EvidenceRole -imatch 'Download|Browser|Deobfuscated|Companion|Hostile|Encrypted|ExternalIOC|EmergencyIOC|Unsigned|Persistence|Driver|Analyst_') -or
                # Un ejecutable sin firma valida se conserva siempre: es la muestra que hara falta analizar despues
                ($fileProf.PSObject.Properties.Match('IsPE').Count -gt 0 -and $fileProf.IsPE -eq $true) -or
                ($fileProf.PSObject.Properties.Match('BehaviorIndicators').Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$fileProf.BehaviorIndicators)) -or
                $sideloadRisk
            )
            if (-not $hasBehavioralSignal -and -not $Script:BHSession.UseSyntheticData) {
                $origHashRes = Get-BHFileSha256 -FilePath $sourcePathToRead -ModuleName 'archive'
                $manifestItems.Add([PSCustomObject]@{
                    ItemNumber              = $itemIndex
                    EvidenceRole            = $fileProf.EvidenceRole
                    FileName                = $fileProf.FileName
                    OriginalReportedPath    = $fileProf.FullPath
                    PreservedCopyPath       = 'N/A (Omitted: No Behavioral Signal)'
                    SizeBytes               = [long]$fileActualSize
                    OriginalSha256          = if ($origHashRes.Success) { $origHashRes.Sha256 } else { 'Error' }
                    PreservedCopySha256     = 'N/A'
                    HashMatchVerified       = $false
                    IsEncryptedOrUnreadable = [bool]$fileProf.IsEncryptedOrUnreadable
                    PreservationResult      = 'OmittedFromStaging_NoBehavioralSignal'
                    ErrorOrObservation      = 'Archivo analizado sin indicadores de comportamiento sospechoso; omitido de la copia fisica.'
                })
                continue
            }

            try {
                # Paso 2: Calcular hash SHA-256 del archivo de origen
                $origHashRes = Get-BHFileSha256 -FilePath $sourcePathToRead -ModuleName 'archive'
                if (-not $origHashRes.Success) {
                    throw ("Fallo al calcular hash de origen: {0}" -f $origHashRes.ErrorMessage)
                }

                # Paso 3: Copiar al directorio de preservacion sin modificar el original
                $safeFileName = ("{0:D2}_{1}" -f $itemIndex, ($fileProf.FileName -replace '[^\w\.\-]', '_'))
                $destCopyPath = Join-Path -Path $stagingDir -ChildPath $safeFileName
                Copy-Item -LiteralPath $sourcePathToRead -Destination $destCopyPath -Force -ErrorAction Stop

                # Paso 4: Calcular hash SHA-256 de la copia y verificar coincidencia exacta
                $copyHashRes = Get-BHFileSha256 -FilePath $destCopyPath -ModuleName 'archive'
                $hashesMatch = ($copyHashRes.Success -and ($origHashRes.Sha256 -eq $copyHashRes.Sha256))

                $copySize = (Get-Item -LiteralPath $destCopyPath -Force).Length

                $statusText = if ($hashesMatch) { 'PreservedAndVerified' } else { 'HashMismatchError' }
                $obsText = if ($hashesMatch -and $fileProf.IsEncryptedOrUnreadable) {
                    'Copia integra verificada. ATENCION: Evidencia cifrada; su contenido interno no pudo examinarse ni se intento romper su contrasena.'
                } elseif ($hashesMatch) {
                    'Integridad SHA-256 origen/copia verificada correctamente.'
                } else {
                    # Retirar copia corrupta del staging para no empaquetarla en el ZIP forense
                    try { Remove-Item -LiteralPath $destCopyPath -Force -ErrorAction SilentlyContinue } catch { Write-Verbose 'No se pudo retirar copia con discrepancia de hash' }
                    $errHm = Write-BHError `
                        -Code 'BH-1702' `
                        -Context $fileProf.FileName `
                        -TechnicalDetail ("OrigSHA256={0} | CopySHA256={1}" -f $origHashRes.Sha256, $copyHashRes.Sha256) `
                        -AuditOption '7' `
                        -AuditModule 'archive' `
                        -AuditFunction 'Invoke-BHEvidencePreservation' `
                        -AuditAction ("Verificar integridad SHA-256 de '{0}'" -f $fileProf.FileName) `
                        -AuditStatus 'Failed' `
                        -TargetArtifact $destCopyPath `
                        -RecordIncompleteCoverage
                    $errHm.DisplayLine
                }

                if ($hashesMatch) {
                    Write-BHAuditEntry `
                        -OptionSelected '7' `
                        -Module 'archive' `
                        -Function 'Invoke-BHEvidencePreservation' `
                        -ActionRequested ("Copiar y verificar integridad de '{0}'" -f $fileProf.FileName) `
                        -Status 'Completed' `
                        -Result ("OrigSHA256={0} | CopySHA256={1} | Match=True" -f $origHashRes.Sha256, $copyHashRes.Sha256) `
                        -TargetArtifact $destCopyPath
                }

                $manifestItems.Add([PSCustomObject]@{
                    ItemNumber              = $itemIndex
                    EvidenceRole            = $fileProf.EvidenceRole
                    FileName                = $fileProf.FileName
                    OriginalReportedPath    = $fileProf.FullPath
                    PreservedCopyPath       = if ($hashesMatch) { $destCopyPath } else { 'N/A (Discarded: Hash Mismatch)' }
                    SizeBytes               = [long]$copySize
                    OriginalSha256          = $origHashRes.Sha256
                    PreservedCopySha256     = $copyHashRes.Sha256
                    HashMatchVerified       = [bool]$hashesMatch
                    IsEncryptedOrUnreadable = [bool]$fileProf.IsEncryptedOrUnreadable
                    SignerSubject           = [string]$fileProf.SignerSubject
                    PreservationResult      = $statusText
                    ErrorOrObservation      = if ($sideloadRisk) { ("{0} Firmado, pero junto a ejecutables sin firmar en ruta de usuario: posible victima de DLL sideloading." -f $obsText) } else { $obsText }
                })
                foreach ($peItem in @($Script:BHSession.PreservedEvidence | Where-Object { $_.FullPath -ieq $fileProf.FullPath })) {
                    $peItem.PreservedCopyPath   = if ($hashesMatch) { $destCopyPath } else { '' }
                    $peItem.PreservedCopySha256 = $copyHashRes.Sha256
                    $peItem.HashMatchVerified   = [bool]$hashesMatch
                    $peItem.PreservationStatus  = $statusText
                }
            }
            catch {
                $errCopy = Write-BHError `
                    -Code 'BH-1701' `
                    -AutoResolveCode `
                    -Domain 'Preservation' `
                    -Context $fileProf.FullPath `
                    -ErrorObject $_ `
                    -AuditOption '7' `
                    -AuditModule 'archive' `
                    -AuditFunction 'Invoke-BHEvidencePreservation' `
                    -AuditAction ("Preservar archivo '{0}'" -f $fileProf.FullPath) `
                    -AuditStatus 'Failed' `
                    -TargetArtifact $fileProf.FullPath `
                    -RecordIncompleteCoverage

                $manifestItems.Add([PSCustomObject]@{
                    ItemNumber              = $itemIndex
                    EvidenceRole            = $fileProf.EvidenceRole
                    FileName                = $fileProf.FileName
                    OriginalReportedPath    = $fileProf.FullPath
                    PreservedCopyPath       = 'N/A (Copy Failed)'
                    SizeBytes               = $fileProf.SizeBytes
                    OriginalSha256          = $fileProf.Sha256
                    PreservedCopySha256     = 'N/A'
                    HashMatchVerified       = $false
                    IsEncryptedOrUnreadable = [bool]$fileProf.IsEncryptedOrUnreadable
                    PreservationResult      = 'ReadOrCopyError'
                    ErrorOrObservation      = $errCopy.DisplayLine
                })
            }
        }

        # Paso 5: Crear el archivo ZIP de las copias preservadas
        if (-not $Script:BHZipCompressionAvailable) {
            Invoke-BHThrowError -Code 'BH-1704' -Context 'System.IO.Compression.FileSystem no esta cargado' -AuditOption '7' -AuditModule 'archive' -AuditFunction 'Invoke-BHEvidencePreservation' -AuditAction 'Empaquetar evidencias en ZIP'
        }
        $zipFileName = ("BunnyHunter_Evidence_{0}.zip" -f $Script:BHSession.SessionId)
        $zipFullPath = Join-Path -Path $Script:BHSession.PreservationDir -ChildPath $zipFileName
        if (Test-Path -LiteralPath $zipFullPath) {
            try {
                $null = Set-BHVerifiedFileAttribute -FilePath $zipFullPath -ResetToNormal -ModuleName 'archive'
                Remove-Item -LiteralPath $zipFullPath -Force -ErrorAction Stop
            } catch {
                Invoke-BHThrowError -Code 'BH-1704' -Context ("No se pudo sustituir el ZIP previo '{0}'" -f $zipFullPath) -ErrorObject $_ -AuditOption '7' -AuditModule 'archive' -AuditFunction 'Invoke-BHEvidencePreservation' -AuditAction ("Eliminar zip previo '{0}'" -f $zipFullPath) -TargetArtifact $zipFullPath
            }
        }

        try {
            [System.IO.Compression.ZipFile]::CreateFromDirectory($stagingDir, $zipFullPath)
        }
        catch {
            Invoke-BHThrowError -Code 'BH-1704' -Context $zipFullPath -ErrorObject $_ -AuditOption '7' -AuditModule 'archive' -AuditFunction 'Invoke-BHEvidencePreservation' -AuditAction 'Crear paquete ZIP de evidencias' -TargetArtifact $zipFullPath
        }

        # Paso 6: Calcular el SHA-256 del paquete ZIP
        $zipHashRes = Get-BHFileSha256 -FilePath $zipFullPath -ModuleName 'archive'
        if (-not $zipHashRes.Success) {
            Invoke-BHThrowError -Code 'BH-1601' -Context $zipFullPath -TechnicalDetail ([string]$zipHashRes.ErrorMessage) -AuditOption '7' -AuditModule 'archive' -AuditFunction 'Invoke-BHEvidencePreservation' -AuditAction 'Calcular SHA-256 del paquete ZIP' -TargetArtifact $zipFullPath
        }

        # Paso 7: Generar el manifiesto forense (JSON y TXT) y calcular su propio hash
        $manifestJsonPath = Join-Path -Path $Script:BHSession.PreservationDir -ChildPath 'manifest.json'
        $manifestTxtPath  = Join-Path -Path $Script:BHSession.PreservationDir -ChildPath 'manifest.txt'

        $manifestObject = [PSCustomObject]@{
            ToolName                = 'BunnyHunter (DFIR Toolkit)'
            SessionId               = $Script:BHSession.SessionId
            CaseId                  = $Script:BHSession.CaseId
            GeneratedAtUtc          = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            ZipPackagePath          = $zipFullPath
            ZipPackageSha256        = $zipHashRes.Sha256
            TotalItemsProcessed     = $manifestItems.Count
            VerifiedCopiesCount     = @($manifestItems | Where-Object { $_.HashMatchVerified -eq $true }).Count
            PartialCopiesCount      = @($manifestItems | Where-Object { $_.PreservationResult -eq 'PartialPreservation' }).Count
            MissingFilesCount       = @($manifestItems | Where-Object { $_.PreservationResult -eq 'MissingOnDisk_RecordedInManifest' }).Count
            EncryptedArtifactsCount = @($manifestItems | Where-Object { $_.IsEncryptedOrUnreadable -eq $true }).Count
            ChainOfCustodyNote      = 'Los archivos originales no han sido modificados ni ejecutados. Las copias fueron verificadas mediante hash SHA-256 antes del empaquetado.'
            EvidenceItems           = @($manifestItems)
        }

        try {
            $manifestJsonContent = $manifestObject | ConvertTo-Json -Depth 6
            Set-Content -LiteralPath $manifestJsonPath -Value $manifestJsonContent -Encoding UTF8 -ErrorAction Stop
        }
        catch {
            Invoke-BHThrowError -Code 'BH-1705' -Context $manifestJsonPath -ErrorObject $_ -AuditOption '7' -AuditModule 'archive' -AuditFunction 'Invoke-BHEvidencePreservation' -AuditAction 'Escribir manifest.json' -TargetArtifact $manifestJsonPath
        }

        $txtBuilder = New-Object System.Text.StringBuilder
        $null = $txtBuilder.AppendLine("==============================================================================")
        $null = $txtBuilder.AppendLine(" BUNNYHUNTER (DFIR TOOLKIT) - MANIFIESTO FORENSE DE PRESERVACION DE EVIDENCIAS")
        $null = $txtBuilder.AppendLine("==============================================================================")
        $null = $txtBuilder.AppendLine(("SessionId          : {0}" -f $manifestObject.SessionId))
        $null = $txtBuilder.AppendLine(("CaseId             : {0}" -f $manifestObject.CaseId))
        $null = $txtBuilder.AppendLine(("GeneratedAtUtc     : {0}" -f $manifestObject.GeneratedAtUtc))
        $null = $txtBuilder.AppendLine(("ZipPackagePath     : {0}" -f $manifestObject.ZipPackagePath))
        $null = $txtBuilder.AppendLine(("ZipPackageSha256   : {0}" -f $manifestObject.ZipPackageSha256))
        $null = $txtBuilder.AppendLine(("Total Evidencias   : {0} (Verificadas: {1} | Ausentes: {2} | Cifradas: {3})" -f $manifestObject.TotalItemsProcessed, $manifestObject.VerifiedCopiesCount, $manifestObject.MissingFilesCount, $manifestObject.EncryptedArtifactsCount))
        $null = $txtBuilder.AppendLine("------------------------------------------------------------------------------")
        foreach ($mi in $manifestItems) {
            $null = $txtBuilder.AppendLine(("Item #{0} [{1}] - {2}" -f $mi.ItemNumber, $mi.EvidenceRole, $mi.FileName))
            $null = $txtBuilder.AppendLine(("  Ruta Original    : {0}" -f $mi.OriginalReportedPath))
            $null = $txtBuilder.AppendLine(("  Ruta Copia       : {0}" -f $mi.PreservedCopyPath))
            $null = $txtBuilder.AppendLine(("  SHA-256 Original : {0}" -f $mi.OriginalSha256))
            $null = $txtBuilder.AppendLine(("  SHA-256 Copia    : {0}" -f $mi.PreservedCopySha256))
            $null = $txtBuilder.AppendLine(("  Hash Verificado  : {0} | Cifrado: {1}" -f $mi.HashMatchVerified, $mi.IsEncryptedOrUnreadable))
            $null = $txtBuilder.AppendLine(("  Resultado        : {0} ({1})" -f $mi.PreservationResult, $mi.ErrorOrObservation))
            $null = $txtBuilder.AppendLine("")
        }
        try {
            Set-Content -LiteralPath $manifestTxtPath -Value $txtBuilder.ToString() -Encoding UTF8 -ErrorAction Stop
        }
        catch {
            Invoke-BHThrowError -Code 'BH-1705' -Context $manifestTxtPath -ErrorObject $_ -AuditOption '7' -AuditModule 'archive' -AuditFunction 'Invoke-BHEvidencePreservation' -AuditAction 'Escribir manifest.txt' -TargetArtifact $manifestTxtPath
        }

        $manifestHashRes = Get-BHFileSha256 -FilePath $manifestJsonPath -ModuleName 'archive'
        if (-not $manifestHashRes.Success) {
            Invoke-BHThrowError -Code 'BH-1601' -Context $manifestJsonPath -TechnicalDetail ([string]$manifestHashRes.ErrorMessage) -AuditOption '7' -AuditModule 'archive' -AuditFunction 'Invoke-BHEvidencePreservation' -AuditAction 'Calcular SHA-256 de manifest.json' -TargetArtifact $manifestJsonPath
        }

        $packSummary = [PSCustomObject]@{
            ManifestJsonPath = $manifestJsonPath
            ManifestTxtPath  = $manifestTxtPath
            ManifestSha256   = $manifestHashRes.Sha256
            ZipPackagePath   = $zipFullPath
            ZipPackageSha256 = $zipHashRes.Sha256
            GeneratedAtUtc   = $manifestObject.GeneratedAtUtc
            Items            = @($manifestItems)
        }

        $Script:BHSession.LastPreservationPack = $packSummary

        Write-Host ("[+] Manifiesto JSON generado : {0}" -f $manifestJsonPath) -ForegroundColor Green
        Write-Host ("[+] SHA-256 del Manifiesto   : {0}" -f $manifestHashRes.Sha256) -ForegroundColor Cyan
        Write-Host ("[+] Paquete ZIP generado     : {0}" -f $zipFullPath) -ForegroundColor Green
        Write-Host ("[+] SHA-256 del Paquete ZIP  : {0}" -f $zipHashRes.Sha256) -ForegroundColor Cyan

        Write-BHAuditEntry `
            -OptionSelected '7' `
            -Module 'archive' `
            -Function 'Invoke-BHEvidencePreservation' `
            -ActionRequested 'Completar preservacion forense, empaquetado ZIP y manifiesto' `
            -Status 'Completed' `
            -Result ("ZIP_SHA256={0} | Manifest_SHA256={1} | CopiasVerificadas={2}" -f $zipHashRes.Sha256, $manifestHashRes.Sha256, $manifestObject.VerifiedCopiesCount) `
            -TargetArtifact $zipFullPath

        return $packSummary
    }
    catch {
        $errInfo = Write-BHError `
            -Code 'BH-1701' `
            -AutoResolveCode `
            -Domain 'Preservation' `
            -ErrorObject $_ `
            -SilentConsole `
            -AuditOption '7' `
            -AuditModule 'archive' `
            -AuditFunction 'Invoke-BHEvidencePreservation' `
            -AuditAction 'Ejecutar preservacion forense de evidencias' `
            -AuditStatus 'Failed'
        throw ("{0} Que hacer: {1} (Ver {2})" -f $errInfo.DisplayLine, $errInfo.Action, $errInfo.DocAnchor)
    }
}

function Export-BHEvidenceSummary {
    [CmdletBinding()]
    param()

    Write-BHSectionHeader -Title 'OPCION [14] - EXPORTAR EVIDENCIAS Y RESUMEN DE INTEGRIDAD' -Subtitle 'Verificacion del paquete de preservacion, manifiesto y cadena de custodia'

    if ($null -eq $Script:BHSession.LastPreservationPack) {
        Write-Host "[i] Generando paquete de preservacion forense actualizado..." -ForegroundColor Yellow
        $null = Invoke-BHEvidencePreservation
    }

    $pack = $Script:BHSession.LastPreservationPack
    if ($null -eq $pack) {
        $null = Write-BHError -Code 'BH-1914' -Context 'No hay paquete de preservacion disponible' -AuditOption '14' -AuditModule 'archive' -AuditFunction 'Export-BHEvidenceSummary' -AuditAction 'Exportar resumen de integridad' -AuditStatus 'Failed'
        return $null
    }

    $zipOk = (-not [string]::IsNullOrWhiteSpace([string]$pack.ZipPackagePath)) -and (Test-Path -LiteralPath $pack.ZipPackagePath -PathType Leaf)
    $manOk = (-not [string]::IsNullOrWhiteSpace([string]$pack.ManifestJsonPath)) -and (Test-Path -LiteralPath $pack.ManifestJsonPath -PathType Leaf)
    if (-not $zipOk -or -not $manOk) {
        $null = Write-BHError -Code 'BH-1914' -Context ("ZIP presente={0} | Manifiesto presente={1}" -f $zipOk, $manOk) -AuditOption '14' -AuditModule 'archive' -AuditFunction 'Export-BHEvidenceSummary' -AuditAction 'Verificar paquete y manifiesto en disco' -AuditStatus 'Failed' -TargetArtifact ([string]$pack.ZipPackagePath)
    }
    else {
        $curZipHash = Get-BHFileSha256 -FilePath $pack.ZipPackagePath -ModuleName 'archive'
        $curManHash = Get-BHFileSha256 -FilePath $pack.ManifestJsonPath -ModuleName 'archive'
        if ((-not $curZipHash.Success) -or ($curZipHash.Sha256 -ne $pack.ZipPackageSha256)) {
            $null = Write-BHError -Code 'BH-1914' -Context ("El SHA-256 actual del ZIP no coincide con el sellado ({0})" -f $pack.ZipPackagePath) -AuditOption '14' -AuditModule 'archive' -AuditFunction 'Export-BHEvidenceSummary' -AuditAction 'Verificar integridad SHA-256 del ZIP' -AuditStatus 'Failed' -TargetArtifact $pack.ZipPackagePath
        }
        if ((-not $curManHash.Success) -or ($curManHash.Sha256 -ne $pack.ManifestSha256)) {
            $null = Write-BHError -Code 'BH-1914' -Context ("El SHA-256 actual del manifiesto no coincide con el sellado ({0})" -f $pack.ManifestJsonPath) -AuditOption '14' -AuditModule 'archive' -AuditFunction 'Export-BHEvidenceSummary' -AuditAction 'Verificar integridad SHA-256 del manifiesto' -AuditStatus 'Failed' -TargetArtifact $pack.ManifestJsonPath
        }
    }

    Write-Host ""
    Write-Host "=== RESUMEN DE EXPORTACION FORENSE BUNNYHUNTER ===" -ForegroundColor Green
    Write-Host (" Directorio de Sesion    : {0}" -f $Script:BHSession.SessionRoot) -ForegroundColor White
    Write-Host (" Paquete ZIP             : {0}" -f $pack.ZipPackagePath) -ForegroundColor White
    Write-Host (" SHA-256 Paquete ZIP     : {0}" -f $pack.ZipPackageSha256) -ForegroundColor Cyan
    Write-Host (" Manifiesto Forense JSON : {0}" -f $pack.ManifestJsonPath) -ForegroundColor White
    Write-Host (" SHA-256 Manifiesto JSON : {0}" -f $pack.ManifestSha256) -ForegroundColor Cyan

    Write-BHAuditEntry `
        -OptionSelected '14' `
        -Module 'archive' `
        -Function 'Export-BHEvidenceSummary' `
        -ActionRequested 'Exportar y mostrar resumen de integridad de evidencias' `
        -Status 'Completed' `
        -Result ("ZIP={0} (SHA256={1})" -f $pack.ZipPackagePath, $pack.ZipPackageSha256) `
        -TargetArtifact $pack.ZipPackagePath

    return $pack
}
