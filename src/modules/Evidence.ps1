#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'evidence' de BunnyHunter (DFIR Toolkit) - Catalogo de evidencias y artefactos cifrados.
.DESCRIPTION
    Registra las evidencias seleccionadas para custodia y mantiene un registro especifico
    de evidencias cifradas o no evaluables (contenedores o capturas cifradas aportadas al caso),
    documentando que su contenido no se ha podido examinar sin intentar romper contrasenas
    ni modificar el archivo original.
#>

function Register-BHEvidenceItem {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$FileProfile
    )

    try {
        $fPath = if ($FileProfile.PSObject.Properties.Match('FullPath').Count -gt 0) { [string]$FileProfile.FullPath } else { '' }
        $fName = if ($FileProfile.PSObject.Properties.Match('FileName').Count -gt 0) { [string]$FileProfile.FileName } else { ($fPath -split '[\\/]')[-1] }
        if ([string]::IsNullOrWhiteSpace($fPath)) {
            throw 'FileProfile carece de FullPath.'
        }

        $existing = @($Script:BHSession.PreservedEvidence | Where-Object { $_.FullPath -ieq $fPath })
        if ($existing.Count -gt 0) {
            return $existing[0]
        }

        $hasRole = ($FileProfile.PSObject.Properties.Match('EvidenceRole').Count -gt 0)
        $hasReal = ($FileProfile.PSObject.Properties.Match('DetectedRealType').Count -gt 0)
        $hasSig  = ($FileProfile.PSObject.Properties.Match('SignatureStatus').Count -gt 0)
        $hasSha  = ($FileProfile.PSObject.Properties.Match('Sha256').Count -gt 0)
        $hasSize = ($FileProfile.PSObject.Properties.Match('SizeBytes').Count -gt 0)
        $hasEx   = ($FileProfile.PSObject.Properties.Match('ExistsOnDisk').Count -gt 0)
        $hasEnc  = ($FileProfile.PSObject.Properties.Match('IsEncryptedOrUnreadable').Count -gt 0)

        $existsOnDisk = if ($hasEx) { [bool]$FileProfile.ExistsOnDisk } else { $false }
        $sizeVal = [int64]0
        if ($hasSize) { [void][int64]::TryParse([string]$FileProfile.SizeBytes, [ref]$sizeVal) }

        $evidenceRecord = [PSCustomObject]@{
            EvidenceId              = ("EVID-{0:D3}" -f (@($Script:BHSession.PreservedEvidence).Count + 1))
            RegisteredAtUtc         = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            EvidenceRole            = if ($hasRole) { [string]$FileProfile.EvidenceRole } else { 'GeneralEvidence' }
            FileName                = $fName
            FullPath                = $fPath
            ExistsOnDisk            = $existsOnDisk
            SizeBytes               = $sizeVal
            OriginalSha256          = if ($hasSha) { [string]$FileProfile.Sha256 } else { '' }
            SignatureStatus         = if ($hasSig) { [string]$FileProfile.SignatureStatus } else { 'Unknown' }
            DetectedRealType        = if ($hasReal) { [string]$FileProfile.DetectedRealType } else { 'Unknown' }
            IsEncryptedOrUnreadable = if ($hasEnc) { [bool]$FileProfile.IsEncryptedOrUnreadable } else { $false }
            PreservationStatus      = if ($existsOnDisk) { 'PendingCopy' } else { 'MissingSourceFile' }
            PreservedCopyPath       = ''
            PreservedCopySha256     = ''
            HashMatchVerified       = $false
        }

        $Script:BHSession.PreservedEvidence += $evidenceRecord

        Write-BHAuditEntry `
            -Module 'evidence' `
            -Function 'Register-BHEvidenceItem' `
            -ActionRequested ("Registrar evidencia '{0}' en el catalogo de custodia" -f $fName) `
            -Status 'Completed' `
            -Result ("EvidenceId={0} | Exists={1} | Encrypted={2}" -f $evidenceRecord.EvidenceId, $evidenceRecord.ExistsOnDisk, $evidenceRecord.IsEncryptedOrUnreadable) `
            -TargetArtifact $fPath

        return $evidenceRecord
    }
    catch {
        $null = Write-BHError -Code 'BH-1708' -AutoResolveCode -Context 'Register-BHEvidenceItem' -ErrorObject $_ -SilentConsole -AuditModule 'evidence' -AuditFunction 'Register-BHEvidenceItem' -AuditAction 'Registrar evidencia en el catalogo de custodia' -AuditStatus 'Failed' -RecordIncompleteCoverage
        return $null
    }
}

function Register-BHEncryptedArtifact {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$FileProfile
    )

    try {
        $fPath = if ($FileProfile.PSObject.Properties.Match('FullPath').Count -gt 0) { [string]$FileProfile.FullPath } else { '' }
        $fName = if ($FileProfile.PSObject.Properties.Match('FileName').Count -gt 0) { [string]$FileProfile.FileName } else { ($fPath -split '[\\/]')[-1] }
        if ([string]::IsNullOrWhiteSpace($fPath)) {
            throw 'FileProfile cifrado carece de FullPath.'
        }

        $existing = @($Script:BHSession.EncryptedArtifacts | Where-Object { $_.FullPath -ieq $fPath })
        if ($existing.Count -gt 0) {
            return $existing[0]
        }

        $sizeVal = [int64]0
        if ($FileProfile.PSObject.Properties.Match('SizeBytes').Count -gt 0) { [void][int64]::TryParse([string]$FileProfile.SizeBytes, [ref]$sizeVal) }
        $shaVal = if ($FileProfile.PSObject.Properties.Match('Sha256').Count -gt 0) { [string]$FileProfile.Sha256 } else { '' }
        $realType = if ($FileProfile.PSObject.Properties.Match('DetectedRealType').Count -gt 0) { [string]$FileProfile.DetectedRealType } else { 'EncryptedContainer' }

        $encRecord = [PSCustomObject]@{
            ArtifactId             = ("ENC-{0:D3}" -f (@($Script:BHSession.EncryptedArtifacts).Count + 1))
            RegisteredAtUtc        = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            FileName               = $fName
            FullPath               = $fPath
            SizeBytes              = $sizeVal
            ContainerSha256        = $shaVal
            DetectedContainerType  = $realType
            ContentInspectable     = $false
            EvaluationStatus       = 'No evaluable (Contenido cifrado)'
            PasswordCrackingAttempt= $false
            OriginalFileModified   = $false
            ForensicDeclaration    = 'El contenido interno de esta evidencia se encuentra cifrado y no se ha podido examinar. Conforme a la politica forense de BunnyHunter, no se ha intentado romper la contrasena ni se ha alterado el archivo original.'
        }

        $Script:BHSession.EncryptedArtifacts += $encRecord

        Write-BHAuditEntry `
            -Module 'evidence' `
            -Function 'Register-BHEncryptedArtifact' `
            -ActionRequested ("Registrar evidencia cifrada no examinable '{0}'" -f $fName) `
            -Status 'Completed' `
            -Result ("ArtifactId={0} | ContainerSHA256={1} | Estado='Contenido no examinado; sin intento de descifrado'" -f $encRecord.ArtifactId, $encRecord.ContainerSha256) `
            -TargetArtifact $fPath

        return $encRecord
    }
    catch {
        $null = Write-BHError -Code 'BH-1708' -AutoResolveCode -Context 'Register-BHEncryptedArtifact' -ErrorObject $_ -SilentConsole -AuditModule 'evidence' -AuditFunction 'Register-BHEncryptedArtifact' -AuditAction 'Registrar evidencia cifrada no examinable' -AuditStatus 'Failed' -RecordIncompleteCoverage
        return $null
    }
}
