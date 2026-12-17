#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'files' de BunnyHunter (DFIR Toolkit) - Analisis forense estatico de archivos.
.DESCRIPTION
    Recopila metadatos completos de archivos investigados: ruta completa, nombre, tamano,
    fechas MACB (creacion, modificacion, ultimo acceso en UTC), SHA-256, firma digital,
    certificado del firmante, metadatos de version, extension, tipo real por cabeceras
    (Magic Bytes y cabeceras PE) y entropia de Shannon.
    No determina que un archivo sea malware unicamente por su extension, nombre o ausencia de firma.
#>

function Get-BHFileForensicProfile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $false)]
        [string]$EvidenceRole = 'GeneralArtifact'
    )

    Write-BHAuditEntry `
        -Module 'files' `
        -Function 'Get-BHFileForensicProfile' `
        -ActionRequested ("Analizar estaticamente archivo '{0}' (Rol: {1})" -f $FilePath, $EvidenceRole) `
        -Status 'Started' `
        -TargetArtifact $FilePath

    if (-not (Test-BHPath -LiteralPath $FilePath -PathType Leaf)) {
        $safeLeaf = try { [System.IO.Path]::GetFileName($FilePath) } catch { ($FilePath -split '[\\/]')[-1] }
        $safeExt  = try { [System.IO.Path]::GetExtension($FilePath) } catch { '' }
        $null = Write-BHError -Code 'BH-1301' -Context $FilePath -SilentConsole -AuditModule 'files' -AuditFunction 'Get-BHFileForensicProfile' -AuditAction ("Analizar estaticamente archivo '{0}'" -f $FilePath) -AuditStatus 'Skipped' -TargetArtifact $FilePath -RecordIncompleteCoverage

        return [PSCustomObject]@{
            EvidenceRole            = $EvidenceRole
            FullPath                = $FilePath
            FileName                = $safeLeaf
            Extension               = $safeExt
            ExistsOnDisk            = $false
            SizeBytes               = 0
            CreationTimeUtc         = 'N/A (File Missing)'
            LastWriteTimeUtc        = 'N/A (File Missing)'
            LastAccessTimeUtc       = 'N/A (File Missing)'
            PeCompileTimeUtc        = 'N/A (File Missing)'
            TimestampManipulated    = $false
            TimestompDetail         = 'No evaluable (archivo no presente en disco)'
            Sha256                  = 'N/A (File Missing)'
            SignatureStatus         = 'FileNotFound'
            SignerSubject           = ''
            SignerIssuer            = ''
            CertificateThumbprint   = ''
            CertValidFromUtc        = ''
            CertValidToUtc          = ''
            FileDescription         = ''
            ProductName             = ''
            CompanyName             = ''
            FileVersion             = ''
            OriginalFilename        = ''
            DetectedRealType        = 'MissingOnDisk'
            MagicHex                = ''
            IsPE                    = $false
            PeArchitecture          = 'N/A'
            PeSubsystem             = 'N/A'
            PeCharacteristics       = 'N/A'
            PeSectionNames          = ''
            ShannonEntropy          = $null
            IsEncryptedOrUnreadable = $false
            PackingOrObfuscationHint= 'No evaluable (archivo ausente en la ruta indicada)'
            IsObfuscated            = $false
            BehaviorIndicators      = ''
            OverlayBytes            = [long]0
            ForensicNeutralityNote  = 'La ausencia del archivo impide su analisis binario directo; correlacionar con persistencia, eventos y exclusiones de Defender.'
        }
    }

    try {
        $item = Get-Item -LiteralPath $FilePath -Force -ErrorAction Stop
        $hashObj = Get-BHFileSha256 -FilePath $item.FullName -ModuleName 'files'
        $sigObj  = Get-BHFileSignatureInfo -FilePath $item.FullName
        $hdrObj  = Get-BHFileMagicAndPeInfo -FilePath $item.FullName
        $entropy = Get-BHShannonEntropy -FilePath $item.FullName
        if (-not $hashObj.Success) {
            $null = Write-BHError -Code 'BH-1601' -Context $item.FullName -TechnicalDetail ([string]$hashObj.ErrorMessage) -SilentConsole -AuditModule 'files' -TargetArtifact $item.FullName -RecordIncompleteCoverage
        }
        if ($sigObj.Status -eq 'InspectionError') {
            $null = Write-BHError -Code 'BH-1602' -Context $item.FullName -SilentConsole -AuditModule 'files' -TargetArtifact $item.FullName -RecordIncompleteCoverage
        }
        if ($hdrObj.DetectedType -eq 'HeaderReadError') {
            $null = Write-BHError -Code 'BH-1603' -Context $item.FullName -SilentConsole -AuditModule 'files' -TargetArtifact $item.FullName -RecordIncompleteCoverage
        }

        $verInfo = try { $item.VersionInfo } catch { $null }
        $fileDesc = if ($null -ne $verInfo) { [string]$verInfo.FileDescription } else { '' }
        $prodName = if ($null -ne $verInfo) { [string]$verInfo.ProductName } else { '' }
        $compName = if ($null -ne $verInfo) { [string]$verInfo.CompanyName } else { '' }
        $fileVer  = if ($null -ne $verInfo) { [string]$verInfo.FileVersion } else { '' }
        $origName = if ($null -ne $verInfo) { [string]$verInfo.OriginalFilename } else { '' }

        $isEncrypted = [bool]$hdrObj.LooksEncrypted -or ($item.Name -imatch 'encrypted|cifrad|\.enc$')

        $packingHint = 'Normal'
        if ($isEncrypted) {
            $packingHint = 'Contenedor o evidencia cifrada; contenido interno no evaluable sin clave.'
        }
        elseif ($null -ne $entropy -and $entropy -ge 7.20 -and $hdrObj.IsPE) {
            $packingHint = ("Entropia elevada ({0}) en binario PE; compatible con compresion, empaquetado (packing) o secciones cifradas." -f $entropy)
        }
        elseif ($hdrObj.PeSectionNames -imatch 'UPX|MPRESS|ASPack|vmp|\.packed') {
            $packingHint = ("Nombres de seccion PE inusuales ({0}) compatibles con empaquetador." -f $hdrObj.PeSectionNames)
        }

        # Desofuscacion estatica de scripts (por extension) y de cualquier archivo de texto que contenga codigo disfrazado.
        # Un fallo o un limite superado nunca equivale a "limpio": queda registrado como cobertura incompleta.
        $scriptExts = if (Test-Path -LiteralPath 'variable:Script:BHScriptExtensions') { @($Script:BHScriptExtensions) } else { @('.cmd', '.bat', '.ps1', '.psm1', '.vbs', '.vbe', '.js', '.jse', '.hta', '.wsf') }
        $isScriptExt = ($item.Extension -in $scriptExts)
        $isObfuscatedScript = $false
        $behaviorHits = @()
        if ((-not $isEncrypted) -and ($isScriptExt -or $item.Extension -in @('.lnk', '.url') -or $hdrObj.DetectedType -eq 'Text_Or_Script_File')) {
            $deobf = $null
            try {
                if ($item.Extension -eq '.lnk') {
                    $lnkText = Get-BHLnkCommandText -FilePath $item.FullName
                    if (-not [string]::IsNullOrWhiteSpace($lnkText)) {
                        $deobf = Invoke-BHScriptDeobfuscation -RawContent $lnkText -SourceIdentifier $item.FullName
                    }
                }
                else {
                    # En textos que no son scripts basta con una muestra acotada; en scripts se lee todo lo posible
                    $maxRead = if ($isScriptExt) { 6291456 } else { 1048576 }
                    $scriptRead = Get-BHScriptTextFromFile -FilePath $item.FullName -MaxBytes $maxRead
                    if ($scriptRead.Truncated -and $isScriptExt) {
                        Add-BHIncompleteCoverageRecord -Target $item.FullName -Reason ("Script de {0} bytes (posible relleno): se analizan solo los primeros y ultimos {1} bytes" -f $scriptRead.TotalBytes, [int]($maxRead / 2)) -Module 'files'
                    }
                    if (-not [string]::IsNullOrWhiteSpace($scriptRead.Text)) {
                        $deobf = Invoke-BHScriptDeobfuscation -RawContent $scriptRead.Text -SourceIdentifier $item.FullName -FakeBomDetected:$scriptRead.FakeBom
                    }
                }
            } catch {
                $null = Write-BHError `
                    -Code 'BH-1607' `
                    -AutoResolveCode `
                    -Domain 'Deobfuscation' `
                    -Context $item.FullName `
                    -ErrorObject $_ `
                    -SilentConsole `
                    -AuditModule 'files' `
                    -AuditFunction 'Get-BHFileForensicProfile' `
                    -AuditAction ("Leer o desofuscar script '{0}'" -f $item.FullName) `
                    -AuditStatus 'Skipped' `
                    -TargetArtifact $item.FullName `
                    -RecordIncompleteCoverage
            }
            if ($null -ne $deobf) {
                # Privacidad: solo se guardan scripts o archivos con codigo realmente ofuscado (no el 'Local State' de un navegador)
                $isLnkWithCode = ($item.Extension -eq '.lnk' -and @($deobf.BehaviorIndicators).Count -gt 0)
                if ($null -ne $Script:BHSession -and ($isScriptExt -or $deobf.IsObfuscated -or $isLnkWithCode)) {
                    $Script:BHSession.DeobfuscatedScripts += $deobf
                }
                if ($isScriptExt -or $deobf.IsObfuscated -or $isLnkWithCode) {
                    $isObfuscatedScript = [bool]$deobf.IsObfuscated
                    $behaviorHits = @($deobf.BehaviorIndicators)
                    if (@($deobf.UnresolvedIndicators).Count -gt 0) {
                        Add-BHIncompleteCoverageRecord -Target $item.FullName -Reason ("Desofuscacion parcial: {0}" -f ($deobf.UnresolvedIndicators -join '; ')) -Module 'files'
                    }
                }
                if ($deobf.IsObfuscated) {
                    $packingHint = ("OFUSCACION DETECTADA (Score {0}/100): {1} | Directivas AV/Defender ocultas={2} | Rutas companeras extraidas={3}" -f $deobf.ObfuscationScore, ($deobf.TechniquesDetected -join ', '), ($deobf.ExtractedDefenderTamper -join '; '), ($deobf.ExtractedPaths -join '; '))
                }
                elseif ($behaviorHits.Count -gt 0) {
                    $packingHint = ("Comportamientos en script sin ofuscar: {0}" -f ($behaviorHits -join ', '))
                }
            }
        }

        # Binario inflado con relleno para no poder subirse a sandboxes ni superar limites de tamano
        $overlayBytes = [long]0
        if ($hdrObj.IsPE) {
            $peLayout = Get-BHPeLayout -FilePath $item.FullName
            if ($null -ne $peLayout) {
                $overlayBytes = [long]$peLayout.OverlayBytes
                if ($overlayBytes -ge 52428800) {
                    $packingHint = ("BINARIO INFLADO: {0} MB anadidos tras la ultima seccion PE (tecnica habitual para evitar sandboxes). {1}" -f [Math]::Round($overlayBytes / 1MB, 1), $packingHint)
                }
            }
        }

        # Detectar camuflaje de extension PE o camuflaje en carpeta de navegador
        if ($hdrObj.IsPE -and $item.Extension -notin @('.exe', '.dll', '.sys', '.scr', '.cpl', '.ocx')) {
            $packingHint = ("CAMUFLAJE DE EXTENSION: Archivo con extension '{0}' pero cabecera real PE ejecutable ({1}). {2}" -f $item.Extension, $hdrObj.DetectedType, $packingHint)
        }
        if (Test-BHBrowserMasqueradePath -Path $item.FullName) {
            $packingHint = ("CAMUFLAJE EN CARPETA DE NAVEGADOR (AppData\Roaming): {0}" -f $packingHint)
        }

        $timestampManipulated = $false
        $timestompDetail = 'Sin anomalias concluyentes en marcas temporales (Puntuacion 0).'
        # Detector profundo de manipulacion de fecha de modificacion con sistema ponderado (Anti-Timestomping)
        if (Get-Command -Name 'Test-BHFileTimestampManipulation' -ErrorAction SilentlyContinue) {
            $tsCheck = Test-BHFileTimestampManipulation -FileItem $item -PeCompileTimeUtc $hdrObj.PeCompileTimeUtc
            $timestampManipulated = [bool]$tsCheck.IsTimestampManipulated
            $timestompDetail = [string]$tsCheck.ManipulationSummary
            if ($timestampManipulated) {
                $packingHint = ("{0} | {1}" -f $timestompDetail, $packingHint)
            }
        }

        $profileObj = [PSCustomObject]@{
            EvidenceRole            = $EvidenceRole
            FullPath                = $item.FullName
            FileName                = $item.Name
            Extension               = $item.Extension
            ExistsOnDisk            = $true
            SizeBytes               = [long]$item.Length
            CreationTimeUtc         = $item.CreationTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
            LastWriteTimeUtc        = $item.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
            LastAccessTimeUtc       = $item.LastAccessTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
            PeCompileTimeUtc        = [string]$hdrObj.PeCompileTimeUtc
            TimestampManipulated    = $timestampManipulated
            TimestompDetail         = $timestompDetail
            Sha256                  = [string]$hashObj.Sha256
            SignatureStatus         = $sigObj.Status
            SignerSubject           = $sigObj.SignerSubject
            SignerIssuer            = $sigObj.SignerIssuer
            CertificateThumbprint   = $sigObj.Thumbprint
            CertValidFromUtc        = $sigObj.NotBefore
            CertValidToUtc          = $sigObj.NotAfter
            FileDescription         = $fileDesc
            ProductName             = $prodName
            CompanyName             = $compName
            FileVersion             = $fileVer
            OriginalFilename        = $origName
            DetectedRealType        = $hdrObj.DetectedType
            MagicHex                = $hdrObj.MagicHex
            IsPE                    = [bool]$hdrObj.IsPE
            PeArchitecture          = $hdrObj.PeArchitecture
            PeSubsystem             = $hdrObj.PeSubsystem
            PeCharacteristics       = $hdrObj.PeCharacteristics
            PeSectionNames          = $hdrObj.PeSectionNames
            ShannonEntropy          = $entropy
            IsEncryptedOrUnreadable = [bool]$isEncrypted
            PackingOrObfuscationHint= $packingHint
            IsObfuscated            = [bool]$isObfuscatedScript
            BehaviorIndicators      = ($behaviorHits -join ', ')
            OverlayBytes            = $overlayBytes
            ForensicNeutralityNote  = 'Un archivo NO se clasifica como malware unicamente por su nombre, extension o ausencia de firma digital.'
        }

        if ($isEncrypted -and (Get-Command -Name 'Register-BHEncryptedArtifact' -ErrorAction SilentlyContinue)) {
            $null = Register-BHEncryptedArtifact -FileProfile $profileObj
        }

        Write-BHAuditEntry `
            -Module 'files' `
            -Function 'Get-BHFileForensicProfile' `
            -ActionRequested ("Analizar estaticamente archivo '{0}'" -f $FilePath) `
            -Status 'Completed' `
            -Result ("SHA256={0} | Tipo={1} | Firma={2} | Entropia={3}" -f $profileObj.Sha256, $profileObj.DetectedRealType, $profileObj.SignatureStatus, $profileObj.ShannonEntropy) `
            -TargetArtifact $FilePath

        return $profileObj
    }
    catch {
        $errInfo = Write-BHError `
            -Code 'BH-1302' `
            -AutoResolveCode `
            -Context $FilePath `
            -ErrorObject $_ `
            -SilentConsole `
            -AuditModule 'files' `
            -AuditFunction 'Get-BHFileForensicProfile' `
            -AuditAction ("Analizar estaticamente archivo '{0}'" -f $FilePath) `
            -AuditStatus 'Failed' `
            -TargetArtifact $FilePath `
            -RecordIncompleteCoverage
        throw ("{0} Que hacer: {1} (Ver {2})" -f $errInfo.DisplayLine, $errInfo.Action, $errInfo.DocAnchor)
    }
}

function Get-BHPeLayout {
    <#
    .SYNOPSIS
        Cabecera PE, secciones, importaciones y datos anadidos tras la ultima seccion (overlay). Solo lectura.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $false)]
        [switch]$IncludeImports
    )

    $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
        $br = New-Object System.IO.BinaryReader($fs)
        if ($fs.Length -lt 256 -or $br.ReadUInt16() -ne 0x5A4D) { return $null }
        $null = $fs.Seek(0x3C, [System.IO.SeekOrigin]::Begin)
        $peOff = [long]$br.ReadInt32()
        if ($peOff -lt 0 -or ($peOff + 264) -gt $fs.Length) { return $null }
        $null = $fs.Seek($peOff, [System.IO.SeekOrigin]::Begin)
        if ($br.ReadUInt32() -ne 0x4550) { return $null }
        $machine = $br.ReadUInt16(); $nSec = [int]$br.ReadUInt16(); $stamp = $br.ReadUInt32()
        $null = $fs.Seek(8, [System.IO.SeekOrigin]::Current)
        $optSize = [int]$br.ReadUInt16(); $null = $br.ReadUInt16()
        $optStart = $fs.Position
        $isPlus = ($br.ReadUInt16() -eq 0x20B)
        $dirStart = $optStart + $(if ($isPlus) { 112 } else { 96 })
        $null = $fs.Seek($dirStart + 8, [System.IO.SeekOrigin]::Begin)
        $impRva = $br.ReadUInt32()
        $null = $fs.Seek($dirStart + 32, [System.IO.SeekOrigin]::Begin)
        $certOff = [long]$br.ReadUInt32(); $certSize = [long]$br.ReadUInt32()
        $null = $fs.Seek($optStart + $optSize, [System.IO.SeekOrigin]::Begin)
        $sections = New-Object System.Collections.Generic.List[PSObject]
        $lastEnd = [long]0
        for ($i = 0; $i -lt [Math]::Min($nSec, 96) -and ($fs.Position + 40) -le $fs.Length; $i++) {
            $name = ([System.Text.Encoding]::ASCII.GetString($br.ReadBytes(8))).TrimEnd([char]0)
            $vs = $br.ReadUInt32(); $va = $br.ReadUInt32(); $rs = $br.ReadUInt32(); $rp = $br.ReadUInt32()
            $null = $fs.Seek(16, [System.IO.SeekOrigin]::Current)
            $sections.Add([PSCustomObject]@{ Name = $name; VirtualAddress = $va; VirtualSize = $vs; RawPointer = $rp; RawSize = $rs })
            if (($rp + $rs) -gt $lastEnd) { $lastEnd = [long]$rp + [long]$rs }
        }
        $overlay = [Math]::Max([long]0, $fs.Length - $lastEnd)
        if ($certOff -ge $lastEnd -and $certSize -gt 0) { $overlay = [Math]::Max([long]0, $overlay - $certSize) }

        $imports = New-Object System.Collections.Generic.List[string]
        if ($IncludeImports -and $impRva -ne 0) {
            $toOffset = {
                param([long]$Rva)
                foreach ($s in $sections) {
                    $span = [Math]::Max([long]$s.VirtualSize, [long]$s.RawSize)
                    if ($Rva -ge $s.VirtualAddress -and $Rva -lt ($s.VirtualAddress + $span)) { return [long]($Rva - $s.VirtualAddress + $s.RawPointer) }
                }
                return [long]-1
            }
            $readAscii = {
                param([long]$Offset)
                if ($Offset -lt 0 -or $Offset -ge $fs.Length) { return '' }
                $null = $fs.Seek($Offset, [System.IO.SeekOrigin]::Begin)
                $b = $br.ReadBytes(256)
                $z = [System.Array]::IndexOf($b, [byte]0)
                if ($z -le 0) { return '' }
                return [System.Text.Encoding]::ASCII.GetString($b, 0, $z)
            }
            $desc = & $toOffset $impRva
            for ($d = 0; $d -lt 200 -and $desc -ge 0 -and ($desc + 20) -le $fs.Length; $d++, ($desc += 20)) {
                $null = $fs.Seek($desc, [System.IO.SeekOrigin]::Begin)
                $oft = $br.ReadUInt32(); $null = $br.ReadUInt64(); $nameRva = $br.ReadUInt32(); $ft = $br.ReadUInt32()
                if ($nameRva -eq 0) { break }
                $dll = & $readAscii (& $toOffset $nameRva)
                $thunk = & $toOffset $(if ($oft -ne 0) { $oft } else { $ft })
                $fnNames = New-Object System.Collections.Generic.List[string]
                $step = if ($isPlus) { 8 } else { 4 }
                for ($q = 0; $q -lt 400 -and $thunk -ge 0 -and ($thunk + $step) -le $fs.Length; $q++, ($thunk += $step)) {
                    $null = $fs.Seek($thunk, [System.IO.SeekOrigin]::Begin)
                    $val = if ($isPlus) { $br.ReadUInt64() } else { [uint64]$br.ReadUInt32() }
                    if ($val -eq 0) { break }
                    if (($val -shr $(if ($isPlus) { 63 } else { 31 })) -band 1) { $fnNames.Add(('#{0}' -f ($val -band 0xFFFF))); continue }
                    $fn = & $readAscii ((& $toOffset ([long]$val)) + 2)
                    if ($fn) { $fnNames.Add($fn) }
                }
                $imports.Add(("{0}: {1}" -f $dll, ($fnNames -join ', ')))
            }
        }
        return [PSCustomObject]@{
            Machine       = ('0x{0:X4}' -f $machine)
            TimeDateStamp = $stamp
            Sections      = @($sections)
            Imports       = @($imports)
            OverlayBytes  = [long]$overlay
        }
    }
    catch { return $null }
    finally { if ($null -ne $fs) { $fs.Dispose() } }
}

function Invoke-BHCommandLineDeobfuscation {
    <#
    .SYNOPSIS
        Desofusca las lineas de comandos ya adquiridas (procesos, persistencia, servicios, Registro y eventos).
        Cubre el malware sin archivo, que no deja ningun script en disco que analizar.
    #>
    [CmdletBinding()]
    param()

    $sources = New-Object System.Collections.Generic.List[object]
    $hasProp = { param($o, [string]$n) ($null -ne $o -and $o.PSObject.Properties.Match($n).Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$o.$n)) }
    foreach ($p in @($Script:BHSession.Processes)) {
        if ((& $hasProp $p 'CommandLine') -and [int]$p.PID -ne [int]$PID) { $sources.Add(@(("Proceso: {0} (PID {1})" -f $p.ProcessName, $p.PID), [string]$p.CommandLine)) }
    }
    foreach ($pe in @($Script:BHSession.PersistenceItems)) {
        if (& $hasProp $pe 'CommandOrPath') { $sources.Add(@(("Persistencia: {0} / {1}" -f $pe.Mechanism, $pe.EntryName), [string]$pe.CommandOrPath)) }
    }
    foreach ($sv in @($Script:BHSession.Services)) {
        if (& $hasProp $sv 'RawPathName') { $sources.Add(@(("Servicio: {0}" -f $sv.ServiceName), [string]$sv.RawPathName)) }
    }
    foreach ($rf in @($Script:BHSession.RegistryFindings)) {
        if (& $hasProp $rf 'ValueData') { $sources.Add(@(("Registro: {0}\{1}" -f $rf.KeyPath, $rf.ValueName), [string]$rf.ValueData)) }
    }
    foreach ($es in @($Script:BHSession.EventScriptTexts)) {
        if (& $hasProp $es 'Text') { $sources.Add(@([string]$es.Source, [string]$es.Text)) }
    }

    $seen = @{}
    $stored = 0
    $checked = 0
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $prefilter = '(?i)powershell|pwsh|\bcmd(\.exe)?\b|mshta|[wc]script|rundll32|regsvr32|certutil|bitsadmin|wmic|msbuild|installutil|forfiles|[%!][^%!\s]+:~|\^\w|--?(token|auth-?key|access-?key)\b|--id\b|https?://|\biex\b|invoke-|frombase64|-bxor|\[char\]|[A-Za-z0-9+/]{60,}|anydesk|rustdesk|teamviewer|screenconnect|ngrok|cloudflared'
    foreach ($s in $sources) {
        $cmdText = $s[1]
        if ($seen.ContainsKey($cmdText)) { continue }
        $seen[$cmdText] = $true
        if ($cmdText -notmatch $prefilter) { continue }
        if ($clock.Elapsed.TotalSeconds -gt 180) {
            $null = Write-BHError -Code 'BH-1606' -Context ("Lineas de comandos: tiempo agotado tras revisar {0} ordenes" -f $checked) -SilentConsole -AuditModule 'files' -TargetArtifact 'Lineas de comandos' -RecordIncompleteCoverage
            break
        }
        $checked++
        $res = try {
            Invoke-BHScriptDeobfuscation -RawContent $cmdText -SourceIdentifier $s[0] -BudgetSeconds 15 -NoAuditLog
        }
        catch {
            $null = Write-BHError -Code 'BH-1609' -AutoResolveCode -Domain 'Deobfuscation' -Context ([string]$s[0]) -ErrorObject $_ -SilentConsole -AuditModule 'files' -TargetArtifact ([string]$s[0]) -RecordIncompleteCoverage
            $null
        }
        if ($null -ne $res -and ($res.IsObfuscated -or $res.BehaviorScore -ge 15)) {
            $Script:BHSession.DeobfuscatedScripts += $res
            $stored++
            if (@($res.UnresolvedIndicators).Count -gt 0) {
                Add-BHIncompleteCoverageRecord -Target $s[0] -Reason ("Desofuscacion parcial: {0}" -f ($res.UnresolvedIndicators -join '; ')) -Module 'files'
            }
        }
    }
    Write-BHAuditEntry `
        -Module 'files' `
        -Function 'Invoke-BHCommandLineDeobfuscation' `
        -ActionRequested 'Desofuscar lineas de comandos de procesos, persistencia, servicios, Registro y eventos' `
        -Status 'Completed' `
        -Result ("Ordenes distintas={0} | Analizadas={1} | Con ofuscacion o comportamiento relevante={2}" -f $seen.Count, $checked, $stored)
    return $stored
}

function Export-BHDeobfuscatedScripts {
    # Guarda el texto integro de cada script desofuscado en acquisition\deobfuscated (el informe solo muestra un recorte)
    [CmdletBinding()]
    param()

    $items = @($Script:BHSession.DeobfuscatedScripts | Where-Object { $null -ne $_ })
    if ($items.Count -eq 0) { return }
    $dir = Join-Path -Path $Script:BHSession.AcquisitionDir -ChildPath 'deobfuscated'
    try {
        $null = New-Item -Path $dir -ItemType Directory -Force -ErrorAction Stop
    }
    catch {
        $null = Write-BHError -Code 'BH-1608' -AutoResolveCode -Context $dir -ErrorObject $_ -AuditModule 'files' -AuditFunction 'Export-BHDeobfuscatedScripts' -AuditAction ("Crear directorio '{0}'" -f $dir) -AuditStatus 'Skipped' -TargetArtifact $dir -RecordIncompleteCoverage
        return
    }
    $index = New-Object System.Collections.Generic.List[PSObject]
    $n = 0
    foreach ($it in $items) {
        $n++
        $rawIdClean = ([string]$it.SourceIdentifier) -replace '[:/"<>|*?\r\n]', '_'
        $baseClean = try { [System.IO.Path]::GetFileName($rawIdClean) } catch { ($rawIdClean -split '[\\/]')[-1] }
        $safeBase = ($baseClean -replace '[^\w.\-]', '_').Trim('_')
        if ([string]::IsNullOrWhiteSpace($safeBase)) { $safeBase = 'script' }
        $name = ("{0:D3}_{1}.txt" -f $n, $safeBase)
        if ($name.Length -gt 90) { $name = $name.Substring(0, 86) + '.txt' }
        $full = Join-Path -Path $dir -ChildPath $name
        $rel = ("acquisition/deobfuscated/{0}" -f $name)
        try { [System.IO.File]::WriteAllText($full, [string]$it.DeobfuscatedText, (New-Object System.Text.UTF8Encoding($true))) }
        catch {
            # El antivirus puede bloquear el texto recuperado: se documenta, no se oculta
            $errExp = Write-BHError -Code 'BH-1608' -AutoResolveCode -Context ([string]$it.SourceIdentifier) -ErrorObject $_ -SilentConsole -AuditModule 'files' -TargetArtifact ([string]$it.SourceIdentifier) -RecordIncompleteCoverage
            $rel = ("NO GUARDADO: {0}" -f $errExp.DisplayLine)
        }
        $it | Add-Member -NotePropertyName 'FullTextFile' -NotePropertyValue $rel -Force
        $index.Add([PSCustomObject]@{
            SourceIdentifier = $it.SourceIdentifier; ObfuscationScore = $it.ObfuscationScore; BehaviorScore = $it.BehaviorScore; ResolutionStatus = $it.ResolutionStatus
            Techniques = ($it.TechniquesDetected -join ' | '); Unresolved = ($it.UnresolvedIndicators -join ' | '); Urls = ($it.ExtractedUrls -join ' | '); Tokens = ($it.RemoteAccessTokens -join ' | '); FullTextFile = $rel
        })
    }
    $null = Export-BHTxtAndCsv -Data @($index) -BaseName '16_DeobfuscatedScripts' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'files'
}

function Invoke-BHSuspiciousFilesAnalysis {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string[]]$AdditionalPaths = @()
    )

    Write-BHSectionHeader -Title 'OPCION [6] - ARCHIVOS SOSPECHOSOS, FIRMAS, CABECERAS Y HASHES SHA-256' -Subtitle 'Inspeccion estatica de binarios sin firma, DLLs de descargas, scripts, drivers, desktop.ini y evidencias cifradas'

    Write-BHAuditEntry `
        -OptionSelected '6' `
        -Module 'files' `
        -Function 'Invoke-BHSuspiciousFilesAnalysis' `
        -ActionRequested 'Ejecutar analisis estatico de archivos prioritarios' `
        -Status 'Started'

    $analyzed = New-Object System.Collections.Generic.List[PSObject]
    # Repetir la opcion [6] no debe duplicar los scripts ya desofuscados
    $Script:BHSession.DeobfuscatedScripts = @()

    try {
        if ($Script:BHSession.UseSyntheticData) {
            $syn = Get-BHSyntheticState
            if ($null -ne $syn -and $null -ne $syn.AnalyzedFiles) {
                foreach ($af in $syn.AnalyzedFiles) {
                    $fileObj = [PSCustomObject]$af
                    # Si el archivo de muestra inerte existe en tests/SyntheticData/Samples, calcular su SHA-256 real
                    if ($fileObj.PSObject.Properties.Match('RelativeSamplePath').Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($fileObj.RelativeSamplePath)) {
                        $sampleFull = Join-Path -Path $Script:BHSession.ProjectRoot -ChildPath $fileObj.RelativeSamplePath
                        if (Test-Path -LiteralPath $sampleFull -PathType Leaf) {
                            $realHash = Get-BHFileSha256 -FilePath $sampleFull -ModuleName 'files'
                            if ($realHash.Success) {
                                $fileObj.Sha256 = $realHash.Sha256
                            }
                            if ($fileObj.PSObject.Properties.Match('Extension').Count -gt 0 -and $fileObj.Extension -in $Script:BHScriptExtensions -and (Get-Command -Name 'Invoke-BHScriptDeobfuscation' -ErrorAction SilentlyContinue)) {
                                $rawSampleCmd = ''
                                try {
                                    $rawSampleCmd = Get-Content -LiteralPath $sampleFull -Raw -Encoding UTF8 -ErrorAction Stop
                                } catch {
                                    Write-BHAuditEntry `
                                        -Module 'files' `
                                        -Function 'Invoke-BHSuspiciousFilesAnalysis' `
                                        -ActionRequested ("Leer muestra cmd '{0}'" -f $sampleFull) `
                                        -Status 'Failed' `
                                        -ErrorMessage $_.Exception.Message
                                }
                                if (-not [string]::IsNullOrWhiteSpace($rawSampleCmd)) {
                                    $deobfObj = Invoke-BHScriptDeobfuscation -RawContent $rawSampleCmd -SourceIdentifier $fileObj.FullPath
                                    if ($null -ne $Script:BHSession -and $null -ne $deobfObj) {
                                        $Script:BHSession.DeobfuscatedScripts += $deobfObj
                                    }
                                }
                            }
                        }
                    }
                    # El texto simulado puede ir dentro del propio JSON: asi no hace falta ningun script suelto en disco
                    if ($fileObj.PSObject.Properties.Match('SampleText').Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($fileObj.SampleText)) {
                        $deobfObj = Invoke-BHScriptDeobfuscation -RawContent $fileObj.SampleText -SourceIdentifier $fileObj.FullPath
                        if ($null -ne $deobfObj) { $Script:BHSession.DeobfuscatedScripts += $deobfObj }
                    }
                    $analyzed.Add($fileObj)
                    if ($fileObj.PSObject.Properties.Match('IsEncryptedOrUnreadable').Count -gt 0 -and $fileObj.IsEncryptedOrUnreadable -and (Get-Command -Name 'Register-BHEncryptedArtifact' -ErrorAction SilentlyContinue)) {
                        $null = Register-BHEncryptedArtifact -FileProfile $fileObj
                    }
                    if (Get-Command -Name 'Register-BHEvidenceItem' -ErrorAction SilentlyContinue) {
                        $null = Register-BHEvidenceItem -FileProfile $fileObj
                    }
                }
            }
        }
        else {
            $priorityTargets = New-Object System.Collections.Generic.List[PSObject]

            # Asegurar barrido de rutas cambiantes y carpetas de navegador camufladas (AppData\Roaming)
            if (@($Script:BHSession.DynamicPathFindings).Count -eq 0 -and (Get-Command -Name 'Find-BHDynamicPathAndCompanionArtifacts' -ErrorAction SilentlyContinue)) {
                $Script:BHSession.DynamicPathFindings = @(Find-BHDynamicPathAndCompanionArtifacts)
            }

            # Incorporar hallazgos previos del vector de entrada, rutas dinamicas, persistencia y drivers
            foreach ($ev in @($Script:BHSession.EntryVectorFindings)) {
                if ($ev.FullPath) {
                    $priorityTargets.Add([PSCustomObject]@{ Path = $ev.FullPath; Role = $ev.Category })
                }
            }
            foreach ($df in @($Script:BHSession.DynamicPathFindings)) {
                if ($df.FullPath) {
                    $priorityTargets.Add([PSCustomObject]@{ Path = $df.FullPath; Role = $df.Category })
                }
            }
            foreach ($pr in @($Script:BHSession.Processes)) {
                $isSigned = ($pr.PSObject.Properties.Match('SignatureStatus').Count -gt 0 -and $pr.SignatureStatus -eq 'Valid')
                if ($pr.ExecutablePath -and $pr.ForensicFocusInterest -and (-not $isSigned)) {
                    $priorityTargets.Add([PSCustomObject]@{ Path = $pr.ExecutablePath; Role = ("UnsignedOrInvalidSignatureProcess_{0}_PID{1}" -f $pr.ProcessName, $pr.PID) })
                }
            }
            foreach ($sv in @($Script:BHSession.Services)) {
                if ($sv.ResolvedBinaryPath -and $sv.ForensicFocusInterest) {
                    $priorityTargets.Add([PSCustomObject]@{ Path = $sv.ResolvedBinaryPath; Role = ("UnsignedOrSuspiciousService_{0}" -f $sv.ServiceName) })
                }
            }
            foreach ($pe in @($Script:BHSession.PersistenceItems)) {
                if ($pe.ResolvedBinaryPath -and $pe.ForensicFocusInterest) {
                    $priorityTargets.Add([PSCustomObject]@{ Path = $pe.ResolvedBinaryPath; Role = ("Persistence_{0}" -f $pe.EntryName) })
                }
            }
            foreach ($dr in @($Script:BHSession.Drivers)) {
                if ($dr.ResolvedBinaryPath -and $dr.ForensicFocusInterest) {
                    $priorityTargets.Add([PSCustomObject]@{ Path = $dr.ResolvedBinaryPath; Role = ("Driver_{0}" -f $dr.DriverName) })
                }
            }
            if ($Script:BHSession.Config -is [System.Collections.IDictionary] -and $Script:BHSession.Config.ContainsKey('ForensicIndicators') -and $Script:BHSession.Config['ForensicIndicators'] -is [System.Collections.IDictionary] -and $Script:BHSession.Config['ForensicIndicators'].ContainsKey('AdditionalKnownArtifacts') -and $Script:BHSession.Config['ForensicIndicators']['AdditionalKnownArtifacts']) {
                foreach ($ak in @($Script:BHSession.Config['ForensicIndicators']['AdditionalKnownArtifacts'])) {
                    if (-not [string]::IsNullOrWhiteSpace($ak)) {
                        $priorityTargets.Add([PSCustomObject]@{ Path = [string]$ak; Role = 'Analyst_KnownArtifact_Config' })
                    }
                }
            }
            foreach ($ap in $AdditionalPaths) {
                if (-not [string]::IsNullOrWhiteSpace($ap)) {
                    $priorityTargets.Add([PSCustomObject]@{ Path = $ap; Role = 'Analyst_Specified' })
                }
            }
            foreach ($iocFile in @(Get-BHExternalIocValues -Category 'FilePaths')) {
                if (-not [string]::IsNullOrWhiteSpace($iocFile)) {
                    $priorityTargets.Add([PSCustomObject]@{ Path = [System.Environment]::ExpandEnvironmentVariables([string]$iocFile); Role = 'ExternalIOC_FilePath' })
                }
            }

            $iocHashes = @(Get-BHExternalIocValues -Category 'Sha256Hashes' | ForEach-Object { ([string]$_).ToUpperInvariant() })
            $seenPaths = @{}
            $skippedProfileCount = 0
            foreach ($t in $priorityTargets) {
                # Solo rutas de archivo reales (los hallazgos de red/ARP/SMB del vector de entrada no son ficheros)
                if ([string]::IsNullOrWhiteSpace($t.Path) -or $t.Path -notmatch '^(?:[A-Za-z]:\\|\\\\)') { continue }
                if (Test-BHPath -LiteralPath $t.Path -PathType Container) { continue }
                $normKey = $t.Path.ToLowerInvariant()
                if (-not $seenPaths.ContainsKey($normKey)) {
                    $seenPaths[$normKey] = $true
                    if (Get-Command -Name 'Test-BHIsTrustedSelfOrImpostor' -ErrorAction SilentlyContinue) {
                        $sc = Test-BHIsTrustedSelfOrImpostor -FilePath $t.Path
                        if ($sc.IsTrustedSelf) { continue }
                    }
                    # Un archivo que no pueda analizarse (bloqueado, ACL, etc.) ya no aborta el analisis del resto
                    try {
                        $prof = Get-BHFileForensicProfile -FilePath $t.Path -EvidenceRole $t.Role
                    }
                    catch {
                        $skippedProfileCount++
                        continue
                    }
                    if ($iocHashes.Count -gt 0 -and $prof.ExistsOnDisk -and ($iocHashes -contains ([string]$prof.Sha256).ToUpperInvariant())) {
                        $prof.PackingOrObfuscationHint = ("COINCIDENCIA CON HASH IOC EXTERNO. {0}" -f $prof.PackingOrObfuscationHint)
                        $Script:BHSession.ExternalIocMatches += [PSCustomObject]@{ IocType = 'Sha256'; IocValue = [string]$prof.Sha256; MatchedArtifact = $prof.FullPath; Source = 'files' }
                    }
                    $analyzed.Add($prof)
                    if (Get-Command -Name 'Register-BHEvidenceItem' -ErrorAction SilentlyContinue) {
                        $null = Register-BHEvidenceItem -FileProfile $prof
                    }
                }
            }

            # Lineas de comandos de procesos, persistencia, servicios y eventos (malware sin archivo)
            $null = Invoke-BHCommandLineDeobfuscation

            # Segunda pasada automatica: analizar cualquier archivo/carpeta companera revelada al desofuscar scripts .cmd/.bat
            $deobfDiscoveredDirs = New-Object System.Collections.Generic.List[string]
            foreach ($ds in @($Script:BHSession.DeobfuscatedScripts)) {
                foreach ($extPath in @($ds.ExtractedPaths)) {
                    if ([string]::IsNullOrWhiteSpace($extPath)) { continue }
                    if (Test-BHPath -LiteralPath $extPath -PathType Leaf) {
                        $normKey = $extPath.ToLowerInvariant()
                        if (-not $seenPaths.ContainsKey($normKey)) {
                            $seenPaths[$normKey] = $true
                            try { $prof = Get-BHFileForensicProfile -FilePath $extPath -EvidenceRole 'Deobfuscated_CMD_CompanionFile' } catch { $skippedProfileCount++; continue }
                            $analyzed.Add($prof)
                            if (Get-Command -Name 'Register-BHEvidenceItem' -ErrorAction SilentlyContinue) {
                                $null = Register-BHEvidenceItem -FileProfile $prof
                            }
                        }
                    }
                    elseif (Test-BHPath -LiteralPath $extPath -PathType Container) {
                        if (-not $deobfDiscoveredDirs.Contains($extPath)) {
                            $deobfDiscoveredDirs.Add($extPath)
                        }
                    }
                }
            }

            if ($deobfDiscoveredDirs.Count -gt 0 -and (Get-Command -Name 'Find-BHDynamicPathAndCompanionArtifacts' -ErrorAction SilentlyContinue)) {
                $extraFound = @(Find-BHDynamicPathAndCompanionArtifacts -ExtraCandidateDirs @($deobfDiscoveredDirs))
                foreach ($ef in $extraFound) {
                    $normKey = $ef.FullPath.ToLowerInvariant()
                    if (-not $seenPaths.ContainsKey($normKey)) {
                        $seenPaths[$normKey] = $true
                        try { $prof = Get-BHFileForensicProfile -FilePath $ef.FullPath -EvidenceRole 'Deobfuscated_DynamicDir_Companion' } catch { $skippedProfileCount++; continue }
                        $analyzed.Add($prof)
                        if (Get-Command -Name 'Register-BHEvidenceItem' -ErrorAction SilentlyContinue) {
                            $null = Register-BHEvidenceItem -FileProfile $prof
                        }
                    }
                }
            }

            if ($skippedProfileCount -gt 0) {
                $null = Write-BHError -Code 'BH-1303' -Context ("{0} archivo(s) omitidos en [6] por bloqueo, ACL o desaparicion (detalle en cobertura incompleta)" -f $skippedProfileCount)
            }
        }

        if ($Script:BHSession.UseSyntheticData) { $null = Invoke-BHCommandLineDeobfuscation }
        Export-BHDeobfuscatedScripts

        $Script:BHSession.AnalyzedFiles = @($analyzed)
        $null = Export-BHTxtAndCsv -Data @($analyzed) -BaseName '16_AnalyzedFiles' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'files'

        if ($analyzed.Count -gt 0) {
            $analyzed | Select-Object FileName, EvidenceRole, ExistsOnDisk, SizeBytes, DetectedRealType, SignatureStatus, ShannonEntropy, Sha256 | Format-Table -AutoSize | Out-Host
        } else {
            $null = Write-BHError -Code 'BH-1610' -Context 'Cola de analisis estatico vacia'
        }

        Write-BHAuditEntry `
            -OptionSelected '6' `
            -Module 'files' `
            -Function 'Invoke-BHSuspiciousFilesAnalysis' `
            -ActionRequested 'Ejecutar analisis estatico de archivos prioritarios' `
            -Status 'Completed' `
            -Result ("Archivos analizados: {0}" -f $analyzed.Count)

        return @($analyzed)
    }
    catch {
        $errInfo = Write-BHError `
            -Code 'BH-1603' `
            -AutoResolveCode `
            -Context 'SuspiciousFilesQueue' `
            -ErrorObject $_ `
            -SilentConsole `
            -AuditOption '6' `
            -AuditModule 'files' `
            -AuditFunction 'Invoke-BHSuspiciousFilesAnalysis' `
            -AuditAction 'Ejecutar analisis estatico de archivos prioritarios' `
            -AuditStatus 'Failed' `
            -TargetArtifact 'SuspiciousFilesQueue' `
            -RecordIncompleteCoverage
        throw ("{0} Que hacer: {1} (Ver {2})" -f $errInfo.DisplayLine, $errInfo.Action, $errInfo.DocAnchor)
    }
}
