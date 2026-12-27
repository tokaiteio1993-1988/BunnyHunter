#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'recovery' de BunnyHunter (DFIR Toolkit) - Recuperacion de archivos por ruta.
.DESCRIPTION
    Se le da una ruta (por ejemplo C:\Users\usuario\Documents\documento.txt, una carpeta o un flujo
    alternativo archivo:flujo) y saca una copia verificada a la carpeta de la sesion o a la que elija el
    analista. Sirve para cualquier tipo de archivo. Prueba, por orden, hasta conseguirlo:
      1. API     : lectura normal compartida (funciona aunque otro programa tenga el archivo abierto).
      2. BACKUP  : lectura con el privilegio de copia de seguridad (salta permisos; Administrador).
      3. MFT     : lectura del volumen NTFS en bruto (salta bloqueos exclusivos como el de los archivos del
                   Registro o pagefile.sys, salta a un rootkit que esconda o filtre el archivo y llega a
                   archivos borrados cuyo registro MFT aun no se ha reutilizado; Administrador).
      4. SOMBRA  : versiones guardadas en las copias sombra existentes (no se crean copias nuevas).
      5. PAPELERA: el archivo esta en la Papelera de reciclaje con su ruta original.
    Si la lectura API funciona y hay Administrador, se compara su SHA-256 con la lectura MFT en bruto: si no
    coinciden, algo esta falseando lo que se lee (rootkit) o el archivo cambio durante la copia, y se
    conservan las dos copias.
    Nunca modifica el archivo de origen. Las copias de ejecutables y scripts se guardan con la extension
    .bhbloqueado para que no se abran por error. Cada recuperacion deja recuperacion.json (metodos, hashes,
    marcas de tiempo de la API y de la MFT, flujos alternativos y avisos) y un testigo .sha256.txt.
    IMPORTANTE: para archivos borrados, guarde la copia en OTRO disco (memoria USB): escribir en el mismo
    volumen puede sobrescribir justo los datos que se quieren recuperar.
#>

$Script:BHRecoveryCounter = 0
$Script:BHRecoveryNeutralizeExtensions = @('.exe', '.dll', '.sys', '.scr', '.com', '.pif', '.cpl', '.ocx', '.msi', '.msp', '.bat', '.cmd', '.ps1', '.psm1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.lnk', '.jar', '.reg', '.scf', '.inf', '.sct', '.py', '.pyw', '.xll', '.appref-ms', '.settingcontent-ms', '.url', '.iso', '.img', '.vhd', '.vhdx', '.docm', '.xlsm', '.pptm')

function Get-BHRecoverySafeName {
    param([string]$Name)
    $clean = [regex]::Replace($Name, '[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF<>:"/\\|?*]', '_').Trim(' ', '.')
    if ([string]::IsNullOrWhiteSpace($clean)) { $clean = 'sin_nombre' }
    if ($clean -match '(?i)^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$') { $clean = '_' + $clean }
    if ($clean.Length -gt 80) { $clean = $clean.Substring(0, 80) }
    return $clean
}

function Get-BHRecoveryOutputName {
    # Neutraliza ejecutables y scripts para que la copia no se abra por error
    param([string]$SafeName)
    $ext = ''
    $m = [regex]::Match($SafeName, '\.[^.]+$')
    if ($m.Success) { $ext = $m.Value.ToLowerInvariant() }
    if ($Script:BHRecoveryNeutralizeExtensions -contains $ext) { return ($SafeName + '.bhbloqueado') }
    return $SafeName
}

function Copy-BHStreamToFile {
    # Copia un flujo de lectura a un archivo nuevo calculando el SHA-256 de los bytes leidos
    param([System.IO.Stream]$InStream, [string]$OutPath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $out = [System.IO.File]::Open($OutPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    $total = 0L
    try {
        $buf = New-Object byte[] (1MB)
        while ($true) {
            $n = $InStream.Read($buf, 0, $buf.Length)
            if ($n -le 0) { break }
            $null = $sha.TransformBlock($buf, 0, $n, $null, 0)
            $out.Write($buf, 0, $n)
            $total += $n
        }
        $null = $sha.TransformFinalBlock((New-Object byte[] 0), 0, 0)
        return [PSCustomObject]@{ Sha256 = ([System.BitConverter]::ToString($sha.Hash)).Replace('-', ''); Bytes = $total }
    }
    finally {
        $out.Dispose()
        $sha.Dispose()
    }
}

function Test-BHRecoveryWrittenHash {
    # Segunda lectura del archivo escrito: lo que hay en el destino debe ser lo que se leyo
    param([string]$Path, [string]$ExpectedSha256)
    $h = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
    return ($h -eq $ExpectedSha256)
}

function Get-BHVolumeRootForPath {
    param([string]$Path)
    if ($Path -match '^([A-Za-z]):\\') { return ($Matches[1].ToUpperInvariant() + ':\') }
    return ''
}

function Test-BHSameVolume {
    param([string]$A, [string]$B)
    $ra = Get-BHVolumeRootForPath -Path $A
    $rb = Get-BHVolumeRootForPath -Path ([System.IO.Path]::GetFullPath($B))
    return ($ra -ne '' -and $ra -eq $rb)
}

function Get-BHShadowCopiesForDrive {
    # Copias sombra existentes del volumen (solo se leen; no se crea ninguna)
    param([string]$DriveRoot)
    $out = @()
    try {
        $letter = $DriveRoot.Substring(0, 2)
        $vol = @(Get-CimInstance -ClassName Win32_Volume -Filter ("DriveLetter = '{0}'" -f $letter) -ErrorAction Stop | Select-Object -First 1)
        if ($vol.Count -eq 0) { return @() }
        $volId = [string]$vol[0].DeviceID
        foreach ($sc in @(Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction Stop)) {
            if ([string]$sc.VolumeName -ieq $volId) {
                $out += [PSCustomObject]@{ Device = [string]$sc.DeviceObject; CreatedUtc = $(if ($sc.InstallDate) { $sc.InstallDate.ToUniversalTime() } else { [datetime]::MinValue }); Id = [string]$sc.ID }
            }
        }
    }
    catch {
        $null = Write-BHError -Code 'BH-2103' -AutoResolveCode -Context ("Copias sombra de {0}" -f $DriveRoot) -ErrorObject $_ -SilentConsole -AuditModule 'recovery' -TargetArtifact $DriveRoot
    }
    return @($out | Sort-Object CreatedUtc -Descending)
}

function Find-BHRecycleBinCopy {
    # Busca en la Papelera ($I describe la ruta original, $R tiene los datos)
    param([string]$OriginalPath)
    $root = Get-BHVolumeRootForPath -Path $OriginalPath
    if (-not $root) { return $null }
    $bin = Join-Path -Path $root -ChildPath '$Recycle.Bin'
    if (-not (Test-Path -LiteralPath $bin)) { return $null }
    foreach ($iFile in @(Get-ChildItem -LiteralPath $bin -Recurse -Force -File -Filter '$I*' -ErrorAction SilentlyContinue)) {
        try {
            $b = [System.IO.File]::ReadAllBytes($iFile.FullName)
            if ($b.Length -lt 28) { continue }
            $ver = [BitConverter]::ToInt64($b, 0)
            $orig = ''
            if ($ver -eq 2) {
                $len = [BitConverter]::ToInt32($b, 24)
                if (28 + $len * 2 -le $b.Length) { $orig = [System.Text.Encoding]::Unicode.GetString($b, 28, [Math]::Max(0, $len * 2)).TrimEnd([char]0) }
            }
            elseif ($ver -eq 1 -and $b.Length -ge 24 + 520) {
                $orig = [System.Text.Encoding]::Unicode.GetString($b, 24, 520).TrimEnd([char]0)
                $cut = $orig.IndexOf([char]0); if ($cut -ge 0) { $orig = $orig.Substring(0, $cut) }
            }
            if ($orig -ieq $OriginalPath) {
                $rPath = Join-Path -Path $iFile.DirectoryName -ChildPath ('$R' + $iFile.Name.Substring(2))
                $deletedUtc = ''
                try { $deletedUtc = [DateTime]::FromFileTimeUtc([BitConverter]::ToInt64($b, 16)).ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { $deletedUtc = '' }
                if (Test-Path -LiteralPath $rPath) { return [PSCustomObject]@{ DataPath = $rPath; InfoPath = $iFile.FullName; DeletedUtc = $deletedUtc } }
            }
        }
        catch { Write-Verbose ("Papelera: {0}" -f $_.Exception.Message) }
    }
    return $null
}

function Invoke-BHFileRecovery {
    <#
    .SYNOPSIS
        Recupera un archivo, un flujo alternativo (archivo:flujo) o, con -Recurse, todos los archivos de una carpeta.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $false)]
        [string]$DestinationRoot = '',

        [Parameter(Mandatory = $false)]
        [switch]$Recurse,

        [Parameter(Mandatory = $false)]
        [switch]$IncludeShadowCopies,

        [Parameter(Mandatory = $false)]
        [switch]$NoRawVerify,

        [Parameter(Mandatory = $false)]
        [switch]$AllowSameVolumeForDeleted
    )

    if ($null -eq $Script:BHSession) { Invoke-BHThrowError -Code 'BH-1201' -Context 'Invoke-BHFileRecovery' }
    if ([string]::IsNullOrWhiteSpace($DestinationRoot)) { $DestinationRoot = Join-Path -Path $Script:BHSession.SessionRoot -ChildPath 'recovered' }
    $src = $Path.Trim().Trim('"').Trim("'")
    if ([string]::IsNullOrWhiteSpace($src) -or -not ($src -match '^[A-Za-z]:\\' -or $src -match '^\\\\')) {
        $null = Write-BHError -Code 'BH-2101' -Context ("Ruta '{0}'" -f $Path) -AuditOption '17' -AuditModule 'recovery' -AuditFunction 'Invoke-BHFileRecovery' -AuditAction 'Validar ruta' -AuditStatus 'Skipped' -TargetArtifact $Path
        return $null
    }
    if ($Script:BHSession.UseSyntheticData) {
        Write-Host '[i] Modo sintetico: la recuperacion lee el disco real, asi que no se ejecuta.' -ForegroundColor Yellow
        return $null
    }
    $native = Import-BHNative

    # Carpeta: se recupera cada archivo que contenga
    $isDir = $false
    if ($native) { $isDir = (([BunnyHunter.Native.PathTools]::Exists($src)) -and (Test-Path -LiteralPath $src -PathType Container -ErrorAction SilentlyContinue)) }
    else { $isDir = Test-Path -LiteralPath $src -PathType Container -ErrorAction SilentlyContinue }
    if ($isDir) {
        if (-not $Recurse) {
            $null = Write-BHError -Code 'BH-2110' -Context ("'{0}' es una carpeta: use -Recurse o confirmelo en el menu" -f $src) -AuditOption '17' -AuditModule 'recovery' -TargetArtifact $src
            return $null
        }
        $files = @()
        if ($native) {
            $walk = [BunnyHunter.Native.DirectoryWalker]::Walk($src, 64, 200000, 600000, $false, 0, 0)
            $files = @($walk.Entries | Where-Object { -not $_.IsDirectory } | ForEach-Object { [string]$_.FullPath })
            foreach ($wf in $walk.Failures) { $null = Write-BHError -Code 'BH-2003' -Context ("Subcarpeta no legible al recuperar: {0}" -f $wf.Path) -SilentConsole -AuditModule 'recovery' -TargetArtifact $wf.Path -RecordIncompleteCoverage }
        }
        else {
            $files = @(Get-ChildItem -LiteralPath $src -Recurse -Force -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        }
        $results = @()
        foreach ($f in $files) {
            $results += @(Invoke-BHFileRecovery -Path $f -DestinationRoot $DestinationRoot -IncludeShadowCopies:$IncludeShadowCopies -NoRawVerify:$NoRawVerify -AllowSameVolumeForDeleted:$AllowSameVolumeForDeleted)
        }
        return $results
    }

    # Flujo alternativo: C:\ruta\archivo.txt:flujo
    $basePath = $src
    $streamName = ''
    $am = [regex]::Match($src, '^([A-Za-z]:\\.*?[^\\]):([^\\:]+)(:\$DATA)?$')
    if ($am.Success) { $basePath = $am.Groups[1].Value; $streamName = $am.Groups[2].Value }

    $Script:BHRecoveryCounter++
    $leaf = ($basePath -split '\\')[-1]
    $safe = Get-BHRecoverySafeName -Name ($(if ($streamName) { $leaf + '_ADS_' + $streamName } else { $leaf }))
    $itemDir = Join-Path -Path $DestinationRoot -ChildPath ("{0:D3}_{1}" -f $Script:BHRecoveryCounter, $safe)
    $null = New-Item -Path $itemDir -ItemType Directory -Force
    $outName = Get-BHRecoveryOutputName -SafeName $safe
    $attempts = New-Object System.Collections.Generic.List[object]
    $notes = New-Object System.Collections.Generic.List[string]
    $copies = New-Object System.Collections.Generic.List[object]
    $meta = [ordered]@{
        OriginalPath     = $src
        PrintablePath    = $(if (Get-Command -Name 'ConvertTo-BHPrintablePath' -ErrorAction SilentlyContinue) { ConvertTo-BHPrintablePath $src } else { $src })
        RecoveredAtUtc   = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        SessionId        = $Script:BHSession.SessionId
        CaseId           = $Script:BHSession.CaseId
        Analyst          = $Script:BHSession.TechnicianName
        IsAdmin          = [bool]$Script:BHSession.IsAdmin
        ApiTimestamps    = $null
        MftRecordNumber  = $null
        MftTimestamps    = $null
        AlternateStreams = @()
    }
    Write-Host ("[i] Recuperando: {0}" -f $meta.PrintablePath) -ForegroundColor Cyan
    Write-BHAuditEntry -OptionSelected '17' -Module 'recovery' -Function 'Invoke-BHFileRecovery' -ActionRequested ("Recuperar '{0}'" -f $meta.PrintablePath) -Status 'Started' -TargetArtifact $src

    # Espacio libre en el destino
    $expectedSize = -1L
    try { if (-not $streamName) { $expectedSize = (Get-Item -LiteralPath $basePath -Force -ErrorAction Stop).Length } } catch { $expectedSize = -1L }
    try {
        $destRoot = [System.IO.Path]::GetPathRoot([System.IO.Path]::GetFullPath($itemDir))
        $free = (New-Object System.IO.DriveInfo($destRoot)).AvailableFreeSpace
        if ($expectedSize -gt 0 -and $free -lt ($expectedSize * 2 + 10MB)) {
            $null = Write-BHError -Code 'BH-2108' -Context ("{0} necesita {1:N0} bytes; libres en {2}: {3:N0}" -f $meta.PrintablePath, ($expectedSize * 2), $destRoot, $free) -AuditOption '17' -AuditModule 'recovery' -TargetArtifact $itemDir
            return [PSCustomObject]@{ OriginalPath = $src; Status = 'Fallido'; PrimaryMethod = ''; Sha256 = ''; Bytes = 0; OutputFolder = $itemDir; Notes = 'Espacio insuficiente en el destino' }
        }
    }
    catch { $notes.Add(("No se pudo comprobar el espacio libre: {0}" -f $_.Exception.Message)) }

    try {
        $api = Get-Item -LiteralPath $basePath -Force -ErrorAction Stop
        $meta.ApiTimestamps = [ordered]@{ CreationUtc = $api.CreationTimeUtc.ToString('o'); LastWriteUtc = $api.LastWriteTimeUtc.ToString('o'); LastAccessUtc = $api.LastAccessTimeUtc.ToString('o'); Attributes = [string]$api.Attributes; Length = $(if ($api -is [System.IO.FileInfo]) { $api.Length } else { $null }) }
    }
    catch { $notes.Add(("La API de Windows no devuelve datos del archivo: {0}" -f $_.Exception.Message)) }

    $readPath = if ($streamName) { $basePath + ':' + $streamName } else { $basePath }
    $primary = $null

    # 1 y 2. Lectura por la API (normal y con privilegio de copia de seguridad)
    foreach ($method in @('API', 'BACKUP')) {
        if ($null -ne $primary) { break }
        if ($method -eq 'BACKUP') {
            if (-not $Script:BHSession.IsAdmin -or -not $native) { continue }
            if (-not [BunnyHunter.Native.PathTools]::EnableBackupPrivilege()) { $attempts.Add([PSCustomObject]@{ Method = 'BACKUP'; Success = $false; Error = 'No se pudo activar SeBackupPrivilege' }); continue }
        }
        $tmp = Join-Path -Path $itemDir -ChildPath ($outName + '.' + $method.ToLowerInvariant() + '.tmp')
        $in = $null
        try {
            if ($native) { $in = [BunnyHunter.Native.PathTools]::OpenRead($readPath, ($method -eq 'BACKUP')) }
            elseif ($method -eq 'API') { $in = [System.IO.File]::Open($readPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)) }
            else { continue }
            $r = Copy-BHStreamToFile -InStream $in -OutPath $tmp
            $in.Dispose(); $in = $null
            $attempts.Add([PSCustomObject]@{ Method = $method; Success = $true; Error = ''; Sha256 = $r.Sha256; Bytes = $r.Bytes })
            $primary = [PSCustomObject]@{ Method = $method; Temp = $tmp; Sha256 = $r.Sha256; Bytes = $r.Bytes }
        }
        catch {
            if ($null -ne $in) { $in.Dispose() }
            if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
            $attempts.Add([PSCustomObject]@{ Method = $method; Success = $false; Error = $_.Exception.Message })
            $null = Write-BHError -Code 'BH-2103' -Context ("{0} ({1})" -f $meta.PrintablePath, $method) -ErrorObject $_ -SilentConsole -AuditOption '17' -AuditModule 'recovery' -TargetArtifact $src
        }
    }

    # 3. Lectura NTFS en bruto (principal si la API fallo; verificacion si funciono)
    $rawPossible = ($native -and $Script:BHSession.IsAdmin -and $basePath -match '^[A-Za-z]:\\')
    if (-not $rawPossible -and $null -eq $primary) {
        $null = Write-BHError -Code 'BH-2104' -Context $(if (-not $Script:BHSession.IsAdmin) { 'Sin Administrador' } elseif (-not $native) { 'Componente nativo no disponible' } else { 'Ruta de red o sin letra de unidad' }) -SilentConsole -AuditOption '17' -AuditModule 'recovery' -TargetArtifact $src
    }
    $rawVerify = ($rawPossible -and -not $NoRawVerify -and ($expectedSize -lt 0 -or $expectedSize -le 4GB))
    if ($rawPossible -and -not $NoRawVerify -and -not $rawVerify -and $null -ne $primary) {
        $notes.Add('Archivo de mas de 4 GB: no se ha comparado con la lectura MFT en bruto para no duplicar el tiempo de copia.')
    }
    if ($rawPossible -and ($null -eq $primary -or $rawVerify)) {
        $reader = $null
        try {
            $reader = New-Object BunnyHunter.Native.NtfsReader($basePath[0])
            $serial = [uint32]0
            $rec = [BunnyHunter.Native.PathTools]::GetFileRecordNumber($basePath, [ref]$serial)
            $deleted = $false
            if ($rec -lt 0) {
                $rel = $basePath.Substring(3)
                $match = $reader.ResolvePath($rel, $true)
                if ($null -ne $match) {
                    $rec = [long]$match.RecordNumber
                    $deleted = -not $match.InUse
                    $notes.Add($(if ($deleted) { 'Encontrado en la MFT como BORRADO (registro libre).' } else { 'Windows no lo abre, pero la MFT lo tiene en uso: oculto o bloqueado.' }))
                }
            }
            if ($rec -ge 0) {
                $meta.MftRecordNumber = $rec
                if ($deleted -and (Test-BHSameVolume -A $basePath -B $itemDir) -and -not $AllowSameVolumeForDeleted) {
                    $null = Write-BHError -Code 'BH-2109' -Context ("{0}: el destino '{1}' esta en el mismo volumen" -f $meta.PrintablePath, $itemDir) -AuditOption '17' -AuditModule 'recovery' -TargetArtifact $itemDir
                    $attempts.Add([PSCustomObject]@{ Method = 'MFT'; Success = $false; Error = 'Archivo borrado y destino en el mismo volumen: no se escribe para no sobrescribir sus datos' })
                }
                else {
                    $nr = $reader.ReadRecord($rec)
                    $fnMain = @($nr.Names | Where-Object { $_.Namespace -ne 2 } | Select-Object -First 1)
                    $meta.MftTimestamps = [ordered]@{
                        InUse = $nr.InUse
                        SI_CreationUtc = $nr.SiCreatedUtc.ToString('o'); SI_ModifiedUtc = $nr.SiModifiedUtc.ToString('o'); SI_MftModifiedUtc = $nr.SiMftModifiedUtc.ToString('o'); SI_AccessedUtc = $nr.SiAccessedUtc.ToString('o')
                        FN_CreationUtc = $(if ($fnMain.Count -gt 0) { $fnMain[0].CreatedUtc.ToString('o') } else { '' }); FN_ModifiedUtc = $(if ($fnMain.Count -gt 0) { $fnMain[0].ModifiedUtc.ToString('o') } else { '' })
                        Names = @($nr.Names | ForEach-Object { [string]$_.Name } | Select-Object -Unique)
                    }
                    $meta.AlternateStreams = @($nr.Streams | Where-Object { $_.Name -ne '' } | ForEach-Object { [ordered]@{ Name = [string]$_.Name; Size = $_.DataSize } })
                    $rawTmp = Join-Path -Path $itemDir -ChildPath ($outName + '.mft.tmp')
                    $fs = [System.IO.File]::Open($rawTmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                    $cr = $null
                    try { $cr = $reader.CopyStream($rec, $streamName, $fs, $true) }
                    finally { $fs.Dispose() }
                    foreach ($n in $cr.Notes) { $notes.Add([string]$n) }
                    if ($cr.DeletedRecord) {
                        $notes.Add(("Archivo borrado: {0} de {1} clusteres ya estan asignados a otros datos; el contenido puede estar sobrescrito (NO VERIFICADO)." -f $cr.ReallocatedClusters, $cr.TotalClusters))
                        $null = Write-BHError -Code 'BH-2106' -Context ("{0}: copia de un archivo borrado" -f $meta.PrintablePath) -SilentConsole -AuditOption '17' -AuditModule 'recovery' -TargetArtifact $src
                    }
                    if ($cr.Encrypted -or (@($cr.Notes) -match 'WOF').Count -gt 0) {
                        $null = Write-BHError -Code 'BH-2106' -Context ("{0}: {1}" -f $meta.PrintablePath, (@($cr.Notes) -join ' ')) -SilentConsole -AuditOption '17' -AuditModule 'recovery' -TargetArtifact $src
                    }
                    $attempts.Add([PSCustomObject]@{ Method = 'MFT'; Success = $true; Error = ''; Sha256 = $cr.Sha256; Bytes = $cr.BytesWritten; Deleted = $cr.DeletedRecord; Compressed = $cr.Compressed; Encrypted = $cr.Encrypted })
                    if ($null -eq $primary) {
                        $primary = [PSCustomObject]@{ Method = $(if ($cr.DeletedRecord) { 'MFT_BORRADO' } else { 'MFT' }); Temp = $rawTmp; Sha256 = $cr.Sha256; Bytes = $cr.BytesWritten }
                    }
                    elseif ($cr.Sha256 -eq $primary.Sha256) {
                        Remove-Item -LiteralPath $rawTmp -Force -ErrorAction SilentlyContinue
                        $notes.Add('La lectura MFT en bruto coincide con la lectura por la API (mismo SHA-256).')
                    }
                    else {
                        $alt = Join-Path -Path $itemDir -ChildPath ($outName + '.lectura_mft')
                        Move-Item -LiteralPath $rawTmp -Destination $alt -Force
                        $copies.Add([PSCustomObject]@{ Kind = 'MFT (difiere de la API)'; Path = $alt; Sha256 = $cr.Sha256; Bytes = $cr.BytesWritten })
                        $notes.Add('ALERTA: la lectura por la API y la lectura MFT en bruto NO coinciden. O el archivo cambio durante la copia (esta en uso) o algo falsea lo que se lee (rootkit). Se conservan las dos copias (NO VERIFICADO).')
                        $null = Write-BHError -Code 'BH-2106' -Context ("{0}: la API y la MFT devuelven contenidos distintos" -f $meta.PrintablePath) -AuditOption '17' -AuditModule 'recovery' -TargetArtifact $src
                    }
                }
            }
            elseif ($null -eq $primary) {
                $attempts.Add([PSCustomObject]@{ Method = 'MFT'; Success = $false; Error = 'No hay ningun registro MFT con esa ruta (ni en uso ni borrado)' })
            }
        }
        catch {
            $attempts.Add([PSCustomObject]@{ Method = 'MFT'; Success = $false; Error = $_.Exception.Message })
            $null = Write-BHError -Code 'BH-2105' -AutoResolveCode -Context $meta.PrintablePath -ErrorObject $_ -SilentConsole -AuditOption '17' -AuditModule 'recovery' -TargetArtifact $src
        }
        finally {
            if ($null -ne $reader) { $reader.Dispose() }
        }
    }

    # 4. Copias sombra (todas las versiones distintas si se piden; si no, solo cuando nada mas funciono)
    $root = Get-BHVolumeRootForPath -Path $basePath
    if ($root -and ($IncludeShadowCopies -or $null -eq $primary) -and $Script:BHSession.IsAdmin) {
        $seenHashes = @{}
        if ($null -ne $primary) { $seenHashes[$primary.Sha256] = $true }
        foreach ($sc in @(Get-BHShadowCopiesForDrive -DriveRoot $root)) {
            $scPath = $sc.Device.TrimEnd('\') + '\' + $readPath.Substring(3)
            $stamp = $sc.CreatedUtc.ToString('yyyyMMdd_HHmmss')
            $tmp = Join-Path -Path $itemDir -ChildPath ($outName + '.sombra_' + $stamp)
            $in = $null
            try {
                if ($native) { $in = [BunnyHunter.Native.PathTools]::OpenRead($scPath, $true) }
                else { $in = [System.IO.File]::OpenRead($scPath) }
                $r = Copy-BHStreamToFile -InStream $in -OutPath $tmp
                $in.Dispose(); $in = $null
                $attempts.Add([PSCustomObject]@{ Method = ('SOMBRA ' + $stamp); Success = $true; Error = ''; Sha256 = $r.Sha256; Bytes = $r.Bytes })
                if ($seenHashes.ContainsKey($r.Sha256)) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue; continue }
                $seenHashes[$r.Sha256] = $true
                if ($null -eq $primary) { $primary = [PSCustomObject]@{ Method = ('SOMBRA ' + $stamp); Temp = $tmp; Sha256 = $r.Sha256; Bytes = $r.Bytes } }
                else { $copies.Add([PSCustomObject]@{ Kind = ('Version de la copia sombra del ' + $stamp + ' UTC'); Path = $tmp; Sha256 = $r.Sha256; Bytes = $r.Bytes }) }
            }
            catch {
                if ($null -ne $in) { $in.Dispose() }
                if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
                Write-Verbose ("Copia sombra {0}: {1}" -f $stamp, $_.Exception.Message)
            }
        }
    }

    # 5. Papelera de reciclaje
    if ($null -eq $primary -and -not $streamName) {
        $rb = Find-BHRecycleBinCopy -OriginalPath $basePath
        if ($null -ne $rb) {
            $tmp = Join-Path -Path $itemDir -ChildPath ($outName + '.papelera.tmp')
            $in = $null
            try {
                $in = if ($native) { [BunnyHunter.Native.PathTools]::OpenRead($rb.DataPath, [bool]$Script:BHSession.IsAdmin) } else { [System.IO.File]::OpenRead($rb.DataPath) }
                $r = Copy-BHStreamToFile -InStream $in -OutPath $tmp
                $in.Dispose(); $in = $null
                $attempts.Add([PSCustomObject]@{ Method = 'PAPELERA'; Success = $true; Error = ''; Sha256 = $r.Sha256; Bytes = $r.Bytes })
                $primary = [PSCustomObject]@{ Method = 'PAPELERA'; Temp = $tmp; Sha256 = $r.Sha256; Bytes = $r.Bytes }
                $notes.Add(("Recuperado de la Papelera ({0}); se envio alli el {1}." -f $rb.DataPath, $rb.DeletedUtc))
            }
            catch {
                if ($null -ne $in) { $in.Dispose() }
                $attempts.Add([PSCustomObject]@{ Method = 'PAPELERA'; Success = $false; Error = $_.Exception.Message })
            }
        }
    }

    # Resultado
    $status = 'No encontrado'
    $finalPath = ''
    if ($null -ne $primary) {
        $finalPath = Join-Path -Path $itemDir -ChildPath $outName
        Move-Item -LiteralPath $primary.Temp -Destination $finalPath -Force
        if (-not (Test-BHRecoveryWrittenHash -Path $finalPath -ExpectedSha256 $primary.Sha256)) {
            $null = Write-BHError -Code 'BH-2107' -Context $finalPath -AuditOption '17' -AuditModule 'recovery' -TargetArtifact $finalPath
            Rename-Item -LiteralPath $finalPath -NewName ($outName + '.HASH_DISTINTO') -Force
            $finalPath = Join-Path -Path $itemDir -ChildPath ($outName + '.HASH_DISTINTO')
            $status = 'Fallido'
            $notes.Add('El archivo escrito no tiene el mismo SHA-256 que lo leido: la copia no es fiable.')
        }
        else {
            $unverified = @($notes | Where-Object { $_ -match 'NO VERIFICADO' }).Count -gt 0 -or $primary.Method -eq 'MFT_BORRADO'
            $status = if ($unverified) { 'Recuperado (NO VERIFICADO)' } else { 'Recuperado' }
        }
        $copies.Insert(0, [PSCustomObject]@{ Kind = ('Copia principal (' + $primary.Method + ')'); Path = $finalPath; Sha256 = $primary.Sha256; Bytes = $primary.Bytes })

        # Flujos alternativos del archivo (solo al recuperar el archivo completo)
        if (-not $streamName -and $native) {
            $adsList = @()
            try { $adsList = @([BunnyHunter.Native.Streams]::List($basePath)) } catch { $adsList = @() }
            foreach ($ads in $adsList) {
                $adsOut = Join-Path -Path $itemDir -ChildPath (Get-BHRecoverySafeName -Name ($outName + '.ads_' + $ads.Name))
                $in = $null
                try {
                    $in = [BunnyHunter.Native.PathTools]::OpenRead($basePath + ':' + $ads.Name, [bool]$Script:BHSession.IsAdmin)
                    $r = Copy-BHStreamToFile -InStream $in -OutPath $adsOut
                    $copies.Add([PSCustomObject]@{ Kind = ('Flujo alternativo ' + $ads.Name); Path = $adsOut; Sha256 = $r.Sha256; Bytes = $r.Bytes })
                }
                catch { $notes.Add(("No se pudo copiar el flujo '{0}': {1}" -f $ads.Name, $_.Exception.Message)) }
                finally { if ($null -ne $in) { $in.Dispose() } }
            }
            if ($meta.AlternateStreams.Count -eq 0) { $meta.AlternateStreams = @($adsList | ForEach-Object { [ordered]@{ Name = [string]$_.Name; Size = $_.Size } }) }
        }
    }
    else {
        $null = Write-BHError -Code 'BH-2102' -Context $meta.PrintablePath -AuditOption '17' -AuditModule 'recovery' -AuditFunction 'Invoke-BHFileRecovery' -AuditAction 'Recuperar archivo' -AuditStatus 'Failed' -TargetArtifact $src
    }

    # Metadatos, testigos de hash y solo lectura
    try {
        $meta['Status'] = $status
        $meta['PrimaryMethod'] = $(if ($null -ne $primary) { $primary.Method } else { '' })
        $meta['Attempts'] = @($attempts)
        $meta['Copies'] = @($copies | ForEach-Object { [ordered]@{ Kind = $_.Kind; File = (Split-Path -Leaf $_.Path); Sha256 = $_.Sha256; Bytes = $_.Bytes } })
        $meta['Notes'] = @($notes)
        $jsonPath = Join-Path -Path $itemDir -ChildPath 'recuperacion.json'
        [System.IO.File]::WriteAllText($jsonPath, ($meta | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
        if ($copies.Count -gt 0) {
            $hashLines = @($copies | ForEach-Object { '{0}  {1}' -f $_.Sha256, (Split-Path -Leaf $_.Path) })
            [System.IO.File]::WriteAllText((Join-Path -Path $itemDir -ChildPath 'recuperacion.sha256.txt'), (($hashLines -join "`r`n") + "`r`n"), [System.Text.Encoding]::ASCII)
        }
        foreach ($f in @(Get-ChildItem -LiteralPath $itemDir -File -Force)) { $f.IsReadOnly = $true }
    }
    catch {
        $null = Write-BHError -Code 'BH-2111' -AutoResolveCode -Context $itemDir -ErrorObject $_ -AuditOption '17' -AuditModule 'recovery' -TargetArtifact $itemDir
    }

    $result = [PSCustomObject]@{
        OriginalPath  = $meta.PrintablePath
        Status        = $status
        PrimaryMethod = $meta['PrimaryMethod']
        Sha256        = $(if ($null -ne $primary) { $primary.Sha256 } else { '' })
        Bytes         = $(if ($null -ne $primary) { $primary.Bytes } else { 0 })
        Copies        = $copies.Count
        OutputFolder  = $itemDir
        Notes         = ($notes -join ' | ')
    }
    if ($null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('RecoveredFiles').Count -gt 0) {
        $Script:BHSession.RecoveredFiles = @($Script:BHSession.RecoveredFiles) + @($result)
    }
    $color = if ($status -eq 'Recuperado') { 'Green' } elseif ($status -like 'Recuperado*') { 'Yellow' } else { 'Red' }
    Write-Host ("[{0}] {1} -> {2} (metodo: {3}, SHA-256: {4})" -f $status, $meta.PrintablePath, $itemDir, $result.PrimaryMethod, $result.Sha256) -ForegroundColor $color
    foreach ($n in $notes) { Write-Host ("      {0}" -f $n) -ForegroundColor DarkYellow }
    Write-BHAuditEntry -OptionSelected '17' -Module 'recovery' -Function 'Invoke-BHFileRecovery' -ActionRequested ("Recuperar '{0}'" -f $meta.PrintablePath) -Status $(if ($status -like 'Recuperado*') { 'Completed' } else { 'Failed' }) -Result ("Estado={0} | Metodo={1} | SHA256={2} | Bytes={3}" -f $status, $result.PrimaryMethod, $result.Sha256, $result.Bytes) -TargetArtifact $itemDir
    return $result
}

function Export-BHRecoverySummary {
    [CmdletBinding()]
    param()
    $rows = @($Script:BHSession.RecoveredFiles)
    if ($rows.Count -gt 0) {
        $null = Export-BHTxtAndCsv -Data $rows -BaseName '22_RecoveredFiles' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'recovery'
    }
}

function Invoke-BHFileRecoveryMenu {
    # Opcion [17] del menu
    [CmdletBinding()]
    param()

    Write-BHSectionHeader -Title 'OPCION [17] - RECUPERAR ARCHIVOS POR RUTA' -Subtitle 'Copia verificada de cualquier archivo, aunque este bloqueado, oculto o borrado. El origen no se modifica.'
    Write-Host 'Metodos, por orden: API, privilegio de copia de seguridad, MFT en bruto (borrados incluidos), copias sombra y Papelera.' -ForegroundColor Gray
    if (-not $Script:BHSession.IsAdmin) {
        Write-Host '[!] Sin Administrador solo funciona la copia por la API: no se pueden leer archivos bloqueados, ajenos, ocultos ni borrados.' -ForegroundColor Yellow
    }
    $defaultDest = Join-Path -Path $Script:BHSession.SessionRoot -ChildPath 'recovered'
    Write-Host ("Destino por defecto: {0}" -f $defaultDest) -ForegroundColor Cyan
    Write-Host '[!] Para archivos BORRADOS elija otro disco (memoria USB): escribir en el mismo disco puede machacar lo que quiere recuperar.' -ForegroundColor Yellow
    $dest = (Read-Host 'Carpeta destino (Enter = la de la sesion)').Trim().Trim('"')
    if ([string]::IsNullOrWhiteSpace($dest)) { $dest = $defaultDest }
    try { $null = New-Item -Path $dest -ItemType Directory -Force -ErrorAction Stop }
    catch {
        $null = Write-BHError -Code 'BH-1204' -AutoResolveCode -Context $dest -ErrorObject $_ -AuditOption '17' -AuditModule 'recovery' -TargetArtifact $dest
        return
    }
    $shadows = ((Read-Host 'Sacar tambien las versiones antiguas de las copias sombra? (S/N, Enter = N)').Trim() -match '^(?i)s')
    while ($true) {
        $p = (Read-Host 'Ruta del archivo, carpeta o archivo:flujo (Enter para terminar)').Trim().Trim('"')
        if ([string]::IsNullOrWhiteSpace($p)) { break }
        $recurse = $false
        if (Test-Path -LiteralPath $p -PathType Container -ErrorAction SilentlyContinue) {
            $count = @(Get-ChildItem -LiteralPath $p -Recurse -Force -File -ErrorAction SilentlyContinue).Count
            $ans = Read-Host ("'{0}' es una carpeta con unos {1} archivos. Escriba SI para recuperarlos todos" -f $p, $count)
            if ($ans.Trim() -cne 'SI') { Write-Host '[i] Carpeta omitida.' -ForegroundColor Gray; continue }
            $recurse = $true
        }
        $null = Invoke-BHFileRecovery -Path $p -DestinationRoot $dest -Recurse:$recurse -IncludeShadowCopies:$shadows
    }
    Export-BHRecoverySummary
    Write-Host ("[+] Copias y recuperacion.json en: {0}" -f $dest) -ForegroundColor Green
}
