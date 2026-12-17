#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Motor de desofuscacion estatica de BunnyHunter (DFIR Toolkit).
.DESCRIPTION
    Resuelve scripts CMD/BAT, PowerShell, VBScript/JScript (incluido .vbe/.jse) y sus cargas anidadas SIN EJECUTAR NADA:
    - CMD: interprete estatico linea a linea (variables basura, %VAR:~n,m%, !VAR!, call set, set /a, for, goto).
    - PowerShell: evaluacion de constantes sobre el arbol sintactico (solo operadores y metodos de una lista cerrada).
    - VBScript/JScript: evaluador de expresiones constantes.
    - Cargas: Base64, hexadecimal, listas de numeros, GZip/Deflate, XOR y AES con clave incluida en el propio script.
    Principio rector: lo que no se pueda resolver se declara en UnresolvedIndicators (NO VERIFICADO);
    el motor nunca presenta como limpio un script que no ha podido abrir del todo.
#>

$Script:BHDeobfMaxLayers        = 5
$Script:BHDeobfMaxLayerCount    = 40
$Script:BHDeobfMaxTextLength    = 6291456
$Script:BHDeobfMaxDecodedBytes  = 16777216
$Script:BHDeobfBudgetSeconds    = 25
$Script:BHScriptExtensions      = @('.cmd', '.bat', '.ps1', '.psm1', '.vbs', '.vbe', '.js', '.jse', '.hta', '.wsf', '.wsc', '.sct')

# Valores de referencia de variables de entorno de Windows. Solo se usan para resolver subcadenas (%COMSPEC:~n,m%)
$Script:BHDeobfEnvValues = @{
    'COMSPEC'           = 'C:\Windows\system32\cmd.exe'
    'WINDIR'            = 'C:\Windows'
    'SYSTEMROOT'        = 'C:\Windows'
    'SYSTEMDRIVE'       = 'C:'
    'HOMEDRIVE'         = 'C:'
    'PUBLIC'            = 'C:\Users\Public'
    'PROGRAMDATA'       = 'C:\ProgramData'
    'ALLUSERSPROFILE'   = 'C:\ProgramData'
    'PROGRAMFILES'      = 'C:\Program Files'
    'PROGRAMW6432'      = 'C:\Program Files'
    'COMMONPROGRAMFILES'= 'C:\Program Files\Common Files'
    'OS'                = 'Windows_NT'
    'PATHEXT'           = '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC'
    'PSMODULEPATH'      = 'C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules'
}

# Variables de entorno legitimas: nunca se tratan como variables basura
$Script:BHDeobfKnownEnv = @('PROCESSOR_ARCHITECTURE','PROCESSOR_ARCHITEW6432','PROCESSOR_IDENTIFIER','PROCESSOR_LEVEL','PROCESSOR_REVISION','NUMBER_OF_PROCESSORS',
    'COMMONPROGRAMFILES','COMMONPROGRAMFILES(X86)','COMMONPROGRAMW6432','PROGRAMFILES','PROGRAMFILES(X86)','PROGRAMW6432','LOCALAPPDATA','USERPROFILE','PROGRAMDATA','SYSTEMROOT','SYSTEMDRIVE',
    'COMPUTERNAME','USERDOMAIN','USERDOMAIN_ROAMINGPROFILE','USERDNSDOMAIN','USERNAME','HOMEPATH','HOMEDRIVE','HOMESHARE','ALLUSERSPROFILE','PSMODULEPATH','DRIVERDATA','ONEDRIVE',
    'PATH','PATHEXT','APPDATA','COMSPEC','WINDIR','PUBLIC','LOGONSERVER','SESSIONNAME','ERRORLEVEL','RANDOM','CMDCMDLINE','CMDEXTVERSION','CD','DATE','TIME','TEMP','TMP','OS','PROMPT','HIGHESTNUMANODENUMBER')

# Patrones y tablas de desofuscacion almacenados fuera del codigo (config\DeobfuscationPatterns.psd1)
$Script:BHDeobfuscationPatterns = $null
$Script:BHDeobfuscationPatternsLoadFailed = $false

function Get-BHDeobfuscationPatterns {
    if ($null -ne $Script:BHDeobfuscationPatterns) { return $Script:BHDeobfuscationPatterns }
    $empty = @{
        SensitiveKeywords            = @()
        DefenderTamperRegexes        = @()
        DefenderTamperSummaryPattern = ''
        CmdlineLolbinPattern         = ''
        XorReadablePattern           = ''
        PeHeaderMarkersPattern       = ''
        EncodedCommandPattern        = ''
        PsInvokeAliasPattern         = ''
        PsNestedPattern              = ''
        WshNestedPattern             = ''
        ScriptEncoderPattern         = ''
        ScriptEncoderTables          = @()
    }
    $patPath = Join-Path -Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) -ChildPath 'config\DeobfuscationPatterns.psd1'
    try {
        if (-not (Test-Path -LiteralPath $patPath -PathType Leaf)) {
            throw ("Archivo no encontrado: {0}" -f $patPath)
        }
        $data = Import-PowerShellDataFile -LiteralPath $patPath -ErrorAction Stop
        if ($null -eq $data) {
            throw ("Archivo vacio o invalido: {0}" -f $patPath)
        }
        $loaded = @{}
        foreach ($k in $empty.Keys) {
            if (-not $data.ContainsKey($k)) {
                throw ("Clave {0} ausente en {1}" -f $k, $patPath)
            }
            if ($k -in @('SensitiveKeywords', 'DefenderTamperRegexes', 'ScriptEncoderTables')) {
                $loaded[$k] = @($data[$k] | ForEach-Object { [string]$_ })
            }
            else {
                $loaded[$k] = [string]$data[$k]
            }
        }
        $Script:BHDeobfuscationPatterns = $loaded
        $Script:BHDeobfuscationPatternsLoadFailed = $false
        return $Script:BHDeobfuscationPatterns
    }
    catch {
        if (-not $Script:BHDeobfuscationPatternsLoadFailed) {
            $Script:BHDeobfuscationPatternsLoadFailed = $true
            if (Get-Command -Name 'Write-BHError' -ErrorAction SilentlyContinue) {
                $null = Write-BHError -Code 'BH-1115' -Context $patPath -ErrorObject $_ -AuditModule 'deobfuscation' -AuditFunction 'Get-BHDeobfuscationPatterns' -AuditAction 'Cargar config\DeobfuscationPatterns.psd1' -AuditStatus 'Failed' -TargetArtifact $patPath -RecordIncompleteCoverage
            }
        }
        return $empty
    }
}

function New-BHDeobfuscationContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [int]$BudgetSeconds = 0
    )

    $budget = if ($BudgetSeconds -gt 0) { $BudgetSeconds } else { $Script:BHDeobfBudgetSeconds }
    return @{
        Clock       = [System.Diagnostics.Stopwatch]::StartNew()
        Budget      = $budget
        Techniques  = New-Object System.Collections.Generic.List[string]
        Codes       = @{}
        Score       = 0
        Unresolved  = New-Object System.Collections.Generic.List[string]
        EmbeddedPe  = New-Object System.Collections.Generic.List[PSObject]
        Payloads    = New-Object System.Collections.Generic.List[PSObject]
        SeenBlobs   = @{}
        RawBlobs    = New-Object System.Collections.Generic.List[object]
        BruteLeft   = 12
    }
}

function Add-BHDeobfuscationTechnique {
    param($Ctx, [string]$Code, [string]$Text, [int]$Points)
    if ($Ctx.Codes.ContainsKey($Code)) { return }
    $Ctx.Codes[$Code] = $true
    $Ctx.Techniques.Add($Text)
    $Ctx.Score += $Points
}

function Add-BHDeobfuscationUnresolved {
    param($Ctx, [string]$Text)
    if (-not $Ctx.Unresolved.Contains($Text)) { $Ctx.Unresolved.Add($Text) }
}

function Test-BHDeobfuscationBudget {
    param($Ctx)
    if ($Ctx.Clock.Elapsed.TotalSeconds -le $Ctx.Budget) { return $true }
    Add-BHDeobfuscationUnresolved $Ctx ("Tiempo maximo de analisis agotado ({0} s): parte del script no se ha resuelto" -f $Ctx.Budget)
    return $false
}

function Test-BHReadableText {
    param([string]$Text, [double]$MinRatio = 0.80)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $false }
    $sample = if ($Text.Length -gt 20000) { $Text.Substring(0, 20000) } else { $Text }
    # Datos cifrados interpretados como texto tienen caracteres de control o muy poco ASCII: no son texto
    $control = [regex]::Matches($sample, '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F\uFFFD]').Count
    if ($control -gt ($sample.Length * 0.01)) { return $false }
    $ascii = [regex]::Matches($sample, '[\t\r\n\x20-\x7E]').Count
    return (([double]$ascii / [double]$sample.Length) -ge $MinRatio)
}

function ConvertFrom-BHBytesToText {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return '' }
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) { return [System.Text.Encoding]::Unicode.GetString($Bytes, 2, $Bytes.Length - 2) }
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) { return [System.Text.Encoding]::UTF8.GetString($Bytes, 3, $Bytes.Length - 3) }
    # Muchos ceros en posiciones impares: UTF-16LE (estandar de -EncodedCommand)
    $n = [Math]::Min($Bytes.Length, 400)
    $oddZero = 0
    for ($i = 1; $i -lt $n; $i += 2) { if ($Bytes[$i] -eq 0) { $oddZero++ } }
    if ($n -ge 4 -and $oddZero -ge ($n / 4)) { return [System.Text.Encoding]::Unicode.GetString($Bytes) }
    try {
        return (New-Object System.Text.UTF8Encoding($false, $true)).GetString($Bytes)
    }
    catch {
        return [System.Text.Encoding]::GetEncoding(28591).GetString($Bytes)
    }
}

function Get-BHScriptTextFromFile {
    <#
    .SYNOPSIS
        Lee un script en solo lectura detectando su codificacion real. Neutraliza el truco de anteponer una marca
        UTF-16 a un .bat en ASCII (el editor muestra caracteres chinos, pero CMD lo ejecuta igual).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $false)]
        [int]$MaxBytes = 6291456
    )

    $result = [PSCustomObject]@{ Text = ''; FakeBom = $false; Truncated = $false; TotalBytes = 0L }
    if ($MaxBytes -le 2) { $MaxBytes = 6291456 }
    $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
        $result.TotalBytes = [long]$fs.Length
        if ($fs.Length -le $MaxBytes) {
            $buf = New-Object byte[] ([int]$fs.Length)
            $off = 0
            while ($off -lt $buf.Length) { $r = $fs.Read($buf, $off, $buf.Length - $off); if ($r -le 0) { break }; $off += $r }
        }
        else {
            # Script rellenado con basura para superar limites: se leen el principio y el final
            $half = [int]($MaxBytes / 2)
            if (($half % 2) -ne 0) { $half-- }
            $head = New-Object byte[] $half
            $tail = New-Object byte[] $half
            $off = 0
            while ($off -lt $half) { $r = $fs.Read($head, $off, $half - $off); if ($r -le 0) { break }; $off += $r }
            $start = $fs.Length - $half
            if (($start % 2) -ne 0) { $start++ }
            $null = $fs.Seek($start, [System.IO.SeekOrigin]::Begin)
            $off = 0
            while ($off -lt $half) { $r = $fs.Read($tail, $off, $half - $off); if ($r -le 0) { break }; $off += $r }
            $buf = New-Object byte[] ($half * 2)
            [System.Array]::Copy($head, 0, $buf, 0, $half)
            [System.Array]::Copy($tail, 0, $buf, $half, $half)
            $result.Truncated = $true
        }
    }
    catch {
        $errCode = if (Get-Command -Name 'Resolve-BHExceptionCode' -ErrorAction SilentlyContinue) { Resolve-BHExceptionCode -ErrorObject $_ -DefaultCode 'BH-1605' } else { 'BH-1605' }
        Invoke-BHThrowError -Code $errCode -Context $FilePath -ErrorObject $_ -AuditModule 'deobfuscation' -AuditFunction 'Get-BHScriptTextFromFile' -AuditAction ("Leer script '{0}'" -f $FilePath) -TargetArtifact $FilePath
    }
    finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }

    if ($buf.Length -ge 8 -and (($buf[0] -eq 0xFF -and $buf[1] -eq 0xFE) -or ($buf[0] -eq 0xFE -and $buf[1] -eq 0xFF))) {
        $zeros = 0
        $n = [Math]::Min($buf.Length, 2000)
        for ($i = 2; $i -lt $n; $i++) { if ($buf[$i] -eq 0) { $zeros++ } }
        if ($zeros -lt ($n * 0.05)) {
            $ascii = [System.Text.Encoding]::GetEncoding(28591).GetString($buf, 2, $buf.Length - 2)
            if (Test-BHReadableText -Text $ascii) {
                $result.FakeBom = $true
                $result.Text = $ascii
                return $result
            }
        }
        if ($buf[0] -eq 0xFE) {
            $result.Text = [System.Text.Encoding]::BigEndianUnicode.GetString($buf, 2, $buf.Length - 2)
            return $result
        }
    }
    $result.Text = ConvertFrom-BHBytesToText -Bytes $buf
    return $result
}

function ConvertFrom-BHEncodedScript {
    # Decodifica bloques #@~^......== ... ^#~@ de Script Encoder (.vbe/.jse)
    param([string]$Text, $Ctx)
    if ($Text.IndexOf('#@~^') -lt 0) { return $Text }
    $pat = Get-BHDeobfuscationPatterns
    $encTbls = @($pat.ScriptEncoderTables)
    $encPat = [string]$pat.ScriptEncoderPattern
    if ($encTbls.Count -lt 3 -or [string]::IsNullOrEmpty($encPat)) {
        Add-BHDeobfuscationUnresolved $Ctx 'Catalogo de tablas de Script Encoder (.vbe/.jse) no disponible'
        return $Text
    }
    $maps = @()
    foreach ($t in $encTbls) {
        $m = @{}
        for ($i = 0; $i -lt $t.Length; $i += 4) {
            $m[[Convert]::ToInt32($t.Substring($i + 2, 2), 16)] = [char][Convert]::ToInt32($t.Substring($i, 2), 16)
        }
        $maps += $m
    }
    $out = New-Object System.Text.StringBuilder
    $pos = 0
    foreach ($b in [regex]::Matches($Text, '(?s)#@~\^.{6}==(.*?).{6}==\^#~@')) {
        $null = $out.Append($Text.Substring($pos, $b.Index - $pos))
        $body = $b.Groups[1].Value
        $idx = 0
        for ($i = 0; $i -lt $body.Length; $i++) {
            $c = $body[$i]
            if ($c -eq '@' -and ($i + 1) -lt $body.Length) {
                $rep = switch -CaseSensitive ([string]$body[$i + 1]) { '&' { "`n" } '#' { "`r" } '*' { '>' } '!' { '<' } '$' { '@' } default { $null } }
                if ($null -ne $rep) { $null = $out.Append($rep); $i++; $idx++; continue }
            }
            $code = [int]$c
            $tbl = $maps[[int][string]$encPat[$idx % 64]]
            if ($code -lt 128 -and $tbl.ContainsKey($code)) { $null = $out.Append($tbl[$code]) } else { $null = $out.Append($c) }
            if ($code -lt 128) { $idx++ }
        }
        $pos = $b.Index + $b.Length
    }
    if ($pos -eq 0) {
        Add-BHDeobfuscationUnresolved $Ctx 'Script codificado con Script Encoder danado o incompleto'
        return $Text
    }
    $null = $out.Append($Text.Substring($pos))
    Add-BHDeobfuscationTechnique $Ctx 'VBE' 'Script codificado con Microsoft Script Encoder (.vbe/.jse) decodificado' 35
    return $out.ToString()
}

# ---------------------------------------------------------------------------------------------------------------------
# Datos codificados (Base64, hex, listas numericas, compresion, XOR, AES)
# ---------------------------------------------------------------------------------------------------------------------

function Expand-BHCompressedBytes {
    param([byte[]]$Bytes, [string]$Kind, $Ctx = $null)
    $msIn = $null; $dec = $null; $msOut = $null
    try {
        $offset = if ($Kind -eq 'Zlib') { 2 } else { 0 }
        if ($null -eq $Bytes -or $Bytes.Length -le $offset) { return $null }
        $msIn = New-Object System.IO.MemoryStream($Bytes, $offset, ($Bytes.Length - $offset))
        $dec = if ($Kind -eq 'GZip') { New-Object System.IO.Compression.GZipStream($msIn, [System.IO.Compression.CompressionMode]::Decompress) } else { New-Object System.IO.Compression.DeflateStream($msIn, [System.IO.Compression.CompressionMode]::Decompress) }
        $msOut = New-Object System.IO.MemoryStream
        $chunk = New-Object byte[] 65536
        $hitLimit = $false
        while (($r = $dec.Read($chunk, 0, $chunk.Length)) -gt 0) {
            $msOut.Write($chunk, 0, $r)
            # Limite contra bombas de descompresion
            if ($msOut.Length -gt $Script:BHDeobfMaxDecodedBytes) { $hitLimit = $true; break }
        }
        if ($hitLimit -and $null -ne $Ctx) {
            Add-BHDeobfuscationUnresolved $Ctx ("[BH-1606] Carga comprimida {0} supera el limite de 16 MB descomprimidos (posible bomba de descompresion)" -f $Kind)
        }
        if ($msOut.Length -eq 0) { return $null }
        return , $msOut.ToArray()
    }
    catch { return $null }
    finally {
        if ($null -ne $dec) { $dec.Dispose() }
        if ($null -ne $msIn) { $msIn.Dispose() }
        if ($null -ne $msOut) { $msOut.Dispose() }
    }
}

function ConvertFrom-BHPayloadBytes {
    <#
    .SYNOPSIS
        Interpreta bytes decodificados. Devuelve texto si lo son; si contienen un PE registra solo su SHA-256 y tamano
        (el binario nunca se escribe en disco). Devuelve $null si no se reconocen.
    #>
    param([byte[]]$Bytes, $Ctx, [string]$Origin, [int]$Depth = 0, [switch]$Quiet)

    if ($null -eq $Bytes -or $Bytes.Length -lt 4 -or $Depth -gt 4) { return $null }
    if ($Bytes[0] -eq 0x4D -and $Bytes[1] -eq 0x5A -and $Bytes.Length -ge 64) {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $hex = ([System.BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '') } finally { $sha.Dispose() }
        if (@($Ctx.EmbeddedPe | Where-Object { $_.Sha256 -eq $hex }).Count -eq 0) {
            $Ctx.EmbeddedPe.Add([PSCustomObject]@{ Origin = $Origin; SizeBytes = $Bytes.Length; Sha256 = $hex })
        }
        Add-BHDeobfuscationTechnique $Ctx 'EMBEDDED_PE' ("Ejecutable PE oculto dentro del script ({0}, {1} bytes, SHA-256 {2})" -f $Origin, $Bytes.Length, $hex) 45
        return ("[EJECUTABLE PE INCRUSTADO: {0} bytes, SHA-256 {1}]" -f $Bytes.Length, $hex)
    }
    if ($Bytes[0] -eq 0x1F -and $Bytes[1] -eq 0x8B) {
        $u = Expand-BHCompressedBytes -Bytes $Bytes -Kind 'GZip' -Ctx $Ctx
        if ($null -ne $u) {
            Add-BHDeobfuscationTechnique $Ctx 'COMPRESSED' 'Carga comprimida (GZip/Deflate) descomprimida en memoria' 20
            return (ConvertFrom-BHPayloadBytes -Bytes $u -Ctx $Ctx -Origin ($Origin + '+GZip') -Depth ($Depth + 1))
        }
    }
    $txt = ConvertFrom-BHBytesToText -Bytes $Bytes
    $plainCandidate = ''
    if (Test-BHReadableText -Text $txt) {
        $plainCandidate = $txt.Replace([string][char]0, '')
        # Un XOR puede producir caracteres legibles sin sentido: si no hay ninguna palabra reconocible se prueba antes a descifrar
        if ($plainCandidate -imatch '\b(the|echo|set|function|var|let|const|https?|powershell|write|invoke|new|start|return|if|for|dim|cmd|and|que|del|reg|copy|user|windows)\b|[=;]\s|\w \w+ \w') { return $plainCandidate }
    }

    foreach ($kind in @('Deflate', 'Zlib')) {
        if ($kind -eq 'Zlib' -and $Bytes[0] -ne 0x78) { continue }
        if ($Bytes.Length -lt 16) { continue }
        $u = Expand-BHCompressedBytes -Bytes $Bytes -Kind $kind -Ctx $Ctx
        if ($null -ne $u -and $u.Length -ge 8) {
            $isPe = ($u[0] -eq 0x4D -and $u[1] -eq 0x5A)
            if ($isPe -or (Test-BHReadableText -Text (ConvertFrom-BHBytesToText -Bytes $u))) {
                Add-BHDeobfuscationTechnique $Ctx 'COMPRESSED' 'Carga comprimida (GZip/Deflate) descomprimida en memoria' 20
                return (ConvertFrom-BHPayloadBytes -Bytes $u -Ctx $Ctx -Origin ($Origin + '+' + $kind) -Depth ($Depth + 1))
            }
        }
    }

    # Formatos binarios conocidos y habitualmente legitimos en scripts: iconos, imagenes, ZIP, certificados
    $magic = ('{0:X2}{1:X2}{2:X2}{3:X2}' -f $Bytes[0], $Bytes[1], $Bytes[2], $Bytes[3])
    if ($magic -match '^(89504E47|FFD8FF|47494638|00000100|504B0304|3082|424D|25504446)') { return $null }

    # XOR o desplazamiento de un solo byte. Solo se acepta con prueba fuerte (todo legible y con palabra clave, o cabecera PE)
    if ($Depth -le 1 -and $Bytes.Length -ge 24 -and $Ctx.BruteLeft -gt 0 -and (Test-BHDeobfuscationBudget $Ctx)) {
        $Ctx.BruteLeft--
        $headLen = [Math]::Min($Bytes.Length, 320)
        $candidates = New-Object System.Collections.Generic.List[object]
        foreach ($mode in @('XOR', 'SUMA')) {
            for ($k = 1; $k -le 255; $k++) {
                $first = if ($mode -eq 'XOR') { $Bytes[0] -bxor $k } else { ($Bytes[0] + $k) -band 255 }
                $second = if ($mode -eq 'XOR') { $Bytes[1] -bxor $k } else { ($Bytes[1] + $k) -band 255 }
                if ($first -eq 0x4D -and $second -eq 0x5A -and $Bytes.Length -ge 256) { $candidates.Add(@($mode, $k, $true)); continue }
                $okAll = $true
                for ($i = 0; $i -lt $headLen; $i++) {
                    $v = if ($mode -eq 'XOR') { $Bytes[$i] -bxor $k } else { ($Bytes[$i] + $k) -band 255 }
                    if (-not (($v -ge 32 -and $v -le 126) -or $v -eq 9 -or $v -eq 10 -or $v -eq 13)) { $okAll = $false; break }
                }
                if ($okAll) { $candidates.Add(@($mode, $k, $false)) }
            }
        }
        $pat = Get-BHDeobfuscationPatterns
        $peRx = [string]$pat.PeHeaderMarkersPattern
        $xorRx = [string]$pat.XorReadablePattern
        foreach ($cand in $candidates) {
            $len = if ($cand[2]) { [Math]::Min($Bytes.Length, 1024) } else { $Bytes.Length }
            if ($len -gt 1048576) { $len = 1048576 }
            $dec = New-Object byte[] $len
            for ($i = 0; $i -lt $len; $i++) { $dec[$i] = if ($cand[0] -eq 'XOR') { $Bytes[$i] -bxor $cand[1] } else { ($Bytes[$i] + $cand[1]) -band 255 } }
            $decText = [System.Text.Encoding]::GetEncoding(28591).GetString($dec)
            if ($cand[2]) {
                if (-not [string]::IsNullOrEmpty($peRx) -and $decText -match $peRx) {
                    Add-BHDeobfuscationTechnique $Ctx 'EMBEDDED_PE_XOR' ("Ejecutable PE oculto con {0} 0x{1:X2} ({2}, {3} bytes)" -f $cand[0], $cand[1], $Origin, $Bytes.Length) 45
                    return ("[EJECUTABLE PE INCRUSTADO CON {0} 0x{1:X2}: {2} bytes]" -f $cand[0], $cand[1], $Bytes.Length)
                }
            }
            elseif (-not [string]::IsNullOrEmpty($xorRx) -and $decText -imatch $xorRx) {
                Add-BHDeobfuscationTechnique $Ctx 'XOR_BRUTE' ("Cadena cifrada con {0} de un byte (clave 0x{1:X2}) recuperada" -f $cand[0], $cand[1]) 35
                return $decText
            }
        }
    }
    if ($plainCandidate -ne '') { return $plainCandidate }
    $copy = New-Object PSObject -Property @{ Bytes = $Bytes; Origin = $Origin }
    if ($Ctx.RawBlobs.Count -lt 60) { $Ctx.RawBlobs.Add($copy) }
    if (-not $Quiet -and $Bytes.Length -ge 150) {
        Add-BHDeobfuscationUnresolved $Ctx ("Bloque codificado o cifrado sin descifrar ({0}, {1} bytes)" -f $Origin, $Bytes.Length)
    }
    return $null
}

function ConvertFrom-BHBase64Safe {
    param([string]$Text)
    $clean = $Text -replace '[\s"''`]', ''
    $clean = $clean.TrimEnd('=')
    if ($clean.Length -lt 8 -or $clean -match '[^A-Za-z0-9+/]') { return $null }
    if (($clean.Length % 4) -eq 1) { $clean = $clean.Substring(0, $clean.Length - 1) }
    $clean = $clean.PadRight($clean.Length + ((4 - ($clean.Length % 4)) % 4), '=')
    try { return , [System.Convert]::FromBase64String($clean) } catch { return $null }
}

function Get-BHEncodedPayloads {
    # Localiza y decodifica datos codificados en un texto ya resuelto. Devuelve una lista de textos.
    param([string]$Text, $Ctx)

    $found = New-Object System.Collections.Generic.List[string]
    $handled = @{}
    $tryBytes = {
        param($Bytes, [string]$Origin, [string]$Key, [bool]$Explicit)
        if ($null -eq $Bytes) { return }
        if ($Ctx.SeenBlobs.ContainsKey($Key)) { return }
        $Ctx.SeenBlobs[$Key] = $true
        $t = ConvertFrom-BHPayloadBytes -Bytes $Bytes -Ctx $Ctx -Origin $Origin
        if (-not [string]::IsNullOrWhiteSpace($t)) {
            $found.Add($t)
            return
        }
    }

    # 1. -EncodedCommand (todas sus abreviaturas y guiones tipograficos) y carga Base64
    $encPattern = [string](Get-BHDeobfuscationPatterns).EncodedCommandPattern
    if (-not [string]::IsNullOrEmpty($encPattern)) {
        foreach ($m in [regex]::Matches($Text, $encPattern)) {
            $b64 = $m.Groups[1].Value
            $handled[$b64] = $true
            $bytes = ConvertFrom-BHBase64Safe -Text $b64
            $before = $found.Count
            & $tryBytes $bytes 'Base64' $b64 $true
            if ($found.Count -gt $before) {
                Add-BHDeobfuscationTechnique $Ctx 'BASE64' 'Payload PowerShell/Script codificado en Base64 (-EncodedCommand / FromBase64String)' 35
            }
        }
    }

    # 2. Bloques para 'certutil -decode' y Base64 repartido en lineas 'echo ... >> archivo'
    foreach ($m in [regex]::Matches($Text, '(?s)-----BEGIN [A-Z0-9 ]+-----(.{20,}?)-----END')) {
        $body = [regex]::Replace($m.Groups[1].Value, '(?im)^\s*@?echo[\s.:(]*|>>?\s*\S+\s*$|[^A-Za-z0-9+/=\r\n]', '')
        $before = $found.Count
        & $tryBytes (ConvertFrom-BHBase64Safe -Text $body) 'Bloque certutil' $body $false
        if ($found.Count -gt $before) { Add-BHDeobfuscationTechnique $Ctx 'CERTUTIL' 'Carga incrustada como falso certificado (certutil -decode)' 35 }
    }
    $echoParts = @([regex]::Matches($Text, '(?im)^\s*[@(]*echo[\s.:(]+"?([A-Za-z0-9+/=]{30,})"?\s*\)?\s*(?:>>?.*)?$') | ForEach-Object { $_.Groups[1].Value })
    if ($echoParts.Count -ge 2) {
        $joined = $echoParts -join ''
        $before = $found.Count
        & $tryBytes (ConvertFrom-BHBase64Safe -Text $joined) 'Base64 en lineas echo' $joined $false
        if ($found.Count -gt $before) {
            foreach ($p in $echoParts) { $handled[$p] = $true }
            Add-BHDeobfuscationTechnique $Ctx 'ECHO_B64' ("Carga Base64 repartida en {0} lineas echo" -f $echoParts.Count) 35
        }
    }

    # 3. Cualquier otro bloque Base64 largo (tambien invertido)
    $count = 0
    foreach ($m in [regex]::Matches($Text, '(?<![A-Za-z0-9+/])(={0,2}[A-Za-z0-9+/]{40,}={0,2})')) {
        if ($count -ge 40 -or -not (Test-BHDeobfuscationBudget $Ctx)) {
            if ($count -ge 40) { Add-BHDeobfuscationUnresolved $Ctx 'Mas de 40 bloques codificados: el resto no se ha decodificado' }
            break
        }
        $b64 = $m.Groups[1].Value
        if ($handled.ContainsKey($b64) -or $b64 -match '^[0-9A-Fa-f]+$' -or $b64 -notmatch '[0-9A-Z]' -or $b64 -match '^[a-zA-Z]+/[a-zA-Z/]+$') { continue }
        $count++
        $origin = 'Base64'
        if ($b64[0] -eq '=') {
            $arr = $b64.ToCharArray(); [System.Array]::Reverse($arr); $b64 = -join $arr
            $origin = 'Base64 invertido'
        }
        $before = $found.Count
        & $tryBytes (ConvertFrom-BHBase64Safe -Text $b64) $origin $b64 $false
        if ($found.Count -gt $before) { Add-BHDeobfuscationTechnique $Ctx 'BASE64' ("Cadena oculta en {0}" -f $origin) 30 }
        elseif ($origin -eq 'Base64' -and $b64.Length -ge 60) {
            # Segundo intento: cadena escrita al reves sin relleno visible
            $arr = $b64.TrimEnd('=').ToCharArray(); [System.Array]::Reverse($arr)
            $revBytes = ConvertFrom-BHBase64Safe -Text (-join $arr)
            if ($null -ne $revBytes -and (Test-BHReadableText -Text (ConvertFrom-BHBytesToText -Bytes $revBytes))) {
                $found.Add((ConvertFrom-BHBytesToText -Bytes $revBytes))
                Add-BHDeobfuscationTechnique $Ctx 'BASE64' 'Cadena oculta en Base64 invertido' 30
            }
        }
    }

    # 4. Hexadecimal y listas de numeros
    foreach ($m in @([regex]::Matches($Text, '(?i)(?<![0-9A-Za-z])(?:(?:0x|\\x|&h)?[0-9A-F]{2}[\s,\-:;%]{0,3}){24,}(?![0-9A-Za-z])') | Select-Object -First 15)) {
        $hexText = [regex]::Replace($m.Value, '(?i)0x|\\x|&h|[^0-9A-F]', '')
        # Un hash suelto (MD5/SHA) no es una carga
        if (($hexText.Length % 2) -ne 0 -or $hexText.Length -in @(64, 96, 128) -or $hexText.Length -lt 48 -or $Ctx.SeenBlobs.ContainsKey($hexText)) { continue }
        $n = [Math]::Min([int]($hexText.Length / 2), 2097152)
        $hb = New-Object byte[] $n
        for ($i = 0; $i -lt $n; $i++) { $hb[$i] = [Convert]::ToByte($hexText.Substring($i * 2, 2), 16) }
        $before = $found.Count
        & $tryBytes $hb 'Hexadecimal' $hexText $false
        if ($found.Count -gt $before) { Add-BHDeobfuscationTechnique $Ctx 'HEX' 'Carga codificada en hexadecimal' 30 }
    }
    foreach ($m in @([regex]::Matches($Text, '(?<![\d.])(?:-?\d{1,5}\s{0,4}[,;|\-+!.~_]\s{0,4}){14,}\d{1,5}(?![\d.])') | Select-Object -First 15)) {
        $key = 'DEC:' + $m.Value
        if ($Ctx.SeenBlobs.ContainsKey($key)) { continue }
        $nums = @([regex]::Matches($m.Value, '\d+') | ForEach-Object { $tmpN = 0; if ([int]::TryParse($_.Value, [ref]$tmpN)) { $tmpN } })
        if ($nums.Count -lt 15) { continue }
        $min = ($nums | Measure-Object -Minimum).Minimum
        $max = ($nums | Measure-Object -Maximum).Maximum
        $off = if ($max -le 255) { 0 } elseif (($max - $min) -le 254) { $min - 1 } elseif (($max - $min) -eq 255) { $min } else { continue }
        $db = New-Object byte[] $nums.Count
        $validBytes = $true
        for ($i = 0; $i -lt $nums.Count; $i++) {
            $bv = $nums[$i] - $off
            if ($bv -lt 0 -or $bv -gt 255) { $validBytes = $false; break }
            $db[$i] = [byte]$bv
        }
        if (-not $validBytes) { continue }
        $before = $found.Count
        & $tryBytes $db 'Lista de numeros' $key $false
        if ($found.Count -gt $before) { Add-BHDeobfuscationTechnique $Ctx 'DECIMAL' 'Texto escondido como lista de codigos numericos' 30 }
    }
    return , $found
}

function Get-BHAesStaticPayloads {
    # Cargas AES cuya clave viaja en el propio script (habitual en crypters de .bat). Se prueban solo claves presentes en el texto.
    param([string]$AllText, $Ctx)
    $found = New-Object System.Collections.Generic.List[string]
    if ($Ctx.RawBlobs.Count -eq 0 -or $AllText -inotmatch 'Aes|Rijndael') { return , $found }
    $keys = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($m in [regex]::Matches($AllText, '[''"]([A-Za-z0-9+/]{16,44}={0,2})[''"]')) {
        $v = $m.Groups[1].Value
        if ($seen.ContainsKey($v)) { continue }
        $seen[$v] = $true
        $kb = ConvertFrom-BHBase64Safe -Text $v
        if ($null -ne $kb -and $kb.Length -in @(16, 24, 32)) { $keys.Add($kb) }
        if ($v.Length -in @(16, 24, 32)) { $keys.Add([System.Text.Encoding]::UTF8.GetBytes($v)) }
        if ($keys.Count -ge 12) { break }
    }
    foreach ($blob in @($Ctx.RawBlobs | Sort-Object { $_.Bytes.Length } -Descending | Select-Object -First 5)) {
        $data = [byte[]]$blob.Bytes
        if ($data.Length -lt 32 -or ($data.Length % 16) -ne 0) { continue }
        $done = $false
        foreach ($key in $keys) {
            $ivs = New-Object System.Collections.Generic.List[object]
            foreach ($k2 in $keys) { if ($k2.Length -eq 16) { $ivs.Add($k2) } }
            $ivs.Add((New-Object byte[] 16))
            $headIv = New-Object byte[] 16
            [System.Array]::Copy($data, $headIv, 16)
            foreach ($mode in @('CBC', 'CBC_HEADIV', 'ECB')) {
                $ivList = if ($mode -eq 'CBC') { $ivs } else { , $headIv }
                foreach ($iv in $ivList) {
                    if (-not (Test-BHDeobfuscationBudget $Ctx)) { return , $found }
                    $aes = $null
                    $tr = $null
                    try {
                        $aes = [System.Security.Cryptography.Aes]::Create()
                        $aes.Mode = if ($mode -eq 'ECB') { [System.Security.Cryptography.CipherMode]::ECB } else { [System.Security.Cryptography.CipherMode]::CBC }
                        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
                        $aes.Key = [byte[]]$key
                        $aes.IV = [byte[]]$iv
                        $start = if ($mode -eq 'CBC_HEADIV') { 16 } else { 0 }
                        $tr = $aes.CreateDecryptor()
                        $plain = $tr.TransformFinalBlock($data, $start, $data.Length - $start)
                        $t = ConvertFrom-BHPayloadBytes -Bytes $plain -Ctx $Ctx -Origin 'AES' -Depth 2 -Quiet
                        if (-not [string]::IsNullOrWhiteSpace($t)) {
                            $found.Add($t)
                            Add-BHDeobfuscationTechnique $Ctx 'AES' 'Carga cifrada con AES y clave incluida en el propio script, descifrada en memoria' 45
                            $label = ("Bloque codificado o cifrado sin descifrar ({0}, {1} bytes)" -f $blob.Origin, $data.Length)
                            $null = $Ctx.Unresolved.Remove($label)
                            $done = $true
                        }
                    }
                    catch { $null = $_ }
                    finally {
                        if ($null -ne $tr) { $tr.Dispose() }
                        if ($null -ne $aes) { $aes.Dispose() }
                    }
                    if ($done) { break }
                }
                if ($done) { break }
            }
            if ($done) { break }
        }
    }
    return , $found
}

# ---------------------------------------------------------------------------------------------------------------------
# Interprete estatico de CMD / BAT
# ---------------------------------------------------------------------------------------------------------------------

function Get-BHCmdModifiedValue {
    # Aplica %VAR:~n,m% (incluidos indices negativos) y %VAR:a=b%
    param([string]$Value, [string]$Modifier)
    if ([string]::IsNullOrEmpty($Modifier)) { return $Value }
    if ($Modifier -match '^~\s*([+-]?\d{1,6})?\s*(?:,\s*([+-]?\d{1,6})?)?\s*$') {
        $hasLen = $Matches.ContainsKey(2)
        $start = if ($Matches.ContainsKey(1)) { [int]$Matches[1] } else { 0 }
        $len = if ($hasLen) { [int]$Matches[2] } else { $Value.Length }
        if ($start -lt 0) { $start = [Math]::Max(0, $Value.Length + $start) }
        if ($start -ge $Value.Length) { return '' }
        $end = if ($len -lt 0) { $Value.Length + $len } else { [Math]::Min($Value.Length, $start + $len) }
        if ($end -le $start) { return '' }
        return $Value.Substring($start, $end - $start)
    }
    $eq = $Modifier.IndexOf('=', [Math]::Min(1, $Modifier.Length))
    if ($eq -gt 0) {
        $find = $Modifier.Substring(0, $eq)
        $repl = $Modifier.Substring($eq + 1)
        if ($find.StartsWith('*') -and $find.Length -gt 1) {
            $p = $Value.IndexOf($find.Substring(1), [System.StringComparison]::OrdinalIgnoreCase)
            if ($p -lt 0) { return $Value }
            return ($repl + $Value.Substring($p + $find.Length - 1))
        }
        return [regex]::Replace($Value, [regex]::Escape($find), $repl.Replace('$', '$$'), [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }
    return $Value
}

function Expand-BHCmdVariables {
    # Expansion estatica de %VAR% (Mark='%') o !VAR! (Mark='!') con el mismo orden que CMD
    param([string]$Line, $St, [string]$Mark)

    if ($Line.IndexOf($Mark) -lt 0) { return $Line }
    $pattern = if ($Mark -eq '%') {
        if ($St.IsFile) { '%%|%(?<arg>\*|~[a-zA-Z$:]*\d|\d)|%(?<n>[^%:\r\n]{1,160})(?::(?<m>[^%\r\n]{1,400}))?%' }
        else { '%(?<n>[^%:\r\n=\s()&|<>]{1,160})(?::(?<m>[^%\r\n]{1,400}))?%' }
    }
    else { '!(?<n>[^!:\r\n=]{1,160})(?::(?<m>[^!\r\n]{1,400}))?!' }

    $sb = New-Object System.Text.StringBuilder
    $pos = 0
    foreach ($m in [regex]::Matches($Line, $pattern)) {
        $null = $sb.Append($Line.Substring($pos, $m.Index - $pos))
        $pos = $m.Index + $m.Length
        if ($m.Value -eq '%%') { $null = $sb.Append('%'); continue }
        if ($m.Groups['arg'].Success) { $null = $sb.Append($m.Value); continue }
        $name = $m.Groups['n'].Value
        $up = $name.ToUpperInvariant()
        $mod = if ($m.Groups['m'].Success) { $m.Groups['m'].Value } else { '' }
        if ($St.Vars.ContainsKey($up)) {
            $null = $sb.Append((Get-BHCmdModifiedValue -Value ([string]$St.Vars[$up]) -Modifier $mod))
            $St.Resolved++
            if ($mod.StartsWith('~')) { $St.Substrings++ }
            continue
        }
        if ($mod -ne '' -and $Script:BHDeobfEnvValues.ContainsKey($up)) {
            $null = $sb.Append((Get-BHCmdModifiedValue -Value ([string]$Script:BHDeobfEnvValues[$up]) -Modifier $mod))
            $St.EnvSubstrings++
            continue
        }
        if ($Script:BHDeobfKnownEnv -contains $up) { $null = $sb.Append($m.Value); continue }
        if (-not $St.IsFile -and $Mark -eq '%') { $null = $sb.Append($m.Value); continue }
        # Variable no definida: CMD la expande a vacio. Se elimina si es basura declarada o esta pegada a letras
        $prev = if ($m.Index -gt 0) { [string]$Line[$m.Index - 1] } else { '' }
        $next = if ($pos -lt $Line.Length) { [string]$Line[$pos] } else { '' }
        $glued = (($prev -match '[A-Za-z]' -and $next -match '[A-Za-z%!^]') -or ($next -match '[A-Za-z]' -and $prev -match '[A-Za-z%!^]'))
        if ($St.Junk.ContainsKey($up) -or ($glued -and ($Mark -eq '%' -or $St.Delayed))) {
            $St.JunkRemoved++
            continue
        }
        if ($mod.StartsWith('~')) { $St.OpenSubstrings++ }
        $null = $sb.Append($m.Value)
    }
    $null = $sb.Append($Line.Substring($pos))
    return $sb.ToString()
}

function Get-BHCmdArithmetic {
    param([string]$Expression, $St)
    $last = $null
    foreach ($part in ($Expression -split ',')) {
        $p = $part.Trim().Trim('"')
        $target = ''; $op = ''
        if ($p -match '^\s*([A-Za-z_][\w$#@.]*)\s*(<<|>>|[-+*/%&|^])?=\s*(.+)$') {
            $target = $Matches[1].ToUpperInvariant(); $op = if ($Matches.ContainsKey(2)) { $Matches[2] } else { '' }; $p = $Matches[3]
        }
        $valid = $true
        $expr = [regex]::Replace($p, '[!%]?([A-Za-z_][\w$#@.]*)[!%]?', [System.Text.RegularExpressions.MatchEvaluator] {
            param($mm)
            if ($mm.Groups[1].Value -match '^x[0-9A-Fa-f]+$') { return $mm.Value }
            $u = $mm.Groups[1].Value.ToUpperInvariant()
            if ($St.Vars.ContainsKey($u)) { return ('(' + [string]$St.Vars[$u] + ')') }
            return '0'
        })
        if ($op -ne '') {
            $cur = if ($St.Vars.ContainsKey($target)) { [string]$St.Vars[$target] } else { '0' }
            $expr = "($cur)$op($expr)"
        }
        if ($expr -notmatch '^[\s0-9xXa-fA-F+\-*/%()<>&|^~!]+$' -or $expr.Length -gt 400) { $valid = $false }
        $num = $null
        if ($valid) {
            try {
                $ps = $expr.Replace('<<', ' -shl ').Replace('>>', ' -shr ').Replace('&', ' -band ').Replace('|', ' -bor ').Replace('^', ' -bxor ').Replace('~', ' -bnot ')
                # Octal de CMD (prefijo 0)
                $ps = [regex]::Replace($ps, '(?<![\w.])0([0-7]+)(?![\w.])', { param($mm) try { [string][Convert]::ToInt64($mm.Groups[1].Value, 8) } catch { $mm.Value } })
                $num = Get-BHPowerShellConstant -Expression $ps
            }
            catch {
                return $null
            }
        }
        if ($null -eq $num -or $num -is [string] -or $num -is [array] -or $num -is [bool]) { return $null }
        try {
            $dblNum = [double]$num
            if ([double]::IsNaN($dblNum) -or [double]::IsInfinity($dblNum)) { return $null }
            $last = [string][long][Math]::Truncate($dblNum)
        }
        catch {
            return $null
        }
        if ($target -ne '') { $St.Vars[$target] = $last }
    }
    return $last
}

function Split-BHCmdCommands {
    # Divide una linea en ordenes y separadores respetando comillas y escapes (^)
    param([string]$Line)
    $parts = New-Object System.Collections.Generic.List[object]
    $sb = New-Object System.Text.StringBuilder
    foreach ($m in [regex]::Matches($Line, '"[^"]*"?|\^[\s\S]?|&&|\|\||[&|()]|[^"^&|()]+')) {
        $v = $m.Value
        if ($v -in @('&', '&&', '|', '||', '(', ')')) {
            $parts.Add(@('C', $sb.ToString())); $null = $sb.Clear()
            $parts.Add(@('S', $v))
        }
        elseif ($v[0] -eq '^') {
            if ($v.Length -gt 1) {
                $null = $sb.Append($v[1])
            }
        }
        else { $null = $sb.Append($v) }
    }
    $parts.Add(@('C', $sb.ToString()))
    return , $parts
}

function Invoke-BHCmdStaticLine {
    # Procesa una linea logica: actualiza variables y devuelve el texto resuelto. Nunca ejecuta nada.
    param([string]$Line, $St, [int]$Depth = 0)

    if ($Depth -gt 6) { return $Line }
    $trim = $Line.TrimStart(' ', "`t", '@', ',', ';', '=')
    if ($trim -match '^(::|rem(\s|$))') { return $Line }

    # Linea sin expansiones, escapes ni ordenes que alteren el flujo: no hay nada que resolver
    if ($Line.IndexOfAny([char[]]@('%', '!', '^')) -lt 0 -and $Line -notmatch '(?:^|[\s&|(@,;=])(?:set|setlocal|goto|call|exit|for|if|else)\b') { return $Line }

    $expanded = Expand-BHCmdVariables -Line $Line -St $St -Mark '%'

    # Bucles FOR con lista constante, /L y /F sobre texto literal
    if ($expanded -match '^(?<pre>[\s@(]*)for\s+(?<sw>/[lLfF])?\s*(?<opt>"[^"]*")?\s*%(?<v>\S)\s+in\s*\((?<list>.*?)\)\s*do\s+(?<body>.+)$') {
        $sw = if ($Matches.ContainsKey('sw')) { $Matches['sw'].ToLowerInvariant() } else { '' }
        $opt = if ($Matches.ContainsKey('opt')) { $Matches['opt'] } else { '' }
        $v = $Matches['v']; $list = $Matches['list']; $body = $Matches['body']; $pre = $Matches['pre']
        $items = New-Object System.Collections.Generic.List[string]
        $known = $true
        $list = Expand-BHCmdVariables -Line $list -St $St -Mark '!'
        if ($sw -eq '/l') {
            $nums = @($list -split '[,\s;]+' | Where-Object { $_ -match '^-?\d+$' } | ForEach-Object { $tmpI = 0; if ([int]::TryParse($_, [ref]$tmpI)) { $tmpI } })
            if ($nums.Count -eq 3 -and $nums[1] -ne 0) {
                for ($i = $nums[0]; (($nums[1] -gt 0 -and $i -le $nums[2]) -or ($nums[1] -lt 0 -and $i -ge $nums[2])) -and $items.Count -lt 3000; $i += $nums[1]) { $items.Add([string]$i) }
            } else { $known = $false }
        }
        elseif ($sw -eq '/f') {
            $src = ''
            if ($list -match '^\s*''\s*(?:cmd(?:\.exe)?\s+/c\s+)?"?echo[\s.:](.*?)"?\s*''\s*$') { $src = $Matches[1] }
            elseif ($list -match '^\s*"(.*)"\s*$') { $src = $Matches[1] }
            else { $known = $false }
            if ($known) {
                $delims = if ($opt -match 'delims=([^"]*)') { ($Matches[1] -replace '\s+(tokens|eol|skip|usebackq)=?.*$', '') } else { " `t" }
                $tokMatch = if ($opt -match 'tokens=(\S+)') { $Matches[1].TrimEnd('"') } else { '1' }
                if ($tokMatch -eq '*' -or $delims -eq '') { $items.Add($src) }
                else {
                    $pieces = @($src.Split($delims.ToCharArray(), [System.StringSplitOptions]::RemoveEmptyEntries))
                    $firstTok = 0
                    if ([int]::TryParse(($tokMatch -split '[,\-*]')[0], [ref]$firstTok) -and $firstTok -ge 1 -and $firstTok -le $pieces.Count) { $items.Add($pieces[$firstTok - 1]) } else { $known = $false }
                }
            }
        }
        else {
            foreach ($mm in [regex]::Matches($list, '"[^"]*"|[^\s,;="]+')) { $items.Add($mm.Value); if ($items.Count -ge 3000) { break } }
            if (@($items | Where-Object { $_ -match '[*?]' }).Count -gt 0) { $known = $false }
        }
        if ($known -and $items.Count -gt 0) {
            $St.Loops++
            $outLines = New-Object System.Collections.Generic.List[string]
            $hadPct = $St.IsFile
            $St.IsFile = $false
            try {
                foreach ($it in $items) {
                    if (-not (Test-BHDeobfuscationBudget $St.Ctx)) { break }
                    $one = [regex]::Replace($body, ('%~?[fdpnxsatz]*' + [regex]::Escape($v)), $it.Replace('$', '$$'))
                    $res = (Invoke-BHCmdStaticLine -Line $one -St $St -Depth ($Depth + 1)).Trim()
                    if ($res -ne '' -and $res -notmatch '^[\s(@]*(call\s+)?set\s' -and $outLines.Count -lt 400 -and -not $outLines.Contains($res)) { $outLines.Add($res) }
                }
            }
            finally { $St.IsFile = $hadPct }
            if ($outLines.Count -eq 0) { return $expanded }
            return ($pre + ($outLines -join "`r`n"))
        }
    }

    $out = New-Object System.Text.StringBuilder
    $skipDepth = -1
    $depthNow = 0
    $lastIf = $null
    $pendingSkip = $false
    foreach ($part in (Split-BHCmdCommands -Line $expanded)) {
        if ($part[0] -eq 'S') {
            $null = $out.Append($part[1])
            if ($part[1] -eq '(') {
                $depthNow++
                if ($pendingSkip -and $skipDepth -lt 0) { $skipDepth = $depthNow }
                $pendingSkip = $false
            }
            elseif ($part[1] -eq ')') {
                if ($skipDepth -eq $depthNow) { $skipDepth = -1 }
                if ($depthNow -gt 0) { $depthNow-- }
            }
            continue
        }
        $cmd = [string]$part[1]
        if ($cmd.Trim() -eq '') { $null = $out.Append($cmd); continue }
        $cmd = Expand-BHCmdVariables -Line $cmd -St $St -Mark '!'
        $core = $cmd.TrimStart(' ', "`t", '@', ',', ';', '=')
        $lead = $cmd.Substring(0, $cmd.Length - $core.Length)
        $apply = ($skipDepth -lt 0)
        $jumpOk = $apply -and $depthNow -eq 0

        if ($core -match '^else\b\s*(.*)$') {
            $rest = $Matches[1]
            if ($null -ne $lastIf -and $lastIf -eq $true) { $apply = $false; if ($rest.Trim() -eq '') { $pendingSkip = $true } }
            if ($null -eq $lastIf) { $jumpOk = $false }
            $core = $rest; $lead = $lead + 'else '
        }
        $guard = 0
        while ($core -match '^if\s' -and $guard -lt 5) {
            $guard++
            $mIf = [regex]::Match($core, '(?i)^if\s+(?<i>/i\s+)?(?<not>not\s+)?(?:(?<def>defined)\s+(?<dv>\S+)|(?<ext>exist\s+(?:"[^"]*"|\S+)|errorlevel\s+\S+|cmdextversion\s+\S+)|(?<a>"[^"]*"|[^\s=]+)\s*(?<op>==|\sequ\s|\sneq\s|\slss\s|\sleq\s|\sgtr\s|\sgeq\s)\s*(?<b>"[^"]*"|\S+))\s*(?<rest>.*)$')
            if (-not $mIf.Success) { $jumpOk = $false; break }
            $val = $null
            if ($mIf.Groups['def'].Success) { $val = $St.Vars.ContainsKey($mIf.Groups['dv'].Value.ToUpperInvariant()) -or ($Script:BHDeobfKnownEnv -contains $mIf.Groups['dv'].Value.ToUpperInvariant()) }
            elseif ($mIf.Groups['a'].Success -and ($mIf.Groups['a'].Value + $mIf.Groups['b'].Value) -notmatch '[%!]') {
                $a = $mIf.Groups['a'].Value; $b = $mIf.Groups['b'].Value
                $cmpA = 0; $cmpB = 0
                $bothNum = ([int]::TryParse($a, [ref]$cmpA) -and [int]::TryParse($b, [ref]$cmpB))
                $val = switch ($mIf.Groups['op'].Value.Trim().ToLowerInvariant()) {
                    '=='  { if ($mIf.Groups['i'].Success) { $a -ieq $b } else { $a -ceq $b } }
                    'equ' { if ($bothNum) { $cmpA -eq $cmpB } else { $a -ceq $b } }
                    'neq' { if ($bothNum) { $cmpA -ne $cmpB } else { $a -cne $b } }
                    'lss' { if ($bothNum) { $cmpA -lt $cmpB } else { $null } }
                    'leq' { if ($bothNum) { $cmpA -le $cmpB } else { $null } }
                    'gtr' { if ($bothNum) { $cmpA -gt $cmpB } else { $null } }
                    'geq' { if ($bothNum) { $cmpA -ge $cmpB } else { $null } }
                }
            }
            if ($null -ne $val -and $mIf.Groups['not'].Success) { $val = -not $val }
            $lastIf = $val
            $rest = $mIf.Groups['rest'].Value
            $lead += $core.Substring(0, $core.Length - $rest.Length)
            $core = $rest
            if ($null -eq $val) { $jumpOk = $false }
            elseif (-not $val) { $apply = $false; if ($rest.Trim() -eq '') { $pendingSkip = $true } }
        }

        # 'call <orden>' provoca una segunda expansion de porcentajes (acotado para evitar bucles)
        $isCall = $false
        $callGuard = 0
        while ($core -match '^call\s+(?!:)(.+)$' -and $callGuard -lt 16) {
            $callGuard++
            $isCall = $true
            $inner = $Matches[1]
            $core = Expand-BHCmdVariables -Line $inner -St $St -Mark '%'
            if ($core.Length -gt 262144) { Add-BHDeobfuscationUnresolved $St.Ctx '[BH-1606] Expansion call CMD excede limite seguro'; break }
            if ($core -eq $inner -and $core -notmatch '^call\s') { break }
        }
        if ($isCall) { $St.CallExpansions++ }

        if ($core -match '^setlocal\b.*enabledelayedexpansion') { $St.Delayed = $true }
        elseif ($core -match '^setlocal\b.*disabledelayedexpansion') { $St.Delayed = $false }
        elseif ($core -match '^set\s*/a\s*(.+)$') {
            if ($apply) { $null = Get-BHCmdArithmetic -Expression $Matches[1] -St $St }
        }
        elseif ($core -match '^set\s*/p\s*"?([^=]+)=') {
            if ($apply) { $null = $St.Vars.Remove($Matches[1].Trim().ToUpperInvariant()) }
        }
        elseif ($core -match '^set[\s"]') {
            $def = $core.Substring(3).TrimStart(' ', "`t", ',', ';')
            if ($def.StartsWith('"')) {
                $q = $def.LastIndexOf('"')
                $def = if ($q -gt 0) { $def.Substring(1, $q - 1) } else { $def.Substring(1) }
            }
            $eq = $def.IndexOf('=', [Math]::Min(1, $def.Length))
            if ($eq -gt 0 -and $apply) {
                $vn = $def.Substring(0, $eq).ToUpperInvariant()
                $vv = $def.Substring($eq + 1)
                if ($vv -eq '') { $null = $St.Vars.Remove($vn) }
                elseif ($vv.Length -le 262144) { $St.Vars[$vn] = $vv; $St.SetCount++ }
                else { $null = $St.Vars.Remove($vn); Add-BHDeobfuscationUnresolved $St.Ctx 'Variable CMD que crece sin limite (posible bomba de expansion)' }
            }
        }
        elseif ($jumpOk -and $apply -and $core -match '^goto\s*:?\s*([^\s:&|]+)') { $St.Jump = @('goto', $Matches[1].ToUpperInvariant()) }
        elseif ($jumpOk -and $apply -and $core -match '^call\s+:([^\s:&|]+)') { $St.Jump = @('call', $Matches[1].ToUpperInvariant()) }
        elseif ($jumpOk -and $apply -and $core -match '^exit(\s|$)') { $St.Jump = @('exit', $(if ($core -match '/b') { 'B' } else { '' })) }
        $null = $out.Append($lead).Append($(if ($isCall) { 'call ' } else { '' })).Append($core)
    }
    return $out.ToString()
}

function Resolve-BHCmdLayer {
    param([string]$Text, $Ctx, [bool]$IsFile = $true, [hashtable]$InheritedVars = $null, [bool]$DelayedOn = $false)

    if ($Text -notmatch '[%!^"]') { return $Text }
    $st = @{
        Ctx = $Ctx; Vars = @{}; Junk = @{}; IsFile = $IsFile; Delayed = $false; Jump = $null
        Resolved = 0; Substrings = 0; EnvSubstrings = 0; OpenSubstrings = 0; JunkRemoved = 0; SetCount = 0; Loops = 0; CallExpansions = 0
    }
    if ($null -ne $InheritedVars) { foreach ($k in $InheritedVars.Keys) { $st.Vars[$k] = $InheritedVars[$k] } }
    if ($DelayedOn -or $Text -imatch 'enabledelayedexpansion|/v(:on)?[\s/"]') { $st.Delayed = $true }

    # Paso 0: variables basura no definidas que CMD expande a vacio
    $assigned = @{}
    foreach ($m in [regex]::Matches($Text, '[\s"]([^\s"=%!&|<>^]{1,64})=')) { $assigned[$m.Groups[1].Value.ToUpperInvariant()] = $true }
    if ($IsFile) {
        $junk = @([regex]::Matches($Text, '%([^%\s:=]{6,160})%') | Where-Object {
            $n = $_.Groups[1].Value.ToUpperInvariant()
            ($n -notin $Script:BHDeobfKnownEnv) -and (-not $assigned.ContainsKey($n)) -and ($n -notmatch '^[~*\d]')
        })
        if ($junk.Count -ge 5) {
            foreach ($j in $junk) { $st.Junk[$j.Groups[1].Value.ToUpperInvariant()] = $true }
            Add-BHDeobfuscationTechnique $Ctx 'JUNK_VARS' ("Insercion de variables basura no definidas que CMD expande a vacio ({0} ocurrencias)" -f $junk.Count) 35
        }
    }

    $carets = [regex]::Matches($Text, '\^[a-zA-Z0-9_\-.\\/:]').Count
    if ($carets -ge 2) { Add-BHDeobfuscationTechnique $Ctx 'CARET' ("Escape Caret Batch (^) detectado ({0} ocurrencias)" -f $carets) 30 }
    $quotes = [regex]::Matches($Text, '[a-zA-Z0-9]""[a-zA-Z0-9]|(?<=[\s&|(@]|^)[a-zA-Z]{1,6}"[a-zA-Z]{1,8}"[a-zA-Z]{1,8}').Count
    if ($quotes -ge 2) { Add-BHDeobfuscationTechnique $Ctx 'QUOTES' ("Fragmentacion por comillas dobles intercaladas ({0} ocurrencias)" -f $quotes) 25 }

    # Lineas logicas: union de continuaciones (^ al final) y de bloques entre parentesis
    $rawLines = ([regex]::Replace($Text, '\^\r?\n', '')) -split "`r?`n"
    $lines = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $rawLines.Count; $i++) {
        $ln = $rawLines[$i]
        if ($ln -match '(^|[\s)])(for|if|else)\b.*\(\s*$|^\s*\(\s*$') {
            $acc = New-Object System.Text.StringBuilder
            $null = $acc.Append($ln)
            $bal = 1
            $j = $i + 1
            while ($j -lt $rawLines.Count -and ($j - $i) -le 200 -and $bal -gt 0) {
                $stripped = [regex]::Replace($rawLines[$j], '"[^"]*"|\^.', '')
                foreach ($ch in [regex]::Matches($stripped, '[()]')) { if ($ch.Value -eq '(') { $bal++ } else { $bal-- } }
                $piece = $rawLines[$j].Trim()
                $null = $acc.Append($(if ($piece.StartsWith(')') -or $acc.ToString().EndsWith('(')) { '' } else { '&' })).Append($piece)
                $j++
            }
            if ($bal -le 0) { $lines.Add($acc.ToString()); $i = $j - 1; continue }
        }
        $lines.Add($ln)
    }

    $labels = @{}
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*:([^\s:&|][^\s:&|]*)') { $ln = $Matches[1].ToUpperInvariant(); if (-not $labels.ContainsKey($ln)) { $labels[$ln] = $i } }
    }

    $outList = New-Object System.Collections.Generic.List[string]
    $visited = New-Object bool[] $lines.Count
    $callStack = New-Object System.Collections.Generic.Stack[int]
    $jumps = 0
    $ip = 0
    $exhausted = $false
    while ($ip -lt $lines.Count) {
        if (-not (Test-BHDeobfuscationBudget $Ctx)) { $exhausted = $true; break }
        $visited[$ip] = $true
        $st.Jump = $null
        try {
            $outList.Add((Invoke-BHCmdStaticLine -Line $lines[$ip] -St $st))
        }
        catch {
            Add-BHDeobfuscationUnresolved $Ctx ("[BH-1607] Error al resolver linea CMD #{0}: {1}" -f ($ip + 1), $_.Exception.Message)
            $outList.Add($lines[$ip])
        }
        $next = $ip + 1
        if ($null -ne $st.Jump) {
            $kind = $st.Jump[0]; $lbl = $st.Jump[1]
            if ($lbl -eq 'EOF' -or $kind -eq 'exit') {
                if ($callStack.Count -gt 0) { $next = $callStack.Pop() } else { $next = $lines.Count }
            }
            elseif ($labels.ContainsKey($lbl)) {
                $target = [int]$labels[$lbl]
                if ($kind -eq 'call' -and $callStack.Count -lt 12 -and $jumps -lt 400) { $callStack.Push($next); $next = $target; $jumps++ }
                elseif ($kind -eq 'goto' -and -not $visited[$target]) { $next = $target; $jumps++ }
                elseif ($kind -eq 'goto') { if ($callStack.Count -gt 0) { $next = $callStack.Pop() } else { $next = $lines.Count } }
            }
        }
        if ($next -ge $lines.Count -and $callStack.Count -gt 0) { $next = $callStack.Pop() }
        $ip = $next
        if ($outList.Count -gt 60000) { $exhausted = $true; break }
    }
    # Nada queda oculto: las lineas no alcanzadas por el flujo tambien se resuelven y se muestran
    $rest = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($visited[$i] -or [string]::IsNullOrWhiteSpace($lines[$i])) { continue }
        if ($exhausted -or -not (Test-BHDeobfuscationBudget $Ctx)) { $rest.Add($lines[$i]) }
        else {
            try { $rest.Add((Invoke-BHCmdStaticLine -Line $lines[$i] -St $st)) }
            catch { Add-BHDeobfuscationUnresolved $Ctx ("[BH-1607] Error al resolver linea CMD #{0}: {1}" -f ($i + 1), $_.Exception.Message); $rest.Add($lines[$i]) }
        }
    }
    if ($rest.Count -gt 0) { $outList.AddRange($rest) }
    if ($exhausted) { Add-BHDeobfuscationUnresolved $Ctx 'Script CMD demasiado largo o con flujo muy enrevesado: resolucion parcial' }

    if ($st.JunkRemoved -ge 3 -and -not $Ctx.Codes.ContainsKey('JUNK_VARS')) {
        Add-BHDeobfuscationTechnique $Ctx 'JUNK_VARS' ("Variables no definidas intercaladas en palabras que CMD expande a vacio ({0} ocurrencias)" -f $st.JunkRemoved) 35
    }
    $chunks = [regex]::Matches($Text, '(?:[%!][^%!\s]{1,60}[%!]){3,}|[A-Za-z][%!][^%!\s:]{1,60}(?::[^%!]*)?[%!][A-Za-z]').Count
    if ($st.Resolved -ge 3 -and $chunks -ge 1) { Add-BHDeobfuscationTechnique $Ctx 'SET_CONCAT' ("Concatenacion mediante multiples variables SET ({0} fragmentos definidos)" -f $st.SetCount) 30 }
    $shortCuts = [regex]::Matches($Text, '[%!][^%!\s:]{1,60}:~\s*-?\d+\s*,\s*[12]\s*[%!]').Count
    $dateCuts = [regex]::Matches($Text, '(?i)[%!](date|time):~').Count
    if (($shortCuts - $dateCuts) -ge 3 -or ($st.EnvSubstrings -ge 2 -and ($shortCuts - $dateCuts) -ge 1)) { Add-BHDeobfuscationTechnique $Ctx 'SUBSTR' 'Subcadenas dinamicas de variables de entorno (%VAR:~n,m%) resueltas' 30 }
    if ($st.CallExpansions -ge 1 -and $Text -imatch 'call\s+set\b[^\r\n]*%%') { Add-BHDeobfuscationTechnique $Ctx 'CALL_SET' 'Doble expansion mediante call set' 15 }
    if ($st.OpenSubstrings -ge 3) { Add-BHDeobfuscationUnresolved $Ctx ("{0} subcadenas de variables cuyo valor no esta en el script" -f $st.OpenSubstrings) }
    $Ctx['LastCmdVars'] = $st.Vars
    return ($outList -join "`r`n")
}

# ---------------------------------------------------------------------------------------------------------------------
# Evaluador estatico de PowerShell (arbol sintactico, sin ejecutar el script)
# ---------------------------------------------------------------------------------------------------------------------

$Script:BHPsTypeNames = @('string','char','int','int32','int64','long','byte','double','char[]','byte[]','string[]','int[]','object[]','array','regex','convert','text.encoding','bool','uint32','uint16','int16','psobject','void','scriptblock','io.path','environment','math','bitconverter')

function Get-BHPsTypeName {
    param($TypeName)
    $n = ([string]$TypeName.FullName).ToLowerInvariant()
    $n = $n -replace '^system\.', '' -replace '^text\.regularexpressions\.', ''
    return $n
}

function Test-BHPsSafeValue {
    # Solo se opera con textos, numeros, caracteres y listas de ellos, con tamano acotado
    param($Value)
    if ($null -eq $Value) { return $false }
    if ($Value -is [string]) { return ($Value.Length -le $Script:BHDeobfMaxTextLength) }
    if ($Value -is [array]) { return ($Value.Length -le 6291456) }
    return ($Value -is [ValueType])
}

function New-BHPsValue {
    param($Value)
    if (-not (Test-BHPsSafeValue $Value)) { return $null }
    return @{ V = $Value }
}

function Get-BHPsStaticVariable {
    param([string]$Name, $St)
    $n = $Name.ToLowerInvariant() -replace '^(global|script|local|private|variable):', ''
    if ($St.Vars.ContainsKey($n)) { return @{ V = $St.Vars[$n] } }
    switch ($n) {
        'true'  { return @{ V = $true } }
        'false' { return @{ V = $false } }
        'pshome' { return @{ V = 'C:\Windows\System32\WindowsPowerShell\v1.0'; Env = $true } }
        'shellid' { return @{ V = 'Microsoft.PowerShell'; Env = $true } }
        'verbosepreference' { return @{ V = 'SilentlyContinue'; Env = $true } }
        'debugpreference' { return @{ V = 'SilentlyContinue'; Env = $true } }
        'warningpreference' { return @{ V = 'Continue'; Env = $true } }
        'erroractionpreference' { return @{ V = 'Continue'; Env = $true } }
        'confirmpreference' { return @{ V = 'High'; Env = $true } }
        'ofs' { return @{ V = ' ' } }
    }
    if ($n.StartsWith('env:')) {
        $e = $n.Substring(4).ToUpperInvariant()
        if ($Script:BHDeobfEnvValues.ContainsKey($e)) { return @{ V = [string]$Script:BHDeobfEnvValues[$e]; Env = $true } }
    }
    return $null
}

function Get-BHPsCast {
    param([string]$Type, $Value)
    switch ($Type) {
        'string'   { if ($Value -is [array]) { return (New-BHPsValue ($Value -join ' ')) }; return (New-BHPsValue ([string]$Value)) }
        'char'     { return @{ V = [char]$Value } }
        'int'      { return @{ V = [int]$Value } }
        'int32'    { return @{ V = [int]$Value } }
        'uint32'   { return @{ V = [uint32]$Value } }
        'int16'    { return @{ V = [int16]$Value } }
        'uint16'   { return @{ V = [uint16]$Value } }
        'int64'    { return @{ V = [long]$Value } }
        'long'     { return @{ V = [long]$Value } }
        'double'   { return @{ V = [double]$Value } }
        'byte'     { return @{ V = [byte]$Value } }
        'bool'     { return @{ V = [bool]$Value } }
        'char[]'   { return (New-BHPsValue ([char[]]$Value)) }
        'byte[]'   { return (New-BHPsValue ([byte[]]$Value)) }
        'int[]'    { return (New-BHPsValue ([int[]]$Value)) }
        'string[]' { return (New-BHPsValue ([string[]]$Value)) }
        'object[]' { return (New-BHPsValue @($Value)) }
        'array'    { return (New-BHPsValue @($Value)) }
        'regex'    { return (New-BHPsValue ([string]$Value)) }
        'psobject' { return (New-BHPsValue $Value) }
        'scriptblock' { return (New-BHPsValue ([string]$Value)) }
    }
    return $null
}

function Get-BHSafeRegex {
    param([string]$Pattern, [bool]$IgnoreCase = $true, [bool]$RightToLeft = $false)
    $o = [System.Text.RegularExpressions.RegexOptions]::None
    if ($IgnoreCase) { $o = $o -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase }
    if ($RightToLeft) { $o = $o -bor [System.Text.RegularExpressions.RegexOptions]::RightToLeft }
    # Tiempo maximo por expresion: un patron hostil no puede bloquear el analisis
    return (New-Object System.Text.RegularExpressions.Regex($Pattern, $o, [TimeSpan]::FromSeconds(2)))
}

function Get-BHPsStringMethod {
    param($Target, [string]$Method, [object[]]$Arguments, $St)
    $m = $Method.ToLowerInvariant()
    $n = $Arguments.Count
    if ($Target -is [array]) {
        if ($m -eq 'tostring') { return $null }
        if ($m -eq 'getvalue' -and $n -eq 1) { return (New-BHPsValue $Target[[int]$Arguments[0]]) }
        if ($m -ne 'invoke') { return $null }
        return $null
    }
    if ($Target -isnot [string]) {
        if ($m -eq 'tostring' -and $n -eq 0) { return @{ V = [string]$Target } }
        return $null
    }
    switch ($m) {
        'tostring'    { return @{ V = $Target } }
        'toupper'     { return @{ V = $Target.ToUpperInvariant() } }
        'tolower'     { return @{ V = $Target.ToLowerInvariant() } }
        'toupperinvariant' { return @{ V = $Target.ToUpperInvariant() } }
        'tolowerinvariant' { return @{ V = $Target.ToLowerInvariant() } }
        'normalize'   { return @{ V = $Target.Normalize() } }
        'tochararray' { return (New-BHPsValue $Target.ToCharArray()) }
        'trim'        { if ($n -eq 0) { return @{ V = $Target.Trim() } }; return @{ V = $Target.Trim([char[]](@($Arguments | ForEach-Object { $_ }) -join '')) } }
        'trimstart'   { if ($n -eq 0) { return @{ V = $Target.TrimStart() } }; return @{ V = $Target.TrimStart([char[]](@($Arguments | ForEach-Object { $_ }) -join '')) } }
        'trimend'     { if ($n -eq 0) { return @{ V = $Target.TrimEnd() } }; return @{ V = $Target.TrimEnd([char[]](@($Arguments | ForEach-Object { $_ }) -join '')) } }
        'substring'   { if ($n -eq 1) { return @{ V = $Target.Substring([int]$Arguments[0]) } }; if ($n -eq 2) { return @{ V = $Target.Substring([int]$Arguments[0], [int]$Arguments[1]) } } }
        'remove'      { if ($n -eq 1) { return @{ V = $Target.Remove([int]$Arguments[0]) } }; if ($n -eq 2) { return @{ V = $Target.Remove([int]$Arguments[0], [int]$Arguments[1]) } } }
        'insert'      { if ($n -eq 2) { return (New-BHPsValue $Target.Insert([int]$Arguments[0], [string]$Arguments[1])) } }
        'replace'     {
            if ($n -ge 2 -and ([string]$Arguments[0]).Length -gt 0) {
                $new = [string]$Arguments[1]
                if (([long]$Target.Length * [Math]::Max(1, $new.Length)) -gt 100000000) { return $null }
                return (New-BHPsValue $Target.Replace([string]$Arguments[0], $new))
            }
        }
        'split'       { if ($n -ge 1) { return (New-BHPsValue @($Target.Split([char[]](@($Arguments[0] | ForEach-Object { $_ }) -join '')))) } }
        'padleft'     { if ($n -ge 1 -and [int]$Arguments[0] -le 10000) { return @{ V = $Target.PadLeft([int]$Arguments[0]) } } }
        'chars'       { if ($n -eq 1) { return @{ V = $Target[[int]$Arguments[0]] } } }
        'get_chars'   { if ($n -eq 1) { return @{ V = $Target[[int]$Arguments[0]] } } }
        'clone'       { return @{ V = $Target } }
    }
    return $null
}

function Get-BHPsStaticCall {
    param([string]$Type, [string]$Method, [object[]]$Arguments, $St, $CallAst)
    $m = $Method.ToLowerInvariant()
    $n = $Arguments.Count
    switch ($Type) {
        'string' {
            if ($m -eq 'join' -and $n -ge 2) { return (New-BHPsValue ((@($Arguments[1..($n - 1)] | ForEach-Object { $_ })) -join [string]$Arguments[0])) }
            if ($m -eq 'concat') { return (New-BHPsValue ((@($Arguments | ForEach-Object { $_ })) -join '')) }
            if ($m -eq 'format' -and $n -ge 2 -and [string]$Arguments[0] -notmatch '\{\d+,-?\d{5,}') { return (New-BHPsValue ([string]::Format([string]$Arguments[0], [object[]]@($Arguments[1..($n - 1)] | ForEach-Object { $_ })))) }
            if ($m -eq 'new' -and $n -ge 1 -and $Arguments[0] -is [array]) { return (New-BHPsValue (-join $Arguments[0])) }
        }
        'char' {
            if ($m -eq 'convertfromutf32' -and $n -eq 1) { return @{ V = [char]::ConvertFromUtf32([int]$Arguments[0]) } }
            if ($m -eq 'toupper' -and $n -eq 1) { return @{ V = [char]::ToUpperInvariant([char]$Arguments[0]) } }
            if ($m -eq 'tolower' -and $n -eq 1) { return @{ V = [char]::ToLowerInvariant([char]$Arguments[0]) } }
        }
        'convert' {
            if ($m -eq 'frombase64string' -and $n -eq 1) {
                $b = ConvertFrom-BHBase64Safe -Text ([string]$Arguments[0])
                if ($null -eq $b) { return $null }
                $St.Used['B64'] = $true
                return @{ V = $b }
            }
            if ($m -match '^to(int32|int16|byte|int64)$' -and $n -ge 1) {
                $v = if ($n -ge 2) { [Convert]::ToInt64([string]$Arguments[0], [int]$Arguments[1]) } else { [long]$Arguments[0] }
                return @{ V = $(if ($m -eq 'tobyte') { [byte]$v } else { [int]$v }) }
            }
            if ($m -eq 'tochar' -and $n -eq 1) { return @{ V = [char][int]$Arguments[0] } }
            if ($m -eq 'tostring' -and $n -eq 1) { return @{ V = [string]$Arguments[0] } }
        }
        'regex' {
            if ($m -eq 'replace' -and $n -ge 3) { return (New-BHPsValue (Get-BHSafeRegex ([string]$Arguments[1]) $false).Replace([string]$Arguments[0], [string]$Arguments[2])) }
            if ($m -eq 'unescape' -and $n -eq 1) { return (New-BHPsValue ([regex]::Unescape([string]$Arguments[0]))) }
            if ($m -eq 'split' -and $n -eq 2) { return (New-BHPsValue @((Get-BHSafeRegex ([string]$Arguments[1]) $false).Split([string]$Arguments[0]))) }
            if ($m -eq 'matches' -and $n -ge 2) {
                $rtl = ($n -ge 3 -and [string]$Arguments[2] -imatch 'righttoleft|^64$')
                if ($rtl) { $St.Used['REVERSE'] = $true }
                return (New-BHPsValue @((Get-BHSafeRegex ([string]$Arguments[1]) $false $rtl).Matches([string]$Arguments[0]) | ForEach-Object { $_.Value }))
            }
        }
        'array' {
            if ($m -eq 'reverse' -and $n -eq 1 -and $CallAst.Arguments[0] -is [System.Management.Automation.Language.VariableExpressionAst]) {
                $vn = $CallAst.Arguments[0].VariablePath.UserPath.ToLowerInvariant()
                if ($St.Vars.ContainsKey($vn) -and $St.Vars[$vn] -is [array] -and -not $St.Reversed.ContainsKey($CallAst.Extent.StartOffset)) {
                    $St.Reversed[$CallAst.Extent.StartOffset] = $true
                    $copy = $St.Vars[$vn].Clone(); [System.Array]::Reverse($copy); $St.Vars[$vn] = $copy
                    if ($copy.Length -ge 4 -and $copy[0] -is [char]) { $St.Used['REVERSE'] = $true }
                }
            }
        }
        'math' {
            if ($n -eq 1 -and $m -in @('floor', 'round', 'abs', 'truncate', 'sqrt')) { return @{ V = $(switch ($m) { 'floor' { [Math]::Floor([double]$Arguments[0]) } 'round' { [Math]::Round([double]$Arguments[0]) } 'abs' { [Math]::Abs([double]$Arguments[0]) } 'truncate' { [Math]::Truncate([double]$Arguments[0]) } 'sqrt' { [Math]::Sqrt([double]$Arguments[0]) } }) } }
        }
        'scriptblock' {
            if ($m -eq 'create' -and $n -eq 1) { $St.Nested.Add([string]$Arguments[0]) }
        }
    }
    return $null
}

function Get-BHPsAstValue {
    <#
    .SYNOPSIS
        Valor constante de un nodo sintactico, o $null si no es constante. No invoca codigo del script analizado:
        solo aplica operadores y metodos de una lista cerrada sobre textos, numeros y listas.
    #>
    param($Ast, $St)

    if ($null -eq $Ast) { return $null }
    if ($St.Depth -gt 400) { return $null }
    $St.Depth++
    try {
        $tn = $Ast.GetType().Name
        switch ($tn) {
            'StringConstantExpressionAst' { return @{ V = [string]$Ast.Value } }
            'ConstantExpressionAst' { return @{ V = $Ast.Value } }
            'ParenExpressionAst' { return (Get-BHPsAstValue $Ast.Pipeline $St) }
            'CommandExpressionAst' { return (Get-BHPsAstValue $Ast.Expression $St) }
            'VariableExpressionAst' {
                if ($Ast.Splatted) { return $null }
                return (Get-BHPsStaticVariable $Ast.VariablePath.UserPath $St)
            }
            'ExpandableStringExpressionAst' {
                $val = [string]$Ast.Value
                foreach ($ne in $Ast.NestedExpressions) {
                    $r = Get-BHPsAstValue $ne $St
                    if ($null -eq $r) { return $null }
                    if ($r.ContainsKey('Env')) { return $null }
                    $txt = if ($r.V -is [array]) { $r.V -join ' ' } else { [string]$r.V }
                    $val = $val.Replace($ne.Extent.Text, $txt)
                }
                return (New-BHPsValue $val)
            }
            'SubExpressionAst' {
                if ($Ast.SubExpression.Statements.Count -ne 1) { return $null }
                return (Get-BHPsAstValue $Ast.SubExpression.Statements[0] $St)
            }
            'ArrayExpressionAst' {
                $acc = New-Object System.Collections.Generic.List[object]
                foreach ($s in $Ast.SubExpression.Statements) {
                    $r = Get-BHPsAstValue $s $St
                    if ($null -eq $r) { return $null }
                    foreach ($x in @($r.V)) { $acc.Add($x) }
                }
                return (New-BHPsValue $acc.ToArray())
            }
            'ArrayLiteralAst' {
                $acc = New-Object System.Collections.Generic.List[object]
                foreach ($e in $Ast.Elements) {
                    $r = Get-BHPsAstValue $e $St
                    if ($null -eq $r) { return $null }
                    $acc.Add($r.V)
                }
                return (New-BHPsValue $acc.ToArray())
            }
            'PipelineAst' { return (Get-BHPsPipelineValue $Ast $St) }
            'ConvertExpressionAst' {
                $r = Get-BHPsAstValue $Ast.Child $St
                if ($null -eq $r) { return $null }
                $type = Get-BHPsTypeName $Ast.Type.TypeName
                $cast = Get-BHPsCast -Type $type -Value $r.V
                # Solo cuentan letras y cifras: [char]10 o [char]34 son normales en cualquier script
                if ($null -ne $cast -and $r.V -isnot [string] -and ($type -eq 'char' -or $type -eq 'char[]')) { $St.CharCasts += @(@($cast.V) | Where-Object { [char]::IsLetterOrDigit([char]$_) }).Count }
                return $cast
            }
            'UnaryExpressionAst' {
                $r = Get-BHPsAstValue $Ast.Child $St
                if ($null -eq $r) { return $null }
                switch ([string]$Ast.TokenKind) {
                    'Minus' { return @{ V = - $r.V } }
                    'Plus' { return @{ V = + $r.V } }
                    'Join' { return (New-BHPsValue (-join $r.V)) }
                    'Isplit' { return (New-BHPsValue @(-split $r.V)) }
                    'Csplit' { return (New-BHPsValue @(-split $r.V)) }
                    'Bnot' { return @{ V = -bnot $r.V } }
                    'Not' { return @{ V = -not $r.V } }
                    'Exclaim' { return @{ V = -not $r.V } }
                }
                return $null
            }
            'BinaryExpressionAst' { return (Get-BHPsBinaryValue $Ast $St) }
            'IndexExpressionAst' {
                $t = Get-BHPsAstValue $Ast.Target $St
                $i = Get-BHPsAstValue $Ast.Index $St
                if ($null -eq $t -or $null -eq $i) { return $null }
                if ($t.V -is [ValueType]) { return $null }
                $len = $t.V.Length
                if ($i.V -is [array] -and $len -ge 4 -and ($t.V -is [string] -or $t.V[0] -is [char]) -and $i.V.Length -gt 1 -and [int]$i.V[0] -in @(-1, ($len - 1)) -and [int]$i.V[$i.V.Length - 1] -in @((-$len), 0)) { $St.Used['REVERSE'] = $true }
                return (New-BHPsValue $t.V[$i.V])
            }
            'MemberExpressionAst' {
                if ($Ast.Static) { return $null }
                $t = Get-BHPsAstValue $Ast.Expression $St
                $mn = Get-BHPsAstValue $Ast.Member $St
                if ($null -eq $t -or $null -eq $mn) { return $null }
                if ([string]$mn.V -iin @('Length', 'Count')) { return @{ V = $(if ($t.V -is [string] -or $t.V -is [array]) { $t.V.Length } else { 1 }) } }
                return $null
            }
            'InvokeMemberExpressionAst' { return (Get-BHPsInvokeValue $Ast $St) }
        }
        return $null
    }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
        if ($null -ne $St -and $St.ContainsKey('Ctx') -and $null -ne $St.Ctx) {
            Add-BHDeobfuscationUnresolved $St.Ctx '[BH-1606] Expresion regular en script PowerShell excedio el limite de 2 segundos'
        }
        return $null
    }
    catch { return $null }
    finally { $St.Depth-- }
}

function Get-BHPsBinaryValue {
    param($Ast, $St)
    $l = Get-BHPsAstValue $Ast.Left $St
    if ($null -eq $l) { return $null }
    $r = Get-BHPsAstValue $Ast.Right $St
    if ($null -eq $r) { return $null }
    $a = $l.V; $b = $r.V
    switch -Regex ([string]$Ast.Operator) {
        '^Plus$' {
            if ($a -is [char]) { $a = [string]$a }
            $aLen = if ($a -is [string] -or $a -is [array]) { $a.Length } else { 1 }
            $bLen = if ($b -is [string] -or $b -is [array]) { $b.Length } else { 1 }
            if (($aLen + $bLen) -gt $Script:BHDeobfMaxTextLength) { return $null }
            if ($a -is [string]) { $St.Concats++; if ($b -is [array]) { $b = $b -join ' ' } }
            return (New-BHPsValue ($a + $b))
        }
        '^Minus$' { return @{ V = $a - $b } }
        '^Multiply$' {
            if ($a -is [string] -or $a -is [array]) { if (($a.Length * [double]$b) -gt 2000000) { return $null } }
            return (New-BHPsValue ($a * $b))
        }
        '^Divide$' { return @{ V = $a / $b } }
        '^Rem$' { return @{ V = $a % $b } }
        '^Format$' {
            if ([string]$a -match '\{\d+,-?\d{5,}') { return $null }
            $St.Formats++
            if ([string]$a -match '\{([1-9]\d*)\}.*\{0\}') { $St.Used['FORMAT'] = $true }
            return (New-BHPsValue (([string]$a) -f @($b)))
        }
        '^Join$' { return (New-BHPsValue (@($a) -join [string]$b)) }
        '^(I|C)?replace$' {
            $parts = @($b)
            $pat = [string]$parts[0]
            $new = if ($parts.Count -ge 2) { [string]$parts[1] } else { '' }
            if ($a -is [array]) { return $null }
            if (([long]([string]$a).Length * [Math]::Max(1, $new.Length)) -gt 100000000) { return $null }
            $St.Used['REPLACE'] = $true
            return (New-BHPsValue (Get-BHSafeRegex $pat ([string]$Ast.Operator -ne 'Creplace')).Replace([string]$a, $new))
        }
        '^(I|C)?split$' {
            $parts = @($b)
            if ($a -is [array]) { $a = $a -join ' ' }
            return (New-BHPsValue @((Get-BHSafeRegex ([string]$parts[0]) ([string]$Ast.Operator -ne 'Csplit')).Split([string]$a)))
        }
        '^DotDot$' {
            if ([Math]::Abs([double]$b - [double]$a) -gt 2000000) { return $null }
            return (New-BHPsValue @([int]$a..[int]$b))
        }
        '^Bxor$' { $St.Used['XOR'] = $true; return @{ V = $a -bxor $b } }
        '^Band$' { return @{ V = $a -band $b } }
        '^Bor$' { return @{ V = $a -bor $b } }
        '^Shl$' { return @{ V = $a -shl $b } }
        '^Shr$' { return @{ V = $a -shr $b } }
        '^As$' { return $null }
    }
    return $null
}

function Get-BHPsInvokeValue {
    param($Ast, $St)
    $args2 = New-Object System.Collections.Generic.List[object]
    $argsOk = $true
    if ($null -ne $Ast.Arguments) {
        foreach ($ar in $Ast.Arguments) {
            $rv = Get-BHPsAstValue $ar $St
            if ($null -eq $rv) {
                # [regex]::Matches(x,'.','RightToLeft') puede usar el enumerado
                if ($ar.Extent.Text -imatch 'RightToLeft') { $args2.Add('RightToLeft'); continue }
                $argsOk = $false; break
            }
            $args2.Add($rv.V)
        }
    }
    if (-not $argsOk) { return $null }
    $mn = Get-BHPsAstValue $Ast.Member $St
    if ($null -eq $mn) { return $null }
    $method = [string]$mn.V

    if ($Ast.Static) {
        if ($Ast.Expression -isnot [System.Management.Automation.Language.TypeExpressionAst]) { return $null }
        return (Get-BHPsStaticCall -Type (Get-BHPsTypeName $Ast.Expression.TypeName) -Method $method -Arguments $args2.ToArray() -St $St -CallAst $Ast)
    }
    # ('texto').('Rep'+'lace').Invoke(a,b)
    if ($method -ieq 'Invoke' -and $Ast.Expression -is [System.Management.Automation.Language.MemberExpressionAst]) {
        $inner = $Ast.Expression
        $im = Get-BHPsAstValue $inner.Member $St
        if ($null -eq $im) { return $null }
        if ($inner.Static) {
            if ($inner.Expression -isnot [System.Management.Automation.Language.TypeExpressionAst]) { return $null }
            return (Get-BHPsStaticCall -Type (Get-BHPsTypeName $inner.Expression.TypeName) -Method ([string]$im.V) -Arguments $args2.ToArray() -St $St -CallAst $Ast)
        }
        $it = Get-BHPsAstValue $inner.Expression $St
        if ($null -eq $it) { return $null }
        return (Get-BHPsStringMethod -Target $it.V -Method ([string]$im.V) -Arguments $args2.ToArray() -St $St)
    }
    # [Text.Encoding]::UTF8.GetString(bytes)
    if ($method -ieq 'GetString' -and $args2.Count -ge 1 -and $args2[0] -is [array]) {
        $encText = $Ast.Expression.Extent.Text
        $bytes = [byte[]]$args2[0]
        if ($encText -imatch 'BigEndian') { return (New-BHPsValue ([System.Text.Encoding]::BigEndianUnicode.GetString($bytes))) }
        if ($encText -imatch 'Unicode|1200') { return (New-BHPsValue ([System.Text.Encoding]::Unicode.GetString($bytes))) }
        if ($encText -imatch 'ASCII|UTF8|Default|Encoding|utf-8|65001') { return (New-BHPsValue ([System.Text.Encoding]::UTF8.GetString($bytes))) }
    }
    if ($method -ieq 'GetBytes' -and $args2.Count -ge 1) {
        if ($Ast.Expression.Extent.Text -imatch 'Unicode|1200') { return (New-BHPsValue ([System.Text.Encoding]::Unicode.GetBytes([string]$args2[0]))) }
        return (New-BHPsValue ([System.Text.Encoding]::UTF8.GetBytes([string]$args2[0])))
    }
    $target = Get-BHPsAstValue $Ast.Expression $St
    if ($null -eq $target) { return $null }
    return (Get-BHPsStringMethod -Target $target.V -Method $method -Arguments $args2.ToArray() -St $St)
}

function Get-BHPsPipelineValue {
    param($Ast, $St)
    $el = $Ast.PipelineElements
    $cur = Get-BHPsAstValue $el[0] $St
    if ($null -eq $cur) { return $null }
    for ($i = 1; $i -lt $el.Count; $i++) {
        if ($el[$i] -isnot [System.Management.Automation.Language.CommandAst]) { return $null }
        $cn = Get-BHPsAstValue $el[$i].CommandElements[0] $St
        if ($null -eq $cn) { return $null }
        $cmdName = [string]$cn.V
        if ($cmdName -iin @('%', 'foreach', 'ForEach-Object')) {
            $sb = @($el[$i].CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.ScriptBlockExpressionAst] })
            if ($sb.Count -ne 1) { return $null }
            $endBlock = $sb[0].ScriptBlock.EndBlock
            if ($null -eq $endBlock -or $endBlock.Statements.Count -ne 1) { return $null }
            $items = @($cur.V)
            if ($items.Count -gt 400000) { return $null }
            $acc = New-Object System.Collections.Generic.List[object]
            $had = $St.Vars.ContainsKey('_')
            $old = if ($had) { $St.Vars['_'] } else { $null }
            try {
                foreach ($it in $items) {
                    if (($acc.Count % 500) -eq 499 -and -not (Test-BHDeobfuscationBudget $St.Ctx)) { return $null }
                    $St.Vars['_'] = $it
                    $r = Get-BHPsAstValue $endBlock.Statements[0] $St
                    if ($null -eq $r) { return $null }
                    foreach ($x in @($r.V)) { $acc.Add($x) }
                }
            }
            finally { if ($had) { $St.Vars['_'] = $old } else { $St.Vars.Remove('_') } }
            $cur = New-BHPsValue $acc.ToArray()
            if ($null -eq $cur) { return $null }
        }
        elseif ($cmdName -iin @('Out-String', 'Write-Output', 'echo')) { $cur = New-BHPsValue (@($cur.V) -join '') }
        else { return $null }
    }
    return $cur
}

function New-BHPsState {
    param($Ctx)
    return @{ Ctx = $Ctx; Vars = @{}; Depth = 0; Used = @{}; Reversed = @{}; Nested = (New-Object System.Collections.Generic.List[string]); CharCasts = 0; Concats = 0; Formats = 0 }
}

function Get-BHPowerShellConstant {
    # Evalua una expresion aritmetica o de texto constante (usado por set /a)
    param([string]$Expression)
    $tk = $null; $er = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Expression, [ref]$tk, [ref]$er)
    if (@($er).Count -gt 0 -or $null -eq $ast.EndBlock -or $ast.EndBlock.Statements.Count -ne 1) { return $null }
    $r = Get-BHPsAstValue $ast.EndBlock.Statements[0] (New-BHPsState (New-BHDeobfuscationContext))
    if ($null -eq $r) { return $null }
    return $r.V
}

function Get-BHSortedReplacements {
    # Ordena sustituciones @(inicio, fin, texto) por posicion
    param($List)
    $arr = $List.ToArray()
    $keys = New-Object int[] $arr.Length
    for ($i = 0; $i -lt $arr.Length; $i++) { $keys[$i] = [int]$arr[$i][0] }
    [System.Array]::Sort($keys, $arr)
    return , $arr
}

function ConvertTo-BHPsLiteral {
    param([string]$Value)
    return ("'" + $Value.Replace("'", "''") + "'")
}

function Resolve-BHPowerShellLayer {
    param([string]$Text, $Ctx)

    # 'using module', 'using assembly' y 'configuration' podrian cargar codigo al analizar la sintaxis: se neutralizan
    $markA = [string][char]0xE001; $markB = [string][char]0xE002
    $safe = [regex]::Replace($Text, '(?i)\bu(?=sing(?![\w:]))', $markA)
    $safe = [regex]::Replace($safe, '(?i)\bc(?=onfiguration\b)', $markB)
    $tk = $null; $er = $null
    $ast = $null
    try { $ast = [System.Management.Automation.Language.Parser]::ParseInput($safe, [ref]$tk, [ref]$er) }
    catch { Add-BHDeobfuscationUnresolved $Ctx 'El analizador sintactico de PowerShell no pudo leer el script'; return $Text }

    $st = New-BHPsState $Ctx
    $psPat = Get-BHDeobfuscationPatterns
    $psInvokeRx = [string]$psPat.PsInvokeAliasPattern
    $psNestedRx = [string]$psPat.PsNestedPattern
    $repl = New-Object System.Collections.Generic.List[object]
    $coveredUntil = -1
    $ticks = 0
    $dynamicExec = 0
    $nodes = $ast.FindAll({ param($x) $true }, $true)
    $cnt = 0
    foreach ($node in $nodes) {
        $cnt++
        if (($cnt % 200) -eq 0 -and -not (Test-BHDeobfuscationBudget $Ctx)) { break }
        $tn = $node.GetType().Name

        if ($tn -eq 'AssignmentStatementAst') {
            $left = $node.Left
            if ($left -is [System.Management.Automation.Language.ConvertExpressionAst]) { $left = $left.Child }
            $p = $node.Parent; $inLoop = $false; $loopAst = $null
            while ($null -ne $p) { if ($p -is [System.Management.Automation.Language.LoopStatementAst]) { $inLoop = $true; $loopAst = $p; break }; $p = $p.Parent }
            if ($left -is [System.Management.Automation.Language.VariableExpressionAst]) {
                $vn = $left.VariablePath.UserPath.ToLowerInvariant() -replace '^(global|script|local|private|variable):', ''
                $rv = if ($inLoop) { $null } else { Get-BHPsAstValue $node.Right $st }
                if ($null -ne $rv -and [string]$node.Operator -eq 'PlusEquals') {
                    $rv = if ($st.Vars.ContainsKey($vn)) {
                        try { New-BHPsValue ($st.Vars[$vn] + $rv.V) } catch { $null }
                    } else { $rv }
                }
                elseif ([string]$node.Operator -ne 'Equals') { $rv = $null }
                if ($null -ne $rv -and -not $rv.ContainsKey('Env')) { $st.Vars[$vn] = $rv.V }
                elseif (-not $inLoop) { $st.Vars.Remove($vn) }
            }
            # Bucle de descifrado XOR: $d[$i] = $d[$i] -bxor $k[$i % $k.Length]
            if ($inLoop -and $node.Right.Extent.Text -imatch '-bxor' -and -not $st.Reversed.ContainsKey('X' + $loopAst.Extent.StartOffset)) {
                $st.Reversed['X' + $loopAst.Extent.StartOffset] = $true
                $data = $null; $xorKeys = New-Object System.Collections.Generic.List[object]
                foreach ($ve in $node.Right.FindAll({ param($x) $x -is [System.Management.Automation.Language.VariableExpressionAst] -or $x -is [System.Management.Automation.Language.ConstantExpressionAst] }, $true)) {
                    $vv = Get-BHPsAstValue $ve $st
                    if ($null -eq $vv) { continue }
                    if ($vv.V -is [array] -and ($null -eq $data -or $vv.V.Length -gt $data.Length)) { if ($null -ne $data) { $xorKeys.Add($data) }; $data = $vv.V }
                    elseif ($vv.V -is [string] -and $vv.V.Length -gt 0) { $xorKeys.Add([System.Text.Encoding]::UTF8.GetBytes($vv.V)) }
                    elseif ($vv.V -is [array]) { $xorKeys.Add($vv.V) }
                    elseif ($vv.V -is [ValueType] -and -not ($vv.V -is [bool]) -and -not ($vv.V -is [char]) -and -not ($vv.V -is [datetime])) {
                        try { $dVal = [double]$vv.V; if ($dVal -gt 0 -and $dVal -le 255) { $xorKeys.Add(@([int]$dVal)) } } catch { $null = $_ }
                    }
                }
                if ($null -ne $data -and $data.Length -le 2097152) {
                    foreach ($xk in $xorKeys) {
                        try {
                            $db = [byte[]]$data; $kb = [byte[]]$xk
                            $outB = New-Object byte[] $db.Length
                            for ($i = 0; $i -lt $db.Length; $i++) { $outB[$i] = $db[$i] -bxor $kb[$i % $kb.Length] }
                            $t = ConvertFrom-BHPayloadBytes -Bytes $outB -Ctx $Ctx -Origin 'XOR' -Depth 2 -Quiet
                            if (-not [string]::IsNullOrWhiteSpace($t)) {
                                $st.Nested.Add($t)
                                Add-BHDeobfuscationTechnique $Ctx 'XOR_LOOP' 'Bucle de descifrado XOR con clave incluida en el script, resuelto en memoria' 40
                                break
                            }
                        }
                        catch { $null = $_ }
                    }
                }
            }
            continue
        }

        if ($tn -eq 'CommandAst') {
            $ce = $node.CommandElements
            $cn = Get-BHPsAstValue $ce[0] $st
            $cmdName = if ($null -ne $cn) { [string]$cn.V } else { '' }
            if ($cmdName -iin @('sv', 'Set-Variable', 'New-Variable', 'nv') -and $ce.Count -ge 3) {
                $vals = @($ce | Select-Object -Skip 1 | Where-Object { $_ -isnot [System.Management.Automation.Language.CommandParameterAst] })
                if ($vals.Count -ge 2) {
                    $a1 = Get-BHPsAstValue $vals[0] $st; $a2 = Get-BHPsAstValue $vals[1] $st
                    if ($null -ne $a1 -and $null -ne $a2) { $st.Vars[([string]$a1.V).ToLowerInvariant()] = $a2.V }
                }
            }
            if (-not [string]::IsNullOrEmpty($psInvokeRx) -and $cmdName -imatch $psInvokeRx) {
                $argOk = $false
                foreach ($ca in @($ce | Select-Object -Skip 1)) {
                    $av = Get-BHPsAstValue $ca $st
                    if ($null -ne $av -and $av.V -isnot [ValueType]) { $st.Nested.Add($(if ($av.V -is [array]) { $av.V -join "`n" } else { [string]$av.V })); $argOk = $true }
                }
                $parentPipe = $node.Parent
                if (-not $argOk -and $parentPipe -is [System.Management.Automation.Language.PipelineAst] -and $parentPipe.PipelineElements.Count -eq 2) {
                    $av = Get-BHPsAstValue $parentPipe.PipelineElements[0] $st
                    if ($null -ne $av -and $av.V -isnot [ValueType]) { $st.Nested.Add($(if ($av.V -is [array]) { $av.V -join '' } else { [string]$av.V })); $argOk = $true }
                }
                if (-not $argOk) { $dynamicExec++ }
            }
            elseif ($null -eq $cn -and [string]$node.InvocationOperator -ne 'Unknown') { $st.Used['DYN_CMD'] = $true }
        }

        if ($node.Extent.StartOffset -lt $coveredUntil) { continue }

        if ($tn -eq 'StringConstantExpressionAst') {
            $ext = $node.Extent.Text
            if ($ext.IndexOf('`') -ge 0 -and [string]$node.StringConstantType -in @('BareWord', 'DoubleQuoted')) {
                $tc = [regex]::Matches($ext, '`[A-Za-z]').Count
                $isEscape = ([string]$node.StringConstantType -eq 'DoubleQuoted' -and $ext -match '`[0abfnrtv]')
                if ($tc -ge 1 -and -not $isEscape) {
                    $ticks += $tc
                    $new = if ([string]$node.StringConstantType -eq 'BareWord') { [string]$node.Value } else { ConvertTo-BHPsLiteral ([string]$node.Value) }
                    $repl.Add(@($node.Extent.StartOffset, $node.Extent.EndOffset, $new))
                    $coveredUntil = $node.Extent.EndOffset
                }
            }
            continue
        }
        if ($tn -notin @('BinaryExpressionAst', 'InvokeMemberExpressionAst', 'IndexExpressionAst', 'ConvertExpressionAst', 'UnaryExpressionAst', 'ParenExpressionAst', 'ExpandableStringExpressionAst', 'VariableExpressionAst', 'PipelineAst', 'SubExpressionAst')) { continue }
        if ($tn -eq 'PipelineAst' -and $node.PipelineElements.Count -lt 2) { continue }
        if ($tn -eq 'VariableExpressionAst') {
            # Solo lecturas: nunca el destino de una asignacion ni interpolaciones
            $pp = $node.Parent
            if (($pp -is [System.Management.Automation.Language.AssignmentStatementAst] -and $pp.Left.Extent.StartOffset -eq $node.Extent.StartOffset) -or
                $pp -is [System.Management.Automation.Language.ParameterAst] -or $pp -is [System.Management.Automation.Language.ForEachStatementAst] -or
                $pp -is [System.Management.Automation.Language.ExpandableStringExpressionAst] -or $pp -is [System.Management.Automation.Language.UnaryExpressionAst] -or
                ($pp -is [System.Management.Automation.Language.ConvertExpressionAst] -and $pp.Parent -is [System.Management.Automation.Language.AssignmentStatementAst])) { continue }
        }
        $val = Get-BHPsAstValue $node $st
        if ($null -eq $val -or ($tn -eq 'VariableExpressionAst' -and $val.ContainsKey('Env'))) { continue }
        $v = $val.V
        $asText = $null
        if ($v -is [string]) { $asText = $v }
        elseif ($v -is [char]) { $asText = [string]$v }
        elseif ($v -is [array] -and $v.Length -gt 0 -and $v.Length -le 2097152) {
            if ($v[0] -is [char]) { $asText = -join $v }
            elseif ($v -is [byte[]] -and $tn -ne 'VariableExpressionAst') {
                $pt = ConvertFrom-BHPayloadBytes -Bytes $v -Ctx $Ctx -Origin 'Base64/bytes en PowerShell'
                if (-not [string]::IsNullOrWhiteSpace($pt)) { $st.Nested.Add($pt); $asText = $pt }
            }
        }
        if ($null -eq $asText -or $asText.Length -gt 2097152) { continue }
        $lit = ConvertTo-BHPsLiteral $asText
        if ($lit -ne $node.Extent.Text) {
            $repl.Add(@($node.Extent.StartOffset, $node.Extent.EndOffset, $lit))
            if ($asText.Length -ge 12 -and -not [string]::IsNullOrEmpty($psNestedRx) -and $asText -imatch $psNestedRx) { $st.Nested.Add($asText) }
        }
        $coveredUntil = $node.Extent.EndOffset
    }

    $sb = New-Object System.Text.StringBuilder
    $pos = 0
    foreach ($r in (Get-BHSortedReplacements $repl)) {
        if ($r[0] -lt $pos) { continue }
        $null = $sb.Append($safe.Substring($pos, $r[0] - $pos)).Append($r[2])
        $pos = $r[1]
    }
    $null = $sb.Append($safe.Substring($pos))
    $result = $sb.ToString().Replace($markA, 'u').Replace($markB, 'c')

    if ($ticks -ge 2) { Add-BHDeobfuscationTechnique $Ctx 'PS_TICKS' ("Comillas invertidas intercaladas en palabras de PowerShell ({0})" -f $ticks) 25 }
    if ($st.CharCasts -ge 3) { Add-BHDeobfuscationTechnique $Ctx 'PS_CHAR' ("Texto construido con [char] ({0} conversiones)" -f $st.CharCasts) 35 }
    # Union en mitad de palabra (Wri + te): una concatenacion normal une frases o rutas, no silabas
    $pieces = [regex]::Matches($Text, '[A-Za-z][\x27"]\s*\+\s*[\x27"](?=[A-Za-z])').Count
    if ($pieces -ge 2) { Add-BHDeobfuscationTechnique $Ctx 'PS_CONCAT' ("Cadenas troceadas y concatenadas ({0} uniones)" -f $pieces) 35 }
    if ($st.Used.ContainsKey('FORMAT')) { Add-BHDeobfuscationTechnique $Ctx 'PS_FORMAT' 'Cadena reordenada con el operador -f' 30 }
    if ($st.Used.ContainsKey('REVERSE')) { Add-BHDeobfuscationTechnique $Ctx 'PS_REVERSE' 'Cadena escrita al reves' 30 }
    if ($st.Used.ContainsKey('XOR') -and $st.Nested.Count -gt 0) { Add-BHDeobfuscationTechnique $Ctx 'PS_XOR' 'Cadena cifrada con XOR resuelta en memoria' 35 }
    if ($st.Used.ContainsKey('REPLACE') -and $st.Nested.Count -gt 0) { Add-BHDeobfuscationTechnique $Ctx 'PS_REPLACE' 'Relleno basura retirado con -replace' 25 }
    if ($st.Used.ContainsKey('B64')) { Add-BHDeobfuscationTechnique $Ctx 'BASE64' 'Payload PowerShell/Script codificado en Base64 (-EncodedCommand / FromBase64String)' 30 }
    $density = 0.0
    if ($Text.Length -ge 120) { $density = [double][regex]::Matches($Text, '[^\w\s]').Count / [double]$Text.Length }
    if ($dynamicExec -gt 0 -and ($Ctx.Score -gt 0 -or $density -gt 0.30)) { Add-BHDeobfuscationUnresolved $Ctx ("PowerShell ejecuta {0} texto(s) que solo existen en tiempo de ejecucion (Invoke-Expression)" -f $dynamicExec) }
    if ($density -gt 0.45) { Add-BHDeobfuscationTechnique $Ctx 'SYMBOLS' ("Densidad anormal de simbolos ({0:P0})" -f $density) 25 }
    if ($st.Used.ContainsKey('DYN_CMD') -and $Ctx.Score -gt 0) { Add-BHDeobfuscationUnresolved $Ctx 'Orden de PowerShell cuyo nombre solo se conoce en tiempo de ejecucion' }
    foreach ($nx in $st.Nested) { if ($nx.Length -ge 6) { $Ctx.Payloads.Add([PSCustomObject]@{ Text = $nx; Lang = 'auto'; Kind = 'Cadena ejecutada o resuelta en PowerShell' }) } }
    return $result
}

# ---------------------------------------------------------------------------------------------------------------------
# Evaluador de expresiones constantes de VBScript y JScript
# ---------------------------------------------------------------------------------------------------------------------

function ConvertFrom-BHJsString {
    param([string]$Body)
    return [regex]::Replace($Body, '\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|u\{([0-9A-Fa-f]{1,5})\}|([0-7]{1,3})|(\r?\n)|(.))', [System.Text.RegularExpressions.MatchEvaluator] {
        param($m)
        if ($m.Groups[1].Success) { return [string][char][Convert]::ToInt32($m.Groups[1].Value, 16) }
        if ($m.Groups[2].Success) { return [string][char][Convert]::ToInt32($m.Groups[2].Value, 16) }
        if ($m.Groups[3].Success) { try { return [char]::ConvertFromUtf32([Convert]::ToInt32($m.Groups[3].Value, 16)) } catch { return $m.Value } }
        if ($m.Groups[4].Success) { return [string][char][Convert]::ToInt32($m.Groups[4].Value, 8) }
        if ($m.Groups[5].Success) { return '' }
        switch -CaseSensitive ($m.Groups[6].Value) { 'n' { return "`n" } 'r' { return "`r" } 't' { return "`t" } 'b' { return "`b" } 'v' { return "`v" } 'f' { return "`f" } }
        return $m.Groups[6].Value
    })
}

function Get-BHWshPrimary {
    param($P)
    if ($P.I -ge $P.T.Count) { return $null }
    $t = $P.T[$P.I]
    $js = $P.Js
    $res = $null
    switch ($t.K) {
        's' { $P.I++; $res = @{ V = $t.V } }
        'n' { $P.I++; $res = @{ V = $t.V } }
        'o' {
            if ($t.V -eq '(') {
                $P.I++
                $res = Get-BHWshExpr $P 0
                if ($null -eq $res -or $P.I -ge $P.T.Count -or $P.T[$P.I].V -ne ')') { return $null }
                $P.I++
            }
            elseif ($t.V -eq '-') { $P.I++; $x = Get-BHWshPrimary $P; if ($null -eq $x -or $x.V -is [string] -or $x.V -is [array]) { return $null }; return @{ V = - $x.V } }
            elseif ($js -and $t.V -eq '[') {
                $P.I++
                $acc = New-Object System.Collections.Generic.List[object]
                while ($P.I -lt $P.T.Count -and $P.T[$P.I].V -ne ']') {
                    $x = Get-BHWshExpr $P 0
                    if ($null -eq $x) { return $null }
                    $acc.Add($x.V)
                    if ($P.I -lt $P.T.Count -and $P.T[$P.I].K -eq 'o' -and $P.T[$P.I].V -eq ',') { $P.I++ }
                }
                if ($P.I -ge $P.T.Count) { return $null }
                $P.I++
                $res = @{ V = $acc.ToArray() }
            }
            else { return $null }
        }
        'i' {
            $name = [string]$t.V; $low = $name.ToLowerInvariant()
            $key = if ($js) { $name } else { $low }
            $callNext = ($P.I + 1 -lt $P.T.Count -and $P.T[$P.I + 1].K -eq 'o' -and $P.T[$P.I + 1].V -eq '(')
            if ($js -and $name -ceq 'String' -and $P.I + 3 -lt $P.T.Count -and $P.T[$P.I + 1].V -eq '.' -and $P.T[$P.I + 2].V -ceq 'fromCharCode') {
                $P.I += 3
                $a = Get-BHWshArgs $P
                if ($null -eq $a) { return $null }
                $P.Used['CHR'] = [int]$P.Used['CHR'] + @($a.V).Count
                $res = @{ V = (-join @($a.V | ForEach-Object { [char][int]$_ })) }
            }
            elseif ($P.Vars.ContainsKey($key) -and -not $callNext) { $P.I++; $res = @{ V = $P.Vars[$key] } }
            elseif (-not $js -and $low -in @('vbcrlf', 'vbnewline')) { $P.I++; $res = @{ V = "`r`n" } }
            elseif (-not $js -and $low -eq 'vblf') { $P.I++; $res = @{ V = "`n" } }
            elseif (-not $js -and $low -eq 'vbtab') { $P.I++; $res = @{ V = "`t" } }
            elseif ($callNext -and (($js -and $name -cin @('unescape', 'decodeURIComponent', 'decodeURI', 'atob', 'parseInt', 'Number')) -or (-not $js -and $low -in @('chr', 'chrw', 'chrb', 'strreverse', 'replace', 'mid', 'left', 'right', 'lcase', 'ucase', 'cstr', 'cint', 'clng', 'trim', 'join', 'split', 'array', 'len', 'asc', 'hex', 'space')))) {
                $P.I++
                $a = Get-BHWshArgs $P
                if ($null -eq $a) { return $null }
                $v = @($a.V)
                $r = $null
                switch ($low) {
                    { $_ -in @('chr', 'chrw', 'chrb') } { $r = [string][char][int]$v[0]; if ([char]::IsLetterOrDigit($r[0])) { $P.Used['CHR'] = [int]$P.Used['CHR'] + 1 } }
                    'strreverse' { $P.Used['REVERSE'] = 1; $c = ([string]$v[0]).ToCharArray(); [System.Array]::Reverse($c); $r = -join $c }
                    'replace' { if ($v.Count -ge 3 -and ([string]$v[1]).Length -gt 0) { if ([regex]::Matches([string]$v[0], [regex]::Escape([string]$v[1])).Count -ge 2) { $P.Used['REPLACE'] = 1 }; $r = ([string]$v[0]).Replace([string]$v[1], [string]$v[2]) } }
                    'mid' { $s0 = [int]$v[1] - 1; if ($s0 -lt ([string]$v[0]).Length) { $r = if ($v.Count -ge 3) { ([string]$v[0]).Substring($s0, [Math]::Min([int]$v[2], ([string]$v[0]).Length - $s0)) } else { ([string]$v[0]).Substring($s0) } } else { $r = '' } }
                    'left' { $r = ([string]$v[0]).Substring(0, [Math]::Min([int]$v[1], ([string]$v[0]).Length)) }
                    'right' { $sx = [string]$v[0]; $r = $sx.Substring([Math]::Max(0, $sx.Length - [int]$v[1])) }
                    'lcase' { $r = ([string]$v[0]).ToLowerInvariant() }
                    'ucase' { $r = ([string]$v[0]).ToUpperInvariant() }
                    'trim' { $r = ([string]$v[0]).Trim() }
                    'cstr' { $r = [string]$v[0] }
                    'space' { if ([int]$v[0] -lt 5000) { $r = ' ' * [int]$v[0] } }
                    { $_ -in @('cint', 'clng', 'number') } { $r = [double]$v[0] }
                    'len' { $r = ([string]$v[0]).Length }
                    'asc' { $r = [int]([string]$v[0])[0] }
                    'hex' { $r = ([int]$v[0]).ToString('X') }
                    'array' { $r = $v }
                    'join' { if ($v.Count -ge 1 -and $a.V[0] -is [array]) { $r = $a.V[0] -join $(if ($v.Count -ge 2) { [string]$a.V[1] } else { ' ' }) } }
                    'split' { if ($v.Count -ge 2) { $r = [string[]]([string]$v[0]).Split([string[]]@([string]$v[1]), [System.StringSplitOptions]::None) } }
                    { $_ -in @('unescape', 'decodeuricomponent', 'decodeuri') } {
                        $P.Used['ESCAPE'] = 1
                        $u = [regex]::Replace([string]$v[0], '%u([0-9A-Fa-f]{4})', { param($mm) [string][char][Convert]::ToInt32($mm.Groups[1].Value, 16) })
                        $r = [System.Uri]::UnescapeDataString($u)
                    }
                    'atob' { $b = ConvertFrom-BHBase64Safe -Text ([string]$v[0]); if ($null -ne $b) { $P.Used['B64'] = 1; $r = [System.Text.Encoding]::GetEncoding(28591).GetString($b) } }
                    'parseint' { $sx = [string]$v[0]; $bs = if ($v.Count -ge 2) { [int]$v[1] } else { 10 }; $r = if ($sx -match '^0x') { [Convert]::ToInt32($sx, 16) } elseif ($bs -in @(2, 8, 10, 16)) { [Convert]::ToInt32($sx, $bs) } else { $null } }
                }
                if ($null -eq $r) { return $null }
                $res = @{ V = $r }
            }
            else { return $null }
        }
        default { return $null }
    }
    if ($null -eq $res) { return $null }

    # Sufijos de JScript: [n], .length y metodos de texto
    while ($js -and $P.I -lt $P.T.Count -and $P.T[$P.I].K -eq 'o' -and $P.T[$P.I].V -in @('.', '[')) {
        $save = $P.I
        $method = ''
        if ($P.T[$P.I].V -eq '[') {
            $P.I++
            $ix = Get-BHWshExpr $P 0
            if ($null -eq $ix -or $P.I -ge $P.T.Count -or $P.T[$P.I].V -ne ']') { $P.I = $save; break }
            $P.I++
            if ($ix.V -is [string]) { $method = $ix.V }
            else {
                $n = [int]$ix.V
                if (($res.V -isnot [array] -and $res.V -isnot [string]) -or $n -lt 0 -or $n -ge $res.V.Length) { $P.I = $save; break }
                $e = $res.V[$n]
                $res = @{ V = $(if ($e -is [char]) { [string]$e } else { $e }) }
                continue
            }
        }
        else {
            if ($P.I + 1 -ge $P.T.Count -or $P.T[$P.I + 1].K -ne 'i') { break }
            $method = [string]$P.T[$P.I + 1].V
            $P.I += 2
        }
        if ($method -ceq 'length') { $res = @{ V = $res.V.Length }; continue }
        if ($P.I -ge $P.T.Count -or $P.T[$P.I].V -ne '(') { $P.I = $save; break }
        $a = Get-BHWshArgs $P
        if ($null -eq $a) { $P.I = $save; break }
        $v = @($a.V)
        $o = $res.V; $r = $null
        try {
            switch -CaseSensitive ($method) {
                'split' { if ($o -is [string]) { $r = if ($v.Count -eq 0) { , $o } elseif ([string]$v[0] -eq '') { [string[]]@($o.ToCharArray() | ForEach-Object { [string]$_ }) } else { [string[]]$o.Split([string[]]@([string]$v[0]), [System.StringSplitOptions]::None) } } }
                'reverse' { if ($o -is [array]) { $P.Used['REVERSE'] = 1; $r = $o.Clone(); [System.Array]::Reverse($r) } }
                'join' { if ($o -is [array]) { $r = $o -join $(if ($v.Count -gt 0) { [string]$v[0] } else { ',' }) } }
                'replace' { if ($o -is [string] -and $v.Count -ge 2 -and $v[0] -is [hashtable]) { $P.Used['REPLACE'] = 1; $r = if ($v[0].F -match 'g') { (Get-BHSafeRegex $v[0].P ($v[0].F -match 'i')).Replace($o, [string]$v[1]) } else { (Get-BHSafeRegex $v[0].P ($v[0].F -match 'i')).Replace($o, [string]$v[1], 1) } } elseif ($o -is [string] -and $v.Count -ge 2 -and ([string]$v[0]).Length -gt 0) { $ixp = $o.IndexOf([string]$v[0]); $r = if ($ixp -ge 0) { $o.Remove($ixp, ([string]$v[0]).Length).Insert($ixp, [string]$v[1]) } else { $o } } }
                'charAt' { $r = [string]([string]$o)[[int]$v[0]] }
                'charCodeAt' { $r = [int]([string]$o)[[int]$v[0]] }
                'substring' { $s1 = [int]$v[0]; $s2 = if ($v.Count -ge 2) { [int]$v[1] } else { $o.Length }; $r = ([string]$o).Substring($s1, [Math]::Max(0, [Math]::Min($s2, $o.Length) - $s1)) }
                'substr' { $s1 = [int]$v[0]; if ($s1 -lt 0) { $s1 = [Math]::Max(0, $o.Length + $s1) }; $l1 = if ($v.Count -ge 2) { [int]$v[1] } else { $o.Length }; $r = ([string]$o).Substring($s1, [Math]::Min($l1, $o.Length - $s1)) }
                'slice' { if ($o -is [string]) { $s1 = if ($v.Count -ge 1) { [int]$v[0] } else { 0 }; $s2 = if ($v.Count -ge 2) { [int]$v[1] } else { $o.Length }; if ($s1 -lt 0) { $s1 += $o.Length }; if ($s2 -lt 0) { $s2 += $o.Length }; $r = $o.Substring($s1, [Math]::Max(0, $s2 - $s1)) } }
                'toLowerCase' { $r = ([string]$o).ToLowerInvariant() }
                'toUpperCase' { $r = ([string]$o).ToUpperInvariant() }
                'toString' { $r = [string]$o }
                'trim' { $r = ([string]$o).Trim() }
                'concat' { $r = [string]$o + (-join $v) }
            }
        }
        catch { $r = $null }
        if ($null -eq $r) { $P.I = $save; break }
        $res = @{ V = $r }
    }
    return $res
}

function Get-BHWshArgs {
    param($P)
    # Se espera '(' en la posicion actual
    $P.I++
    $acc = New-Object System.Collections.Generic.List[object]
    while ($P.I -lt $P.T.Count) {
        $t = $P.T[$P.I]
        if ($t.K -eq 'o' -and $t.V -eq ')') { $P.I++; return @{ V = $acc.ToArray() } }
        if ($t.K -eq 'r') { $acc.Add($t.V); $P.I++ }
        else {
            $x = Get-BHWshExpr $P 0
            if ($null -eq $x) { return $null }
            $acc.Add($x.V)
        }
        if ($P.I -lt $P.T.Count -and $P.T[$P.I].K -eq 'o' -and $P.T[$P.I].V -eq ',') { $P.I++ }
        elseif ($P.I -ge $P.T.Count -or $P.T[$P.I].V -ne ')') { return $null }
    }
    return $null
}

function Get-BHWshExpr {
    param($P, [int]$MinPrec)
    if ($P.D -gt 120) { return $null }
    $P.D++
    try {
        $l = Get-BHWshPrimary $P
        if ($null -eq $l) { return $null }
        while ($P.I -lt $P.T.Count) {
            $t = $P.T[$P.I]
            if ($t.K -ne 'o' -and -not ($t.K -eq 'i' -and -not $P.Js -and [string]$t.V -iin @('xor', 'mod', 'and', 'or'))) { break }
            $op = ([string]$t.V).ToLowerInvariant()
            $prec = switch ($op) { '*' { 6 } '/' { 6 } '\' { 6 } '%' { 6 } 'mod' { 6 } '+' { 5 } '-' { 5 } '&' { if ($P.Js) { 3 } else { 4 } } '^' { if ($P.Js) { 2 } else { 7 } } 'xor' { 2 } '|' { 1 } 'and' { 3 } 'or' { 1 } default { -1 } }
            if ($prec -lt 0 -or $prec -lt $MinPrec) { break }
            $save = $P.I
            $P.I++
            $r = Get-BHWshExpr $P ($prec + 1)
            if ($null -eq $r) { $P.I = $save; break }
            $a = $l.V; $b = $r.V
            if ($a -is [array] -or $b -is [array] -or $a -is [hashtable] -or $b -is [hashtable]) { $P.I = $save; break }
            $v = $null
            try {
                if (($op -eq '&' -and -not $P.Js) -or ($op -eq '+' -and ($a -is [string] -or $b -is [string]))) {
                    if ((([string]$a).Length + ([string]$b).Length) -gt $Script:BHDeobfMaxTextLength) { return $null }
                    $P.Used['CONCAT'] = [int]$P.Used['CONCAT'] + 1
                    $v = [string]$a + [string]$b
                }
                else {
                    $v = switch ($op) { '+' { [double]$a + [double]$b } '-' { [double]$a - [double]$b } '*' { [double]$a * [double]$b } '/' { [double]$a / [double]$b } '\' { [Math]::Truncate([double]$a / [double]$b) } '%' { [double]$a % [double]$b } 'mod' { [double]$a % [double]$b } '&' { [long]$a -band [long]$b } '|' { [long]$a -bor [long]$b } 'and' { [long]$a -band [long]$b } 'or' { [long]$a -bor [long]$b } 'xor' { [long]$a -bxor [long]$b } '^' { if ($P.Js) { [long]$a -bxor [long]$b } else { [Math]::Pow([double]$a, [double]$b) } } }
                }
            }
            catch { $P.I = $save; break }
            $l = @{ V = $v }
        }
        return $l
    }
    catch { return $null }
    finally { $P.D-- }
}

function Resolve-BHWshLayer {
    param([string]$Text, $Ctx, [bool]$Js)

    $src = if ($Js) { $Text } else { [regex]::Replace($Text, '(?m)[ \t]+_[ \t]*\r?\n', ' ') }
    $rx = if ($Js) {
        '(?<s>"(?:\\[\s\S]|[^"\\\r\n])*"|''(?:\\[\s\S]|[^''\\\r\n])*''|`(?:\\[\s\S]|[^`\\$])*`)|(?<c>//[^\r\n]*|/\*[\s\S]*?\*/)|(?<r>(?<=[(,=]\s*)/(?![*/])(?:\\.|\[[^\]\r\n]*\]|[^/\r\n\\])+/[gimuy]*)|(?<n>0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?)|(?<i>[A-Za-z_$][\w$]*)|(?<l>\r?\n|;)|(?<o>[^\s])'
    }
    else {
        '(?<s>"(?:[^"\r\n]|"")*")|(?<c>''[^\r\n]*)|(?<n>&[hH][0-9a-fA-F]+&?|\d+(?:\.\d+)?)|(?<i>[A-Za-z_]\w*)|(?<l>\r?\n|:)|(?<o>[^\s])'
    }
    $tokens = New-Object System.Collections.Generic.List[object]
    foreach ($m in [regex]::Matches($src, $rx)) {
        if ($m.Groups['c'].Success) { continue }
        $k = ''; $v = $m.Value
        if ($m.Groups['s'].Success) {
            $k = 's'
            $body = $v.Substring(1, $v.Length - 2)
            $v = if ($Js) { if ($body.IndexOf('\') -ge 0) { ConvertFrom-BHJsString $body } else { $body } } else { $body.Replace('""', '"') }
        }
        elseif ($m.Groups['n'].Success) {
            $k = 'n'
            $v = try {
                if ($v -match '^(?:0[xX]|&[hH])([0-9a-fA-F]+)') { if ($Matches[1].Length -gt 15) { 0.0 } else { [double][Convert]::ToInt64($Matches[1], 16) } }
                else { [double]::Parse($v, [System.Globalization.CultureInfo]::InvariantCulture) }
            } catch { 0.0 }
        }
        elseif ($m.Groups['i'].Success) { $k = 'i' }
        elseif ($m.Groups['l'].Success) { $k = 'l' }
        elseif ($Js -and $m.Groups['r'].Success) { $k = 'r'; $ls = $v.LastIndexOf('/'); $v = @{ P = $v.Substring(1, $ls - 1); F = $v.Substring($ls + 1) } }
        else { $k = 'o' }
        $tokens.Add(@{ K = $k; V = $v; S = $m.Index; E = ($m.Index + $m.Length) })
    }

    $P = @{ T = $tokens; I = 0; D = 0; Js = $Js; Vars = @{}; Used = @{ CHR = 0; CONCAT = 0 } }
    $repl = New-Object System.Collections.Generic.List[object]
    $i = 0
    $steps = 0
    while ($i -lt $tokens.Count) {
        $steps++
        if (($steps % 200) -eq 0 -and -not (Test-BHDeobfuscationBudget $Ctx)) { break }
        $t = $tokens[$i]
        # Asignacion de variable: nombre = expresion constante
        if ($t.K -eq 'i' -and ($i + 2) -lt $tokens.Count -and $tokens[$i + 1].K -eq 'o') {
            $prevTok = if ($i -gt 0) { $tokens[$i - 1] } else { $null }
            $atStart = ($null -eq $prevTok -or $prevTok.K -eq 'l' -or ($prevTok.K -eq 'o' -and $prevTok.V -in @('{', '}', ',', ')')) -or ($prevTok.K -eq 'i' -and [string]$prevTok.V -iin @('var', 'let', 'const', 'then', 'else')))
            $isPlus = ($Js -and $tokens[$i + 1].V -eq '+' -and $tokens[$i + 2].V -eq '=')
            $isEq = ($tokens[$i + 1].V -eq '=' -and -not ($tokens[$i + 2].K -eq 'o' -and $tokens[$i + 2].V -eq '='))
            if ($atStart -and ($isEq -or $isPlus)) {
                $vn = if ($Js) { [string]$t.V } else { ([string]$t.V).ToLowerInvariant() }
                $from = if ($isPlus) { $i + 3 } else { $i + 2 }
                $P.I = $from
                $val = Get-BHWshExpr $P 0
                $ended = ($null -ne $val) -and ($P.I -ge $tokens.Count -or $tokens[$P.I].K -eq 'l' -or ($Js -and $tokens[$P.I].K -eq 'o' -and $tokens[$P.I].V -in @(',', '}')) -or ($Js -and $tokens[$P.I].K -eq 'i'))
                if ($ended) {
                    if ($isPlus) {
                        if ($P.Vars.ContainsKey($vn) -and $P.Vars[$vn] -is [string]) {
                            $combWsh = $P.Vars[$vn] + [string]$val.V
                            if ($combWsh.Length -le $Script:BHDeobfMaxTextLength) { $P.Vars[$vn] = $combWsh }
                            else { $null = $P.Vars.Remove($vn); Add-BHDeobfuscationUnresolved $Ctx '[BH-1606] Cadena WSH/JS supera el limite seguro de 6 MB' }
                        }
                    }
                    else { $P.Vars[$vn] = $val.V }
                    if ($val.V -is [string] -and ($P.I - $from) -ge 2) { $repl.Add(@($tokens[$from].S, $tokens[$P.I - 1].E, [string]$val.V)) }
                    $i = [Math]::Max($P.I, $i + 1)
                    continue
                }
                $P.Vars.Remove($vn)
                $i = $from
                continue
            }
        }
        $prevKind = if ($i -gt 0) { $tokens[$i - 1] } else { $null }
        $isCallParen = ($null -ne $prevKind -and ($prevKind.K -in @('i', 's') -or ($prevKind.K -eq 'o' -and $prevKind.V -in @(')', ']'))))
        if ($t.K -in @('s', 'i') -or ($t.K -eq 'o' -and $t.V -in @('(', '[') -and -not $isCallParen)) {
            $P.I = $i
            $val = Get-BHWshExpr $P 0
            if ($null -ne $val -and $val.V -is [string] -and (($P.I - $i) -ge 2 -or $t.K -eq 'i')) {
                $repl.Add(@($t.S, $tokens[$P.I - 1].E, [string]$val.V))
                $i = $P.I
                continue
            }
            if ($null -ne $val -and $val.V -is [string] -and $Js -and $src.Substring($t.S, $t.E - $t.S) -match '\\(x|u)[0-9A-Fa-f]{2}') {
                $P.Used['ESCAPE'] = 1
                $repl.Add(@($t.S, $t.E, [string]$val.V))
            }
        }
        $i++
    }

    $sb = New-Object System.Text.StringBuilder
    $wshNestedRx = [string](Get-BHDeobfuscationPatterns).WshNestedPattern
    $pos = 0
    foreach ($r in (Get-BHSortedReplacements $repl)) {
        if ($r[0] -lt $pos) { continue }
        $null = $sb.Append($src.Substring($pos, $r[0] - $pos)).Append('"').Append($(if ($Js) { $r[2] } else { $r[2].Replace('"', '""') })).Append('"')
        $pos = $r[1]
        if ($r[2].Length -ge 12 -and -not [string]::IsNullOrEmpty($wshNestedRx) -and $r[2] -imatch $wshNestedRx) {
            $Ctx.Payloads.Add([PSCustomObject]@{ Text = $r[2]; Lang = 'auto'; Kind = 'Cadena resuelta en VBScript/JScript' })
        }
    }
    $null = $sb.Append($src.Substring($pos))

    if ($P.Used['CHR'] -ge 4) { Add-BHDeobfuscationTechnique $Ctx 'WSH_CHR' ("Texto construido con Chr()/fromCharCode ({0} caracteres)" -f $P.Used['CHR']) 35 }
    if ($P.Used.ContainsKey('REVERSE')) { Add-BHDeobfuscationTechnique $Ctx 'WSH_REVERSE' 'Cadena escrita al reves (StrReverse / reverse)' 30 }
    if ($P.Used.ContainsKey('ESCAPE')) { Add-BHDeobfuscationTechnique $Ctx 'WSH_ESCAPE' 'Cadena codificada con secuencias de escape (\x, \u, %)' 25 }
    if ($P.Used.ContainsKey('REPLACE') -and $repl.Count -gt 0) { Add-BHDeobfuscationTechnique $Ctx 'WSH_REPLACE' 'Relleno basura retirado con Replace' 20 }
    $shortPieces = [regex]::Matches($src, '[A-Za-z]["'']\s*[&+]\s*["''](?=[A-Za-z])').Count
    if ($shortPieces -ge 3) { Add-BHDeobfuscationTechnique $Ctx 'WSH_CONCAT' ("Cadenas troceadas y concatenadas ({0} uniones)" -f $shortPieces) 25 }
    if ($Js -and [regex]::Matches($src, '_0x[0-9a-fA-F]{3,}').Count -ge 10) {
        Add-BHDeobfuscationTechnique $Ctx 'JS_OBFUSCATOR' 'Nombres generados por un ofuscador de JavaScript (_0x...)' 35
        if ($sb.ToString() -match '_0x[0-9a-fA-F]{3,}\s*\(\s*["'']?0?x?[0-9a-fA-F]+') { Add-BHDeobfuscationUnresolved $Ctx 'Tabla de cadenas de JavaScript con indice calculado en tiempo de ejecucion' }
    }
    $dyn = if ($Js) { '(?i)(?<![\w.])(eval|Function)\s*\(\s*[^"'')\s]' } else { '(?i)(?<![\w.])(execute|executeglobal|eval)\b[ \t]*\(?[ \t]*[A-Za-z_]' }
    # Sin comentarios ni textos: la palabra Execute dentro de una cadena no ejecuta nada
    $codeOnly = [regex]::Replace($sb.ToString(), $(if ($Js) { '//[^\r\n]*|/\*[\s\S]*?\*/' } else { '"(?:[^"\r\n]|"")*"|''[^\r\n]*' }), $(if ($Js) { '' } else { '_' }))
    if ([regex]::IsMatch($codeOnly, $dyn)) {
        Add-BHDeobfuscationTechnique $Ctx 'WSH_DYNAMIC' 'Ejecucion de codigo generado en tiempo de ejecucion (Execute/eval)' 20
        Add-BHDeobfuscationUnresolved $Ctx 'Codigo VBScript/JScript que solo existe en tiempo de ejecucion (Execute/eval)'
    }
    return $sb.ToString()
}

# ---------------------------------------------------------------------------------------------------------------------
# Orquestacion por capas
# ---------------------------------------------------------------------------------------------------------------------

function Remove-BHSignatureBlock {
    <#
    .SYNOPSIS
        Retira el bloque Authenticode de un script solo si de verdad contiene una firma PKCS#7 completa.
        Si el bloque lleva otra cosa se conserva y se marca: es un escondite habitual para cargas.
    #>
    param([string]$Text, $Ctx)
    if ($Text -notmatch 'Begin signature block') { return $Text }
    $rx = '(?m)^[^\r\n]*Begin signature block[^\r\n]*\r?\n(?<b>(?:[^\r\n]*\r?\n)*?)[^\r\n]*End signature block[^\r\n]*'
    $sb = New-Object System.Text.StringBuilder
    $pos = 0
    foreach ($m in [regex]::Matches($Text, $rx)) {
        $b64 = [regex]::Replace($m.Groups['b'].Value, "(?m)^\s*(?:#|'' SIG ''|//|<!--|-->)\s*|\s", '')
        $bytes = ConvertFrom-BHBase64Safe -Text $b64
        $isPkcs7 = $false
        if ($null -ne $bytes -and $bytes.Length -gt 300 -and $bytes[0] -eq 0x30 -and $bytes[1] -eq 0x82) {
            $declared = ([int]$bytes[2] * 256) + [int]$bytes[3] + 4
            # OID 1.2.840.113549.1.7.2 (signedData) al principio y longitud coherente con lo declarado
            $isPkcs7 = ([System.BitConverter]::ToString($bytes, 4, 24).Contains('2A-86-48-86-F7-0D-01-07-02') -and [Math]::Abs($bytes.Length - $declared) -le 16)
        }
        $null = $sb.Append($Text.Substring($pos, $m.Index - $pos))
        if (-not $isPkcs7) {
            $null = $sb.Append($b64)
            Add-BHDeobfuscationTechnique $Ctx 'FAKE_SIGNATURE' 'Bloque de firma digital falso: no contiene un certificado' 35
        }
        $pos = $m.Index + $m.Length
    }
    $null = $sb.Append($Text.Substring($pos))
    return $sb.ToString()
}

function Get-BHScriptLanguage {
    param([string]$Text, [string]$SourceIdentifier = '')
    $ext = ''
    if ($SourceIdentifier -match '(\.[A-Za-z0-9]{1,5})$') { $ext = $Matches[1].ToLowerInvariant() }
    # El contenido manda sobre la extension cuando es inequivoco
    if ($Text -imatch '<script\b|<job\b|<hta:|<scriptlet\b') { return 'markup' }
    switch ($ext) {
        { $_ -in @('.cmd', '.bat') } { return 'cmd' }
        { $_ -in @('.ps1', '.psm1', '.psd1') } { return 'ps' }
        { $_ -in @('.vbs', '.vbe') } { return 'vbs' }
        { $_ -in @('.js', '.jse') } { return 'js' }
    }
    $head = if ($Text.Length -gt 30000) { $Text.Substring(0, 30000) } else { $Text }
    $lolbinRx = [string](Get-BHDeobfuscationPatterns).CmdlineLolbinPattern
    if ($head -match '^\s*"?(?:[A-Za-z]:\\[^"\r\n]{0,200}\\|%[^%]+%\\[^"\r\n]{0,200})?[^\s"\\/:*?<>|]{1,80}"?(\s|$)' -and $head -notmatch "`n\s*\S" -and -not [string]::IsNullOrEmpty($lolbinRx) -and $head -imatch $lolbinRx) { return 'cmdline' }
    $score = @{ cmd = 0; ps = 0; vbs = 0; js = 0 }
    $score.cmd += [regex]::Matches($head, '(?im)^\s*@?(echo|set|setlocal|goto|rem|call|if\s+(not\s+)?(exist|defined|errorlevel|"%))\b|%[^%\s]{1,60}%|^\s*:[A-Za-z_]\w*\s*$|^\s*::').Count
    $score.ps += [regex]::Matches($head, '(?i)\$[A-Za-z_{][\w:}]*|\[[A-Za-z.]+\]::|\b(invoke|new|get|set|start|out|write)-[a-z]+|-join\b|-bxor\b|\biex\b').Count
    $score.vbs += 2 * [regex]::Matches($head, '(?im)\b(createobject|chrw?\(|wscript\.|dim\s+\w|end\s+(if|sub|function)|strreverse|execute(global)?\b|on error resume next)').Count
    $score.js += 2 * [regex]::Matches($head, '(?i)\b(var|let|const)\s+[\w$]+\s*=|function\s*[\w$]*\s*\(|activexobject|fromcharcode|\beval\(|=>|\.split\(').Count
    $best = 'none'; $bestN = 0
    foreach ($k in @('ps', 'js', 'vbs', 'cmd')) { if ($score[$k] -gt $bestN) { $best = $k; $bestN = $score[$k] } }
    return $best
}

function Get-BHNestedCommands {
    # Ordenes anidadas: powershell -c, cmd /c, mshta vbscript:/javascript:, bloques <script>
    param([string]$Text)
    $list = New-Object System.Collections.Generic.List[PSObject]
    foreach ($m in @([regex]::Matches($Text, '(?im)\b(?:powershell|pwsh)(?:\.exe)?["'']?\s+(?<a>[^\r\n]{4,})') | Select-Object -First 25)) {
        $a = $m.Groups['a'].Value
        $mc = [regex]::Match($a, '(?i)(?:^|\s)[-/\u2013]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?\s+(?<b>.+)$')
        $body = if ($mc.Success) { $mc.Groups['b'].Value } else { [regex]::Replace($a, '(?i)^(?:\s*[-/](?:nop\w*|noni\w*|nol\w*|noe\w*|sta|mta|(?:ep|ex\w*)\s+\S+|w\w*\s+\S+|v\w*\s+\S+)\s*)+', '') }
        $body = $body.Trim()
        if ($body -match '^["''](.*)["'']') { $body = $Matches[1].Replace('\"', '"').Replace('""', '"') }
        if ($body.Length -ge 4 -and $body -notmatch '^[-/](e|f)') { $list.Add([PSCustomObject]@{ Text = $body; Lang = 'ps'; Kind = 'Orden PowerShell anidada' }) }
    }
    foreach ($m in @([regex]::Matches($Text, '(?im)\bcmd(?:\.exe)?["'']?\s+(?:/[a-z:]+\s*)*/[ckr]\s*(?<b>[^\r\n]{4,})') | Select-Object -First 25)) {
        $body = $m.Groups['b'].Value.Trim()
        if ($body -match '^"(.*)"\s*$') { $body = $Matches[1] }
        $delay = if ($m.Value -imatch '/v') { '/v:on ' } else { '' }
        $list.Add([PSCustomObject]@{ Text = $body; Lang = ('cmdinner' + $(if ($delay) { ':v' } else { '' })); Kind = 'Orden CMD anidada' })
    }
    foreach ($m in @([regex]::Matches($Text, '(?i)\b(?<l>vbscript|javascript):(?<b>[^\r\n]{6,})') | Select-Object -First 10)) {
        $unesc = try { [System.Uri]::UnescapeDataString($m.Groups['b'].Value) } catch { $m.Groups['b'].Value }
        $list.Add([PSCustomObject]@{ Text = $unesc; Lang = $(if ($m.Groups['l'].Value -ieq 'vbscript') { 'vbs' } else { 'js' }); Kind = 'Codigo en URL de script' })
    }
    return , $list
}

$Script:BHBehaviorSignatures = $null

function Get-BHBehaviorSignatures {
    # Las firmas de comportamiento son datos (config\BehaviorSignatures.psd1): asi se pueden revisar y ampliar sin tocar codigo
    if ($null -ne $Script:BHBehaviorSignatures) { return , $Script:BHBehaviorSignatures }
    $sigPath = Join-Path -Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) -ChildPath 'config\BehaviorSignatures.psd1'
    try {
        if (-not (Test-Path -LiteralPath $sigPath -PathType Leaf)) {
            throw ("Archivo no encontrado: {0}" -f $sigPath)
        }
        $data = Import-PowerShellDataFile -LiteralPath $sigPath -ErrorAction Stop
        if ($null -eq $data -or -not $data.ContainsKey('Signatures')) {
            throw ("Clave Signatures ausente en {0}" -f $sigPath)
        }
        $parsedSigs = New-Object System.Collections.Generic.List[object]
        foreach ($sDef in @($data.Signatures)) {
            if ($null -ne $sDef -and $sDef.ContainsKey('Code') -and $sDef.ContainsKey('Points') -and $sDef.ContainsKey('Description') -and $sDef.ContainsKey('Pattern')) {
                $parsedSigs.Add(@([string]$sDef.Code, [int]$sDef.Points, [string]$sDef.Description, [string]$sDef.Pattern))
            }
        }
        $Script:BHBehaviorSignatures = $parsedSigs.ToArray()
        return , $Script:BHBehaviorSignatures
    }
    catch {
        if (Get-Command -Name 'Write-BHError' -ErrorAction SilentlyContinue) {
            $null = Write-BHError -Code 'BH-1110' -Context $sigPath -ErrorObject $_ -AuditModule 'deobfuscation' -AuditFunction 'Get-BHBehaviorSignatures' -AuditAction 'Cargar config\BehaviorSignatures.psd1' -AuditStatus 'Failed' -TargetArtifact $sigPath -RecordIncompleteCoverage
        }
        return , @()
    }
}

function Get-BHScriptBehaviors {
    # Comportamientos observables en el texto ya resuelto. Cada uno lleva su puntuacion propia, separada de la ofuscacion.
    param([string]$Text, $Ctx = $null)
    $norm = [regex]::Replace($Text, '\^(?=[^\s])', '')
    $norm = [regex]::Replace($norm, '(?<=[A-Za-z0-9])"{1,2}(?=[A-Za-z0-9])', '')
    $defs = Get-BHBehaviorSignatures
    $hits = New-Object System.Collections.Generic.List[PSObject]
    foreach ($d in $defs) {
        $m = $null
        try { $m = (New-Object System.Text.RegularExpressions.Regex($d[3], [System.Text.RegularExpressions.RegexOptions]::Multiline, [TimeSpan]::FromSeconds(8))).Match($norm) }
        catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
            if ($null -ne $Ctx) { Add-BHDeobfuscationUnresolved $Ctx ("[BH-1606] Tiempo excedido al evaluar firma de comportamiento {0}" -f $d[0]) }
            continue
        }
        catch { continue }
        if ($null -ne $m -and $m.Success) {
            $s = [Math]::Max(0, $m.Index - 40)
            $ev = ($norm.Substring($s, [Math]::Min(220, $norm.Length - $s)) -replace '\s+', ' ').Trim()
            $hits.Add([PSCustomObject]@{ Code = $d[0]; Points = [int]$d[1]; Description = $d[2]; Evidence = $ev })
        }
    }
    return , $hits
}

function Invoke-BHScriptDeobfuscation {
    <#
    .SYNOPSIS
        Desofusca estaticamente un script o linea de comandos (max. 5 capas) sin ejecutar nada.
        ObfuscationScore mide solo la ofuscacion; BehaviorScore mide lo que hace el texto ya resuelto, de modo que un
        script de administracion normal no se marca como ofuscado por usar 'timeout' o 'taskkill'.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyString()]
        [string]$RawContent = '',

        [Parameter(Mandatory = $false)]
        [string]$SourceIdentifier = 'InlineCommand',

        [Parameter(Mandatory = $false)]
        [switch]$FakeBomDetected,

        [Parameter(Mandatory = $false)]
        [int]$BudgetSeconds = 0,

        [Parameter(Mandatory = $false)]
        [switch]$NoAuditLog
    )

    $empty = [PSCustomObject]@{
        SourceIdentifier         = $SourceIdentifier
        IsObfuscated             = $false
        ObfuscationScore         = 0
        BehaviorScore            = 0
        TechniquesDetected       = @()
        BehaviorIndicators       = @()
        BehaviorDetails          = @()
        RemoteAccessTokens       = @()
        ExtractedUrls            = @()
        EmbeddedExecutables      = @()
        UnresolvedIndicators     = @()
        ResolutionStatus         = 'Sin contenido'
        LayersResolved           = 0
        DeobfuscatedText         = ''
        ExtractedPaths           = @()
        ExtractedDefenderTamper  = @()
        TargetsAntivirusOrScript = $false
    }
    if ([string]::IsNullOrWhiteSpace($RawContent)) { return $empty }

    $ctx = New-BHDeobfuscationContext -BudgetSeconds $BudgetSeconds
    $text0 = $RawContent.Replace([string][char]0, '')
    if ($FakeBomDetected) { Add-BHDeobfuscationTechnique $ctx 'FAKE_BOM' 'Marca UTF-16 falsa para que los editores muestren texto ilegible' 35 }
    if ($text0.Length -gt $Script:BHDeobfMaxTextLength) {
        Add-BHDeobfuscationUnresolved $ctx ("Script de {0} caracteres: solo se analiza el principio y el final" -f $text0.Length)
        $h = [int]($Script:BHDeobfMaxTextLength / 2)
        $text0 = $text0.Substring(0, $h) + "`r`n" + $text0.Substring($text0.Length - $h)
    }
    $zw = [regex]::Matches($text0, '[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]').Count
    if ($zw -gt 0) {
        if ($zw -ge 3) { Add-BHDeobfuscationTechnique $ctx 'INVISIBLE' ("Caracteres Unicode invisibles o de cambio de direccion ({0})" -f $zw) 30 }
        $text0 = [regex]::Replace($text0, '[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]', '')
    }
    try {
        $text0 = ConvertFrom-BHEncodedScript -Text $text0 -Ctx $ctx
        $text0 = Remove-BHSignatureBlock -Text $text0 -Ctx $ctx
    }
    catch {
        Add-BHDeobfuscationUnresolved $ctx ("[BH-1607] Error en preprocesado de script: {0}" -f $_.Exception.Message)
    }

    $queue = New-Object System.Collections.Generic.Queue[object]
    $queue.Enqueue([PSCustomObject]@{ Text = $text0; Lang = (Get-BHScriptLanguage -Text $text0 -SourceIdentifier $SourceIdentifier); Depth = 0; Kind = 'Original'; Vars = $null })
    $seen = @{}
    $resolvedLayers = New-Object System.Collections.Generic.List[PSObject]
    while ($queue.Count -gt 0) {
        $layer = $queue.Dequeue()
        $keyTxt = $layer.Text.Trim()
        if ($keyTxt.Length -lt 4 -or $seen.ContainsKey($keyTxt)) { continue }
        $seen[$keyTxt] = $true
        if ($layer.Depth -gt $Script:BHDeobfMaxLayers -or $resolvedLayers.Count -ge $Script:BHDeobfMaxLayerCount) {
            Add-BHDeobfuscationUnresolved $ctx ("Se alcanzo el limite de {0} capas anidadas: quedan capas sin abrir" -f $Script:BHDeobfMaxLayers)
            $resolvedLayers.Add([PSCustomObject]@{ Kind = ($layer.Kind + ' (SIN ABRIR)'); Depth = $layer.Depth; Text = $layer.Text })
            break
        }
        $lang = $layer.Lang
        if ($lang -eq 'auto') { $lang = Get-BHScriptLanguage -Text $layer.Text -SourceIdentifier '' }
        $ctx.Payloads.Clear()
        $ctx['LastCmdVars'] = $null
        $out = $layer.Text
        if (Test-BHDeobfuscationBudget $ctx) {
            try {
                switch -Regex ($lang) {
                    '^cmd$' { $out = Resolve-BHCmdLayer -Text $layer.Text -Ctx $ctx -IsFile $true -InheritedVars $layer.Vars }
                    '^cmdline$' { $out = Resolve-BHCmdLayer -Text $layer.Text -Ctx $ctx -IsFile $false -InheritedVars $layer.Vars }
                    '^cmdinner' { $out = Resolve-BHCmdLayer -Text $layer.Text -Ctx $ctx -IsFile $false -InheritedVars $layer.Vars -DelayedOn ($lang -match ':v') }
                    '^ps$' { $out = Resolve-BHPowerShellLayer -Text $layer.Text -Ctx $ctx }
                    '^vbs$' { $out = Resolve-BHWshLayer -Text $layer.Text -Ctx $ctx -Js $false }
                    '^js$' { $out = Resolve-BHWshLayer -Text $layer.Text -Ctx $ctx -Js $true }
                    '^markup$' {
                        $plain = [System.Net.WebUtility]::HtmlDecode($layer.Text)
                        foreach ($m in [regex]::Matches($plain, '(?is)<script\b(?<h>[^>]*)>(?<b>.*?)(</script>|$)')) {
                            $b = $m.Groups['b'].Value -replace '^\s*<!\[CDATA\[', '' -replace '\]\]>\s*$', ''
                            $sl = if ($m.Groups['h'].Value -imatch 'vbs') { 'vbs' } elseif ($m.Groups['h'].Value -imatch 'javascript|jscript') { 'js' } else { 'auto' }
                            $ctx.Payloads.Add([PSCustomObject]@{ Text = $b; Lang = $sl; Kind = 'Bloque <script>' })
                        }
                    }
                }
            }
            catch {
                # Un fallo del motor nunca puede traducirse en "script limpio"
                Add-BHDeobfuscationUnresolved $ctx ("[BH-1607] Fallo interno al resolver una capa {0}: {1}" -f $lang, $_.Exception.Message)
                $out = $layer.Text
            }
        }
        if ($null -eq $out) { $out = $layer.Text }
        $resolvedLayers.Add([PSCustomObject]@{ Kind = $layer.Kind; Depth = $layer.Depth; Text = $out })
        $cmdVars = $ctx['LastCmdVars']

        $next = New-Object System.Collections.Generic.List[PSObject]
        foreach ($p in $ctx.Payloads) { $next.Add($p) }
        try {
            foreach ($p in (Get-BHNestedCommands -Text $out)) { if ($p.Text.Trim() -ne $out.Trim()) { $next.Add($p) } }
        }
        catch {
            Add-BHDeobfuscationUnresolved $ctx ("[BH-1607] Error al extraer comandos anidados: {0}" -f $_.Exception.Message)
        }
        if (Test-BHDeobfuscationBudget $ctx) {
            try {
                foreach ($t in (Get-BHEncodedPayloads -Text $out -Ctx $ctx)) { $next.Add([PSCustomObject]@{ Text = $t; Lang = 'auto'; Kind = 'DECODED_BASE64' }) }
            }
            catch {
                Add-BHDeobfuscationUnresolved $ctx ("[BH-1607] Error al decodificar cargas incrustadas: {0}" -f $_.Exception.Message)
            }
        }
        foreach ($p in $next) {
            $queue.Enqueue([PSCustomObject]@{ Text = $p.Text; Lang = $p.Lang; Depth = ($layer.Depth + 1); Kind = $p.Kind; Vars = $cmdVars })
        }
        if ($queue.Count -eq 0) {
            try {
                $allNow = (@($resolvedLayers | ForEach-Object { $_.Text }) -join "`n")
                foreach ($t in (Get-BHAesStaticPayloads -AllText $allNow -Ctx $ctx)) { $queue.Enqueue([PSCustomObject]@{ Text = $t; Lang = 'auto'; Depth = ($layer.Depth + 1); Kind = 'DESCIFRADO_AES'; Vars = $null }) }
            }
            catch {
                Add-BHDeobfuscationUnresolved $ctx ("[BH-1607] Error al probar descifrado AES estatico: {0}" -f $_.Exception.Message)
            }
            $ctx.RawBlobs.Clear()
        }
    }

    # Texto final: capa principal y, detras, cada capa interior que aporte algo nuevo
    $finalSb = New-Object System.Text.StringBuilder
    if ($resolvedLayers.Count -eq 0) {
        $null = $finalSb.Append($text0)
    }
    else {
        $null = $finalSb.Append($resolvedLayers[0].Text)
        for ($i = 1; $i -lt $resolvedLayers.Count; $i++) {
            $lt = $resolvedLayers[$i].Text.Trim()
            if ($lt.Length -lt 4 -or $finalSb.ToString().IndexOf($lt, [System.StringComparison]::Ordinal) -ge 0) { continue }
            $null = $finalSb.Append(("`r`n[CAPA {0} - {1}]: " -f $resolvedLayers[$i].Depth, $resolvedLayers[$i].Kind)).Append($lt)
        }
    }
    $working = $finalSb.ToString()

    $behaviors = Get-BHScriptBehaviors -Text $working -Ctx $ctx
    $rawBehaviors = @{}
    foreach ($b in (Get-BHScriptBehaviors -Text $RawContent)) { $rawBehaviors[$b.Code] = $true }

    $deobfPat = Get-BHDeobfuscationPatterns
    # Criterio independiente del truco usado: si al resolver aparece algo sensible que no se leia en el original, estaba oculto
    $sensitive = @($deobfPat.SensitiveKeywords)
    $rawLow = $RawContent.ToLowerInvariant(); $workLow = $working.ToLowerInvariant()
    $revealed = New-Object System.Collections.Generic.List[string]
    foreach ($w in $sensitive) { if (-not [string]::IsNullOrEmpty($w) -and $workLow.Contains($w) -and -not $rawLow.Contains($w)) { $revealed.Add($w) } }
    foreach ($b in $behaviors) { if (-not $rawBehaviors.ContainsKey($b.Code)) { $revealed.Add($b.Code) } }
    if ($revealed.Count -gt 0) { Add-BHDeobfuscationTechnique $ctx 'REVEALED' ("Contenido sensible que no era visible en el original: {0}" -f ($revealed -join ', ')) 35 }

    # Directivas ocultas de manipulacion de Antivirus/Defender o sabotaje de scripts
    $defenderDirectives = New-Object System.Collections.Generic.List[string]
    $tamperRegexes = @($deobfPat.DefenderTamperRegexes)
    foreach ($tr in $tamperRegexes) {
        foreach ($th in [regex]::Matches($working, $tr, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
            $val = $th.Value.Trim()
            if (-not [string]::IsNullOrWhiteSpace($val) -and (-not $defenderDirectives.Contains($val)) -and $defenderDirectives.Count -lt 60) { $defenderDirectives.Add($val) }
        }
    }

    # Rutas reveladas (admite parentesis, tildes y otros alfabetos). Las variables de entorno se resuelven solo para buscar el archivo
    $forPaths = $working
    $isSyntheticDeobf = ((Test-Path -LiteralPath 'variable:Script:BHSession') -and $null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('UseSyntheticData').Count -gt 0 -and $Script:BHSession.UseSyntheticData)
    foreach ($envKey in @('APPDATA', 'LOCALAPPDATA', 'USERPROFILE', 'PROGRAMDATA', 'PUBLIC', 'TEMP', 'TMP', 'WINDIR', 'SYSTEMROOT', 'PROGRAMFILES', 'SYSTEMDRIVE')) {
        $envVal = if ($isSyntheticDeobf) { '' } else { [string][System.Environment]::GetEnvironmentVariable($envKey) }
        if ([string]::IsNullOrWhiteSpace($envVal)) {
            $envVal = switch ($envKey) { 'APPDATA' { 'C:\Users\usuario_estandar\AppData\Roaming' } 'LOCALAPPDATA' { 'C:\Users\usuario_estandar\AppData\Local' } 'USERPROFILE' { 'C:\Users\usuario_estandar' } { $_ -in @('TEMP', 'TMP') } { 'C:\Users\usuario_estandar\AppData\Local\Temp' } default { [string]$Script:BHDeobfEnvValues[$envKey] } }
        }
        $forPaths = [regex]::Replace($forPaths, ('%' + $envKey + '%|\$\{?env:' + $envKey + '\b\}?'), $envVal.Replace('$', '$$'), [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }
    $extractedPaths = New-Object System.Collections.Generic.List[string]
    $pathPattern = '"(?<p>[A-Za-z]:\\[^"<>|?*\r\n]{2,240})"|''(?<p>[A-Za-z]:\\[^''"<>|?*\r\n]{2,240})''|(?<![A-Za-z0-9])(?<p>[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n%;,&''=]{1,80}\\)*(?:[^\\/:*?"<>|\r\n%;,&''=]{1,100}?\.[A-Za-z0-9]{1,5}(?![A-Za-z0-9])|[^\\/:*?"<>|\r\n%;,&''=\s]{1,80}))'
    foreach ($pm in [regex]::Matches($forPaths, $pathPattern)) {
        $candidatePath = $pm.Groups['p'].Value.Trim().TrimEnd('"', '''', ';', ',', '.', ' ')
        if ($candidatePath.EndsWith(')') -and -not $candidatePath.Contains('(')) { $candidatePath = $candidatePath.TrimEnd(')') }
        if ($candidatePath.Length -ge 4 -and -not $extractedPaths.Contains($candidatePath) -and $extractedPaths.Count -lt 200) { $extractedPaths.Add($candidatePath) }
    }

    $urls = New-Object System.Collections.Generic.List[string]
    foreach ($um in [regex]::Matches($working, '(?i)\b(?:https?|ftp|wss?|tcp)://[^\s"''<>()|^`\]]{4,400}')) {
        $u = $um.Value.TrimEnd('.', ',', ';', ')', '}')
        if (-not $urls.Contains($u) -and $urls.Count -lt 100) { $urls.Add($u) }
    }
    $tokens = New-Object System.Collections.Generic.List[string]
    if (@($behaviors | Where-Object { $_.Code -in @('REMOTE_ACCESS_TOKEN', 'REMOTE_ACCESS_TOOL') }).Count -gt 0) {
        foreach ($tm in [regex]::Matches($working, '(?i)(?<![\w-])--?(?:token|auth-?token|auth-?key|access-?key|setup-?key|connect-?key|enroll-?key|id|key|session|secret|password|peer|authkey)(?:[=\s:]+)["'']?([^\s"''<>&|]{3,})')) {
            if (-not $tokens.Contains($tm.Groups[1].Value) -and $tokens.Count -lt 30) { $tokens.Add($tm.Groups[1].Value) }
        }
    }

    $behaviorScore = 0
    $behaviorCodes = New-Object System.Collections.Generic.List[string]
    $allTechniques = New-Object System.Collections.Generic.List[string]
    $allTechniques.AddRange($ctx.Techniques)
    foreach ($b in $behaviors) {
        $behaviorScore += $b.Points
        $behaviorCodes.Add($b.Code)
        $allTechniques.Add(("Comportamiento: {0} (+{1})" -f $b.Description, $b.Points))
    }
    $score = [Math]::Min(100, [int]$ctx.Score)
    $isObf = ($score -ge 15)
    $status = if ($ctx.Unresolved.Count -gt 0) { 'NO VERIFICADO (resolucion parcial)' } elseif ($isObf) { 'Resuelto' } else { 'Sin ofuscacion detectada' }
    $tamperSummaryRx = [string]$deobfPat.DefenderTamperSummaryPattern
    $targetsAvOrScript = ($defenderDirectives.Count -gt 0) -or (-not [string]::IsNullOrEmpty($tamperSummaryRx) -and $working -imatch $tamperSummaryRx)

    if (-not $NoAuditLog) {
        Write-BHAuditEntry `
            -Module 'common' `
            -Function 'Invoke-BHScriptDeobfuscation' `
            -ActionRequested ("Desofuscar estaticamente script/comando '{0}'" -f $SourceIdentifier) `
            -Status 'Completed' `
            -Result ("Obfuscated={0} | Score={1} | Comportamiento={2} | Capas={3} | Estado={4} | RutasExtraidas={5} | DirectivasAV={6}" -f $isObf, $score, $behaviorScore, $resolvedLayers.Count, $status, $extractedPaths.Count, $defenderDirectives.Count) `
            -TargetArtifact $SourceIdentifier
    }

    return [PSCustomObject]@{
        SourceIdentifier         = $SourceIdentifier
        IsObfuscated             = [bool]$isObf
        ObfuscationScore         = $score
        BehaviorScore            = [Math]::Min(100, $behaviorScore)
        TechniquesDetected       = @($allTechniques)
        BehaviorIndicators       = @($behaviorCodes)
        BehaviorDetails          = @($behaviors)
        RemoteAccessTokens       = @($tokens)
        ExtractedUrls            = @($urls)
        EmbeddedExecutables      = @($ctx.EmbeddedPe)
        UnresolvedIndicators     = @($ctx.Unresolved)
        ResolutionStatus         = $status
        LayersResolved           = $resolvedLayers.Count
        DeobfuscatedText         = $working
        ExtractedPaths           = @($extractedPaths)
        ExtractedDefenderTamper  = @($defenderDirectives)
        TargetsAntivirusOrScript = [bool]$targetsAvOrScript
    }
}

function Get-BHLnkCommandText {
    # Accesos directos (.lnk): se leen las cadenas del archivo sin resolver ni abrir el enlace
    param([string]$FilePath)
    $fs = $null
    try {
        $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        $fs = New-Object System.IO.FileStream($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
        $buf = New-Object byte[] ([int][Math]::Min($fs.Length, 2097152L))
        $read = $fs.Read($buf, 0, $buf.Length)
    }
    catch {
        if (Get-Command -Name 'Write-BHError' -ErrorAction SilentlyContinue) {
            $null = Write-BHError -Code 'BH-1605' -AutoResolveCode -Context ("Acceso directo .lnk '{0}'" -f $FilePath) -ErrorObject $_ -SilentConsole -AuditModule 'deobfuscation' -TargetArtifact $FilePath -RecordIncompleteCoverage
        }
        return ''
    }
    finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }
    try {
        if ($read -lt 76 -or $buf[0] -ne 0x4C) { return '' }
        $flags = [System.BitConverter]::ToUInt32($buf, 20)
        $pos = 76
        if (($flags -band 1) -ne 0) {
            if (($pos + 2) -gt $read) { return '' }
            $pos += 2 + [int][System.BitConverter]::ToUInt16($buf, $pos)
        }
        $basePath = ''
        if (($flags -band 2) -ne 0 -and ($pos + 4) -le $read) {
            $liSizeU = [System.BitConverter]::ToUInt32($buf, $pos)
            if ($liSizeU -gt [uint32]$read) { return '' }
            $liSize = [int]$liSizeU
            if ($liSize -gt 20 -and ($pos + $liSize) -le $read) {
                $bpOffU = [System.BitConverter]::ToUInt32($buf, $pos + 16)
                if ($bpOffU -gt 0 -and $bpOffU -lt [uint32]$liSize) {
                    $bpOff = [int]$bpOffU
                    $e = $pos + $bpOff
                    while ($e -lt $read -and $buf[$e] -ne 0) { $e++ }
                    $basePath = [System.Text.Encoding]::Default.GetString($buf, $pos + $bpOff, $e - ($pos + $bpOff))
                }
            }
            $pos += $liSize
        }
        $isUni = (($flags -band 0x80) -ne 0)
        $strings = @{}
        foreach ($f in @(@(4, 'Name'), @(8, 'RelPath'), @(16, 'WorkDir'), @(32, 'Args'), @(64, 'Icon'))) {
            if (($flags -band $f[0]) -eq 0) { continue }
            if (($pos + 2) -gt $read) { break }
            $n = [System.BitConverter]::ToUInt16($buf, $pos); $pos += 2
            $bytes = if ($isUni) { $n * 2 } else { $n }
            if (($pos + $bytes) -gt $read) { break }
            $strings[$f[1]] = if ($isUni) { [System.Text.Encoding]::Unicode.GetString($buf, $pos, $bytes) } else { [System.Text.Encoding]::Default.GetString($buf, $pos, $bytes) }
            $pos += $bytes
        }
        $target = if ($basePath) { $basePath } elseif ($strings.ContainsKey('RelPath')) { $strings['RelPath'] } else { '' }
        $argText = if ($strings.ContainsKey('Args')) { ([string]$strings['Args']).Trim() } else { '' }
        return (("{0} {1}" -f $target, $argText).Trim())
    }
    catch {
        if (Get-Command -Name 'Write-BHError' -ErrorAction SilentlyContinue) {
            $null = Write-BHError -Code 'BH-1605' -Context ("Estructura .lnk danada en '{0}'" -f $FilePath) -ErrorObject $_ -SilentConsole -AuditModule 'deobfuscation' -TargetArtifact $FilePath -RecordIncompleteCoverage
        }
        return ''
    }
}
