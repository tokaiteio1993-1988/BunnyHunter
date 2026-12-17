#Requires -Version 5.1
<#
.SYNOPSIS
    Ejecuta la bateria de tests de BunnyHunter con datos sinteticos. No necesita Pester ni conexion.
.DESCRIPTION
    Toda la salida va a una carpeta temporal que se borra al terminar. No se analiza el equipo real
    y ningun script de prueba se ejecuta: solo se leen como texto.
.PARAMETER Filter
    Ejecuta solo los tests cuyo nombre coincida con esta expresion regular.
.PARAMETER KeepOutput
    Conserva la carpeta temporal (para revisar el informe generado).
#>
[CmdletBinding()]
param(
    [string]$Filter = '',
    [switch]$KeepOutput
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$TestProjectRoot = Split-Path -Parent $PSScriptRoot
$TestWorkDir = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('BunnyHunterTests_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$null = New-Item -Path $TestWorkDir -ItemType Directory -Force

# Carga de los modulos sin abrir el menu ni crear sesion en output\
$Script:BHProjectRoot = $TestProjectRoot
$Script:BHPreloadHashBaseline = @{}
$Script:BHPreloadAuthenticodeStatus = @{}
$Script:BHPreloadTamperAlerts = New-Object System.Collections.Generic.List[string]
foreach ($dir in @('core', 'modules')) {
    foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path -Path $TestProjectRoot -ChildPath "src\$dir") -Filter '*.ps1' | Sort-Object { $(switch ($_.Name) { 'Audit.ps1' { 0 } 'Errors.ps1' { 1 } 'Common.ps1' { 2 } default { 3 } }) }, Name)) { . $f.FullName }
}

$Script:TestResults = New-Object System.Collections.Generic.List[PSObject]

# Las tablas de consola de la herramienta no aportan nada aqui
function Out-Host { process { } }

function Test-Case {
    param([string]$Name, [scriptblock]$Body)
    if ($Filter -ne '' -and $Name -notmatch $Filter) { return }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $msg = ''
    try { $null = . $Body 6>$null; $ok = $true }
    catch { $ok = $false; $msg = ("{0} (linea {1})" -f $_.Exception.Message, $_.InvocationInfo.ScriptLineNumber) }
    $Script:TestResults.Add([PSCustomObject]@{ Name = $Name; Passed = $ok; Ms = $sw.ElapsedMilliseconds; Message = $msg })
    Write-Host ("[{0}] {1} ({2} ms)" -f $(if ($ok) { ' OK ' } else { 'FALLO' }), $Name, $sw.ElapsedMilliseconds) -ForegroundColor $(if ($ok) { 'Green' } else { 'Red' })
    if (-not $ok) { Write-Host ("        {0}" -f $msg) -ForegroundColor Yellow }
}

function Assert-True {
    param($Condition, [string]$Because = 'se esperaba verdadero')
    if (-not $Condition) { throw $Because }
}

function Assert-Contains {
    param([string]$Text, [string]$Expected)
    if (-not $Text.Contains($Expected)) { throw ("no contiene '{0}'. Texto: {1}" -f $Expected, $Text.Substring(0, [Math]::Min(300, $Text.Length))) }
}

function New-TestSession {
    # Sesion sintetica aislada. Nunca usa el equipo real
    param([string]$Json, [string]$CaseProfile = 'Default', [int]$MaxMb = 0, [switch]$NoPreservation)
    $path = Join-Path -Path $TestProjectRoot -ChildPath "tests\SyntheticData\$Json"
    $null = Initialize-BunnyHunterSession -ProjectRoot $TestProjectRoot -OutputBaseDir $TestWorkDir -UseSyntheticData -SyntheticDataPath $path -CaseProfile $CaseProfile -MaxPreservationSizeMB $MaxMb -NoPreservation:$NoPreservation
}

function Get-TestPassword {
    $s = New-Object System.Security.SecureString
    foreach ($c in [guid]::NewGuid().ToString('N').ToCharArray()) { $s.AppendChar($c) }
    $s.MakeReadOnly()
    return $s
}

try {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'BunnyHunter.Tests.ps1') 3>$null
}
finally {
    try { Close-BHAudit } catch { Write-Verbose 'Bitacora ya cerrada' }
    if ($KeepOutput) { Write-Host ("Salida conservada en: {0}" -f $TestWorkDir) }
    else {
        Get-ChildItem -LiteralPath $TestWorkDir -Recurse -File -Force | ForEach-Object { $_.IsReadOnly = $false }
        try { Remove-Item -LiteralPath $TestWorkDir -Recurse -Force -ErrorAction Stop }
        catch { Write-Host ("No se pudo borrar la carpeta temporal {0}: {1}" -f $TestWorkDir, $_.Exception.Message) -ForegroundColor Yellow }
    }
}

$failed = @($Script:TestResults | Where-Object { -not $_.Passed })
Write-Host ''
Write-Host ("PowerShell {0} | Tests: {1} | Correctos: {2} | Fallidos: {3}" -f $PSVersionTable.PSVersion, $Script:TestResults.Count, ($Script:TestResults.Count - $failed.Count), $failed.Count) -ForegroundColor $(if ($failed.Count -eq 0) { 'Green' } else { 'Red' })
exit $failed.Count
