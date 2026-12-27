#Requires -Version 5.1
<#
.SYNOPSIS
    Regenera docs\file_manifest.sha256 con el SHA-256 de todos los .ps1, .psd1 y .cs del proyecto.
.DESCRIPTION
    Formato: HASH, dos espacios y ruta relativa. Sirve para -ReferenceHashFilePath.
    Ejecutelo en un equipo de confianza y lleve la copia en un medio de solo lectura.
#>
[CmdletBinding()]
param(
    [string]$OutputPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputPath)) { $OutputPath = Join-Path -Path $root -ChildPath 'docs\file_manifest.sha256' }

$lines = foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -File | Where-Object { $_.Extension -in @('.ps1', '.psd1', '.cs') } | Sort-Object FullName)) {
    $rel = $f.FullName.Substring($root.Length + 1)
    if ($rel -match '^(output|\.git)\\') { continue }
    '{0}  {1}' -f (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash, $rel.Replace('\', '/')
}
$null = New-Item -Path (Split-Path -Parent $OutputPath) -ItemType Directory -Force
[System.IO.File]::WriteAllText($OutputPath, ((@($lines) -join "`r`n") + "`r`n"), [System.Text.Encoding]::ASCII)
Write-Host ("{0} archivos en {1}" -f @($lines).Count, $OutputPath)
