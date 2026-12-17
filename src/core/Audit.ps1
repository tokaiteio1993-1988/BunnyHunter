#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Motor de auditoria forense de operaciones para BunnyHunter (DFIR Toolkit).
.DESCRIPTION
    Registra todas las operaciones realizadas con marca de tiempo UTC, identificador
    de sesion, opcion seleccionada, modulo, funcion, accion solicitada, estado,
    resultado, errores, operaciones omitidas y motivo de cancelacion.
    Filtra activamente posibles secretos, claves o contrasenas.
#>

$Script:BHAuditEntries = New-Object System.Collections.Generic.List[PSObject]
$Script:BHAuditState   = $null
$Script:BHAuditDiskWriteWarned = $false

function ConvertTo-BHSanitizedText {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$InputText
    )

    if ([string]::IsNullOrEmpty($InputText)) {
        return ''
    }

    $sanitized = $InputText
    # Filtrado preventivo de contrasenas, claves, tokens o secretos en texto
    $patterns = @(
        '(?i)(password|passwd|pwd|secret|apikey|api_key|token|privatekey|passphrase)\s*[:=]\s*([^\s;,"'']+)',
        # Nota: '-k' NO se incluye porque es el grupo de servicios de svchost.exe (ej. 'svchost.exe -k netsvcs')
        '(?i)(?<![A-Za-z0-9])(-p|-pass|-password|--password|-key|--key|-apikey|--api-key)\s+([^\s;,"'']+)'
    )
    foreach ($pattern in $patterns) {
        $sanitized = [regex]::Replace($sanitized, $pattern, '$1=[REDACTED_SECRET]')
    }
    return $sanitized
}

function Close-BHAudit {
    [CmdletBinding()]
    param()

    if ($null -ne $Script:BHAuditState) {
        try {
            if ($null -ne $Script:BHAuditState.JsonWriter) {
                $Script:BHAuditState.JsonWriter.Flush()
                $Script:BHAuditState.JsonWriter.Dispose()
                $Script:BHAuditState.JsonWriter = $null
            }
        } catch {
            Write-Verbose ("Cierre JsonWriter: {0}" -f $_.Exception.Message)
        }

        try {
            if ($null -ne $Script:BHAuditState.CsvWriter) {
                $Script:BHAuditState.CsvWriter.Flush()
                $Script:BHAuditState.CsvWriter.Dispose()
                $Script:BHAuditState.CsvWriter = $null
            }
        } catch {
            Write-Verbose ("Cierre CsvWriter: {0}" -f $_.Exception.Message)
        }

        try {
            if ($null -ne $Script:BHAuditState.TxtWriter) {
                $Script:BHAuditState.TxtWriter.Flush()
                $Script:BHAuditState.TxtWriter.Dispose()
                $Script:BHAuditState.TxtWriter = $null
            }
        } catch {
            Write-Verbose ("Cierre TxtWriter: {0}" -f $_.Exception.Message)
        }
    }
}

function Initialize-BHAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SessionId,

        [Parameter(Mandatory = $true)]
        [string]$OutputRoot
    )

    try {
        Close-BHAudit

        $auditDir = Join-Path -Path $OutputRoot -ChildPath 'audit'
        if (-not (Test-Path -LiteralPath $auditDir)) {
            $null = New-Item -Path $auditDir -ItemType Directory -Force -ErrorAction Stop
        }

        $jsonlPath = Join-Path -Path $auditDir -ChildPath 'audit_log.jsonl'
        $csvPath   = Join-Path -Path $auditDir -ChildPath 'audit_log.csv'
        $txtPath   = Join-Path -Path $auditDir -ChildPath 'audit_log.txt'

        $jsonWriter = New-Object System.IO.StreamWriter($jsonlPath, $true, [System.Text.Encoding]::ASCII)
        $jsonWriter.AutoFlush = $true

        $txtWriter = New-Object System.IO.StreamWriter($txtPath, $true, [System.Text.Encoding]::ASCII)
        $txtWriter.AutoFlush = $true

        $csvWriter = New-Object System.IO.StreamWriter($csvPath, $true, [System.Text.Encoding]::ASCII)
        $csvWriter.AutoFlush = $true

        # Cabecera CSV si el archivo es nuevo
        $csvFileInfo = New-Object System.IO.FileInfo($csvPath)
        if ($csvFileInfo.Length -eq 0) {
            $csvHeader = '"SequenceId","TimestampUtc","SessionId","OptionSelected","Module","Function","ActionRequested","Status","Result","ErrorMessage","SkippedOperation","CancelOrDecisionReason","TargetArtifact"'
            $csvWriter.WriteLine($csvHeader)
        }

        $Script:BHAuditState = [PSCustomObject]@{
            SessionId     = $SessionId
            AuditDir      = $auditDir
            JsonlPath     = $jsonlPath
            CsvPath       = $csvPath
            TxtPath       = $txtPath
            JsonWriter    = $jsonWriter
            CsvWriter     = $csvWriter
            TxtWriter     = $txtWriter
            StartedAtUtc  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
            CurrentOption = 'INIT'
        }

        $Script:BHAuditEntries.Clear()
        $Script:BHAuditDiskWriteWarned = $false

        Write-BHAuditEntry `
            -OptionSelected 'INIT' `
            -Module 'audit' `
            -Function 'Initialize-BHAudit' `
            -ActionRequested 'Inicializar bitacora de auditoria de sesion BunnyHunter' `
            -Status 'Completed' `
            -Result ("Bitacora inicializada en: {0}" -f $auditDir)

        return $Script:BHAuditState
    }
    catch {
        if (Get-Command -Name 'Write-BHError' -ErrorAction SilentlyContinue) {
            $null = Write-BHError -Code 'BH-1205' -AutoResolveCode -Context $OutputRoot -ErrorObject $_
        }
        else {
            Write-Warning ("[BH-1205] No se pudo inicializar el directorio de auditoria en disco: {0} (Ver ERRORS.md#bh-1205)" -f $_.Exception.Message)
        }
        return $null
    }
}

function Write-BHAuditEntry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$OptionSelected = '',

        [Parameter(Mandatory = $true)]
        [string]$Module,

        [Parameter(Mandatory = $true)]
        [string]$Function,

        [Parameter(Mandatory = $true)]
        [string]$ActionRequested,

        [Parameter(Mandatory = $false)]
        [ValidateSet('Proposed', 'Authorized', 'Started', 'Completed', 'Failed', 'Skipped', 'Cancelled', 'NO APLICADO')]
        [string]$Status = 'Completed',

        [Parameter(Mandatory = $false)]
        [string]$Result = '',

        [Parameter(Mandatory = $false)]
        [string]$ErrorMessage = '',

        [Parameter(Mandatory = $false)]
        [string]$SkippedOperation = '',

        [Parameter(Mandatory = $false)]
        [string]$CancelOrDecisionReason = '',

        [Parameter(Mandatory = $false)]
        [string]$TargetArtifact = ''
    )

    $utcNow = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $sessionId = if ($null -ne $Script:BHAuditState -and $Script:BHAuditState.SessionId) {
        $Script:BHAuditState.SessionId
    } else {
        'UNINITIALIZED_SESSION'
    }

    $effectiveOption = if (-not [string]::IsNullOrWhiteSpace($OptionSelected)) {
        $OptionSelected
    } elseif ($null -ne $Script:BHAuditState -and $Script:BHAuditState.CurrentOption) {
        $Script:BHAuditState.CurrentOption
    } else {
        'N/A'
    }

    $entryIndex = $Script:BHAuditEntries.Count + 1

    $entry = [PSCustomObject]@{
        SequenceId             = $entryIndex
        TimestampUtc           = $utcNow
        SessionId              = $sessionId
        OptionSelected         = (ConvertTo-BHSanitizedText -InputText $effectiveOption)
        Module                 = (ConvertTo-BHSanitizedText -InputText $Module)
        Function               = (ConvertTo-BHSanitizedText -InputText $Function)
        ActionRequested        = (ConvertTo-BHSanitizedText -InputText $ActionRequested)
        Status                 = $Status
        Result                 = (ConvertTo-BHSanitizedText -InputText $Result)
        ErrorMessage           = (ConvertTo-BHSanitizedText -InputText $ErrorMessage)
        SkippedOperation       = (ConvertTo-BHSanitizedText -InputText $SkippedOperation)
        CancelOrDecisionReason = (ConvertTo-BHSanitizedText -InputText $CancelOrDecisionReason)
        TargetArtifact         = (ConvertTo-BHSanitizedText -InputText $TargetArtifact)
    }

    $Script:BHAuditEntries.Add($entry)

    if ($null -ne $Script:BHAuditState -and $Script:BHAuditState.AuditDir) {
        try {
            $jsonLine = $entry | ConvertTo-Json -Compress -Depth 4
            $txtLine = "[{0}] [Seq:{1}] [Session:{2}] [Opt:{3}] [{4}::{5}] [Status:{6}] Action='{7}' | Result='{8}' | Error='{9}' | Skipped='{10}' | Reason='{11}' | Target='{12}'" -f `
                $entry.TimestampUtc,
                $entry.SequenceId,
                $entry.SessionId,
                $entry.OptionSelected,
                $entry.Module,
                $entry.Function,
                $entry.Status,
                $entry.ActionRequested,
                $entry.Result,
                $entry.ErrorMessage,
                $entry.SkippedOperation,
                $entry.CancelOrDecisionReason,
                $entry.TargetArtifact

            if ($null -ne $Script:BHAuditState.JsonWriter) {
                $Script:BHAuditState.JsonWriter.WriteLine($jsonLine)
            } else {
                Add-Content -LiteralPath $Script:BHAuditState.JsonlPath -Value $jsonLine -Encoding ASCII -ErrorAction Stop
            }

            if ($null -ne $Script:BHAuditState.CsvWriter) {
                $csvLine = '"{0}","{1}","{2}","{3}","{4}","{5}","{6}","{7}","{8}","{9}","{10}","{11}","{12}"' -f `
                    $entry.SequenceId,
                    $entry.TimestampUtc,
                    ($entry.SessionId -replace '"', '""'),
                    ($entry.OptionSelected -replace '"', '""'),
                    ($entry.Module -replace '"', '""'),
                    ($entry.Function -replace '"', '""'),
                    ($entry.ActionRequested -replace '"', '""'),
                    $entry.Status,
                    ($entry.Result -replace '"', '""'),
                    ($entry.ErrorMessage -replace '"', '""'),
                    ($entry.SkippedOperation -replace '"', '""'),
                    ($entry.CancelOrDecisionReason -replace '"', '""'),
                    ($entry.TargetArtifact -replace '"', '""')
                $Script:BHAuditState.CsvWriter.WriteLine($csvLine)
            } else {
                $entry | Export-Csv -LiteralPath $Script:BHAuditState.CsvPath -NoTypeInformation -Encoding ASCII -Append -ErrorAction Stop
            }

            if ($null -ne $Script:BHAuditState.TxtWriter) {
                $Script:BHAuditState.TxtWriter.WriteLine($txtLine)
            } else {
                Add-Content -LiteralPath $Script:BHAuditState.TxtPath -Value $txtLine -Encoding ASCII -ErrorAction Stop
            }
        }
        catch {
            Write-Verbose ("Aviso de escritura de auditoria en disco: {0}" -f $_.Exception.Message)
            if (-not $Script:BHAuditDiskWriteWarned) {
                $Script:BHAuditDiskWriteWarned = $true
                if (Get-Command -Name 'Write-BHError' -ErrorAction SilentlyContinue) {
                    $null = Write-BHError -Code 'BH-1205' -AutoResolveCode -Context $Script:BHAuditState.AuditDir -ErrorObject $_
                }
            }
        }
    }
}

function Get-BHAuditEntries {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$StatusFilter = '',

        [Parameter(Mandatory = $false)]
        [string]$ModuleFilter = ''
    )

    $results = @($Script:BHAuditEntries)
    if (-not [string]::IsNullOrWhiteSpace($StatusFilter)) {
        $results = @($results | Where-Object { $_.Status -eq $StatusFilter })
    }
    if (-not [string]::IsNullOrWhiteSpace($ModuleFilter)) {
        $results = @($results | Where-Object { $_.Module -eq $ModuleFilter })
    }
    return $results
}

function Show-BHAuditLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [int]$Last = 50
    )

    Write-BHAuditEntry `
        -OptionSelected '10' `
        -Module 'audit' `
        -Function 'Show-BHAuditLog' `
        -ActionRequested ("Consultar auditoria de operaciones (ultimas {0} entradas)" -f $Last) `
        -Status 'Started'

    try {
        $allEntries = @(Get-BHAuditEntries)
        $total = $allEntries.Count

        Write-Host ""
        Write-Host "==========================================================================" -ForegroundColor Cyan
        Write-Host " BUNNYHUNTER (DFIR TOOLKIT) - AUDITORIA DE OPERACIONES DE SESION" -ForegroundColor Cyan
        Write-Host "==========================================================================" -ForegroundColor Cyan

        if ($null -ne $Script:BHAuditState) {
            Write-Host (" Sesion ID     : {0}" -f $Script:BHAuditState.SessionId) -ForegroundColor Gray
            Write-Host (" Inicio UTC    : {0}" -f $Script:BHAuditState.StartedAtUtc) -ForegroundColor Gray
            Write-Host (" Archivo JSONL : {0}" -f $Script:BHAuditState.JsonlPath) -ForegroundColor Gray
            Write-Host (" Archivo CSV   : {0}" -f $Script:BHAuditState.CsvPath) -ForegroundColor Gray
        }
        Write-Host (" Total eventos : {0}" -f $total) -ForegroundColor Yellow
        Write-Host "--------------------------------------------------------------------------" -ForegroundColor DarkGray

        $subset = if ($total -gt $Last) {
            $allEntries | Select-Object -Last $Last
        } else {
            $allEntries
        }

        foreach ($item in $subset) {
            $color = switch ($item.Status) {
                'Completed'   { 'Green' }
                'Started'     { 'Gray' }
                'Proposed'    { 'Cyan' }
                'Authorized'  { 'Yellow' }
                'Skipped'     { 'DarkYellow' }
                'Cancelled'   { 'Magenta' }
                'Failed'      { 'Red' }
                'NO APLICADO' { 'Red' }
                default       { 'White' }
            }

            Write-Host ("[{0}] #{1} [Opt:{2}] [{3}::{4}] [{5}]" -f $item.TimestampUtc, $item.SequenceId, $item.OptionSelected, $item.Module, $item.Function, $item.Status) -ForegroundColor $color
            Write-Host ("    Accion   : {0}" -f $item.ActionRequested) -ForegroundColor White
            if (-not [string]::IsNullOrWhiteSpace($item.Result)) {
                Write-Host ("    Resultado: {0}" -f $item.Result) -ForegroundColor Gray
            }
            if (-not [string]::IsNullOrWhiteSpace($item.ErrorMessage)) {
                Write-Host ("    Error    : {0}" -f $item.ErrorMessage) -ForegroundColor Red
            }
            if (-not [string]::IsNullOrWhiteSpace($item.SkippedOperation)) {
                Write-Host ("    Omitido  : {0}" -f $item.SkippedOperation) -ForegroundColor DarkYellow
            }
            if (-not [string]::IsNullOrWhiteSpace($item.CancelOrDecisionReason)) {
                Write-Host ("    Motivo   : {0}" -f $item.CancelOrDecisionReason) -ForegroundColor Magenta
            }
        }

        Write-BHAuditEntry `
            -OptionSelected '10' `
            -Module 'audit' `
            -Function 'Show-BHAuditLog' `
            -ActionRequested 'Consultar auditoria de operaciones' `
            -Status 'Completed' `
            -Result ("Mostradas {0} de {1} entradas registradas" -f @($subset).Count, $total)
    }
    catch {
        if (Get-Command -Name 'Write-BHError' -ErrorAction SilentlyContinue) {
            $null = Write-BHError -Code 'BH-1207' -AutoResolveCode -ErrorObject $_ -AuditOption '10' -AuditModule 'audit' -AuditFunction 'Show-BHAuditLog' -AuditAction 'Consultar auditoria de operaciones'
        }
        else {
            Write-BHAuditEntry `
                -OptionSelected '10' `
                -Module 'audit' `
                -Function 'Show-BHAuditLog' `
                -ActionRequested 'Consultar auditoria de operaciones' `
                -Status 'Failed' `
                -ErrorMessage $_.Exception.Message
        }
        throw
    }
}

function Complete-BHAuditSession {
    [CmdletBinding()]
    param()

    Write-BHAuditEntry `
        -OptionSelected '0' `
        -Module 'audit' `
        -Function 'Complete-BHAuditSession' `
        -ActionRequested 'Cierre ordenado de sesion BunnyHunter (DFIR Toolkit)' `
        -Status 'Completed' `
        -Result ("Sesion finalizada con {0} registros de auditoria" -f $Script:BHAuditEntries.Count)

    Close-BHAudit
}
