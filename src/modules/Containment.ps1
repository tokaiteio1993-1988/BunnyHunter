#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'containment' de BunnyHunter (DFIR Toolkit) - Contencion controlada bajo autorizacion.
.DESCRIPTION
    Implementa el flujo obligatorio de 12 pasos para proponer y, solo si el analista lo
    autoriza expresamente escribiendo 'AUTORIZAR', ejecutar medidas reversibles de
    contencion respaldadas por evidencias previas.
    Por defecto no ejecuta ninguna accion automatica ni oculta.
#>

function Request-BHControlledActionAuthorization {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Proposal
    )

    # Paso 1 a 6: Presentar explicacion completa al analista
    Write-Host ""
    Write-Host "------------------------------------------------------------------------------" -ForegroundColor Yellow
    Write-Host (" PROPUESTA CONTROLADA [{0}] - FASE: {1}" -f $Proposal.ProposalId, $Proposal.Phase) -ForegroundColor Yellow
    Write-Host "------------------------------------------------------------------------------" -ForegroundColor Yellow
    Write-Host (" [1] Problema detectado       : {0}" -f $Proposal.ProblemDetected) -ForegroundColor White
    Write-Host (" [2] Evidencias de respaldo   : {0}" -f $Proposal.JustificationEvidence) -ForegroundColor Cyan
    Write-Host (" [3] Cambio propuesto         : {0}" -f $Proposal.ProposedChange) -ForegroundColor White
    Write-Host (" [4] Riesgos                  : {0}" -f $Proposal.Risks) -ForegroundColor Red
    Write-Host (" [5] Impacto en Windows       : {0}" -f $Proposal.WindowsImpact) -ForegroundColor Yellow
    Write-Host (" [6] Alternativa segura       : {0}" -f $Proposal.SafeAlternative) -ForegroundColor Green
    Write-Host "------------------------------------------------------------------------------" -ForegroundColor Yellow

    # Registrar que la accion ha sido propuesta (Proposed)
    Write-BHAuditEntry `
        -Module $Proposal.Phase.ToLowerInvariant() `
        -Function 'Request-BHControlledActionAuthorization' `
        -ActionRequested ("Propuesta {0}: {1}" -f $Proposal.ProposalId, $Proposal.ProposedChange) `
        -Status 'Proposed' `
        -Result ("Evidencia: {0}" -f $Proposal.JustificationEvidence) `
        -TargetArtifact $Proposal.TargetArtifact

    # Paso 7: Solicitar decision primaria (Respeto absoluto al NO ELIMINAR / Modo Jaula VM / Autorizar)
    Write-Host " [OPCIONES DE DECISION ESTRICTA]:" -ForegroundColor Cyan
    Write-Host "   - Pulse Enter o escriba 'NO' para NO tocar ni eliminar nada (Respeto estricto)." -ForegroundColor Green
    Write-Host "   - Escriba 'DESACTIVAR_VM' para Modo Desactivacion (encerrarlo en la VM sin borrarlo para estudio)." -ForegroundColor Yellow
    Write-Host "   - Escriba 'AUTORIZAR' si desea aplicar la accion propuesta." -ForegroundColor White

    $confirmInput = try {
        Read-Host " [7A] Indique su decision ('NO' / 'DESACTIVAR_VM' / 'AUTORIZAR')"
    }
    catch {
        $null = Write-BHError -Code 'BH-1011' -Context $Proposal.ProposalId -ErrorObject $_ -AuditModule $Proposal.Phase.ToLowerInvariant() -AuditFunction 'Request-BHControlledActionAuthorization' -AuditAction ("Solicitar decision para {0}" -f $Proposal.ProposalId) -AuditStatus 'Cancelled' -TargetArtifact $Proposal.TargetArtifact
        $Proposal.AuthorizationState = 'Cancelled_NonInteractive'
        $Proposal.ExecutionStatus = 'Cancelled'
        return $false
    }
    if ([string]::IsNullOrWhiteSpace($confirmInput) -or $confirmInput.Trim().ToUpperInvariant() -in @('NO', 'NO ELIMINAR', 'N')) {
        $Proposal.AuthorizationState    = 'Cancelled_StrictNoDelete'
        $Proposal.AnalystDecisionReason = 'Orden estricta del analista: NO eliminar ni modificar el artefacto'
        $Proposal.ExecutionStatus       = 'StrictNoDelete_Respected'

        Write-BHAuditEntry `
            -Module $Proposal.Phase.ToLowerInvariant() `
            -Function 'Request-BHControlledActionAuthorization' `
            -ActionRequested ("Respetar orden de NO ELIMINAR en {0}" -f $Proposal.ProposalId) `
            -Status 'Cancelled' `
            -CancelOrDecisionReason $Proposal.AnalystDecisionReason `
            -TargetArtifact $Proposal.TargetArtifact

        Write-Host ("[-] Orden respetada en {0}: NO se elimina ni modifica absolutamente nada." -f $Proposal.ProposalId) -ForegroundColor Green
        return $false
    }

    # Paso 7B: Validar opcion antes de pedir doble confirmacion
    $normalizedChoice = $confirmInput.Trim().ToUpperInvariant()
    if ($normalizedChoice -notin @('AUTORIZAR', 'DESACTIVAR_VM')) {
        $Proposal.AuthorizationState    = 'Cancelled'
        $Proposal.AnalystDecisionReason = ("Opcion no reconocida en [7A]: '{0}'" -f $confirmInput.Trim())
        $Proposal.ExecutionStatus       = 'CancelledInvalidChoice'
        $null = Write-BHError -Code 'BH-1903' -Context ("{0}: escribio '{1}' en lugar de AUTORIZAR o DESACTIVAR_VM" -f $Proposal.ProposalId, $confirmInput.Trim()) -AuditModule $Proposal.Phase.ToLowerInvariant() -AuditFunction 'Request-BHControlledActionAuthorization' -AuditAction ("Validar decision [7A] de {0}" -f $Proposal.ProposalId) -AuditStatus 'Cancelled' -TargetArtifact $Proposal.TargetArtifact
        return $false
    }

    $secondCheckPrompt = if ($normalizedChoice -eq 'DESACTIVAR_VM') {
        " [7B] MODO JAULA VM: Esta COMPLETAMENTE SEGURO de desactivar y encerrar el malware en la VM para su estudio posterior (sin eliminarlo)? Escriba exactamente 'SI ESTOY SEGURO'"
    } else {
        " [7B] Esta COMPLETAMENTE SEGURO de ejecutar esta accion sobre el artefacto? Escriba exactamente 'SI ESTOY SEGURO' para confirmar (cualquier otro texto cancela)"
    }

    $areYouSure = try { Read-Host $secondCheckPrompt } catch { '' }
    $reasonInput = try { Read-Host " [8] Indique el motivo de su decision para el registro de auditoria" } catch { '' }
    if ([string]::IsNullOrWhiteSpace($reasonInput)) {
        $reasonInput = 'Decision interactiva verificada con doble confirmacion del analista'
    }

    if ($areYouSure -ceq 'SI ESTOY SEGURO') {
        if (@(Microsoft.PowerShell.Core\Get-Command -Name 'Request-BHWritePasswordUnlock').Count -gt 0) {
            $passOk = Request-BHWritePasswordUnlock -OperationDescription ("Ejecutar {0} ({1})" -f $Proposal.ProposalId, $normalizedChoice)
            if (-not $passOk) {
                $Proposal.AuthorizationState = 'DeniedByPasswordShield'
                $Proposal.ExecutionStatus    = 'BlockedByPassword'
                return $false
            }
        }

        $Proposal.AuthorizationState    = if ($normalizedChoice -eq 'DESACTIVAR_VM') { 'Authorized_VmCageMode' } else { 'Authorized' }
        $Proposal.AnalystDecisionReason = $reasonInput

        Write-BHAuditEntry `
            -Module $Proposal.Phase.ToLowerInvariant() `
            -Function 'Request-BHControlledActionAuthorization' `
            -ActionRequested ("Doble confirmacion ('SI ESTOY SEGURO') concedida para {0} [{1}]" -f $Proposal.ProposalId, $normalizedChoice) `
            -Status 'Authorized' `
            -Result ("Autorizado explicitamente con doble verificacion: {0}" -f $Proposal.AuthorizationState) `
            -CancelOrDecisionReason $reasonInput `
            -TargetArtifact $Proposal.TargetArtifact

        return $true
    }
    else {
        $Proposal.AuthorizationState    = 'Cancelled'
        $Proposal.AnalystDecisionReason = $reasonInput
        $Proposal.ExecutionStatus       = 'CancelledAtSecondConfirmation'

        $null = Write-BHError `
            -Code 'BH-1903' `
            -Context ("{0}: cancelada en [7B] por no escribir 'SI ESTOY SEGURO'" -f $Proposal.ProposalId) `
            -AuditModule $Proposal.Phase.ToLowerInvariant() `
            -AuditFunction 'Request-BHControlledActionAuthorization' `
            -AuditAction ("Cancelacion en segunda confirmacion de {0}" -f $Proposal.ProposalId) `
            -AuditStatus 'Cancelled' `
            -TargetArtifact $Proposal.TargetArtifact
        return $false
    }
}

function Get-BHContainmentProposals {
    [CmdletBinding()]
    param()

    $proposals = New-Object System.Collections.Generic.List[PSObject]

    # Generar propuestas solo si existen evidencias previas en la sesion que las respalden
    $conns = @($Script:BHSession.NetworkConnections | Where-Object { $_.IsTargetPortFocus -eq $true })
    $procs = @($Script:BHSession.Processes | Where-Object { $_.ForensicFocusInterest -eq $true -and $_.SignatureStatus -ne 'Valid' })
    $svcs  = @($Script:BHSession.Services | Where-Object { $_.ForensicFocusInterest -eq $true })

    if ($procs.Count -gt 0 -or $conns.Count -gt 0) {
        $activeDynamicPorts = (($conns | ForEach-Object { "{0}->{1}" -f $_.LocalPort, $_.RemotePort }) | Select-Object -Unique) -join ', '
        $procNames = (($procs | ForEach-Object { "{0} (PID {1})" -f $_.ProcessName, $_.PID }) | Select-Object -Unique) -join ', '
        $svcNamesForConn = (($svcs | ForEach-Object { $_.ServiceName }) | Select-Object -Unique) -join ', '
        $proposals.Add([PSCustomObject]@{
            ProposalId            = 'CONT-001'
            Phase                 = 'Containment_AntiPortHopping'
            TargetArtifact        = ("Ejecutables/Servicios Sospechosos [{0}] [Conexiones: {1}]" -f $(if ($procNames) { $procNames } else { $svcNamesForConn }), $activeDynamicPorts)
            ProblemDetected       = 'Proceso(s) sin firma valida con actividad de red sospechosa o rotacion dinamica de puertos (Port-Hopping).'
            JustificationEvidence = ("Procesos sin firma detectados en sesion ({0}) y conexiones asociadas ({1})." -f $procNames, $activeDynamicPorts)
            ProposedChange        = 'CONTRAMEDIDA POR EJECUTABLE/SERVICIO E IP REMOTA: Bloquear en Windows Firewall con -Group BunnyHunter exclusivamente el Ejecutable (-Program), el Servicio (-Service) y las IPs remotas observadas en Get-NetTCPConnection, sin bloquear globalmente los puertos web 443 ni 8080 para el resto del sistema.'
            Risks                 = 'Si el binario correspondiese a una herramienta administrativa propietaria no firmada, perderia conectividad de red.'
            WindowsImpact         = 'Nulo sobre el navegador web o componentes nativos de Windows (no se bloquean globalmente los puertos 443 ni 8080).'
            SafeAlternative       = 'Aislar el equipo en el switch/VLAN de red tras preservar las evidencias.'
            AuthorizationState    = 'Proposed'
            AnalystDecisionReason = 'Pendiente de decision'
            ExecutionStatus       = 'NotExecuted'
        })
    }

    $cmdTasks = @($Script:BHSession.PersistenceItems | Where-Object { $_.Mechanism -eq 'Scheduled_Task' -and $_.ForensicFocusInterest -eq $true })
    if ($cmdTasks.Count -gt 0) {
        $taskNamesList = ($cmdTasks | ForEach-Object { "{0}{1} ({2})" -f $_.Location, $_.EntryName, $_.CommandOrPath }) -join ' | '
        $proposals.Add([PSCustomObject]@{
            ProposalId            = 'CONT-002'
            Phase                 = 'Containment_AntiDefenderBypass'
            TargetArtifact        = ("Tareas Programadas Sospechosas: {0}" -f $taskNamesList)
            ProblemDetected       = 'Tarea(s) programada(s) sospechosa(s) que ejecutan scripts o binarios no firmados capaces de re-inyectar exclusiones en Microsoft Defender.'
            JustificationEvidence = ("Persistencia Scheduled_Task sospechosa detectada en sesion: {0}" -f $taskNamesList)
            ProposedChange        = 'Deshabilitar las tareas programadas detectadas en la sesion (Disable-ScheduledTask con verificacion de estado Disabled) sin eliminar los archivos en disco para conservar la evidencia.'
            Risks                 = 'Bajo: las tareas marcadas carecen de firma valida o ejecutan scripts desde rutas no estandar.'
            WindowsImpact         = 'Ningun impacto en la estabilidad de Windows.'
            SafeAlternative       = 'Exportar primero la definicion de la tarea y el script asociado.'
            AuthorizationState    = 'Proposed'
            AnalystDecisionReason = 'Pendiente de decision'
            ExecutionStatus       = 'NotExecuted'
        })
    }

    if ($svcs.Count -gt 0 -or $procs.Count -gt 0) {
        $svcNames = (($svcs | ForEach-Object { $_.ServiceName }) | Select-Object -Unique) -join ', '
        $procSummary = (($procs | ForEach-Object { $_.ProcessName }) | Select-Object -Unique) -join ', '
        $proposals.Add([PSCustomObject]@{
            ProposalId            = 'CONT-003'
            Phase                 = 'Containment_VmCageMode'
            TargetArtifact        = ("Artefactos detectados en sesion: Servicios=[{0}] | Procesos=[{1}] (Modo Desactivacion + ZIP BHV2)" -f $svcNames, $procSummary)
            ProblemDetected       = 'Artefactos sin firma digital (procesos, servicios y tareas de persistencia detectados en la sesion) que requieren contencion coordinada sin eliminacion de muestras.'
            JustificationEvidence = ("Deteccion en sesion de servicios ({0}) y procesos sin firma ({1})." -f $svcNames, $procSummary)
            ProposedChange        = 'CONTENCION COORDINADA SIN BORRADO Y EMPAQUETADO: (1) Deshabilitar tareas sospechosas detectadas, deshabilitar y detener servicios sospechosos detectados, finalizar procesos sin firma detectados y bloquear sus binarios (-Program) y servicios (-Service) con -Group BunnyHunter (sin bloquear 443/8080 globalmente); (2) Empaquetar las muestras preservadas en un ZIP cifrado BHV2 (AES-256-CBC + HMAC-SHA256) incluyendo Revert-BHContainment.ps1 y COMO_REACTIVAR_PARA_ESTUDIO.txt.'
            Risks                 = 'Bajo: mantiene intactos todos los binarios en disco y genera script de reversion para todos los cambios.'
            WindowsImpact         = 'Nulo sobre servicios legitimos firmados de Microsoft Windows ni sobre la navegacion web del sistema.'
            SafeAlternative       = 'Extraer el paquete ZIP cifrado a un medio externo para analizarlo en una VM aislada.'
            AuthorizationState    = 'Proposed'
            AnalystDecisionReason = 'Pendiente de decision'
            ExecutionStatus       = 'NotExecuted'
        })
    }

    # CONT-004: Proponer SOLO si se detecta un servicio o proceso de Docker/IA en la sesion
    $dockerAiSvcs  = @($Script:BHSession.Services | Where-Object { $_.ServiceName -match '(?i)^(com\.docker\.service|docker|dockerd|ollama)$' -or $_.DisplayName -match '(?i)docker|ollama' })
    $dockerAiProcs = @($Script:BHSession.Processes | Where-Object { $_.ProcessName -match '(?i)^(docker|dockerd|com\.docker|ollama)' })
    $dockerAiConns = @($Script:BHSession.NetworkConnections | Where-Object { [int]$_.LocalPort -in @(2375, 2376, 11434) -or [int]$_.RemotePort -in @(2375, 2376, 11434) })

    if ($dockerAiSvcs.Count -gt 0 -or $dockerAiProcs.Count -gt 0 -or $dockerAiConns.Count -gt 0) {
        $detectedDockerNames = @(
            @($dockerAiSvcs | ForEach-Object { $_.ServiceName }) +
            @($dockerAiProcs | ForEach-Object { $_.ProcessName })
        ) | Select-Object -Unique
        $detectedDockerText = if ($detectedDockerNames.Count -gt 0) { ($detectedDockerNames -join ', ') } else { 'Puertos 2375/2376/11434 activos' }
        $proposals.Add([PSCustomObject]@{
            ProposalId            = 'CONT-004'
            Phase                 = 'Containment_DockerAndAiShield'
            TargetArtifact        = ("Servicios/Procesos Docker o IA Local detectados: {0}" -f $detectedDockerText)
            ProblemDetected       = 'Deteccion en la sesion de servicios, procesos o puertos asociados a Docker o motores de IA local (2375, 2376, 11434).'
            JustificationEvidence = ("Elementos detectados en sesion: {0}" -f $detectedDockerText)
            ProposedChange        = 'Detener los servicios de Docker/IA detectados en la sesion sin borrar contenedores y bloquear con -Group BunnyHunter los puertos especificos de API Docker/IA (2375, 2376, 11434) sin bloquear puertos web globales (443/8080).'
            Risks                 = 'Si el equipo ejecuta contenedores Docker de produccion legitimos, quedaran detenidos temporalmente hasta su revision.'
            WindowsImpact         = 'Nulo sobre el kernel, navegacion web y servicios nativos de Windows.'
            SafeAlternative       = 'Inspeccionar primero los contenedores existentes en modo solo lectura.'
            AuthorizationState    = 'Proposed'
            AnalystDecisionReason = 'Pendiente de decision'
            ExecutionStatus       = 'NotExecuted'
        })
    }

    return @($proposals)
}

function Invoke-BHVerifiedScheduledTaskDisable {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string]$TaskName,

        [Parameter(Mandatory = $false)]
        [string]$TaskPath = '\'
    )

    if (-not $PSCmdlet.ShouldProcess($TaskName, "Deshabilitar tarea programada")) {
        return [PSCustomObject]@{
            Target       = $TaskName
            TaskName     = $TaskName
            TaskPath     = $TaskPath
            Verified     = $true
            Status       = 'WhatIf'
            ErrorMessage = ''
        }
    }

    try {
        if (-not (Get-Command -Name 'Get-ScheduledTask' -ErrorAction SilentlyContinue)) {
            $errCmd = Write-BHError -Code 'BH-1010' -Context 'Get-ScheduledTask / Disable-ScheduledTask' -AuditModule 'containment' -AuditFunction 'Invoke-BHVerifiedScheduledTaskDisable' -AuditAction ("Deshabilitar tarea '{0}'" -f $TaskName) -AuditStatus 'NO APLICADO' -TargetArtifact $TaskName
            return [PSCustomObject]@{ Target = $TaskName; TaskName = $TaskName; TaskPath = $TaskPath; Verified = $false; Status = 'NO APLICADO'; ErrorMessage = $errCmd.DisplayLine }
        }
        $cleanName = ($TaskName -replace '^\\+', '').Trim()
        $taskObj = $null
        if (-not [string]::IsNullOrWhiteSpace($TaskPath) -and $TaskPath.StartsWith('\')) {
            try {
                $taskObj = Get-ScheduledTask -TaskName $cleanName -TaskPath $TaskPath -ErrorAction Stop
            }
            catch {
                $taskObj = $null
            }
        }
        if ($null -eq $taskObj) {
            $taskObj = @(Get-ScheduledTask -TaskName $cleanName -ErrorAction Stop | Select-Object -First 1)
            if ($taskObj.Count -gt 0) { $taskObj = $taskObj[0] } else { $taskObj = $null }
        }
        if ($null -eq $taskObj) {
            throw ("La tarea programada '{0}' no existe en el sistema." -f $cleanName)
        }

        $wasAlreadyDisabled = ([string]$taskObj.State -eq 'Disabled' -or [string]$taskObj.State -eq '1')
        $null = Disable-ScheduledTask -InputObject $taskObj -ErrorAction Stop
        $afterTask = Get-ScheduledTask -TaskName $taskObj.TaskName -TaskPath $taskObj.TaskPath -ErrorAction Stop
        $verified = ($afterTask.State -eq 'Disabled' -or [string]$afterTask.State -eq '1')

        $statusStr = if ($verified) { 'Completed' } else { 'NO APLICADO' }
        # Solo se registra para reversion si BunnyHunter la cambio (una tarea ya deshabilitada no debe re-habilitarse al revertir)
        if ($verified -and -not $wasAlreadyDisabled) {
            if ($null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('DisabledTasks').Count -gt 0) {
                $Script:BHSession.DisabledTasks += [PSCustomObject]@{
                    TaskName = $taskObj.TaskName
                    TaskPath = $taskObj.TaskPath
                }
            }
        }
        elseif (-not $verified) {
            $null = Write-BHError -Code 'BH-1906' -Context ("La tarea '{0}' quedo en estado '{1}'" -f $cleanName, $afterTask.State)
        }

        Write-BHAuditEntry `
            -Module 'containment' `
            -Function 'Invoke-BHVerifiedScheduledTaskDisable' `
            -ActionRequested ("Deshabilitar y verificar tarea programada '{0}'" -f $cleanName) `
            -Status $statusStr `
            -Result ("Verified={0} | FinalState={1} | AlreadyDisabled={2}" -f $verified, $afterTask.State, $wasAlreadyDisabled) `
            -TargetArtifact ("{0}{1}" -f $taskObj.TaskPath, $taskObj.TaskName)

        return [PSCustomObject]@{
            Target       = ("{0}{1}" -f $taskObj.TaskPath, $taskObj.TaskName)
            TaskName     = $taskObj.TaskName
            TaskPath     = $taskObj.TaskPath
            Verified     = [bool]$verified
            Status       = $statusStr
            ErrorMessage = ''
        }
    }
    catch {
        $errTask = Write-BHError `
            -Code 'BH-1906' `
            -AutoResolveCode `
            -Domain 'Response' `
            -Context $TaskName `
            -ErrorObject $_ `
            -AuditModule 'containment' `
            -AuditFunction 'Invoke-BHVerifiedScheduledTaskDisable' `
            -AuditAction ("Deshabilitar y verificar tarea programada '{0}'" -f $TaskName) `
            -AuditStatus 'NO APLICADO' `
            -TargetArtifact $TaskName

        return [PSCustomObject]@{
            Target       = $TaskName
            TaskName     = $TaskName
            TaskPath     = $TaskPath
            Verified     = $false
            Status       = 'NO APLICADO'
            ErrorMessage = $errTask.DisplayLine
        }
    }
}

function Invoke-BHVerifiedServiceDisableAndStop {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ServiceName,

        [Parameter(Mandatory = $false)]
        [switch]$StopOnly
    )

    if (-not $PSCmdlet.ShouldProcess($ServiceName, "Deshabilitar y detener servicio")) {
        return [PSCustomObject]@{
            ServiceName     = $ServiceName
            StopOnly        = [bool]$StopOnly
            Verified        = $true
            Status          = 'WhatIf'
            PreStartMode    = ''
            PostStartMode   = 'Disabled'
            PostState       = 'Stopped'
            ErrorMessage    = ''
        }
    }

    $cleanSvcName = ($ServiceName -replace '\s*\[OCULTO_EN_GUI_CLI\]$', '').Trim()
    try {
        $svcBefore = Microsoft.PowerShell.Management\Get-Service -Name $cleanSvcName -ErrorAction Stop
        $prevStartType = [string]$svcBefore.StartType
        $prevStatus = [string]$svcBefore.Status

        if (-not $StopOnly) {
            Microsoft.PowerShell.Management\Set-Service -Name $cleanSvcName -StartupType Disabled -ErrorAction Stop
            # Registrar inmediatamente para reversion aunque Stop-Service falle despues
            if ($null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('DisabledServices').Count -gt 0) {
                $alreadyRecorded = @($Script:BHSession.DisabledServices | Where-Object { $_.ServiceName -eq $cleanSvcName }).Count -gt 0
                if (-not $alreadyRecorded) {
                    $Script:BHSession.DisabledServices += [PSCustomObject]@{
                        ServiceName       = $cleanSvcName
                        PreviousStartType = if ([string]::IsNullOrWhiteSpace($prevStartType)) { 'Manual' } else { $prevStartType }
                        PreviousStatus    = $prevStatus
                    }
                }
            }
        }
        if ($svcBefore.Status -ne 'Stopped') {
            Microsoft.PowerShell.Management\Stop-Service -Name $cleanSvcName -Force -ErrorAction Stop
        }

        $svcAfter = Microsoft.PowerShell.Management\Get-Service -Name $cleanSvcName -ErrorAction Stop
        $stoppedOk = ($svcAfter.Status -eq 'Stopped')
        $disabledOk = if ($StopOnly) { $true } else { ([string]$svcAfter.StartType -eq 'Disabled') }
        $verified = ($stoppedOk -and $disabledOk)

        $statusStr = if ($verified) { 'Completed' } else { 'NO APLICADO' }
        if ($verified -and $StopOnly) {
            if ($null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('DisabledServices').Count -gt 0) {
                $alreadyRecorded = @($Script:BHSession.DisabledServices | Where-Object { $_.ServiceName -eq $cleanSvcName }).Count -gt 0
                if (-not $alreadyRecorded) {
                    $Script:BHSession.DisabledServices += [PSCustomObject]@{
                        ServiceName       = $cleanSvcName
                        PreviousStartType = if ([string]::IsNullOrWhiteSpace($prevStartType)) { 'Manual' } else { $prevStartType }
                        PreviousStatus    = $prevStatus
                    }
                }
            }
        }
        elseif (-not $verified) {
            $null = Write-BHError -Code 'BH-1905' -Context ("Servicio '{0}' quedo en Status={1}, StartType={2}" -f $cleanSvcName, $svcAfter.Status, $svcAfter.StartType)
        }

        Write-BHAuditEntry `
            -Module 'containment' `
            -Function 'Invoke-BHVerifiedServiceDisableAndStop' `
            -ActionRequested ("Detener/deshabilitar y verificar servicio '{0}'" -f $cleanSvcName) `
            -Status $statusStr `
            -Result ("Verified={0} | Status={1} | StartType={2}" -f $verified, $svcAfter.Status, $svcAfter.StartType) `
            -TargetArtifact $cleanSvcName

        return [PSCustomObject]@{
            Target       = $cleanSvcName
            Verified     = [bool]$verified
            Status       = $statusStr
            ErrorMessage = ''
        }
    }
    catch {
        $errSvc = Write-BHError `
            -Code 'BH-1905' `
            -AutoResolveCode `
            -Domain 'Response' `
            -Context $cleanSvcName `
            -ErrorObject $_ `
            -AuditModule 'containment' `
            -AuditFunction 'Invoke-BHVerifiedServiceDisableAndStop' `
            -AuditAction ("Detener/deshabilitar y verificar servicio '{0}'" -f $cleanSvcName) `
            -AuditStatus 'NO APLICADO' `
            -TargetArtifact $cleanSvcName

        return [PSCustomObject]@{
            Target       = $cleanSvcName
            Verified     = $false
            Status       = 'NO APLICADO'
            ErrorMessage = $errSvc.DisplayLine
        }
    }
}

function Invoke-BHVerifiedProcessStop {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [int]$ProcessId,

        # Identidad esperada (capturada en la adquisicion). Si se indica, el PID solo se termina si coincide:
        # evita matar un proceso distinto que haya reutilizado el mismo PID desde la adquisicion.
        [Parameter(Mandatory = $false)]
        [string]$ExpectedName = '',

        [Parameter(Mandatory = $false)]
        [string]$ExpectedPath = '',

        [Parameter(Mandatory = $false)]
        [string]$ExpectedStartTimeUtc = ''
    )

    if (-not $PSCmdlet.ShouldProcess(("PID {0}" -f $ProcessId), "Terminar proceso sospechoso")) {
        return [PSCustomObject]@{
            Target       = ("PID:{0}" -f $ProcessId)
            Verified     = $true
            Status       = 'WhatIf'
            ErrorMessage = ''
        }
    }

    if ($ProcessId -eq [int]$PID -or $ProcessId -le 4) {
        return [PSCustomObject]@{
            Target       = ("PID:{0}" -f $ProcessId)
            Verified     = $false
            Status       = 'NO APLICADO'
            ErrorMessage = 'PID protegido o propio del sistema/herramienta'
        }
    }

    try {
        $procBefore = Microsoft.PowerShell.Management\Get-Process -Id $ProcessId -ErrorAction Stop

        # Verificacion de identidad antes de actuar (nombre, ruta y hora de inicio)
        $identityIssues = New-Object System.Collections.Generic.List[string]
        if (-not [string]::IsNullOrWhiteSpace($ExpectedName)) {
            $expName = [System.IO.Path]::GetFileNameWithoutExtension($ExpectedName)
            if ([string]$procBefore.ProcessName -ine $expName) {
                $identityIssues.Add(("Nombre actual '{0}' distinto del adquirido '{1}'" -f $procBefore.ProcessName, $ExpectedName))
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($ExpectedPath)) {
            $curPath = ''
            try { $curPath = [string]$procBefore.Path } catch { $curPath = '' }
            if (-not [string]::IsNullOrWhiteSpace($curPath) -and $curPath -ine $ExpectedPath) {
                $identityIssues.Add(("Ruta actual '{0}' distinta de la adquirida '{1}'" -f $curPath, $ExpectedPath))
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($ExpectedStartTimeUtc) -and $ExpectedStartTimeUtc -match '^\d{4}-') {
            try {
                $expStart = [datetime]::Parse($ExpectedStartTimeUtc, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal)
                $curStart = $procBefore.StartTime.ToUniversalTime()
                if ([Math]::Abs(($curStart - $expStart).TotalSeconds) -gt 2) {
                    $identityIssues.Add(("Hora de inicio actual {0:yyyy-MM-ddTHH:mm:ssZ} distinta de la adquirida {1}" -f $curStart, $ExpectedStartTimeUtc))
                }
            }
            catch {
                Write-Verbose ("No se pudo comparar la hora de inicio del PID {0}: {1}" -f $ProcessId, $_.Exception.Message)
            }
        }
        if ($identityIssues.Count -gt 0) {
            throw ("Verificacion de identidad fallida; posible reutilizacion de PID, no se termina el proceso: {0}" -f ($identityIssues -join ' | '))
        }

        Microsoft.PowerShell.Management\Stop-Process -Id $ProcessId -Force -ErrorAction Stop
        Start-Sleep -Milliseconds 300

        $stillAlive = $false
        try {
            $procAfter = Microsoft.PowerShell.Management\Get-Process -Id $ProcessId -ErrorAction Stop
            if ($null -ne $procAfter -and (-not $procAfter.HasExited)) {
                $stillAlive = $true
            }
        }
        catch {
            $stillAlive = $false
        }

        $verified  = (-not $stillAlive)
        $statusStr = if ($verified) { 'Completed' } else { 'NO APLICADO' }
        if (-not $verified) {
            $null = Write-BHError -Code 'BH-1904' -Context ("PID {0} ({1}) continua activo tras Stop-Process" -f $ProcessId, $procBefore.ProcessName)
        }

        Write-BHAuditEntry `
            -Module 'containment' `
            -Function 'Invoke-BHVerifiedProcessStop' `
            -ActionRequested ("Detener y verificar proceso PID {0} ({1})" -f $ProcessId, $procBefore.ProcessName) `
            -Status $statusStr `
            -Result ("Verified={0} | Terminated={1}" -f $verified, (-not $stillAlive)) `
            -TargetArtifact ("PID:{0}" -f $ProcessId)

        return [PSCustomObject]@{
            Target       = ("PID:{0}" -f $ProcessId)
            Verified     = [bool]$verified
            Status       = $statusStr
            ErrorMessage = ''
        }
    }
    catch {
        $errProc = Write-BHError `
            -Code 'BH-1904' `
            -AutoResolveCode `
            -Domain 'Response' `
            -Context ("PID {0}" -f $ProcessId) `
            -ErrorObject $_ `
            -AuditModule 'containment' `
            -AuditFunction 'Invoke-BHVerifiedProcessStop' `
            -AuditAction ("Detener y verificar proceso PID {0}" -f $ProcessId) `
            -AuditStatus 'NO APLICADO' `
            -TargetArtifact ("PID:{0}" -f $ProcessId)

        return [PSCustomObject]@{
            Target       = ("PID:{0}" -f $ProcessId)
            Verified     = $false
            Status       = 'NO APLICADO'
            ErrorMessage = $errProc.DisplayLine
        }
    }
}

function Invoke-BHVerifiedFirewallRuleAdd {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string]$DisplayName,

        [Parameter(Mandatory = $true)]
        [ValidateSet('Inbound', 'Outbound')]
        [string]$Direction,

        [Parameter(Mandatory = $false)]
        [string]$Program = '',

        [Parameter(Mandatory = $false)]
        [string]$Service = '',

        [Parameter(Mandatory = $false)]
        [string]$Protocol = '',

        [Parameter(Mandatory = $false)]
        [string[]]$LocalPort = @(),

        [Parameter(Mandatory = $false)]
        [string[]]$RemotePort = @(),

        [Parameter(Mandatory = $false)]
        [string[]]$RemoteAddress = @()
    )

    if (-not $PSCmdlet.ShouldProcess($DisplayName, "Agregar regla de bloqueo en firewall")) {
        return [PSCustomObject]@{
            DisplayName = $DisplayName
            Direction   = $Direction
            Verified    = $true
            Status      = 'WhatIf'
            Program     = $Program
            Service     = $Service
        }
    }

    try {
        if (-not (Get-Command -Name 'New-NetFirewallRule' -ErrorAction SilentlyContinue)) {
            $errFwCmd = Write-BHError -Code 'BH-1010' -Context 'New-NetFirewallRule' -AuditModule 'containment' -AuditFunction 'Invoke-BHVerifiedFirewallRuleAdd' -AuditAction ("Crear regla Firewall '{0}'" -f $DisplayName) -AuditStatus 'NO APLICADO' -TargetArtifact $DisplayName
            return [PSCustomObject]@{ Target = $DisplayName; RuleName = $DisplayName; Verified = $false; Status = 'NO APLICADO'; ErrorMessage = $errFwCmd.DisplayLine }
        }
        $fwParams = @{
            DisplayName = $DisplayName
            Group       = 'BunnyHunter'
            Direction   = $Direction
            Action      = 'Block'
            Enabled     = 'True'
            ErrorAction = 'Stop'
        }
        if (-not [string]::IsNullOrWhiteSpace($Program)) { $fwParams['Program'] = $Program }
        if (-not [string]::IsNullOrWhiteSpace($Service)) { $fwParams['Service'] = $Service }
        if (-not [string]::IsNullOrWhiteSpace($Protocol)) { $fwParams['Protocol'] = $Protocol }
        if (@($LocalPort).Count -gt 0)     { $fwParams['LocalPort']     = $LocalPort }
        if (@($RemotePort).Count -gt 0)    { $fwParams['RemotePort']    = $RemotePort }
        if (@($RemoteAddress).Count -gt 0) {
            # Retirar sufijo de ambito IPv6 (%12) que New-NetFirewallRule rechaza
            $cleanIps = @($RemoteAddress | ForEach-Object { ([string]$_ -replace '%.*$', '').Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
            if ($cleanIps.Count -gt 0) { $fwParams['RemoteAddress'] = $cleanIps }
        }

        $null = New-NetFirewallRule @fwParams

        $checkRules = @(Get-NetFirewallRule -DisplayName $DisplayName -ErrorAction Stop)
        $verified = ($checkRules.Count -gt 0 -and ([string]$checkRules[0].Enabled -eq 'True') -and ([string]$checkRules[0].Action -eq 'Block'))
        $statusStr = if ($verified) { 'Completed' } else { 'NO APLICADO' }

        if ($verified) {
            if ($null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('CreatedFirewallRules').Count -gt 0) {
                if ($Script:BHSession.CreatedFirewallRules -notcontains $DisplayName) {
                    $Script:BHSession.CreatedFirewallRules += $DisplayName
                }
            }
        }
        else {
            $null = Write-BHError -Code 'BH-1907' -Context ("Regla '{0}' no verificada como Block/Enabled" -f $DisplayName)
        }

        Write-BHAuditEntry `
            -Module 'containment' `
            -Function 'Invoke-BHVerifiedFirewallRuleAdd' `
            -ActionRequested ("Crear y verificar regla Firewall '{0}' (Group=BunnyHunter)" -f $DisplayName) `
            -Status $statusStr `
            -Result ("Verified={0} | Direction={1} | Group=BunnyHunter" -f $verified, $Direction) `
            -TargetArtifact $DisplayName

        return [PSCustomObject]@{
            Target       = $DisplayName
            RuleName     = $DisplayName
            Verified     = [bool]$verified
            Status       = $statusStr
            ErrorMessage = ''
        }
    }
    catch {
        $errFw = Write-BHError `
            -Code 'BH-1907' `
            -AutoResolveCode `
            -Domain 'Firewall' `
            -Context $DisplayName `
            -ErrorObject $_ `
            -AuditModule 'containment' `
            -AuditFunction 'Invoke-BHVerifiedFirewallRuleAdd' `
            -AuditAction ("Crear y verificar regla Firewall '{0}' (Group=BunnyHunter)" -f $DisplayName) `
            -AuditStatus 'NO APLICADO' `
            -TargetArtifact $DisplayName

        return [PSCustomObject]@{
            Target       = $DisplayName
            RuleName     = $DisplayName
            Verified     = $false
            Status       = 'NO APLICADO'
            ErrorMessage = $errFw.DisplayLine
        }
    }
}

function Invoke-BHCagedMalwareZipPackage {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [System.Security.SecureString]$SecurePassword = $null
    )

    if (-not $PSCmdlet.ShouldProcess("CagedMalwarePackage", "Empaquetar muestras en ZIP protegido BHV2")) {
        return [PSCustomObject]@{
            ZipPath      = ''
            AesPath      = ''
            Verified     = $true
            Status       = 'WhatIf'
        }
    }

    Write-BHAuditEntry `
        -Module 'containment' `
        -Function 'Invoke-BHCagedMalwareZipPackage' `
        -ActionRequested 'Empaquetar muestras desactivadas en ZIP con guia de reactivacion y cifrado BHV2 (AES-256-CBC + HMAC-SHA256)' `
        -Status 'Started'

    try {
    $stageDir = Join-Path -Path $Script:BHSession.PreservationDir -ChildPath ("Malware_Caged_Staging_{0}" -f $Script:BHSession.SessionId)
    $samplesSubDir = Join-Path -Path $stageDir -ChildPath 'Muestras_Y_Evidencias_Malware'
    if (-not (Microsoft.PowerShell.Management\Test-Path -LiteralPath $samplesSubDir)) {
        $null = New-Item -Path $samplesSubDir -ItemType Directory -Force -ErrorAction Stop
    }

    # 1. Copiar los archivos preservados SIN BORRAR LOS ORIGINALES
    $copiedFiles = New-Object System.Collections.Generic.List[string]
    $sourceEvItems = if ($null -ne $Script:BHSession.LastPreservationPack -and $Script:BHSession.LastPreservationPack.Items) {
        @($Script:BHSession.LastPreservationPack.Items)
    } else {
        @($Script:BHSession.PreservedEvidence)
    }
    foreach ($ev in $sourceEvItems) {
        if ($null -ne $ev -and $ev.PSObject.Properties.Match('PreservedCopyPath').Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($ev.PreservedCopyPath) -and (Microsoft.PowerShell.Management\Test-Path -LiteralPath $ev.PreservedCopyPath -PathType Leaf)) {
            $destFile = Join-Path -Path $samplesSubDir -ChildPath ([System.IO.Path]::GetFileName($ev.PreservedCopyPath))
            try {
                Microsoft.PowerShell.Management\Copy-Item -LiteralPath $ev.PreservedCopyPath -Destination $destFile -Force -ErrorAction Stop
                $copiedFiles.Add($destFile)
            }
            catch {
                Write-BHAuditEntry `
                    -Module 'containment' `
                    -Function 'Invoke-BHCagedMalwareZipPackage' `
                    -ActionRequested ("Copiar evidencia a staging '{0}'" -f $ev.PreservedCopyPath) `
                    -Status 'Failed' `
                    -ErrorMessage $_.Exception.Message `
                    -TargetArtifact $ev.PreservedCopyPath
            }
        }
    }

    # Exportar estado completo de artefactos detectados en la sesion
    $malwareContextJson = Join-Path -Path $stageDir -ChildPath 'Estado_Completo_Malware_Capturado.json'
    $contextPayload = [PSCustomObject]@{
        CaseId                    = $Script:BHSession.CaseId
        SessionId                 = $Script:BHSession.SessionId
        PackagedUtc               = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        MalwareServices           = @($Script:BHSession.Services | Where-Object { $_.ForensicFocusInterest -eq $true })
        MalwareDrivers            = @($Script:BHSession.Drivers | Where-Object { $_.ForensicFocusInterest -eq $true })
        MalwarePersistence        = @($Script:BHSession.PersistenceItems | Where-Object { $_.ForensicFocusInterest -eq $true })
        MalwareProcesses          = @($Script:BHSession.Processes | Where-Object { $_.ForensicFocusInterest -eq $true })
        MalwareTcpSockets         = @($Script:BHSession.NetworkConnections | Where-Object { $_.IsTargetPortFocus -eq $true })
        DynamicPathCompanions     = @($Script:BHSession.DynamicPathFindings)
        DeobfuscatedCmdScripts    = @($Script:BHSession.DeobfuscatedScripts)
        AnalyzedMalwareFiles      = @($Script:BHSession.AnalyzedFiles)
        CreatedFirewallRules      = @($Script:BHSession.CreatedFirewallRules)
    }
    $contextPayload | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $malwareContextJson -Encoding ASCII -ErrorAction Stop

    # 2. Generar el archivo COMO_REACTIVAR_PARA_ESTUDIO.txt y el script de reversion Revert-BHContainment.ps1.
    # El script de reversion se construye a partir del ESTADO REALMENTE MODIFICADO (servicios con su tipo de inicio
    # previo, tareas que BunnyHunter deshabilito, reglas creadas...) con literales escapados (sin inyeccion).
    $revertObj = Write-BHRevertScript -ExtraDestinationDir $stageDir
    $revertLines = if ($null -ne $revertObj) { @($revertObj.ScriptText -split "`r`n") } else { @('# No se pudo generar el script de reversion') }
    $revertScriptPath = Join-Path -Path $stageDir -ChildPath 'Revert-BHContainment.ps1'
    $recordedRules = @($Script:BHSession.CreatedFirewallRules)
    $detectedSvcs = @($Script:BHSession.DisabledServices | ForEach-Object { [string]$_.ServiceName })
    $detectedTasks = @($Script:BHSession.DisabledTasks)

    $reactivateTxtPath = Join-Path -Path $stageDir -ChildPath 'COMO_REACTIVAR_PARA_ESTUDIO.txt'
    $svcListText  = if ($detectedSvcs.Count -gt 0) { ($detectedSvcs -join ', ') } else { 'Ningun servicio modificado en la sesion' }
    $taskListText = if ($detectedTasks.Count -gt 0) { (($detectedTasks | ForEach-Object { "{0}{1}" -f $_.TaskPath, $_.TaskName }) -join ', ') } else { 'Ninguna tarea deshabilitada en la sesion' }
    $ruleListText = if ($recordedRules.Count -gt 0) { ($recordedRules -join ', ') } else { 'Ninguna regla creada en la sesion (Grupo Firewall: BunnyHunter)' }

    $reactivateLines = @(
        "==============================================================================",
        " GUIA TECNICA DE REACTIVACION Y REVERSION EN VM AISLADA DE ESTUDIO",
        " Generado por: BunnyHunter - Modo Desactivacion / Jaula VM",
        (" Caso: {0} | Sesion: {1}" -f $Script:BHSession.CaseId, $Script:BHSession.SessionId),
        "==============================================================================",
        "",
        "[!] ADVERTENCIA DE SEGURIDAD ANTES DE REACTIVAR:",
        "  1. NUNCA ejecute estos pasos en su equipo anfitrion ni en una red conectada a Internet.",
        "  2. Verifique que el adaptador de red de la VM este en modo 'Host-Only' o 'Internal Network'.",
        "  3. Tome una instantanea (Snapshot) limpia de la VM antes de reactivar la muestra.",
        "",
        "------------------------------------------------------------------------------",
        " PASO 1: COMO DESCIFRAR EL CONTENEDOR .ZIP.AES (BHV2 AES-256-CBC + HMAC-SHA256)",
        "------------------------------------------------------------------------------",
        "  En PowerShell 5.1 dentro de la VM de laboratorio, cargue BunnyHunter y ejecute:",
        "    Unprotect-BHFileWithPassword ``",
        "        -EncryptedFilePath '.\Malware_Caged_Sample_<SessionId>.zip.aes' ``",
        "        -OutputRestoredPath '.\Malware_Caged_Sample_Restored.zip'",
        "  (El comando solicitara la contrasena de forma segura mediante Read-Host -AsSecureString",
        "   y verificara el HMAC-SHA256 en tiempo constante antes de descifrar).",
        "",
        "------------------------------------------------------------------------------",
        " PASO 2: OBJETIVOS REALES DESACTIVADOS EN ESTA SESION (SIN BORRAR ARCHIVOS)",
        "------------------------------------------------------------------------------",
        ("  - Servicios detectados/desactivados : {0}" -f $svcListText),
        ("  - Tareas programadas deshabilitadas : {0}" -f $taskListText),
        ("  - Reglas de Firewall (-Group BunnyHunter): {0}" -f $ruleListText),
        "  - Script de reversion incluido en el ZIP : Revert-BHContainment.ps1",
        "",
        "------------------------------------------------------------------------------",
        " PASO 3: COMANDOS DE REVERSION (O EJECUTE .\Revert-BHContainment.ps1)",
        "------------------------------------------------------------------------------",
        "  A) Eliminar todas las reglas de Firewall creadas por BunnyHunter:",
        "     Remove-NetFirewallRule -Group 'BunnyHunter'",
        "",
        "  B) Comandos especificos generados para los objetivos detectados en la sesion:"
    ) + @($revertLines | ForEach-Object { "     " + $_ }) + @(
        "=============================================================================="
    )
    Set-Content -LiteralPath $reactivateTxtPath -Value ($reactivateLines -join "`r`n") -Encoding ASCII -ErrorAction Stop
    Register-BHTrustedOutputArtifact -FilePath $reactivateTxtPath

    # 3. Empaquetar todo en un archivo .ZIP
    $zipOutPath = Join-Path -Path $Script:BHSession.PreservationDir -ChildPath ("Malware_Caged_Sample_{0}.zip" -f $Script:BHSession.SessionId)
    if (Microsoft.PowerShell.Management\Test-Path -LiteralPath $zipOutPath -PathType Leaf) {
        $null = Set-BHVerifiedFileAttribute -FilePath $zipOutPath -ResetToNormal -ModuleName 'containment'
        Microsoft.PowerShell.Management\Remove-Item -LiteralPath $zipOutPath -Force -ErrorAction Stop
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    [System.IO.Compression.ZipFile]::CreateFromDirectory($stageDir, $zipOutPath)

    # 4. Cifrar el ZIP en formato BHV2 (AES-256-CBC + HMAC-SHA256 con PBKDF2 >=200.000 iteraciones)
    $aesZipPath = ("{0}.aes" -f $zipOutPath)
    $encZipObj = Protect-BHFileWithPassword `
        -SourceFilePath $zipOutPath `
        -OutputEncryptedPath $aesZipPath `
        -SecurePassword $SecurePassword

    $zipHashObj = Get-BHFileSha256 -FilePath $zipOutPath -ModuleName 'containment'
    $zipAttrObj = Set-BHVerifiedFileAttribute -FilePath $zipOutPath -AddFlags ([System.IO.FileAttributes]::ReadOnly) -ModuleName 'containment'
    Register-BHTrustedOutputArtifact -FilePath $zipOutPath
    Register-BHTrustedOutputArtifact -FilePath $aesZipPath

    Write-Host ""
    Write-Host "==============================================================================" -ForegroundColor Green
    Write-Host " PAQUETE DE MALWARE DESACTIVADO (JAULA VM) + GUIA DE REACTIVACION CREADO" -ForegroundColor Green
    Write-Host "==============================================================================" -ForegroundColor Green
    Write-Host (" [+] Guia de Reactivacion Incluida : COMO_REACTIVAR_PARA_ESTUDIO.txt") -ForegroundColor Cyan
    Write-Host (" [+] Script de Reversion Incluido  : Revert-BHContainment.ps1") -ForegroundColor Cyan
    Write-Host (" [+] Paquete ZIP (+R Barrera Uso)  : {0} (Verificado={1})" -f $zipOutPath, $zipAttrObj.Verified) -ForegroundColor Green
    Write-Host (" [+] SHA-256 del ZIP               : {0}" -f $zipHashObj.Sha256) -ForegroundColor Cyan
    Write-Host (" [+] ZIP Cifrado BHV2 (AES+HMAC)   : {0}" -f $encZipObj.EncryptedPath) -ForegroundColor Yellow
    Write-Host (" [+] SHA-256 del ZIP.AES           : {0}" -f $encZipObj.EncryptedSha256) -ForegroundColor Yellow
    Write-Host "==============================================================================" -ForegroundColor Green

    $pkgStatus = if ($zipAttrObj.Verified -and $encZipObj.ReadOnlyLocked) { 'Completed' } else { 'NO APLICADO' }
    Write-BHAuditEntry `
        -Module 'containment' `
        -Function 'Invoke-BHCagedMalwareZipPackage' `
        -ActionRequested 'Finalizar empaquetado ZIP + Revert-BHContainment.ps1 + COMO_REACTIVAR_PARA_ESTUDIO.txt + cifrado BHV2' `
        -Status $pkgStatus `
        -Result ("Zip={0} | ZipSHA256={1} | EncryptedZip={2} | Format=BHV2" -f $zipOutPath, $zipHashObj.Sha256, $encZipObj.EncryptedPath) `
        -TargetArtifact $encZipObj.EncryptedPath

    return [PSCustomObject]@{
        StagingDirectory      = $stageDir
        ReactivationGuidePath = $reactivateTxtPath
        RevertScriptPath      = $revertScriptPath
        ZipPath               = $zipOutPath
        ZipSha256             = $zipHashObj.Sha256
        EncryptedZipPath      = $encZipObj.EncryptedPath
        EncryptedZipSha256    = $encZipObj.EncryptedSha256
        CopiedFilesCount      = $copiedFiles.Count
    }
    }
    catch {
        $errCage = Write-BHError `
            -Code 'BH-1908' `
            -AutoResolveCode `
            -Context 'Empaquetado Jaula VM (.zip.aes)' `
            -ErrorObject $_ `
            -AuditModule 'containment' `
            -AuditFunction 'Invoke-BHCagedMalwareZipPackage' `
            -AuditAction 'Empaquetar muestras en contenedor Jaula VM BHV2' `
            -AuditStatus 'Failed'
        return [PSCustomObject]@{
            StagingDirectory      = ''
            ReactivationGuidePath = ''
            RevertScriptPath      = ''
            ZipPath               = ''
            ZipSha256             = ''
            EncryptedZipPath      = ''
            EncryptedZipSha256    = ''
            CopiedFilesCount      = 0
            ErrorMessage          = $errCage.DisplayLine
        }
    }
}

function Invoke-BHControlledContainment {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $false)]
        [switch]$PlanOnly
    )

    if (-not $PSCmdlet.ShouldProcess("ContainmentActions", "Ejecutar contencion controlada sobre los artefactos autorizados")) {
        return @()
    }

    # Politica del manual: en modo real la contencion exige sesion iniciada con -AllowResponseActions
    if (-not $PlanOnly -and -not $Script:BHSession.UseSyntheticData -and -not $Script:BHSession.AllowResponseActions) {
        $null = Write-BHError -Code 'BH-1203' -Context 'Opcion [11] Contencion controlada' -AuditOption '11' -AuditModule 'containment' -AuditFunction 'Invoke-BHControlledContainment' -AuditAction 'Contencion controlada' -AuditStatus 'Skipped'
        return @()
    }

    Write-BHSectionHeader -Title 'OPCION [11] - CONTENCION CONTROLADA BAJO AUTORIZACION EXPLICITA' -Subtitle 'Flujo de 12 pasos respaldado por evidencias. Ningun cambio se aplica sin autorizacion individual.'

    Write-BHAuditEntry `
        -OptionSelected '11' `
        -Module 'containment' `
        -Function 'Invoke-BHControlledContainment' `
        -ActionRequested 'Iniciar evaluacion de propuestas de contencion controlada' `
        -Status 'Started'

    try {
        if (-not $PlanOnly -and -not $Script:BHSession.UseSyntheticData -and -not (Test-BHIsAdmin)) {
            $null = Write-BHError -Code 'BH-1008' -Context 'Contencion [11] en modo real requiere privilegios de Administrador'
        }
        if ($null -eq $Script:BHSession.LastPreservationPack) {
            $null = Write-BHError -Code 'BH-1915' -Context 'No se ha ejecutado la preservacion forense [7] antes de contener'
        }

        $proposals = @(Get-BHContainmentProposals)
        if ($proposals.Count -eq 0) {
            $null = Write-BHError `
                -Code 'BH-1915' `
                -Context 'No hay propuestas de contencion respaldadas por evidencias en la sesion' `
                -AuditOption '11' `
                -AuditModule 'containment' `
                -AuditFunction 'Invoke-BHControlledContainment' `
                -AuditAction 'Evaluar propuestas de contencion' `
                -AuditStatus 'Skipped'
            return @()
        }

        foreach ($prop in $proposals) {
            $existing = @($Script:BHSession.ResponseProposals | Where-Object { $_.ProposalId -eq $prop.ProposalId })
            if ($existing.Count -eq 0) {
                $Script:BHSession.ResponseProposals += $prop
            }

            if ($PlanOnly) {
                Write-Host ("[PLAN] {0}: {1}" -f $prop.ProposalId, $prop.ProposedChange) -ForegroundColor Cyan
                continue
            }

            $authorized = Request-BHControlledActionAuthorization -Proposal $prop
            if ($authorized) {
                # Paso 9: Ejecutar unicamente la accion autorizada
                Write-BHAuditEntry `
                    -OptionSelected '11' `
                    -Module 'containment' `
                    -Function 'Invoke-BHControlledContainment' `
                    -ActionRequested ("Ejecutar accion autorizada {0}" -f $prop.ProposalId) `
                    -Status 'Started' `
                    -TargetArtifact $prop.TargetArtifact

                $vaultPwdPass = if ($Script:BHSession.PSObject.Properties.Match('VaultPassword').Count -gt 0) { $Script:BHSession.VaultPassword } else { $null }
                $finalAuditStatus = 'NO APLICADO'
                if ($Script:BHSession.UseSyntheticData) {
                    if ($prop.AuthorizationState -eq 'Authorized_VmCageMode' -or $prop.ProposalId -eq 'CONT-003') {
                        $cagePkg = Invoke-BHCagedMalwareZipPackage -SecurePassword $vaultPwdPass
                        $prop.ExecutionStatus = if (-not [string]::IsNullOrWhiteSpace($cagePkg.EncryptedZipPath)) { ("SimulatedSuccess_VmCaged_ZipCreated ({0})" -f $cagePkg.EncryptedZipPath) } else { 'NO APLICADO (Fallo empaquetado Jaula VM)' }
                    }
                    else {
                        $prop.ExecutionStatus = 'SimulatedSuccess_SyntheticMode'
                    }
                    $finalAuditStatus = if ($prop.ExecutionStatus -like 'NO APLICADO*') { 'NO APLICADO' } else { 'Completed' }
                    Write-Host ("[+] [MODO SINTETICO] Accion {0} simulada correctamente sin tocar el sistema anfitrion." -f $prop.ProposalId) -ForegroundColor Green
                }
                else {
                    $stepResults = New-Object System.Collections.Generic.List[PSObject]
                    try {
                        if ($prop.AuthorizationState -eq 'Authorized_VmCageMode' -or $prop.ProposalId -eq 'CONT-003') {
                            # 1. Deshabilitar y verificar tareas programadas detectadas en la sesion
                            foreach ($suspTask in @($Script:BHSession.PersistenceItems | Where-Object { $_.Mechanism -eq 'Scheduled_Task' -and $_.ForensicFocusInterest -eq $true })) {
                                if (-not [string]::IsNullOrWhiteSpace($suspTask.EntryName)) {
                                    $stepResults.Add((Invoke-BHVerifiedScheduledTaskDisable -TaskName $suspTask.EntryName -TaskPath ([string]$suspTask.Location)))
                                }
                            }

                            # 2. Deshabilitar, detener y bloquear en Firewall los servicios sospechosos detectados en la sesion
                            foreach ($malSvc in @($Script:BHSession.Services | Where-Object { $_.ForensicFocusInterest -eq $true })) {
                                $cleanSvcName = ($malSvc.ServiceName -replace '\s*\[OCULTO_EN_GUI_CLI\]$', '').Trim()
                                if (-not [string]::IsNullOrWhiteSpace($cleanSvcName)) {
                                    $stepResults.Add((Invoke-BHVerifiedServiceDisableAndStop -ServiceName $cleanSvcName))
                                    $stepResults.Add((Invoke-BHVerifiedFirewallRuleAdd -DisplayName ("BunnyHunter_VmCage_BlockSvc_{0}_Out" -f $cleanSvcName) -Direction Outbound -Service $cleanSvcName))
                                    $stepResults.Add((Invoke-BHVerifiedFirewallRuleAdd -DisplayName ("BunnyHunter_VmCage_BlockSvc_{0}_In" -f $cleanSvcName) -Direction Inbound -Service $cleanSvcName))
                                }
                            }

                            # 3. Detener y verificar procesos activos sin firma detectados en la sesion
                            # Los PIDs "ocultos" (sin identidad verificable) no se terminan: solo se bloquean via firewall/servicio.
                            foreach ($malProc in @($Script:BHSession.Processes | Where-Object { $_.ForensicFocusInterest -eq $true -and $_.SignatureStatus -notin @('Valid', 'HiddenProcess') -and [int]$_.PID -ne [int]$PID })) {
                                $stepResults.Add((Invoke-BHVerifiedProcessStop -ProcessId ([int]$malProc.PID) -ExpectedName ([string]$malProc.ProcessName) -ExpectedPath ([string]$malProc.ExecutablePath) -ExpectedStartTimeUtc ([string]$malProc.StartTimeUtc)))
                            }

                            # 4. Bloquear en Firewall por ejecutable (-Program) los binarios existentes detectados en la sesion (sin bloquear puertos web 443/8080 globalmente)
                            $malBins = @(
                                @($Script:BHSession.Processes | Where-Object { $_.ForensicFocusInterest -eq $true -and $_.ExecutablePath } | ForEach-Object { $_.ExecutablePath }) +
                                @($Script:BHSession.Services | Where-Object { $_.ForensicFocusInterest -eq $true -and $_.ResolvedBinaryPath } | ForEach-Object { $_.ResolvedBinaryPath }) +
                                @($Script:BHSession.DynamicPathFindings | Where-Object { $_.Extension -in @('.exe', '.dll', '.dat', '.sys') } | ForEach-Object { $_.FullPath })
                            ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and (Microsoft.PowerShell.Management\Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -Unique

                            foreach ($mb in $malBins) {
                                $binLeaf = [System.IO.Path]::GetFileName($mb)
                                $stepResults.Add((Invoke-BHVerifiedFirewallRuleAdd -DisplayName ("BunnyHunter_AntiPortHop_Out_{0}" -f $binLeaf) -Direction Outbound -Program $mb))
                                $stepResults.Add((Invoke-BHVerifiedFirewallRuleAdd -DisplayName ("BunnyHunter_AntiPortHop_In_{0}" -f $binLeaf) -Direction Inbound -Program $mb))
                            }

                            # 5. Si existen IPs remotas externas observadas en Get-NetTCPConnection para procesos sospechosos, bloquear hacia esas IPs remotas
                            $observedRemoteIps = @(
                                $Script:BHSession.NetworkConnections |
                                    Where-Object { $_.IsTargetPortFocus -eq $true -and $_.RemoteAddress -and $_.RemoteAddress -notin @('0.0.0.0', '127.0.0.1', '::', '::1') } |
                                    ForEach-Object { [string]$_.RemoteAddress } |
                                    Select-Object -Unique
                            )
                            if ($observedRemoteIps.Count -gt 0) {
                                $stepResults.Add((Invoke-BHVerifiedFirewallRuleAdd -DisplayName 'BunnyHunter_VmCage_Block_ObservedRemoteIPs_Out' -Direction Outbound -RemoteAddress $observedRemoteIps))
                            }

                            # 6. Empaquetar muestras en ZIP cifrado BHV2 con script de reversion
                            $cagePkg = Invoke-BHCagedMalwareZipPackage -SecurePassword $vaultPwdPass
                            $pkgVerified = ($null -ne $cagePkg -and -not [string]::IsNullOrWhiteSpace($cagePkg.EncryptedZipPath) -and (Microsoft.PowerShell.Management\Test-Path -LiteralPath $cagePkg.EncryptedZipPath -PathType Leaf))
                            $pkgErrMsg = if ($null -ne $cagePkg -and $cagePkg.PSObject.Properties.Match('ErrorMessage').Count -gt 0) { [string]$cagePkg.ErrorMessage } else { '' }
                            $stepResults.Add([PSCustomObject]@{
                                Target       = $(if ($null -ne $cagePkg -and $cagePkg.EncryptedZipPath) { $cagePkg.EncryptedZipPath } else { 'Malware_Caged_Sample.zip.aes' })
                                Verified     = [bool]$pkgVerified
                                Status       = $(if ($pkgVerified) { 'Completed' } else { 'NO APLICADO' })
                                ErrorMessage = $pkgErrMsg
                            })
                        }
                        elseif ($prop.ProposalId -eq 'CONT-001') {
                            # Bloquear por ejecutable (-Program), servicio (-Service) e IP remota observada en Get-NetTCPConnection (nunca puertos web globales 443/8080)
                            $targetBins = @(
                                @($Script:BHSession.Processes | Where-Object { $_.ForensicFocusInterest -eq $true -and $_.SignatureStatus -ne 'Valid' -and $_.ExecutablePath } | ForEach-Object { $_.ExecutablePath }) +
                                @($Script:BHSession.Services | Where-Object { $_.ForensicFocusInterest -eq $true -and $_.ResolvedBinaryPath } | ForEach-Object { $_.ResolvedBinaryPath })
                            ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and (Microsoft.PowerShell.Management\Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -Unique

                            $targetSvcs = @(
                                $Script:BHSession.Services | Where-Object { $_.ForensicFocusInterest -eq $true } | ForEach-Object { ($_.ServiceName -replace '\s*\[OCULTO_EN_GUI_CLI\]$', '').Trim() }
                            ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique

                            $liveRemoteIps = @()
                            $malPids = @($Script:BHSession.Processes | Where-Object { $_.ForensicFocusInterest -eq $true } | ForEach-Object { [int]$_.PID })
                            if ($malPids.Count -gt 0) {
                                try {
                                    $liveConns = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { [int]$_.OwningProcess -in $malPids })
                                    $liveRemoteIps = @(
                                        $liveConns |
                                            Where-Object { $_.RemoteAddress -and $_.RemoteAddress -notin @('0.0.0.0', '127.0.0.1', '::', '::1') } |
                                            ForEach-Object { [string]$_.RemoteAddress } |
                                            Select-Object -Unique
                                    )
                                }
                                catch {
                                    Write-BHAuditEntry `
                                        -OptionSelected '11' `
                                        -Module 'containment' `
                                        -Function 'Invoke-BHControlledContainment' `
                                        -ActionRequested 'Consultar Get-NetTCPConnection en vivo para CONT-001' `
                                        -Status 'Failed' `
                                        -ErrorMessage $_.Exception.Message
                                }
                            }

                            foreach ($tb in $targetBins) {
                                $binLeaf = [System.IO.Path]::GetFileName($tb)
                                $stepResults.Add((Invoke-BHVerifiedFirewallRuleAdd -DisplayName ("BunnyHunter_AntiPortHop_Block_{0}_Out" -f $binLeaf) -Direction Outbound -Program $tb))
                                $stepResults.Add((Invoke-BHVerifiedFirewallRuleAdd -DisplayName ("BunnyHunter_AntiPortHop_Block_{0}_In" -f $binLeaf) -Direction Inbound -Program $tb))
                            }
                            foreach ($svcName in $targetSvcs) {
                                $stepResults.Add((Invoke-BHVerifiedFirewallRuleAdd -DisplayName ("BunnyHunter_AntiPortHop_BlockSvc_{0}_Out" -f $svcName) -Direction Outbound -Service $svcName))
                                $stepResults.Add((Invoke-BHVerifiedFirewallRuleAdd -DisplayName ("BunnyHunter_AntiPortHop_BlockSvc_{0}_In" -f $svcName) -Direction Inbound -Service $svcName))
                            }
                            if ($liveRemoteIps.Count -gt 0) {
                                $stepResults.Add((Invoke-BHVerifiedFirewallRuleAdd -DisplayName 'BunnyHunter_AntiPortHop_BlockRemoteIPs_Out' -Direction Outbound -RemoteAddress $liveRemoteIps))
                            }
                        }
                        elseif ($prop.ProposalId -eq 'CONT-002') {
                            foreach ($suspTask in @($Script:BHSession.PersistenceItems | Where-Object { $_.Mechanism -eq 'Scheduled_Task' -and $_.ForensicFocusInterest -eq $true })) {
                                if (-not [string]::IsNullOrWhiteSpace($suspTask.EntryName)) {
                                    $stepResults.Add((Invoke-BHVerifiedScheduledTaskDisable -TaskName $suspTask.EntryName -TaskPath ([string]$suspTask.Location)))
                                }
                            }
                        }
                        elseif ($prop.ProposalId -eq 'CONT-004') {
                            # Actuar SOLO sobre servicios de Docker / IA local que hayan sido detectados y existan realmente
                            $detectedDockerSvcs = @(
                                $Script:BHSession.Services |
                                    Where-Object { $_.ServiceName -match '(?i)^(com\.docker\.service|docker|dockerd|ollama)$' -or $_.DisplayName -match '(?i)docker|ollama' } |
                                    ForEach-Object { ($_.ServiceName -replace '\s*\[OCULTO_EN_GUI_CLI\]$', '').Trim() } |
                                    Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                                    Select-Object -Unique
                            )
                            foreach ($dkSvc in $detectedDockerSvcs) {
                                $stepResults.Add((Invoke-BHVerifiedServiceDisableAndStop -ServiceName $dkSvc -StopOnly))
                            }

                            $detectedDockerProcs = @(
                                $Script:BHSession.Processes |
                                    Where-Object { $_.ProcessName -match '(?i)^(docker|dockerd|com\.docker|ollama)' -and $_.ExecutablePath -and (Microsoft.PowerShell.Management\Test-Path -LiteralPath $_.ExecutablePath -PathType Leaf) } |
                                    ForEach-Object { $_.ExecutablePath } |
                                    Select-Object -Unique
                            )
                            foreach ($dkBin in $detectedDockerProcs) {
                                $dkLeaf = [System.IO.Path]::GetFileName($dkBin)
                                $stepResults.Add((Invoke-BHVerifiedFirewallRuleAdd -DisplayName ("BunnyHunter_DockerAI_BlockProg_{0}_Out" -f $dkLeaf) -Direction Outbound -Program $dkBin))
                            }

                            # Bloquear puertos de Docker/IA (2375, 2376, 11434) solo porque se detecto el servicio/proceso en CONT-004; nunca 443 ni 8080
                            if ($detectedDockerSvcs.Count -gt 0 -or $detectedDockerProcs.Count -gt 0) {
                                $stepResults.Add((Invoke-BHVerifiedFirewallRuleAdd -DisplayName 'BunnyHunter_Docker_AiC2_Block_Ports' -Direction Outbound -Protocol TCP -RemotePort @('2375', '2376', '11434')))
                                $stepResults.Add((Invoke-BHVerifiedFirewallRuleAdd -DisplayName 'BunnyHunter_Docker_AiC2_Block_Inbound' -Direction Inbound -Protocol TCP -LocalPort @('2375', '2376', '11434')))
                            }
                        }

                        # Manual tecnico 11.2: cada intervencion genera/actualiza el script de reversion con el estado modificado
                        $revertRes = Write-BHRevertScript
                        if ($null -ne $revertRes -and @($revertRes.Paths).Count -gt 0 -and $Script:BHSession.PSObject.Properties.Match('LastRevertScriptPaths').Count -gt 0) {
                            $Script:BHSession.LastRevertScriptPaths = @($revertRes.Paths)
                            Write-Host ("[+] Script de reversion actualizado: {0}" -f (@($revertRes.Paths) -join ' | ')) -ForegroundColor Cyan
                        }
                        elseif ($null -eq $revertRes -or @($revertRes.Paths).Count -eq 0) {
                            $null = Write-BHError -Code 'BH-1912' -Context 'Revert-BHContainment.ps1 tras contencion [11]'
                        }

                        $totalSteps = $stepResults.Count
                        $verifiedSteps = @($stepResults | Where-Object { $_.Verified -eq $true }).Count
                        $failedSteps = @($stepResults | Where-Object { $_.Verified -ne $true })

                        if ($totalSteps -gt 0 -and $failedSteps.Count -eq 0) {
                            $finalAuditStatus = 'Completed'
                            $prop.ExecutionStatus = ("Completed: {0}/{0} acciones verificadas" -f $verifiedSteps)
                            Write-Host ("[+] Contencion {0} COMPLETADA y VERIFICADA ({1}/{1} pasos)." -f $prop.ProposalId, $verifiedSteps) -ForegroundColor Green
                        }
                        else {
                            $finalAuditStatus = 'NO APLICADO'
                            $failedTargets = if ($failedSteps.Count -gt 0) {
                                (($failedSteps | ForEach-Object { "{0} ({1})" -f $_.Target, $_.ErrorMessage }) -join '; ')
                            } else {
                                'Ningun objetivo existente o verificable en el sistema para aplicar la accion'
                            }
                            $prop.ExecutionStatus = ("NO APLICADO ({0}/{1} verificados): {2}" -f $verifiedSteps, $totalSteps, $failedTargets)
                            Write-Host ("[NO APLICADO] La propuesta {0} NO pudo verificarse completamente: {1}" -f $prop.ProposalId, $prop.ExecutionStatus) -ForegroundColor Red
                        }
                    }
                    catch {
                        # Aunque falle a mitad, los cambios ya aplicados deben quedar reflejados en el script de reversion
                        $revCatch = Write-BHRevertScript
                        if ($null -ne $revCatch -and @($revCatch.Paths).Count -gt 0 -and $Script:BHSession.PSObject.Properties.Match('LastRevertScriptPaths').Count -gt 0) {
                            $Script:BHSession.LastRevertScriptPaths = @($revCatch.Paths)
                        }
                        $finalAuditStatus = 'NO APLICADO'
                        $errExec = Write-BHError `
                            -Code 'BH-1904' `
                            -AutoResolveCode `
                            -Domain 'Response' `
                            -Context $prop.ProposalId `
                            -ErrorObject $_ `
                            -AuditOption '11' `
                            -AuditModule 'containment' `
                            -AuditFunction 'Invoke-BHControlledContainment' `
                            -AuditAction ("Ejecutar accion {0}" -f $prop.ProposalId) `
                            -AuditStatus 'NO APLICADO' `
                            -TargetArtifact $prop.TargetArtifact
                        $prop.ExecutionStatus = ("NO APLICADO: {0}" -f $errExec.DisplayLine)
                        $Script:BHSession.ResponseActions += $prop
                        continue
                    }
                }

                $Script:BHSession.ResponseActions += $prop

                # Paso 10: Comprobar y auditar el resultado verificado
                Write-BHAuditEntry `
                    -OptionSelected '11' `
                    -Module 'containment' `
                    -Function 'Invoke-BHControlledContainment' `
                    -ActionRequested ("Ejecutar y comprobar accion {0}" -f $prop.ProposalId) `
                    -Status $finalAuditStatus `
                    -Result ("Estado final: {0}" -f $prop.ExecutionStatus) `
                    -TargetArtifact $prop.TargetArtifact
            }
        }

        return $proposals
    }
    catch {
        $errInfo = Write-BHError `
            -Code 'BH-1904' `
            -AutoResolveCode `
            -Domain 'Response' `
            -ErrorObject $_ `
            -SilentConsole `
            -AuditOption '11' `
            -AuditModule 'containment' `
            -AuditFunction 'Invoke-BHControlledContainment' `
            -AuditAction 'Ejecutar modulo de contencion controlada' `
            -AuditStatus 'Failed'
        throw ("{0} Que hacer: {1} (Ver {2})" -f $errInfo.DisplayLine, $errInfo.Action, $errInfo.DocAnchor)
    }
}
