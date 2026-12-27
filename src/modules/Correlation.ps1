#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'correlation' de BunnyHunter (DFIR Toolkit) - Motor de correlacion multi-fuente y cronologia.
.DESCRIPTION
    Relaciona procesos y conexiones TCP, servicios y ejecutables, controladores y servicios,
    eventos y cambios del Registro, instalaciones y modificaciones de archivos, procesos y
    actividad de Defender, y construye la linea temporal del incidente diferenciando
    explicitamente correlacion temporal de causalidad demostrada.
#>

function Invoke-BHEvidenceCorrelation {
    [CmdletBinding()]
    param()

    Write-BHAuditEntry `
        -Module 'correlation' `
        -Function 'Invoke-BHEvidenceCorrelation' `
        -ActionRequested 'Ejecutar correlacion cruzada de evidencias y reconstruccion cronologica' `
        -Status 'Started'

    $correlations = New-Object System.Collections.Generic.List[PSObject]
    $timeline     = New-Object System.Collections.Generic.List[PSObject]

    try {
        if (-not (Test-Path -LiteralPath 'variable:Script:BHSession') -or $null -eq $Script:BHSession) {
            Invoke-BHThrowError -Code 'BH-1201' -Context 'Invoke-BHEvidenceCorrelation' -AuditModule 'correlation' -AuditFunction 'Invoke-BHEvidenceCorrelation' -AuditAction 'Validar sesion activa'
        }

        $procs   = @($Script:BHSession.Processes | Where-Object { $null -ne $_ })
        $drivers = @($Script:BHSession.Drivers | Where-Object { $null -ne $_ })
        $pers    = @($Script:BHSession.PersistenceItems | Where-Object { $null -ne $_ })
        $conns   = @($Script:BHSession.NetworkConnections | Where-Object { $null -ne $_ })
        $files   = @($Script:BHSession.AnalyzedFiles | Where-Object { $null -ne $_ })
        $defExcl = @($Script:BHSession.DefenderExclusions | Where-Object { $null -ne $_ })
        $events  = @($Script:BHSession.EventFindings | Where-Object { $null -ne $_ })
        $regFind = @($Script:BHSession.RegistryFindings | Where-Object { $null -ne $_ })

        # 1. Correlacion Procesos <-> Conexiones TCP (especialmente sockets calificados como foco)
        try {
            foreach ($c in $conns) {
                $cPid = 0
                [void][int]::TryParse([string]$c.OwningPID, [ref]$cPid)
                $matchedProc = @($procs | Where-Object { $pTmp = 0; ([int]::TryParse([string]$_.PID, [ref]$pTmp)) -and ($pTmp -eq $cPid) } | Select-Object -First 1)
                $isTargetFoc = ($c.PSObject.Properties.Match('IsTargetPortFocus').Count -gt 0 -and $c.IsTargetPortFocus -eq $true)
                if ($matchedProc.Count -gt 0 -or $isTargetFoc) {
                    $pName = if ($matchedProc.Count -gt 0) { $matchedProc[0].ProcessName } else { $c.ProcessName }
                    $pPath = if ($matchedProc.Count -gt 0) { $matchedProc[0].ExecutablePath } else { $c.ProcessPath }
                    $pSig  = if ($matchedProc.Count -gt 0) { $matchedProc[0].SignatureStatus } else { 'Unknown' }

                    $relType = if ($matchedProc.Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($pPath)) {
                        'Vinculo Directo Demostrado (PID -> Proceso -> Socket TCP)'
                    } else {
                        'Correlacion Parcial (PID asociado sin ruta binaria verificada)'
                    }

                    $correlations.Add([PSCustomObject]@{
                        CorrelationId      = ("CORR-{0:D3}" -f ($correlations.Count + 1))
                        Domain             = 'Procesos <-> Conexiones TCP'
                        PrimaryEntity      = ("PID {0} ({1})" -f $c.OwningPID, $pName)
                        SecondaryEntity    = ("TCP {0}:{1} -> {2}:{3} [{4}]" -f $c.LocalAddress, $c.LocalPort, $c.RemoteAddress, $c.RemotePort, $c.State)
                        RelationshipNature = $relType
                        CausalityAssessment= if ($isTargetFoc -and $pSig -ne 'Valid') {
                            'Proceso sin firma valida mantiene socket en puerto de interes; requiere inspeccion de trafico PCAP (el numero de puerto por si solo no prueba maliciosidad).'
                        } else {
                            'Socket asociado a proceso identificado; el numero de puerto no constituye prueba suficiente de C2 sin validar payload.'
                        }
                        ConfidenceLevel    = if ($matchedProc.Count -gt 0) { 'Alta' } else { 'Media' }
                    })
                }
            }
        }
        catch {
            $null = Write-BHError -Code 'BH-1706' -AutoResolveCode -Context 'Correlacion Procesos <-> TCP' -ErrorObject $_ -SilentConsole -AuditModule 'correlation' -TargetArtifact 'Correlation:ProcessesTCP' -RecordIncompleteCoverage
        }

        # 2. Correlacion Servicios <-> Ejecutables y Controladores <-> Servicios/Eventos
        try {
            foreach ($drv in $drivers) {
                if ($drv.PSObject.Properties.Match('ForensicFocusInterest').Count -gt 0 -and $drv.ForensicFocusInterest) {
                    $drvNameStr = [string]$drv.DriverName
                    $relatedEvt = if (-not [string]::IsNullOrWhiteSpace($drvNameStr)) {
                        @($events | Where-Object { $_.PSObject.Properties.Match('EventId').Count -gt 0 -and $_.EventId -in @(7045, 7000, 219) -and $_.PSObject.Properties.Match('MessageSummary').Count -gt 0 -and [string]$_.MessageSummary -imatch [regex]::Escape($drvNameStr) })
                    } else { @() }
                    $correlations.Add([PSCustomObject]@{
                        CorrelationId      = ("CORR-{0:D3}" -f ($correlations.Count + 1))
                        Domain             = 'Controladores <-> Servicios y Eventos'
                        PrimaryEntity      = ("Driver: {0} ({1})" -f $drvNameStr, $drv.ResolvedBinaryPath)
                        SecondaryEntity    = if ($relatedEvt.Count -gt 0) { ("Evento Sistema ID {0} ({1})" -f $relatedEvt[0].EventId, $relatedEvt[0].TimeCreatedUtc) } else { 'Sin evento 7045 reciente visible' }
                        RelationshipNature = if ($relatedEvt.Count -gt 0) { 'Correlacion Directa (Registro Servicio/Driver <-> Evento 7045)' } else { 'Estado Estatico en SCM' }
                        CausalityAssessment= ("Firma={0}. Si el controlador carece de firma valida o reside fuera de System32\drivers, es compatible con hipotesis de troyano camuflado como driver, pero requiere analisis del binario .sys." -f $drv.SignatureStatus)
                        ConfidenceLevel    = if ($relatedEvt.Count -gt 0) { 'Alta' } else { 'Media' }
                    })
                }
            }
        }
        catch {
            $null = Write-BHError -Code 'BH-1706' -AutoResolveCode -Context 'Correlacion Controladores <-> Eventos' -ErrorObject $_ -SilentConsole -AuditModule 'correlation' -TargetArtifact 'Correlation:DriversEvents' -RecordIncompleteCoverage
        }

        # 3. Correlacion Persistencia (Run, tareas, scripts, desktop.ini) <-> Archivos en Disco
        foreach ($pe in $pers) {
            if ($pe.ForensicFocusInterest -or (-not $pe.TargetFileExists)) {
                $correlations.Add([PSCustomObject]@{
                    CorrelationId      = ("CORR-{0:D3}" -f ($correlations.Count + 1))
                    Domain             = 'Persistencia <-> Sistema de Archivos'
                    PrimaryEntity      = ("{0}: {1}" -f $pe.Mechanism, $pe.EntryName)
                    SecondaryEntity    = $pe.CommandOrPath
                    RelationshipNature = if ($pe.TargetFileExists) { 'Artefacto Persistente Presente en Disco' } else { 'Persistencia Huerfana (Archivo Ausente en Ruta Indicada)' }
                    CausalityAssessment= if (-not $pe.TargetFileExists) {
                        'La entrada existe en el mecanismo de inicio pero el binario no se encuentra en la ruta. Compatible con eliminacion posterior, movimiento o carga efimera; no prueba por si sola que siga residente en memoria.'
                    } else {
                        $pe.AnalyticalNote
                    }
                    ConfidenceLevel    = 'Alta'
                })
            }
        }

        # 4. Correlacion Descargas / Extraccion de adjuntos <-> Aparicion de DLLs y scripts .cmd
        # Solo se emite si existen DLLs, ejecutables o scripts en Descargas; el texto describe lo observado.
        $downloadFiles = @($files | Where-Object { $_.FullPath -imatch '\\Downloads\\' -and $_.FullPath -imatch '\.(dll|cmd|bat|exe|scr|ps1|vbs|js)$' })
        if ($downloadFiles.Count -gt 0) {
            $dllsFound = @($downloadFiles | Where-Object { $_.FullPath -imatch '\.dll$' })
            $cmdFound  = @($downloadFiles | Where-Object { $_.FullPath -imatch '\.(cmd|bat)$' })
            $unsignedVec = @($downloadFiles | Where-Object { $_.PSObject.Properties.Match('SignatureStatus').Count -gt 0 -and $_.SignatureStatus -ne 'Valid' })
            $correlations.Add([PSCustomObject]@{
                CorrelationId      = ("CORR-{0:D3}" -f ($correlations.Count + 1))
                Domain             = 'Descargas / Adjuntos <-> DLLs y Scripts'
                PrimaryEntity      = ("Archivos ejecutables o scripts en Descargas: {0} (sin firma valida: {1})" -f $downloadFiles.Count, $unsignedVec.Count)
                SecondaryEntity    = ("DLLs: {0} | Scripts .cmd/.bat: {1} | Archivos: {2}" -f $dllsFound.Count, $cmdFound.Count, (($downloadFiles | ForEach-Object { $_.FileName }) -join ', '))
                RelationshipNature = 'Correlacion Temporal/Espacial No Concluyente (mismo directorio de descarga o instalacion)'
                CausalityAssessment= ("Se observaron {0} DLL(s) y {1} script(s) en Descargas ({2} sin firma valida). Es compatible con DLL Search Order Hijacking / Sideloading, pero la coincidencia de ubicacion no demuestra causalidad: verificar imports PE y trazas de actividad de procesos." -f $dllsFound.Count, $cmdFound.Count, $unsignedVec.Count)
                ConfidenceLevel    = if ($unsignedVec.Count -gt 0) { 'Media' } else { 'Baja' }
            })
        }

        # 5. Correlacion Script Ofuscado <-> Configuracion de Microsoft Defender
        # Solo se califica como cadena corroborada si hay a la vez script ofuscado con directivas AV y exclusiones/eventos reales.
        $deobfList = @($Script:BHSession.DeobfuscatedScripts | Where-Object { $null -ne $_ })
        $defEvents = @($events | Where-Object {
            $null -ne $_ -and
            ($_.PSObject.Properties.Match('EventId').Count -gt 0 -and $_.EventId -in @(5001, 5007, 5013, 1116))
        })
        $obfHits   = @($deobfList | Where-Object {
            $null -ne $_ -and
            $_.PSObject.Properties.Match('IsObfuscated').Count -gt 0 -and
            $_.IsObfuscated -eq $true
        })
        $obfWithAvDirectives = @($obfHits | Where-Object { $_.PSObject.Properties.Match('ExtractedDefenderTamper').Count -gt 0 -and @($_.ExtractedDefenderTamper).Count -gt 0 })
        if ($defExcl.Count -gt 0 -or $obfWithAvDirectives.Count -gt 0) {
            $chainCorroborated = ($obfWithAvDirectives.Count -gt 0 -and ($defExcl.Count -gt 0 -or $defEvents.Count -gt 0))
            $exclValues = (@($defExcl | ForEach-Object { [string]$_.ExclusionValue }) -join ', ')
            $correlations.Add([PSCustomObject]@{
                CorrelationId      = ("CORR-{0:D3}" -f ($correlations.Count + 1))
                Domain             = 'Script Ofuscado <-> Configuracion de Microsoft Defender'
                PrimaryEntity      = ("Exclusiones Defender activas: {0} [{1}] | Scripts ofuscados con directivas AV: {2}" -f $defExcl.Count, $exclValues, $obfWithAvDirectives.Count)
                SecondaryEntity    = ("Eventos Defender de configuracion/deteccion (5001/5007/5013/1116): {0}" -f $defEvents.Count)
                RelationshipNature = if ($chainCorroborated) { 'Cadena de Evasion Corroborada (script ofuscado con directivas AV + exclusiones o eventos reales)' } elseif ($obfWithAvDirectives.Count -gt 0) { 'Script con directivas AV sin exclusiones activas observadas' } else { 'Exclusiones activas sin script asociado observado' }
                CausalityAssessment= if ($chainCorroborated) {
                    'Un script ofuscado contiene directivas contra Microsoft Defender y existen exclusiones o eventos de configuracion en el equipo. Es compatible con evasion deliberada del antivirus; confirmar que las rutas excluidas coinciden con las extraidas del script.'
                } elseif ($obfWithAvDirectives.Count -gt 0) {
                    'El script ofuscado contiene directivas contra Defender, pero no se observaron exclusiones activas: pudo no ejecutarse, fallar o haber sido revertido.'
                } else {
                    'Existen exclusiones de Defender, pero ningun script analizado las crea. Pueden ser legitimas (administracion/software corporativo); verificar su origen antes de concluir manipulacion.'
                }
                ConfidenceLevel    = if ($chainCorroborated) { 'Alta' } elseif ($obfWithAvDirectives.Count -gt 0) { 'Media' } else { 'Baja' }
            })
        }

        # 6. Correlacion Camuflaje en Carpeta de Navegador (AppData\Roaming) <-> Archivos Companeros
        $browserCompanions = @($files | Where-Object { Test-BHBrowserMasqueradePath -Path ([string]$_.FullPath) })
        if ($browserCompanions.Count -gt 0) {
            $compNames = ($browserCompanions | ForEach-Object { $_.FileName }) -join ', '
            $unsignedBrowser = @($browserCompanions | Where-Object { $_.PSObject.Properties.Match('SignatureStatus').Count -gt 0 -and $_.SignatureStatus -ne 'Valid' })
            $peBrowser = @($browserCompanions | Where-Object { $_.PSObject.Properties.Match('IsPE').Count -gt 0 -and $_.IsPE -eq $true })
            $correlations.Add([PSCustomObject]@{
                CorrelationId      = ("CORR-{0:D3}" -f ($correlations.Count + 1))
                Domain             = 'Rutas Cambiantes y Camuflaje en Carpeta de Navegador <-> Ecosistema Multi-Componente'
                PrimaryEntity      = ("Artefactos en carpetas de navegador dentro de AppData\Roaming: {0} (PE: {1}, sin firma valida: {2})" -f $browserCompanions.Count, $peBrowser.Count, $unsignedBrowser.Count)
                SecondaryEntity    = ("Archivos: {0}" -f $compNames)
                RelationshipNature = 'Correlacion Estructural (multiples artefactos en ruta de navegador no estandar)'
                CausalityAssessment= 'Los navegadores legitimos se instalan en Program Files o AppData\Local y no alojan ejecutables en AppData\Roaming. La presencia de binarios no firmados en esa ruta es compatible con camuflaje; confirmar con firma, hashes y relacion con persistencia/procesos.'
                ConfidenceLevel    = if ($unsignedBrowser.Count -gt 0 -and $peBrowser.Count -gt 0) { 'Alta' } elseif ($unsignedBrowser.Count -gt 0) { 'Media' } else { 'Baja' }
            })
        }

        # 7. Hipotesis de vector de entrada / propagacion: solo si hay actividad en unidad extraible o sockets hacia la LAN
        $usbRegs = @($regFind | Where-Object { $_.Category -imatch 'USB' -or $_.KeyPath -imatch 'USBSTOR' })
        $removableActivity = @(@($procs | Where-Object { $_.PSObject.Properties.Match('ExecutablePath').Count -gt 0 -and (Test-BHPathOnRemovableDrive -Path ([string]$_.ExecutablePath)) }) + @($files | Where-Object { Test-BHPathOnRemovableDrive -Path ([string]$_.FullPath) }))
        $lanSockets = @($conns | Where-Object { $_.IsTargetPortFocus -eq $true -and $_.RemoteAddress -imatch '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)' })
        # Se emite siempre como evaluacion explicita, pero solo afirma indicios cuando existen datos que los respalden.
        $hasPropagationData = ($removableActivity.Count -gt 0 -or $lanSockets.Count -gt 0)
        $correlations.Add([PSCustomObject]@{
            CorrelationId      = ("CORR-{0:D3}" -f ($correlations.Count + 1))
            Domain             = 'Vector de Entrada e Hipotesis de Propagacion'
            PrimaryEntity      = ("Historial USBSTOR: {0} | Artefactos/procesos en unidad extraible: {1}" -f $usbRegs.Count, $removableActivity.Count)
            SecondaryEntity    = ("Sockets foco hacia subred local: {0}" -f $lanSockets.Count)
            RelationshipNature = if ($hasPropagationData) { 'Hipotesis Comparativa (no demostrada): medio fisico compartido vs. movimiento lateral' } else { 'Evaluada: sin indicios locales de propagacion (ni actividad en unidad extraible ni sockets foco hacia la LAN)' }
            CausalityAssessment= if ($hasPropagationData) {
                'HIPOTESIS A: propagacion por medio fisico o instalador compartido (contrastar seriales USBSTOR y SHA-256 de los artefactos entre equipos). HIPOTESIS B: movimiento lateral por red (revisar los sockets foco hacia la subred local antes de reconectar el equipo). Ninguna queda demostrada solo con estos indicios.'
            } else {
                'No se observaron indicios locales que respalden propagacion por medio extraible ni por red. Si hay sintomas en otros equipos, comparar hashes de artefactos y seriales USBSTOR entre ellos.'
            }
            ConfidenceLevel    = if ($hasPropagationData) { 'Baja' } else { 'N/A (sin indicios)' }
        })

        # 8. Anti-forense y canales no convencionales: solo con timestomping, port-hopping o Docker/IA realmente observados
        $tsFilesCorr = @($files | Where-Object { $_.PSObject.Properties.Match('TimestampManipulated').Count -gt 0 -and $_.TimestampManipulated -eq $true })
        $hoppingConns = @($conns | Where-Object { $_.PSObject.Properties.Match('AnalyticalNote').Count -gt 0 -and $_.AnalyticalNote -imatch 'PORT-HOPPING' })
        $dockerAiConns = @($conns | Where-Object { $_.PSObject.Properties.Match('AnalyticalNote').Count -gt 0 -and $_.AnalyticalNote -imatch 'CANAL DOCKER' })
        $hasEvasionData = ($tsFilesCorr.Count -gt 0 -or $hoppingConns.Count -gt 0 -or $dockerAiConns.Count -gt 0)
        $assessParts = New-Object System.Collections.Generic.List[string]
        if ($tsFilesCorr.Count -gt 0) { $assessParts.Add(("Timestomping calificado en {0} archivo(s): {1}." -f $tsFilesCorr.Count, (($tsFilesCorr | ForEach-Object { $_.FileName }) -join ', '))) }
        if ($hoppingConns.Count -gt 0) { $assessParts.Add(("{0} socket(s) de procesos enmascarados o en ruta anomala con multiples puertos (posible port-hopping); la contencion debe acotarse por ejecutable, no por puerto." -f $hoppingConns.Count)) }
        if ($dockerAiConns.Count -gt 0) { $assessParts.Add(("{0} socket(s) asociados a Docker/IA local; pueden ser legitimos, verificar contenedores y su relacion con los procesos sospechosos." -f $dockerAiConns.Count)) }
        if (-not $hasEvasionData) { $assessParts.Add('No se observaron indicios de timestomping calificado, port-hopping ni canales Docker/IA local en las fuentes adquiridas.') }
        $correlations.Add([PSCustomObject]@{
            CorrelationId      = ("CORR-{0:D3}" -f ($correlations.Count + 1))
            Domain             = 'Anti-Forense (Timestomping) / Port-Hopping / Docker-IA Local'
            PrimaryEntity      = ("Archivos con timestomping: {0} | Sockets con posible port-hopping: {1}" -f $tsFilesCorr.Count, $hoppingConns.Count)
            SecondaryEntity    = ("Sockets Docker/IA local: {0}" -f $dockerAiConns.Count)
            RelationshipNature = if ($hasEvasionData) { 'Indicadores de evasion observados (no implican un actor unico)' } else { 'Evaluada: sin indicios observados' }
            CausalityAssessment= ($assessParts -join ' ')
            ConfidenceLevel    = if ($tsFilesCorr.Count -gt 0 -and $hoppingConns.Count -gt 0) { 'Media' } elseif ($hasEvasionData) { 'Baja' } else { 'N/A (sin indicios)' }
        })

        # 9. Construccion de Cronologia Unificada (Timeline)
        foreach ($f in $files) {
            if ($f.ExistsOnDisk -and $f.CreationTimeUtc -notmatch '^N/A') {
                $timeline.Add([PSCustomObject]@{
                    TimestampUtc = $f.CreationTimeUtc
                    Source       = 'FileSystem (CreationTimeUtc)'
                    Artifact     = $f.FileName
                    Description  = ("Creacion de archivo en '{0}' (SHA256: {1}, Firma: {2})" -f $f.FullPath, $f.Sha256, $f.SignatureStatus)
                    EvidenceType = 'Correlacion Temporal'
                })
            }
        }
        foreach ($ev in $events) {
            $evChannel = if ($ev.PSObject.Properties['LogChannel']) { [string]$ev.LogChannel } else { 'System' }
            $evId      = if ($ev.PSObject.Properties['EventId']) { $ev.EventId } else { 0 }
            $evTime    = if ($ev.PSObject.Properties['TimeCreatedUtc']) { [string]$ev.TimeCreatedUtc } else { 'N/A' }
            $evProv    = if ($ev.PSObject.Properties['ProviderName']) { [string]$ev.ProviderName } else { 'EventLog' }
            $evMsg     = if ($ev.PSObject.Properties['MessageSummary']) { [string]$ev.MessageSummary } else { '' }
            $timeline.Add([PSCustomObject]@{
                TimestampUtc = $evTime
                Source       = ("EventLog ({0} ID {1})" -f $evChannel, $evId)
                Artifact     = $evProv
                Description  = $evMsg
                EvidenceType = 'Registro de Evento del Sistema'
            })
        }
        foreach ($p in $procs) {
            $pStart = if ($p.PSObject.Properties.Match('StartTimeUtc').Count -gt 0) { [string]$p.StartTimeUtc } else { 'Unavailable' }
            $pOwner = if ($p.PSObject.Properties.Match('Owner').Count -gt 0) { [string]$p.Owner } else { 'Unknown' }
            $pCmd   = if ($p.PSObject.Properties.Match('CommandLine').Count -gt 0) { [string]$p.CommandLine } else { '' }
            if ($p.ForensicFocusInterest -and $pStart -ne 'Unavailable') {
                $timeline.Add([PSCustomObject]@{
                    TimestampUtc = $pStart
                    Source       = 'ProcessExecution'
                    Artifact     = ("{0} (PID {1})" -f $p.ProcessName, $p.PID)
                    Description  = ("Inicio de proceso: CmdLine='{0}' Usuario='{1}'" -f $pCmd, $pOwner)
                    EvidenceType = 'Ejecucion Activa'
                })
            }
        }

        foreach ($pt in @($Script:BHSession.PacketToolFindings | Where-Object { $_.EvidenceLevel -in @('EN EJECUCION', 'EJECUTADO') -and -not [string]::IsNullOrWhiteSpace([string]$_.TimestampUtc) })) {
            $timeline.Add([PSCustomObject]@{
                TimestampUtc = [string]$pt.TimestampUtc
                Source       = ("Herramienta de paquetes ({0})" -f $pt.Source)
                Artifact     = [string]$pt.ToolName
                Description  = ("{0}: {1}" -f $pt.EvidenceLevel, $pt.Artifact)
                EvidenceType = 'Rastro de Ejecucion (doble uso)'
            })
        }

        # Antievasion, rootkits, autoborrado y bombas logicas con fecha (borrados, registros vaciados, disparos programados)
        foreach ($prop in @('ScanEvasionFindings', 'RootkitFindings')) {
            if ($Script:BHSession.PSObject.Properties.Match($prop).Count -eq 0) { continue }
            foreach ($lf in @($Script:BHSession.$prop | Where-Object { $null -ne $_ -and [string]$_.Severity -in @('Alta', 'Media') -and -not [string]::IsNullOrWhiteSpace([string]$_.TimestampUtc) })) {
                $timeline.Add([PSCustomObject]@{
                    TimestampUtc = [string]$lf.TimestampUtc
                    Source       = ("{0} ({1})" -f $lf.Category, $lf.Module)
                    Artifact     = [string]$lf.Target
                    Description  = ("[{0}] {1}: {2}" -f $lf.Severity, $lf.Technique, $lf.Detail)
                    EvidenceType = $(if ([string]$lf.Technique -like 'TAREA_DISPARO*' -or [string]$lf.Technique -like 'TAREA_CALENDARIO*') { 'Disparo programado (futuro o diferido)' } else { 'Rastro antiforense o de ocultacion' })
                })
            }
        }

        $sortedTimeline = @($timeline | Sort-Object -Property TimestampUtc)
        $Script:BHSession.Correlations   = @($correlations)
        $Script:BHSession.TimelineEvents = $sortedTimeline

        $null = Export-BHTxtAndCsv -Data @($correlations) -BaseName '17_Correlations' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'correlation'
        $null = Export-BHTxtAndCsv -Data $sortedTimeline -BaseName '18_IncidentTimeline' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'correlation'

        Write-BHAuditEntry `
            -Module 'correlation' `
            -Function 'Invoke-BHEvidenceCorrelation' `
            -ActionRequested 'Ejecutar correlacion cruzada de evidencias y reconstruccion cronologica' `
            -Status 'Completed' `
            -Result ("Correlaciones={0} | Hitos cronologicos={1}" -f $correlations.Count, $sortedTimeline.Count)

        return [PSCustomObject]@{
            Correlations = @($correlations)
            Timeline     = $sortedTimeline
        }
    }
    catch {
        $errInfo = Write-BHError `
            -Code 'BH-1706' `
            -AutoResolveCode `
            -ErrorObject $_ `
            -SilentConsole `
            -AuditModule 'correlation' `
            -AuditFunction 'Invoke-BHEvidenceCorrelation' `
            -AuditAction 'Ejecutar correlacion cruzada de evidencias' `
            -AuditStatus 'Failed' `
            -RecordIncompleteCoverage
        throw ("{0} Que hacer: {1} (Ver {2})" -f $errInfo.DisplayLine, $errInfo.Action, $errInfo.DocAnchor)
    }
}
