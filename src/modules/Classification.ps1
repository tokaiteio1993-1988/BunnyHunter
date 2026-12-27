#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'classification' de BunnyHunter (DFIR Toolkit) - Motor determinista de 63 categorias.
.DESCRIPTION
    Evalua de forma dinamica y determinista las 63 categorias de malware exigidas
    a partir de las senales y artefactos reales observados durante la sesion.
    Calcula una puntuacion de compatibilidad empirica entre 0 y 100 (advirtiendo
    expresamente que NO son probabilidades estadisticas reales).
    Cita evidencias concretas con ruta absoluta y hash SHA-256 verificado.
    Asigna nivel de confianza justificado ('Alta', 'Media', 'Baja') y mapeo MITRE ATT&CK.
#>

function Get-BH63MalwareCategoriesCatalog {
    [CmdletBinding()]
    param()

    $projectRoot = if ($null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('ProjectRoot').Count -gt 0 -and $Script:BHSession.ProjectRoot) { $Script:BHSession.ProjectRoot } else { (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) }
    $taxPath = Join-Path $projectRoot 'config\MalwareTaxonomy63.psd1'
    $mitrePath = Join-Path $projectRoot 'config\MitreAttackMapping.psd1'

    $mitreMap = @{}
    if (Test-Path -LiteralPath $mitrePath -PathType Leaf) {
        try {
            $mitreData = Import-PowerShellDataFile -LiteralPath $mitrePath -ErrorAction Stop
            if ($null -ne $mitreData -and $mitreData.ContainsKey('Mappings')) {
                foreach ($m in @($mitreData.Mappings)) {
                    if ($null -ne $m -and $m.ContainsKey('CategoryId')) {
                        $mitreMap[[int]$m.CategoryId] = $m
                    }
                }
            }
            else {
                throw 'Clave Mappings ausente en MitreAttackMapping.psd1'
            }
        }
        catch {
            $null = Write-BHError `
                -Code 'BH-1113' `
                -AutoResolveCode `
                -Domain 'Config' `
                -Context $mitrePath `
                -ErrorObject $_ `
                -AuditModule 'classification' `
                -AuditFunction 'Get-BH63MalwareCategoriesCatalog' `
                -AuditAction 'Cargar mapeo externo MITRE ATT&CK config\MitreAttackMapping.psd1' `
                -AuditStatus 'Skipped' `
                -TargetArtifact $mitrePath `
                -RecordIncompleteCoverage
        }
    }
    else {
        $null = Write-BHError -Code 'BH-1113' -Context $mitrePath -AuditModule 'classification' -AuditFunction 'Get-BH63MalwareCategoriesCatalog' -AuditAction 'Localizar config\MitreAttackMapping.psd1' -AuditStatus 'Skipped' -TargetArtifact $mitrePath -RecordIncompleteCoverage
    }

    # Familias tecnicas normalizadas para las 63 categorias
    $familyMap = @{
        1 = 'Infector de Archivos'; 2 = 'Vectores de Entrega y Propagacion'; 3 = 'Camuflaje y Evasion Defensiva';
        4 = 'Impacto y Destruccion'; 5 = 'Espionaje y Robo de Credenciales'; 6 = 'Monetizacion y Fraude';
        7 = 'Modo Kernel y Bajo Nivel'; 8 = 'Mando y Control (C2) y Red'; 9 = 'Espionaje y Robo de Credenciales';
        10 = 'Espionaje y Robo de Credenciales'; 11 = 'Espionaje y Robo de Credenciales'; 12 = 'Espionaje y Robo de Credenciales';
        13 = 'Monetizacion y Fraude'; 14 = 'Mando y Control (C2) y Red'; 15 = 'Mando y Control (C2) y Red';
        16 = 'Persistencia y Carga'; 17 = 'Persistencia y Carga'; 18 = 'Persistencia y Carga';
        19 = 'Ejecucion en Memoria'; 20 = 'Impacto y Destruccion'; 21 = 'Impacto y Destruccion';
        22 = 'Impacto y Destruccion'; 23 = 'Engano y Manipulacion de Usuario'; 24 = 'Engano y Manipulacion de Usuario';
        25 = 'Engano y Manipulacion de Usuario'; 26 = 'Espionaje y Robo de Credenciales'; 27 = 'Espionaje y Robo de Credenciales';
        28 = 'Espionaje y Robo de Credenciales'; 29 = 'Espionaje y Robo de Credenciales'; 30 = 'Mando y Control (C2) y Red';
        31 = 'Impacto, Fraude y Especializados'; 32 = 'Modo Kernel y Bajo Nivel'; 33 = 'Modo Kernel y Bajo Nivel';
        34 = 'Modo Kernel y Bajo Nivel'; 35 = 'Vectores de Entrega y Propagacion'; 36 = 'Infector de Archivos';
        37 = 'Camuflaje y Evasion Defensiva'; 38 = 'Camuflaje y Evasion Defensiva'; 39 = 'Camuflaje y Evasion Defensiva';
        40 = 'Camuflaje y Evasion Defensiva'; 41 = 'Camuflaje y Evasion Defensiva'; 42 = 'Infector de Archivos';
        43 = 'Infector de Archivos'; 44 = 'Infector de Archivos'; 45 = 'Impacto y Destruccion';
        46 = 'Camuflaje y Evasion Defensiva'; 47 = 'Camuflaje y Evasion Defensiva'; 48 = 'Camuflaje y Evasion Defensiva';
        49 = 'Camuflaje y Evasion Defensiva'; 50 = 'Modo Kernel y Bajo Nivel'; 51 = 'Plataforma y Ejecucion';
        52 = 'Impacto, Fraude y Especializados'; 53 = 'Impacto, Fraude y Especializados'; 54 = 'Impacto, Fraude y Especializados';
        55 = 'Impacto, Fraude y Especializados'; 56 = 'Plataforma y Ejecucion'; 57 = 'Plataforma y Ejecucion';
        58 = 'Plataforma y Ejecucion'; 59 = 'Impacto, Fraude y Especializados'; 60 = 'Impacto, Fraude y Especializados';
        61 = 'Vectores de Entrega y Propagacion'; 62 = 'Vectores de Entrega y Propagacion'; 63 = 'Mando y Control (C2) y Red'
    }

    $rawCats = @()
    if (Test-Path -LiteralPath $taxPath -PathType Leaf) {
        try {
            $taxData = Import-PowerShellDataFile -LiteralPath $taxPath -ErrorAction Stop
            if ($null -ne $taxData -and $taxData.ContainsKey('Categories')) {
                $validCats = @($taxData.Categories | Where-Object { $null -ne $_ -and $_ -is [System.Collections.IDictionary] -and $_.ContainsKey('Id') -and $_.ContainsKey('Name') })
                if ($validCats.Count -ge 1) {
                    $rawCats = $validCats
                }
                else {
                    throw 'Catalogo Categories vacio o con estructura invalida'
                }
            }
            else {
                throw 'Clave Categories ausente en MalwareTaxonomy63.psd1'
            }
        }
        catch {
            $rawCats = @()
            $null = Write-BHError `
                -Code 'BH-1112' `
                -AutoResolveCode `
                -Domain 'Config' `
                -Context $taxPath `
                -ErrorObject $_ `
                -AuditModule 'classification' `
                -AuditFunction 'Get-BH63MalwareCategoriesCatalog' `
                -AuditAction 'Cargar config\MalwareTaxonomy63.psd1' `
                -AuditStatus 'Skipped' `
                -TargetArtifact $taxPath `
                -RecordIncompleteCoverage
        }
    }
    else {
        $null = Write-BHError -Code 'BH-1112' -Context $taxPath -AuditModule 'classification' -AuditFunction 'Get-BH63MalwareCategoriesCatalog' -AuditAction 'Localizar config\MalwareTaxonomy63.psd1' -AuditStatus 'Skipped' -TargetArtifact $taxPath -RecordIncompleteCoverage
    }

    if ($rawCats.Count -eq 0) {
        # Catalogo de reserva en codigo si falla la lectura del psd1
        $rawCats = @(
            @{ Id = 1; Name = 'Virus'; ForensicPriority = $false },
            @{ Id = 2; Name = 'Gusano'; ForensicPriority = $false },
            @{ Id = 3; Name = 'Troyano'; ForensicPriority = $true },
            @{ Id = 4; Name = 'Ransomware'; ForensicPriority = $false },
            @{ Id = 5; Name = 'Spyware'; ForensicPriority = $true },
            @{ Id = 6; Name = 'Adware'; ForensicPriority = $false },
            @{ Id = 7; Name = 'Rootkit'; ForensicPriority = $true },
            @{ Id = 8; Name = 'Backdoor'; ForensicPriority = $true },
            @{ Id = 9; Name = 'Keylogger'; ForensicPriority = $true },
            @{ Id = 10; Name = 'Screenlogger'; ForensicPriority = $true },
            @{ Id = 11; Name = 'Infostealer'; ForensicPriority = $true },
            @{ Id = 12; Name = 'Credential Stealer'; ForensicPriority = $true },
            @{ Id = 13; Name = 'Banking Trojan'; ForensicPriority = $false },
            @{ Id = 14; Name = 'Bot'; ForensicPriority = $true },
            @{ Id = 15; Name = 'Botnet Malware'; ForensicPriority = $true },
            @{ Id = 16; Name = 'Downloader'; ForensicPriority = $true },
            @{ Id = 17; Name = 'Dropper'; ForensicPriority = $true },
            @{ Id = 18; Name = 'Loader'; ForensicPriority = $true },
            @{ Id = 19; Name = 'Fileless Malware'; ForensicPriority = $false },
            @{ Id = 20; Name = 'Cryptominer / Cryptojacker'; ForensicPriority = $false },
            @{ Id = 21; Name = 'Logic Bomb'; ForensicPriority = $false },
            @{ Id = 22; Name = 'Wiper'; ForensicPriority = $false },
            @{ Id = 23; Name = 'Scareware'; ForensicPriority = $false },
            @{ Id = 24; Name = 'Rogue Software'; ForensicPriority = $false },
            @{ Id = 25; Name = 'FakeAV'; ForensicPriority = $false },
            @{ Id = 26; Name = 'Browser Hijacker'; ForensicPriority = $true },
            @{ Id = 27; Name = 'Cookie Stealer'; ForensicPriority = $false },
            @{ Id = 28; Name = 'Session Hijacker'; ForensicPriority = $false },
            @{ Id = 29; Name = 'Clipboard Hijacker'; ForensicPriority = $false },
            @{ Id = 30; Name = 'RAT'; ForensicPriority = $true },
            @{ Id = 31; Name = 'Mobile Malware'; ForensicPriority = $false },
            @{ Id = 32; Name = 'Bootkit'; ForensicPriority = $false },
            @{ Id = 33; Name = 'Firmware Malware'; ForensicPriority = $false },
            @{ Id = 34; Name = 'UEFI Bootkit'; ForensicPriority = $false },
            @{ Id = 35; Name = 'Macro Malware'; ForensicPriority = $false },
            @{ Id = 36; Name = 'Macro Virus'; ForensicPriority = $false },
            @{ Id = 37; Name = 'Polymorphic Malware'; ForensicPriority = $false },
            @{ Id = 38; Name = 'Metamorphic Malware'; ForensicPriority = $false },
            @{ Id = 39; Name = 'Packed Malware'; ForensicPriority = $true },
            @{ Id = 40; Name = 'Obfuscated Malware'; ForensicPriority = $true },
            @{ Id = 41; Name = 'Encrypted Malware'; ForensicPriority = $true },
            @{ Id = 42; Name = 'Multipartite Virus'; ForensicPriority = $false },
            @{ Id = 43; Name = 'Resident Virus'; ForensicPriority = $false },
            @{ Id = 44; Name = 'Direct Action Virus'; ForensicPriority = $false },
            @{ Id = 45; Name = 'Overwrite Virus'; ForensicPriority = $false },
            @{ Id = 46; Name = 'Companion Virus'; ForensicPriority = $false },
            @{ Id = 47; Name = 'Spacefiller Virus'; ForensicPriority = $false },
            @{ Id = 48; Name = 'Armored Malware'; ForensicPriority = $false },
            @{ Id = 49; Name = 'Stealth Malware'; ForensicPriority = $false },
            @{ Id = 50; Name = 'Kernel Malware'; ForensicPriority = $true },
            @{ Id = 51; Name = 'Userland Malware'; ForensicPriority = $true },
            @{ Id = 52; Name = 'POS Malware'; ForensicPriority = $false },
            @{ Id = 53; Name = 'ATM Malware'; ForensicPriority = $false },
            @{ Id = 54; Name = 'ICS/SCADA Malware'; ForensicPriority = $false },
            @{ Id = 55; Name = 'IoT Malware'; ForensicPriority = $false },
            @{ Id = 56; Name = 'Linux Malware'; ForensicPriority = $false },
            @{ Id = 57; Name = 'Windows Malware'; ForensicPriority = $true },
            @{ Id = 58; Name = 'macOS Malware'; ForensicPriority = $false },
            @{ Id = 59; Name = 'Android Malware'; ForensicPriority = $false },
            @{ Id = 60; Name = 'iOS Malware'; ForensicPriority = $false },
            @{ Id = 61; Name = 'Email Malware'; ForensicPriority = $false },
            @{ Id = 62; Name = 'USB Malware'; ForensicPriority = $true },
            @{ Id = 63; Name = 'Network Malware'; ForensicPriority = $true }
        )
    }

    $catalog = New-Object System.Collections.Generic.List[hashtable]
    foreach ($rc in $rawCats) {
        $cId = [int]$rc.Id
        $tf = if ($familyMap.ContainsKey($cId)) { $familyMap[$cId] } else { 'General' }
        $mItem = if ($mitreMap.ContainsKey($cId)) { $mitreMap[$cId] } else { $null }

        $tId = if ($null -ne $mItem -and $mItem.ContainsKey('TechniqueId') -and $mItem.TechniqueId) { $mItem.TechniqueId } else { $null }
        $tName = if ($null -ne $mItem -and $mItem.ContainsKey('TechniqueName') -and $mItem.TechniqueName) { $mItem.TechniqueName } else { 'Sin correspondencia directa' }
        $tTac = if ($null -ne $mItem -and $mItem.ContainsKey('Tactic') -and $mItem.Tactic) { $mItem.Tactic } else { 'Sin correspondencia directa' }

        $catalog.Add(@{
            Id                 = $cId
            Name               = [string]$rc.Name
            Priority           = [bool]$rc.ForensicPriority
            TechnicalFamily    = $tf
            MitreTechniqueId   = $tId
            MitreTechniqueName = $tName
            MitreTactic        = $tTac
        })
    }

    return @($catalog)
}

$Script:BHBehaviorSignalMap = @(
    # Signal, Codigos de comportamiento, Familia, Peso, Fuerte, Texto. Fuerte = basta un solo comportamiento
    @('SIG_REMOTE_ACCESS_TOKEN', @('REMOTE_ACCESS_TOKEN', 'REMOTE_ACCESS_TOOL'), 'Mando y Control (C2) y Red', 3, $true, 'Herramienta de acceso remoto o tunel lanzada con token de conexion o de forma encubierta'),
    @('SIG_SELF_DELETE', @('SELF_DELETE'), 'Camuflaje y Evasion Defensiva', 2, $false, 'Scripts que se borran a si mismos'),
    @('SIG_HIDDEN_LAUNCH', @('HIDDEN_LAUNCH'), 'Camuflaje y Evasion Defensiva', 2, $false, 'Ejecucion oculta de programas o scripts'),
    @('SIG_DOWNLOAD_CRADLE', @('DOWNLOAD_CRADLE'), 'Vectores de Entrega y Propagacion', 2, $false, 'Descarga de archivos desde scripts o lineas de comandos'),
    @('SIG_SCRIPT_PERSISTENCE', @('SCHEDULED_TASK', 'RUN_KEY', 'STARTUP_COPY', 'SERVICE_CREATE'), 'Persistencia y Carga', 2, $false, 'Scripts que crean persistencia'),
    @('SIG_LOLBIN_ABUSE', @('LOLBIN'), 'Camuflaje y Evasion Defensiva', 2, $false, 'Uso de binarios de Windows para ejecutar codigo ajeno'),
    @('SIG_BACKUP_DESTRUCTION', @('BACKUP_DESTRUCTION'), 'Impacto y Destruccion', 3, $true, 'Borrado de copias de seguridad o desactivacion de la recuperacion'),
    @('SIG_DISK_WIPE', @('DISK_WIPE'), 'Impacto y Destruccion', 3, $true, 'Borrado masivo o acceso directo al disco'),
    @('SIG_CREDENTIAL_ACCESS', @('CREDENTIAL_ACCESS'), 'Espionaje y Robo de Credenciales', 3, $true, 'Acceso a credenciales o bases de datos de contrasenas'),
    @('SIG_CRYPTOMINER', @('CRYPTOMINER'), 'Impacto y Destruccion', 3, $true, 'Minado de criptomonedas'),
    @('SIG_INPUT_CAPTURE', @('INPUT_CAPTURE'), 'Espionaje y Robo de Credenciales', 3, $true, 'Captura de pulsaciones de teclado'),
    @('SIG_SCREEN_CAPTURE', @('SCREEN_CAPTURE'), 'Espionaje y Robo de Credenciales', 2, $false, 'Captura de pantalla'),
    @('SIG_CLIPBOARD', @('CLIPBOARD'), 'Espionaje y Robo de Credenciales', 2, $false, 'Vigilancia o alteracion del portapapeles'),
    @('SIG_MEMORY_INJECTION', @('MEMORY_INJECTION'), 'Ejecucion en Memoria', 3, $true, 'Inyeccion o carga directa de codigo en memoria'),
    @('SIG_AMSI_BYPASS', @('AMSI_BYPASS'), 'Camuflaje y Evasion Defensiva', 3, $true, 'Intento de desactivar AMSI o el registro de PowerShell'),
    @('SIG_SCRIPT_AV_TAMPERING', @('SECURITY_TAMPERING'), 'Camuflaje y Evasion Defensiva', 3, $true, 'Scripts que manipulan Defender, el cortafuegos o los registros de eventos'),
    @('SIG_EXFILTRATION', @('EXFILTRATION'), 'Mando y Control (C2) y Red', 2, $false, 'Envio de datos a servicios externos'),
    @('SIG_SCRIPT_LOGIC_BOMB', @('LOGIC_BOMB'), 'Impacto y Destruccion', 2, $false, 'Scripts con cargas condicionadas a una fecha, hora o disparador diferido'),
    @('SIG_SCRIPT_ANTI_ANALYSIS', @('ANTI_ANALYSIS'), 'Camuflaje y Evasion Defensiva', 2, $false, 'Scripts que comprueban si los estan analizando (depurador, maquina virtual o herramientas)'),
    @('SIG_SCRIPT_ANTI_FORENSICS', @('ANTI_FORENSICS'), 'Camuflaje y Evasion Defensiva', 3, $true, 'Scripts que borran o falsean rastros forenses'),
    @('SIG_SCRIPT_ADS_HIDING', @('ADS_HIDING'), 'Camuflaje y Evasion Defensiva', 2, $false, 'Scripts que esconden o lanzan datos desde flujos alternativos NTFS')
)

function Get-BHScriptBehaviorSignals {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyCollection()]
        [object[]]$Scripts = @()
    )

    $out = New-Object System.Collections.Generic.List[PSObject]
    $usable = @($Scripts | Where-Object { $null -ne $_ -and $_.PSObject.Properties.Match('BehaviorIndicators').Count -gt 0 })
    foreach ($map in $Script:BHBehaviorSignalMap) {
        $hits = New-Object System.Collections.Generic.List[object]
        foreach ($s in $usable) {
            $codes = @($s.BehaviorIndicators)
            $matched = @($codes | Where-Object { $_ -in $map[1] })
            if ($matched.Count -eq 0) { continue }
            # Los comportamientos comunes en administracion solo cuentan si el script esta ofuscado o acumula varios
            $inContext = ($s.IsObfuscated -or [int]$s.BehaviorScore -ge 45)
            if ($map[0] -eq 'SIG_REMOTE_ACCESS_TOKEN') {
                if ($matched -notcontains 'REMOTE_ACCESS_TOKEN' -and -not ($inContext -or $codes -contains 'HIDDEN_LAUNCH' -or $codes -contains 'DOWNLOAD_CRADLE')) { continue }
            }
            elseif (-not $map[4] -and -not $inContext) { continue }
            $ev = @($s.BehaviorDetails | Where-Object { $_.Code -in $matched } | ForEach-Object { $_.Evidence }) -join ' // '
            $tk = if ($map[0] -eq 'SIG_REMOTE_ACCESS_TOKEN' -and @($s.RemoteAccessTokens).Count -gt 0) { ' [IoC token: ' + (@($s.RemoteAccessTokens) -join ', ') + ']' } else { '' }
            $hits.Add(@($s.SourceIdentifier, ("'{0}'{1}: {2}" -f $s.SourceIdentifier, $tk, $ev)))
        }
        if ($hits.Count -eq 0) { continue }
        $out.Add([PSCustomObject]@{
            Code = $map[0]; Family = $map[2]; Weight = $map[3]; IsStrong = [bool]$map[4]; SourceModule = 'files'
            ArtifactKeys = @($hits | ForEach-Object { ([string]$_[0]).ToLowerInvariant() })
            EvidenceText = ("{0}: {1}" -f $map[5], (@($hits | ForEach-Object { $_[1] }) -join '; '))
        })
    }

    # Lo que no se ha podido abrir tambien es un indicio: nunca se trata como ausencia de malware
    $closed = @($usable | Where-Object { $_.IsObfuscated -and @($_.UnresolvedIndicators).Count -gt 0 })
    if ($closed.Count -gt 0) {
        $out.Add([PSCustomObject]@{
            Code = 'SIG_UNRESOLVED_OBFUSCATION'; Family = 'Camuflaje y Evasion Defensiva'; Weight = 2; IsStrong = $false; SourceModule = 'files'
            ArtifactKeys = @($closed | ForEach-Object { $_.SourceIdentifier.ToLowerInvariant() })
            EvidenceText = ("Codigo ofuscado que no se ha podido resolver por completo (NO VERIFICADO): {0}" -f (@($closed | ForEach-Object { "'{0}' ({1})" -f $_.SourceIdentifier, ($_.UnresolvedIndicators -join '; ') }) -join ', '))
        })
    }
    $withPe = @($usable | Where-Object { @($_.EmbeddedExecutables).Count -gt 0 })
    if ($withPe.Count -gt 0) {
        $out.Add([PSCustomObject]@{
            Code = 'SIG_EMBEDDED_PE'; Family = 'Persistencia y Carga'; Weight = 3; IsStrong = $true; SourceModule = 'files'
            ArtifactKeys = @($withPe | ForEach-Object { $_.SourceIdentifier.ToLowerInvariant() })
            EvidenceText = ("Ejecutables ocultos dentro de scripts: {0}" -f (@($withPe | ForEach-Object { "'{0}' (SHA-256: {1})" -f $_.SourceIdentifier, (@($_.EmbeddedExecutables | ForEach-Object { $_.Sha256 }) -join ', ') }) -join ', '))
        })
    }
    return @($out)
}

function Get-BHObservedSignals {
    [CmdletBinding()]
    param()

    $signals = @{}

    $files      = @($Script:BHSession.AnalyzedFiles | Where-Object { $null -ne $_ })
    $processes  = if ($null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('Processes').Count -gt 0) { @($Script:BHSession.Processes | Where-Object { $null -ne $_ }) } else { @() }
    $drivers    = @($Script:BHSession.Drivers | Where-Object { $null -ne $_ })
    $pers       = @($Script:BHSession.PersistenceItems | Where-Object { $null -ne $_ })
    $conns      = @($Script:BHSession.NetworkConnections | Where-Object { $null -ne $_ })
    $defExcl    = @($Script:BHSession.DefenderExclusions | Where-Object { $null -ne $_ })
    $events     = @($Script:BHSession.EventFindings | Where-Object { $null -ne $_ })
    $regFind    = @($Script:BHSession.RegistryFindings | Where-Object { $null -ne $_ })
    $deobfList  = @($Script:BHSession.DeobfuscatedScripts | Where-Object { $null -ne $_ })
    $services   = @($Script:BHSession.Services | Where-Object { $null -ne $_ })
    # Nombres reales de las propiedades de sesion (antes se leian 'EntryVectorArtifacts'/'DynamicPathArtifacts', inexistentes)
    $extFindings = if ($null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('EntryVectorFindings').Count -gt 0) { @($Script:BHSession.EntryVectorFindings | Where-Object { $null -ne $_ }) } else { @() }
    $dynFindings = if ($null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('DynamicPathFindings').Count -gt 0) { @($Script:BHSession.DynamicPathFindings | Where-Object { $null -ne $_ }) } else { @() }

    # Nombres de IOCs externos (sustituyen a los nombres fijos de un caso concreto)
    $iocClassNames = @(Get-BHIocNameSet)

    # 1. SIG_BROWSER_MASQUERADE (Fuerte, Peso 3): artefactos en carpetas con nombre de navegador dentro de AppData\Roaming
    $browserFiles = @($files | Where-Object {
        $null -ne $_ -and
        ($_.PSObject.Properties.Match('FullPath').Count -gt 0) -and
        (
            (Test-BHBrowserMasqueradePath -Path ([string]$_.FullPath)) -or
            ($_.PSObject.Properties.Match('EvidenceRole').Count -gt 0 -and [string]$_.EvidenceRole -imatch 'BrowserMasquerade')
        ) -and
        -not ($_.PSObject.Properties.Match('SignatureStatus').Count -gt 0 -and $_.SignatureStatus -eq 'Valid')
    })
    if ($browserFiles.Count -gt 0) {
        $artDetails = New-Object System.Collections.Generic.List[string]
        $artKeys    = New-Object System.Collections.Generic.List[string]
        foreach ($cf in $browserFiles) {
            $cfSha = if ($cf.PSObject.Properties.Match('Sha256').Count -gt 0 -and $cf.Sha256) { [string]$cf.Sha256 } else { '' }
            $h = if ($cfSha -ne '') { $cfSha.Substring(0, [Math]::Min(16, $cfSha.Length)) + '...' } else { 'N/A' }
            $artDetails.Add(("'{0}' (SHA256: {1})" -f $cf.FullPath, $h))
            $artKeys.Add($cf.FullPath.ToLowerInvariant())
            if ($cfSha -ne '') { $artKeys.Add($cfSha.ToLowerInvariant()) }
        }
        $signals['SIG_BROWSER_MASQUERADE'] = [PSCustomObject]@{
            Code         = 'SIG_BROWSER_MASQUERADE'
            Family       = 'Camuflaje y Evasion Defensiva'
            Weight       = 3
            IsStrong     = $true
            SourceModule = 'files'
            ArtifactKeys = @($artKeys)
            EvidenceText = ("Artefactos sin firma valida en carpetas de navegador dentro de AppData\Roaming: {0}" -f ($artDetails -join ', '))
        }
    }

    # 1B. SIG_DOWNLOAD_STAGED_DLLS (Media, Peso 2): DLLs sin firma en Descargas o temporales (adjuntos/archivos extraidos)
    $stagedDlls = @($files | Where-Object {
        $null -ne $_ -and
        ($_.PSObject.Properties.Match('FullPath').Count -gt 0) -and
        ([string]$_.FullPath -imatch '\\(Downloads|Temp)\\(.*\\)?[^\\]+\.dll$') -and
        ([string]$_.FullPath -notmatch '(?i)\\Program Files( \(x86\))?\\') -and
        ($_.PSObject.Properties.Match('SignatureStatus').Count -gt 0 -and $_.SignatureStatus -ne 'Valid')
    })
    if ($stagedDlls.Count -gt 0) {
        $artDetails = New-Object System.Collections.Generic.List[string]
        $artKeys    = New-Object System.Collections.Generic.List[string]
        foreach ($wd in $stagedDlls) {
            $wdSha = if ($wd.PSObject.Properties.Match('Sha256').Count -gt 0 -and $wd.Sha256) { [string]$wd.Sha256 } else { '' }
            $h = if ($wdSha -ne '') { $wdSha.Substring(0, [Math]::Min(16, $wdSha.Length)) + '...' } else { 'N/A' }
            $artDetails.Add(("'{0}' (SHA256: {1})" -f $wd.FullPath, $h))
            $artKeys.Add($wd.FullPath.ToLowerInvariant())
            if ($wdSha -ne '') { $artKeys.Add($wdSha.ToLowerInvariant()) }
        }
        $signals['SIG_DOWNLOAD_STAGED_DLLS'] = [PSCustomObject]@{
            Code         = 'SIG_DOWNLOAD_STAGED_DLLS'
            Family       = 'Vectores de Entrega y Propagacion'
            Weight       = 2
            IsStrong     = $false
            SourceModule = 'files'
            ArtifactKeys = @($artKeys)
            EvidenceText = ("DLLs sin firma valida depositadas en Descargas o temporales (adjuntos o archivos extraidos): {0}" -f ($artDetails -join ', '))
        }
    }

    # 2. SIG_UNSIGNED_DLL (Media, Peso 2)
    # Mitigacion documentada: DLLs radicadas en System32/SysWOW64/Program Files se excluyen.
    $unsignedDlls = @($files | Where-Object {
        $null -ne $_ -and
        $_.PSObject.Properties.Match('Extension').Count -gt 0 -and $_.Extension -ieq '.dll' -and
        $_.PSObject.Properties.Match('SignatureStatus').Count -gt 0 -and $_.SignatureStatus -ne 'Valid' -and
        -not ($_.PSObject.Properties.Match('FullPath').Count -gt 0 -and $_.FullPath -imatch '^[A-Z]:\\(Windows\\(System32|SysWOW64)\\|Program Files( \(x86\))?\\)')
    })
    if ($unsignedDlls.Count -gt 0) {
        $artDetails = New-Object System.Collections.Generic.List[string]
        $artKeys    = New-Object System.Collections.Generic.List[string]
        foreach ($ud in $unsignedDlls) {
            $udSha = if ($ud.PSObject.Properties.Match('Sha256').Count -gt 0 -and $ud.Sha256) { [string]$ud.Sha256 } else { '' }
            $h = if ($udSha -ne '') { $udSha.Substring(0, [Math]::Min(16, $udSha.Length)) + '...' } else { 'N/A' }
            $artDetails.Add(("'{0}' (SHA256: {1})" -f $ud.FullPath, $h))
            $artKeys.Add($ud.FullPath.ToLowerInvariant())
            if ($udSha -ne '') { $artKeys.Add($udSha.ToLowerInvariant()) }
        }
        $signals['SIG_UNSIGNED_DLL'] = [PSCustomObject]@{
            Code         = 'SIG_UNSIGNED_DLL'
            Family       = 'Persistencia y Carga'
            Weight       = 2
            IsStrong     = $false
            SourceModule = 'files'
            ArtifactKeys = @($artKeys)
            EvidenceText = ("DLLs no firmadas adyacentes al vector o usuario: {0}" -f ($artDetails -join ', '))
        }
    }

    # 3. SIG_DEOBFUSCATED_CMD (Fuerte, Peso 3)
    $obfScripts = @($deobfList | Where-Object {
        $null -ne $_ -and $_.PSObject.Properties.Match('IsObfuscated').Count -gt 0 -and $_.IsObfuscated -eq $true
    })
    if ($obfScripts.Count -gt 0) {
        $artDetails = @($obfScripts | ForEach-Object {
            ("'{0}' (Tecnicas: {1})" -f $_.SourceIdentifier, (@($_.TechniquesDetected) -join '; '))
        })
        $artKeys = @($obfScripts | ForEach-Object { $_.SourceIdentifier.ToLowerInvariant() })
        $signals['SIG_DEOBFUSCATED_CMD'] = [PSCustomObject]@{
            Code         = 'SIG_DEOBFUSCATED_CMD'
            Family       = 'Camuflaje y Evasion Defensiva'
            Weight       = 3
            IsStrong     = $true
            SourceModule = 'files'
            ArtifactKeys = @($artKeys)
            EvidenceText = ("Scripts o comandos ofuscados, resueltos por desofuscacion estatica: {0}" -f ($artDetails -join ', '))
        }
    }

    # 3B. Senales de comportamiento extraidas de scripts y lineas de comandos ya resueltos
    foreach ($bs in @(Get-BHScriptBehaviorSignals -Scripts $deobfList)) { $signals[$bs.Code] = $bs }

    # 3C. Binarios inflados con relleno tras la ultima seccion PE
    $inflated = @($files | Where-Object { $_.PSObject.Properties.Match('OverlayBytes').Count -gt 0 -and [long]$_.OverlayBytes -ge 52428800 -and -not ($_.PSObject.Properties.Match('SignatureStatus').Count -gt 0 -and $_.SignatureStatus -eq 'Valid') })
    if ($inflated.Count -gt 0) {
        $signals['SIG_INFLATED_BINARY'] = [PSCustomObject]@{
            Code = 'SIG_INFLATED_BINARY'; Family = 'Camuflaje y Evasion Defensiva'; Weight = 2; IsStrong = $false; SourceModule = 'files'
            ArtifactKeys = @($inflated | ForEach-Object { $_.FullPath.ToLowerInvariant() })
            EvidenceText = ("Binarios sin firma inflados con datos de relleno: {0}" -f (@($inflated | ForEach-Object { "'{0}' ({1} MB de relleno)" -f $_.FullPath, [Math]::Round([long]$_.OverlayBytes / 1MB) }) -join ', '))
        }
    }

    # 4. SIG_DEFENDER_TAMPERING (Exclusion de Defender configurada)
    $disableEvents = @($events | Where-Object {
        $null -ne $_ -and
        $_.PSObject.Properties.Match('EventId').Count -gt 0 -and
        $_.EventId -in @(5001, 5013)
    })
    if ($defExcl.Count -gt 0 -or $disableEvents.Count -gt 0) {
        $isWritablePathExclusion = $false
        foreach ($dx in $defExcl) {
            $val = if ($dx.PSObject.Properties.Match('ExclusionValue').Count -gt 0) { [string]$dx.ExclusionValue } else { '' }
            $dxType = if ($dx.PSObject.Properties.Match('ExclusionType').Count -gt 0) { [string]$dx.ExclusionType } else { '' }
            $dxRisk = if ($dxType -and $val.Trim()) { Get-BHDefenderExclusionRisk -Type $dxType -Value $val } else { '' }
            if ($dxRisk -or $val -imatch 'AppData|Temp|Downloads|ProgramData|Users\\[^\\]+\\') {
                $isWritablePathExclusion = $true
                break
            }
            if ($dx.PSObject.Properties.Match('ExclusionType').Count -gt 0 -and $dx.ExclusionType -in @('ExclusionExtension', 'ExclusionProcess')) {
                $isWritablePathExclusion = $true
                break
            }
        }
        if ($defExcl.Count -eq 0 -and $disableEvents.Count -gt 0) {
            $isWritablePathExclusion = $true
        }

        $sigWeight = if ($isWritablePathExclusion) { 3 } else { 1 }
        $sigStrong = [bool]$isWritablePathExclusion

        $exclDetails = @($defExcl | ForEach-Object {
            $evStr = if ($_.PSObject.Properties.Match('ExclusionValue').Count -gt 0) { [string]$_.ExclusionValue } else { '' }
            $etStr = if ($_.PSObject.Properties.Match('ExclusionType').Count -gt 0) { [string]$_.ExclusionType } else { 'Unknown' }
            ("'{0}' ({1})" -f $evStr, $etStr)
        })
        $exclText = if ($exclDetails.Count -gt 0) { $exclDetails -join ', ' } else { 'Ninguna directa' }
        $artKeys = New-Object System.Collections.Generic.List[string]
        foreach ($dx in $defExcl) {
            $dxVal = if ($dx.PSObject.Properties.Match('ExclusionValue').Count -gt 0) { [string]$dx.ExclusionValue } else { '' }
            $artKeys.Add(("excl:{0}" -f $dxVal).ToLowerInvariant())
        }
        foreach ($te in $disableEvents) { $artKeys.Add(("event:{0}" -f $te.EventId).ToLowerInvariant()) }
        $signals['SIG_DEFENDER_TAMPERING'] = [PSCustomObject]@{
            Code         = 'SIG_DEFENDER_TAMPERING'
            Family       = 'Camuflaje y Evasion Defensiva'
            Weight       = $sigWeight
            IsStrong     = $sigStrong
            SourceModule = 'defender'
            ArtifactKeys = @($artKeys)
            EvidenceText = ("Exclusion de Defender configurada (Exclusiones: {0}; Eventos de desactivacion: {1})" -f $exclText, $disableEvents.Count)
        }
    }

    # 5. SIG_PERSISTENCE (Media, Peso 2)
    # Los residuos de desinstalacion (binario ausente en Program Files sin scripts ni indicadores) no puntuan,
    # igual que los servicios huerfanos (mitigacion documentada en el manual tecnico 5.4).
    $susPers = @($pers | Where-Object {
        $null -ne $_ -and
        -not ($_.PSObject.Properties.Match('AnalyticalNote').Count -gt 0 -and [string]$_.AnalyticalNote -match 'Residuo probable de software desinstalado') -and (
            ($_.PSObject.Properties.Match('ForensicFocusInterest').Count -gt 0 -and $_.ForensicFocusInterest -eq $true) -or
            ($_.PSObject.Properties.Match('TargetFileExists').Count -gt 0 -and $_.TargetFileExists -eq $false) -or
            ($_.PSObject.Properties.Match('SignatureStatus').Count -gt 0 -and $_.SignatureStatus -notin @('Valid', 'NotApplicable')) -or
            ($_.PSObject.Properties.Match('CommandOrPath').Count -gt 0 -and $_.CommandOrPath -imatch '\.(cmd|bat|vbs|ps1)($|\s)') -or
            ($_.PSObject.Properties.Match('EntryName').Count -gt 0 -and $iocClassNames.Count -gt 0 -and ($iocClassNames -contains ([string]$_.EntryName).ToLowerInvariant()))
        ) -and
        # Un Winlogon alterado puntua aunque el programa este firmado (cmd.exe y powershell.exe tambien lo estan)
        -not (-not ($_.PSObject.Properties.Match('Mechanism').Count -gt 0 -and $_.Mechanism -eq 'Winlogon_Hijack') -and $_.PSObject.Properties.Match('SignatureStatus').Count -gt 0 -and $_.SignatureStatus -eq 'Valid' -and $_.PSObject.Properties.Match('TargetFileExists').Count -gt 0 -and $_.TargetFileExists -eq $true -and ($_.PSObject.Properties.Match('CommandOrPath').Count -eq 0 -or [string]$_.CommandOrPath -notmatch '\.(cmd|bat|vbs|ps1)($|\s)'))
    })
    if ($susPers.Count -gt 0) {
        $artDetails = @($susPers | ForEach-Object { ("'{0}' -> '{1}' ({2})" -f $_.EntryName, $_.CommandOrPath, $_.Mechanism) })
        $artKeys = @($susPers | ForEach-Object { ("pers:{0}:{1}" -f $_.Mechanism, $_.EntryName).ToLowerInvariant() })
        $signals['SIG_PERSISTENCE'] = [PSCustomObject]@{
            Code         = 'SIG_PERSISTENCE'
            Family       = 'Persistencia y Carga'
            Weight       = 2
            IsStrong     = $false
            SourceModule = 'persistence'
            ArtifactKeys = @($artKeys)
            EvidenceText = ("Persistencia registrada en sistema: {0}" -f ($artDetails -join ', '))
        }
    }

    # 6. SIG_SUSPICIOUS_SERVICE (Media, Peso 2)
    $susSvcs = @($services | Where-Object {
        $svcLeaf = ''
        if ($null -ne $_ -and $_.PSObject.Properties.Match('ResolvedBinaryPath').Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$_.ResolvedBinaryPath)) {
            try { $svcLeaf = [System.IO.Path]::GetFileName([string]$_.ResolvedBinaryPath).ToLowerInvariant() } catch { $svcLeaf = (([string]$_.ResolvedBinaryPath) -split '[\\/]')[-1].ToLowerInvariant() }
        }
        $null -ne $_ -and (
            ($_.PSObject.Properties.Match('ForensicFocusInterest').Count -gt 0 -and $_.ForensicFocusInterest -eq $true) -or
            ($iocClassNames.Count -gt 0 -and $svcLeaf -ne '' -and ($iocClassNames -contains $svcLeaf))
        )
    })
    if ($susSvcs.Count -gt 0) {
        $artDetails = @($susSvcs | ForEach-Object { ("'{0}' (Estado: {1}, Binario: '{2}')" -f $_.ServiceName, $_.State, $_.ResolvedBinaryPath) })
        $artKeys = @($susSvcs | ForEach-Object { ("service:{0}" -f $_.ServiceName).ToLowerInvariant() })
        $signals['SIG_SUSPICIOUS_SERVICE'] = [PSCustomObject]@{
            Code         = 'SIG_SUSPICIOUS_SERVICE'
            Family       = 'Plataforma y Ejecucion'
            Weight       = 2
            IsStrong     = $false
            SourceModule = 'services'
            ArtifactKeys = @($artKeys)
            EvidenceText = ("Servicios bajo investigacion con rutas anomalas: {0}" -f ($artDetails -join ', '))
        }
    }

    # 7. SIG_SUSPICIOUS_DRIVER (Fuerte, Peso 3)
    $susDrivers = @($drivers | Where-Object {
        $null -ne $_ -and
        $_.PSObject.Properties.Match('ForensicFocusInterest').Count -gt 0 -and $_.ForensicFocusInterest -eq $true -and
        $_.PSObject.Properties.Match('SignatureStatus').Count -gt 0 -and $_.SignatureStatus -ne 'Valid'
    })
    if ($susDrivers.Count -gt 0) {
        $artDetails = @($susDrivers | ForEach-Object { ("'{0}' (Firma: {1}, Ruta: '{2}')" -f $_.DriverName, $_.SignatureStatus, $_.ResolvedBinaryPath) })
        $artKeys = @($susDrivers | ForEach-Object { ("driver:{0}" -f $_.DriverName).ToLowerInvariant() })
        $signals['SIG_SUSPICIOUS_DRIVER'] = [PSCustomObject]@{
            Code         = 'SIG_SUSPICIOUS_DRIVER'
            Family       = 'Modo Kernel y Bajo Nivel'
            Weight       = 3
            IsStrong     = $true
            SourceModule = 'drivers'
            ArtifactKeys = @($artKeys)
            EvidenceText = ("Controladores en modo kernel sospechosos o sin firma valida: {0}" -f ($artDetails -join ', '))
        }
    }

    # 8. SIG_SUSPICIOUS_NETWORK_C2 (Media, Peso 2)
    # Solo cuenta si la conexion esta calificada como foco (IsTargetPortFocus = $true: puerto vigilado de la configuracion,
    # 443 con proceso oculto/enmascarado sin firma o endpoint de IOC externo)
    # y no corresponde a un servicio firmado en Program Files / System32.
    $susConns = @($conns | Where-Object {
        $null -ne $_ -and
        ($_.PSObject.Properties.Match('IsTargetPortFocus').Count -gt 0 -and $_.IsTargetPortFocus -eq $true) -and
        -not ($_.PSObject.Properties.Match('ProcessPath').Count -gt 0 -and ($_.ProcessPath -imatch 'Program Files|C:\\Windows\\System32') -and ($_.PSObject.Properties.Match('SignatureStatus').Count -gt 0 -and $_.SignatureStatus -eq 'Valid'))
    })
    if ($susConns.Count -gt 0) {
        $artDetails = @($susConns | ForEach-Object { ("{0}:{1} -> {2}:{3} ({4})" -f $_.LocalAddress, $_.LocalPort, $_.RemoteAddress, $_.RemotePort, $_.ProcessName) })
        $artKeys = @($susConns | ForEach-Object { ("tcp:{0}:{1}->{2}:{3}" -f $_.LocalAddress, $_.LocalPort, $_.RemoteAddress, $_.RemotePort).ToLowerInvariant() })
        $signals['SIG_SUSPICIOUS_NETWORK_C2'] = [PSCustomObject]@{
            Code         = 'SIG_SUSPICIOUS_NETWORK_C2'
            Family       = 'Mando y Control (C2) y Red'
            Weight       = 2
            IsStrong     = $false
            SourceModule = 'network'
            ArtifactKeys = @($artKeys)
            EvidenceText = ("Conexiones de red en puertos foco o C2: {0}" -f ($artDetails -join ', '))
        }
    }

    # 9. SIG_HIGH_ENTROPY_PACKING (Media, Peso 2)
    $highEntropyFiles = @($files | Where-Object {
        $null -ne $_ -and
        $_.PSObject.Properties.Match('IsPE').Count -gt 0 -and $_.IsPE -eq $true -and
        $_.PSObject.Properties.Match('ShannonEntropy').Count -gt 0 -and $null -ne $_.ShannonEntropy -and [double]$_.ShannonEntropy -ge 7.20 -and
        # Mitigacion documentada: binarios con firma Authenticode valida (instaladores comprimidos legitimos) no puntuan
        -not ($_.PSObject.Properties.Match('SignatureStatus').Count -gt 0 -and $_.SignatureStatus -eq 'Valid')
    })
    if ($highEntropyFiles.Count -gt 0) {
        $artDetails = @($highEntropyFiles | ForEach-Object { ("'{0}' (Entropia: {1:F2})" -f $_.FullPath, $_.ShannonEntropy) })
        $artKeys = @($highEntropyFiles | ForEach-Object { $_.FullPath.ToLowerInvariant(); if ($_.PSObject.Properties.Match('Sha256').Count -gt 0 -and $_.Sha256) { ([string]$_.Sha256).ToLowerInvariant() } })
        $signals['SIG_HIGH_ENTROPY_PACKING'] = [PSCustomObject]@{
            Code         = 'SIG_HIGH_ENTROPY_PACKING'
            Family       = 'Camuflaje y Evasion Defensiva'
            Weight       = 2
            IsStrong     = $false
            SourceModule = 'files'
            ArtifactKeys = @($artKeys)
            EvidenceText = ("Binarios ejecutables con alta entropia de empaquetado (>=7.20): {0}" -f ($artDetails -join ', '))
        }
    }

    # 10. SIG_TIMESTOMPING (Media, Peso 2)
    $tsFiles = @($files | Where-Object {
        $null -ne $_ -and $_.PSObject.Properties.Match('TimestampManipulated').Count -gt 0 -and $_.TimestampManipulated -eq $true
    })
    if ($tsFiles.Count -gt 0) {
        $artDetails = @($tsFiles | ForEach-Object { ("'{0}' ({1})" -f $_.FullPath, $_.TimestompDetail) })
        $artKeys = @($tsFiles | ForEach-Object { $_.FullPath.ToLowerInvariant() })
        $signals['SIG_TIMESTOMPING'] = [PSCustomObject]@{
            Code         = 'SIG_TIMESTOMPING'
            Family       = 'Camuflaje y Evasion Defensiva'
            Weight       = 2
            IsStrong     = $false
            SourceModule = 'files'
            ArtifactKeys = @($artKeys)
            EvidenceText = ("Manipulacion verificada de marcas de tiempo (Anti-Timestomping): {0}" -f ($artDetails -join ', '))
        }
    }

    # 11. SIG_USB_TRACES (Contextual, Peso 1)
    # El historial USBSTOR de Windows no constituye indicio de malware por si solo (afinidad 0).
    # Solo cuenta como contexto si existe una senal de comportamiento independiente vinculada a unidad extraible:
    # ejecutable en ejecucion, tarea programada, clave Run o script lanzado desde unidad extraible, autorun.inf o LNK.
    $hasRemovableDriveBehavior = $false
    $removableArtifacts = New-Object System.Collections.Generic.List[string]

    # En modo real se usa el tipo de unidad real (DriveType 2 = extraible); un segundo disco fijo D:\ con juegos
    # o datos ya no cuenta como "unidad extraible". En modo sintetico se mantiene el criterio documentado [D-Z]:\.
    foreach ($p in $processes) {
        if ($null -ne $p -and $p.PSObject.Properties.Match('ExecutablePath').Count -gt 0 -and $p.ExecutablePath -and (Test-BHPathOnRemovableDrive -Path ([string]$p.ExecutablePath)) -and ($p.ExecutablePath -notmatch '(?i)^[D-Z]:\\(Program Files|Windows)')) {
            $hasRemovableDriveBehavior = $true
            $removableArtifacts.Add(("Proceso ejecutado desde unidad extraible: '{0}' ({1})" -f $p.ProcessName, $p.ExecutablePath))
        }
    }
    foreach ($pi in $pers) {
        if ($null -ne $pi -and $pi.PSObject.Properties.Match('CommandOrPath').Count -gt 0 -and $pi.CommandOrPath -and (Test-BHPathOnRemovableDrive -Path (([string]$pi.CommandOrPath).Trim('"')))) {
            $hasRemovableDriveBehavior = $true
            $removableArtifacts.Add(("Persistencia apuntando a unidad extraible: '{0}' ({1})" -f $pi.EntryName, $pi.CommandOrPath))
        }
    }
    foreach ($f in @($files) + @($extFindings) + @($dynFindings)) {
        if ($null -ne $f -and $f.PSObject.Properties.Match('FullPath').Count -gt 0 -and $f.FullPath) {
            $isRemovableExecOrScript = ((Test-BHPathOnRemovableDrive -Path ([string]$f.FullPath)) -and $f.FullPath -notmatch '(?i)^[D-Z]:\\(Program Files|Windows)' -and $f.FullPath -match '\.(exe|dll|sys|cmd|bat|vbs|ps1|com|scr|pif)$')
            $isAutorunOrLnk = ($f.FullPath -imatch 'autorun\.inf' -or ($f.FullPath -imatch '\.lnk$' -and $f.PSObject.Properties.Match('EvidenceRole').Count -gt 0 -and $f.EvidenceRole -imatch 'Removable|USB'))
            if ($isRemovableExecOrScript -or $isAutorunOrLnk) {
                $hasRemovableDriveBehavior = $true
                $removableArtifacts.Add(("Artefacto ejecutable o de enlace vinculado a unidad extraible: '{0}'" -f $f.FullPath))
            }
        }
    }

    $usbRegs = @($regFind | Where-Object {
        $null -ne $_ -and (
            ($_.PSObject.Properties.Match('Category').Count -gt 0 -and $_.Category -eq 'USBSTOR_History') -or
            ($_.PSObject.Properties.Match('KeyPath').Count -gt 0 -and $_.KeyPath -imatch 'USBSTOR')
        )
    })
    if ($usbRegs.Count -gt 0 -and $hasRemovableDriveBehavior) {
        $artDetails = @($usbRegs | ForEach-Object { ("'{0}'" -f $_.ValueName) })
        $artKeys = @($usbRegs | ForEach-Object { ("usb:{0}" -f $_.ValueName).ToLowerInvariant() })
        $signals['SIG_USB_TRACES'] = [PSCustomObject]@{
            Code         = 'SIG_USB_TRACES'
            Family       = 'Vectores de Entrega y Propagacion'
            Weight       = 1
            IsStrong     = $false
            SourceModule = 'registry'
            ArtifactKeys = @($artKeys)
            EvidenceText = ("Dispositivos USB registrados en USBSTOR con indicios de ejecucion o artefactos en unidad extraible: {0}. Correlaciones: [{1}]" -f ($artDetails -join ', '), ($removableArtifacts -join '; '))
        }
    }

    # 11B. Antievasion, rootkits, autoborrado y bombas logicas. Solo puntuan los hallazgos de gravedad Alta o Media;
    # los de gravedad Baja quedan en el informe como contexto.
    $lowLevel = @()
    foreach ($prop in @('ScanEvasionFindings', 'RootkitFindings')) {
        if ($null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match($prop).Count -gt 0) {
            $lowLevel += @($Script:BHSession.$prop | Where-Object { $null -ne $_ -and $_.PSObject.Properties.Match('SignalGroup').Count -gt 0 })
        }
    }
    $lowLevelSignals = @(
        @('SIG_SCAN_EVASION', 'SCAN_EVASION', 'Camuflaje y Evasion Defensiva', 'evasion', 'Tecnicas para que el escaner o el analista no vean archivos o datos'),
        @('SIG_ANTI_ANALYSIS', 'ANTI_ANALYSIS', 'Camuflaje y Evasion Defensiva', 'evasion', 'Configuracion que ciega al antivirus, a los registros o bloquea herramientas de analisis'),
        @('SIG_ROOTKIT_HIDING', 'ROOTKIT_HIDING', 'Modo Kernel y Bajo Nivel', 'rootkit', 'Elementos que una vista del sistema muestra y otra oculta (comportamiento de rootkit)'),
        @('SIG_SELF_DELETE_TRACES', 'SELF_DELETE_TRACES', 'Camuflaje y Evasion Defensiva', 'antiforensics', 'Programas ejecutados o en ejecucion que ya no existen en disco, o borrados programados'),
        @('SIG_ANTI_FORENSICS', 'ANTI_FORENSICS', 'Camuflaje y Evasion Defensiva', 'antiforensics', 'Registros de eventos o diario USN borrados o recreados'),
        @('SIG_LOGIC_BOMB', 'LOGIC_BOMB', 'Impacto y Destruccion', 'logicbomb', 'Cargas diferidas o condicionadas (tareas, disparadores WMI) propias de una bomba logica')
    )
    foreach ($ls in $lowLevelSignals) {
        $hitsLl = @($lowLevel | Where-Object { [string]$_.SignalGroup -eq $ls[1] -and [string]$_.Severity -in @('Alta', 'Media') })
        if ($hitsLl.Count -eq 0) { continue }
        $hasHigh = @($hitsLl | Where-Object { [string]$_.Severity -eq 'Alta' }).Count -gt 0
        $signals[$ls[0]] = [PSCustomObject]@{
            Code         = $ls[0]
            Family       = $ls[2]
            Weight       = $(if ($hasHigh) { 3 } else { 2 })
            IsStrong     = [bool]$hasHigh
            SourceModule = $ls[3]
            ArtifactKeys = @($hitsLl | ForEach-Object { ([string]$_.Target).ToLowerInvariant() } | Select-Object -Unique)
            EvidenceText = ("{0}: {1}" -f $ls[4], (@($hitsLl | Select-Object -First 25 | ForEach-Object { "[{0}] {1} '{2}'" -f $_.Severity, $_.Technique, $_.Target }) -join '; '))
        }
    }

    # 12 y 13. SIG_WINDOWS_TARGET y SIG_USERLAND_EXECUTION (solo se activan si hay actividad sospechosa real)
    $hasSuspiciousActivity = @($signals.Keys | Where-Object { $_ -notin @('SIG_USB_TRACES', 'SIG_WINDOWS_TARGET', 'SIG_USERLAND_EXECUTION') }).Count -gt 0
    if ($hasSuspiciousActivity) {
        $signals['SIG_WINDOWS_TARGET'] = [PSCustomObject]@{
            Code         = 'SIG_WINDOWS_TARGET'
            Family       = 'Plataforma y Ejecucion'
            Weight       = 1
            IsStrong     = $false
            SourceModule = 'inventory'
            ArtifactKeys = @('platform:windows_x64')
            EvidenceText = 'Artefactos analizados pertenecen a la arquitectura nativa de Microsoft Windows (formato PE x64, Registro de Windows, Servicios y Microsoft Defender).'
        }
        $signals['SIG_USERLAND_EXECUTION'] = [PSCustomObject]@{
            Code         = 'SIG_USERLAND_EXECUTION'
            Family       = 'Plataforma y Ejecucion'
            Weight       = 1
            IsStrong     = $false
            SourceModule = 'inventory'
            ArtifactKeys = @('execution:userland_appdata')
            EvidenceText = 'Ejecucion y artefactos detectados en espacio de usuario estandar (AppData\Roaming, perfiles de usuario y permisos de ejecucion no elevados).'
        }
    }

    # Las citas de evidencia se acotan para que una senal con cientos de artefactos no desborde el informe;
    # la lista completa permanece en ArtifactKeys y en las tablas de adquisicion.
    foreach ($sk in @($signals.Keys)) {
        $sObj = $signals[$sk]
        $txt = [string]$sObj.EvidenceText
        if ($txt.Length -gt 1500) {
            $sObj.EvidenceText = ("{0} ... [cita acotada: {1} artefactos en total, ver tablas de adquisicion]" -f $txt.Substring(0, 1500), @($sObj.ArtifactKeys).Count)
        }
    }

    return $signals
}

function Get-BHIndependentSignalsCount {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyCollection()]
        [array]$ActiveSignals = @()
    )

    if ($null -eq $ActiveSignals -or $ActiveSignals.Count -eq 0) {
        return 0
    }

    $chosenSignals = New-Object System.Collections.Generic.List[psobject]

    foreach ($sig in $ActiveSignals) {
        $isIndependent = $true
        foreach ($c in $chosenSignals) {
            # Misma procedencia de modulo fuente -> NO son independientes
            if ($sig.SourceModule -ieq $c.SourceModule) {
                $isIndependent = $false
                break
            }
            # Mismo artefacto (misma ruta o mismo hash) -> NO son independientes
            $sharedArtifact = $false
            foreach ($k1 in @($sig.ArtifactKeys)) {
                if ($null -ne $k1 -and [string]$k1 -ne '') {
                    foreach ($k2 in @($c.ArtifactKeys)) {
                        if ($null -ne $k2 -and [string]$k2 -ne '' -and [string]$k1 -ieq [string]$k2) {
                            $sharedArtifact = $true
                            break
                        }
                    }
                }
                if ($sharedArtifact) { break }
            }
            if ($sharedArtifact) {
                $isIndependent = $false
                break
            }
        }

        if ($isIndependent) {
            $chosenSignals.Add($sig)
        }
    }

    return $chosenSignals.Count
}

$Script:BHAffinityMatrixDefinitions = @(
    # Cat 57: Windows Malware
    [PSCustomObject]@{ CategoryId = 57; CategoryName = 'Windows Malware'; SignalCode = 'SIG_WINDOWS_TARGET'; AffinityScore = 15; Justification = 'Valida ejecucion y estructuras PE nativas sobre arquitectura Microsoft Windows x64.' },
    [PSCustomObject]@{ CategoryId = 57; CategoryName = 'Windows Malware'; SignalCode = 'SIG_BROWSER_MASQUERADE'; AffinityScore = 18; Justification = 'Camuflaje de binarios en carpetas de navegador dentro del perfil de usuario de Windows.' },
    [PSCustomObject]@{ CategoryId = 57; CategoryName = 'Windows Malware'; SignalCode = 'SIG_UNSIGNED_DLL'; AffinityScore = 15; Justification = 'Carga de librerias de enlace dinamico (DLL) sin firma digital en Windows.' },
    [PSCustomObject]@{ CategoryId = 57; CategoryName = 'Windows Malware'; SignalCode = 'SIG_DEOBFUSCATED_CMD'; AffinityScore = 15; Justification = 'Scripts por lotes cmd.exe propios del interprete de comandos de Windows.' },
    [PSCustomObject]@{ CategoryId = 57; CategoryName = 'Windows Malware'; SignalCode = 'SIG_DEFENDER_TAMPERING'; AffinityScore = 15; Justification = 'Desactivacion selectiva de componentes del antivirus nativo Microsoft Defender.' },
    [PSCustomObject]@{ CategoryId = 57; CategoryName = 'Windows Malware'; SignalCode = 'SIG_PERSISTENCE'; AffinityScore = 10; Justification = 'Mecanismos de persistencia en tareas programadas y registro de Windows.' },

    # Cat 3: Troyano
    [PSCustomObject]@{ CategoryId = 3; CategoryName = 'Troyano'; SignalCode = 'SIG_BROWSER_MASQUERADE'; AffinityScore = 28; Justification = 'Suplantacion de un navegador legitimo para encubrir una carga hostil.' },
    [PSCustomObject]@{ CategoryId = 3; CategoryName = 'Troyano'; SignalCode = 'SIG_UNSIGNED_DLL'; AffinityScore = 18; Justification = 'Inyeccion o secuestro de DLL secundaria para ejecucion oculta.' },
    [PSCustomObject]@{ CategoryId = 3; CategoryName = 'Troyano'; SignalCode = 'SIG_DEFENDER_TAMPERING'; AffinityScore = 16; Justification = 'Evasion activa de antivirus mediante exclusiones para mantener acceso.' },
    [PSCustomObject]@{ CategoryId = 3; CategoryName = 'Troyano'; SignalCode = 'SIG_DEOBFUSCATED_CMD'; AffinityScore = 12; Justification = 'Lanzador por lotes ofuscado utilizado para inicializar el vector.' },
    [PSCustomObject]@{ CategoryId = 3; CategoryName = 'Troyano'; SignalCode = 'SIG_PERSISTENCE'; AffinityScore = 10; Justification = 'Persistencia para asegurar retencion tras reinicio del equipo.' },
    [PSCustomObject]@{ CategoryId = 3; CategoryName = 'Troyano'; SignalCode = 'SIG_DOWNLOAD_STAGED_DLLS'; AffinityScore = 15; Justification = 'DLLs sin firma depositadas en descargas o temporales para ejecucion secundaria.' },

    # Cat 51: Userland Malware
    [PSCustomObject]@{ CategoryId = 51; CategoryName = 'Userland Malware'; SignalCode = 'SIG_USERLAND_EXECUTION'; AffinityScore = 16; Justification = 'Ejecucion y artefactos residen exclusivamente en espacio de usuario no privilegiado.' },
    [PSCustomObject]@{ CategoryId = 51; CategoryName = 'Userland Malware'; SignalCode = 'SIG_BROWSER_MASQUERADE'; AffinityScore = 20; Justification = 'Alojamiento en AppData\Roaming sin requerir elevacion de privilegios.' },
    [PSCustomObject]@{ CategoryId = 51; CategoryName = 'Userland Malware'; SignalCode = 'SIG_UNSIGNED_DLL'; AffinityScore = 18; Justification = 'DLLs auxiliares cargadas en el contexto de proceso del usuario interactivo.' },
    [PSCustomObject]@{ CategoryId = 51; CategoryName = 'Userland Malware'; SignalCode = 'SIG_DEOBFUSCATED_CMD'; AffinityScore = 14; Justification = 'Scripts por lotes ejecutados en el contexto de shell del usuario local.' },
    [PSCustomObject]@{ CategoryId = 51; CategoryName = 'Userland Malware'; SignalCode = 'SIG_PERSISTENCE'; AffinityScore = 12; Justification = 'Claves Run bajo HKCU o tareas programadas de contexto de usuario.' },

    # Cat 18: Loader
    [PSCustomObject]@{ CategoryId = 18; CategoryName = 'Loader'; SignalCode = 'SIG_UNSIGNED_DLL'; AffinityScore = 28; Justification = 'Libreria DLL auxiliar encargada de mapear el payload en memoria.' },
    [PSCustomObject]@{ CategoryId = 18; CategoryName = 'Loader'; SignalCode = 'SIG_DEOBFUSCATED_CMD'; AffinityScore = 20; Justification = 'Fase de script utilizada como estafeta intermedia de preparacion.' },
    [PSCustomObject]@{ CategoryId = 18; CategoryName = 'Loader'; SignalCode = 'SIG_BROWSER_MASQUERADE'; AffinityScore = 16; Justification = 'Camuflaje de binarios de carga en carpetas de aplicaciones existentes.' },
    [PSCustomObject]@{ CategoryId = 18; CategoryName = 'Loader'; SignalCode = 'SIG_DEFENDER_TAMPERING'; AffinityScore = 14; Justification = 'Exclusiones previas para permitir la ejecucion sin bloqueo del cargador.' },
    [PSCustomObject]@{ CategoryId = 18; CategoryName = 'Loader'; SignalCode = 'SIG_DOWNLOAD_STAGED_DLLS'; AffinityScore = 15; Justification = 'Librerias depositadas en descargas o temporales preparadas para carga.' },

    # Cat 40: Obfuscated Malware
    [PSCustomObject]@{ CategoryId = 40; CategoryName = 'Obfuscated Malware'; SignalCode = 'SIG_DEOBFUSCATED_CMD'; AffinityScore = 38; Justification = 'Ofuscacion sintactica compleja en script neutralizada por analizador estatico.' },
    [PSCustomObject]@{ CategoryId = 40; CategoryName = 'Obfuscated Malware'; SignalCode = 'SIG_BROWSER_MASQUERADE'; AffinityScore = 20; Justification = 'Camuflaje de nombres de archivo para despistar la inspeccion del analista.' },
    [PSCustomObject]@{ CategoryId = 40; CategoryName = 'Obfuscated Malware'; SignalCode = 'SIG_HIGH_ENTROPY_PACKING'; AffinityScore = 20; Justification = 'Elevada entropia indicativa de cifrado u ofuscacion del codigo binario.' },

    # Cat 39: Packed Malware
    [PSCustomObject]@{ CategoryId = 39; CategoryName = 'Packed Malware'; SignalCode = 'SIG_HIGH_ENTROPY_PACKING'; AffinityScore = 50; Justification = 'Entropia Shannon superior a 7.20 en secciones ejecutables del binario PE.' },
    [PSCustomObject]@{ CategoryId = 39; CategoryName = 'Packed Malware'; SignalCode = 'SIG_BROWSER_MASQUERADE'; AffinityScore = 20; Justification = 'Estructura empaquetada alojada en rutas encubiertas de usuario.' },

    # Cat 17: Dropper
    [PSCustomObject]@{ CategoryId = 17; CategoryName = 'Dropper'; SignalCode = 'SIG_DEOBFUSCATED_CMD'; AffinityScore = 26; Justification = 'Script que extrae o deposita binarios en rutas de almacenamiento temporal.' },
    [PSCustomObject]@{ CategoryId = 17; CategoryName = 'Dropper'; SignalCode = 'SIG_UNSIGNED_DLL'; AffinityScore = 22; Justification = 'DLLs secundarias extraidas y depositadas en disco listas para carga.' },
    [PSCustomObject]@{ CategoryId = 17; CategoryName = 'Dropper'; SignalCode = 'SIG_BROWSER_MASQUERADE'; AffinityScore = 20; Justification = 'Despliegue de ejecutables suplantados en carpetas de navegador.' },
    [PSCustomObject]@{ CategoryId = 17; CategoryName = 'Dropper'; SignalCode = 'SIG_DOWNLOAD_STAGED_DLLS'; AffinityScore = 20; Justification = 'Extraccion y despliegue de componentes en descargas o temporales.' },

    # Cat 50: Kernel Malware
    [PSCustomObject]@{ CategoryId = 50; CategoryName = 'Kernel Malware'; SignalCode = 'SIG_SUSPICIOUS_DRIVER'; AffinityScore = 50; Justification = 'Controlador en modo kernel sin firma valida o con nombre sospechoso.' },
    [PSCustomObject]@{ CategoryId = 50; CategoryName = 'Kernel Malware'; SignalCode = 'SIG_DEFENDER_TAMPERING'; AffinityScore = 15; Justification = 'Manipulacion de seguridad para evitar comprobacion de controladores.' },

    # Cat 16: Downloader
    [PSCustomObject]@{ CategoryId = 16; CategoryName = 'Downloader'; SignalCode = 'SIG_DEOBFUSCATED_CMD'; AffinityScore = 24; Justification = 'Script con instrucciones de descarga o invocacion de recursos.' },
    [PSCustomObject]@{ CategoryId = 16; CategoryName = 'Downloader'; SignalCode = 'SIG_SUSPICIOUS_NETWORK_C2'; AffinityScore = 24; Justification = 'Conexiones salientes a servidores externos para obtencion de fases.' },
    [PSCustomObject]@{ CategoryId = 16; CategoryName = 'Downloader'; SignalCode = 'SIG_UNSIGNED_DLL'; AffinityScore = 15; Justification = 'Librerias descargadas o depositadas pendientes de ejecucion.' },

    # Cat 8: Backdoor
    [PSCustomObject]@{ CategoryId = 8; CategoryName = 'Backdoor'; SignalCode = 'SIG_SUSPICIOUS_NETWORK_C2'; AffinityScore = 30; Justification = 'Socket TCP en escucha o conexion saliente persistente hacia infraestructura remota.' },
    [PSCustomObject]@{ CategoryId = 8; CategoryName = 'Backdoor'; SignalCode = 'SIG_PERSISTENCE'; AffinityScore = 18; Justification = 'Persistencia para mantener el canal de administracion remota activo tras reinicio.' },
    [PSCustomObject]@{ CategoryId = 8; CategoryName = 'Backdoor'; SignalCode = 'SIG_BROWSER_MASQUERADE'; AffinityScore = 14; Justification = 'Ocultacion del agente de canal encubierto tras nombres de navegadores.' },

    # Cat 7: Rootkit
    [PSCustomObject]@{ CategoryId = 7; CategoryName = 'Rootkit'; SignalCode = 'SIG_SUSPICIOUS_DRIVER'; AffinityScore = 30; Justification = 'Driver de filtro de sistema de archivos o dispositivo de bajo nivel no firmado.' },
    [PSCustomObject]@{ CategoryId = 7; CategoryName = 'Rootkit'; SignalCode = 'SIG_DEFENDER_TAMPERING'; AffinityScore = 15; Justification = 'Neutralizacion de telemetria de seguridad para ocultar presencia.' },
    [PSCustomObject]@{ CategoryId = 7; CategoryName = 'Rootkit'; SignalCode = 'SIG_TIMESTOMPING'; AffinityScore = 15; Justification = 'Alteracion de marcas temporales para camuflarse entre drivers del sistema.' },

    # Cat 30: RAT
    [PSCustomObject]@{ CategoryId = 30; CategoryName = 'RAT'; SignalCode = 'SIG_SUSPICIOUS_NETWORK_C2'; AffinityScore = 26; Justification = 'Canal de telemetria y control bidireccional sobre puerto de mando.' },
    [PSCustomObject]@{ CategoryId = 30; CategoryName = 'RAT'; SignalCode = 'SIG_PERSISTENCE'; AffinityScore = 18; Justification = 'Mecanismos de autorun para restaurar la sesion de control interactivo.' },
    [PSCustomObject]@{ CategoryId = 30; CategoryName = 'RAT'; SignalCode = 'SIG_DEFENDER_TAMPERING'; AffinityScore = 14; Justification = 'Desactivacion de protecciones en tiempo real para evitar deteccion interactiva.' },

    # Cat 41: Encrypted Malware
    [PSCustomObject]@{ CategoryId = 41; CategoryName = 'Encrypted Malware'; SignalCode = 'SIG_HIGH_ENTROPY_PACKING'; AffinityScore = 30; Justification = 'Entropia muy proxima a 8.0 indicativa de cifrado de secciones PE.' },
    [PSCustomObject]@{ CategoryId = 41; CategoryName = 'Encrypted Malware'; SignalCode = 'SIG_DEOBFUSCATED_CMD'; AffinityScore = 25; Justification = 'Capa intermedia encargada de invocar rutinas de descifrado.' },

    # Cat 63: Network Malware
    [PSCustomObject]@{ CategoryId = 63; CategoryName = 'Network Malware'; SignalCode = 'SIG_SUSPICIOUS_NETWORK_C2'; AffinityScore = 35; Justification = 'Actividad de conexion en puertos de mando y control (C2) no asociados a servicios web estandar.' },
    [PSCustomObject]@{ CategoryId = 63; CategoryName = 'Network Malware'; SignalCode = 'SIG_SUSPICIOUS_SERVICE'; AffinityScore = 20; Justification = 'Servicio de red con nombre o binario manipulado para exposicion de puertos.' },

    # Cat 62: USB Malware
    [PSCustomObject]@{ CategoryId = 62; CategoryName = 'USB Malware'; SignalCode = 'SIG_USB_TRACES'; AffinityScore = 30; Justification = 'Correlacion confirmada de dispositivos USBSTOR con ejecucion o artefactos en unidad extraible.' },
    [PSCustomObject]@{ CategoryId = 62; CategoryName = 'USB Malware'; SignalCode = 'SIG_UNSIGNED_DLL'; AffinityScore = 14; Justification = 'Carga de ejecutables y librerias asociadas a vectores de pendrive.' },
    [PSCustomObject]@{ CategoryId = 62; CategoryName = 'USB Malware'; SignalCode = 'SIG_DEOBFUSCATED_CMD'; AffinityScore = 10; Justification = 'Scripts autorun o de lote comumente desplegados en almacenamiento USB.' },

    # Cat 14: Bot
    [PSCustomObject]@{ CategoryId = 14; CategoryName = 'Bot'; SignalCode = 'SIG_SUSPICIOUS_NETWORK_C2'; AffinityScore = 30; Justification = 'Conexion remota recurrente a nodo de mando o beaconing periodico.' },
    [PSCustomObject]@{ CategoryId = 14; CategoryName = 'Bot'; SignalCode = 'SIG_PERSISTENCE'; AffinityScore = 20; Justification = 'Persistencia en tareas programadas para ejecucion ciclica desatendida.' },

    # Cat 15: Botnet Malware
    [PSCustomObject]@{ CategoryId = 15; CategoryName = 'Botnet Malware'; SignalCode = 'SIG_SUSPICIOUS_NETWORK_C2'; AffinityScore = 30; Justification = 'Comunicacion de red coordinada hacia nodos de control.' },
    [PSCustomObject]@{ CategoryId = 15; CategoryName = 'Botnet Malware'; SignalCode = 'SIG_PERSISTENCE'; AffinityScore = 20; Justification = 'Mantenimiento del agente de botnet entre reinicios del host.' },

    # Cat 11: Infostealer
    [PSCustomObject]@{ CategoryId = 11; CategoryName = 'Infostealer'; SignalCode = 'SIG_BROWSER_MASQUERADE'; AffinityScore = 20; Justification = 'Proximidad y camuflaje con el navegador objetivo de extraccion de datos.' },
    [PSCustomObject]@{ CategoryId = 11; CategoryName = 'Infostealer'; SignalCode = 'SIG_UNSIGNED_DLL'; AffinityScore = 14; Justification = 'DLL inyectada para intercepcion de credenciales o cookies.' },
    [PSCustomObject]@{ CategoryId = 11; CategoryName = 'Infostealer'; SignalCode = 'SIG_SUSPICIOUS_NETWORK_C2'; AffinityScore = 14; Justification = 'Canal de exfiltracion para envio de datos recolectados.' },

    # Cat 12: Credential Stealer
    [PSCustomObject]@{ CategoryId = 12; CategoryName = 'Credential Stealer'; SignalCode = 'SIG_BROWSER_MASQUERADE'; AffinityScore = 20; Justification = 'Acceso o suplantacion en carpetas de perfiles de usuario y navegadores.' },
    [PSCustomObject]@{ CategoryId = 12; CategoryName = 'Credential Stealer'; SignalCode = 'SIG_PERSISTENCE'; AffinityScore = 14; Justification = 'Persistencia para captura continua de credenciales de sesion.' },
    [PSCustomObject]@{ CategoryId = 12; CategoryName = 'Credential Stealer'; SignalCode = 'SIG_DEOBFUSCATED_CMD'; AffinityScore = 12; Justification = 'Lanzador de volcadores de memoria o comandos de extraccion de contrasenas.' },

    # Cat 5: Spyware
    [PSCustomObject]@{ CategoryId = 5; CategoryName = 'Spyware'; SignalCode = 'SIG_PERSISTENCE'; AffinityScore = 15; Justification = 'Monitoreo continuo facilitado mediante tareas de persistencia.' },
    [PSCustomObject]@{ CategoryId = 5; CategoryName = 'Spyware'; SignalCode = 'SIG_UNSIGNED_DLL'; AffinityScore = 15; Justification = 'Componentes de interceptacion de eventos de usuario no firmados.' },
    [PSCustomObject]@{ CategoryId = 5; CategoryName = 'Spyware'; SignalCode = 'SIG_SUSPICIOUS_NETWORK_C2'; AffinityScore = 15; Justification = 'Transmision periodica de registros de actividad del usuario.' },

    # Cat 48: Armored Malware
    [PSCustomObject]@{ CategoryId = 48; CategoryName = 'Armored Malware'; SignalCode = 'SIG_DEFENDER_TAMPERING'; AffinityScore = 22; Justification = 'Tecnicas de blindaje contra antivirus y analisis dinamico.' },
    [PSCustomObject]@{ CategoryId = 48; CategoryName = 'Armored Malware'; SignalCode = 'SIG_DEOBFUSCATED_CMD'; AffinityScore = 20; Justification = 'Capas multiples de evasion y ofuscacion para dificultar ingenieria inversa.' },

    # Cat 49: Stealth Malware
    [PSCustomObject]@{ CategoryId = 49; CategoryName = 'Stealth Malware'; SignalCode = 'SIG_DEFENDER_TAMPERING'; AffinityScore = 35; Justification = 'Invisibilidad defensiva lograda suprimiendo alertas del motor AV.' },
    [PSCustomObject]@{ CategoryId = 49; CategoryName = 'Stealth Malware'; SignalCode = 'SIG_BROWSER_MASQUERADE'; AffinityScore = 20; Justification = 'Mimetismo con nombres de aplicaciones confiables en segundo plano.' },
    [PSCustomObject]@{ CategoryId = 49; CategoryName = 'Stealth Malware'; SignalCode = 'SIG_TIMESTOMPING'; AffinityScore = 15; Justification = 'Modificacion de marcas temporales para camuflarse en el timeline de auditoria.' },

    # Cat 46: Companion Virus
    [PSCustomObject]@{ CategoryId = 46; CategoryName = 'Companion Virus'; SignalCode = 'SIG_UNSIGNED_DLL'; AffinityScore = 22; Justification = 'Uso de binario o libreria acompanante ejecutada preferentemente por el SO.' },
    [PSCustomObject]@{ CategoryId = 46; CategoryName = 'Companion Virus'; SignalCode = 'SIG_BROWSER_MASQUERADE'; AffinityScore = 18; Justification = 'Aprovechamiento de la resolucion de rutas junto al binario legitimo.' },

    # Cat 9: Keylogger
    [PSCustomObject]@{ CategoryId = 9; CategoryName = 'Keylogger'; SignalCode = 'SIG_PERSISTENCE'; AffinityScore = 18; Justification = 'Persistencia necesaria para registro sostenido de pulsaciones.' },
    [PSCustomObject]@{ CategoryId = 9; CategoryName = 'Keylogger'; SignalCode = 'SIG_BROWSER_MASQUERADE'; AffinityScore = 17; Justification = 'Ubicacion cercana al navegador para capturar entradas de texto web.' },

    # Cat 10: Screenlogger
    [PSCustomObject]@{ CategoryId = 10; CategoryName = 'Screenlogger'; SignalCode = 'SIG_PERSISTENCE'; AffinityScore = 18; Justification = 'Persistencia para captura continua de pantalla del usuario.' },
    [PSCustomObject]@{ CategoryId = 10; CategoryName = 'Screenlogger'; SignalCode = 'SIG_BROWSER_MASQUERADE'; AffinityScore = 14; Justification = 'Camuflaje en perfiles de usuario donde interactua la victima.' },

    # Cat 26: Browser Hijacker
    [PSCustomObject]@{ CategoryId = 26; CategoryName = 'Browser Hijacker'; SignalCode = 'SIG_BROWSER_MASQUERADE'; AffinityScore = 18; Justification = 'Manipulacion de rutas o componentes vinculados al navegador.' },
    [PSCustomObject]@{ CategoryId = 26; CategoryName = 'Browser Hijacker'; SignalCode = 'SIG_PERSISTENCE'; AffinityScore = 12; Justification = 'Modificacion persistente de configuraciones de navegacion.' },

    # Cat 2: Gusano
    [PSCustomObject]@{ CategoryId = 2; CategoryName = 'Gusano'; SignalCode = 'SIG_USB_TRACES'; AffinityScore = 15; Justification = 'Correlacion de almacenamiento USB con ejecucion o propagacion en unidad extraible.' },
    [PSCustomObject]@{ CategoryId = 2; CategoryName = 'Gusano'; SignalCode = 'SIG_SUSPICIOUS_NETWORK_C2'; AffinityScore = 15; Justification = 'Capacidad de contacto de red o sondeo de hosts adyacentes.' },

    # Cat 19: Fileless Malware
    [PSCustomObject]@{ CategoryId = 19; CategoryName = 'Fileless Malware'; SignalCode = 'SIG_DEOBFUSCATED_CMD'; AffinityScore = 18; Justification = 'Ejecucion guiada por scripts de linea de comandos sin binarios residentes directos.' },
    [PSCustomObject]@{ CategoryId = 19; CategoryName = 'Fileless Malware'; SignalCode = 'SIG_PERSISTENCE'; AffinityScore = 16; Justification = 'Persistencia apoyada en tareas programadas invocando shells nativas de Windows.' },

    # Senales de comportamiento de scripts y lineas de comandos
    [PSCustomObject]@{ CategoryId = 8; CategoryName = 'Backdoor'; SignalCode = 'SIG_REMOTE_ACCESS_TOKEN'; AffinityScore = 40; Justification = 'Acceso remoto mediante token de conexion fijado por un tercero.' },
    [PSCustomObject]@{ CategoryId = 30; CategoryName = 'RAT'; SignalCode = 'SIG_REMOTE_ACCESS_TOKEN'; AffinityScore = 40; Justification = 'Control remoto del equipo con una herramienta vinculada a un token ajeno.' },
    [PSCustomObject]@{ CategoryId = 14; CategoryName = 'Bot'; SignalCode = 'SIG_REMOTE_ACCESS_TOKEN'; AffinityScore = 15; Justification = 'Agente registrado en una infraestructura externa.' },
    [PSCustomObject]@{ CategoryId = 63; CategoryName = 'Network Malware'; SignalCode = 'SIG_REMOTE_ACCESS_TOKEN'; AffinityScore = 20; Justification = 'Tunel o proxy hacia infraestructura externa.' },
    [PSCustomObject]@{ CategoryId = 18; CategoryName = 'Loader'; SignalCode = 'SIG_REMOTE_ACCESS_TOKEN'; AffinityScore = 8; Justification = 'Lanzamiento encubierto de un segundo componente.' },
    [PSCustomObject]@{ CategoryId = 17; CategoryName = 'Dropper'; SignalCode = 'SIG_SELF_DELETE'; AffinityScore = 18; Justification = 'El instalador se borra tras desplegar la carga.' },
    [PSCustomObject]@{ CategoryId = 18; CategoryName = 'Loader'; SignalCode = 'SIG_SELF_DELETE'; AffinityScore = 12; Justification = 'El cargador elimina su rastro.' },
    [PSCustomObject]@{ CategoryId = 49; CategoryName = 'Stealth Malware'; SignalCode = 'SIG_SELF_DELETE'; AffinityScore = 25; Justification = 'Antiforense: eliminacion de la propia huella.' },
    [PSCustomObject]@{ CategoryId = 48; CategoryName = 'Armored Malware'; SignalCode = 'SIG_SELF_DELETE'; AffinityScore = 15; Justification = 'Dificulta obtener la muestra.' },
    [PSCustomObject]@{ CategoryId = 8; CategoryName = 'Backdoor'; SignalCode = 'SIG_HIDDEN_LAUNCH'; AffinityScore = 12; Justification = 'Proceso mantenido fuera de la vista del usuario.' },
    [PSCustomObject]@{ CategoryId = 30; CategoryName = 'RAT'; SignalCode = 'SIG_HIDDEN_LAUNCH'; AffinityScore = 12; Justification = 'Agente remoto sin ventana visible.' },
    [PSCustomObject]@{ CategoryId = 18; CategoryName = 'Loader'; SignalCode = 'SIG_HIDDEN_LAUNCH'; AffinityScore = 15; Justification = 'Carga de la siguiente fase sin ventana.' },
    [PSCustomObject]@{ CategoryId = 17; CategoryName = 'Dropper'; SignalCode = 'SIG_HIDDEN_LAUNCH'; AffinityScore = 10; Justification = 'Ejecucion silenciosa del componente desplegado.' },
    [PSCustomObject]@{ CategoryId = 49; CategoryName = 'Stealth Malware'; SignalCode = 'SIG_HIDDEN_LAUNCH'; AffinityScore = 20; Justification = 'Ocultacion de la ejecucion.' },
    [PSCustomObject]@{ CategoryId = 16; CategoryName = 'Downloader'; SignalCode = 'SIG_DOWNLOAD_CRADLE'; AffinityScore = 40; Justification = 'Descarga de una fase posterior desde la red.' },
    [PSCustomObject]@{ CategoryId = 17; CategoryName = 'Dropper'; SignalCode = 'SIG_DOWNLOAD_CRADLE'; AffinityScore = 15; Justification = 'Obtencion del componente a desplegar.' },
    [PSCustomObject]@{ CategoryId = 18; CategoryName = 'Loader'; SignalCode = 'SIG_DOWNLOAD_CRADLE'; AffinityScore = 20; Justification = 'Descarga y carga de codigo.' },
    [PSCustomObject]@{ CategoryId = 3; CategoryName = 'Troyano'; SignalCode = 'SIG_DOWNLOAD_CRADLE'; AffinityScore = 12; Justification = 'Descarga encubierta de codigo.' },
    [PSCustomObject]@{ CategoryId = 19; CategoryName = 'Fileless Malware'; SignalCode = 'SIG_DOWNLOAD_CRADLE'; AffinityScore = 15; Justification = 'Codigo obtenido de la red y ejecutado sin archivo.' },
    [PSCustomObject]@{ CategoryId = 8; CategoryName = 'Backdoor'; SignalCode = 'SIG_SCRIPT_PERSISTENCE'; AffinityScore = 12; Justification = 'El acceso se restablece tras reiniciar.' },
    [PSCustomObject]@{ CategoryId = 30; CategoryName = 'RAT'; SignalCode = 'SIG_SCRIPT_PERSISTENCE'; AffinityScore = 12; Justification = 'El agente se relanza tras reiniciar.' },
    [PSCustomObject]@{ CategoryId = 3; CategoryName = 'Troyano'; SignalCode = 'SIG_SCRIPT_PERSISTENCE'; AffinityScore = 12; Justification = 'Permanencia creada por un script.' },
    [PSCustomObject]@{ CategoryId = 14; CategoryName = 'Bot'; SignalCode = 'SIG_SCRIPT_PERSISTENCE'; AffinityScore = 12; Justification = 'Ejecucion periodica desatendida.' },
    [PSCustomObject]@{ CategoryId = 19; CategoryName = 'Fileless Malware'; SignalCode = 'SIG_LOLBIN_ABUSE'; AffinityScore = 22; Justification = 'Codigo ejecutado a traves de binarios de Windows.' },
    [PSCustomObject]@{ CategoryId = 18; CategoryName = 'Loader'; SignalCode = 'SIG_LOLBIN_ABUSE'; AffinityScore = 15; Justification = 'Carga indirecta mediante binarios firmados.' },
    [PSCustomObject]@{ CategoryId = 49; CategoryName = 'Stealth Malware'; SignalCode = 'SIG_LOLBIN_ABUSE'; AffinityScore = 15; Justification = 'Se ampara en binarios de confianza.' },
    [PSCustomObject]@{ CategoryId = 4; CategoryName = 'Ransomware'; SignalCode = 'SIG_BACKUP_DESTRUCTION'; AffinityScore = 50; Justification = 'Eliminar las copias sombra impide recuperar archivos cifrados.' },
    [PSCustomObject]@{ CategoryId = 22; CategoryName = 'Wiper'; SignalCode = 'SIG_BACKUP_DESTRUCTION'; AffinityScore = 30; Justification = 'Impide restaurar el sistema.' },
    [PSCustomObject]@{ CategoryId = 22; CategoryName = 'Wiper'; SignalCode = 'SIG_DISK_WIPE'; AffinityScore = 45; Justification = 'Destruccion de datos.' },
    [PSCustomObject]@{ CategoryId = 4; CategoryName = 'Ransomware'; SignalCode = 'SIG_DISK_WIPE'; AffinityScore = 12; Justification = 'Destruccion de datos originales.' },
    [PSCustomObject]@{ CategoryId = 12; CategoryName = 'Credential Stealer'; SignalCode = 'SIG_CREDENTIAL_ACCESS'; AffinityScore = 45; Justification = 'Extraccion de credenciales.' },
    [PSCustomObject]@{ CategoryId = 11; CategoryName = 'Infostealer'; SignalCode = 'SIG_CREDENTIAL_ACCESS'; AffinityScore = 35; Justification = 'Robo de datos almacenados.' },
    [PSCustomObject]@{ CategoryId = 27; CategoryName = 'Cookie Stealer'; SignalCode = 'SIG_CREDENTIAL_ACCESS'; AffinityScore = 18; Justification = 'Acceso a almacenes del navegador.' },
    [PSCustomObject]@{ CategoryId = 13; CategoryName = 'Banking Trojan'; SignalCode = 'SIG_CREDENTIAL_ACCESS'; AffinityScore = 12; Justification = 'Robo de credenciales de servicios.' },
    [PSCustomObject]@{ CategoryId = 20; CategoryName = 'Cryptominer / Cryptojacker'; SignalCode = 'SIG_CRYPTOMINER'; AffinityScore = 60; Justification = 'Parametros o protocolo de mineria.' },
    [PSCustomObject]@{ CategoryId = 9; CategoryName = 'Keylogger'; SignalCode = 'SIG_INPUT_CAPTURE'; AffinityScore = 50; Justification = 'Interceptacion de teclado.' },
    [PSCustomObject]@{ CategoryId = 5; CategoryName = 'Spyware'; SignalCode = 'SIG_INPUT_CAPTURE'; AffinityScore = 25; Justification = 'Vigilancia del usuario.' },
    [PSCustomObject]@{ CategoryId = 10; CategoryName = 'Screenlogger'; SignalCode = 'SIG_SCREEN_CAPTURE'; AffinityScore = 45; Justification = 'Captura de pantalla.' },
    [PSCustomObject]@{ CategoryId = 5; CategoryName = 'Spyware'; SignalCode = 'SIG_SCREEN_CAPTURE'; AffinityScore = 20; Justification = 'Vigilancia del usuario.' },
    [PSCustomObject]@{ CategoryId = 29; CategoryName = 'Clipboard Hijacker'; SignalCode = 'SIG_CLIPBOARD'; AffinityScore = 45; Justification = 'Lectura o sustitucion del portapapeles.' },
    [PSCustomObject]@{ CategoryId = 19; CategoryName = 'Fileless Malware'; SignalCode = 'SIG_MEMORY_INJECTION'; AffinityScore = 40; Justification = 'Codigo cargado directamente en memoria.' },
    [PSCustomObject]@{ CategoryId = 18; CategoryName = 'Loader'; SignalCode = 'SIG_MEMORY_INJECTION'; AffinityScore = 30; Justification = 'Inyeccion de la carga.' },
    [PSCustomObject]@{ CategoryId = 48; CategoryName = 'Armored Malware'; SignalCode = 'SIG_AMSI_BYPASS'; AffinityScore = 30; Justification = 'Neutraliza el analisis de scripts.' },
    [PSCustomObject]@{ CategoryId = 19; CategoryName = 'Fileless Malware'; SignalCode = 'SIG_AMSI_BYPASS'; AffinityScore = 20; Justification = 'Prepara la ejecucion de codigo en memoria.' },
    [PSCustomObject]@{ CategoryId = 49; CategoryName = 'Stealth Malware'; SignalCode = 'SIG_SCRIPT_AV_TAMPERING'; AffinityScore = 30; Justification = 'Reduce la visibilidad del antivirus.' },
    [PSCustomObject]@{ CategoryId = 3; CategoryName = 'Troyano'; SignalCode = 'SIG_SCRIPT_AV_TAMPERING'; AffinityScore = 15; Justification = 'Prepara el equipo desactivando defensas.' },
    [PSCustomObject]@{ CategoryId = 48; CategoryName = 'Armored Malware'; SignalCode = 'SIG_SCRIPT_AV_TAMPERING'; AffinityScore = 20; Justification = 'Sabotaje de la defensa.' },
    [PSCustomObject]@{ CategoryId = 11; CategoryName = 'Infostealer'; SignalCode = 'SIG_EXFILTRATION'; AffinityScore = 35; Justification = 'Salida de datos hacia un tercero.' },
    [PSCustomObject]@{ CategoryId = 5; CategoryName = 'Spyware'; SignalCode = 'SIG_EXFILTRATION'; AffinityScore = 18; Justification = 'Envio de la informacion recogida.' },
    [PSCustomObject]@{ CategoryId = 40; CategoryName = 'Obfuscated Malware'; SignalCode = 'SIG_UNRESOLVED_OBFUSCATION'; AffinityScore = 25; Justification = 'Codigo que resiste el analisis estatico.' },
    [PSCustomObject]@{ CategoryId = 48; CategoryName = 'Armored Malware'; SignalCode = 'SIG_UNRESOLVED_OBFUSCATION'; AffinityScore = 20; Justification = 'Proteccion contra el analisis.' },
    [PSCustomObject]@{ CategoryId = 41; CategoryName = 'Encrypted Malware'; SignalCode = 'SIG_UNRESOLVED_OBFUSCATION'; AffinityScore = 15; Justification = 'Carga cifrada sin clave visible.' },
    [PSCustomObject]@{ CategoryId = 17; CategoryName = 'Dropper'; SignalCode = 'SIG_EMBEDDED_PE'; AffinityScore = 40; Justification = 'El script transporta un ejecutable.' },
    [PSCustomObject]@{ CategoryId = 18; CategoryName = 'Loader'; SignalCode = 'SIG_EMBEDDED_PE'; AffinityScore = 25; Justification = 'El script prepara la carga de un ejecutable.' },
    [PSCustomObject]@{ CategoryId = 48; CategoryName = 'Armored Malware'; SignalCode = 'SIG_INFLATED_BINARY'; AffinityScore = 25; Justification = 'Tamano inflado para eludir sandboxes.' },
    [PSCustomObject]@{ CategoryId = 3; CategoryName = 'Troyano'; SignalCode = 'SIG_INFLATED_BINARY'; AffinityScore = 12; Justification = 'Binario sin firma manipulado para pasar desapercibido.' },

    # Antievasion, rootkits, autoborrado y bombas logicas (modulos 'evasion' y 'rootkit')
    [PSCustomObject]@{ CategoryId = 7; CategoryName = 'Rootkit'; SignalCode = 'SIG_ROOTKIT_HIDING'; AffinityScore = 50; Justification = 'Procesos, controladores, tareas, archivos o valores que una vista del sistema muestra y otra oculta.' },
    [PSCustomObject]@{ CategoryId = 7; CategoryName = 'Rootkit'; SignalCode = 'SIG_SCAN_EVASION'; AffinityScore = 12; Justification = 'Tecnicas para que el escaner no vea los archivos.' },
    [PSCustomObject]@{ CategoryId = 7; CategoryName = 'Rootkit'; SignalCode = 'SIG_ANTI_FORENSICS'; AffinityScore = 10; Justification = 'Borrado de rastros que delatarian la ocultacion.' },
    [PSCustomObject]@{ CategoryId = 50; CategoryName = 'Kernel Malware'; SignalCode = 'SIG_ROOTKIT_HIDING'; AffinityScore = 30; Justification = 'Ocultacion propia de codigo con acceso al nucleo.' },
    [PSCustomObject]@{ CategoryId = 49; CategoryName = 'Stealth Malware'; SignalCode = 'SIG_ROOTKIT_HIDING'; AffinityScore = 25; Justification = 'Ocultacion activa ante las herramientas del sistema.' },
    [PSCustomObject]@{ CategoryId = 49; CategoryName = 'Stealth Malware'; SignalCode = 'SIG_SCAN_EVASION'; AffinityScore = 30; Justification = 'Nombres, flujos y carpetas preparados para que el escaner no los vea.' },
    [PSCustomObject]@{ CategoryId = 49; CategoryName = 'Stealth Malware'; SignalCode = 'SIG_ANTI_FORENSICS'; AffinityScore = 20; Justification = 'Eliminacion de registros y del diario del sistema de archivos.' },
    [PSCustomObject]@{ CategoryId = 49; CategoryName = 'Stealth Malware'; SignalCode = 'SIG_SELF_DELETE_TRACES'; AffinityScore = 20; Justification = 'Programas ejecutados que ya no estan en disco.' },
    [PSCustomObject]@{ CategoryId = 49; CategoryName = 'Stealth Malware'; SignalCode = 'SIG_SCRIPT_ADS_HIDING'; AffinityScore = 20; Justification = 'Datos escondidos en flujos alternativos.' },
    [PSCustomObject]@{ CategoryId = 48; CategoryName = 'Armored Malware'; SignalCode = 'SIG_ANTI_ANALYSIS'; AffinityScore = 35; Justification = 'Bloquea herramientas de analisis o de seguridad.' },
    [PSCustomObject]@{ CategoryId = 48; CategoryName = 'Armored Malware'; SignalCode = 'SIG_SCRIPT_ANTI_ANALYSIS'; AffinityScore = 30; Justification = 'Detecta depuradores, maquinas virtuales o herramientas de analisis.' },
    [PSCustomObject]@{ CategoryId = 48; CategoryName = 'Armored Malware'; SignalCode = 'SIG_SCAN_EVASION'; AffinityScore = 20; Justification = 'Preparado para pasar inadvertido al escaner.' },
    [PSCustomObject]@{ CategoryId = 48; CategoryName = 'Armored Malware'; SignalCode = 'SIG_SCRIPT_ANTI_FORENSICS'; AffinityScore = 20; Justification = 'Destruye rastros para impedir el analisis.' },
    [PSCustomObject]@{ CategoryId = 21; CategoryName = 'Logic Bomb'; SignalCode = 'SIG_LOGIC_BOMB'; AffinityScore = 60; Justification = 'Carga programada para dispararse en una fecha, hora o evento concretos.' },
    [PSCustomObject]@{ CategoryId = 21; CategoryName = 'Logic Bomb'; SignalCode = 'SIG_SCRIPT_LOGIC_BOMB'; AffinityScore = 45; Justification = 'Script con una condicion de fecha u hora que libera la carga.' },
    [PSCustomObject]@{ CategoryId = 21; CategoryName = 'Logic Bomb'; SignalCode = 'SIG_SELF_DELETE_TRACES'; AffinityScore = 10; Justification = 'La carga elimina su rastro tras dispararse.' },
    [PSCustomObject]@{ CategoryId = 22; CategoryName = 'Wiper'; SignalCode = 'SIG_LOGIC_BOMB'; AffinityScore = 15; Justification = 'Destruccion diferida programada.' },
    [PSCustomObject]@{ CategoryId = 19; CategoryName = 'Fileless Malware'; SignalCode = 'SIG_LOGIC_BOMB'; AffinityScore = 10; Justification = 'Disparadores WMI o tareas que ejecutan codigo sin archivo.' },
    [PSCustomObject]@{ CategoryId = 19; CategoryName = 'Fileless Malware'; SignalCode = 'SIG_SELF_DELETE_TRACES'; AffinityScore = 15; Justification = 'Proceso en marcha cuyo archivo ya no existe.' },
    [PSCustomObject]@{ CategoryId = 17; CategoryName = 'Dropper'; SignalCode = 'SIG_SELF_DELETE_TRACES'; AffinityScore = 15; Justification = 'El instalador desaparece tras desplegar la carga.' },
    [PSCustomObject]@{ CategoryId = 18; CategoryName = 'Loader'; SignalCode = 'SIG_SELF_DELETE_TRACES'; AffinityScore = 10; Justification = 'El cargador elimina su rastro.' },
    [PSCustomObject]@{ CategoryId = 40; CategoryName = 'Obfuscated Malware'; SignalCode = 'SIG_SCAN_EVASION'; AffinityScore = 10; Justification = 'Nombres enganosos o caracteres invisibles.' },
    [PSCustomObject]@{ CategoryId = 3; CategoryName = 'Troyano'; SignalCode = 'SIG_SCAN_EVASION'; AffinityScore = 12; Justification = 'Suplantacion de nombres o extensiones para enganar al usuario.' },
    [PSCustomObject]@{ CategoryId = 22; CategoryName = 'Wiper'; SignalCode = 'SIG_SCRIPT_ANTI_FORENSICS'; AffinityScore = 12; Justification = 'Borrado de rastros junto a la destruccion de datos.' }
)



function Get-BHCategoryAffinities {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$CategoryId
    )

    $aff = @{}
    foreach ($entry in @($Script:BHAffinityMatrixDefinitions | Where-Object { $_.CategoryId -eq $CategoryId })) {
        $aff[$entry.SignalCode] = [int]$entry.AffinityScore
    }
    return $aff
}

function Invoke-BHMalwareClassification {
    [CmdletBinding()]
    param()

    Write-BHSectionHeader -Title 'OPCION [8] - CLASIFICACION DETERMINISTA DE LAS 63 CATEGORIAS DE MALWARE' -Subtitle 'Evaluacion de compatibilidad heuristica [0-100], evidencias favorables, contrarias, ausentes y confianza'

    Write-BHAuditEntry `
        -OptionSelected '8' `
        -Module 'classification' `
        -Function 'Invoke-BHMalwareClassification' `
        -ActionRequested 'Ejecutar clasificacion dinamica sobre las 63 categorias a partir de senales observadas' `
        -Status 'Started'

    try {
        # Asegurar que las investigaciones previas estan ejecutadas si estamos en modo sintetico
        if ($Script:BHSession.PSObject.Properties.Match('UseSyntheticData').Count -gt 0 -and $Script:BHSession.UseSyntheticData -and ($Script:BHSession.PSObject.Properties.Match('SystemInventory').Count -eq 0 -or $null -eq $Script:BHSession.SystemInventory)) {
            $null = Get-BHSystemInventory
            $null = Invoke-BHEntryVectorInvestigation
            $null = Get-BHProcesses
            $null = Get-BHServices
            $null = Get-BHDrivers
            $null = Get-BHPersistence
            $null = Get-BHNetworkConnections
            $null = Get-BHDnsCache
            $null = Get-BHFirewallState
            $null = Get-BHDefenderState
            $null = Get-BHRegistryFindings
            $null = Get-BHEventFindings
            $null = Invoke-BHSuspiciousFilesAnalysis
        }

        if (-not $Script:BHSession.UseSyntheticData) {
            $totalAcquiredItems = @($Script:BHSession.Processes).Count + @($Script:BHSession.Services).Count + @($Script:BHSession.Drivers).Count + @($Script:BHSession.PersistenceItems).Count + @($Script:BHSession.NetworkConnections).Count + @($Script:BHSession.AnalyzedFiles).Count + @($Script:BHSession.DefenderExclusions).Count + @($Script:BHSession.EventFindings).Count
            if ($totalAcquiredItems -eq 0) {
                $null = Write-BHError -Code 'BH-1707' -Context 'No hay datos adquiridos en la sesion actual; las 63 categorias puntuaran 0 hasta ejecutar [1]-[6] o [AUTO]'
            }
        }

        if (Get-Command -Name 'Invoke-BHEvidenceCorrelation' -ErrorAction SilentlyContinue) {
            try { $null = Invoke-BHEvidenceCorrelation }
            catch {
                $null = Write-BHError -Code 'BH-1706' -AutoResolveCode -Context 'Correlacion previa a clasificacion [8]' -ErrorObject $_ -AuditOption '8' -AuditModule 'correlation' -AuditFunction 'Invoke-BHEvidenceCorrelation' -AuditAction 'Correlacion previa a clasificacion' -AuditStatus 'Skipped' -RecordIncompleteCoverage
            }
        }

        # Extraer senales activas de la sesion
        $observedSignals = Get-BHObservedSignals
        $catalog = Get-BH63MalwareCategoriesCatalog
        $results = New-Object System.Collections.Generic.List[PSObject]
        $files = if ($null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('AnalyzedFiles').Count -gt 0) {
            @($Script:BHSession.AnalyzedFiles | Where-Object { $null -ne $_ })
        } else {
            @()
        }

        foreach ($cat in $catalog) {
            $cId      = [int]$cat.Id
            $name     = [string]$cat.Name
            $priority = [bool]$cat.Priority
            $techFam  = [string]$cat.TechnicalFamily
            $mitreId  = if ($cat.MitreTechniqueId) { [string]$cat.MitreTechniqueId } else { 'N/A' }
            $mitreNm  = [string]$cat.MitreTechniqueName
            $mitreTac = [string]$cat.MitreTactic

            $affinities = Get-BHCategoryAffinities -CategoryId $cId

            $rawScore = 0
            $favList  = New-Object System.Collections.Generic.List[string]
            $conList  = New-Object System.Collections.Generic.List[string]
            $misList  = New-Object System.Collections.Generic.List[string]
            $activeSignalsList = New-Object System.Collections.Generic.List[psobject]
            $activeCount = 0
            $hasStrong = $false

            $hasBehavioralSignal = $false
            foreach ($sigKey in $affinities.Keys) {
                if ($observedSignals.ContainsKey($sigKey) -and $sigKey -notin @('SIG_WINDOWS_TARGET', 'SIG_USERLAND_EXECUTION')) {
                    $hasBehavioralSignal = $true
                    break
                }
            }

            foreach ($sigKey in $affinities.Keys) {
                if ($observedSignals.ContainsKey($sigKey)) {
                    $sigObj = $observedSignals[$sigKey]
                    $pts = [int]$affinities[$sigKey]

                    # Las senales de contexto (SIG_WINDOWS_TARGET / SIG_USERLAND_EXECUTION) no suman por si solas
                    if ($sigKey -in @('SIG_WINDOWS_TARGET', 'SIG_USERLAND_EXECUTION')) {
                        if ($hasBehavioralSignal) {
                            $rawScore += [Math]::Min(5, $pts)
                            $favList.Add($sigObj.EvidenceText)
                            $activeSignalsList.Add($sigObj)
                            $activeCount++
                        }
                    } else {
                        $rawScore += $pts
                        $activeCount++
                        if ($sigObj.IsStrong) { $hasStrong = $true }
                        $favList.Add($sigObj.EvidenceText)
                        $activeSignalsList.Add($sigObj)
                    }
                }
                else {
                    $misList.Add(("Senal esperada no observada: {0}" -f $sigKey))
                }
            }

            $independentSignalsCount = if ($activeSignalsList.Count -gt 0) { Get-BHIndependentSignalsCount -ActiveSignals @($activeSignalsList) } else { 0 }

            # Si no hay senales que aporten a la categoria, justificar evidencias contrarias
            if ($activeCount -eq 0) {
                if ($cId -in @(55, 56, 58, 59, 60)) {
                    $conList.Add('Incompatibilidad total de plataforma: el sistema bajo analisis es Microsoft Windows x64.')
                }
                elseif ($cId -in @(4, 21, 22)) {
                    $conList.Add('Ausencia de extensiones de ransomware, notas de rescate o patrones de borrado masivo de volumenes.')
                }
                elseif ($cId -in @(32, 33, 34)) {
                    $conList.Add('No se detectan modificaciones de firmware UEFI/BIOS ni particiones ESP comprometidas.')
                }
                else {
                    $conList.Add('Cero indicadores tecnicos observados que vinculen el incidente con esta categoria.')
                }
            }

            $finalScore = [Math]::Min(100, [Math]::Max(0, $rawScore))

            # Evaluacion de telemetria incompleta o evidencias inaccesibles (cifradas)
            $encFiles = @($files | Where-Object { 
                ($_.PSObject.Properties.Match('IsEncryptedOrUnreadable').Count -gt 0 -and $_.IsEncryptedOrUnreadable -eq $true) -or 
                ($_.PSObject.Properties.Match('FullPath').Count -gt 0 -and $_.FullPath -imatch '\.enc$') 
            })

            $isTelemetryInaccessible = ($cId -in @(13, 27, 28) -and $encFiles.Count -gt 0)

            # Clasificacion de compatibilidad
            $compatLabel = if ($isTelemetryInaccessible) {
                'No evaluable'
            } elseif ($finalScore -ge 65) {
                'Alta Compatibilidad'
            } elseif ($finalScore -ge 35) {
                'Compatibilidad Media'
            } elseif ($finalScore -gt 0) {
                'Compatibilidad Baja'
            } else {
                'Incompatible / Descartable'
            }

            # Nivel de confianza pericial riguroso
            # Alta: requiere al menos 1 senal fuerte, al menos 2 senales independientes y score >= 65
            # Media: requiere al menos 1 senal activa y score >= 35
            # Baja: score < 35 o sin senales suficientes
            $confLevel = if ($isTelemetryInaccessible) {
                'Insuficiente - No evaluable'
            } elseif ($hasStrong -and $independentSignalsCount -ge 2 -and $finalScore -ge 65) {
                'Alta'
            } elseif ($activeCount -ge 1 -and $finalScore -ge 35) {
                'Media'
            } else {
                'Baja'
            }

            # Restriccion de categorias de plataforma/arquitectura: nunca deben mostrarse como Alta Compatibilidad
            if ($cId -in @(51, 57, 63)) {
                if ($compatLabel -eq 'Alta Compatibilidad') {
                    $compatLabel = 'Compatibilidad Media (Contexto de Plataforma)'
                }
                if ($confLevel -eq 'Alta') {
                    $confLevel = 'Media'
                }
            }

            if ($isTelemetryInaccessible) {
                $finalScore = 0
                $misList.Add('Trazas de navegacion descifradas (evidencia de traza actualmente cifrada en contenedor .enc sin clave de descifrado)')
            }

            $favText = if ($favList.Count -gt 0) { $favList -join ' | ' } else { 'Ninguna evidencia observada en la sesion actual.' }
            $conText = if ($conList.Count -gt 0) { $conList -join ' | ' } else { 'Ninguna evidencia contradictoria relevante identificada.' }
            $misText = if ($misList.Count -gt 0) { $misList -join ' | ' } else { 'N/A' }

            $evaluability = if ($isTelemetryInaccessible) {
                'No evaluable'
            } else {
                'Evaluable'
            }

            $resObj = [PSCustomObject]@{
                CategoryId                   = $cId
                CategoryName                 = $name
                IsPriorityHypothesis    = $priority
                TechnicalFamily              = $techFam
                MitreTechniqueId             = $mitreId
                MitreTechniqueName           = $mitreNm
                MitreTactic                  = $mitreTac
                CompatibilityScore           = $finalScore
                CompatibilityLabel           = $compatLabel
                ConfidenceLevel              = $confLevel
                ActiveSignalsCount           = $activeCount
                IndependentSignalsCount      = $independentSignalsCount
                HasStrongSignal              = $hasStrong
                Evaluability                 = $evaluability
                FavorableEvidence            = $favText
                ContraryEvidence             = $conText
                AbsentEvidence               = $misText
                StatisticalDisclaimer        = 'Puntuacion heuristica [0-100] determinista NO calibrada; la puntuacion no representa una probabilidad estadistica.'
            }

            $results.Add($resObj)
        }

        $Script:BHSession.ClassificationResults = @($results)

        # Mostrar resumen en consola ordenado por puntuacion descendente
        Write-Host "`nNOTA METODOLOGICA: Las puntuaciones [0-100] reflejan compatibilidad determinista calculada sobre senales reales observadas, NO probabilidades estadisticas." -ForegroundColor DarkGray
        Write-Host "`n--- Top Hipotesis Prioritarias del Caso ---`n" -ForegroundColor Cyan
        $results | Sort-Object -Property CompatibilityScore, CategoryId -Descending |
            Where-Object { ($_.CompatibilityScore -gt 0 -and $_.CategoryId -notin @(51, 57, 63)) -or $_.IsPriorityHypothesis -eq $true } |
            Select-Object -First 25 -Property CategoryId, CategoryName, TechnicalFamily, CompatibilityScore, CompatibilityLabel, ConfidenceLevel |
            Format-Table -AutoSize | Out-Host

        # Exportar artefactos de clasificacion
        $null = Export-BHTxtAndCsv -Data @($results) -BaseName '20_MalwareClassification63' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'classification'

        Write-BHAuditEntry `
            -OptionSelected '8' `
            -Module 'classification' `
            -Function 'Invoke-BHMalwareClassification' `
            -ActionRequested 'Clasificacion de 63 categorias completada con motor dinamico' `
            -Status 'Completed' `
            -Result ("Categorias evaluadas={0} | Senales observadas={1}" -f $results.Count, $observedSignals.Count)

        return @($results)
    }
    catch {
        $errInfo = Write-BHError `
            -Code 'BH-1707' `
            -AutoResolveCode `
            -ErrorObject $_ `
            -SilentConsole `
            -AuditOption '8' `
            -AuditModule 'classification' `
            -AuditFunction 'Invoke-BHMalwareClassification' `
            -AuditAction 'Ejecutar clasificacion de 63 categorias' `
            -AuditStatus 'Failed' `
            -RecordIncompleteCoverage

        throw ("{0} Que hacer: {1} (Ver {2})" -f $errInfo.DisplayLine, $errInfo.Action, $errInfo.DocAnchor)
    }
}
