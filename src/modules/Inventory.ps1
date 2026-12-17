#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'inventory' de BunnyHunter (DFIR Toolkit) - Adquisicion de sistema y vector de entrada.
.DESCRIPTION
    Recopila informacion del sistema operativo, compilacion, arquitectura, equipo,
    usuario actual, nivel de privilegios, fecha/hora, informacion de arranque y
    artefactos del posible vector de entrada (descargas, DLLs, scripts .cmd, desktop.ini, medios USB, recursos SMB y vecinos LAN).
    Exclusivamente de solo lectura.
#>

function Get-BHSystemInventory {
    [CmdletBinding()]
    param()

    Write-BHAuditEntry `
        -Module 'inventory' `
        -Function 'Get-BHSystemInventory' `
        -ActionRequested 'Recopilar informacion base del sistema y arranque' `
        -Status 'Started'

    try {
        if ($Script:BHSession.UseSyntheticData) {
            $syn = Get-BHSyntheticState
            if ($null -ne $syn -and $null -ne $syn.SystemInventory) {
                $invObj = [PSCustomObject]$syn.SystemInventory
                $Script:BHSession.SystemInventory = $invObj
                $null = Export-BHTxtAndCsv -Data @($invObj) -BaseName '01_SystemInventory' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'inventory'

                Write-BHAuditEntry `
                    -Module 'inventory' `
                    -Function 'Get-BHSystemInventory' `
                    -ActionRequested 'Recopilar informacion base del sistema (Modo Sintetico)' `
                    -Status 'Completed' `
                    -Result ("Host={0} | OS={1} | Build={2}" -f $invObj.ComputerName, $invObj.OsCaption, $invObj.OsBuildNumber)
                return $invObj
            }
            Invoke-BHThrowError `
                -Code 'BH-1109' `
                -Context 'Seccion SystemInventory ausente en el JSON sintetico' `
                -AuditModule 'inventory' `
                -AuditFunction 'Get-BHSystemInventory' `
                -AuditAction 'Recopilar informacion base del sistema (Modo Sintetico)'
        }

        $osInfo = try {
            Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        }
        catch {
            $null = Write-BHError `
                -Code 'BH-1401' `
                -AutoResolveCode `
                -Context 'WMI:Win32_OperatingSystem' `
                -ErrorObject $_ `
                -AuditModule 'inventory' `
                -AuditFunction 'Get-BHSystemInventory' `
                -AuditAction 'Consultar Win32_OperatingSystem' `
                -AuditStatus 'Skipped' `
                -TargetArtifact 'WMI:Win32_OperatingSystem' `
                -RecordIncompleteCoverage
            $null
        }
        $compInfo = try {
            Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        }
        catch {
            $null = Write-BHError -Code 'BH-1401' -AutoResolveCode -Context 'WMI:Win32_ComputerSystem' -ErrorObject $_ -SilentConsole -AuditModule 'inventory' -TargetArtifact 'WMI:Win32_ComputerSystem' -RecordIncompleteCoverage
            $null
        }

        $biosInfo = try {
            Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
        }
        catch {
            $null = Write-BHError -Code 'BH-1401' -AutoResolveCode -Context 'WMI:Win32_BIOS' -ErrorObject $_ -SilentConsole -AuditModule 'inventory' -TargetArtifact 'WMI:Win32_BIOS' -RecordIncompleteCoverage
            $null
        }

        $bootTimeUtc = 'Unknown'
        if ($null -ne $osInfo -and $null -ne $osInfo.LastBootUpTime) {
            try { $bootTimeUtc = ([datetime]$osInfo.LastBootUpTime).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { $bootTimeUtc = 'Unknown' }
        }

        $bootupState = if ($null -ne $compInfo -and $compInfo.PSObject.Properties.Match('BootupState').Count -gt 0 -and $compInfo.BootupState) {
            [string]$compInfo.BootupState
        } else {
            'Unknown'
        }

        # Dispositivos extraibles o USB actualmente montados (solo lectura)
        $removableDrives = @()
        try {
            $disks = Get-CimInstance -ClassName Win32_LogicalDisk -ErrorAction Stop
            foreach ($d in $disks) {
                if ($d.DriveType -in @(2, 5)) {
                    $removableDrives += ("{0} ({1}) Vol='{2}' FS={3}" -f $d.DeviceID, $d.Description, $d.VolumeName, $d.FileSystem)
                }
            }
        }
        catch {
            Write-Verbose ("Fallo no critico en enumeracion de unidades logicas: {0}" -f $_.Exception.Message)
            $null = Write-BHError -Code 'BH-1401' -AutoResolveCode -Context 'WMI:Win32_LogicalDisk' -ErrorObject $_ -SilentConsole -AuditModule 'inventory' -TargetArtifact 'Win32_LogicalDisk' -RecordIncompleteCoverage
        }

        $invObj = [PSCustomObject]@{
            CollectionTimeUtc  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            CollectionTimeLocal= (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')
            ComputerName       = [string]$env:COMPUTERNAME
            CurrentUser        = ("{0}\{1}" -f $env:USERDOMAIN, $env:USERNAME)
            IsElevatedAdmin    = (Test-BHIsAdmin)
            OsCaption          = if ($null -ne $osInfo) { [string]$osInfo.Caption } else { 'Unavailable (WMI Error)' }
            OsVersion          = if ($null -ne $osInfo) { [string]$osInfo.Version } else { [string][System.Environment]::OSVersion.Version }
            OsBuildNumber      = if ($null -ne $osInfo) { [string]$osInfo.BuildNumber } else { [string][System.Environment]::OSVersion.Version.Build }
            OsArchitecture     = if ($null -ne $osInfo) { [string]$osInfo.OSArchitecture } else { if ([System.Environment]::Is64BitOperatingSystem) { '64-bit' } else { '32-bit' } }
            SystemDirectory    = if ($null -ne $osInfo) { [string]$osInfo.SystemDirectory } else { [string][System.Environment]::SystemDirectory }
            WindowsDirectory   = if ($null -ne $osInfo) { [string]$osInfo.WindowsDirectory } else { [string]$env:SystemRoot }
            LastBootUpTimeUtc  = $bootTimeUtc
            BootupState        = $bootupState
            BiosSerial         = if ($null -ne $biosInfo -and $biosInfo.PSObject.Properties.Match('SerialNumber').Count -gt 0) { [string]$biosInfo.SerialNumber } else { 'N/A' }
            Manufacturer       = if ($null -ne $compInfo -and $compInfo.PSObject.Properties.Match('Manufacturer').Count -gt 0) { [string]$compInfo.Manufacturer } else { 'N/A' }
            Model              = if ($null -ne $compInfo -and $compInfo.PSObject.Properties.Match('Model').Count -gt 0) { [string]$compInfo.Model } else { 'N/A' }
            RemovableMediaNow  = ($removableDrives -join '; ')
            PowerShellVersion  = $PSVersionTable.PSVersion.ToString()
        }

        $Script:BHSession.SystemInventory = $invObj
        $null = Export-BHTxtAndCsv -Data @($invObj) -BaseName '01_SystemInventory' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'inventory'

        Write-BHAuditEntry `
            -Module 'inventory' `
            -Function 'Get-BHSystemInventory' `
            -ActionRequested 'Recopilar informacion base del sistema y arranque' `
            -Status 'Completed' `
            -Result ("Host={0} | OS={1} (Build {2}) | User={3} | Admin={4}" -f $invObj.ComputerName, $invObj.OsCaption, $invObj.OsBuildNumber, $invObj.CurrentUser, $invObj.IsElevatedAdmin)

        return $invObj
    }
    catch {
        $errInfo = Write-BHError `
            -Code 'BH-1402' `
            -AutoResolveCode `
            -ErrorObject $_ `
            -SilentConsole `
            -AuditModule 'inventory' `
            -AuditFunction 'Get-BHSystemInventory' `
            -AuditAction 'Recopilar informacion base del sistema y arranque' `
            -AuditStatus 'Failed'
        throw ("{0} Que hacer: {1} (Ver {2})" -f $errInfo.DisplayLine, $errInfo.Action, $errInfo.DocAnchor)
    }
}

function Invoke-BHSystemInventory {
    [CmdletBinding()]
    param()

    Write-BHSectionHeader -Title 'OPCION [1] - INVESTIGACION INICIAL DEL SISTEMA' -Subtitle 'Consulta de solo lectura sobre sistema operativo, usuario, privilegios y arranque'
    $inv = Get-BHSystemInventory
    if ($null -ne $inv) {
        $inv | Format-List * | Out-Host
    }
    return $inv
}

function Find-BHDynamicPathAndCompanionArtifacts {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string[]]$ExtraCandidateDirs = @()
    )

    Write-BHAuditEntry `
        -Module 'inventory' `
        -Function 'Find-BHDynamicPathAndCompanionArtifacts' `
        -ActionRequested 'Rastrear rutas cambiantes, carpetas de navegador camufladas en AppData\Roaming, exclusiones de Defender y archivos companeros ocultos (+H/+S/PE camuflado)' `
        -Status 'Started'

    $dynamicFindings = New-Object System.Collections.Generic.List[PSObject]

    try {
        $searchRoots = New-Object System.Collections.Generic.List[string]

        # 1. Enumerar todos los perfiles de usuario en C:\Users para cubrir rutas cambiantes en cualquier cuenta
        $usersRoot = if (-not [string]::IsNullOrWhiteSpace($env:PUBLIC)) { Split-Path -Parent $env:PUBLIC } else { 'C:\Users' }
        if (Test-BHPath -LiteralPath $usersRoot) {
            $userDirs = try {
                @(Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction Stop)
            }
            catch [System.UnauthorizedAccessException] {
                Add-BHIncompleteCoverageRecord -Target $usersRoot -Reason 'Acceso denegado a C:\Users' -Module 'inventory'
                @()
            }
            catch {
                Add-BHIncompleteCoverageRecord -Target $usersRoot -Reason $_.Exception.Message -Module 'inventory'
                @()
            }
            foreach ($ud in $userDirs) {
                # Buscar carpetas con nombre de navegador dentro de AppData\Roaming (ubicacion tipica de camuflaje;
                # los navegadores legitimos se instalan en Program Files o AppData\Local). Profundidad controlada.
                $roamingBase = Join-Path -Path $ud.FullName -ChildPath 'AppData\Roaming'
                if (Test-BHPath -LiteralPath $roamingBase) {
                    # Recorrido tolerante a errores: una subcarpeta con acceso denegado no aborta el barrido.
                    $matchingDirs = try {
                        @(Get-BHSafeDirectoryTree -RootPath $roamingBase -MaxDepth 4 -ModuleName 'inventory' |
                            Where-Object { Test-BHBrowserMasqueradePath -Path ($_.FullName + '\') })
                    }
                    catch {
                        $null = Write-BHError -Code 'BH-1308' -AutoResolveCode -Context $roamingBase -ErrorObject $_ -SilentConsole -AuditModule 'inventory' -TargetArtifact $roamingBase -RecordIncompleteCoverage
                        @()
                    }
                    foreach ($md in $matchingDirs) {
                        if (-not $searchRoots.Contains($md.FullName)) {
                            $searchRoots.Add($md.FullName)
                        }
                    }
                }
            }
        }

        # 2. Incorporar rutas excluidas en Microsoft Defender tanto por cmdlet como leyendo el Registro directo
        # (Ya que el .cmd ofuscado re-inyecta la ruta actual de los archivos en Defender cada pocos segundos)
        if (Get-Command -Name 'Get-MpPreference' -ErrorAction SilentlyContinue) {
            $mpPref = try {
                Get-MpPreference -ErrorAction Stop
            }
            catch {
                $null = Write-BHError -Code 'BH-1504' -AutoResolveCode -Domain 'Defender' -Context 'Defender:Exclusions' -ErrorObject $_ -SilentConsole -AuditModule 'inventory' -TargetArtifact 'Defender:Exclusions' -RecordIncompleteCoverage
                $null
            }
            $defenderAdminWarned = $false
            if ($null -ne $mpPref -and $mpPref.PSObject.Properties.Match('ExclusionPath').Count -gt 0 -and $null -ne $mpPref.ExclusionPath) {
                foreach ($exPath in @($mpPref.ExclusionPath)) {
                    if ([string]::IsNullOrWhiteSpace($exPath)) { continue }
                    if ($exPath -imatch 'Must be an administrator|debe ser administrador') {
                        if (-not $defenderAdminWarned) {
                            $defenderAdminWarned = $true
                            $null = Write-BHError -Code 'BH-1505' -Context 'Defender:ExclusionPath' -TechnicalDetail $exPath -SilentConsole -AuditModule 'inventory' -TargetArtifact 'Defender:Exclusions' -RecordIncompleteCoverage
                        }
                        continue
                    }
                    if (Test-BHPath -LiteralPath $exPath) {
                        $targetExDir = if (Test-BHPath -LiteralPath $exPath -PathType Leaf) { Split-Path -Parent $exPath } else { $exPath }
                        if (-not $searchRoots.Contains($targetExDir)) {
                            $searchRoots.Add($targetExDir)
                        }
                    }
                }
            }
        }
        else {
            $null = Write-BHError -Code 'BH-1010' -Context 'Get-MpPreference' -SilentConsole -AuditModule 'inventory' -TargetArtifact 'Defender:Exclusions' -RecordIncompleteCoverage
        }
        foreach ($defRegKey in @(
            'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths',
            'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths'
        )) {
            if (Test-BHPath -LiteralPath $defRegKey) {
                try {
                    $regProps = (Get-Item -LiteralPath $defRegKey -ErrorAction Stop).Property
                    foreach ($rp in @($regProps)) {
                        if (-not [string]::IsNullOrWhiteSpace($rp) -and (Test-BHPath -LiteralPath $rp)) {
                            $tDir = if (Test-BHPath -LiteralPath $rp -PathType Leaf) { Split-Path -Parent $rp } else { $rp }
                            if (-not $searchRoots.Contains($tDir)) {
                                $searchRoots.Add($tDir)
                            }
                        }
                    }
                } catch {
                    $null = Write-BHError `
                        -Code 'BH-1408' `
                        -AutoResolveCode `
                        -Domain 'Registry' `
                        -Context $defRegKey `
                        -ErrorObject $_ `
                        -SilentConsole `
                        -AuditModule 'inventory' `
                        -AuditFunction 'Find-BHDynamicPathAndCompanionArtifacts' `
                        -AuditAction ("Leer exclusiones de registro '{0}'" -f $defRegKey) `
                        -AuditStatus 'Skipped' `
                        -TargetArtifact $defRegKey `
                        -RecordIncompleteCoverage
                }
            }
        }

        # 2a. Incorporar automaticamente las carpetas actuales de cualquier proceso o servicio SIN FIRMA en ejecucion
        # (Por si un ejecutable o servicio cambio de carpeta y no conocemos su nombre)
        try {
            foreach ($wProc in @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)) {
                $pExe = [string]$wProc.ExecutablePath
                if (-not [string]::IsNullOrWhiteSpace($pExe) -and (Test-BHPath -LiteralPath $pExe -PathType Leaf)) {
                    $pSig = Get-BHFileSignatureInfo -FilePath $pExe
                    if ($pSig.Status -ne 'Valid') {
                        $pDir = Split-Path -Parent $pExe
                        if (-not $searchRoots.Contains($pDir)) {
                            $searchRoots.Add($pDir)
                        }
                    }
                }
            }
        } catch {
            $null = Write-BHError `
                -Code 'BH-1401' `
                -AutoResolveCode `
                -Context 'WMI:Win32_Process' `
                -ErrorObject $_ `
                -SilentConsole `
                -AuditModule 'inventory' `
                -AuditFunction 'Find-BHDynamicPathAndCompanionArtifacts' `
                -AuditAction 'Enumerar rutas de procesos no firmados via Win32_Process' `
                -AuditStatus 'Skipped' `
                -TargetArtifact 'WMI:Win32_Process' `
                -RecordIncompleteCoverage
        }

        foreach ($exDir in $ExtraCandidateDirs) {
            if (-not [string]::IsNullOrWhiteSpace($exDir) -and (Test-BHPath -LiteralPath $exDir) -and (-not $searchRoots.Contains($exDir))) {
                $searchRoots.Add($exDir)
            }
        }

        # 2b. Barrido en C:\ProgramData, C:\Users\Public y C:\Windows\Temp (sin limitarse a nombres concretos,
        # buscando cualquier carpeta no estandar que aloje ejecutables sin firma o scripts .cmd)
        $globalBases = @(
            $(if ($env:ProgramData) { $env:ProgramData } else { 'C:\ProgramData' }),
            $(if ($env:PUBLIC) { $env:PUBLIC } else { 'C:\Users\Public' }),
            $(if ($env:SystemRoot) { Join-Path -Path $env:SystemRoot -ChildPath 'Temp' } else { 'C:\Windows\Temp' })
        )
        foreach ($globalBase in $globalBases) {
            if (Test-BHPath -LiteralPath $globalBase) {
                if (-not $searchRoots.Contains($globalBase)) {
                    $searchRoots.Add($globalBase)
                }
                $globalDirs = try {
                    @(Get-ChildItem -LiteralPath $globalBase -Directory -Force -ErrorAction Stop |
                        Where-Object { $_.Name -notmatch '^(Microsoft|Package Cache|USOPrivate|USOShared|WindowsHolographicDevices)$' })
                }
                catch [System.UnauthorizedAccessException] {
                    Add-BHIncompleteCoverageRecord -Target $globalBase -Reason 'Acceso denegado' -Module 'inventory'
                    @()
                }
                catch {
                    Add-BHIncompleteCoverageRecord -Target $globalBase -Reason $_.Exception.Message -Module 'inventory'
                    @()
                }
                foreach ($gd in $globalDirs) {
                    if (-not $searchRoots.Contains($gd.FullName)) {
                        $searchRoots.Add($gd.FullName)
                    }
                }
            }
        }

        # Cargar lista opcional de hashes SHA-256 conocidos (si el analista los proporciona)
        $knownHashes = @()
        if ($null -ne $Script:BHSession -and $Script:BHSession.Config -is [System.Collections.IDictionary] -and $Script:BHSession.Config.ContainsKey('ForensicIndicators') -and $Script:BHSession.Config['ForensicIndicators'] -is [System.Collections.IDictionary] -and $Script:BHSession.Config['ForensicIndicators'].ContainsKey('KnownMalwareSha256Hashes')) {
            $knownHashes = @($Script:BHSession.Config['ForensicIndicators']['KnownMalwareSha256Hashes'] | ForEach-Object { ([string]$_).Trim().ToUpperInvariant() } | Where-Object { $_ -ne '' })
        }
        # Hashes de IOCs externos (-ExternalIocFilePath)
        $knownHashes = @($knownHashes + @(Get-BHExternalIocValues -Category 'Sha256Hashes' | ForEach-Object { ([string]$_).ToUpperInvariant() })) | Select-Object -Unique

        # Carpetas de rutas IOC externas: se inspeccionan tambien (el archivo puede haberse movido dentro de ella)
        foreach ($iocPath in @(Get-BHExternalIocValues -Category 'FilePaths')) {
            $iocDir = try { Split-Path -Parent ([System.Environment]::ExpandEnvironmentVariables([string]$iocPath)) } catch { '' }
            if (-not [string]::IsNullOrWhiteSpace($iocDir) -and (Test-BHPath -LiteralPath $iocDir -PathType Container) -and (-not $searchRoots.Contains($iocDir))) {
                $searchRoots.Add($iocDir)
            }
        }

        # 3. Inspeccionar cada directorio buscando cualquier binario PE SIN FIRMA (.exe, .dll, .sys o camuflado), scripts .cmd/.bat o coincidencias con IOCs externos (hash o nombre)
        $iocNames = @(Get-BHIocNameSet)
        $seenFiles = @{}
        foreach ($sRoot in $searchRoots) {
            $filesInRoot = try {
                @(Get-ChildItem -LiteralPath $sRoot -File -Force -ErrorAction Stop)
            }
            catch [System.UnauthorizedAccessException] {
                Add-BHIncompleteCoverageRecord -Target $sRoot -Reason 'Acceso denegado a ruta de busqueda' -Module 'inventory'
                @()
            }
            catch {
                Add-BHIncompleteCoverageRecord -Target $sRoot -Reason $_.Exception.Message -Module 'inventory'
                @()
            }
            foreach ($fItem in $filesInRoot) {
                try {
                    $normF = $fItem.FullName.ToLowerInvariant()
                    if ($seenFiles.ContainsKey($normF)) { continue }
                    $seenFiles[$normF] = $true

                    # Verificar si es un archivo propio de BunnyHunter sellado por SHA-256 o un impostor que usa su nombre/ruta
                    $selfFileCheck = if (Get-Command -Name 'Test-BHIsTrustedSelfOrImpostor' -ErrorAction SilentlyContinue) {
                        Test-BHIsTrustedSelfOrImpostor -FilePath $fItem.FullName
                    } else {
                        [PSCustomObject]@{ IsTrustedSelf = $false; IsCamouflagedImpostor = $false; ImpostorAlertNote = '' }
                    }
                    if ($selfFileCheck.IsTrustedSelf) {
                        continue
                    }

                    $hdr = Get-BHFileMagicAndPeInfo -FilePath $fItem.FullName
                    $verOrigName = ''
                    try {
                        if ($null -ne $fItem.VersionInfo -and $fItem.VersionInfo.OriginalFilename) {
                            $verOrigName = [string]$fItem.VersionInfo.OriginalFilename
                        }
                    } catch { $verOrigName = '' }
                    $isSuspectInternal = ($iocNames.Count -gt 0 -and (($iocNames -contains $fItem.Name.ToLowerInvariant()) -or (-not [string]::IsNullOrWhiteSpace($verOrigName) -and ($iocNames -contains $verOrigName.ToLowerInvariant()))))
                    $isHiddenAttr = (($fItem.Attributes -band [System.IO.FileAttributes]::Hidden) -ne 0) -or (($fItem.Attributes -band [System.IO.FileAttributes]::System) -ne 0)
                    $isMasqueradedPe = ($hdr.IsPE -and $fItem.Extension -notin @('.exe', '.dll', '.sys', '.scr', '.cpl', '.ocx'))
                    $isInBrowserMasq = (Test-BHBrowserMasqueradePath -Path $fItem.FullName)
                    $tsInfo = if (Get-Command -Name 'Test-BHFileTimestampManipulation' -ErrorAction SilentlyContinue) {
                        Test-BHFileTimestampManipulation -FileItem $fItem -PeCompileTimeUtc $hdr.PeCompileTimeUtc
                    } else {
                        [PSCustomObject]@{ IsTimestampManipulated = $false; ManipulationSummary = 'Evaluacion ponderada no disponible' }
                    }
                    $isTimeStomped = [bool]$tsInfo.IsTimestampManipulated

                    if ($selfFileCheck.IsCamouflagedImpostor -or $isSuspectInternal -or $hdr.IsPE -or $isHiddenAttr -or $isMasqueradedPe -or $isInBrowserMasq -or $isTimeStomped -or $fItem.Extension -in @('.dll', '.exe', '.sys', '.scr', '.lnk') -or $fItem.Extension -in $Script:BHScriptExtensions) {
                        $sig = Get-BHFileSignatureInfo -FilePath $fItem.FullName
                        # Si es un binario PE firmado legitimamente por Microsoft/Google fuera de rutas sospechosas y sin indicadores, omitir ruido
                        if ($sig.Status -eq 'Valid' -and (-not $selfFileCheck.IsCamouflagedImpostor) -and (-not $isSuspectInternal) -and (-not $isMasqueradedPe) -and (-not $isInBrowserMasq) -and $fItem.Extension -notin @('.cmd', '.bat')) {
                            continue
                        }

                        $hashRes = Get-BHFileSha256 -FilePath $fItem.FullName -ModuleName 'inventory'
                        $isKnownHashMatch = ($null -ne $hashRes.Sha256 -and ($knownHashes -contains ([string]$hashRes.Sha256).ToUpperInvariant()))

                        $notes = New-Object System.Collections.Generic.List[string]
                        if ($selfFileCheck.IsCamouflagedImpostor) {
                            $notes.Add($selfFileCheck.ImpostorAlertNote)
                        }
                        if ($isKnownHashMatch) {
                            $notes.Add(("COINCIDENCIA EXACTA CON HASH IOC CONOCIDO (SHA-256: {0})." -f $hashRes.Sha256))
                            if ($null -ne $Script:BHSession -and $Script:BHSession.PSObject.Properties.Match('ExternalIocMatches').Count -gt 0) {
                                $Script:BHSession.ExternalIocMatches += [PSCustomObject]@{ IocType = 'Sha256'; IocValue = [string]$hashRes.Sha256; MatchedArtifact = $fItem.FullName; Source = 'inventory' }
                            }
                        }
                        if ($sig.Status -ne 'Valid') {
                            $notes.Add(("ARCHIVO SIN FIRMA DIGITAL ({0}): Cazado independientemente de su nombre o ruta actual." -f $sig.Status))
                        }
                        if ($isSuspectInternal) {
                            $notes.Add(("COINCIDENCIA CON NOMBRE IOC EXTERNO: Nombre en disco='{0}' | PE OriginalFilename='{1}'." -f $fItem.Name, $verOrigName))
                        }
                        if ($isInBrowserMasq) {
                            $notes.Add('CAMUFLAJE EN CARPETA DE NAVEGADOR: Ubicado en una carpeta con nombre de navegador dentro de AppData\Roaming (los navegadores legitimos se instalan en Program Files o AppData\Local y no alojan ejecutables en Roaming).')
                        }
                        if ($isMasqueradedPe) {
                            $notes.Add(("CAMUFLAJE DE EXTENSION: El archivo tiene extension '{0}' pero sus Magic Bytes (4D 5A) revelan un binario ejecutable PE ({1})." -f $fItem.Extension, $hdr.DetectedType))
                        }
                        if ($isHiddenAttr) {
                            $notes.Add(("ATRIBUTOS OCULTOS: Marcado con atributos NTFS ({0}) para ocultarse del usuario/explorador." -f $fItem.Attributes))
                        }
                        if ($isTimeStomped) {
                            $notes.Add($tsInfo.ManipulationSummary)
                        }
                        if ($notes.Count -eq 0) {
                            $notes.Add('Artefacto companero detectado mediante barrido heuristico de rutas dinamicas y exclusiones de Defender.')
                        }

                        $dynamicFindings.Add([PSCustomObject]@{
                            Category          = if ($isInBrowserMasq) { 'DynamicPath_BrowserMasquerade_Artifact' } else { 'HiddenCompanion_Artifact' }
                            ArtifactName      = $fItem.Name
                            FullPath          = $fItem.FullName
                            Directory         = $fItem.DirectoryName
                            Extension         = $fItem.Extension
                            SizeBytes         = $fItem.Length
                            CreationTimeUtc   = $fItem.CreationTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
                            LastWriteTimeUtc  = $fItem.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
                            Sha256            = $hashRes.Sha256
                            SignatureStatus   = $sig.Status
                            SignerSubject     = $sig.SignerSubject
                            AnalyticalNote    = ($notes -join ' ')
                        })
                    }
                }
                catch {
                    $null = Write-BHError -Code 'BH-1301' -AutoResolveCode -Context ([string]$fItem.FullName) -ErrorObject $_ -SilentConsole -AuditModule 'inventory' -TargetArtifact ([string]$fItem.FullName) -RecordIncompleteCoverage
                }
            }
        }

        Write-BHAuditEntry `
            -Module 'inventory' `
            -Function 'Find-BHDynamicPathAndCompanionArtifacts' `
            -ActionRequested 'Rastrear rutas cambiantes, carpetas de navegador camufladas y archivos companeros ocultos' `
            -Status 'Completed' `
            -Result ("Directorios inspeccionados={0} | Artefactos dinamicos/ocultos={1}" -f $searchRoots.Count, $dynamicFindings.Count)

        return @($dynamicFindings)
    }
    catch {
        $null = Write-BHError `
            -Code 'BH-1403' `
            -AutoResolveCode `
            -ErrorObject $_ `
            -AuditModule 'inventory' `
            -AuditFunction 'Find-BHDynamicPathAndCompanionArtifacts' `
            -AuditAction 'Rastrear rutas cambiantes y carpetas de navegador camufladas' `
            -AuditStatus 'Failed' `
            -RecordIncompleteCoverage
        return @()
    }
}

function Invoke-BHEntryVectorInvestigation {
    [CmdletBinding()]
    param()

    Write-BHSectionHeader -Title 'OPCION [2] - INVESTIGACION DEL VECTOR DE ENTRADA Y RUTAS CAMBIANTES' -Subtitle 'Analisis de descargas, adjuntos, DLLs, scripts ofuscados, carpetas de navegador camufladas, rutas dinamicas, USB, SMB y LAN'

    Write-BHAuditEntry `
        -OptionSelected '2' `
        -Module 'inventory' `
        -Function 'Invoke-BHEntryVectorInvestigation' `
        -ActionRequested 'Investigar artefactos vinculados al vector de entrada (descargas, adjuntos, DLLs, scripts, desktop.ini, USB)' `
        -Status 'Started'

    $findings = New-Object System.Collections.Generic.List[PSObject]

    try {
        if ($Script:BHSession.UseSyntheticData) {
            $syn = Get-BHSyntheticState
            if ($null -ne $syn -and $null -ne $syn.EntryVectorFindings) {
                foreach ($item in $syn.EntryVectorFindings) {
                    $findings.Add([PSCustomObject]$item)
                }
            }
            else {
                Invoke-BHThrowError -Code 'BH-1109' -Context 'Seccion EntryVectorFindings ausente en el JSON sintetico' -AuditOption '2' -AuditModule 'inventory' -AuditFunction 'Invoke-BHEntryVectorInvestigation' -AuditAction 'Investigar vector de entrada (Modo Sintetico)'
            }
        }
        else {
            # 1. Inspeccion de rutas habituales de entrada: Descargas, Escritorio y temporales del usuario (solo lectura)
            $rawCandidates = New-Object System.Collections.Generic.List[string]
            if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
                $rawCandidates.Add((Join-Path -Path $env:USERPROFILE -ChildPath 'Downloads'))
                $rawCandidates.Add((Join-Path -Path $env:USERPROFILE -ChildPath 'Desktop'))
            }
            else {
                $null = Write-BHError -Code 'BH-1009' -Context 'USERPROFILE' -AuditOption '2' -AuditModule 'inventory' -AuditFunction 'Invoke-BHEntryVectorInvestigation' -AuditAction 'Resolver rutas del perfil de usuario' -AuditStatus 'Skipped' -TargetArtifact 'ENV:USERPROFILE' -RecordIncompleteCoverage
            }
            if (-not [string]::IsNullOrWhiteSpace($env:TEMP)) { $rawCandidates.Add($env:TEMP) }
            $candidateDirs = @($rawCandidates | Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and (Test-BHPath -LiteralPath $_) } | Select-Object -Unique)

            foreach ($dir in $candidateDirs) {
                try {
                    # Tambien dos niveles de subcarpetas: los adjuntos comprimidos se extraen en una carpeta propia
                    $scanList = New-Object System.Collections.Generic.List[object]
                    foreach ($ci in @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)) { $scanList.Add($ci) }
                    foreach ($sub in @(Get-BHSafeDirectoryTree -RootPath $dir -MaxDepth 2 -MaxDirectories 400 -ModuleName 'inventory')) {
                        try { foreach ($ci in @(Get-ChildItem -LiteralPath $sub.FullName -File -Force -ErrorAction Stop)) { $scanList.Add($ci) } }
                        catch { $null = Write-BHError -Code 'BH-1302' -AutoResolveCode -Context $sub.FullName -ErrorObject $_ -SilentConsole -AuditModule 'inventory' -TargetArtifact $sub.FullName -RecordIncompleteCoverage }
                    }
                    $childItems = $scanList |
                        Where-Object {
                            -not $_.PSIsContainer -and (
                                $_.Extension -in @('.dll', '.exe', '.sys', '.scr', '.com', '.pif', '.cpl', '.msi', '.msix', '.lnk', '.url', '.chm', '.jar', '.xll', '.docm', '.xlsm', '.pptm', '.one', '.zip', '.rar', '.7z', '.cab', '.iso', '.img', '.vhd', '.vhdx') -or
                                $_.Extension -in $Script:BHScriptExtensions -or
                                $_.Name -ieq 'desktop.ini'
                            )
                        }

                    $childItems = @($childItems)
                    if ($childItems.Count -gt 3000) {
                        Add-BHIncompleteCoverageRecord -Target $dir -Reason ("{0} archivos candidatos: se analizan los 3000 mas recientes" -f $childItems.Count) -Module 'inventory'
                        $childItems = @($childItems | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 3000)
                    }
                    foreach ($file in $childItems) {
                        try {
                            $sig = Get-BHFileSignatureInfo -FilePath $file.FullName
                            $hashRes = Get-BHFileSha256 -FilePath $file.FullName -ModuleName 'inventory'
                            $findings.Add([PSCustomObject]@{
                                Category          = 'EntryVectorArtifact'
                                ArtifactName      = $file.Name
                                FullPath          = $file.FullName
                                Directory         = $dir
                                Extension         = $file.Extension
                                SizeBytes         = $file.Length
                                CreationTimeUtc   = $file.CreationTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
                                LastWriteTimeUtc  = $file.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
                                Sha256            = $hashRes.Sha256
                                SignatureStatus   = $sig.Status
                                SignerSubject     = $sig.SignerSubject
                                AnalyticalNote    = 'Artefacto localizado en ruta habitual de entrada (descargas/escritorio/temporales); requiere correlacion temporal con su origen y ejecucion.'
                            })
                        }
                        catch {
                            $null = Write-BHError -Code 'BH-1301' -AutoResolveCode -Context ([string]$file.FullName) -ErrorObject $_ -SilentConsole -AuditModule 'inventory' -TargetArtifact ([string]$file.FullName) -RecordIncompleteCoverage
                        }
                    }
                }
                catch {
                    $null = Write-BHError `
                        -Code 'BH-1308' `
                        -AutoResolveCode `
                        -Context $dir `
                        -ErrorObject $_ `
                        -AuditOption '2' `
                        -AuditModule 'inventory' `
                        -AuditFunction 'Invoke-BHEntryVectorInvestigation' `
                        -AuditAction ("Listar artefactos en '{0}'" -f $dir) `
                        -AuditStatus 'Skipped' `
                        -TargetArtifact $dir `
                        -RecordIncompleteCoverage
                }
            }

            # 2. Barrido heuristico de rutas cambiantes, carpetas de navegador camufladas en AppData\Roaming y exclusiones de Defender
            $dynArtifacts = @(Find-BHDynamicPathAndCompanionArtifacts)
            foreach ($da in $dynArtifacts) {
                $alreadyIn = @($findings | Where-Object { $_.FullPath -ieq $da.FullPath }).Count -gt 0
                if (-not $alreadyIn) {
                    $findings.Add($da)
                }
            }
            $Script:BHSession.DynamicPathFindings = $dynArtifacts

            # 3. Investigacion de Como Entro y Como se Propago entre Equipos (USB/Instalador Compartido vs. Red Local LAN/SMB/ARP)
            try {
                # 3a. Recursos compartidos SMB abiertos que permitirian copia por red o instalador compartido
                if (Get-Command -Name 'Get-SmbShare' -ErrorAction SilentlyContinue) {
                    $shares = try {
                        @(Get-SmbShare -ErrorAction Stop | Where-Object { $_.Name -notin @('ADMIN$', 'C$', 'IPC$', 'PRINT$') })
                    }
                    catch {
                        $null = Write-BHError -Code 'BH-1403' -AutoResolveCode -Context 'Network:SMB_Shares' -ErrorObject $_ -SilentConsole -AuditModule 'inventory' -TargetArtifact 'Network:SMB_Shares' -RecordIncompleteCoverage
                        @()
                    }
                    foreach ($sh in $shares) {
                        $findings.Add([PSCustomObject]@{
                            Category          = 'PropagationVector_SMB_Share'
                            ArtifactName      = ("Share: {0}" -f $sh.Name)
                            FullPath          = [string]$sh.Path
                            Directory         = [string]$sh.Path
                            Extension         = 'SMB'
                            SizeBytes         = 0
                            CreationTimeUtc   = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                            LastWriteTimeUtc  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                            Sha256            = 'N/A (Network Share)'
                            SignatureStatus   = 'NotApplicable'
                            SignerSubject     = ''
                            AnalyticalNote    = ("VECTOR DE PROPAGACION RED/INSTALADOR COMPARTIDO: Recurso compartido '{0}' ({1}) activo; verificar si se uso para distribuir instaladores, DLLs o scripts entre los equipos afectados." -f $sh.Name, $sh.Path)
                        })
                    }
                }
                else {
                    $null = Write-BHError -Code 'BH-1010' -Context 'Get-SmbShare' -SilentConsole -AuditModule 'inventory' -TargetArtifact 'Network:SMB_Shares' -RecordIncompleteCoverage
                }

                # 3b. Vecinos ARP en la LAN local (con que IPs locales hablo este equipo antes/despues de desconectar Internet)
                if (Get-Command -Name 'Get-NetNeighbor' -ErrorAction SilentlyContinue) {
                    $arpPeers = try {
                        @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop |
                            Where-Object { $_.State -in @('Reachable', 'Stale', 'Permanent') -and $_.IPAddress -notmatch '^(127\.|224\.|239\.|255\.)' })
                    }
                    catch {
                        $null = Write-BHError -Code 'BH-1403' -AutoResolveCode -Context 'Network:NetNeighbor' -ErrorObject $_ -SilentConsole -AuditModule 'inventory' -TargetArtifact 'Network:NetNeighbor' -RecordIncompleteCoverage
                        @()
                    }
                    if ($arpPeers.Count -gt 0) {
                        $peerListStr = ($arpPeers | ForEach-Object { "{0} ({1})" -f $_.IPAddress, $_.LinkLayerAddress }) -join '; '
                        $findings.Add([PSCustomObject]@{
                            Category          = 'PropagationVector_LAN_ARP_Peers'
                            ArtifactName      = ("Vecinos LAN ARP ({0} equipos)" -f $arpPeers.Count)
                            FullPath          = 'ARP_Cache_Local_Subnet'
                            Directory         = 'Network_LAN'
                            Extension         = 'ARP'
                            SizeBytes         = $arpPeers.Count
                            CreationTimeUtc   = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                            LastWriteTimeUtc  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                            Sha256            = 'N/A (ARP Table)'
                            SignatureStatus   = 'NotApplicable'
                            SignerSubject     = ''
                            AnalyticalNote    = ("EVALUACION PROPAGACION EN RED LOCAL (Sin Internet): Equipos vecinos detectados en cache ARP: [{0}]. Aunque la propagacion por USB/instalador compartido es muy probable, contrastar si estos equipos presentan infeccion simultanea." -f $peerListStr)
                        })
                    }
                }
                else {
                    $null = Write-BHError -Code 'BH-1010' -Context 'Get-NetNeighbor' -SilentConsole -AuditModule 'inventory' -TargetArtifact 'Network:NetNeighbor' -RecordIncompleteCoverage
                }
            } catch {
                $null = Write-BHError `
                    -Code 'BH-1403' `
                    -AutoResolveCode `
                    -Context 'SMB/ARP' `
                    -ErrorObject $_ `
                    -SilentConsole `
                    -AuditOption '2' `
                    -AuditModule 'inventory' `
                    -AuditFunction 'Invoke-BHEntryVectorInvestigation' `
                    -AuditAction 'Consultar recursos SMB y cache ARP local' `
                    -AuditStatus 'Skipped' `
                    -TargetArtifact 'Network:SMB_ARP' `
                    -RecordIncompleteCoverage
            }
        }

        if ($Script:BHSession.UseSyntheticData) {
            $Script:BHSession.DynamicPathFindings = @($findings | Where-Object { $_.Category -imatch 'BrowserMasquerade|Companion|Dynamic' -or (Test-BHBrowserMasqueradePath -Path ([string]$_.FullPath)) })
        }

        $Script:BHSession.EntryVectorFindings = @($findings)
        $null = Export-BHTxtAndCsv -Data @($findings) -BaseName '02_EntryVectorFindings' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'inventory'

        if ($findings.Count -gt 0) {
            $findings | Select-Object ArtifactName, Category, SizeBytes, SignatureStatus, CreationTimeUtc, FullPath | Format-Table -AutoSize | Out-Host
        } else {
            Write-Host "[i] No se encontraron artefactos especificos en las rutas examinadas." -ForegroundColor Yellow
        }

        Write-BHAuditEntry `
            -OptionSelected '2' `
            -Module 'inventory' `
            -Function 'Invoke-BHEntryVectorInvestigation' `
            -ActionRequested 'Investigar artefactos vinculados al vector de entrada' `
            -Status 'Completed' `
            -Result ("Hallazgos registrados: {0}" -f $findings.Count)

        return @($findings)
    }
    catch {
        $errInfo = Write-BHError `
            -Code 'BH-1403' `
            -AutoResolveCode `
            -ErrorObject $_ `
            -SilentConsole `
            -AuditOption '2' `
            -AuditModule 'inventory' `
            -AuditFunction 'Invoke-BHEntryVectorInvestigation' `
            -AuditAction 'Investigar artefactos vinculados al vector de entrada' `
            -AuditStatus 'Failed'
        throw ("{0} Que hacer: {1} (Ver {2})" -f $errInfo.DisplayLine, $errInfo.Action, $errInfo.DocAnchor)
    }
}
