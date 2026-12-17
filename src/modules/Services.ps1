#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'services' de BunnyHunter (DFIR Toolkit) - Analisis de servicios y controladores.
.DESCRIPTION
    Recopila servicios de Windows (nombre, estado, tipo de inicio, ruta del ejecutable,
    cuenta de ejecucion, dependencias y firma digital) y controladores/drivers del sistema
    (nombre, ruta, estado, tipo y firma digital) en modo estricto de solo lectura.
#>

function Resolve-BHBinaryPathFromCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$RawPathName
    )

    if ([string]::IsNullOrWhiteSpace($RawPathName)) {
        return ''
    }

    # Expandir variables de entorno (%ProgramFiles%, %windir%, %LOCALAPPDATA%...) habituales en tareas y claves Run
    $cleaned = [System.Environment]::ExpandEnvironmentVariables($RawPathName.Trim())
    if ($cleaned.StartsWith('\??\')) {
        $cleaned = $cleaned.Substring(4)
    }
    $sysRootSafe = if (-not [string]::IsNullOrWhiteSpace($env:SystemRoot)) { $env:SystemRoot } else { 'C:\Windows' }
    if ($cleaned -imatch '^\\SystemRoot\\(.+)$') {
        $cleaned = Join-Path -Path $sysRootSafe -ChildPath $Matches[1]
    }
    elseif ($cleaned -imatch '^system32\\(.+)$') {
        $cleaned = Join-Path -Path $sysRootSafe -ChildPath ("System32\{0}" -f $Matches[1])
    }

    if ($cleaned.StartsWith('"')) {
        $endQuote = $cleaned.IndexOf('"', 1)
        if ($endQuote -gt 1) {
            return $cleaned.Substring(1, $endQuote - 1)
        }
    }

    if ($cleaned -imatch '^([a-zA-Z]:\\[^\r\n]+?\.(?:exe|sys|dll|cmd|bat))\b') {
        return $Matches[1]
    }

    $parts = $cleaned.Split(' ')
    $firstToken = $parts[0].Trim('"')

    # Ejecutable sin ruta (ej. 'rundll32.exe x.dll,Entry' o 'mshta.exe ...'): resolver contra System32/SysWOW64/Windows
    if (-not [string]::IsNullOrWhiteSpace($firstToken) -and $firstToken -notmatch '[\\/:]') {
        $candidateName = if ($firstToken -match '\.[A-Za-z0-9]{2,4}$') { $firstToken } else { ($firstToken + '.exe') }
        $sysRootDir = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
        foreach ($probeDir in @((Join-Path $sysRootDir 'System32'), (Join-Path $sysRootDir 'SysWOW64'), $sysRootDir)) {
            $probe = Join-Path -Path $probeDir -ChildPath $candidateName
            if (Test-BHPath -LiteralPath $probe -PathType Leaf) {
                return $probe
            }
        }
    }
    return $firstToken
}

function Get-BHServices {
    [CmdletBinding()]
    param()

    Write-BHAuditEntry `
        -Module 'services' `
        -Function 'Get-BHServices' `
        -ActionRequested 'Recopilar servicios de Windows, cuentas, dependencias y firmas digitales' `
        -Status 'Started'

    $serviceList = New-Object System.Collections.Generic.List[PSObject]

    try {
        if ($Script:BHSession.UseSyntheticData) {
            $syn = Get-BHSyntheticState
            if ($null -ne $syn -and $null -ne $syn.Services) {
                foreach ($s in $syn.Services) {
                    $serviceList.Add([PSCustomObject]$s)
                }
                $Script:BHSession.Services = @($serviceList)
                $null = Export-BHTxtAndCsv -Data @($serviceList) -BaseName '04_Services' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'services'

                Write-BHAuditEntry `
                    -Module 'services' `
                    -Function 'Get-BHServices' `
                    -ActionRequested 'Recopilar servicios de Windows (Modo Sintetico)' `
                    -Status 'Completed' `
                    -Result ("Servicios cargados: {0}" -f $serviceList.Count)
                return @($serviceList)
            }
            Invoke-BHThrowError -Code 'BH-1109' -Context 'Seccion Services ausente en el JSON sintetico' -AuditModule 'services' -AuditFunction 'Get-BHServices' -AuditAction 'Recopilar servicios de Windows (Modo Sintetico)'
        }

        # Nombres de IOCs externos (procesos/archivos) para marcar servicios cuyo nombre o binario coincide
        $iocSvcNames = @(Get-BHIocNameSet)
        $wmiServices = try {
            @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)
        }
        catch {
            $errSvc = Write-BHError -Code 'BH-1401' -AutoResolveCode -Context 'WMI:Win32_Service' -ErrorObject $_ -SilentConsole -AuditModule 'services' -AuditFunction 'Get-BHServices' -AuditAction 'Consultar Win32_Service' -AuditStatus 'Failed' -TargetArtifact 'WMI:Win32_Service' -RecordIncompleteCoverage
            throw ("{0} Que hacer: {1} (Ver {2})" -f $errSvc.DisplayLine, $errSvc.Action, $errSvc.DocAnchor)
        }
        $seenServiceNames = @{}

        foreach ($svc in $wmiServices) {
          try {
            $svcName = [string]$svc.Name
            $seenServiceNames[$svcName.ToLowerInvariant()] = $true

            $rawPath = [string]$svc.PathName
            $binPath = Resolve-BHBinaryPathFromCommand -RawPathName $rawPath

            # Desenmascarar servicios alojados en svchost.exe inspeccionando Parameters\ServiceDll en el Registro
            # (sin -Name para evitar falsos errores en servicios que no tienen ServiceDll)
            $serviceDllPath = ''
            $regSvcKey = ("HKLM:\SYSTEM\CurrentControlSet\Services\{0}\Parameters" -f $svcName)
            if (Test-BHPath -LiteralPath $regSvcKey) {
                try {
                    $dllProps = Get-ItemProperty -LiteralPath $regSvcKey -ErrorAction Stop
                    if ($null -ne $dllProps -and $dllProps.PSObject.Properties.Match('ServiceDll').Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$dllProps.ServiceDll)) {
                        $serviceDllPath = [System.Environment]::ExpandEnvironmentVariables([string]$dllProps.ServiceDll)
                    }
                }
                catch {
                    $null = Write-BHError -Code 'BH-1408' -AutoResolveCode -Domain 'Registry' -Context $regSvcKey -ErrorObject $_ -SilentConsole -AuditModule 'services' -TargetArtifact $regSvcKey -RecordIncompleteCoverage
                }
            }

            $effectiveTarget = if (-not [string]::IsNullOrWhiteSpace($serviceDllPath) -and ($binPath -imatch 'svchost\.exe$')) {
                $serviceDllPath
            } else {
                $binPath
            }

            $fileExists = (-not [string]::IsNullOrWhiteSpace($effectiveTarget)) -and (Test-BHPath -LiteralPath $effectiveTarget -PathType Leaf)
            $sigInfo = if ($fileExists) {
                Get-BHFileSignatureInfo -FilePath $effectiveTarget
            } else {
                [PSCustomObject]@{
                    Status        = if ([string]::IsNullOrWhiteSpace($effectiveTarget)) { 'EmptyPath' } else { 'FileNotFound' }
                    SignerSubject = ''
                }
            }

            $peOrigName = ''
            if ($fileExists) {
                try {
                    $vInfo = (Get-Item -LiteralPath $effectiveTarget -Force -ErrorAction Stop).VersionInfo
                    if ($null -ne $vInfo -and $vInfo.OriginalFilename) {
                        $peOrigName = [string]$vInfo.OriginalFilename
                    }
                } catch {
                    $peOrigName = ''
                    Write-BHAuditEntry `
                        -Module 'services' `
                        -Function 'Get-BHServices' `
                        -ActionRequested ("Leer VersionInfo de '{0}'" -f $effectiveTarget) `
                        -Status 'Failed' `
                        -ErrorMessage $_.Exception.Message
                }
            }

            $deps = ''
            try {
                $depSvc = Get-Service -Name $svcName -ErrorAction Stop
                if ($null -ne $depSvc -and $depSvc.ServicesDependedOn) {
                    $deps = (($depSvc.ServicesDependedOn | ForEach-Object { $_.Name }) -join ', ')
                }
            }
            catch {
                $deps = 'Unavailable'
                if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound) {
                    if (Get-Command -Name 'Add-BHIncompleteCoverageRecord' -ErrorAction SilentlyContinue) {
                        Add-BHIncompleteCoverageRecord -Target $svcName -Reason $_.Exception.Message -Module 'services'
                    }
                }
            }

            $effLeaf = ''
            if (-not [string]::IsNullOrWhiteSpace($effectiveTarget)) {
                try { $effLeaf = [System.IO.Path]::GetFileName($effectiveTarget).ToLowerInvariant() }
                catch { $effLeaf = ($effectiveTarget -split '[\\/]')[-1].ToLowerInvariant() }
            }
            $isIocService = ($iocSvcNames.Count -gt 0 -and (($iocSvcNames -contains $svcName.ToLowerInvariant()) -or ($effLeaf -ne '' -and ($iocSvcNames -contains $effLeaf))))

            $isMasqueradedSvc = (
                ($binPath -imatch '(?i)(^|\\)svchost\.exe$' -and (-not [string]::IsNullOrWhiteSpace($binPath)) -and $binPath -notmatch '(?i)^C:\\Windows\\System32\\svchost\.exe$') -or
                (Test-BHBrowserMasqueradePath -Path $effectiveTarget) -or
                ($iocSvcNames.Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($peOrigName) -and ($iocSvcNames -contains $peOrigName.ToLowerInvariant()))
            )

            # Caza de servicios sin depender del nombre:
            # Una ruta es sospechosa si reside en carpetas de usuario o temporales
            $isSuspiciousPath = (
                (-not [string]::IsNullOrWhiteSpace($effectiveTarget)) -and
                ($effectiveTarget -imatch 'temp|appdata|users\\|programdata') -and
                ($effectiveTarget -notmatch '(?i)^C:\\ProgramData\\Microsoft\\')
            )

            # Archivo inexistente o no firmado en ubicacion anomala (fuera de C:\Windows)
            $isAnomalousBinary = (
                (-not [string]::IsNullOrWhiteSpace($effectiveTarget)) -and
                ($isSuspiciousPath -or ($effectiveTarget -notmatch '(?i)^C:\\Windows\\')) -and
                ((-not $fileExists) -or ($sigInfo.Status -notin @('Valid', 'NotApplicable')))
            )

            # Criterio formal DFIR para residuos de desinstalacion:
            # Un servicio detenido ('Stopped') cuyo binario NO existe en disco (-not $fileExists),
            # que reside en carpetas de usuario o temporales pero sin coincidir con IOCs externos
            # ni invocar interpretes de comandos o scripts, constituye un residuo de software desinstalado
            # (ej. servicio auxiliar de aplicacion desinstalada), por lo que no califica como foco de investigacion activa.
            $isOrphanUninstalledRemnant = (
                (-not $fileExists) -and
                ($svc.State -ieq 'Stopped') -and
                (-not $isIocService) -and
                ($rawPath -inotmatch '\.cmd|\.bat|\.vbs|\.ps1|powershell|cmd\.exe')
            )

            $isFocus = if ($isOrphanUninstalledRemnant) {
                $false
            } else {
                (
                    $isAnomalousBinary -or
                    $isIocService -or
                    ($rawPath -imatch '\.cmd|\.bat|\.vbs|\.ps1') -or
                    ($isSuspiciousPath) -or
                    ($isMasqueradedSvc)
                )
            }

            $serviceList.Add([PSCustomObject]@{
                ServiceName        = $svcName
                DisplayName        = [string]$svc.DisplayName
                State              = [string]$svc.State
                StartMode          = [string]$svc.StartMode
                RawPathName        = if (-not [string]::IsNullOrWhiteSpace($serviceDllPath)) { ("{0} [ServiceDll={1}]" -f $rawPath, $serviceDllPath) } else { $rawPath }
                ResolvedBinaryPath = $effectiveTarget
                BinaryExists       = [bool]$fileExists
                StartAccount       = [string]$svc.StartName
                Dependencies       = $deps
                SignatureStatus    = $sigInfo.Status
                SignerSubject      = $sigInfo.SignerSubject
                ForensicFocusInterest = [bool]$isFocus
            })
          }
          catch {
              $null = Write-BHError -Code 'BH-1405' -AutoResolveCode -Context ([string]$svc.Name) -ErrorObject $_ -SilentConsole -AuditModule 'services' -TargetArtifact ("Service:{0}" -f $svc.Name) -RecordIncompleteCoverage
          }
        }

        # 2. Comparacion Cruzada Anti-Engano GUI/CLI: Buscar servicios ocultos en el Registro HKLM\SYSTEM\CurrentControlSet\Services que se esconden de Win32_Service
        $rawServicesHive = 'HKLM:\SYSTEM\CurrentControlSet\Services'
        if (Test-BHPath -LiteralPath $rawServicesHive) {
            $regServiceKeys = try {
                @(Get-ChildItem -LiteralPath $rawServicesHive -Force -ErrorAction Stop)
            }
            catch {
                $null = Write-BHError -Code 'BH-1408' -AutoResolveCode -Domain 'Registry' -Context $rawServicesHive -ErrorObject $_ -SilentConsole -AuditModule 'services' -TargetArtifact $rawServicesHive -RecordIncompleteCoverage
                @()
            }
            foreach ($rsk in $regServiceKeys) {
                $keyName = $rsk.PSChildName
                if ($seenServiceNames.ContainsKey($keyName.ToLowerInvariant())) { continue }

                $props = try {
                    Get-ItemProperty -LiteralPath $rsk.PSPath -ErrorAction Stop
                }
                catch {
                    $null = Write-BHError -Code 'BH-1408' -AutoResolveCode -Domain 'Registry' -Context $rsk.PSPath -ErrorObject $_ -SilentConsole -AuditModule 'services' -TargetArtifact $rsk.PSPath -RecordIncompleteCoverage
                    $null
                }
                if ($null -eq $props) { continue }
                $svcType = 0
                if ($props.PSObject.Properties.Match('Type').Count -gt 0) {
                    $tmpType = 0
                    if ([int]::TryParse([string]$props.Type, [ref]$tmpType)) { $svcType = $tmpType }
                }
                # Tipos 16 (0x10), 32 (0x20), 272 (0x110), 288 (0x120) corresponden a servicios Win32
                if ($svcType -in @(16, 32, 272, 288)) {
                    $rawImg = if ($props.PSObject.Properties.Match('ImagePath').Count -gt 0) { [System.Environment]::ExpandEnvironmentVariables([string]$props.ImagePath) } else { '' }
                    $resBin = Resolve-BHBinaryPathFromCommand -RawPathName $rawImg
                    $bExists = (-not [string]::IsNullOrWhiteSpace($resBin)) -and (Test-BHPath -LiteralPath $resBin -PathType Leaf)
                    $sigHidden = if ($bExists) { Get-BHFileSignatureInfo -FilePath $resBin } else { [PSCustomObject]@{ Status = 'HiddenOrMissing'; SignerSubject = '' } }

                    $serviceList.Add([PSCustomObject]@{
                        ServiceName        = ("{0} [OCULTO_EN_GUI_CLI]" -f $keyName)
                        DisplayName        = if ($props.PSObject.Properties.Match('DisplayName').Count -gt 0) { [string]$props.DisplayName } else { $keyName }
                        State              = 'HiddenFromSCM_PresentInRegistry'
                        StartMode          = if ($props.PSObject.Properties.Match('Start').Count -gt 0) { ("StartCode_{0}" -f $props.Start) } else { 'Unknown' }
                        RawPathName        = $rawImg
                        ResolvedBinaryPath = $resBin
                        BinaryExists       = [bool]$bExists
                        StartAccount       = if ($props.PSObject.Properties.Match('ObjectName').Count -gt 0) { [string]$props.ObjectName } else { 'LocalSystem' }
                        Dependencies       = 'DetectedViaDirectRegistryCrossView'
                        SignatureStatus    = $sigHidden.Status
                        SignerSubject      = $sigHidden.SignerSubject
                        ForensicFocusInterest = $true
                    })
                }
            }
        }

        $Script:BHSession.Services = @($serviceList)
        $null = Export-BHTxtAndCsv -Data @($serviceList) -BaseName '04_Services' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'services'

        Write-BHAuditEntry `
            -Module 'services' `
            -Function 'Get-BHServices' `
            -ActionRequested 'Recopilar servicios de Windows, cuentas, dependencias y firmas digitales' `
            -Status 'Completed' `
            -Result ("Servicios inventariados: {0}" -f $serviceList.Count)

        return @($serviceList)
    }
    catch {
        $errInfo = Write-BHError `
            -Code 'BH-1405' `
            -AutoResolveCode `
            -ErrorObject $_ `
            -SilentConsole `
            -AuditModule 'services' `
            -AuditFunction 'Get-BHServices' `
            -AuditAction 'Recopilar servicios de Windows' `
            -AuditStatus 'Failed'
        throw ("{0} Que hacer: {1} (Ver {2})" -f $errInfo.DisplayLine, $errInfo.Action, $errInfo.DocAnchor)
    }
}

function Get-BHDrivers {
    [CmdletBinding()]
    param()

    Write-BHAuditEntry `
        -Module 'services' `
        -Function 'Get-BHDrivers' `
        -ActionRequested 'Recopilar controladores (drivers) del sistema y verificar firmas digitales' `
        -Status 'Started'

    $driverList = New-Object System.Collections.Generic.List[PSObject]

    try {
        if ($Script:BHSession.UseSyntheticData) {
            $syn = Get-BHSyntheticState
            if ($null -ne $syn -and $null -ne $syn.Drivers) {
                foreach ($drv in $syn.Drivers) {
                    $driverList.Add([PSCustomObject]$drv)
                }
                $Script:BHSession.Drivers = @($driverList)
                $null = Export-BHTxtAndCsv -Data @($driverList) -BaseName '05_Drivers' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'services'

                Write-BHAuditEntry `
                    -Module 'services' `
                    -Function 'Get-BHDrivers' `
                    -ActionRequested 'Recopilar controladores del sistema (Modo Sintetico)' `
                    -Status 'Completed' `
                    -Result ("Controladores cargados: {0}" -f $driverList.Count)
                return @($driverList)
            }
            Invoke-BHThrowError -Code 'BH-1109' -Context 'Seccion Drivers ausente en el JSON sintetico' -AuditModule 'services' -AuditFunction 'Get-BHDrivers' -AuditAction 'Recopilar controladores del sistema (Modo Sintetico)'
        }

        $iocSvcNames = @(Get-BHIocNameSet)
        $wmiDrivers = try {
            @(Get-CimInstance -ClassName Win32_SystemDriver -ErrorAction Stop)
        }
        catch {
            $errDrv = Write-BHError -Code 'BH-1401' -AutoResolveCode -Context 'WMI:Win32_SystemDriver' -ErrorObject $_ -SilentConsole -AuditModule 'services' -AuditFunction 'Get-BHDrivers' -AuditAction 'Consultar Win32_SystemDriver' -AuditStatus 'Failed' -TargetArtifact 'WMI:Win32_SystemDriver' -RecordIncompleteCoverage
            throw ("{0} Que hacer: {1} (Ver {2})" -f $errDrv.DisplayLine, $errDrv.Action, $errDrv.DocAnchor)
        }
        foreach ($drv in $wmiDrivers) {
          try {
            $rawPath = [string]$drv.PathName
            $binPath = Resolve-BHBinaryPathFromCommand -RawPathName $rawPath
            $fileExists = (-not [string]::IsNullOrWhiteSpace($binPath)) -and (Test-BHPath -LiteralPath $binPath -PathType Leaf)
            $sigInfo = if ($fileExists) {
                Get-BHFileSignatureInfo -FilePath $binPath
            } else {
                [PSCustomObject]@{
                    Status        = if ([string]::IsNullOrWhiteSpace($binPath)) { 'EmptyPath' } else { 'FileNotFound' }
                    SignerSubject = ''
                }
            }

            $isSuspiciousDriverPath = (-not [string]::IsNullOrWhiteSpace($binPath)) -and ($binPath -imatch 'temp|appdata|users\\|programdata')
            $isNonStandardDriverDir = (-not [string]::IsNullOrWhiteSpace($binPath)) -and ($binPath -notmatch '(?i)^C:\\Windows\\System32\\drivers\\')
            $drvLeaf = ''
            if (-not [string]::IsNullOrWhiteSpace($binPath)) {
                try { $drvLeaf = [System.IO.Path]::GetFileName($binPath).ToLowerInvariant() }
                catch { $drvLeaf = ($binPath -split '[\\/]')[-1].ToLowerInvariant() }
            }
            $isCaseDriver = ($iocSvcNames.Count -gt 0 -and ($drvLeaf -ne '') -and ($iocSvcNames -contains $drvLeaf))
            # Un controlador presente en disco sin firma valida (ni siquiera de catalogo) es foco aunque este en System32\drivers
            $isUnsignedPresentDriver = ($fileExists -and $sigInfo.Status -in @('NotSigned', 'HashMismatch', 'NotTrusted'))

            $isFocus = (
                $isCaseDriver -or
                $isUnsignedPresentDriver -or
                $isSuspiciousDriverPath -or
                ($isNonStandardDriverDir -and (($sigInfo.Status -notin @('Valid', 'NotApplicable')) -or (-not $fileExists)))
            )

            $driverList.Add([PSCustomObject]@{
                DriverName         = [string]$drv.Name
                DisplayName        = [string]$drv.DisplayName
                State              = [string]$drv.State
                StartMode          = [string]$drv.StartMode
                DriverType         = [string]$drv.ServiceType
                RawPathName        = $rawPath
                ResolvedBinaryPath = $binPath
                BinaryExists       = [bool]$fileExists
                SignatureStatus    = $sigInfo.Status
                SignerSubject      = $sigInfo.SignerSubject
                ForensicFocusInterest = [bool]$isFocus
                AnalyticalNote     = if ($sigInfo.Status -ne 'Valid') { 'Controlador sin firma Authenticode directa o archivo ausente; verificar catalogo o posible camuflaje.' } else { 'Firmado' }
            })
          }
          catch {
              $null = Write-BHError -Code 'BH-1406' -AutoResolveCode -Context ([string]$drv.Name) -ErrorObject $_ -SilentConsole -AuditModule 'services' -TargetArtifact ("Driver:{0}" -f $drv.Name) -RecordIncompleteCoverage
          }
        }

        $Script:BHSession.Drivers = @($driverList)
        $null = Export-BHTxtAndCsv -Data @($driverList) -BaseName '05_Drivers' -DestinationDir $Script:BHSession.AcquisitionDir -ModuleName 'services'

        Write-BHAuditEntry `
            -Module 'services' `
            -Function 'Get-BHDrivers' `
            -ActionRequested 'Recopilar controladores (drivers) del sistema y verificar firmas digitales' `
            -Status 'Completed' `
            -Result ("Controladores inventariados: {0}" -f $driverList.Count)

        return @($driverList)
    }
    catch {
        $errInfo = Write-BHError `
            -Code 'BH-1406' `
            -AutoResolveCode `
            -ErrorObject $_ `
            -SilentConsole `
            -AuditModule 'services' `
            -AuditFunction 'Get-BHDrivers' `
            -AuditAction 'Recopilar controladores del sistema' `
            -AuditStatus 'Failed'
        throw ("{0} Que hacer: {1} (Ver {2})" -f $errInfo.DisplayLine, $errInfo.Action, $errInfo.DocAnchor)
    }
}
