# Fichero declarativo de ejemplo de Indicadores de Compromiso (IOCs) externos para BunnyHunter (DFIR Toolkit).
# Todos los valores son ficticios: hashes de ejemplo, direcciones IP de documentacion (RFC 5737) y rutas inventadas.
@{
    Metadata = @{
        CaseId      = 'CASE-EJEMPLO-0001'
        Description = 'Plantilla declarativa de ejemplo de IOCs externos validados para BunnyHunter'
        Author      = 'Equipo DFIR'
        Version     = '1.0'
        Date        = '2026-12-01'
    }

    Sha256Hashes = @(
        '0000000000000000000000000000000000000000000000000000000000000001'
        '0000000000000000000000000000000000000000000000000000000000000002'
    )

    FilePaths = @(
        'C:\Users\usuario_estandar\AppData\Local\SyncHelper\synchelper.exe'
        'C:\Users\usuario_estandar\AppData\Roaming\Microsoft\EdgeUpdate\edge_update.exe'
        'C:\Users\usuario_estandar\AppData\Local\Temp\env_refresh.cmd'
    )

    ProcessNames = @(
        'synchelper.exe'
        'netsync_host.exe'
    )

    RegistryKeys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\SyncHelperUpdater'
        'HKLM:\SYSTEM\CurrentControlSet\Services\NetSyncCacheSvc'
    )

    NetworkEndpoints = @(
        '198.51.100.44:443'
        '203.0.113.88:8080'
        '198.51.100.99:9001'
    )
}
