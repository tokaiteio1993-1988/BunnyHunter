@{
    ToolName        = 'BunnyHunter'
    ProjectAlias    = 'DFIR Toolkit'
    Version         = '1.1.0'
    PowerShellMin   = '5.1'

    # Restricciones estrictas de seguridad por defecto
    SafetyPolicy    = @{
        ReadOnlyByDefault        = $true
        AllowResponseActions     = $false
        AllowExternalConnections = $false
        AllowSampleExecution     = $false
        AllowDefenderChanges     = $false
        AllowRegistryChanges     = $false
        AllowServiceChanges      = $false
        AllowFirewallChanges     = $false
        AllowFileDeletion        = $false
    }

    # Tapa en el informe HTML contrasenas, claves de navegador, correos y tarjetas (las evidencias no se modifican)
    RedactSensitiveData   = $true

    # Tamano maximo (MB) de copia integra por archivo; por encima se guarda una huella parcial
    MaxPreservationSizeMB = 50

    # Indicadores forenses genericos. Los indicadores especificos de un incidente (hashes, rutas, procesos,
    # claves de Registro y endpoints) se aportan con -ExternalIocFilePath (ver config\BunnyHunter_Sample_IOCs.psd1).
    ForensicIndicators = @{
        # Hashes SHA-256 conocidos a cazar aunque cambien de nombre y carpeta (opcional)
        KnownMalwareSha256Hashes   = @()
        # Rutas concretas que deben analizarse siempre en la opcion [6] (opcional)
        AdditionalKnownArtifacts   = @()
        # Puertos TCP vigilados. Un socket en estos puertos solo se califica como foco si el proceso propietario
        # esta sin firmar, enmascarado, oculto o en ruta de usuario (nunca por el numero de puerto por si solo).
        # Lista vacia = triaje agnostico de puertos; anada los puertos de interes de su investigacion.
        TargetPortsTCP           = @()
    }
}
