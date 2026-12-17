@{
    # Perfiles de caso. Se eligen con -CaseProfile <Nombre> o con la opcion [PERFIL] del menu.
    # Default no aporta ningun dato propio: todo el informe sale de lo observado en la sesion.
    #
    # ReportedSymptoms : lo que cuenta el usuario afectado. Se muestra aparte y marcado como NO VERIFICADO.
    # TargetPortsTCP   : puertos de interes del caso (se suman a los de BunnyHunter.Config.psd1).
    # Hypotheses       : hipotesis del caso para la seccion 24 (Item, State, Why).
    Profiles = @{
        Default = @{
            Description      = 'Perfil generico para cualquier caso de malware en Windows'
            ReportedSymptoms = @()
            TargetPortsTCP   = @()
            Hypotheses       = @()
        }
    }
}
