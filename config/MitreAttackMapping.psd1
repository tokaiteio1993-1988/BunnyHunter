@{
    # =========================================================================
    # BUNNYHUNTER - MAPEO HEURISTICO DE TECNICAS MITRE ATT&CK (63 CATEGORIAS)
    # =========================================================================
    # AVISO DE CONTEXTO FORENSE:
    # Este mapeo es de caracter preliminar, orientativo y heuristico, confeccionado
    # para operaciones forenses en modo estrictamente offline (sin conexion externa).
    #
    # ESTADO FORMAL: PENDIENTE DE VALIDAR CONTRA ATTACK.MITRE.ORG
    #
    # Se emplean unicamente tecnicas principales consolidadas a nivel general (Txxxx)
    # evitando subtecnicas dudosas o dependientes de version de la matriz.
    # =========================================================================
    StatusNote   = 'mapeo orientativo, version ATT&CK usada: v17; revisar contra attack.mitre.org'
    Disclaimer   = 'mapeo orientativo, version ATT&CK usada: v17; revisar contra attack.mitre.org'
    GeneratedUtc = '2026-11-03T15:30:00Z'
    TotalMappings = 63

    Mappings = @(
        @{ CategoryId = 1;  TechniqueId = 'T1059'; TechniqueName = 'Command and Scripting Interpreter';          Tactic = 'Execution' },
        @{ CategoryId = 2;  TechniqueId = 'T1021'; TechniqueName = 'Remote Services';                             Tactic = 'Lateral Movement' },
        @{ CategoryId = 3;  TechniqueId = 'T1036'; TechniqueName = 'Masquerading';                                Tactic = 'Defense Evasion' },
        @{ CategoryId = 4;  TechniqueId = 'T1486'; TechniqueName = 'Data Encrypted for Impact';                   Tactic = 'Impact' },
        @{ CategoryId = 5;  TechniqueId = 'T1005'; TechniqueName = 'Data from Local System';                      Tactic = 'Collection' },
        @{ CategoryId = 6;  TechniqueId = 'T1036'; TechniqueName = 'Masquerading';                                Tactic = 'Defense Evasion' },
        @{ CategoryId = 7;  TechniqueId = 'T1014'; TechniqueName = 'Rootkit';                                     Tactic = 'Defense Evasion' },
        @{ CategoryId = 8;  TechniqueId = 'T1071'; TechniqueName = 'Application Layer Protocol';                  Tactic = 'Command and Control' },
        @{ CategoryId = 9;  TechniqueId = 'T1056'; TechniqueName = 'Input Capture';                               Tactic = 'Collection' },
        @{ CategoryId = 10; TechniqueId = 'T1113'; TechniqueName = 'Screen Capture';                              Tactic = 'Collection' },
        @{ CategoryId = 11; TechniqueId = 'T1005'; TechniqueName = 'Data from Local System';                      Tactic = 'Collection' },
        @{ CategoryId = 12; TechniqueId = 'T1003'; TechniqueName = 'OS Credential Dumping';                       Tactic = 'Credential Access' },
        @{ CategoryId = 13; TechniqueId = 'T1056'; TechniqueName = 'Input Capture';                               Tactic = 'Collection' },
        @{ CategoryId = 14; TechniqueId = 'T1071'; TechniqueName = 'Application Layer Protocol';                  Tactic = 'Command and Control' },
        @{ CategoryId = 15; TechniqueId = 'T1071'; TechniqueName = 'Application Layer Protocol';                  Tactic = 'Command and Control' },
        @{ CategoryId = 16; TechniqueId = 'T1105'; TechniqueName = 'Ingress Tool Transfer';                       Tactic = 'Command and Control' },
        @{ CategoryId = 17; TechniqueId = 'T1129'; TechniqueName = 'Shared Modules';                              Tactic = 'Execution' },
        @{ CategoryId = 18; TechniqueId = 'T1129'; TechniqueName = 'Shared Modules';                              Tactic = 'Execution' },
        @{ CategoryId = 19; TechniqueId = 'T1059'; TechniqueName = 'Command and Scripting Interpreter';          Tactic = 'Execution' },
        @{ CategoryId = 20; TechniqueId = 'T1496'; TechniqueName = 'Resource Hijacking';                          Tactic = 'Impact' },
        @{ CategoryId = 21; TechniqueId = 'T1485'; TechniqueName = 'Data Destruction';                           Tactic = 'Impact' },
        @{ CategoryId = 22; TechniqueId = 'T1485'; TechniqueName = 'Data Destruction';                           Tactic = 'Impact' },
        @{ CategoryId = 23; TechniqueId = 'T1036'; TechniqueName = 'Masquerading';                                Tactic = 'Defense Evasion' },
        @{ CategoryId = 24; TechniqueId = 'T1036'; TechniqueName = 'Masquerading';                                Tactic = 'Defense Evasion' },
        @{ CategoryId = 25; TechniqueId = 'T1036'; TechniqueName = 'Masquerading';                                Tactic = 'Defense Evasion' },
        @{ CategoryId = 26; TechniqueId = 'T1176'; TechniqueName = 'Software Extensions';                          Tactic = 'Persistence' },
        @{ CategoryId = 27; TechniqueId = 'T1539'; TechniqueName = 'Steal Web Session Cookie';                    Tactic = 'Credential Access' },
        @{ CategoryId = 28; TechniqueId = 'T1539'; TechniqueName = 'Steal Web Session Cookie';                    Tactic = 'Credential Access' },
        @{ CategoryId = 29; TechniqueId = 'T1115'; TechniqueName = 'Clipboard Data';                             Tactic = 'Collection' },
        @{ CategoryId = 30; TechniqueId = 'T1219'; TechniqueName = 'Remote Access Tools';                          Tactic = 'Command and Control' },
        @{ CategoryId = 31; TechniqueId = $null;   TechniqueName = 'Sin correspondencia directa';                 Tactic = 'Sin correspondencia directa' },
        @{ CategoryId = 32; TechniqueId = 'T1542'; TechniqueName = 'Pre-OS Boot';                                 Tactic = 'Defense Evasion' },
        @{ CategoryId = 33; TechniqueId = 'T1542'; TechniqueName = 'Pre-OS Boot';                                 Tactic = 'Defense Evasion' },
        @{ CategoryId = 34; TechniqueId = 'T1542'; TechniqueName = 'Pre-OS Boot';                                 Tactic = 'Defense Evasion' },
        @{ CategoryId = 35; TechniqueId = 'T1059'; TechniqueName = 'Command and Scripting Interpreter';          Tactic = 'Execution' },
        @{ CategoryId = 36; TechniqueId = 'T1059'; TechniqueName = 'Command and Scripting Interpreter';          Tactic = 'Execution' },
        @{ CategoryId = 37; TechniqueId = 'T1027'; TechniqueName = 'Obfuscated Files or Information';             Tactic = 'Defense Evasion' },
        @{ CategoryId = 38; TechniqueId = 'T1027'; TechniqueName = 'Obfuscated Files or Information';             Tactic = 'Defense Evasion' },
        @{ CategoryId = 39; TechniqueId = 'T1027'; TechniqueName = 'Obfuscated Files or Information';             Tactic = 'Defense Evasion' },
        @{ CategoryId = 40; TechniqueId = 'T1027'; TechniqueName = 'Obfuscated Files or Information';             Tactic = 'Defense Evasion' },
        @{ CategoryId = 41; TechniqueId = 'T1027'; TechniqueName = 'Obfuscated Files or Information';             Tactic = 'Defense Evasion' },
        @{ CategoryId = 42; TechniqueId = 'T1059'; TechniqueName = 'Command and Scripting Interpreter';          Tactic = 'Execution' },
        @{ CategoryId = 43; TechniqueId = 'T1059'; TechniqueName = 'Command and Scripting Interpreter';          Tactic = 'Execution' },
        @{ CategoryId = 44; TechniqueId = $null;   TechniqueName = 'Sin correspondencia directa';                 Tactic = 'Sin correspondencia directa' },
        @{ CategoryId = 45; TechniqueId = 'T1485'; TechniqueName = 'Data Destruction';                           Tactic = 'Impact' },
        @{ CategoryId = 46; TechniqueId = 'T1036'; TechniqueName = 'Masquerading';                                Tactic = 'Defense Evasion' },
        @{ CategoryId = 47; TechniqueId = 'T1027'; TechniqueName = 'Obfuscated Files or Information';             Tactic = 'Defense Evasion' },
        @{ CategoryId = 48; TechniqueId = 'T1562'; TechniqueName = 'Impair Defenses';                            Tactic = 'Defense Evasion' },
        @{ CategoryId = 49; TechniqueId = 'T1562'; TechniqueName = 'Impair Defenses';                            Tactic = 'Defense Evasion' },
        @{ CategoryId = 50; TechniqueId = 'T1068'; TechniqueName = 'Exploitation for Privilege Escalation';        Tactic = 'Privilege Escalation' },
        @{ CategoryId = 51; TechniqueId = $null;   TechniqueName = 'Sin correspondencia directa';                 Tactic = 'Sin correspondencia directa' },
        @{ CategoryId = 52; TechniqueId = 'T1005'; TechniqueName = 'Data from Local System';                      Tactic = 'Collection' },
        @{ CategoryId = 53; TechniqueId = 'T1005'; TechniqueName = 'Data from Local System';                      Tactic = 'Collection' },
        @{ CategoryId = 54; TechniqueId = $null;   TechniqueName = 'Sin correspondencia directa';                 Tactic = 'Sin correspondencia directa' },
        @{ CategoryId = 55; TechniqueId = $null;   TechniqueName = 'Sin correspondencia directa';                 Tactic = 'Sin correspondencia directa' },
        @{ CategoryId = 56; TechniqueId = $null;   TechniqueName = 'Sin correspondencia directa';                 Tactic = 'Sin correspondencia directa' },
        @{ CategoryId = 57; TechniqueId = $null;   TechniqueName = 'Sin correspondencia directa';                 Tactic = 'Sin correspondencia directa' },
        @{ CategoryId = 58; TechniqueId = $null;   TechniqueName = 'Sin correspondencia directa';                 Tactic = 'Sin correspondencia directa' },
        @{ CategoryId = 59; TechniqueId = $null;   TechniqueName = 'Sin correspondencia directa';                 Tactic = 'Sin correspondencia directa' },
        @{ CategoryId = 60; TechniqueId = $null;   TechniqueName = 'Sin correspondencia directa';                 Tactic = 'Sin correspondencia directa' },
        @{ CategoryId = 61; TechniqueId = 'T1566'; TechniqueName = 'Phishing';                                    Tactic = 'Initial Access' },
        @{ CategoryId = 62; TechniqueId = 'T1091'; TechniqueName = 'Replication Through Removable Media';         Tactic = 'Initial Access' },
        @{ CategoryId = 63; TechniqueId = 'T1071'; TechniqueName = 'Application Layer Protocol';                  Tactic = 'Command and Control' }
    )
}

