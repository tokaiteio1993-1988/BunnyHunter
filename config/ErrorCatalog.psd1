@{
    # Catalogo declarativo de codigos de error de BunnyHunter (DFIR Toolkit).
    # Mantener estrictamente en ASCII de 7 bits (PowerShell 5.1 sin BOM).
    # Documentacion completa para usuarios en ERRORS.md.
    Version = '1.0.0'
    DocFile = 'ERRORS.md'
    Errors  = @{
        # =====================================================================
        # BH-10xx: Arranque, entorno Windows, PowerShell, .NET y permisos
        # =====================================================================
        'BH-1001' = @{
            Category = 'Arranque y entorno'
            Severity = 'Critical'
            Title    = 'Archivo critico del nucleo no encontrado'
            Message  = 'Falta un archivo esencial de src\core\ y BunnyHunter no puede iniciar.'
            Action   = 'Verifique que la carpeta del proyecto este completa y vuelva a descargar o clonar el repositorio.'
        }
        'BH-1002' = @{
            Category = 'Arranque y entorno'
            Severity = 'Warning'
            Title    = 'Modulo forense ausente en disco'
            Message  = 'Uno de los modulos de src\modules\ no se encuentra en disco; esa parte del analisis quedara omitida.'
            Action   = 'Compruebe si un antivirus puso en cuarentena el archivo o restaure la carpeta src\modules\ desde una copia confiable.'
        }
        'BH-1003' = @{
            Category = 'Arranque y entorno'
            Severity = 'Warning'
            Title    = 'Error al calcular la linea base SHA-256 previa a la carga'
            Message  = 'No se pudo calcular el hash SHA-256 inicial de uno o mas archivos del propio toolkit antes de cargarlos.'
            Action   = 'Compruebe permisos de lectura o bloqueos en la carpeta de BunnyHunter y ejecute desde una ubicacion confiable.'
        }
        'BH-1004' = @{
            Category = 'Arranque y entorno'
            Severity = 'Critical'
            Title    = 'Firma Authenticode invalida antes de cargar'
            Message  = 'Un archivo del proyecto tiene una firma digital danada, manipulada o rechazada por Windows.'
            Action   = 'Detenga el analisis, verifique los hashes con docs\file_manifest.sha256 desde un equipo limpio y no confie en esta copia.'
        }
        'BH-1005' = @{
            Category = 'Arranque y entorno'
            Severity = 'Error'
            Title    = 'Modo de lenguaje restringido (Constrained Language Mode)'
            Message  = 'PowerShell esta en modo restringido (AppLocker/WDAC) y bloquea llamadas .NET o compilacion C#.'
            Action   = 'Ejecute BunnyHunter desde una sesion autorizada en FullLanguage o revise las directivas de control de aplicaciones.'
        }
        'BH-1006' = @{
            Category = 'Arranque y entorno'
            Severity = 'Error'
            Title    = 'Version de .NET Framework insuficiente para PBKDF2-SHA256'
            Message  = 'El sistema no dispone de .NET Framework 4.7.2 o superior, necesario para derivar claves PBKDF2-HMAC-SHA256.'
            Action   = 'Actualice .NET Framework a la version 4.7.2 o superior, o analice/descifre el contenedor en un equipo con Windows 10/11 actualizado.'
        }
        'BH-1007' = @{
            Category = 'Arranque y entorno'
            Severity = 'Error'
            Title    = 'Directiva FIPS de Windows bloquea el motor criptografico'
            Message  = 'La politica FIPS del equipo impide instanciar el proveedor criptografico administrado de .NET.'
            Action   = 'Revise la directiva de algoritmos compatibles con FIPS en este equipo o realice el cifrado/verificacion desde una estacion de analisis.'
        }
        'BH-1008' = @{
            Category = 'Arranque y entorno'
            Severity = 'Warning'
            Title    = 'Permisos insuficientes (sin privilegios de Administrador)'
            Message  = 'La operacion requiere privilegios de Administrador y se ha denegado o limitado la visibilidad.'
            Action   = 'Cierre la consola y vuelva a abrir PowerShell como Administrador para obtener visibilidad completa o ejecutar mitigaciones.'
        }
        'BH-1009' = @{
            Category = 'Arranque y entorno'
            Severity = 'Error'
            Title    = 'Variable de entorno critica de Windows ausente'
            Message  = 'Una variable del sistema (SystemRoot, USERPROFILE, APPDATA o ProgramData) no esta definida o esta vacia.'
            Action   = 'Ejecute BunnyHunter desde una sesion de usuario normal o de administrador con entorno Windows completo (no un entorno minimo sin variables).'
        }
        'BH-1010' = @{
            Category = 'Arranque y entorno'
            Severity = 'Warning'
            Title    = 'Comando o modulo de Windows no disponible'
            Message  = 'Un cmdlet o modulo nativo de Windows no existe en esta edicion del sistema operativo.'
            Action   = 'Esta comprobacion se omite y queda registrada en cobertura incompleta; revise manualmente si usa Windows 7 o Server Core.'
        }
        'BH-1011' = @{
            Category = 'Arranque y entorno'
            Severity = 'Error'
            Title    = 'No se puede pedir entrada interactiva en esta consola'
            Message  = 'La sesion se ejecuta en modo no interactivo y no admite solicitudes por teclado (Read-Host).'
            Action   = 'Proporcione los parametros por linea de comandos (por ejemplo -VaultPassword) o ejecute en una consola PowerShell interactiva.'
        }
        'BH-1012' = @{
            Category = 'Arranque y entorno'
            Severity = 'Warning'
            Title    = 'Calculador rapido de entropia C# no disponible'
            Message  = 'No se pudo compilar FastEntropy en memoria; BunnyHunter usa automaticamente el calculador en PowerShell puro.'
            Action   = 'No requiere intervencion: el analisis continua con los mismos resultados, aunque algo mas lento en archivos grandes.'
        }

        # =====================================================================
        # BH-11xx: Configuracion, perfiles, catalogos .psd1, IOCs y sinteticos
        # =====================================================================
        'BH-1101' = @{
            Category = 'Configuracion y catalogos'
            Severity = 'Warning'
            Title    = 'Archivo de configuracion principal ausente o danado'
            Message  = 'No se pudo cargar config\BunnyHunter.Config.psd1; se aplican los valores seguros por defecto.'
            Action   = 'Revise la sintaxis del archivo config\BunnyHunter.Config.psd1 o restaurelo desde el repositorio oficial.'
        }
        'BH-1102' = @{
            Category = 'Configuracion y catalogos'
            Severity = 'Warning'
            Title    = 'Archivo de perfiles de caso ausente o invalido'
            Message  = 'No se pudo cargar config\CaseProfiles.psd1; solo estara disponible el perfil generico Default.'
            Action   = 'Verifique que config\CaseProfiles.psd1 existe y mantiene una tabla hash declarativa valida bajo la clave Profiles.'
        }
        'BH-1103' = @{
            Category = 'Configuracion y catalogos'
            Severity = 'Warning'
            Title    = 'Perfil de caso no encontrado'
            Message  = 'El nombre de perfil indicado no existe en config\CaseProfiles.psd1; se usa Default.'
            Action   = 'Use la opcion [PERFIL] del menu o revise los nombres disponibles en config\CaseProfiles.psd1.'
        }
        'BH-1104' = @{
            Category = 'Configuracion y catalogos'
            Severity = 'Error'
            Title    = 'Archivo de IOCs externos no encontrado'
            Message  = 'La ruta indicada en -ExternalIocFilePath no existe en disco.'
            Action   = 'Compruebe la ruta del archivo .psd1 de IOCs (puede usar config\BunnyHunter_Sample_IOCs.psd1 como plantilla).'
        }
        'BH-1105' = @{
            Category = 'Configuracion y catalogos'
            Severity = 'Error'
            Title    = 'Archivo de IOCs externos demasiado grande o extension no valida'
            Message  = 'El archivo de IOCs debe tener extension .psd1 y no superar el limite de 5 MB.'
            Action   = 'Guarde sus indicadores en un archivo .psd1 declarativo de menos de 5 MB.'
        }
        'BH-1106' = @{
            Category = 'Configuracion y catalogos'
            Severity = 'Error'
            Title    = 'Archivo de IOCs externos danado o no declarativo'
            Message  = 'No se pudo analizar el archivo de IOCs externos con Import-PowerShellDataFile o su raiz no es una tabla hash.'
            Action   = 'Corrija la sintaxis del .psd1 sin incluir codigo ejecutable y comparelo con config\BunnyHunter_Sample_IOCs.psd1.'
        }
        'BH-1107' = @{
            Category = 'Configuracion y catalogos'
            Severity = 'Warning'
            Title    = 'Indicadores rechazados en el archivo de IOCs externos'
            Message  = 'Uno o mas IOCs tenian formato invalido (hashes que no son SHA-256, rutas ilegales o claves desconocidas) y fueron descartados.'
            Action   = 'Revise los detalles en audit\audit_log.txt y corrija el formato de las entradas rechazadas en su archivo .psd1.'
        }
        'BH-1108' = @{
            Category = 'Configuracion y catalogos'
            Severity = 'Critical'
            Title    = 'Archivo de datos sinteticos no encontrado'
            Message  = 'Se solicito -UseSyntheticData pero no existe el archivo JSON; ejecucion detenida para no analizar el equipo real.'
            Action   = 'Verifique la ruta en -SyntheticDataPath o compruebe que tests\SyntheticData\MockSystemState.json esta presente.'
        }
        'BH-1109' = @{
            Category = 'Configuracion y catalogos'
            Severity = 'Error'
            Title    = 'Archivo JSON de datos sinteticos danado o incompleto'
            Message  = 'El archivo JSON de simulacion no es valido o faltan secciones esperadas; no se consultara el sistema real.'
            Action   = 'Valide la sintaxis JSON y la estructura del escenario respecto a tests\SyntheticData\MockSystemState.json.'
        }
        'BH-1110' = @{
            Category = 'Configuracion y catalogos'
            Severity = 'Warning'
            Title    = 'Catalogo de firmas de comportamiento ausente o danado'
            Message  = 'No se pudo cargar config\BehaviorSignatures.psd1; no se podran evaluar comportamientos de scripts.'
            Action   = 'Restaure o corrija config\BehaviorSignatures.psd1 y repita el analisis de archivos [6].'
        }
        'BH-1111' = @{
            Category = 'Configuracion y catalogos'
            Severity = 'Warning'
            Title    = 'Catalogo de herramientas de paquetes ausente o danado'
            Message  = 'No se pudo cargar config\PacketToolsCatalog.psd1; se omite la deteccion de herramientas de paquetes.'
            Action   = 'Restaure o corrija config\PacketToolsCatalog.psd1 y ejecute de nuevo la opcion [4].'
        }
        'BH-1112' = @{
            Category = 'Configuracion y catalogos'
            Severity = 'Warning'
            Title    = 'Taxonomia de 63 categorias ausente o danada'
            Message  = 'No se pudo cargar config\MalwareTaxonomy63.psd1; se usa el catalogo interno de respaldo.'
            Action   = 'Restaure config\MalwareTaxonomy63.psd1 desde una copia integra del repositorio.'
        }
        'BH-1113' = @{
            Category = 'Configuracion y catalogos'
            Severity = 'Warning'
            Title    = 'Mapeo MITRE ATT&CK ausente o danado'
            Message  = 'No se pudo cargar config\MitreAttackMapping.psd1; las categorias se mostraran sin correspondencia MITRE.'
            Action   = 'Restaure o corrija config\MitreAttackMapping.psd1 desde el repositorio.'
        }
        'BH-1114' = @{
            Category = 'Configuracion y catalogos'
            Severity = 'Warning'
            Title    = 'Catalogo de mensajes de error ausente o danado'
            Message  = 'No se pudo cargar config\ErrorCatalog.psd1; se usan los mensajes minimos integrados.'
            Action   = 'Restaure config\ErrorCatalog.psd1 desde una copia integra del repositorio.'
        }
        'BH-1115' = @{
            Category = 'Configuracion y catalogos'
            Severity = 'Warning'
            Title    = 'Catalogo de patrones de desofuscacion ausente o danado'
            Message  = 'No se pudo cargar config\DeobfuscationPatterns.psd1; parte de las detecciones de desofuscacion quedaran reducidas.'
            Action   = 'Restaure o corrija config\DeobfuscationPatterns.psd1 desde el repositorio y repita el analisis de archivos [6].'
        }

        # =====================================================================
        # BH-12xx: Sesion, menu interactivo, anexos y auditoria
        # =====================================================================
        'BH-1201' = @{
            Category = 'Sesion y menu'
            Severity = 'Error'
            Title    = 'Sesion de BunnyHunter no inicializada'
            Message  = 'Se intento invocar una funcion forense antes de inicializar la sesion ($Script:BHSession).'
            Action   = 'Inicie BunnyHunter desde .\BunnyHunter.ps1 o llame primero a Initialize-BunnyHunterSession.'
        }
        'BH-1202' = @{
            Category = 'Sesion y menu'
            Severity = 'Warning'
            Title    = 'Opcion de menu no valida'
            Message  = 'El valor introducido no corresponde a ninguna opcion valida del menu.'
            Action   = 'Introduzca un numero entre 0 y 15, o bien AUTO, PERFIL, RT o BLINDAR.'
        }
        'BH-1203' = @{
            Category = 'Sesion y menu'
            Severity = 'Warning'
            Title    = 'Opciones de mitigacion bloqueadas por politica de solo lectura'
            Message  = 'Las opciones [11] Contencion y [12] Remediacion modifican el sistema y estan deshabilitadas por defecto.'
            Action   = 'Reinicie BunnyHunter con el parametro -AllowResponseActions solo cuando necesite aplicar cambios autorizados.'
        }
        'BH-1204' = @{
            Category = 'Sesion y menu'
            Severity = 'Critical'
            Title    = 'No se pudo crear la carpeta de resultados de la sesion'
            Message  = 'No se pudieron crear las carpetas de salida en output\ (permisos, unidad de solo lectura o disco lleno).'
            Action   = 'Ejecute BunnyHunter desde una unidad con permisos de escritura y espacio libre suficiente.'
        }
        'BH-1205' = @{
            Category = 'Sesion y menu'
            Severity = 'Warning'
            Title    = 'No se pudo inicializar o escribir la bitacora de auditoria'
            Message  = 'Fallo la creacion o escritura en disco de audit_log (JSONL/CSV/TXT); los eventos siguen solo en memoria.'
            Action   = 'Compruebe permisos de escritura, espacio libre en disco y que ningun programa bloquee la carpeta audit\.'
        }
        'BH-1206' = @{
            Category = 'Sesion y menu'
            Severity = 'Warning'
            Title    = 'Paso omitido en el flujo automatico [AUTO]'
            Message  = 'Un modulo o funcion requerida por [AUTO] no esta cargada en la sesion y el paso se ha omitido.'
            Action   = 'Compruebe la integridad de src\modules\ y reinicie BunnyHunter desde .\BunnyHunter.ps1.'
        }
        'BH-1207' = @{
            Category = 'Sesion y menu'
            Severity = 'Error'
            Title    = 'Error al consultar la bitacora de auditoria'
            Message  = 'No se pudieron mostrar las entradas de auditoria de la sesion actual.'
            Action   = 'Consulte directamente los archivos en output\Session_*\audit\audit_log.txt o audit_log.jsonl.'
        }
        'BH-1208' = @{
            Category = 'Sesion y menu'
            Severity = 'Error'
            Title    = 'Error al adjuntar anexo del tecnico'
            Message  = 'El archivo de anexo no existe, esta bloqueado, fallo su copia o no supero la comprobacion SHA-256.'
            Action   = 'Verifique la ruta, cierre programas que bloqueen el archivo y vuelva a adjuntarlo con [15] o desde el informe HTML.'
        }
        'BH-1209' = @{
            Category = 'Sesion y menu'
            Severity = 'Error'
            Title    = 'Error inesperado en una opcion del menu'
            Message  = 'Se produjo una excepcion no prevista durante la ejecucion de la opcion seleccionada.'
            Action   = 'Revise el detalle tecnico en audit\audit_log.txt (opcion [10]) y, si persiste, abra una incidencia con este codigo y sin datos personales.'
        }

        # =====================================================================
        # BH-13xx: Sistema de archivos, rutas, bloqueos, disco y exportacion
        # =====================================================================
        'BH-1301' = @{
            Category = 'Archivos y disco'
            Severity = 'Warning'
            Title    = 'Archivo o carpeta no encontrado en disco'
            Message  = 'El elemento indicado no existe o desaparecio durante el analisis (eliminado o puesto en cuarentena por un antivirus).'
            Action   = 'Compruebe el historial del antivirus o de Autoruns; el artefacto queda anotado como ausente en la evidencia.'
        }
        'BH-1302' = @{
            Category = 'Archivos y disco'
            Severity = 'Warning'
            Title    = 'Acceso denegado a archivo o carpeta'
            Message  = 'Windows denego el acceso de lectura o listado a la ruta indicada por permisos NTFS o proteccion del sistema.'
            Action   = 'Ejecute PowerShell como Administrador; si es una carpeta protegida del sistema o de otro usuario, queda anotada en cobertura incompleta.'
        }
        'BH-1303' = @{
            Category = 'Archivos y disco'
            Severity = 'Warning'
            Title    = 'Archivo bloqueado por otro proceso o antivirus'
            Message  = 'No se pudo abrir el archivo porque esta bloqueado en exclusiva por un proceso activo o por el antivirus.'
            Action   = 'Cierre la aplicacion que lo usa o, en respuesta controlada, detenga el proceso antes de repetir la lectura/copia.'
        }
        'BH-1304' = @{
            Category = 'Archivos y disco'
            Severity = 'Warning'
            Title    = 'Ruta demasiado larga (> 260 caracteres)'
            Message  = 'La ruta supera el limite MAX_PATH de 260 caracteres de Windows PowerShell 5.1 / .NET Framework.'
            Action   = 'Si necesita analizar ese archivo, inspeccionelo con herramientas con soporte de rutas largas o desde una imagen forense externa.'
        }
        'BH-1305' = @{
            Category = 'Archivos y disco'
            Severity = 'Warning'
            Title    = 'Ruta con caracteres no validos'
            Message  = 'La ruta contiene caracteres ilegales para el sistema de archivos de Windows (comillas, comodin o caracteres de control).'
            Action   = 'Verifique la ruta introducida o la cadena extraida del script; el elemento se omite de forma segura.'
        }
        'BH-1306' = @{
            Category = 'Archivos y disco'
            Severity = 'Error'
            Title    = 'Disco lleno o destino de solo lectura'
            Message  = 'No se pudo escribir el archivo porque no hay espacio libre en disco o la unidad destino es de solo lectura.'
            Action   = 'Libere espacio en disco, use -NoPreservation o ejecute BunnyHunter en una unidad con espacio y escritura.'
        }
        'BH-1307' = @{
            Category = 'Archivos y disco'
            Severity = 'Warning'
            Title    = 'Error al exportar resultados CSV/TXT'
            Message  = 'No se pudo guardar uno de los ficheros CSV o TXT en acquisition\; los datos permanecen en memoria para esta sesion.'
            Action   = 'Compruebe espacio en disco y permisos en output\Session_*\acquisition\, y verifique que el CSV no este abierto en Excel.'
        }
        'BH-1308' = @{
            Category = 'Archivos y disco'
            Severity = 'Warning'
            Title    = 'Recorrido de directorios parcial o limite alcanzado'
            Message  = 'Algunas subcarpetas no se pudieron abrir o se alcanzo el limite maximo de directorios escaneados.'
            Action   = 'Revise la seccion 5.1 (Cobertura incompleta) del informe para ver que rutas quedaron sin inspeccionar.'
        }
        'BH-1309' = @{
            Category = 'Archivos y disco'
            Severity = 'Warning'
            Title    = 'Archivo en la nube (OneDrive) omitido'
            Message  = 'Se omitio un archivo alojado solo en la nube para evitar descargas automaticas desde Internet.'
            Action   = 'Si desea analizarlo, descarguelo manualmente en un entorno controlado antes de repetir el analisis.'
        }
        'BH-1310' = @{
            Category = 'Archivos y disco'
            Severity = 'Warning'
            Title    = 'No se pudo cambiar o verificar el atributo del archivo'
            Message  = 'No se pudo aplicar o retirar el atributo de archivo (+R / Normal) o la comprobacion posterior no coincidio.'
            Action   = 'Compruebe permisos NTFS, que el archivo no este en uso y que la unidad admita atributos de solo lectura.'
        }

        # =====================================================================
        # BH-14xx: Adquisicion del sistema (WMI, procesos, servicios, registro, RT)
        # =====================================================================
        'BH-1401' = @{
            Category = 'Adquisicion del sistema'
            Severity = 'Error'
            Title    = 'Servicio WMI/CIM (Winmgmt) no disponible o con errores'
            Message  = 'Fallo una consulta CIM/WMI al sistema operativo porque el servicio Winmgmt esta detenido, danado o restringido.'
            Action   = 'Compruebe el estado del servicio Winmgmt (Instrumental de administracion de Windows) y ejecute como Administrador.'
        }
        'BH-1402' = @{
            Category = 'Adquisicion del sistema'
            Severity = 'Error'
            Title    = 'Error al recopilar el inventario del sistema'
            Message  = 'No se pudo obtener toda la informacion basica del equipo (SO, hardware, BIOS o unidades).'
            Action   = 'Verifique el servicio WMI/CIM y los permisos de sesion; los datos parciales obtenidos se conservan si es posible.'
        }
        'BH-1403' = @{
            Category = 'Adquisicion del sistema'
            Severity = 'Warning'
            Title    = 'Error al investigar vector de entrada, SMB o cache ARP'
            Message  = 'Una o mas fuentes del paso [2] (Descargas, carpetas dinamicas, recursos SMB o vecinos ARP) fallaron parcialmente.'
            Action   = 'Revise la tabla de cobertura incompleta en el informe y ejecute como Administrador para acceder a todas las rutas.'
        }
        'BH-1404' = @{
            Category = 'Adquisicion del sistema'
            Severity = 'Warning'
            Title    = 'Error al inspeccionar procesos activos o propietarios'
            Message  = 'No se pudieron leer todos los procesos, sus rutas/lineas de comandos o sus cuentas propietarias.'
            Action   = 'Ejecute PowerShell como Administrador; algunos procesos protegidos del sistema (PPL) restringen su consulta por diseno.'
        }
        'BH-1405' = @{
            Category = 'Adquisicion del sistema'
            Severity = 'Warning'
            Title    = 'Error al consultar servicios de Windows o el SCM'
            Message  = 'No se pudieron leer todos los servicios, sus dependencias, ServiceDll o el cruce directo con el Registro.'
            Action   = 'Ejecute como Administrador y compruebe el estado de WMI y del Administrador de control de servicios (SCM).'
        }
        'BH-1406' = @{
            Category = 'Adquisicion del sistema'
            Severity = 'Warning'
            Title    = 'Error al consultar controladores del kernel (.sys)'
            Message  = 'No se pudieron enumerar o perfilar completamente los controladores del sistema.'
            Action   = 'Ejecute como Administrador y verifique que el servicio WMI/CIM funciona correctamente.'
        }
        'BH-1407' = @{
            Category = 'Adquisicion del sistema'
            Severity = 'Warning'
            Title    = 'Error parcial al inspeccionar mecanismos de persistencia'
            Message  = 'No se pudo leer alguna fuente de persistencia (Run/RunOnce, Inicio, tareas programadas, Winlogon, IFEO o WMI).'
            Action   = 'Ejecute como Administrador (necesario para suscripciones WMI root/subscription y tareas elevadas) y revise cobertura incompleta.'
        }
        'BH-1408' = @{
            Category = 'Adquisicion del sistema'
            Severity = 'Warning'
            Title    = 'Error al leer el Registro de Windows'
            Message  = 'No se pudo consultar una clave o valor del Registro por permisos insuficientes o error de acceso.'
            Action   = 'Ejecute PowerShell como Administrador; si la clave esta protegida por el sistema, queda registrada en cobertura incompleta.'
        }
        'BH-1409' = @{
            Category = 'Adquisicion del sistema'
            Severity = 'Warning'
            Title    = 'Error o interrupcion en el Radar en Tiempo Real [RT]'
            Message  = 'La vigilancia en tiempo real sufrio un error de sondeo o fue interrumpida; los eventos previos se intentan conservar.'
            Action   = 'Compruebe que WMI y NetTCPIP esten operativos y revise el archivo 03B_RealTimeMonitorEvents.csv si se exporto.'
        }

        # =====================================================================
        # BH-15xx: Red, DNS, Cortafuegos, Defender, Eventos y PacketTools
        # =====================================================================
        'BH-1501' = @{
            Category = 'Red, defensas y eventos'
            Severity = 'Warning'
            Title    = 'Error al consultar conexiones TCP o sus procesos'
            Message  = 'No se pudieron obtener todas las conexiones TCP activas o resolver el ejecutable propietario de algun socket.'
            Action   = 'Ejecute como Administrador y compruebe que el modulo NetTCPIP funciona en esta version de Windows.'
        }
        'BH-1502' = @{
            Category = 'Red, defensas y eventos'
            Severity = 'Warning'
            Title    = 'Error al consultar la cache DNS local'
            Message  = 'No se pudo leer la cache DNS (el servicio Cliente DNS esta detenido o falta el modulo DnsClient).'
            Action   = 'Verifique si el servicio Dnscache esta en ejecucion; el resto del analisis de red continua con normalidad.'
        }
        'BH-1503' = @{
            Category = 'Red, defensas y eventos'
            Severity = 'Warning'
            Title    = 'Error al consultar el Cortafuegos de Windows'
            Message  = 'No se pudieron leer los perfiles o reglas del cortafuegos (servicios MpsSvc/BFE detenidos, falta NetSecurity o sin permisos).'
            Action   = 'Compruebe el estado del servicio Windows Defender Firewall (MpsSvc) y ejecute como Administrador.'
        }
        'BH-1504' = @{
            Category = 'Red, defensas y eventos'
            Severity = 'Warning'
            Title    = 'Error al consultar Microsoft Defender'
            Message  = 'No se pudo obtener el estado, preferencias o historial de amenazas de Microsoft Defender.'
            Action   = 'Compruebe si el equipo usa otro antivirus, si el servicio WinDefend esta detenido o si faltan permisos de Administrador.'
        }
        'BH-1505' = @{
            Category = 'Red, defensas y eventos'
            Severity = 'Warning'
            Title    = 'Exclusiones de Microsoft Defender ocultas sin Administrador'
            Message  = 'Windows restringe la lectura de exclusiones de Microsoft Defender a cuentas sin privilegios de Administrador.'
            Action   = 'Vuelva a ejecutar BunnyHunter en una consola PowerShell abierta como Administrador para inspeccionar exclusiones.'
        }
        'BH-1506' = @{
            Category = 'Red, defensas y eventos'
            Severity = 'Warning'
            Title    = 'Error al leer registros de eventos de Windows'
            Message  = 'No se pudo leer un canal de eventos (servicio EventLog detenido, canal deshabilitado o falta permiso para Security).'
            Action   = 'Ejecute como Administrador para leer el canal Security (4688/4697) y verifique que el servicio Registro de eventos esta activo.'
        }
        'BH-1507' = @{
            Category = 'Red, defensas y eventos'
            Severity = 'Warning'
            Title    = 'Error parcial al buscar herramientas de paquetes'
            Message  = 'Una fuente de inspeccion de herramientas de red/paquetes (Prefetch, BAM, UserAssist, historial o drivers) no se pudo leer.'
            Action   = 'Ejecute como Administrador para acceder a Prefetch/BAM/Security; las demas fuentes se analizan igualmente.'
        }
        'BH-1508' = @{
            Category = 'Red, defensas y eventos'
            Severity = 'Warning'
            Title    = 'Error al inspeccionar indicadores de Docker o IA local'
            Message  = 'No se pudo completar la revision preventiva de canales de IA/LLM o carpetas de Docker.'
            Action   = 'Revise el detalle en audit\audit_log.txt; la comprobacion preventiva se marca como incompleta.'
        }

        # =====================================================================
        # BH-16xx: Analisis estatico de archivos y motor de desofuscacion
        # =====================================================================
        'BH-1601' = @{
            Category = 'Analisis de archivos y scripts'
            Severity = 'Warning'
            Title    = 'No se pudo calcular el hash SHA-256 del archivo'
            Message  = 'Fallo la lectura para calcular el hash SHA-256 (archivo bloqueado, sin permisos, ausente o ruta > 260 caracteres).'
            Action   = 'Compruebe si el archivo sigue en disco o esta bloqueado por otro proceso; queda registrado en cobertura incompleta.'
        }
        'BH-1602' = @{
            Category = 'Analisis de archivos y scripts'
            Severity = 'Warning'
            Title    = 'Error al verificar la firma digital Authenticode'
            Message  = 'No se pudo inspeccionar la firma digital del binario (error de lectura o servicio CryptSvc no disponible).'
            Action   = 'No asuma que el archivo no tiene firma solo por este error; verifique el servicio CryptSvc y compruebe el archivo manualmente.'
        }
        'BH-1603' = @{
            Category = 'Analisis de archivos y scripts'
            Severity = 'Warning'
            Title    = 'Error al analizar cabecera PE o entropia del archivo'
            Message  = 'No se pudo leer la cabecera binaria, el diseno de secciones PE o calcular la entropia de Shannon.'
            Action   = 'El archivo puede estar bloqueado, truncado o danado; preserve una copia desde un entorno externo si es sospechoso.'
        }
        'BH-1604' = @{
            Category = 'Analisis de archivos y scripts'
            Severity = 'Warning'
            Title    = 'Error al evaluar manipulacion temporal (Timestomping)'
            Message  = 'No se pudieron comprobar todas las referencias de fecha/hora NTFS o binarios de referencia del sistema.'
            Action   = 'Revise las fechas del archivo manualmente y tenga en cuenta esta limitacion en la seccion de cobertura incompleta.'
        }
        'BH-1605' = @{
            Category = 'Analisis de archivos y scripts'
            Severity = 'Warning'
            Title    = 'Error al leer texto de script o acceso directo .lnk'
            Message  = 'No se pudo leer el contenido de un script o parsear un archivo .lnk (danado, truncado o inaccesible).'
            Action   = 'El archivo queda marcado como no evaluado o NO VERIFICADO; reviselo manualmente en un laboratorio aislado.'
        }
        'BH-1606' = @{
            Category = 'Analisis de archivos y scripts'
            Severity = 'Warning'
            Title    = 'Limite de seguridad del desofuscador alcanzado (NO VERIFICADO)'
            Message  = 'El script supero un limite de proteccion (25 s, 6 MB de texto, 16 MB descomprimidos, 5 niveles o timeout regex de 2 s).'
            Action   = 'El resultado se marca como NO VERIFICADO (nunca como limpio). Analice la muestra en un laboratorio aislado.'
        }
        'BH-1607' = @{
            Category = 'Analisis de archivos y scripts'
            Severity = 'Warning'
            Title    = 'Error al resolver una capa de ofuscacion (NO VERIFICADO)'
            Message  = 'Fallo la resolucion estatica de una capa CMD/PowerShell/WSH/AES o carga codificada; se conserva lo resuelto hasta este punto.'
            Action   = 'El script figura como NO VERIFICADO para no darlo por limpio; revise el texto guardado en acquisition\deobfuscated\.'
        }
        'BH-1608' = @{
            Category = 'Analisis de archivos y scripts'
            Severity = 'Warning'
            Title    = 'No se pudo guardar el texto desofuscado en disco'
            Message  = 'Windows o el antivirus impidio escribir el texto reconstruido en acquisition\deobfuscated\.'
            Action   = 'El resumen sigue disponible en el informe HTML y en memoria; revise si el antivirus bloqueo la escritura del texto malicioso.'
        }
        'BH-1609' = @{
            Category = 'Analisis de archivos y scripts'
            Severity = 'Warning'
            Title    = 'Desofuscacion de lineas de comandos incompleta o agotada'
            Message  = 'Se alcanzo el tiempo maximo (180 s) o fallo la desofuscacion de alguna linea de comandos/evento (4104/4688).'
            Action   = 'Consulte la seccion 15.3 y la cobertura incompleta del informe para revisar las entradas pendientes.'
        }
        'BH-1610' = @{
            Category = 'Analisis de archivos y scripts'
            Severity = 'Warning'
            Title    = 'Cola de analisis de archivos vacia'
            Message  = 'No hay archivos candidatos en memoria para analizar en la opcion [6].'
            Action   = 'Ejecute primero las opciones [2] a [5] (o [AUTO]), o configure AdditionalKnownArtifacts / -ExternalIocFilePath.'
        }

        # =====================================================================
        # BH-17xx: Preservacion, ZIP, manifiesto, correlacion y clasificacion
        # =====================================================================
        'BH-1701' = @{
            Category = 'Preservacion y clasificacion'
            Severity = 'Error'
            Title    = 'Error al copiar una evidencia durante la preservacion'
            Message  = 'No se pudo copiar un archivo sospechoso a preservation\staging\ (bloqueado, eliminado por AV o sin espacio).'
            Action   = 'El incidente queda registrado en manifest.json; asegure el archivo desde fuera del sistema si es critico.'
        }
        'BH-1702' = @{
            Category = 'Preservacion y clasificacion'
            Severity = 'Critical'
            Title    = 'Discrepancia critica de SHA-256 al preservar evidencia'
            Message  = 'El hash SHA-256 de la copia preservada no coincide con el original; la copia corrupta ha sido descartada.'
            Action   = 'El archivo pudo cambiar en disco o sufrir interferencia; repita la preservacion o adquiera la evidencia en frio.'
        }
        'BH-1703' = @{
            Category = 'Preservacion y clasificacion'
            Severity = 'Error'
            Title    = 'Error al crear huella parcial (PartialPreservation)'
            Message  = 'No se pudieron guardar los bloques iniciales/finales o la ficha JSON de un archivo superior al limite de MB.'
            Action   = 'Verifique espacio libre y bloqueos sobre el archivo; conserve el original por separado.'
        }
        'BH-1704' = @{
            Category = 'Preservacion y clasificacion'
            Severity = 'Error'
            Title    = 'Error al crear o verificar el paquete ZIP de evidencias'
            Message  = 'Fallo la compresion del paquete ZIP de preservacion o el calculo de su hash SHA-256 (posible bloqueo de antivirus o disco lleno).'
            Action   = 'Revise espacio libre en disco y si el antivirus intercepto el ZIP; los archivos sueltos pueden seguir en preservation\staging\.'
        }
        'BH-1705' = @{
            Category = 'Preservacion y clasificacion'
            Severity = 'Error'
            Title    = 'Error al escribir el manifiesto forense o limpiar staging'
            Message  = 'No se pudo limpiar la carpeta staging previa o escribir manifest.json / manifest.txt.'
            Action   = 'Cierre cualquier visor que tenga abiertos los archivos de preservation\ y asegure permisos de escritura.'
        }
        'BH-1706' = @{
            Category = 'Preservacion y clasificacion'
            Severity = 'Error'
            Title    = 'Error en el motor de correlacion o cronologia'
            Message  = 'No se pudieron completar todas las correlaciones cruzadas o la linea temporal del incidente.'
            Action   = 'Compruebe el detalle tecnico en audit\audit_log.txt y verifique que los pasos previos [1]-[6] finalizaron correctamente.'
        }
        'BH-1707' = @{
            Category = 'Preservacion y clasificacion'
            Severity = 'Error'
            Title    = 'Error en la clasificacion de 63 categorias o datos previos ausentes'
            Message  = 'Fallo el motor de clasificacion determinista o se ejecuto [8] sin haber realizado antes la adquisicion [1]-[6].'
            Action   = 'Ejecute primero los pasos [1] a [6] (o [AUTO]) antes de clasificar con [8].'
        }
        'BH-1708' = @{
            Category = 'Preservacion y clasificacion'
            Severity = 'Warning'
            Title    = 'Error al registrar evidencia en el inventario de sesion'
            Message  = 'Un perfil de archivo o artefacto cifrado incompleto no se pudo registrar en la lista de evidencias de la sesion.'
            Action   = 'Revise el detalle en audit\audit_log.txt y compruebe el archivo en 16_AnalyzedFiles.csv.'
        }

        # =====================================================================
        # BH-18xx: Criptografia BHV2/BHV1, contrasenas, blindaje y autointegridad
        # =====================================================================
        'BH-1801' = @{
            Category = 'Criptografia e integridad'
            Severity = 'Error'
            Title    = 'Contrasena vacia o cancelada'
            Message  = 'No se introdujo una contrasena valida para cifrar, descifrar o proteger la sesion.'
            Action   = 'Introduzca una contrasena no vacia cuando se solicite o pasela mediante -VaultPassword.'
        }
        'BH-1802' = @{
            Category = 'Criptografia e integridad'
            Severity = 'Error'
            Title    = 'Parametros criptograficos fuera de rango seguro'
            Message  = 'Los parametros solicitados incumplen el minimo de seguridad (PBKDF2 >= 200000 iteraciones y salt >= 16 bytes).'
            Action   = 'Use los valores por defecto de BHV2 (210000 iteraciones y salt aleatorio de 16 bytes).'
        }
        'BH-1803' = @{
            Category = 'Criptografia e integridad'
            Severity = 'Error'
            Title    = 'Contenedor cifrado truncado o cabecera invalida'
            Message  = 'El archivo cifrado es demasiado corto, esta danado o no tiene cabecera BHV2/BHV1 valida.'
            Action   = 'Compruebe que el archivo .aes no se trunco al copiarlo y verifique su hash SHA-256 original.'
        }
        'BH-1804' = @{
            Category = 'Criptografia e integridad'
            Severity = 'Error'
            Title    = 'Contrasena incorrecta o contenedor BHV2 manipulado (HMAC invalido)'
            Message  = 'La verificacion HMAC-SHA256 fallo antes de descifrar: la contrasena es incorrecta o el archivo fue alterado.'
            Action   = 'Compruebe la contrasena introducida y contraste el hash SHA-256 del archivo .aes con el testigo .sha256.txt.'
        }
        'BH-1805' = @{
            Category = 'Criptografia e integridad'
            Severity = 'Error'
            Title    = 'Error durante el cifrado o descifrado del archivo'
            Message  = 'No se pudo completar el cifrado o descifrado AES-256 (error criptografico, archivo bloqueado o destino sin escritura).'
            Action   = 'Verifique permisos, espacio en disco y version de .NET Framework (>= 4.7.2); el detalle consta en audit\.'
        }
        'BH-1806' = @{
            Category = 'Criptografia e integridad'
            Severity = 'Warning'
            Title    = 'Formato cifrado legado BHV1 detectado'
            Message  = 'El archivo usa el formato antiguo BHV1 (sin autenticacion HMAC); solo se admite para descifrado de compatibilidad.'
            Action   = 'Si conserva el archivo, vuelva a cifrarlo en formato BHV2 con Protect-BHFileWithPassword.'
        }
        'BH-1807' = @{
            Category = 'Criptografia e integridad'
            Severity = 'Warning'
            Title    = 'Contrasena incorrecta en el desbloqueo [BLINDAR]'
            Message  = 'La contrasena de proteccion de escritura no coincide; la operacion ha sido denegada.'
            Action   = 'Introduzca la misma contrasena configurada al activar [BLINDAR] para autorizar operaciones de escritura.'
        }
        'BH-1808' = @{
            Category = 'Criptografia e integridad'
            Severity = 'Critical'
            Title    = 'Alerta de integridad en los scripts de BunnyHunter'
            Message  = 'Uno o mas archivos del propio toolkit fueron modificados, eliminados o no coinciden con el hash de referencia.'
            Action   = 'Detenga el analisis inmediatamente y compare la carpeta contra un manifiesto externo en medio de solo lectura.'
        }
        'BH-1809' = @{
            Category = 'Criptografia e integridad'
            Severity = 'Error'
            Title    = 'Archivo de hashes de referencia invalido o ilegible'
            Message  = 'No se pudo leer o analizar el archivo indicado en -ReferenceHashFilePath.'
            Action   = 'Genere un manifiesto valido con tools\Write-HashManifest.ps1 y compruebe que sea accesible en lectura.'
        }
        'BH-1810' = @{
            Category = 'Criptografia e integridad'
            Severity = 'Warning'
            Title    = 'Fallo en autodefensa anti-tamper o al activar [BLINDAR]'
            Message  = 'No se pudo completar toda la comprobacion de autodefensa o el sellado de solo lectura sobre los archivos del toolkit.'
            Action   = 'Revise los avisos en consola y en audit\audit_log.txt; ejecute desde una ruta confiable con permisos adecuados.'
        }
        'BH-1811' = @{
            Category = 'Criptografia e integridad'
            Severity = 'Critical'
            Title    = 'Discrepancia de hash SHA-256 al sellar el informe en disco'
            Message  = 'El hash en disco del informe HTML no coincidio con los bytes en RAM o fallo la doble verificacion con Get-FileHash.'
            Action   = 'Valide el archivo desde una estacion limpia con certutil -hashfile y desconfie del equipo analizado.'
        }

        # =====================================================================
        # BH-19xx: Informe HTML, anexos JS, contencion, remediacion y verificacion
        # =====================================================================
        'BH-1901' = @{
            Category = 'Informe y respuesta controlada'
            Severity = 'Error'
            Title    = 'Error al generar el informe HTML o su testigo SHA-256'
            Message  = 'No se pudo compilar, guardar, sellar (+R) o cifrar completamente el informe HTML.'
            Action   = 'Verifique espacio libre, permisos en output\...\reports\ y que introdujo una contrasena valida para la boveda BHV2.'
        }
        'BH-1902' = @{
            Category = 'Informe y respuesta controlada'
            Severity = 'Warning'
            Title    = 'Error al procesar observaciones o anexos del tecnico'
            Message  = 'No se pudieron leer o incrustar todos los archivos de annexes\ (o hubo un fallo al guardar desde el navegador).'
            Action   = 'Cierre programas que bloqueen los anexos, respete el limite de 10 MB/archivo (30 MB total) y regenere con [9].'
        }
        'BH-1903' = @{
            Category = 'Informe y respuesta controlada'
            Severity = 'Warning'
            Title    = 'Accion de respuesta cancelada o denegada'
            Message  = 'La propuesta de contencion o remediacion no se ejecuto por decision del analista o por no completar la doble confirmacion.'
            Action   = 'Para aplicarla debe escribir AUTORIZAR (o DESACTIVAR_VM) y despues exactamente SI ESTOY SEGURO.'
        }
        'BH-1904' = @{
            Category = 'Informe y respuesta controlada'
            Severity = 'Error'
            Title    = 'No se pudo detener el proceso objetivo'
            Message  = 'El proceso esta protegido (PPL/sistema), requiere Administrador, ya finalizo o cambio de identidad (reutilizacion de PID).'
            Action   = 'Verifique el PID actual con [3] y ejecute como Administrador; los procesos de kernel/PPL requieren arranque en entorno limpio.'
        }
        'BH-1905' = @{
            Category = 'Informe y respuesta controlada'
            Severity = 'Error'
            Title    = 'No se pudo deshabilitar o detener el servicio'
            Message  = 'Fallo la deshabilitacion o detencion del servicio (acceso denegado, dependencias activas o controlador que exige reinicio).'
            Action   = 'Ejecute como Administrador; si el inicio quedo deshabilitado antes de fallar la parada, revise Revert-BHContainment.ps1.'
        }
        'BH-1906' = @{
            Category = 'Informe y respuesta controlada'
            Severity = 'Error'
            Title    = 'No se pudo deshabilitar la tarea programada'
            Message  = 'La tarea programada no existe, el Programador de tareas no responde o faltan permisos de Administrador.'
            Action   = 'Ejecute PowerShell como Administrador y compruebe el estado de la tarea en el Programador de tareas.'
        }
        'BH-1907' = @{
            Category = 'Informe y respuesta controlada'
            Severity = 'Error'
            Title    = 'No se pudo crear o verificar la regla de cortafuegos'
            Message  = 'Fallo la creacion de la regla en Windows Firewall (-Group BunnyHunter) por permisos, servicio MpsSvc detenido o parametro invalido.'
            Action   = 'Ejecute como Administrador y compruebe que el servicio Windows Defender Firewall (MpsSvc) esta activo.'
        }
        'BH-1908' = @{
            Category = 'Informe y respuesta controlada'
            Severity = 'Error'
            Title    = 'No se pudo generar la Jaula VM cifrada (.zip.aes)'
            Message  = 'Fallo el empaquetado o cifrado BHV2 de la muestra aislada (contrasena vacia/cancelada, bloqueo de archivo o disco lleno).'
            Action   = 'Verifique contrasena no vacia, espacio en disco y permisos en preservation\, y repita la contencion si es necesario.'
        }
        'BH-1909' = @{
            Category = 'Informe y respuesta controlada'
            Severity = 'Error'
            Title    = 'No se pudo deshabilitar el archivo renombrandolo a .disabled'
            Message  = 'El archivo no existe, esta en uso por un proceso activo, bloqueado por AV o protegido por permisos.'
            Action   = 'Detenga primero el proceso propietario con [11] Contencion y vuelva a intentar [12] como Administrador.'
        }
        'BH-1910' = @{
            Category = 'Informe y respuesta controlada'
            Severity = 'Error'
            Title    = 'No se pudo respaldar o eliminar el valor del Registro'
            Message  = 'La clave/valor no existe o se denego la modificacion en el Registro (requiere Administrador o permisos ACL).'
            Action   = 'Ejecute como Administrador y revise la clave manualmente antes de reintentar.'
        }
        'BH-1911' = @{
            Category = 'Informe y respuesta controlada'
            Severity = 'Error'
            Title    = 'No se pudo retirar la exclusion de Microsoft Defender'
            Message  = 'La exclusion sigue activa o fallo Remove-MpPreference (Tamper Protection activo, directiva GPO o sin permisos).'
            Action   = 'Si Tamper Protection o una directiva de grupo gestiona Defender, retire la exclusion desde Seguridad de Windows o la politica de dominio.'
        }
        'BH-1912' = @{
            Category = 'Informe y respuesta controlada'
            Severity = 'Error'
            Title    = 'No se pudo generar el script de reversion Revert-BHContainment.ps1'
            Message  = 'Se aplicaron cambios de respuesta pero fallo la escritura en disco del script de reversion.'
            Action   = 'Compruebe espacio en disco y permisos en output\ y guarde manualmente las acciones listadas en audit\audit_log.txt.'
        }
        'BH-1913' = @{
            Category = 'Informe y respuesta controlada'
            Severity = 'Warning'
            Title    = 'Comprobaciones fallidas en la verificacion posterior [13]'
            Message  = 'Una o mas verificaciones de integridad no pasaron (ZIP ausente/alterado, reglas ausentes, binarios reactivados o script modificado).'
            Action   = 'Revise la tabla de resultados de [13] y 20_PostVerification.txt para identificar exactamente que comprobacion fallo.'
        }
        'BH-1914' = @{
            Category = 'Informe y respuesta controlada'
            Severity = 'Error'
            Title    = 'Error al exportar o verificar el paquete de evidencias [14]'
            Message  = 'El paquete ZIP o su manifiesto ya no existen en disco o su hash SHA-256 ha cambiado desde la preservacion.'
            Action   = 'Vuelva a ejecutar la opcion [7] para regenerar el paquete o compruebe si el antivirus movio el archivo ZIP.'
        }
        'BH-1915' = @{
            Category = 'Informe y respuesta controlada'
            Severity = 'Warning'
            Title    = 'Sin propuestas disponibles o sin preservacion previa'
            Message  = 'No existen hallazgos previos para generar propuestas de respuesta, o aun no se ha ejecutado [7] Preservacion.'
            Action   = 'Ejecute primero los pasos de investigacion [1]-[7] antes de aplicar contencion [11] o remediacion [12].'
        }
        # =====================================================================
        # BH-20xx: Antievasion del escaneo, rootkits, autoborrado y bombas logicas
        # =====================================================================
        'BH-2001' = @{
            Category = 'Antievasion y rootkits'
            Severity = 'Error'
            Title    = 'Componente nativo no disponible'
            Message  = 'No se pudo cargar src\native\BunnyHunterNative.cs (falta, cambio desde el arranque, PowerShell en modo restringido o fallo al compilar). Las comprobaciones de bajo nivel quedan NO VERIFICADO.'
            Action   = 'Restaure el archivo desde una copia integra, compruebelo con docs\file_manifest.sha256 y ejecute BunnyHunter en una consola PowerShell normal (FullLanguage).'
        }
        'BH-2002' = @{
            Category = 'Antievasion y rootkits'
            Severity = 'Warning'
            Title    = 'Una comprobacion antievasion no se pudo completar'
            Message  = 'Una de las fuentes del modulo antievasion fallo; el resto se reviso igualmente.'
            Action   = 'Revise el detalle en audit\audit_log.txt; si es por permisos, repita como Administrador.'
        }
        'BH-2003' = @{
            Category = 'Antievasion y rootkits'
            Severity = 'Warning'
            Title    = 'Carpetas que no se pudieron abrir (punto ciego)'
            Message  = 'Algunas carpetas no se pudieron abrir durante el recorrido; su contenido no se ha analizado (NO VERIFICADO).'
            Action   = 'Repita como Administrador. Si un administrador tampoco puede abrirlas, el informe las lista como hallazgo CARPETA_INACCESIBLE.'
        }
        'BH-2004' = @{
            Category = 'Antievasion y rootkits'
            Severity = 'Warning'
            Title    = 'Comprobacion de bajo nivel que necesita Administrador'
            Message  = 'Los controladores cargados en el nucleo, el diario USN, la MFT en bruto, BAM, el registro de Seguridad o las tareas del Registro solo se pueden leer como Administrador.'
            Action   = 'Abra PowerShell como Administrador y repita la opcion [16].'
        }
        'BH-2005' = @{
            Category = 'Antievasion y rootkits'
            Severity = 'Warning'
            Title    = 'Una comprobacion de rootkits o bombas logicas no se pudo completar'
            Message  = 'Una de las vistas cruzadas o fuentes del modulo de rootkits fallo; el resto se reviso igualmente.'
            Action   = 'Revise el detalle en audit\audit_log.txt. Un fallo repetido en la misma fuente puede deberse a que algo la esta bloqueando.'
        }
        'BH-2006' = @{
            Category = 'Antievasion y rootkits'
            Severity = 'Warning'
            Title    = 'No se pudo leer el diario USN'
            Message  = 'No se pudieron leer los borrados del diario de cambios del volumen (diario desactivado, borrado o sin permisos).'
            Action   = 'Ejecute como Administrador. Si el diario no existe en un equipo en uso, alguien pudo borrarlo: anotelo en el informe.'
        }
        'BH-2007' = @{
            Category = 'Antievasion y rootkits'
            Severity = 'Warning'
            Title    = 'Fallo en la lectura NTFS en bruto de la vista cruzada'
            Message  = 'No se pudo leer la MFT del volumen para comparar con la API (volumen no NTFS, BitLocker bloqueado, error de lectura o registro danado).'
            Action   = 'Compruebe que el volumen es NTFS y esta desbloqueado. La comparacion de archivos queda NO VERIFICADO.'
        }
        'BH-2008' = @{
            Category = 'Antievasion y rootkits'
            Severity = 'Warning'
            Title    = 'Recorrido parcial por limite de tiempo o de elementos'
            Message  = 'Una zona tenia mas archivos de los que caben en el limite configurado y se reviso solo en parte.'
            Action   = 'Suba MaxEntriesPerRoot o los segundos de Limits en config\EvasionSignatures.psd1 y repita la opcion [16].'
        }
        'BH-2009' = @{
            Category = 'Antievasion y rootkits'
            Severity = 'Error'
            Title    = 'Catalogo config\EvasionSignatures.psd1 ausente o invalido'
            Message  = 'No se pudo cargar el catalogo de reglas de los modulos antievasion y de rootkits.'
            Action   = 'Restaure config\EvasionSignatures.psd1 desde una copia integra y compruebe su hash con docs\file_manifest.sha256.'
        }

        # =====================================================================
        # BH-21xx: Recuperacion de archivos por ruta
        # =====================================================================
        'BH-2101' = @{
            Category = 'Recuperacion de archivos'
            Severity = 'Error'
            Title    = 'Ruta de recuperacion vacia o no valida'
            Message  = 'La ruta indicada no es absoluta (por ejemplo C:\Users\usuario\Documents\documento.txt o \\servidor\recurso\archivo).'
            Action   = 'Escriba la ruta completa, con la letra de unidad. Para un flujo alternativo use archivo:flujo.'
        }
        'BH-2102' = @{
            Category = 'Recuperacion de archivos'
            Severity = 'Error'
            Title    = 'Archivo no encontrado por ningun metodo'
            Message  = 'Ni la API, ni la MFT en bruto (incluidos registros borrados), ni las copias sombra, ni la Papelera tienen ese archivo.'
            Action   = 'Revise la ruta (mayusculas, caracteres invisibles). Si se borro hace tiempo, su registro MFT pudo reutilizarse: pruebe con una herramienta de tallado sobre una imagen del disco.'
        }
        'BH-2103' = @{
            Category = 'Recuperacion de archivos'
            Severity = 'Warning'
            Title    = 'Un metodo de recuperacion fallo; se prueba el siguiente'
            Message  = 'La copia por un metodo (API, copia de seguridad o copia sombra) no fue posible por bloqueo, permisos u otro error.'
            Action   = 'No hace falta hacer nada: BunnyHunter prueba el siguiente metodo. El detalle de cada intento queda en recuperacion.json.'
        }
        'BH-2104' = @{
            Category = 'Recuperacion de archivos'
            Severity = 'Warning'
            Title    = 'Lectura NTFS en bruto no disponible'
            Message  = 'No se puede leer el volumen en bruto: falta Administrador, el componente nativo o la ruta es de red o sin letra de unidad.'
            Action   = 'Para archivos bloqueados, ocultos o borrados, ejecute como Administrador sobre una ruta local con letra de unidad.'
        }
        'BH-2105' = @{
            Category = 'Recuperacion de archivos'
            Severity = 'Error'
            Title    = 'Error en la lectura NTFS en bruto'
            Message  = 'La lectura de la MFT o de los datos del archivo fallo (volumen no NTFS, registro danado, extensiones no validas o error de disco).'
            Action   = 'Compruebe que el volumen es NTFS y no tiene errores de lectura; si el disco falla, haga primero una imagen forense.'
        }
        'BH-2106' = @{
            Category = 'Recuperacion de archivos'
            Severity = 'Warning'
            Title    = 'Copia recuperada pero NO VERIFICADA'
            Message  = 'El archivo estaba borrado (sus datos pueden estar sobrescritos), cifrado con EFS, comprimido por WOF, o la lectura API y la MFT no coinciden.'
            Action   = 'Lea las notas de recuperacion.json antes de usar la copia. Si la API y la MFT no coinciden, compare las dos copias: puede haber un rootkit falseando lecturas.'
        }
        'BH-2107' = @{
            Category = 'Recuperacion de archivos'
            Severity = 'Error'
            Title    = 'El archivo escrito no coincide con lo leido'
            Message  = 'El SHA-256 del archivo guardado en el destino no es el de los bytes leidos del origen.'
            Action   = 'No use esa copia (queda marcada como .HASH_DISTINTO). Revise el disco de destino y repita la recuperacion en otro.'
        }
        'BH-2108' = @{
            Category = 'Recuperacion de archivos'
            Severity = 'Error'
            Title    = 'Espacio insuficiente en el destino'
            Message  = 'La carpeta de destino no tiene espacio para la copia y su verificacion.'
            Action   = 'Elija otro destino con al menos el doble del tamano del archivo libre.'
        }
        'BH-2109' = @{
            Category = 'Recuperacion de archivos'
            Severity = 'Warning'
            Title    = 'Archivo borrado y destino en el mismo disco'
            Message  = 'Escribir la copia en el mismo volumen podria sobrescribir los datos del archivo borrado que se quiere recuperar, asi que no se ha escrito.'
            Action   = 'Repita la recuperacion con la carpeta de destino en otro disco (por ejemplo, una memoria USB).'
        }
        'BH-2110' = @{
            Category = 'Recuperacion de archivos'
            Severity = 'Warning'
            Title    = 'La ruta es una carpeta'
            Message  = 'Se indico una carpeta sin confirmar que se quieren recuperar todos sus archivos.'
            Action   = 'En el menu escriba SI cuando lo pida; por linea de comandos -RecoverPath ya recorre carpetas.'
        }
        'BH-2111' = @{
            Category = 'Recuperacion de archivos'
            Severity = 'Warning'
            Title    = 'No se pudieron escribir los metadatos de la recuperacion'
            Message  = 'La copia se hizo, pero fallo la escritura de recuperacion.json, del testigo SHA-256 o el atributo de solo lectura.'
            Action   = 'Anote a mano el SHA-256 que muestra la consola y revise permisos y espacio del destino.'
        }
    }
}
