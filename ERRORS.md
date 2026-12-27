# Catálogo de errores de BunnyHunter

Cuando algo falla o queda incompleto, BunnyHunter muestra un código con el formato **`BH-XXXX`**, una explicación breve y el siguiente paso recomendado:

```text
[BH-1505] Windows restringe la lectura de exclusiones de Microsoft Defender a cuentas sin privilegios de Administrador (Defender:ExclusionPath)
    Que hacer: Vuelva a ejecutar BunnyHunter en una consola PowerShell abierta como Administrador para inspeccionar exclusiones. (Ver ERRORS.md#bh-1505)
```

El detalle técnico completo (tipo de excepción de .NET/Windows, ruta afectada y marca temporal UTC) se guarda saneado en `output\Session_<fecha>_<id>\audit\audit_log.txt` (también en CSV y JSONL) y, cuando afecta a la visibilidad del equipo, en la sección **5.1 Cobertura de adquisición** del informe HTML.

> [!NOTE]
> El catálogo en tiempo de ejecución vive en [`config/ErrorCatalog.psd1`](config/ErrorCatalog.psd1) y el motor que clasifica excepciones en [`src/core/Errors.ps1`](src/core/Errors.ps1). Si abres una incidencia en GitHub usando [la plantilla de errores](.github/ISSUE_TEMPLATE/error.md), incluye el código `BH-XXXX` y **retira siempre rutas personales, nombres de usuario, direcciones IP y muestras de malware** (consulta [PRIVACY.md](PRIVACY.md)).

## Índice por bloque

| Rango | Área | Códigos |
|---|---|---|
| [`BH-10xx`](#bh-10xx-arranque-entorno-windows-powershell-net-y-permisos) | Arranque, entorno Windows, PowerShell, .NET y permisos | `BH-1001` – `BH-1012` |
| [`BH-11xx`](#bh-11xx-configuración-perfiles-catálogos-psd1-iocs-y-datos-sintéticos) | Configuración, perfiles, catálogos `.psd1`, IOCs y datos sintéticos | `BH-1101` – `BH-1115` |
| [`BH-12xx`](#bh-12xx-sesión-menú-interactivo-anexos-y-auditoría) | Sesión, menú interactivo, anexos y auditoría | `BH-1201` – `BH-1209` |
| [`BH-13xx`](#bh-13xx-sistema-de-archivos-rutas-bloqueos-disco-y-exportación) | Sistema de archivos, rutas, bloqueos, disco y exportación | `BH-1301` – `BH-1310` |
| [`BH-14xx`](#bh-14xx-adquisición-del-sistema-wmi-procesos-servicios-registro-y-radar) | Adquisición del sistema (WMI, procesos, servicios, Registro y radar) | `BH-1401` – `BH-1409` |
| [`BH-15xx`](#bh-15xx-red-dns-cortafuegos-defender-eventos-y-herramientas-de-paquetes) | Red, DNS, cortafuegos, Defender, eventos y herramientas de paquetes | `BH-1501` – `BH-1508` |
| [`BH-16xx`](#bh-16xx-análisis-estático-de-archivos-y-motor-de-desofuscación) | Análisis estático de archivos y motor de desofuscación | `BH-1601` – `BH-1610` |
| [`BH-17xx`](#bh-17xx-preservación-zip-manifiesto-correlación-y-clasificación) | Preservación, ZIP, manifiesto, correlación y clasificación | `BH-1701` – `BH-1708` |
| [`BH-18xx`](#bh-18xx-criptografía-bhv2bhv1-contraseñas-blindaje-y-autointegridad) | Criptografía BHV2/BHV1, contraseñas, blindaje y autointegridad | `BH-1801` – `BH-1811` |
| [`BH-19xx`](#bh-19xx-informe-html-anexos-contención-remediación-y-verificación) | Informe HTML, anexos, contención, remediación y verificación | `BH-1901` – `BH-1915` |
| [`BH-20xx`](#bh-20xx-antievasión-del-escaneo-rootkits-autoborrado-y-bombas-lógicas) | Antievasión del escaneo, rootkits, autoborrado y bombas lógicas | `BH-2001` – `BH-2009` |
| [`BH-21xx`](#bh-21xx-recuperación-de-archivos-por-ruta) | Recuperación de archivos por ruta | `BH-2101` – `BH-2111` |

---

## BH-10xx: Arranque, entorno Windows, PowerShell, .NET y permisos

### BH-1001

**Archivo crítico del núcleo no encontrado** · Gravedad: `Critical`

- **Qué significa:** Falta uno de los archivos esenciales en `src\core\` (`Audit.ps1`, `Errors.ps1`, `Common.ps1`, `Deobfuscation.ps1`, `Native.ps1` o `Main.ps1`) y BunnyHunter no puede arrancar.
- **Causas habituales:** Descarga incompleta, extracción parcial del ZIP del proyecto o un antivirus que puso en cuarentena un archivo del núcleo.
- **Qué hacer:** Comprueba que la carpeta del proyecto está completa, revisa el historial de cuarentena si procede y vuelve a descargar o clonar el repositorio verificando `docs\file_manifest.sha256`.

### BH-1002

**Módulo forense ausente en disco** · Gravedad: `Warning`

- **Qué significa:** Falta uno de los 23 archivos de `src\modules\`. BunnyHunter arranca, pero las funciones de ese módulo quedarán omitidas.
- **Causas habituales:** Borrado accidental o puesta en cuarentena por un antivirus.
- **Qué hacer:** Restaura `src\modules\` desde una copia íntegra y verifica los hashes contra `docs\file_manifest.sha256`.

### BH-1003

**Error al calcular la línea base SHA-256 previa a la carga** · Gravedad: `Warning`

- **Qué significa:** Al arrancar no se pudo calcular el SHA-256 de uno o más archivos propios de BunnyHunter para guardarlos en la línea base en RAM.
- **Causas habituales:** Archivo bloqueado por otro proceso, permisos insuficientes en la carpeta donde se copió el proyecto o unidad extraíble con fallos de lectura.
- **Qué hacer:** Copia BunnyHunter a una ruta local estable con permisos de lectura y reinicia la sesión.

### BH-1004

**Firma Authenticode inválida antes de cargar** · Gravedad: `Critical`

- **Qué significa:** Un archivo del propio proyecto tenía una firma Authenticode corrupta (`HashMismatch`) o explícitamente no confiable (`NotTrusted`) antes de ser cargado.
- **Causas habituales:** Manipulación del archivo en el equipo analizado o archivo dañado.
- **Qué hacer:** Detén el análisis inmediatamente, comprueba la carpeta desde un equipo limpio contra `docs\file_manifest.sha256` y no confíes en esa copia.

### BH-1005

**Modo de lenguaje restringido (Constrained Language Mode)** · Gravedad: `Error`

- **Qué significa:** PowerShell se ejecuta bajo `ConstrainedLanguage` (por AppLocker, WDAC o directiva corporativa), lo que bloquea llamadas .NET directas (cifrado, ZIP, PE, `Add-Type`).
- **Causas habituales:** Equipo corporativo con control de aplicaciones estricto.
- **Qué hacer:** Ejecuta BunnyHunter desde una sesión autorizada en modo `FullLanguage` o solicita autorización al equipo de seguridad antes de usarlo en ese equipo.

### BH-1006

**Versión de .NET Framework insuficiente para PBKDF2-SHA256** · Gravedad: `Error`

- **Qué significa:** El equipo tiene una versión de .NET Framework anterior a la 4.7.2, por lo que no existe la sobrecarga de `Rfc2898DeriveBytes` con `SHA256` necesaria para el cifrado BHV2.
- **Causas habituales:** Windows 7, Server 2012 o Windows 10 muy antiguo sin actualizar.
- **Qué hacer:** Actualiza .NET Framework a 4.7.2 o superior, o realiza el cifrado/descifrado BHV2 en una estación de análisis con Windows 10/11 actualizado.

### BH-1007

**Directiva FIPS de Windows bloquea el motor criptográfico** · Gravedad: `Error`

- **Qué significa:** Windows tiene activada la directiva de algoritmos compatibles con FIPS (`FipsAlgorithmPolicy`), que impide instanciar ciertos proveedores administrados de .NET.
- **Causas habituales:** Entornos regulados con GPO de cumplimiento FIPS habilitada.
- **Qué hacer:** Revisa la directiva FIPS en este equipo o cifra/descifra el informe y las evidencias desde una estación de análisis externa.

### BH-1008

**Permisos insuficientes (sin privilegios de Administrador)** · Gravedad: `Warning`

- **Qué significa:** La operación requiere elevación de Administrador y Windows denegó o recortó el acceso (propietarios de procesos, suscripciones WMI, claves HKLM protegidas, Security 4688 o acciones `[11]`/`[12]`).
- **Causas habituales:** PowerShell abierto con cuenta estándar o sin «Ejecutar como administrador».
- **Qué hacer:** Cierra la consola, abre PowerShell como Administrador y repite el paso afectado para obtener visibilidad completa o aplicar respuesta controlada.

### BH-1009

**Variable de entorno crítica de Windows ausente** · Gravedad: `Error`

- **Qué significa:** Falta o está vacía una variable estándar de Windows (`SystemRoot`, `USERPROFILE`, `APPDATA` o `ProgramData`).
- **Causas habituales:** Ejecución desde un entorno mínimo, tarea sin perfil de usuario cargado o sesión con variables alteradas.
- **Qué hacer:** Ejecuta BunnyHunter desde una sesión normal de usuario o administrador con el entorno de Windows completo.

### BH-1010

**Comando o módulo de Windows no disponible** · Gravedad: `Warning`

- **Qué significa:** Un cmdlet nativo de Windows (`Get-NetTCPConnection`, `Get-SmbShare`, `Get-NetNeighbor`, `Get-ScheduledTask`, `Get-NetAdapter`, `Get-DnsClientCache`, `Get-NetFirewall*`, `Get-Mp*` o `Get-WinEvent`) no está instalado en este sistema.
- **Causas habituales:** Ediciones antiguas de Windows, Server Core reducido o Windows Defender no instalado/eliminado en esa edición.
- **Qué hacer:** El paso se omite de forma segura y queda registrado en cobertura incompleta (sección 5.1); realiza esa comprobación manualmente si procede.

### BH-1011

**No se puede pedir entrada interactiva en esta consola** · Gravedad: `Error`

- **Qué significa:** Se necesitó leer una confirmación o contraseña por teclado (`Read-Host`), pero PowerShell se lanzó en modo no interactivo (`-NonInteractive` o sin consola conectada).
- **Causas habituales:** Ejecución desatendida, tarea programada o consola redirigida sin pasar `-VaultPassword`.
- **Qué hacer:** Pasa la contraseña mediante `-VaultPassword` (como `SecureString`) o ejecuta en una ventana interactiva de PowerShell.

### BH-1012

**Calculador rápido de entropía C# no disponible** · Gravedad: `Warning`

- **Qué significa:** No se pudo compilar en memoria la clase auxiliar `FastEntropy` (`Add-Type`); BunnyHunter cambia automáticamente al cálculo equivalente en PowerShell puro.
- **Causas habituales:** Políticas de restricción de compilación temporal (`csc.exe`), carpeta `%TEMP%` bloqueada o antivirus estricto.
- **Qué hacer:** No necesitas hacer nada: los valores de entropía serán idénticos, solo algo más lentos en binarios grandes.

---

## BH-11xx: Configuración, perfiles, catálogos `.psd1`, IOCs y datos sintéticos

### BH-1101

**Archivo de configuración principal ausente o dañado** · Gravedad: `Warning`

- **Qué significa:** No se pudo leer `config\BunnyHunter.Config.psd1` y se aplicaron los valores seguros por defecto.
- **Causas habituales:** Archivo editado con un error de sintaxis o ausente de la carpeta `config\`.
- **Qué hacer:** Revisa la sintaxis de `config\BunnyHunter.Config.psd1` (comillas, llaves y `@()`) o restaura el archivo original del repositorio.

### BH-1102

**Archivo de perfiles de caso ausente o inválido** · Gravedad: `Warning`

- **Qué significa:** No se pudo cargar `config\CaseProfiles.psd1`; solo queda disponible el perfil genérico `Default`.
- **Causas habituales:** Error de sintaxis al añadir un perfil nuevo o clave raíz `Profiles` ausente.
- **Qué hacer:** Comprueba `config\CaseProfiles.psd1` y asegúrate de que mantiene una tabla hash declarativa válida bajo `Profiles`.

### BH-1103

**Perfil de caso no encontrado** · Gravedad: `Warning`

- **Qué significa:** El nombre indicado en `-CaseProfile` o en la opción `PERFIL` no coincide con ningún perfil de `config\CaseProfiles.psd1`; se usa `Default`.
- **Causas habituales:** Error tipográfico en el nombre del perfil.
- **Qué hacer:** Consulta los nombres disponibles abriendo la opción `PERFIL` del menú o revisando `config\CaseProfiles.psd1`.

### BH-1104

**Archivo de IOCs externos no encontrado** · Gravedad: `Error`

- **Qué significa:** La ruta proporcionada en `-ExternalIocFilePath` no existe en disco.
- **Causas habituales:** Ruta relativa mal escrita o archivo movido.
- **Qué hacer:** Verifica la ruta exacta del archivo `.psd1` de IOCs (puedes copiar `config\BunnyHunter_Sample_IOCs.psd1` como plantilla).

### BH-1105

**Archivo de IOCs externos demasiado grande o extensión no válida** · Gravedad: `Error`

- **Qué significa:** El archivo de IOCs no termina en `.psd1` o supera el límite de seguridad de 5 MB.
- **Causas habituales:** Se pasó un `.csv`, `.txt`, `.json` o un fichero sobredimensionado.
- **Qué hacer:** Convierte tus indicadores a un archivo `.psd1` declarativo de menos de 5 MB siguiendo el formato de `config\BunnyHunter_Sample_IOCs.psd1`.

### BH-1106

**Archivo de IOCs externos dañado o no declarativo** · Gravedad: `Error`

- **Qué significa:** `Import-PowerShellDataFile` rechazó el archivo de IOCs por error de sintaxis, contener código ejecutable o no devolver una tabla hash.
- **Causas habituales:** Comillas sin cerrar, expresiones dinámicas o llamadas a comandos dentro del `.psd1`.
- **Qué hacer:** Corrige la sintaxis dejando únicamente datos literales y compáralo con `config\BunnyHunter_Sample_IOCs.psd1`.

### BH-1107

**Indicadores rechazados en el archivo de IOCs externos** · Gravedad: `Warning`

- **Qué significa:** El archivo `.psd1` se cargó, pero una o más entradas tenían formato no válido (hash distinto de 64 hexadecimales, ruta ilegal, clave de categoría desconocida o cadena demasiado larga) y se descartaron.
- **Causas habituales:** Hashes MD5/SHA-1 mezclados con SHA-256, espacios extra o nombres de clave mal escritos.
- **Qué hacer:** Consulta el detalle exacto en `audit\audit_log.txt` y corrige esas entradas en tu archivo de IOCs.

### BH-1108

**Archivo de datos sintéticos no encontrado** · Gravedad: `Critical`

- **Qué significa:** Arrancaste con `-UseSyntheticData`, pero el JSON indicado (o `tests\SyntheticData\MockSystemState.json`) no existe. BunnyHunter se detiene para no analizar por error el equipo real.
- **Causas habituales:** Ruta incorrecta en `-SyntheticDataPath` o carpeta `tests\SyntheticData\` eliminada.
- **Qué hacer:** Verifica la ruta en `-SyntheticDataPath` o restaura `tests\SyntheticData\MockSystemState.json`.

### BH-1109

**Archivo JSON de datos sintéticos dañado o incompleto** · Gravedad: `Error`

- **Qué significa:** El JSON de simulación no se pudo parsear o le falta una sección requerida (`SystemInventory`, `Processes`, `Services`, `Drivers`, `PersistenceItems`, `NetworkConnections`, `DnsCacheEntries`, `Firewall`, `Defender`, `RegistryFindings` o `EventFindings`).
- **Causas habituales:** Comas sobrantes en el JSON o un archivo de pruebas incompleto.
- **Qué hacer:** Valida la sintaxis JSON y compáralo con `tests\SyntheticData\MockSystemState.json`.

### BH-1110

**Catálogo de firmas de comportamiento ausente o dañado** · Gravedad: `Warning`

- **Qué significa:** No se pudo cargar `config\BehaviorSignatures.psd1`; el motor de desofuscación no podrá puntuar comportamientos de scripts.
- **Causas habituales:** Archivo borrado, en cuarentena por antivirus o editado con un error de sintaxis.
- **Qué hacer:** Restaura o corrige `config\BehaviorSignatures.psd1` y vuelve a ejecutar el paso `[6]`.

### BH-1111

**Catálogo de herramientas de paquetes ausente o dañado** · Gravedad: `Warning`

- **Qué significa:** No se pudo cargar `config\PacketToolsCatalog.psd1`; se omite la búsqueda de rastros de Scapy, Nmap, Wireshark y similares.
- **Causas habituales:** Archivo ausente o con sintaxis inválida en `config\`.
- **Qué hacer:** Restaura `config\PacketToolsCatalog.psd1` y vuelve a ejecutar la opción `[4]`.

### BH-1112

**Taxonomía de 63 categorías ausente o dañada** · Gravedad: `Warning`

- **Qué significa:** No se pudo cargar `config\MalwareTaxonomy63.psd1`; la clasificación continúa usando la lista de respaldo embebida en el código.
- **Causas habituales:** Archivo ausente o editado con error de sintaxis.
- **Qué hacer:** Restaura `config\MalwareTaxonomy63.psd1` desde una copia íntegra del repositorio.

### BH-1113

**Mapeo MITRE ATT&CK ausente o dañado** · Gravedad: `Warning`

- **Qué significa:** No se pudo cargar `config\MitreAttackMapping.psd1`; las 63 categorías se evalúan igualmente pero sin etiquetas MITRE ATT&CK.
- **Causas habituales:** Archivo borrado o con sintaxis dañada.
- **Qué hacer:** Restaura `config\MitreAttackMapping.psd1` desde el repositorio y repite `[8]`.

### BH-1114

**Catálogo de mensajes de error ausente o dañado** · Gravedad: `Warning`

- **Qué significa:** No se pudo cargar `config\ErrorCatalog.psd1`; BunnyHunter usa un respaldo mínimo integrado para no interrumpir el análisis.
- **Causas habituales:** Archivo ausente o modificado con un error de sintaxis.
- **Qué hacer:** Restaura `config\ErrorCatalog.psd1` desde una copia íntegra del repositorio.

### BH-1115

**Catálogo de patrones de desofuscación ausente o dañado** · Gravedad: `Warning`

- **Qué significa:** No se pudo cargar `config\DeobfuscationPatterns.psd1`; parte de las detecciones del motor de desofuscación quedarán reducidas.
- **Causas habituales:** Archivo ausente, dañado o bloqueado por un antivirus al editarlo.
- **Qué hacer:** Restaura o corrige `config\DeobfuscationPatterns.psd1` desde el repositorio y vuelve a ejecutar el paso `[6]`.

---

## BH-12xx: Sesión, menú interactivo, anexos y auditoría

### BH-1201

**Sesión de BunnyHunter no inicializada** · Gravedad: `Error`

- **Qué significa:** Se llamó a una función interna que necesita `$Script:BHSession`, pero no existe una sesión activa.
- **Causas habituales:** Dot-sourcing directo de un módulo aislado sin pasar por `BunnyHunter.ps1` ni llamar a `Initialize-BunnyHunterSession`.
- **Qué hacer:** Arranca desde `.\BunnyHunter.ps1` (o con `-NoInteractiveMenu`) o invoca primero `Initialize-BunnyHunterSession`.

### BH-1202

**Opción de menú no válida** · Gravedad: `Warning`

- **Qué significa:** El texto escrito en el menú principal no coincide con ninguna opción reconocida.
- **Causas habituales:** Error tipográfico o comando de shell escrito dentro del menú.
- **Qué hacer:** Introduce un número del `0` al `15`, o una de las órdenes `AUTO`, `PERFIL`, `RT` o `BLINDAR`.

### BH-1203

**Opciones de mitigación bloqueadas por política de solo lectura** · Gravedad: `Warning`

- **Qué significa:** Intentaste abrir `[11]` Contención o `[12]` Remediación en modo real, pero la sesión se inició en modo de solo lectura (por defecto).
- **Causas habituales:** Arranque normal sin `-AllowResponseActions`.
- **Qué hacer:** Si realmente necesitas aplicar cambios controlados, reinicia BunnyHunter añadiendo `-AllowResponseActions` (como Administrador y tras preservar evidencias con `[7]`).

### BH-1204

**No se pudo crear la carpeta de resultados de la sesión** · Gravedad: `Critical`

- **Qué significa:** Falló la creación de `output\Session_<fecha>_<id>\` o de sus subcarpetas (`acquisition`, `annexes`, `audit`, `preservation`, `reports`).
- **Causas habituales:** Ejecución desde un USB/ISO de solo lectura, carpeta protegida por Acceso controlado a carpetas de Windows, falta de permisos o disco lleno.
- **Qué hacer:** Ejecuta BunnyHunter en una ubicación con permisos de escritura y espacio libre suficiente.

### BH-1205

**No se pudo inicializar o escribir la bitácora de auditoría** · Gravedad: `Warning`

- **Qué significa:** Falló la escritura en `audit\audit_log.jsonl`, `.csv` o `.txt`; los eventos siguen guardándose en RAM durante la sesión.
- **Causas habituales:** Archivo abierto en exclusiva por otro programa, permisos insuficientes o disco sin espacio.
- **Qué hacer:** Cierra cualquier visor que bloquee `audit\`, comprueba espacio libre y revisa la consola al terminar.

### BH-1206

**Paso omitido en el flujo automático `[AUTO]`** · Gravedad: `Warning`

- **Qué significa:** Durante `AUTO`, una función necesaria no estaba cargada o un paso intermedio falló. El flujo continúa con los pasos siguientes para no impedir la generación del informe `[9]`.
- **Causas habituales:** Módulo ausente (`BH-1002`) o error en un paso concreto de adquisición/análisis.
- **Qué hacer:** Revisa el código específico mostrado justo antes y la advertencia de la sección 4 del informe HTML.

### BH-1207

**Error al consultar la bitácora de auditoría** · Gravedad: `Error`

- **Qué significa:** La opción `[10]` no pudo mostrar en pantalla las entradas de auditoría de la sesión.
- **Causas habituales:** Error al formatear la tabla en consola o sesión no inicializada.
- **Qué hacer:** Abre directamente los ficheros en `output\Session_*\audit\audit_log.txt` o `audit_log.jsonl`.

### BH-1208

**Error al adjuntar anexo del técnico** · Gravedad: `Error`

- **Qué significa:** Al usar `[15]`, el archivo indicado no existe, no es un archivo regular, no se pudo copiar a `annexes\` o su SHA-256 tras copiarlo no coincidió con el origen (la copia corrupta se elimina automáticamente).
- **Causas habituales:** Ruta incorrecta, archivo bloqueado por otra aplicación o fallo de escritura en disco.
- **Qué hacer:** Comprueba la ruta, cierra programas que usen ese archivo y vuelve a añadirlo con `[15]` o directamente desde la sección 29 del informe HTML.

### BH-1209

**Error inesperado en una opción del menú** · Gravedad: `Error`

- **Qué significa:** Ocurrió una excepción no prevista dentro de la opción elegida. El menú sigue abierto para que puedas continuar o generar el informe con lo recopilado.
- **Causas habituales:** Fallo puntual del entorno de Windows o estado inesperado en un objeto del sistema.
- **Qué hacer:** Revisa el detalle técnico en `audit\audit_log.txt` (opción `[10]`) y, si se repite, abre una incidencia en GitHub con ese detalle saneado.

---

## BH-13xx: Sistema de archivos, rutas, bloqueos, disco y exportación

### BH-1301

**Archivo o carpeta no encontrado en disco** · Gravedad: `Warning`

- **Qué significa:** Un archivo referenciado por procesos, persistencia o la cola de análisis ya no está en esa ruta cuando se intentó leer.
- **Causas habituales:** El malware se autoborró, cambió de carpeta o un antivirus lo puso en cuarentena durante el análisis.
- **Qué hacer:** Revisa el historial de amenazas del antivirus y la sección 24 del informe; la ausencia queda documentada sin detener el análisis.

### BH-1302

**Acceso denegado a archivo o carpeta** · Gravedad: `Warning`

- **Qué significa:** Windows bloqueó la lectura o listado de una ruta por permisos NTFS o protección del sistema.
- **Causas habituales:** Ejecución sin privilegios de Administrador, perfiles de otros usuarios o carpetas protegidas (`System Volume Information`, `Prefetch`, `WindowsApps`).
- **Qué hacer:** Ejecuta PowerShell como Administrador; las rutas que sigan protegidas quedan anotadas en la sección 5.1 (Cobertura incompleta).

### BH-1303

**Archivo bloqueado por otro proceso o antivirus** · Gravedad: `Warning`

- **Qué significa:** No se pudo abrir el archivo porque otro proceso o el motor antivirus mantiene un bloqueo exclusivo sobre él (`ERROR_SHARING_VIOLATION` / `ERROR_LOCK_VIOLATION`).
- **Causas habituales:** Base de datos de navegador abierta, archivo en uso por un servicio/malware activo o escaneo en curso del antivirus.
- **Qué hacer:** Cierra la aplicación que lo bloquea o, en respuesta controlada, detén primero el proceso con `[11]` antes de copiarlo o renombrarlo.

### BH-1304

**Ruta demasiado larga (> 260 caracteres)** · Gravedad: `Warning`

- **Qué significa:** La ruta supera el límite clásico `MAX_PATH` de 260 caracteres en Windows PowerShell 5.1 / .NET Framework (incluso tras intentar prefijo `\\?\` donde es posible).
- **Causas habituales:** Carpetas muy anidadas (`node_modules`, perfiles de aplicaciones o carpetas creadas deliberadamente para evadir escaneos).
- **Qué hacer:** Si sospechas de ese archivo, inspecciona su contenido desde una estación forense o con utilidades compatibles con rutas largas.

### BH-1305

**Ruta con caracteres no válidos** · Gravedad: `Warning`

- **Qué significa:** Una cadena tratada como ruta contiene caracteres ilegales en Windows (`<`, `>`, `|`, `"`, `*`, `?` o caracteres de control).
- **Causas habituales:** Líneas de comandos con parámetros complejos, reglas de firewall especiales o rutas extraídas de un script ofuscado.
- **Qué hacer:** El elemento se omite de forma segura sin abortar el resto del análisis; revisa la entrada original si te resulta sospechosa.

### BH-1306

**Disco lleno o destino de solo lectura** · Gravedad: `Error`

- **Qué significa:** Falló la escritura en disco porque no queda espacio libre o el soporte destino está protegido contra escritura.
- **Causas habituales:** Unidad casi llena al copiar evidencias grandes o ejecución desde un medio en solo lectura.
- **Qué hacer:** Libera espacio, ejecuta con `-NoPreservation` o `-MaxPreservationSizeMB` más bajo, o cambia la carpeta del proyecto a otra unidad con espacio.

### BH-1307

**Error al exportar resultados CSV/TXT** · Gravedad: `Warning`

- **Qué significa:** No se pudo escribir uno de los archivos `.csv` o `.txt` en `acquisition\`, pero los datos siguen en memoria para la clasificación y el informe HTML.
- **Causas habituales:** El CSV está abierto en Excel, falta espacio en disco o faltan permisos en `output\`.
- **Qué hacer:** Cierra cualquier visor que bloquee los archivos de `acquisition\` y verifica el espacio libre.

### BH-1308

**Recorrido de directorios parcial o límite alcanzado** · Gravedad: `Warning`

- **Qué significa:** Durante el escaneo recursivo de una carpeta, algunas subcarpetas no se pudieron leer o se alcanzó el límite máximo de directorios configurado para evitar bloqueos.
- **Causas habituales:** Enlaces simbólicos, permisos restringidos o árboles de carpetas enormes.
- **Qué hacer:** Consulta la sección 5.1 del informe para saber qué rutas quedaron fuera del recorrido.

### BH-1309

**Archivo en la nube (OneDrive) omitido** · Gravedad: `Warning`

- **Qué significa:** BunnyHunter detectó archivos marcados como solo en línea (`Offline` / `RecallOnOpen` / `RecallOnDataAccess`) y no los abrió para no provocar descargas desde Internet.
- **Causas habituales:** Archivos de OneDrive o almacenamiento en la nube bajo el perfil del usuario.
- **Qué hacer:** Si quieres analizar un archivo en concreto, descárgalo manualmente en un entorno controlado y vuelve a ejecutar el análisis.

### BH-1310

**No se pudo cambiar o verificar el atributo del archivo** · Gravedad: `Warning`

- **Qué significa:** Falló la aplicación o retirada del atributo `+R` (solo lectura) o `Normal`, o la comprobación posterior indicó que el atributo no cambió.
- **Causas habituales:** Archivo en uso, permisos NTFS restrictivos o sistema de archivos que no respeta el atributo.
- **Qué hacer:** Comprueba permisos y que el archivo no esté abierto por otro programa.

---

## BH-14xx: Adquisición del sistema (WMI, procesos, servicios, Registro y radar)

### BH-1401

**Servicio WMI/CIM (`Winmgmt`) no disponible o con errores** · Gravedad: `Error`

- **Qué significa:** Falló una consulta `Get-CimInstance` contra el Instrumental de administración de Windows.
- **Causas habituales:** Servicio `Winmgmt` detenido, repositorio WMI corrupto, RPC no disponible o restricciones de permisos.
- **Qué hacer:** Comprueba que el servicio `Winmgmt` esté en ejecución (`Get-Service Winmgmt`) y ejecuta PowerShell como Administrador.

### BH-1402

**Error al recopilar el inventario del sistema** · Gravedad: `Error`

- **Qué significa:** Falló la opción `[1]` al recopilar los datos de sistema operativo, hardware, BIOS o unidades.
- **Causas habituales:** Error de WMI (`BH-1401`) o fallo al exportar `01_SystemInventory`.
- **Qué hacer:** Comprueba el estado de `Winmgmt` y los permisos sobre `output\`. Cuando solo falla una clase WMI, BunnyHunter continúa con valores parciales de respaldo.

### BH-1403

**Error al investigar vector de entrada, SMB o caché ARP** · Gravedad: `Warning`

- **Qué significa:** Una parte de la opción `[2]` (carpetas de entrada, barrido de rutas dinámicas, recursos compartidos SMB o vecinos ARP) falló parcialmente.
- **Causas habituales:** Permisos restringidos sobre perfiles de otros usuarios, servicio de red detenido o falta de cmdlets SMB/NetTCPIP.
- **Qué hacer:** Revisa la cobertura incompleta en la sección 5.1 del informe y ejecuta como Administrador.

### BH-1404

**Error al inspeccionar procesos activos o propietarios** · Gravedad: `Warning`

- **Qué significa:** No se pudo enumerar la lista completa de procesos, sus rutas ejecutables o sus propietarios.
- **Causas habituales:** Ejecución sin Administrador o procesos protegidos de Windows (PPL, como `MsMpEng`, `csrss` o `lsass`).
- **Qué hacer:** Ejecuta como Administrador para reducir los procesos no visibles; los procesos PPL del sistema restringen la lectura por diseño de Windows.

### BH-1405

**Error al consultar servicios de Windows o el SCM** · Gravedad: `Warning`

- **Qué significa:** Falló la lectura de uno o más servicios, sus dependencias, `ServiceDll` o el cruce con `HKLM\SYSTEM\CurrentControlSet\Services`.
- **Causas habituales:** Servicio WMI/SCM con errores o subclaves del Registro protegidas sin elevación.
- **Qué hacer:** Ejecuta como Administrador y verifica el estado de WMI y del Administrador de control de servicios.

### BH-1406

**Error al consultar controladores del kernel (`.sys`)** · Gravedad: `Warning`

- **Qué significa:** Falló la enumeración o el perfilado de uno o más controladores mediante `Win32_SystemDriver`.
- **Causas habituales:** Fallo de WMI o rutas de controlador con caracteres o formatos anómalos.
- **Qué hacer:** Verifica que WMI funcione y ejecuta PowerShell como Administrador.

### BH-1407

**Error parcial al inspeccionar mecanismos de persistencia** · Gravedad: `Warning`

- **Qué significa:** Falló la consulta de alguna fuente de persistencia (claves Run/RunOnce, carpeta Startup, tareas programadas, Winlogon, IFEO o suscripciones WMI `root/subscription`).
- **Causas habituales:** Falta de privilegios de Administrador (necesarios para `root/subscription`, tareas del sistema y ciertas subclaves IFEO) o servicio Programador de tareas detenido.
- **Qué hacer:** Ejecuta como Administrador y revisa qué fuente exacta falló en la sección 5.1 del informe.

### BH-1408

**Error al leer el Registro de Windows** · Gravedad: `Warning`

- **Qué significa:** Windows denegó el acceso o devolvió error al leer una clave o valor del Registro.
- **Causas habituales:** Claves `HKLM` restringidas a `SYSTEM` o Administrador (por ejemplo, exclusiones de Defender o subclaves protegidas).
- **Qué hacer:** Ejecuta como Administrador; las claves restringidas a `SYSTEM` quedan registradas en cobertura incompleta.

### BH-1409

**Error o interrupción en el Radar en Tiempo Real `[RT]`** · Gravedad: `Warning`

- **Qué significa:** El monitor en tiempo real encontró un fallo durante el sondeo o se interrumpió antes de acabar todos los ciclos.
- **Causas habituales:** Error temporal de WMI/TCP o cancelación manual con `Ctrl+C`.
- **Qué hacer:** Comprueba `acquisition\03B_RealTimeMonitorEvents.csv`: BunnyHunter intenta exportar los eventos capturados hasta el momento del corte.

---

## BH-15xx: Red, DNS, cortafuegos, Defender, eventos y herramientas de paquetes

### BH-1501

**Error al consultar conexiones TCP o sus procesos** · Gravedad: `Warning`

- **Qué significa:** Falló `Get-NetTCPConnection` o no se pudo resolver el proceso propietario de alguno de los sockets.
- **Causas habituales:** Falta de elevación para leer rutas de procesos del sistema, procesos efímeros que ya terminaron o módulo `NetTCPIP` dañado.
- **Qué hacer:** Ejecuta PowerShell como Administrador y comprueba el detalle en la sección 5.1 del informe.

### BH-1502

**Error al consultar la caché DNS local** · Gravedad: `Warning`

- **Qué significa:** No se pudo leer la caché de resolución DNS mediante `Get-DnsClientCache`.
- **Causas habituales:** Servicio **Cliente DNS (`Dnscache`)** detenido o deshabilitado, o módulo `DnsClient` ausente.
- **Qué hacer:** Comprueba `Get-Service Dnscache`; el resto de la opción `[4]` continúa normalmente.

### BH-1503

**Error al consultar el Cortafuegos de Windows** · Gravedad: `Warning`

- **Qué significa:** No se pudieron leer los perfiles, reglas o filtros del Cortafuegos de Windows.
- **Causas habituales:** Servicios `MpsSvc` (Windows Defender Firewall) o `BFE` (Motor de filtrado de base) detenidos, o falta de permisos.
- **Qué hacer:** Verifica el estado de `MpsSvc` y `BFE` y ejecuta como Administrador.

### BH-1504

**Error al consultar Microsoft Defender** · Gravedad: `Warning`

- **Qué significa:** Falló `Get-MpComputerStatus`, `Get-MpPreference` o `Get-MpThreatDetection`.
- **Causas habituales:** El equipo usa un antivirus de terceros (Defender desactivado), servicio `WinDefend` detenido/saboteado o edición sin el módulo `Defender`.
- **Qué hacer:** Comprueba qué antivirus gestiona el equipo y si el servicio `WinDefend` está activo (su desactivación inesperada es un indicio a revisar).

### BH-1505

**Exclusiones de Microsoft Defender ocultas sin Administrador** · Gravedad: `Warning`

- **Qué significa:** Windows devolvió `"Must be an administrator to view exclusions"` al consultar las exclusiones de Defender desde una cuenta no elevada.
- **Causas habituales:** Consola PowerShell sin «Ejecutar como administrador».
- **Qué hacer:** Abre PowerShell como Administrador y vuelve a ejecutar `[5]` o `AUTO` para auditar si el malware añadió exclusiones en Defender.

### BH-1506

**Error al leer registros de eventos de Windows** · Gravedad: `Warning`

- **Qué significa:** Falló la lectura de un canal del Visor de eventos (`System`, `Security`, `Microsoft-Windows-Windows Defender/Operational`, `PowerShell/Operational` o `Sysmon`).
- **Causas habituales:** Falta de permisos de Administrador para el canal `Security` (4688/4697), servicio `EventLog` detenido o canal deshabilitado.
- **Qué hacer:** Ejecuta como Administrador y verifica que el servicio **Registro de eventos de Windows (`EventLog`)** está en ejecución.

### BH-1507

**Error parcial al buscar herramientas de paquetes** · Gravedad: `Warning`

- **Qué significa:** Una de las fuentes de detección de herramientas de paquetes (Prefetch, BAM, UserAssist, historiales, controladores de captura o modo promiscuo) no se pudo leer.
- **Causas habituales:** Sin elevación (`C:\Windows\Prefetch` y `Security 4688` requieren Administrador), perfil de otro usuario bloqueado o `Get-NetAdapter` no disponible.
- **Qué hacer:** Ejecuta como Administrador; las demás fuentes de `PacketTools` se consultan de forma independiente.

### BH-1508

**Error al inspeccionar indicadores de Docker o IA local** · Gravedad: `Warning`

- **Qué significa:** Falló parcialmente la revisión preventiva de canales de IA/LLM o configuración de Docker.
- **Causas habituales:** Permisos sobre carpetas de configuración o error al inspeccionar la caché DNS/procesos en memoria.
- **Qué hacer:** Revisa el detalle en `audit\audit_log.txt`; la generación del informe continúa normalmente.

---

## BH-16xx: Análisis estático de archivos y motor de desofuscación

### BH-1601

**No se pudo calcular el hash SHA-256 del archivo** · Gravedad: `Warning`

- **Qué significa:** Falló la lectura del archivo para calcular su huella SHA-256.
- **Causas habituales:** Archivo bloqueado en exclusiva, borrado justo antes de leerlo, sin permisos NTFS o ruta demasiado larga.
- **Qué hacer:** Comprueba si el archivo sigue en disco o está bloqueado por un proceso activo; queda anotado en cobertura incompleta.

### BH-1602

**Error al verificar la firma digital Authenticode** · Gravedad: `Warning`

- **Qué significa:** `Get-AuthenticodeSignature` falló al inspeccionar el binario (el estado se marca `InspectionError`, nunca como válido ni automáticamente como sin firma).
- **Causas habituales:** Servicio **Servicios de cifrado (`CryptSvc`)** detenido, archivo bloqueado o catálogo de Windows dañado.
- **Qué hacer:** No concluyas que el archivo carece de firma solo por este error; comprueba `Get-Service CryptSvc` y verifica la firma manualmente.

### BH-1603

**Error al analizar cabecera PE o entropía del archivo** · Gravedad: `Warning`

- **Qué significa:** No se pudieron leer los magic bytes, las secciones PE o la entropía de Shannon del archivo.
- **Causas habituales:** Archivo truncado, corrupto, bloqueado por otro proceso o puesto en cuarentena.
- **Qué hacer:** Si el archivo es sospechoso, adquiérelo desde un entorno externo para analizarlo manualmente.

### BH-1604

**Error al evaluar manipulación temporal (Timestomping)** · Gravedad: `Warning`

- **Qué significa:** No se pudieron comprobar las fechas NTFS del archivo o los archivos de referencia del sistema (`kernel32.dll`, `cmd.exe`) para el análisis ponderado anti-timestomping.
- **Causas habituales:** Permisos restringidos o archivo desaparecido durante la comprobación.
- **Qué hacer:** Revisa manualmente las fechas MACB y la fecha de compilación PE del archivo en `16_AnalyzedFiles.csv`.

### BH-1605

**Error al leer texto de script o acceso directo `.lnk`** · Gravedad: `Warning`

- **Qué significa:** No se pudo leer el contenido de un script o decodificar la estructura binaria de un archivo `.lnk`.
- **Causas habituales:** Archivo bloqueado, sin permisos o `.lnk` corrupto/truncado.
- **Qué hacer:** El archivo se registra como no evaluado; inspecciónalo manualmente en una máquina virtual aislada.

### BH-1606

**Límite de seguridad del desofuscador alcanzado (NO VERIFICADO)** · Gravedad: `Warning`

- **Qué significa:** El script superó una protección anticolapso del motor estático: 25 segundos por script, 6 MB de texto, 16 MB al descomprimir GZip/Deflate, 5 capas anidadas o 2 segundos en una expresión regular.
- **Causas habituales:** Bombas de descompresión, scripts inflados con relleno o expresiones muy complejas.
- **Qué hacer:** BunnyHunter marca el script como **NO VERIFICADO** (nunca como limpio) y suma la señal `SIG_UNRESOLVED_OBFUSCATION`. Analiza esa muestra en un laboratorio aislado.

### BH-1607

**Error al resolver una capa de ofuscación (NO VERIFICADO)** · Gravedad: `Warning`

- **Qué significa:** Una capa interna (CMD, PowerShell, VBScript, JScript, AES o decodificación) produjo una excepción al procesarse estáticamente. Se conserva lo resuelto hasta ese punto.
- **Causas habituales:** Sintaxis deliberadamente malformada para romper analizadores o carga cifrada con clave externa.
- **Qué hacer:** El archivo figura como **NO VERIFICADO**; revisa el texto parcial en `acquisition\deobfuscated\` y estudia la muestra en laboratorio.

### BH-1608

**No se pudo guardar el texto desofuscado en disco** · Gravedad: `Warning`

- **Qué significa:** No se pudo crear `acquisition\deobfuscated\` o guardar el `.txt` con el texto reconstruido de un script.
- **Causas habituales:** Microsoft Defender u otro antivirus bloqueó la escritura al reconocer código malicioso en claro, o faltan permisos/espacio en `output\`.
- **Qué hacer:** El resumen y los indicadores siguen disponibles en la sección 15.3 del informe HTML; no desactives tu antivirus, revisa la alerta que generó.

### BH-1609

**Desofuscación de líneas de comandos incompleta o agotada** · Gravedad: `Warning`

- **Qué significa:** Se alcanzó el límite global de 180 segundos o falló la desofuscación de alguna línea de comandos (procesos, persistencia o eventos 4104/4688).
- **Causas habituales:** Volumen muy elevado de eventos 4104/4688 o comandos fuertemente ofuscados.
- **Qué hacer:** Revisa los elementos resueltos en la sección 15.3 y las entradas pendientes en cobertura incompleta (sección 5.1).

### BH-1610

**Cola de análisis de archivos vacía** · Gravedad: `Warning`

- **Qué significa:** Ejecutaste la opción `[6]` pero no había rutas sospechosas acumuladas en la sesión.
- **Causas habituales:** Lanzar `[6]` directamente antes de ejecutar `[2]`–`[5]`, o equipo sin hallazgos en pasos previos.
- **Qué hacer:** Ejecuta primero `[2]`, `[3]`, `[4]` y `[5]` (o `AUTO`), o indica rutas propias en `AdditionalKnownArtifacts` / `-ExternalIocFilePath`.

---

## BH-17xx: Preservación, ZIP, manifiesto, correlación y clasificación

### BH-1701

**Error al copiar una evidencia durante la preservación** · Gravedad: `Error`

- **Qué significa:** Falló la copia de un archivo sospechoso a `preservation\staging\` en el paso `[7]`.
- **Causas habituales:** Archivo bloqueado por un proceso activo, eliminado por el antivirus o disco lleno.
- **Qué hacer:** El fallo queda anotado en `manifest.json` y el resto de evidencias continúa preservándose. Si la muestra es crítica, adquiérela en frío desde un entorno externo.

### BH-1702

**Discrepancia crítica de SHA-256 al preservar evidencia** · Gravedad: `Critical`

- **Qué significa:** El SHA-256 de la copia en `preservation\staging\` no coincidió con el SHA-256 calculado en origen. La copia corrupta se elimina automáticamente para no empaquetarla en el ZIP.
- **Causas habituales:** El archivo se modificó mientras se copiaba, interferencia de un antivirus/malware o fallo del disco.
- **Qué hacer:** Repite la preservación `[7]` o adquiere la muestra en frío desde una estación limpia.

### BH-1703

**Error al crear huella parcial (`PartialPreservation`)** · Gravedad: `Error`

- **Qué significa:** Un archivo superaba `MaxPreservationSizeMB` y falló la generación de sus fragmentos de 2 MB iniciales/finales o de su ficha `.huella.json` (los fragmentos huérfanos se limpian automáticamente).
- **Causas habituales:** Archivo bloqueado, disco lleno o permisos de lectura denegados.
- **Qué hacer:** Comprueba espacio libre y permisos, y conserva el archivo original aparte para analizarlo fuera del equipo.

### BH-1704

**Error al crear o verificar el paquete ZIP de evidencias** · Gravedad: `Error`

- **Qué significa:** No se pudo cargar `System.IO.Compression.FileSystem`, sustituir un ZIP previo o comprimir `preservation\staging\` en el archivo ZIP final.
- **Causas habituales:** Antivirus interceptando el ZIP recién creado, disco lleno, ZIP previo abierto por otro programa o `ConstrainedLanguage`.
- **Qué hacer:** Revisa el espacio libre y las alertas del antivirus; las copias verificadas pueden seguir disponibles en `preservation\staging\`.

### BH-1705

**Error al escribir el manifiesto forense o limpiar staging** · Gravedad: `Error`

- **Qué significa:** No se pudo preparar `preservation\staging\` o guardar `manifest.json` / `manifest.txt`.
- **Causas habituales:** Archivo de manifiesto abierto en otro programa, permisos insuficientes o falta de espacio.
- **Qué hacer:** Cierra cualquier visor que mantenga bloqueada la carpeta `preservation\` y repite `[7]`.

### BH-1706

**Error en el motor de correlación o cronología** · Gravedad: `Error`

- **Qué significa:** Uno o más bloques de correlación multi-fuente o la construcción de la línea temporal fallaron.
- **Causas habituales:** Datos con formato inesperado en una fuente adquirida o fallo al exportar `17_Correlations` / `18_IncidentTimeline`.
- **Qué hacer:** Consulta el detalle técnico en `audit\audit_log.txt` y comprueba que los pasos `[1]`–`[6]` finalizaron correctamente.

### BH-1707

**Error en la clasificación de 63 categorías o datos previos ausentes** · Gravedad: `Error`

- **Qué significa:** El motor de clasificación `[8]` encontró un fallo o se ejecutó en modo real sin haber ejecutado antes ningún módulo de adquisición (`[1]`–`[6]`).
- **Causas habituales:** Seleccionar `[8]` al abrir el menú sin recopilar datos antes, o error interno durante la evaluación.
- **Qué hacer:** Ejecuta primero `[1]` a `[6]` (o `AUTO`) y después `[8]`.

### BH-1708

**Error al registrar evidencia en el inventario de sesión** · Gravedad: `Warning`

- **Qué significa:** No se pudo añadir un perfil de archivo o artefacto cifrado a las listas de custodia de la sesión (`Evidence.ps1`).
- **Causas habituales:** Objeto de entrada sin propiedad `FullPath` o con campos malformados.
- **Qué hacer:** Consulta `audit\audit_log.txt` y revisa el archivo correspondiente en `acquisition\16_AnalyzedFiles.csv`.

---

## BH-18xx: Criptografía BHV2/BHV1, contraseñas, blindaje y autointegridad

### BH-1801

**Contraseña vacía o cancelada** · Gravedad: `Error`

- **Qué significa:** Se pulsó Enter sin escribir contraseña o se canceló la solicitud al cifrar, descifrar o activar `[BLINDAR]`.
- **Causas habituales:** Contraseña vacía en el prompt o `-VaultPassword` vacío.
- **Qué hacer:** Introduce una contraseña no vacía. En la generación del informe `[9]`, el HTML y su testigo `.sha256.txt` se conservan igualmente aunque se omita el contenedor `.aes`.

### BH-1802

**Parámetros criptográficos fuera de rango seguro** · Gravedad: `Error`

- **Qué significa:** Se invocó la derivación de claves con menos de 200.000 iteraciones PBKDF2 o un `salt` menor de 16 bytes.
- **Causas habituales:** Llamada manual a `Invoke-BHPbkdf2DeriveBytes` con valores inseguros.
- **Qué hacer:** Usa los parámetros por defecto de BHV2 (210.000 iteraciones y salt aleatorio de 16 bytes).

### BH-1803

**Contenedor cifrado truncado o cabecera inválida** · Gravedad: `Error`

- **Qué significa:** El archivo `.aes` que intentas descifrar es demasiado corto, no tiene cabecera `BHV2` ni `BHV1` válida, o indica iteraciones/tamaño incoherentes.
- **Causas habituales:** Copia interrumpida, archivo equivocado o corrupción en almacenamiento.
- **Qué hacer:** Comprueba que seleccionaste el `.aes` correcto y verifica su SHA-256 frente al testigo `.sha256.txt`.

### BH-1804

**Contraseña incorrecta o contenedor BHV2 manipulado (HMAC inválido)** · Gravedad: `Error`

- **Qué significa:** La comprobación HMAC-SHA256 falló antes de descifrar el archivo: o la contraseña no es correcta, o algún byte del archivo `.aes` fue alterado.
- **Causas habituales:** Error al teclear la contraseña (mayúsculas/teclado) o modificación del contenedor.
- **Qué hacer:** Revisa la contraseña y comprueba el hash SHA-256 del `.aes` con `certutil -hashfile <archivo.aes> SHA256`.

### BH-1805

**Error durante el cifrado o descifrado del archivo** · Gravedad: `Error`

- **Qué significa:** Falló una operación criptográfica AES-256 o la lectura/escritura del archivo cifrado.
- **Causas habituales:** Archivo de origen/destino bloqueado, permisos insuficientes, .NET `< 4.7.2`, política FIPS o clave errónea en formato legado BHV1.
- **Qué hacer:** Comprueba el detalle en `audit\audit_log.txt`, permisos de escritura y versión de .NET Framework.

### BH-1806

**Formato cifrado legado BHV1 detectado** · Gravedad: `Warning`

- **Qué significa:** El archivo que estás descifrando usa el formato antiguo `BHV1` (sin autenticación HMAC previa). Solo se soporta para compatibilidad al descifrar.
- **Causas habituales:** Archivo creado con una versión antigua de BunnyHunter.
- **Qué hacer:** Si vas a conservarlo cifrado, vuelve a cifrarlo en formato `BHV2` con `Protect-BHFileWithPassword`.

### BH-1807

**Contraseña incorrecta en el desbloqueo `[BLINDAR]`** · Gravedad: `Warning`

- **Qué significa:** La contraseña introducida no coincide con la configurada al activar `[BLINDAR]`; la acción de escritura queda denegada.
- **Causas habituales:** Error al escribir la contraseña de desbloqueo de la sesión.
- **Qué hacer:** Introduce la misma contraseña que usaste al activar `[BLINDAR]`.

### BH-1808

**Alerta de integridad en los scripts de BunnyHunter** · Gravedad: `Critical`

- **Qué significa:** Uno o más archivos `.ps1`/`.psd1` de BunnyHunter cambiaron en disco, desaparecieron o no coinciden con el hash de referencia (`-ExpectedScriptSha256`, `-ReferenceHashFilePath` o la línea base en RAM).
- **Causas habituales:** Modificación accidental durante la ejecución, intervención de un antivirus o manipulación por malware en el equipo analizado.
- **Qué hacer:** Detén el análisis de inmediato y valida la copia desde un equipo limpio usando `docs\file_manifest.sha256` o un manifiesto externo en medio de solo lectura.

### BH-1809

**Archivo de hashes de referencia inválido o ilegible** · Gravedad: `Error`

- **Qué significa:** No se encontró o no se pudo leer el manifiesto indicado en `-ReferenceHashFilePath`, o no contenía pares `<SHA-256> <ruta>` válidos.
- **Causas habituales:** Ruta incorrecta o archivo de manifiesto dañado/vacío.
- **Qué hacer:** Genera un manifiesto válido con `.\tools\Write-HashManifest.ps1` y asegúrate de pasar su ruta correcta.

### BH-1810

**Fallo en autodefensa anti-tamper o al activar `[BLINDAR]`** · Gravedad: `Warning`

- **Qué significa:** No se pudo completar la verificación de autodefensa o el marcado en solo lectura (`+R`) de todos los archivos del toolkit al ejecutar `[BLINDAR]`.
- **Causas habituales:** Permisos insuficientes sobre algún archivo de la carpeta del proyecto o archivo bloqueado.
- **Qué hacer:** Revisa los detalles en `audit\audit_log.txt` y comprueba los permisos de la carpeta donde reside BunnyHunter.

### BH-1811

**Discrepancia de hash SHA-256 al sellar el informe en disco** · Gravedad: `Critical`

- **Qué significa:** El SHA-256 del informe HTML recién guardado en disco no coincide con los bytes generados en RAM, o falló la verificación cruzada con `Get-FileHash`.
- **Causas habituales:** Alteración inmediata del archivo en disco (malware, filtro del sistema de archivos o antivirus modificando el HTML) o error de escritura.
- **Qué hacer:** Desconfía del equipo analizado, copia el informe y comprueba su hash desde una estación limpia con `certutil -hashfile`.

---

## BH-19xx: Informe HTML, anexos, contención, remediación y verificación

### BH-1901

**Error al generar el informe HTML o su testigo SHA-256** · Gravedad: `Error`

- **Qué significa:** Falló la creación de la carpeta destino, la escritura del informe HTML, el sellado `+R` o la escritura del archivo testigo `.sha256.txt`.
- **Causas habituales:** Informe previo abierto/bloqueado, disco lleno, ruta destino inválida o permisos insuficientes en `reports\`.
- **Qué hacer:** Cierra cualquier pestaña/programa que bloquee el archivo, comprueba espacio libre y permisos, y ejecuta de nuevo `[9]`.

### BH-1902

**Error al procesar observaciones o anexos del técnico** · Gravedad: `Warning`

- **Qué significa:** Falló la lectura/incrustación de uno o más archivos en `annexes\` al compilar las secciones 28–29, o ocurrió un error en el navegador al adjuntar, previsualizar o guardar la copia con observaciones.
- **Causas habituales:** Archivo de anexo bloqueado, tamaño superior a 10 MB (o 30 MB en total), JSON de observaciones corrupto o bloqueo de descargas del navegador.
- **Qué hacer:** Cierra programas que bloqueen el anexo, respeta los límites de tamaño y regenera el informe con `[9]` (o entrega los archivos grandes aparte junto a su SHA-256).

### BH-1903

**Acción de respuesta cancelada o denegada** · Gravedad: `Warning`

- **Qué significa:** Una propuesta de `[11]` Contención o `[12]` Remediación no se aplicó porque se eligió `NO`, se escribió una opción no reconocida en `[7A]` o no se escribió exactamente `SI ESTOY SEGURO` en `[7B]`.
- **Causas habituales:** Cancelación voluntaria o error tipográfico en la doble confirmación.
- **Qué hacer:** Si realmente deseas aplicar la medida, repite la opción y escribe `AUTORIZAR` (o `DESACTIVAR_VM`) seguido de exactamente `SI ESTOY SEGURO`.

### BH-1904

**No se pudo detener el proceso objetivo** · Gravedad: `Error`

- **Qué significa:** Falló `Stop-Process`, el proceso seguía activo tras intentarlo o se abortó por seguridad al detectar que el PID ya correspondía a otro proceso distinto (reutilización de PID).
- **Causas habituales:** Proceso protegido (PPL/sistema), falta de privilegios de Administrador, proceso ya finalizado o PID reutilizado por Windows.
- **Qué hacer:** Refresca la lista de procesos con `[3]` y ejecuta como Administrador. Los procesos protegidos a nivel de kernel/PPL requieren arranque en un entorno limpio.

### BH-1905

**No se pudo deshabilitar o detener el servicio** · Gravedad: `Error`

- **Qué significa:** Falló `Set-Service -StartupType Disabled` o `Stop-Service -Force`, o el servicio no quedó en estado `Stopped`/`Disabled`.
- **Causas habituales:** Falta de elevación, servicio protegido por el kernel/antivirus, dependencias activas o controlador que requiere reinicio.
- **Qué hacer:** Ejecuta como Administrador. Si el inicio quedó deshabilitado antes de fallar la parada, el cambio ya queda registrado en `Revert-BHContainment.ps1`.

### BH-1906

**No se pudo deshabilitar la tarea programada** · Gravedad: `Error`

- **Qué significa:** Falló `Disable-ScheduledTask` o la tarea no quedó en estado `Disabled`.
- **Causas habituales:** Falta de permisos de Administrador, tarea ya eliminada o servicio Programador de tareas detenido.
- **Qué hacer:** Ejecuta PowerShell como Administrador y comprueba el estado de la tarea en el Programador de tareas.

### BH-1907

**No se pudo crear o verificar la regla de cortafuegos** · Gravedad: `Error`

- **Qué significa:** Falló `New-NetFirewallRule` o la regla con `-Group BunnyHunter` no pudo verificarse como `Block` y `Enabled`.
- **Causas habituales:** Sin privilegios de Administrador, servicio `MpsSvc` detenido o parámetro de red rechazado por Windows Firewall.
- **Qué hacer:** Ejecuta como Administrador y verifica que el servicio **Windows Defender Firewall (`MpsSvc`)** está activo.

### BH-1908

**No se pudo generar la Jaula VM cifrada (`.zip.aes`)** · Gravedad: `Error`

- **Qué significa:** Falló el empaquetado de muestras en `Malware_Caged_Sample_<id>.zip` o su cifrado BHV2 (`.zip.aes`).
- **Causas habituales:** Contraseña vacía/cancelada, espacio insuficiente en disco, error de `System.IO.Compression.FileSystem` o bloqueo del ZIP por antivirus.
- **Qué hacer:** Introduce una contraseña no vacía (o usa `-VaultPassword`), comprueba espacio y permisos en `preservation\` y repite el paso si es necesario.

### BH-1909

**No se pudo deshabilitar el archivo renombrándolo a `.disabled`** · Gravedad: `Error`

- **Qué significa:** Falló el renombrado seguro de un binario/DLL/script a `<archivo>.disabled` durante `[12]` Remediación.
- **Causas habituales:** El archivo está cargado en memoria por un proceso o servicio activo, bloqueado por un antivirus, ya no existe o requiere permisos elevados.
- **Qué hacer:** Detén primero el proceso o servicio propietario con `[11]` Contención y repite `[12]` como Administrador.

### BH-1910

**No se pudo respaldar o eliminar el valor del Registro** · Gravedad: `Error`

- **Qué significa:** El valor del Registro ya no existía o Windows denegó su modificación en `[12]`.
- **Causas habituales:** Sin privilegios de Administrador o permisos ACL restrictivos sobre la clave.
- **Qué hacer:** Ejecuta PowerShell como Administrador y revisa la clave manualmente antes de reintentar.

### BH-1911

**No se pudo retirar la exclusión de Microsoft Defender** · Gravedad: `Error`

- **Qué significa:** Falló `Remove-MpPreference` o, tras ejecutarlo, la exclusión seguía activa en Defender.
- **Causas habituales:** **Protección contra alteraciones (Tamper Protection)** activada en Seguridad de Windows, exclusión impuesta por directiva de grupo (GPO/Intune) o falta de permisos de Administrador.
- **Qué hacer:** Retira la exclusión manualmente desde **Seguridad de Windows → Protección contra virus y amenazas → Exclusiones** o revisa la directiva de dominio.

### BH-1912

**No se pudo generar el script de reversión `Revert-BHContainment.ps1`** · Gravedad: `Error`

- **Qué significa:** Se aplicaron cambios en `[11]` o `[12]`, pero falló la escritura de `Revert-BHContainment.ps1` en `output\` y en la carpeta de la sesión.
- **Causas habituales:** Disco lleno, permisos bloqueados o archivo previo en solo lectura bloqueado.
- **Qué hacer:** Comprueba espacio y permisos en `output\` y consulta la lista exacta de cambios aplicados en `audit\audit_log.txt` para poder revertirlos si lo necesitas.

### BH-1913

**Comprobaciones fallidas en la verificación posterior `[13]`** · Gravedad: `Warning`

- **Qué significa:** Una o más comprobaciones de `[13]` devolvieron `Passed = False` (ZIP o manifiesto ausente/alterado, menos de 63 categorías evaluadas, reglas de firewall desaparecidas/desactivadas, binarios `.disabled` reactivados, script de reversión ausente o scripts de BunnyHunter modificados).
- **Causas habituales:** No se ejecutaron `[7]` o `[8]` antes de `[13]`, el antivirus movió un ZIP, o un agente persistente revirtió la contención.
- **Qué hacer:** Revisa la tabla impresa en consola y `acquisition\20_PostVerification.txt` para ver qué comprobación concreta falló y por qué.

### BH-1914

**Error al exportar o verificar el paquete de evidencias `[14]`** · Gravedad: `Error`

- **Qué significa:** El paquete ZIP de evidencias o `manifest.json` no existe en disco, desapareció tras generarse o su SHA-256 actual no coincide con el calculado en `[7]`.
- **Causas habituales:** Un antivirus movió o borró el ZIP al detectar una muestra contenida, o el archivo fue modificado tras la preservación.
- **Qué hacer:** Revisa el historial del antivirus, regenera el paquete con `[7]` y cópialo inmediatamente a un medio externo seguro.

### BH-1915

**Sin propuestas disponibles o sin preservación previa** · Gravedad: `Warning`

- **Qué significa:** Intentaste ejecutar `[11]` Contención o `[12]` Remediación sin hallazgos previos que respalden propuestas, o sin haber ejecutado todavía `[7]` Preservación de evidencias.
- **Causas habituales:** Abrir `[11]` o `[12]` antes de pasar los pasos de investigación `[1]`–`[7]`, o equipo sin indicadores que requieran intervención.
- **Qué hacer:** Ejecuta primero `[1]`–`[7]` (o `AUTO`) para recopilar evidencias y sellar el ZIP antes de evaluar cualquier cambio sobre el sistema.

> [!NOTE]
> Los códigos `BH-1916` a `BH-1919` eran del antiguo actualizador y de la comprobación de versión, que se eliminaron. Están retirados y no se reutilizarán para otra cosa.

---

## BH-20xx: Antievasión del escaneo, rootkits, autoborrado y bombas lógicas

Lo que estos módulos (opción `[16]` y paso de `AUTO`) no pueden comprobar se declara **NO VERIFICADO** en la sección de cobertura del informe; nunca se da por limpio.

### BH-2001

**Componente nativo no disponible** · Gravedad: `Error`

- **Qué significa:** No se pudo cargar `src\native\BunnyHunterNative.cs`, el código de solo lectura que recorre carpetas sin normalizar nombres, abre procesos por número, lista los controladores del núcleo y lee el diario USN y la MFT. Todas esas comprobaciones quedan NO VERIFICADO.
- **Causas habituales:** El archivo falta o un antivirus lo puso en cuarentena; ha cambiado desde que arrancó BunnyHunter (posible manipulación); PowerShell está en modo de lenguaje restringido (AppLocker/WDAC); o falló la compilación.
- **Qué hacer:** Restaura el archivo desde una copia íntegra, compruébalo con `docs\file_manifest.sha256` y ejecuta BunnyHunter en una consola PowerShell normal.

### BH-2002

**Una comprobación antievasión no se pudo completar** · Gravedad: `Warning`

- **Qué significa:** Falló una de las fuentes del módulo antievasión (recorrido de archivos, Defender, Registro, herramientas bloqueadas o archivo hosts). Las demás se revisaron igualmente.
- **Causas habituales:** Permisos insuficientes, Defender no instalado o un error puntual de Windows.
- **Qué hacer:** Mira el detalle en `audit\audit_log.txt`. Si es por permisos, repite como Administrador.

### BH-2003

**Carpetas que no se pudieron abrir (punto ciego)** · Gravedad: `Warning`

- **Qué significa:** Durante el recorrido había carpetas que no se pudieron abrir. Su contenido no se ha analizado.
- **Causas habituales:** Ejecución sin Administrador, o carpetas con permisos de denegación. El malware usa esos permisos para que los escáneres no entren.
- **Qué hacer:** Repite como Administrador. Si ni siquiera un administrador puede abrir una carpeta de usuario, el informe la lista como hallazgo `CARPETA_INACCESIBLE`.

### BH-2004

**Comprobación de bajo nivel que necesita Administrador** · Gravedad: `Warning`

- **Qué significa:** Windows solo deja leer como Administrador los controladores cargados en el núcleo, el diario USN, la MFT en bruto, el registro BAM, el registro de Seguridad y las tareas del Registro (TaskCache).
- **Causas habituales:** Consola abierta sin "Ejecutar como administrador".
- **Qué hacer:** Abre PowerShell como Administrador y repite la opción `[16]`.

### BH-2005

**Una comprobación de rootkits o bombas lógicas no se pudo completar** · Gravedad: `Warning`

- **Qué significa:** Falló una de las vistas cruzadas (procesos, controladores, tareas, Registro o MFT) o una de las fuentes de autoborrado y bombas lógicas. El resto se revisó igualmente.
- **Causas habituales:** Servicio WMI o Programador de tareas que no responde, permisos o un error puntual.
- **Qué hacer:** Mira el detalle en `audit\audit_log.txt`. Si la misma fuente falla siempre, puede que algo la esté bloqueando a propósito: anótalo.

### BH-2006

**No se pudo leer el diario USN** · Gravedad: `Warning`

- **Qué significa:** No se pudieron leer los borrados recientes del diario de cambios del disco, que sirven para detectar programas que se ejecutan y se borran solos.
- **Causas habituales:** Sin Administrador, diario desactivado o borrado (`fsutil usn deletejournal`).
- **Qué hacer:** Ejecuta como Administrador. Si el diario no existe en un equipo que se usa a diario, es sospechoso: alguien pudo borrarlo.

### BH-2007

**Fallo en la lectura NTFS en bruto de la vista cruzada** · Gravedad: `Warning`

- **Qué significa:** No se pudo leer la MFT para compararla con lo que devuelve Windows, así que la búsqueda de archivos ocultos por un rootkit queda NO VERIFICADO.
- **Causas habituales:** Volumen que no es NTFS, BitLocker bloqueado, error de lectura del disco o registro MFT dañado.
- **Qué hacer:** Comprueba que el volumen es NTFS y está desbloqueado. Si el disco da errores, haz primero una imagen forense.

### BH-2008

**Recorrido parcial por límite de tiempo o de elementos** · Gravedad: `Warning`

- **Qué significa:** Una zona tenía más archivos de los que caben en el límite configurado y solo se revisó en parte.
- **Causas habituales:** Perfiles con muchísimos archivos (cachés, `node_modules`, descargas) o un disco lento.
- **Qué hacer:** Sube `MaxEntriesPerRoot`, `TimeBudgetSecondsPerRoot` o `TotalTimeBudgetSeconds` en `config\EvasionSignatures.psd1` y repite `[16]`.

### BH-2009

**Catálogo `config\EvasionSignatures.psd1` ausente o inválido** · Gravedad: `Error`

- **Qué significa:** No se pudo cargar el archivo de reglas de los módulos antievasión y de rootkits.
- **Causas habituales:** Archivo borrado, editado con un error de sintaxis o en cuarentena.
- **Qué hacer:** Restáuralo desde una copia íntegra y comprueba su hash con `docs\file_manifest.sha256`.

---

## BH-21xx: Recuperación de archivos por ruta

La opción `[17]` (o `-RecoverPath`) saca una copia verificada de cualquier archivo. Cada recuperación deja `recuperacion.json` con todos los intentos y avisos.

### BH-2101

**Ruta de recuperación vacía o no válida** · Gravedad: `Error`

- **Qué significa:** La ruta no es absoluta.
- **Causas habituales:** Falta la letra de unidad o se escribió una ruta relativa.
- **Qué hacer:** Escribe la ruta completa, por ejemplo `C:\Users\usuario\Documents\documento.txt`. Para un flujo alternativo usa `archivo:flujo`.

### BH-2102

**Archivo no encontrado por ningún método** · Gravedad: `Error`

- **Qué significa:** Ni la API, ni la MFT en bruto (borrados incluidos), ni las copias sombra, ni la Papelera tienen ese archivo.
- **Causas habituales:** Ruta mal escrita (mayúsculas, caracteres invisibles) o archivo borrado hace tiempo cuyo registro MFT ya se reutilizó.
- **Qué hacer:** Revisa la ruta. Si se borró hace tiempo, prueba con una herramienta de tallado (*carving*) sobre una imagen del disco.

### BH-2103

**Un método de recuperación falló; se prueba el siguiente** · Gravedad: `Warning`

- **Qué significa:** La copia por un método (API, copia de seguridad o copia sombra) no fue posible.
- **Causas habituales:** Archivo bloqueado en exclusiva, permisos o copia sombra no accesible.
- **Qué hacer:** Nada: BunnyHunter prueba el siguiente método. Cada intento queda en `recuperacion.json`.

### BH-2104

**Lectura NTFS en bruto no disponible** · Gravedad: `Warning`

- **Qué significa:** No se puede leer el volumen en bruto, así que no se pueden sacar archivos bloqueados en exclusiva, ocultos por un rootkit ni borrados.
- **Causas habituales:** Sin Administrador, componente nativo no disponible (`BH-2001`) o ruta de red.
- **Qué hacer:** Ejecuta como Administrador sobre una ruta local con letra de unidad.

### BH-2105

**Error en la lectura NTFS en bruto** · Gravedad: `Error`

- **Qué significa:** Falló la lectura de la MFT o de los datos del archivo.
- **Causas habituales:** Volumen que no es NTFS (FAT32, exFAT, ReFS), registro dañado o errores físicos del disco.
- **Qué hacer:** Comprueba el sistema de archivos. Si el disco falla, haz primero una imagen forense y trabaja sobre ella.

### BH-2106

**Copia recuperada pero NO VERIFICADA** · Gravedad: `Warning`

- **Qué significa:** Hay copia, pero no se puede garantizar que sea el contenido original. Puede deberse a que:
  - el archivo estaba borrado y parte de sus datos pueden estar sobrescritos;
  - está cifrado con EFS (se guarda cifrado);
  - está comprimido por WOF (la copia en bruto no tiene los datos descomprimidos);
  - la lectura por la API y la lectura de la MFT dan contenidos distintos.
- **Causas habituales:** Archivo borrado, cifrado o comprimido por el sistema. Si la API y la MFT no coinciden, puede ser un archivo que cambió mientras se copiaba o un rootkit que falsea lo que se lee.
- **Qué hacer:** Lee las notas de `recuperacion.json` antes de usar la copia. Si la API y la MFT no coinciden, compara las dos copias que se guardan.

### BH-2107

**El archivo escrito no coincide con lo leído** · Gravedad: `Error`

- **Qué significa:** El SHA-256 de la copia guardada no es el de los bytes leídos del origen.
- **Causas habituales:** Fallo del disco o de la memoria USB de destino.
- **Qué hacer:** No uses esa copia (queda renombrada como `.HASH_DISTINTO`). Repite la recuperación en otro destino.

### BH-2108

**Espacio insuficiente en el destino** · Gravedad: `Error`

- **Qué significa:** La carpeta de destino no tiene espacio suficiente para la copia y su verificación.
- **Causas habituales:** Disco o memoria USB casi llenos.
- **Qué hacer:** Elige un destino con, al menos, el doble del tamaño del archivo libre.

### BH-2109

**Archivo borrado y destino en el mismo disco** · Gravedad: `Warning`

- **Qué significa:** El archivo está borrado y la carpeta de destino está en el mismo volumen. Escribir ahí podría machacar justo los datos que se quieren recuperar, así que no se ha escrito nada.
- **Causas habituales:** Destino por defecto (la carpeta de la sesión, que suele estar en `C:`).
- **Qué hacer:** Repite con la carpeta de destino en otro disco, por ejemplo una memoria USB.

### BH-2110

**La ruta es una carpeta** · Gravedad: `Warning`

- **Qué significa:** Se indicó una carpeta sin confirmar que se quieren recuperar todos sus archivos.
- **Causas habituales:** No se escribió `SI` al confirmarlo en el menú.
- **Qué hacer:** Vuelve a indicarla y escribe `SI`. Por línea de comandos, `-RecoverPath` ya recorre carpetas.

### BH-2111

**No se pudieron escribir los metadatos de la recuperación** · Gravedad: `Warning`

- **Qué significa:** La copia se hizo, pero falló la escritura de `recuperacion.json`, del testigo SHA-256 o del atributo de solo lectura.
- **Causas habituales:** Permisos o espacio en el destino.
- **Qué hacer:** Anota a mano el SHA-256 que muestra la consola y revisa el destino.