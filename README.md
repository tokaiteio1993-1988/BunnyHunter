<p align="center">
  <img src="assets/logo.svg" alt="BunnyHunter: análisis forense y caza de malware en Windows" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/PowerShell-5.1-5391FE?style=for-the-badge" alt="PowerShell 5.1">
  <img src="https://img.shields.io/badge/Windows-10%20%7C%2011%20%7C%20Server-0078D6?style=for-the-badge" alt="Windows 10, 11 y Server">
  <img src="https://img.shields.io/badge/Por%20defecto-solo%20lectura-2EA44F?style=for-the-badge" alt="Solo lectura por defecto">
  <a href="LICENSE"><img src="https://img.shields.io/badge/Licencia-MIT-8A2BE2?style=for-the-badge" alt="Licencia MIT"></a>
</p>

<p align="center">
  <b>Creado por <a href="https://github.com/tokaiteio1993-1988">@tokaiteio1993-1988</a></b>
</p>

<p align="center">
  <a href="#inicio-rápido">Inicio rápido</a> ·
  <a href="#qué-investiga">Qué investiga</a> ·
  <a href="#el-menú">El menú</a> ·
  <a href="#resultados">Resultados</a> ·
  <a href="#avisos-de-antivirus">Antivirus</a> ·
  <a href="#limitaciones">Limitaciones</a> ·
  <a href="#uso-responsable-y-aviso-legal">Aviso legal</a>
</p>

---

**BunnyHunter** ayuda a averiguar si un equipo Windows está infectado. Revisa procesos, servicios, red, registro, Microsoft Defender y archivos, cruza lo que encuentra y lo entrega en un informe HTML con sus evidencias.

Funciona con el PowerShell 5.1 que ya trae Windows 10 y 11, y también con PowerShell 7. No instala nada, no tiene telemetría y no envía datos a ningún servidor. No se conecta a ningún servidor: todo el análisis es local.

> [!IMPORTANT]
> **Herramienta defensiva.** Úsala solo en equipos tuyos o con autorización expresa de su propietario. No incluye malware, exploits ni herramientas de ataque. Los nombres de programas como Scapy o Nmap que aparecen en el código sirven para **detectarlos**. Lee el [aviso legal](DISCLAIMER.md) antes de usarla y consulta [ANTIVIRUS.md](ANTIVIRUS.md) si Defender o AMSI muestran un aviso.

## Por qué BunnyHunter

- **No toca el sistema por defecto.** La contención y la remediación están bloqueadas salvo que arranques con `-AllowResponseActions`, y aun así cada acción pide doble confirmación.
- **Explica sus conclusiones.** Cada clasificación muestra evidencias a favor, en contra y ausentes, además del nivel de confianza.
- **Abre el código ofuscado.** Reconstruye CMD, PowerShell, VBScript y JScript sin ejecutarlos. Si algo no se puede resolver, lo marca «NO VERIFICADO»: nunca lo da por limpio.
- **Contrasta fuentes.** Compara procesos con conexiones TCP, y servicios con el registro, para detectar elementos ocultos.
- **No se deja engañar fácilmente.** Busca lo que esconde un archivo al escáner (nombres trampa, flujos alternativos, carpetas bloqueadas) y lo que delata a un rootkit: lo que una vista del sistema muestra y otra oculta.
- **Recupera lo que el malware esconde o borra.** Saca una copia verificada de cualquier archivo a partir de su ruta, aunque esté bloqueado, oculto o borrado.
- **Deja rastro de todo.** Cada operación queda en una bitácora, y las copias preservadas se comprueban con doble hash SHA-256.
- **Permite dar marcha atrás.** Si aplicas cambios, genera un script para ayudarte a revertirlos.

## Inicio rápido

**Necesitas** Windows 10, 11 o Server 2016 en adelante y Windows PowerShell 5.1. Ejecútalo como administrador para tener visibilidad completa.

1. Descarga el proyecto:

   ```powershell
   git clone https://github.com/tokaiteio1993-1988/BunnyHunter.git
   ```

2. Entra en la carpeta:

   ```powershell
   Set-Location .\BunnyHunter
   ```

3. Abre el menú:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\BunnyHunter.ps1
   ```

4. Escribe `AUTO` y pulsa Enter. Se ejecutan los pasos 1 a 9 y el 16, que incluyen copiar las evidencias y crear un ZIP (evítalo con `-NoPreservation`). Al generar el informe se pide una contraseña para cifrar su copia.

`-ExecutionPolicy Bypass` solo afecta a ese proceso; no cambia la política del equipo. Revisa siempre el código antes de ejecutar cualquier script como administrador.

### Versiones nuevas

BunnyHunter **no se actualiza solo** ni consulta si hay versiones nuevas: no hace ninguna conexión que delate de dónde viene. Las versiones nuevas se copian a mano desde un equipo limpio y se comprueban con `docs/file_manifest.sha256`. Conserva tu carpeta `output\`.

## Qué investiga

| Área | Qué busca |
|---|---|
| **Procesos y servicios** | Procesos ocultos, binarios sin firma, servicios que no muestra el administrador de servicios y DLL cargadas por `svchost.exe` |
| **Persistencia** | Run/RunOnce, tareas programadas, carpetas de inicio, Winlogon (`Shell` y `Userinit` de todos los usuarios con sesión cargada, programa a programa), IFEO, AutoRun de la consola y suscripciones WMI |
| **Red** | Conexiones TCP sospechosas, cambios frecuentes de puerto, caché DNS y cortafuegos |
| **Microsoft Defender** | Exclusiones (las que declara Defender comparadas con las del Registro, con el motivo si son peligrosas), estado de la protección e historial de amenazas |
| **Archivos** | Cabeceras PE, entropía, firmas, extensiones falsas y fechas manipuladas |
| **Scripts** | Desofusca `.cmd`, `.bat`, `.ps1`, `.vbs`, `.vbe`, `.js`, `.jse`, `.hta`, `.wsf` y accesos directos **sin ejecutarlos** |
| **Malware sin archivo** | Líneas de comandos de procesos, servicios y persistencia, y eventos 4104 y 4688 |
| **Herramientas de paquetes** | Rastros de Scapy, Nmap, Wireshark y similares. Son de doble uso: se informan, pero no puntúan como malware |
| **Entrada y USB** | Descargas, carpetas temporales e historial de unidades extraíbles |
| **Evasión del escaneo** | Nombres reservados, con punto o espacio final, invisibles, RTLO u homoglifos; doble extensión; carpetas que distinguen mayúsculas; flujos alternativos (ADS); ejecutables disfrazados; carpetas que ni un administrador puede abrir; Defender, AMSI, ETW o registros de eventos debilitados; herramientas de análisis bloqueadas; dominios de seguridad desviados en `hosts` |
| **Rootkits** | Vistas cruzadas: procesos por número de PID frente a la lista de Windows y WMI, controladores cargados frente a registrados y su firma, tareas escondidas (Tarrask), valores del Registro con carácter nulo y archivos que la MFT tiene pero Windows niega |
| **Autoborrado y bombas lógicas** | Procesos y controladores cuyo archivo ya no existe, programas ejecutados y borrados (BAM, Prefetch, diario USN), borrados programados para el reinicio, registros de eventos vaciados, diario USN recreado, tareas con disparo diferido o por evento, tareas que se borran solas y disparadores WMI de fecha u hora |

Con esos datos, el motor evalúa **44 señales** y calcula la compatibilidad con **63 categorías de malware**, relacionadas de forma orientativa con MITRE ATT&CK.

```mermaid
flowchart LR
    A["Comprobar integridad"] --> B["Recoger datos"]
    B --> C["Preservar evidencias"]
    C --> D["Correlacionar y clasificar"]
    D --> E["Informe HTML"]
    E -.->|"Opcional, con autorización"| F["Contener o remediar"]
    F --> G["Verificar"]
```

<details>
<summary><b>Ver las señales</b></summary>

| Señal | Peso | Se activa con |
|---|:---:|---|
| `SIG_BROWSER_MASQUERADE` | 3 | Binarios sin firma en carpetas que imitan a un navegador |
| `SIG_DOWNLOAD_STAGED_DLLS` | 2 | DLL sin firma en Descargas o carpetas temporales |
| `SIG_UNSIGNED_DLL` | 2 | DLL sin firma en directorios de usuario |
| `SIG_DEOBFUSCATED_CMD` | 3 | Scripts con ofuscación o contenido Base64 |
| `SIG_DEFENDER_TAMPERING` | 3 / 1 | Exclusiones peligrosas: rutas de usuario, unidades enteras, extensiones o procesos (3); resto (1), o eventos de desactivación |
| `SIG_PERSISTENCE` | 2 | Arranque automático sin firma válida o que lanza scripts |
| `SIG_SUSPICIOUS_SERVICE` | 2 | Servicios en rutas de usuario, sin firma o que suplantan a `svchost.exe` |
| `SIG_SUSPICIOUS_DRIVER` | 3 | Controladores sin firma o fuera de su ubicación habitual |
| `SIG_SUSPICIOUS_NETWORK_C2` | 2 | Conexiones de procesos sospechosos o que coinciden con tus IOC |
| `SIG_HIGH_ENTROPY_PACKING` | 2 | Ejecutables sin firma con entropía de 7,20 o más |
| `SIG_TIMESTOMPING` | 2 | Fechas manipuladas según varias comprobaciones |
| `SIG_USB_TRACES` | 1 | Historial USB junto a actividad en una unidad extraíble |
| `SIG_REMOTE_ACCESS_TOKEN` | 3 | Acceso remoto con token de conexión o lanzado a escondidas |
| `SIG_SELF_DELETE`, `SIG_HIDDEN_LAUNCH`, `SIG_DOWNLOAD_CRADLE` | 2 | Autoborrado, ejecución oculta y descargas |
| `SIG_SCRIPT_PERSISTENCE`, `SIG_LOLBIN_ABUSE` | 2 | Persistencia creada por scripts y abuso de binarios de Windows |
| `SIG_BACKUP_DESTRUCTION`, `SIG_DISK_WIPE` | 3 | Borrado de copias de seguridad o de discos |
| `SIG_CREDENTIAL_ACCESS`, `SIG_INPUT_CAPTURE`, `SIG_CRYPTOMINER` | 3 | Robo de credenciales, teclado y minería |
| `SIG_SCREEN_CAPTURE`, `SIG_CLIPBOARD`, `SIG_EXFILTRATION` | 2 | Pantalla, portapapeles y envío de datos |
| `SIG_MEMORY_INJECTION`, `SIG_AMSI_BYPASS`, `SIG_SCRIPT_AV_TAMPERING` | 3 | Código en memoria y sabotaje de las defensas |
| `SIG_EMBEDDED_PE` / `SIG_INFLATED_BINARY` | 3 / 2 | Ejecutable dentro de un script o binario relleno de basura |
| `SIG_UNRESOLVED_OBFUSCATION` | 2 | Código que no se ha podido abrir |
| `SIG_SCAN_EVASION` | 3 / 2 | Técnicas para que el escáner no vea un archivo (3 si hay alguna de gravedad Alta) |
| `SIG_ANTI_ANALYSIS` | 3 / 2 | Antivirus, AMSI o registros cegados, o herramientas de análisis bloqueadas |
| `SIG_ROOTKIT_HIDING` | 3 / 2 | Algo que una vista del sistema muestra y otra oculta |
| `SIG_SELF_DELETE_TRACES` | 3 / 2 | Programas en marcha o ejecutados que ya no existen en disco |
| `SIG_ANTI_FORENSICS` | 3 / 2 | Registros de eventos vaciados o diario USN recreado |
| `SIG_LOGIC_BOMB` | 3 / 2 | Cargas programadas para una fecha, hora o evento |
| `SIG_SCRIPT_LOGIC_BOMB`, `SIG_SCRIPT_ANTI_ANALYSIS`, `SIG_SCRIPT_ADS_HIDING` | 2 | Lo mismo, visto en el texto de un script |
| `SIG_SCRIPT_ANTI_FORENSICS` | 3 | Scripts que borran o falsean rastros |
| `SIG_WINDOWS_TARGET` | 1 | Contexto: solo cuenta junto a otras señales |
| `SIG_USERLAND_EXECUTION` | 1 | Contexto: solo cuenta junto a otras señales |

</details>

## El menú

| Opción | Función | ¿Modifica el sistema? |
|:---:|---|:---:|
| `1` | Inventario del sistema | No |
| `2` | Posible vector de entrada | No |
| `3` | Procesos, servicios y persistencia | No |
| `4` | Red, cortafuegos y herramientas de paquetes | No |
| `5` | Registro, Defender y eventos | No |
| `6` | Archivos sospechosos, firmas y hashes | No |
| `7` | Preservar evidencias | No |
| `8` | Clasificar posibles tipos de malware | No |
| `9` | Generar el informe HTML | No |
| `10` | Consultar la auditoría | No |
| `11` | **Contención** | **Sí, con autorización** |
| `12` | **Remediación** | **Sí, con autorización** |
| `13` | Verificación posterior | No |
| `14` | Exportar evidencias | No |
| `15` | Observaciones del técnico y anexos | No |
| `16` | Antievasión del escaneo, rootkits, autoborrado y bombas lógicas | No |
| `17` | Recuperar archivos por ruta | No (solo lee el origen) |
| `AUTO` | Pasos 1 a 9 y 16 seguidos | No |
| `PERFIL` | Cambiar el perfil de caso | No |
| `RT` | Vigilancia en tiempo real | No |
| `BLINDAR` | Marca los archivos de BunnyHunter como solo lectura | Solo sus propios archivos |
| `0` | Salir | No |

«No» significa que no cambia la configuración ni los archivos analizados. La herramienta sí escribe sus resultados en `output\`.

### Contención y remediación

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\BunnyHunter.ps1 -AllowResponseActions
```

Cada propuesta explica el problema, los riesgos y una alternativa. Para aplicarla hay que escribir `AUTORIZAR` (o `DESACTIVAR_VM`) y después `SI ESTOY SEGURO`.

> [!WARNING]
> Estas opciones pueden detener procesos y servicios, deshabilitar tareas, crear reglas de cortafuegos, renombrar archivos y retirar valores del registro o exclusiones de Defender. Un falso positivo puede afectar a software legítimo. **Haz una copia de seguridad antes** y guarda `output\Revert-BHContainment.ps1`. La reversión es una ayuda: no recupera, por ejemplo, el trabajo sin guardar de un proceso detenido.

## Parámetros

| Parámetro | Para qué sirve |
|---|---|
| `-CaseProfile` | Perfil de caso de [`CaseProfiles.psd1`](config/CaseProfiles.psd1). Por defecto, `Default` |
| `-MaxPreservationSizeMB` | Tamaño máximo de copia por archivo (50 MB). De los mayores se guarda una huella parcial |
| `-NoPreservation` | `AUTO` no copia evidencias ni crea el ZIP |
| `-RecoverPath` | Recupera esos archivos, carpetas o flujos sin abrir el menú (ver más abajo) |
| `-RecoverDestination` | Carpeta donde guardar lo recuperado. Para archivos borrados, en otro disco |
| `-RecoverIncludeShadowCopies` | Saca también las versiones antiguas guardadas en las copias sombra |
| `-ExternalIocFilePath` | Carga tus indicadores desde un `.psd1`. Usa como plantilla [`BunnyHunter_Sample_IOCs.psd1`](config/BunnyHunter_Sample_IOCs.psd1) |
| `-VaultPassword` | Contraseña de cifrado, como `SecureString` |
| `-AllowResponseActions` | Habilita las opciones 11 y 12 |
| `-ExpectedScriptSha256` | Hash esperado de `BunnyHunter.ps1` |
| `-ReferenceHashFilePath` | Lista externa de hashes para comprobar la integridad |
| `-NoInteractiveMenu` | Carga las funciones sin abrir el menú |
| `-UseSyntheticData` | Usa un escenario JSON simulado |
| `-SyntheticDataPath` | Ruta de ese JSON |

Con `-UseSyntheticData` se usa el escenario inofensivo de [`tests/SyntheticData`](tests/SyntheticData). Si el archivo falta, BunnyHunter se detiene en vez de leer el equipo real.

Los puertos vigilados, la redacción de datos sensibles y el límite de copia se configuran en [`BunnyHunter.Config.psd1`](config/BunnyHunter.Config.psd1).

### Recuperar archivos

La opción `17` saca una copia verificada de cualquier archivo a partir de su ruta, por ejemplo `C:\Users\usuario\Documents\documento.txt`. También admite una carpeta entera o un flujo alternativo (`archivo:flujo`). El archivo de origen nunca se modifica. Prueba, por orden, hasta conseguirlo:

1. **Copia normal**, que funciona aunque otro programa tenga el archivo abierto.
2. **Copia de seguridad de Windows**, que se salta los permisos (requiere administrador).
3. **Lectura del disco NTFS en bruto**, que se salta los bloqueos exclusivos (archivos del Registro, `pagefile.sys`) y a un rootkit que esconda el archivo, y llega a archivos borrados cuyo registro sigue en la MFT (requiere administrador).
4. **Copias sombra** que ya existan (no crea ninguna).
5. **Papelera de reciclaje**.

Si la copia normal funciona, BunnyHunter compara su SHA-256 con la lectura en bruto. Si no coinciden, algo está falseando lo que se lee y guarda las dos copias.

Cada archivo recuperado va a su propia carpeta, con un `recuperacion.json` (métodos, hashes, fechas de la API y de la MFT, flujos alternativos y avisos) y un testigo `.sha256.txt`. Las copias de ejecutables y scripts llevan la extensión `.bhbloqueado` para que no se abran por error.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\BunnyHunter.ps1 -RecoverPath "C:\Users\usuario\Documents\documento.txt" -RecoverDestination "E:\recuperado"
```

> [!WARNING]
> Para recuperar archivos **borrados**, guarda la copia en **otro disco** (por ejemplo, una memoria USB). Escribir en el mismo disco puede machacar justo los datos que quieres recuperar; por eso BunnyHunter se niega a hacerlo (`BH-2109`).

<details>
<summary><b>Ejecutar AUTO sin abrir el menú</b></summary>

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command ". .\BunnyHunter.ps1 -NoInteractiveMenu; Invoke-BunnyHunterMenuOption -Selection 'AUTO'"
```

El punto inicial es necesario para que las funciones sigan disponibles. La contraseña del informe se pide igualmente si no has pasado `-VaultPassword`.

</details>

<details>
<summary><b>Comprobar la integridad con hashes propios</b></summary>

Compara con [`docs/file_manifest.sha256`](docs/file_manifest.sha256), o genera tu lista desde una copia en la que confíes y guárdala fuera del equipo analizado:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Write-HashManifest.ps1 -OutputPath ..\bunnyhunter.sha256
```

Después, arranca con ella:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\BunnyHunter.ps1 -ReferenceHashFilePath ..\bunnyhunter.sha256
```

</details>

## Resultados

Cada sesión crea su propia carpeta:

```text
output/Session_<fecha>_<id>/
├── acquisition/     Datos recogidos en CSV y TXT, y scripts desofuscados
├── annexes/         Anexos del técnico (si los hay)
├── audit/           Bitácora en JSONL, CSV y TXT
├── preservation/    Copias de evidencias, manifiesto y ZIP
├── recovered/       Archivos recuperados con la opción 17 (si no eliges otro destino)
└── reports/         Informe HTML, su hash y su copia cifrada
```

### Tus observaciones y anexos

El informe termina con dos apartados para el técnico. Ábrelo en el navegador, escribe tus **observaciones**, adjunta **anexos** (nmap, Procmon, capturas, registros) y pulsa **Guardar copia con mis cambios**. Todo se hace en tu equipo, y cada anexo queda con su SHA-256. El informe original no se modifica.

La copia cifrada usa el formato propio **BHV2**: AES-256-CBC, HMAC-SHA256 y PBKDF2 con 210.000 iteraciones. Ese formato no ha pasado una auditoría externa.

> [!CAUTION]
> **No publiques la carpeta `output`.** Puede contener nombres de usuario, rutas, direcciones IP, historial de comandos y **muestras reales de malware**. El informe HTML y los ZIP también quedan **sin cifrar** junto a sus copias `.aes`. El informe tapa contraseñas, claves de navegador, correos y tarjetas que reconoce, pero **no es una anonimización completa**. Consulta [PRIVACY.md](PRIVACY.md).

## Avisos de antivirus

Microsoft Defender (AMSI) u otros antivirus pueden mostrar avisos heurísticos —por ejemplo, clasificar [`src/core/Deobfuscation.ps1`](src/core/Deobfuscation.ps1) como `Descargador troyano` o pedir que envíes la muestra a Microsoft— porque el motor estático trabaja con decodificación Base64, GZip, XOR, AES, cabeceras PE y patrones de comandos maliciosos.

**Por qué es seguro:** todo BunnyHunter está en **texto claro legible** (PowerShell y un archivo C# de solo lectura, sin `.exe` ni `.dll`), **nunca ejecuta** los scripts que desofusca, opera en **solo lectura por defecto**, no envía telemetría ni datos a terceros y permite comprobar cada archivo contra [`docs/file_manifest.sha256`](docs/file_manifest.sha256). **No apagues tu antivirus**: revisa los detalles completos y cómo actuar ante una alerta en **[ANTIVIRUS.md](ANTIVIRUS.md)**.

## Limitaciones

- **No es un antivirus** ni sustituye a un analista, un peritaje o un análisis forense completo.
- **Puede equivocarse.** El software legítimo sin firmar puede activar señales, y un malware avanzado puede no dejar rastro. Un resultado limpio no demuestra que el equipo lo esté.
- **La puntuación no es una probabilidad.** Indica compatibilidad con las señales observadas.
- **Un rootkit de kernel aún puede engañarlo.** Las vistas cruzadas y la lectura de la MFT en bruto detectan muchos rootkits, pero uno que controle el núcleo puede falsear también esas lecturas. Ante la sospecha, analiza el disco desde otro equipo.
- **Ninguna herramienta lo desofusca todo.** Si la clave viene de Internet o depende del equipo, el contenido queda como «NO VERIFICADO».
- **No revisa todo.** No descompila binarios ni extrae macros de Office, y quedan fuera el contenido de ZIP e ISO, el secuestro de COM, las extensiones del navegador y el interior de WSL o de máquinas virtuales.
- **Sin conexiones ocultas:** en las investigaciones no se conecta a servidores externos. No hace ninguna conexión propia.
- **Windows puede conectarse por su cuenta**, por ejemplo para comprobar certificados al validar firmas. Para aislamiento total, desconecta la red.
- **Un antivirus puede avisar** al ver un script que analiza malware. No desactives tu protección: revisa el código, comprueba los hashes y consulta [ANTIVIRUS.md](ANTIVIRUS.md).

## Estructura del proyecto

```text
BunnyHunter/
├── BunnyHunter.ps1     Punto de entrada
├── ANTIVIRUS.md        Falsos positivos de antivirus y por qué es seguro
├── ERRORS.md           Catálogo de códigos de error (BH-XXXX) y soluciones
├── assets/             Logo e icono
├── config/             Configuración, catálogos (incl. ErrorCatalog.psd1) y plantilla de IOC
├── docs/               Manual técnico y lista de hashes
├── src/
│   ├── core/           Menú, auditoría, errores, cifrado, desofuscación y aviso de versión
│   ├── modules/        23 módulos de investigación, recuperación y respuesta
│   └── native/         Código C# de solo lectura (recorrido sin normalizar nombres, MFT, USN, procesos y controladores)
├── tests/              Tests con datos simulados e inofensivos
└── tools/              Generador de la lista de hashes
```

Los detalles están en el [manual técnico](docs/Manual_Tecnico_BunnyHunter.html). Si aparece algún fallo durante el uso, BunnyHunter muestra un código **`BH-XXXX`** con el paso recomendado; la guía completa de códigos y soluciones está en **[ERRORS.md](ERRORS.md)**. Para pasar los tests:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Invoke-BunnyHunterTests.ps1
```

## Uso responsable y aviso legal

BunnyHunter se ofrece para defensa, respuesta a incidentes, investigación y formación. Se entrega **«tal cual», sin garantías**, y cada persona responde del uso que haga de él, en la medida que permita la ley.

| Documento | Contenido |
|---|---|
| [ERRORS.md](ERRORS.md) | Catálogo de códigos de error (`BH-XXXX`), causas y cómo resolverlos |
| [ANTIVIRUS.md](ANTIVIRUS.md) | Por qué puede saltar el antivirus, por qué el código es seguro y cómo comprobarlo |
| [DISCLAIMER.md](DISCLAIMER.md) | Aviso legal y límites de responsabilidad |
| [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md) | Usos previstos, usos rechazados y contenido de doble uso |
| [PRIVACY.md](PRIVACY.md) | Qué datos se recogen y cómo compartirlos con cuidado |
| [SECURITY.md](SECURITY.md) | Cómo avisar de vulnerabilidades o abusos |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Cómo colaborar |
| [LICENSE](LICENSE) | Licencia MIT |

BunnyHunter es un proyecto independiente, sin afiliación con Microsoft, MITRE, GitHub ni los demás productos citados. Las marcas pertenecen a sus titulares.

---

<p align="center">
  <img src="assets/icon.svg" alt="" width="72"><br>
  Hecho por <a href="https://github.com/tokaiteio1993-1988"><b>@tokaiteio1993-1988</b></a><br>
  Si te resulta útil, deja una ⭐ en el repositorio.
</p>
