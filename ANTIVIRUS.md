# Avisos de antivirus, falsos positivos y seguridad

> [!IMPORTANT]
> **BunnyHunter es una herramienta defensiva 100 % en texto claro (PowerShell y un único archivo de código C# legible).** No contiene malware, binarios compilados, exploits ni herramientas de ataque. Si Microsoft Defender u otro antivirus muestra una alerta, **no apagues tu protección en tiempo real**: verifica antes los hashes SHA-256 de tu copia y comprueba si el aviso apunta a un módulo del repositorio o a una amenaza real hallada dentro de `output\`.

---

## 1. Por qué puede saltar Microsoft Defender u otro antivirus

Las herramientas de análisis forense y respuesta a incidentes (DFIR) inspeccionan los mismos mecanismos que utiliza el malware para ocultarse. Por ese motivo, los motores heurísticos, AMSI (*Antimalware Scan Interface*) y los modelos en la nube pueden generar falsos positivos ocasionales incluso en código limpio:

| Origen del aviso | Qué ve el antivirus | Qué ocurre realmente en BunnyHunter |
|---|---|---|
| **AMSI sobre `src/core/Deobfuscation.ps1`** | Decodificación Base64, descompresión `GZip`/`Deflate` en memoria, detección de cabeceras PE (`MZ`) y descifrado estático XOR/AES agrupados en un `.ps1`. Los clasificadores ML pueden etiquetarlo heurísticamente como *downloader* o *loader* (por ejemplo, `Descargador troyano` / `TrojanDownloader`) o pedir el envío de la muestra a Microsoft (MAPS). | El motor analiza scripts sospechosos de forma **estática**: nunca ejecuta lo que desofusca ni escribe ejecutables incrustados en disco. |
| **Catálogos en `config/BehaviorSignatures.psd1` y `config/DeobfuscationPatterns.psd1`** | Listas de cadenas de búsqueda como `Add-MpPreference`, `DisableRealtimeMonitoring`, `vssadmin`, `DownloadString`, `certutil` o LOLBins de Windows. | Son tablas de datos pasivas usadas para **detectar** esos comandos cuando aparecen escondidos dentro de scripts analizados. Se sacaron del código `.ps1` precisamente para reducir falsos positivos, pero algunos antivirus también escanean archivos `.psd1`. |
| **Consultas forenses del equipo (`src/modules/*.ps1`)** | Lectura masiva de procesos, servicios, tareas programadas, claves `Run`/`RunOnce`, exclusiones de Defender y caché DNS. | Son lecturas de solo consulta para reconstruir el estado del equipo; algunos EDR preventivos alertan ante cualquier script que enumera defensas del sistema. |
| **Archivos dentro de `output\Session_...\**`** | Binarios o scripts reales copiados desde rutas sospechosas del sistema, o código malicioso ya reconstruido en `acquisition\deobfuscated\`. | **Esto no es un falso positivo del repositorio**: corresponde a muestras o artefactos reales que ya estaban en el equipo analizado. |

---

## 2. Por qué BunnyHunter es seguro y verificable sin fe ciega

No hace falta «confiar» a ciegas en el autor: todo el proyecto está diseñado para que cualquiera pueda auditarlo antes de ejecutarlo:

1. **Código fuente 100 % legible en texto claro:** no hay ejecutables (`.exe`), bibliotecas (`.dll`), instaladores ni scripts ofuscados. Todos los archivos `.ps1`, `.psd1` y `.cs` pueden abrirse y leerse con cualquier editor de texto. El componente nativo `src/native/BunnyHunterNative.cs` (recorrido de carpetas sin normalizar nombres, lectura de la MFT y del diario USN, procesos y controladores) se compila en memoria solo si su SHA-256 coincide con el calculado al arrancar, y solo abre en lectura. Usa llamadas de bajo nivel de Windows (`OpenProcess`, `EnumDeviceDrivers`, `DeviceIoControl`, lectura de `\\.\C:`) que algunos antivirus vigilan: es otra posible causa de aviso.
2. **Desofuscación estrictamente estática (`src/core/Deobfuscation.ps1`):** reconstruye capas de CMD, PowerShell, VBScript y JScript mediante el analizador sintáctico AST (`Parser::ParseInput`) y evaluadores cerrados de expresiones constantes. **Nunca invoca** el código analizado (`Invoke-Expression`, `Start-Process`, etc.), ni escribe en disco binarios PE encontrados dentro de scripts (solo calcula su hash SHA-256 en memoria).
3. **Solo lectura por defecto:** al abrir `BunnyHunter.ps1` sin argumentos, todas las consultas de inventario, red, registro, Defender y archivos son de solo lectura. Las opciones de contención `[11]` y remediación `[12]` permanecen bloqueadas salvo que arranques explícitamente con `-AllowResponseActions`, y aun así requieren doble confirmación escrita (`AUTORIZAR` / `DESACTIVAR_VM` y `SI ESTOY SEGURO`).
4. **No toca las defensas de tu equipo:** BunnyHunter nunca añade exclusiones ni desactiva Microsoft Defender, AMSI o el cortafuegos por iniciativa propia.
5. **Sin telemetría ni conexiones ocultas:** no envía estadísticas, informes ni muestras a ningún servidor externo. En las investigaciones trabaja 100 % en local. No hace ninguna conexión propia: ni comprueba versiones ni se actualiza solo. (El propio sistema operativo sí puede hacer comprobaciones de certificados si validas firmas digitales con conexión a Internet; para aislamiento completo, desconecta la red antes de analizar).
6. **Autoverificación criptográfica:** antes de cargar los módulos y durante la sesión, BunnyHunter calcula sus propios hashes SHA-256 y los contrasta en vivo; además puede validarse contra un manifiesto externo en soporte de solo lectura (`-ReferenceHashFilePath`).
7. **Pruebas 100 % sintéticas e inofensivas:** la batería de tests ([`tests/Invoke-BunnyHunterTests.ps1`](tests/Invoke-BunnyHunterTests.ps1)) utiliza únicamente escenarios JSON ficticios y cadenas benignas que no alteran el equipo real.

---

## 3. Cómo comprobar que tu copia es legítima

Descarga o clona siempre desde el repositorio oficial:

- `https://github.com/tokaiteio1993-1988/BunnyHunter`

Antes de ejecutar nada, comprueba los hashes de todos los `.ps1` y `.psd1` frente a [`docs/file_manifest.sha256`](docs/file_manifest.sha256):

```powershell
Get-Content .\docs\file_manifest.sha256 | ForEach-Object {
    $expected, $rel = $_ -split '  ', 2
    $actual = (Get-FileHash -LiteralPath (Join-Path '.' ($rel -replace '/', '\')) -Algorithm SHA256).Hash
    if ($actual -ne $expected) { "DISCREPANCIA: $rel" }
}
```

Si el comando no imprime ninguna discrepancia, los archivos coinciden byte a byte con el manifiesto del repositorio. En entornos de respuesta a incidentes real, genera o verifica esta lista desde una estación limpia y pásala con `-ReferenceHashFilePath`.

---

## 4. Qué hacer si salta una alerta

1. **Mira primero el «Elemento afectado» en el Historial de protección de Windows:**
   - Si empieza por **`amsi:`** y apunta a `src\core\Deobfuscation.ps1` (o a un catálogo en `config\`), se trata de una detección heurística sobre el motor de análisis.
   - Si apunta a una ruta dentro de **`output\Session_...\`** (`preservation\` o `acquisition\deobfuscated\`), **no lo permitas**: es una amenaza o evidencia real extraída del equipo investigado. Mantén esa carpeta aislada y revisa [`PRIVACY.md`](PRIVACY.md).
2. **No desactives la protección en tiempo real ni añadas exclusiones globales en un equipo comprometido:** apagar Defender o excluir carpetas enteras deja el equipo expuesto frente a malware real.
3. **Sobre la pregunta de enviar muestras a Microsoft (MAPS):** si Defender pregunta si deseas enviar `src\core\Deobfuscation.ps1` o un archivo de `config\`, no hay riesgo en hacerlo (es código abierto público sin datos personales) y suele ayudar a que Microsoft refine el falso positivo. Si estás trabajando en un incidente real, asegúrate primero de no incluir nada de `output\`.
4. **Si el bloqueo impide usar la herramienta en un equipo de laboratorio tras verificar los hashes:** permite únicamente ese elemento concreto (no toda la unidad ni la carpeta del usuario) o ejecuta el análisis en una máquina virtual aislada de laboratorio.
5. **Si el falso positivo persiste en la última versión oficial:** puedes abrir una incidencia en GitHub indicando el nombre exacto de la amenaza que muestra Defender y el archivo del repositorio afectado (sin rutas locales ni nombres de usuario; consulta [`PRIVACY.md`](PRIVACY.md) y [`SECURITY.md`](SECURITY.md)).

---

## English summary

BunnyHunter is **100% plain-text, open-source PowerShell** with no compiled binaries, no malware, no telemetry, and read-only inspection by default. Because its static deobfuscator (`src/core/Deobfuscation.ps1`) and detection catalogs (`config/BehaviorSignatures.psd1`, `config/DeobfuscationPatterns.psd1`) inspect Base64/GZip/XOR/AES layers, PE headers, and attacker command patterns (such as LOLBins or Defender-tampering keywords) without executing them, Microsoft Defender / AMSI or third-party EDRs may occasionally flag it heuristically (e.g., as a *TrojanDownloader*) or prompt to submit a sample to Microsoft.

**Do not disable your antivirus.** Verify your copy against [`docs/file_manifest.sha256`](docs/file_manifest.sha256) from the official repository, inspect the plain-text source code, and check whether an alert points to `amsi:` / repository files (false positive) or to `output\` (a real preserved artifact from the investigated host). See [`DISCLAIMER.md`](DISCLAIMER.md) and [`SECURITY.md`](SECURITY.md) for legal and reporting terms.
