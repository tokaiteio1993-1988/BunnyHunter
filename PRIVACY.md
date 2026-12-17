# Privacidad

## En resumen

BunnyHunter trabaja en local. No tiene telemetría, publicidad, cuentas ni funciones para enviar resultados. El autor no recibe tus datos.

En uso normal no realiza conexiones de red propias: únicamente se conecta por HTTPS a `https://github.com/tokaiteio1993-1988/BunnyHunter` cuando ejecutas de forma explícita `-Update`, `/update` o la opción `UPDATE` del menú (y siempre valida los hashes SHA-256 antes de aplicar archivos). Windows puede hacer conexiones propias, por ejemplo al comprobar certificados. Desconecta la red si necesitas aislamiento total.

## Qué puede guardar

Los resultados se escriben en `output\` y pueden incluir:

- nombre del equipo, cuentas, rutas y datos del hardware;
- procesos y sus líneas de comandos, servicios y programas;
- conexiones, direcciones IP y caché DNS;
- valores del registro, eventos e historial de dispositivos USB;
- rastros del historial de PowerShell y Python relacionados con herramientas de paquetes;
- texto de scripts desofuscados y de eventos de PowerShell;
- observaciones y anexos que añada el técnico;
- copias de archivos sospechosos, que pueden ser **malware activo**.

El informe HTML tapa las contraseñas, claves de navegador, correos y tarjetas que reconoce (`RedactSensitiveData`). Los CSV, los TXT y las evidencias conservan los datos originales.

La bitácora intenta ocultar contraseñas y tokens reconocibles, pero ese filtro no es infalible ni cubre todos los archivos.

## Qué queda sin cifrar

El informe cifrado termina en `.aes`, pero el HTML original, los CSV, los TXT y los ZIP permanecen legibles en la carpeta de la sesión. Protege o elimina esa carpeta de forma segura cuando ya no la necesites.

## Antes de compartir

1. No subas `output\` a GitHub. El archivo `.gitignore` ayuda a evitarlo, pero no impide subirla a mano ni borra lo que ya esté en el historial.
2. Anonimiza el texto. **No se hace automáticamente.** Tras cargar BunnyHunter con `. .\BunnyHunter.ps1 -NoInteractiveMenu`, puedes usar:

   ```powershell
   ConvertTo-BHAnonymizedForensicText -InputText (Get-Content .\informe.txt -Raw) | Set-Content .\informe_anonimo.txt
   ```

3. Ejecútalo en el mismo equipo y con la misma cuenta del análisis: usa sus nombres para sustituirlos.
4. Revisa el resultado a mano. Pueden quedar otros usuarios, dominios, nombres de archivos o datos dentro de comandos.

## Tu responsabilidad

Si examinas datos de otras personas, te corresponde contar con una base legal, informar cuando proceda, recoger solo lo necesario y proteger lo obtenido. En la Unión Europea puede aplicarse el RGPD.
