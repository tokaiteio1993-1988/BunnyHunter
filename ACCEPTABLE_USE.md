# Uso responsable

BunnyHunter existe para proteger equipos. Este documento describe el uso previsto y las normas de participación en este repositorio. No modifica la [licencia MIT](LICENSE).

## Usos previstos

- Analizar tus propios equipos.
- Responder a incidentes con autorización de la organización afectada.
- Investigar y enseñar en laboratorios aislados.
- Mejorar la detección y reducir falsos positivos.

## Usos que el proyecto rechaza

- Examinar equipos sin autorización.
- Espiar a parejas, familiares, empleados u otras personas.
- Recopilar datos personales o credenciales sin una base legítima.
- Adaptar el código para propagar malware, robar información o facilitar un ataque.
- Usar los resultados para acosar o acusar a alguien sin pruebas suficientes.

No se dará ayuda para estos fines en el repositorio.

## Transparencia sobre el contenido de doble uso

Algunas partes del código pueden llamar la atención de una persona o de un analizador automático. Esta es su función:

| Contenido | Para qué está |
|---|---|
| Nombres de Scapy, Nmap, Impacket, Ettercap y otros | Detectar rastros de esas herramientas. No se incluyen, descargan ni ejecutan |
| Cadenas como `-EncodedCommand` o `Add-MpPreference` | Reconocer técnicas usadas por malware. El contenido analizado no se ejecuta |
| Desofuscador de `.cmd` y `.bat` | Leer de forma estática lo que oculta un script |
| Indicadores de mando y control (C2) | Detectar comunicaciones sospechosas. No hay servidor ni cliente de C2 |
| `Remove-MpPreference` | Retirar **exclusiones sospechosas** de Defender, con autorización. No desactiva Defender |
| `Add-MpPreference` en el script de reversión | Línea comentada que permite restaurar a mano una exclusión retirada |
| Cifrado AES | Proteger informes y evidencias propios. No cifra archivos del usuario ni borra los originales |
| Contención y remediación | Detener una amenaza con doble confirmación y registro |
| Hashes, IP y rutas de la plantilla de IOC | Ejemplos ficticios |

El repositorio no contiene muestras de malware, exploits, cargas dañinas ni credenciales.

## Normas del repositorio

No se admite en incidencias, *pull requests* ni publicaciones:

- malware, aunque esté comprimido, cifrado o «desactivado»;
- enlaces de descarga directa a muestras;
- datos personales, credenciales o informes reales sin anonimizar;
- código cuya finalidad sea atacar o evadir defensas;
- material de terceros publicado sin permiso.

El contenido que incumpla estas normas se retirará cuando se detecte. El proyecto también debe respetar las [políticas de uso aceptable de GitHub](https://docs.github.com/en/site-policy/acceptable-use-policies/github-acceptable-use-policies) y su [política sobre malware y exploits](https://docs.github.com/en/site-policy/acceptable-use-policies/github-active-malware-or-exploits).

Para comunicar un posible abuso, consulta [SECURITY.md](SECURITY.md).
