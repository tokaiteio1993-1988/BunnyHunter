# Cómo colaborar

Gracias por ayudar a mejorar BunnyHunter.

## Antes de empezar

- Lee las normas de [uso responsable](ACCEPTABLE_USE.md).
- Comunica las vulnerabilidades [en privado](SECURITY.md).
- No subas malware, datos personales ni el contenido de `output\`.

## Avisar de un error

Indica la versión de Windows, la opción usada, qué esperabas y qué ocurrió. Copia solo el fragmento necesario del error y quita nombres, rutas e IP.

## Proponer código

1. Haz un cambio por *pull request* y explica para qué sirve.
2. Mantén la compatibilidad con **Windows PowerShell 5.1**, sin dependencias ni descargas.
3. Conserva la solo lectura por defecto. Todo cambio en el sistema debe exigir autorización, quedar registrado y ofrecer reversión cuando sea posible.
4. Nunca ejecutes el contenido que se analiza.
5. Ejecuta `tests\Invoke-BunnyHunterTests.ps1` y regenera los hashes con `tools\Write-HashManifest.ps1`.
6. Prueba el cambio en un equipo propio o en una máquina virtual y explica cómo lo has hecho.

Usa datos ficticios en los ejemplos: por ejemplo, las IP `192.0.2.0/24`, `198.51.100.0/24` y `203.0.113.0/24`.

## Licencia de las aportaciones

Al enviar una aportación, confirmas que tienes derecho a hacerlo y aceptas que se publique bajo la [licencia MIT](LICENSE).

## Trato

Critica el código, no a las personas. No se toleran el acoso, los insultos ni la publicación de datos privados.
