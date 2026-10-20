# Entorno Docker pendiente

La importación inicial conserva el laboratorio host y el proyecto STM32.
Todavía no incluye Dockerfile, Compose ni una imagen STM32 construida/probada.

La referencia MTC del laboratorio MT es el commit
`e52c8d7a46c3484308205a38f09432cd4d962cf5`, con la cadena declarada
`mt-tls-lab:local → mt-tls-mtc:local`. Sus Dockerfile declaran OpenSSL 3.4.7,
liboqs 0.16.0 y oqs-provider 0.12.0-rc2. Una etiqueta local no identifica una
imagen reproducible: falta fijar y registrar su identidad efectiva.

La imagen futura conservará el servidor y scripts versionados, montará fixtures
de laboratorio en solo lectura y persistirá resultados fuera del contenedor.
El puente UART seguirá en el Mac y conectará al puerto TCP publicado en loopback.
No se presupone que `--device /dev/cu.usbmodem103` funcione en Docker Desktop.
