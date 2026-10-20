# Primera conexión TLS 1.3: STM32 ↔ ST-LINK VCP ↔ Mac

Preparado para NUCLEO-L4R5ZI-P: LPUART1 PG7/PG8, 115200 8N1, puerto del Mac
`/dev/cu.usbmodem103`. Usa un servidor TCP local en `127.0.0.1:4443` y nombre
X.509/SNI `stm32-lab.local`. Ese nombre no necesita resolver por DNS: el puente
se conecta a loopback, pero la STM32 sí lo verifica contra el certificado.

## Estado y alcance

Código preparado y firmas revisadas contra los headers/fuentes de tu wolfSSL
local. NO se ha compilado, ejecutado Python, generado certificados ni probado
este handshake. Debes realizar esas comprobaciones. No se han modificado tus
archivos del proyecto; las versiones integradas están dentro de este paquete.

El objetivo es autenticación del servidor con CA explícita + nombre + fechas,
TLS 1.3, ECDHE P-256, AES-128-GCM/SHA256 y un PING/PONG cifrado. No implementa
certificado cliente, rendimiento/energía ni un servicio de tiempo autenticado.

## 1. Preparación del Mac y generación de certificados

Descomprime el ZIP y abre una terminal DENTRO de `tls13_uart_laboratorio`.
Conserva esa misma carpeta durante toda la prueba; no mezcles su CA con la de
otra extracción. Primero confirma que la fecha/hora del Mac sea correcta.

```sh
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install pyserial
python3 mac/generate_certs.py
```

Este último script usa `openssl` del Mac para generar:

- `mac/certs/ca-key.pem` y `ca.pem`: CA ECDSA de laboratorio (30 días).
- `mac/certs/server-key.pem` y `server.pem`: servidor ECDSA P-256 (7 días).
- `firmware/lab_ca_der.h`: únicamente el certificado público de esa CA.

El script comprueba la cadena con openssl y se detiene si `certs/` ya existe.
No reemplaces silenciosamente una CA existente. Si generas una nueva en otra
carpeta, debes copiar su nuevo header y recompilar el cliente. No añadas la CA
al llavero del Mac y no copies claves privadas al proyecto ni a la placa.
Si openssl no está en PATH, usa `--openssl /ruta/a/openssl`.

## 2. Añadir las fuentes de la capa TLS

Desde la carpeta del paquete, ejecuta:

```sh
python3 mac/add_wolfssl_links.py
```

El script añade enlaces en `~/STM32CubeIDE/wolfSSL_TLS13/wolfcrypt_port` desde
tu instalación `~/STM32CubeIDE/wolfssl`. Revisa las rutas impresas. Añade:

- `src/ssl.c`, `internal.c`, `keys.c`, `wolfio.c`, `tls.c`, `tls13.c`.
- `wolfcrypt/src/wc_encrypt.c`, `signature.c`, `error.c`.

Conserva los enlaces anteriores, incluyendo `asn.c`, `sp_int.c`, `wolfmath.c`
y el adaptador `stm32_rng_seed.c` que ya funciona. Las subunidades `ssl_api_*.c`
y otras incluidas por `ssl.c` NO se enlazan/compilan por separado. La lista
anterior sigue los archivos principales del `src/include.am` de tu instalación.
No se ejecuta ningún compilador al crear los enlaces.

## 3. Copiar los archivos de aplicación

Guarda una copia de tu proyecto actual y de los tres archivos que se sustituirán.

1. Copia la carpeta `firmware/` del paquete a la raíz de `wolfSSL_TLS13` y
   RENÓMBRALA `tls13_lab`. Debe incluir `lab_ca_der.h`, generado en el paso 1,
   y los tres pares `.h/.c` de cliente, tiempo y transporte.
2. En CubeIDE añade `${ProjDirPath}/tls13_lab` a las rutas de inclusión de C,
   en Release y Debug. Conserva las rutas actuales de wolfSSL/crypto_tests.
3. Incluye los tres `.c` de `tls13_lab` en la compilación: carpeta de fuentes y
   sin la exclusión de Release/Debug. No importes `mac/` ni `integration/` como
   carpetas de fuentes.

Si ya habías copiado los anteriores `uart_tls_io.c/.h` a otra carpeta, utiliza
UNA sola pareja. Dos copias compiladas producirían definiciones duplicadas.

## 4. Integrar main, IRQ y configuración

Las versiones completas de `integration/` parten de tus archivos locales
actuales. Se incluyen originales `.txt` y diffs para revisar la integración.
Si has añadido algo nuevo a esos archivos, combina el diff en lugar de perderlo.

Copia estos tres archivos a sus destinos (no copies toda integration al proyecto):

| Archivo del paquete | Destino |
|---|---|
| `integration/main.c` | `Core/Src/main.c` |
| `integration/stm32l4xx_it.c` | `Core/Src/stm32l4xx_it.c` |
| `integration/user_settings.h` | `Core/Inc/user_settings.h` |

El main integrado conserva tus inicializaciones HAL/GPIO/RNG/LPUART1 y añade
el modo `LAB_RUN_TLS13`, definido dentro de USER CODE PD:

- `1`: tiempo desde Mac + conexión TLS. No emite el saludo UART ni ejecuta eco.
- `0`: pruebas criptográficas y eco anteriores. No ejecuta el cliente TLS.

No se borran los archivos de crypto_tests ni sus vectores. El eco se traslada
a USER CODE 3 para protegerlo de regeneraciones; solo se ejecuta en modo 0.
Los callbacks UART están en USER CODE 4. El handler LPUART1_IRQHandler llama
HAL_UART_IRQHandler; main habilita su NVIC al arrancar el experimento.
No añadas otro handler o callbacks con los mismos nombres si regeneras con
CubeMX: combina las definiciones y revisa el diff.

La configuración añade WOLFSSL_USER_IO, HAVE_TLS_EXTENSIONS,
HAVE_SUPPORTED_CURVES, HAVE_SNI y un XTIME propio. Conserva tus opciones
actuales, NO_WRITEV, NO_OLD_RNGNAME y CUSTOM_RAND_GENERATE_SEED.
No añade NO_ASN_TIME, NO_CERTS, WOLFSSL_VERIFY_NONE ni callbacks que acepten
certificados inválidos. No necesita OPENSSL_EXTRA para comprobar el handshake.

## 5. Compilar tú en CubeIDE

Refresh → Project → Clean → Build Project. Usa Release, como en las pruebas
anteriores. Confirma que se compilan los enlaces TLS y los tres módulos nuevos.
Si falta alguna dependencia o aparece otro error, conserva y comparte el log
completo. No consideres el firmware validado por tener solamente un ELF.

El búfer UART ocupa unos 16 KiB estáticos adicionales; las estructuras TLS
necesitan más heap/stack que las primitivas solas. No se cambian automáticamente
las reservas del linker. Si aparece un HardFault o un error de memoria, se
revisarán la pila, heap y mapa; no se debe ocultar cambiando verificaciones.

## 6. Arrancar los tres extremos en orden

Cierra monitores serie: el puente será el único dueño del VCP. No uses el puente
anterior sin sincronización de hora; utiliza el de ESTA carpeta.

Terminal 1, dentro de la carpeta del paquete:

```sh
source .venv/bin/activate
python3 mac/tls_server.py
```

Espera `LISTENING 127.0.0.1:4443`.

Terminal 2, dentro de la MISMA carpeta:

```sh
source .venv/bin/activate
python3 mac/uart_tcp_bridge.py --port /dev/cu.usbmodem103 --tcp-port 4443
```

Espera `READY: reset/start STM32 now; waiting for MTTIME1.` Entonces inicia
la depuración o reinicia la STM32 y continúa la ejecución. No pongas breakpoints
dentro del handshake; el peer sigue enviando y los plazos seguirán contando.
El servidor/puente esperan hasta 120 segundos al inicio; si tardas más, vuelve
a arrancar ambos scripts antes de reiniciar la placa.

El bridge consume la petición de hora `MTTIME1`, envía `TIME <epoch UTC>` y
consume `TIME_OK`. Después reenvía exclusivamente bytes TLS. Las claves y
registros TLS no pasan por conversión de texto ni llevan envoltorios UART.
El tiempo avanza con HAL_GetTick, con vigencia máxima de una hora por sesión,
ventana de fechas 2026..antes de 2038. Si falta una fecha válida se aborta.
Esta hora del Mac NO está autenticada: solo es válida como hipótesis controlada
de este laboratorio físico. No sustituye una fuente confiable para despliegue.

La placa y el Mac intercambian `STM32 TLS13 PING` / `MAC TLS13 PONG` dentro de
TLS, y cierran con close_notify. Cada ejecución de los scripts atiende UNA
conexión. Para repetir, relanza servidor/puente y reinicia la placa.

## 7. Aceptación y diagnóstico

Breakpoint en el `__NOP()` del bloque TLS de main DESPUÉS de lab_tls_run.

| Variable | Esperado al completar |
|---|---|
| lab_tls_done | 1 |
| lab_tls_result | 0 |
| lab_tls_stage | 11 |
| lab_tls_error | 0 |
| lab_tls_time_result | 0 |
| lab_time_ready | 1 |
| lab_time_epoch | fecha Unix recibida del Mac |
| lab_tls_handshake_ok | 1 |
| lab_tls_verify_result | 0 (aceptación de wolfSSL_connect con VERIFY_PEER y nombre) |
| lab_tls_version | TLSv1.3 |
| lab_tls_cipher | nombre de AES-128-GCM/SHA256 devuelto por wolfSSL |
| lab_uart.overflow_count | 0 |
| lab_uart.rx_fault / hal_error | 0 / 0 |
| lab_uart.rx_bytes / tx_bytes | mayores de cero |

El servidor debe mostrar TLSv1.3, TLS_AES_128_GCM_SHA256, PING/PONG y cierre
ordenado. La compilación y un mensaje unilateral no bastan para aceptar.
En modo TLS, las variables crypto_tests siguen sin ejecutarse; no mezcles sus
valores iniciales con los de la prueba TLS.

Códigos locales: -999=no ejecutado; -11000=fallo de API/configuración (mirar
lab_tls_error y stage); -11001=plazo/fecha; -11002=respuesta incorrecta;
-11003=transporte UART; -11004=sincronización de fecha (mirar time_result);
-11005=versión no esperada. lab_tls_error contiene el error de wolfSSL de la
última operación fallida, o el retorno de una API de configuración.

Etapas: 1 transporte/hora; 2 wolfSSL_Init; 3 contexto/cipher; 4 CA; 5 sesión,
nombre/SNI/P-256; 6 connect; 7 versión/aceptación; 8 write; 9 read; 10 cierre;
11 terminado; 12 error al detener UART. La verificación se apoya en el éxito
del handshake con la política activa; no usa una API de compatibilidad OpenSSL.

Para confirmar rechazo de certificados, habrá que hacer pruebas negativas
separadas (otra CA, otro nombre, fecha fuera de vigencia). Esas ejecuciones,
el handshake positivo y las medidas de rendimiento siguen pendientes.
