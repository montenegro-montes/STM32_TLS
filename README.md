# STM32_TLS

Cliente wolfSSL para NUCLEO-L4R5ZI-P con transporte TLS sobre LPUART1/ST-LINK VCP.
Referencia inicial para incorporar gradualmente autenticación MTC standalone y
landmark. Esta importación todavía no incorpora MTC en wolfSSL.

## Contenido

| Ruta | Contenido |
| --- | --- |
| `firmware/wolfSSL_TLS13/` | Proyecto STM32CubeIDE, HAL/CMSIS, configuración, pruebas criptográficas y clientes TLS clásico/híbrido |
| `third_party/wolfssl/` | Submódulo wolfSSL fijado al commit de referencia |
| `host/` | Puente UART v3, servidores Python, generadores y fixtures públicos |
| `docker/` | Alcance del futuro entorno reproducible; aún no hay imagen STM32 |
| `docs/` | Procedencia, límites de validación y manifiesto de importación |

## Obtener la copia

```sh
git clone --recurse-submodules https://github.com/montenegro-montes/STM32_TLS.git
cd STM32_TLS
```

Si se clonó sin submódulos:

```sh
git submodule update --init --recursive
```

wolfSSL 5.9.4 está fijado a `af7c4e356a82c6074a4446ff6513596b557ecdc1`.
No usar `git submodule update --remote` para reproducir esta referencia.

## Proyecto STM32CubeIDE

Importar `firmware/wolfSSL_TLS13` como proyecto existente y conservar esta
disposición de carpetas. Los 26 enlaces de `wolfcrypt_port` apuntan mediante
rutas relativas al submódulo. Las rutas de wolfSSL en CubeIDE se expresan
respecto a `${ProjDirPath}`; el enlace Eclipse adicional de SHA-256 también
queda referido a la copia del repositorio.

El proyecto conserva `WOLFSSL_USER_SETTINGS` y `Core/Inc/user_settings.h`.
`Core/Src/main.c` mantiene `LAB_RUN_TLS13=3`: cliente híbrido
`SecP256r1MLKEM768`, AES-128-GCM, autenticación ECDSA/X.509, nombre y fechas.
Los modos 2, 1 y 0 conservan los casos X.509, cliente clásico y pruebas
criptográficas. La configuración Release conserva las rutas de aplicación;
Debug tiene menos rutas de inclusión en la referencia original y necesita
revisión antes de usarse para esas aplicaciones.

Esta copia no ha sido compilada, importada en CubeIDE, flasheada ni probada en
la placa. La verificación de esta entrega es estática y de integridad.

## Laboratorio en el Mac

El puente se ejecuta en el host; el VCP no se expone directamente al contenedor:

```text
STM32 ↔ ST-LINK VCP ↔ host/uart_tcp_bridge.py ↔ TCP ↔ servidor TLS
```

El valor predeterminado preservado es `/dev/cu.usbmodem103`, 115200 baudios,
TCP `127.0.0.1:4443` y nombre TLS `stm32-lab.local`. Confirmar el puerto real.
La placa recibe hora de laboratorio del Mac; el protocolo actual no autentica
ese servicio de tiempo y no sustituye una solución de tiempo de producción.

Dependencias Python registradas, sin instalación automática:

```sh
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r host/requirements.txt
```

Los certificados públicos originales se conservan para trazabilidad. Las claves
de CA/servidor no se incluyen en Git. Para ejecutar los casos originales se
necesitan las claves correspondientes de la copia local privada: colocarlas
localmente en `host/certs/ca-key.pem`, `host/certs/server-key.pem` y
`host/verification_certs/server-key.pem`, conservando su separación y permisos.
No sustituir claves o CA ni regenerar los fixtures para hacer pasar una prueba.

Con esas claves y el firmware/caso correspondientes, los comandos originales
pueden lanzarse desde la raíz, en terminales separadas:

```sh
python3 host/tls_verification_server.py --case valid
python3 host/uart_tcp_bridge.py --port /dev/cu.usbmodem103
```

Estos comandos corresponden al caso X.509 clásico y requieren seleccionar su
modo en el firmware. El servidor Python de verificación fija P-256 y no sirve
como servidor del modo híbrido predeterminado. El híbrido requiere un OpenSSL
que soporte `SecP256r1MLKEM768`, `s_server -rev` y los parámetros del cliente;
su empaquetado parametrizable queda para el siguiente incremento.

`generate_certs.py` y `generate_verification_fixtures.py` se conservan como
herramientas explícitas: no se ejecutaron durante la importación y rechazan
directorios existentes. El primer generador apunta ahora al header de CA de
`firmware/wolfSSL_TLS13/tls13_lab/`. Usar un laboratorio separado para una
nueva generación; conservar los anteriores y actualizar conscientemente la CA
pública del firmware. No cambiar la confianza global del sistema.

Las fechas de estos fixtures son de octubre de 2026. En particular, `future`
deja de ser futuro el 20 de octubre a las 20:56:18 UTC. El puente actual usa la
hora real del Mac; las etiquetas por sí solas no garantizan el rechazo esperado.
Véanse `host/verification_certs/manifest.json` y `docs/baseline.md`.

## Procedencia y validación

La importación procede de la copia verificada del paso 0 y conserva las fuentes
del firmware sin cambios. Las adaptaciones se limitan a enlaces y rutas del IDE
y de dos utilidades host. Cada archivo importado y su huella original/final
constan en `docs/import-manifest.json`.

El respaldo completo con ELF/mapas, historial Git de wolfSSL, entorno Python y
claves de laboratorio sigue siendo local y privado. Este repositorio permite
recuperar las fuentes; no pretende ser una imagen completa del Mac o de la placa.
Los resultados funcionales previos fueron comunicados por el operador; no son
nuevas ejecuciones de esta copia. No hay campaña de rendimiento, memoria máxima
o energía validada.

Se conservan los avisos y licencias de ST/CMSIS y del submódulo wolfSSL.
