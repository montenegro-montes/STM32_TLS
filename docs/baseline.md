# Referencia inicial — 20 de octubre de 2026

Origen: `stm32-wolfssl-step0-20261020T113938Z`.
El archivo completo permanece local, con acceso restringido, fuera de Git.
Su SHA-256 y las huellas por archivo importado constan en `import-manifest.json`.
Los originales STM32 y del proyecto ChatGPT se mantienen intactos.

| Componente | Referencia registrada |
| --- | --- |
| wolfSSL | 5.9.4, `af7c4e356a82c6074a4446ff6513596b557ecdc1` |
| STM32CubeIDE | 2.2.0 |
| Compilador registrado | GNU Tools for STM32 14.3.rel1, GCC 14.3.1 |
| HAL STM32L4 | 1.13.6.0 |
| MT de referencia | `e52c8d7a46c3484308205a38f09432cd4d962cf5` |
| Grupo del cliente activo | `SecP256r1MLKEM768`, comprobado por el código del cliente |
| Suite configurada | TLS 1.3, AES-128-GCM/SHA-256 |
| Modo de aplicación | `LAB_RUN_TLS13=3` |

El operador comunicó éxito en las pruebas criptográficas, TLS clásico, cinco
casos X.509 y TLS híbrido con respuesta y cierre. Se preservan sus fuentes y
fixtures; la asociación entre el ELF, las fuentes y el firmware flasheado no
se ha vuelto a demostrar en esta importación.

La copia del paso 0 superó la comprobación del archivo completo, comparación
de originales antes/después y extracción en una carpeta distinta. Se conservaron
6.845 archivos y 29 enlaces; los 26 enlaces del proyecto resolvieron dentro de
la biblioteca restaurada. El primer ensayo de extracción detectó permisos de
enlaces distintos por la umask y se corrigió antes de aceptar el segundo.

Para Git se excluyen el entorno virtual, objetos/ELF/mapas y claves privadas.
Las fuentes HAL/CMSIS, firmware C, headers y linker scripts se copian desde el
respaldo sin cambios. Las adaptaciones registradas son `.cproject`, `.project`,
el destino del log en la configuración de depuración y las rutas de
`host/add_wolfssl_links.py` y `host/generate_certs.py`. Los enlaces del proyecto
se convierten en relativos al submódulo. No hay cambios en el protocolo UART,
algoritmos, comprobaciones de certificados o selección de modo.

La CA pública embebida tiene SHA-256 DER:

```text
216ff61467511ff6f94c3f0170dfe9931606e4885aca2924fa65fa6c0524618f
```

Coincide con `host/certs/ca.pem`, `ca.der` y el manifiesto de verificación.
Las huellas completas y fechas de los cinco casos están en
`host/verification_certs/manifest.json`. La CA original vale desde
2026-10-19 19:45:33 UTC hasta 2026-11-18 19:45:33 UTC; el servidor original,
desde 2026-10-19 19:45:33 UTC hasta 2026-10-26 19:45:33 UTC.

La RAM física del dispositivo es 640 KiB, pero el linker actual sitúa datos,
BSS, heap y pila en RAM3 (384 KiB). La reserva mínima de pila de 1 KiB no es
una medida de consumo máximo. Se preservan estas decisiones para auditarlas
en su incremento correspondiente.

El próximo trabajo funcional requiere acordar y verificar cada incremento.
MTC, actualización persistente, reintentos y mediciones no están incorporados
en esta copia. No se ejecutaron instalaciones, builds, Docker, TLS ni pruebas
de placa durante la importación. La integridad de fuentes, XML, sintaxis Python,
enlaces y contenido Git se comprueba separadamente de la validación funcional.
