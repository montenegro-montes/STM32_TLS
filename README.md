# STM32_TLS

wolfSSL client for NUCLEO-L4R5ZI-P, carrying TLS over LPUART1/ST-LINK VCP.
Initial baseline for gradually adding standalone and landmark MTC authentication.
This import does not yet add MTC support to wolfSSL.

## Contents

| Path | Contents |
| --- | --- |
| `firmware/wolfSSL_TLS13/` | STM32CubeIDE project, HAL/CMSIS, configuration, cryptographic tests, and classical/hybrid TLS clients |
| `third_party/wolfssl/` | wolfSSL submodule pinned to the baseline commit |
| `host/` | UART bridge v3, Python servers, generators, and public fixtures |
| `docker/` | Prepared Dockerfile, manual-attempt runner, and operator instructions; not yet executed |
| `docs/` | Provenance, validation limits, and import manifest |

## Clone the repository

```sh
git clone --recurse-submodules https://github.com/montenegro-montes/STM32_TLS.git
cd STM32_TLS
```

If cloned without submodules:

```sh
git submodule update --init --recursive
```

wolfSSL 5.9.4 is pinned to `af7c4e356a82c6074a4446ff6513596b557ecdc1`.
Do not use `git submodule update --remote` to reproduce this baseline.

## STM32CubeIDE project

Import `firmware/wolfSSL_TLS13` as an existing project and preserve this directory
layout. The 26 links in `wolfcrypt_port` use relative paths to the submodule.
The wolfSSL paths in CubeIDE are relative to `${ProjDirPath}`; the additional
Eclipse SHA-256 link also points to the repository copy.

The project retains `WOLFSSL_USER_SETTINGS` and `Core/Inc/user_settings.h`.
`Core/Src/main.c` keeps `LAB_RUN_TLS13=3`: the hybrid client using
`SecP256r1MLKEM768`, AES-128-GCM, ECDSA/X.509 authentication, hostname checks,
and validity checks. Modes 2, 1, and 0 retain the X.509 cases, classical client,
and cryptographic tests. The Release configuration retains the application
include paths; Debug has fewer include paths in the original baseline and
needs review before it is used for these applications.

This copy has not been built, imported into CubeIDE, flashed, or tested on the
board. Verification of this delivery covers static checks and integrity.

## Interactive scenario menu

After preparing the Docker image, use the active Python environment containing
pyserial and run:

```sh
./bin/stm32-lab
```

The launcher waits for the ST-LINK VCP, starts the bridge, and then presents the
scenario menu with the required client settings. It prepares run variables and
ELF hashes automatically. Enter selects Release when exactly one Release build
exists; other builds remain selectable.
Firmware builds, flashing, and resets remain manual. Each attempt requires a
new reset after the server becomes ready and an explicit menu confirmation.
See [the Docker guide](docker/README.md#interactive-host-menu) for the full flow,
logs, and manual checks. The latest host coordination changes require operator
runtime validation; no image rebuild is needed for these host-only changes.

## Laboratory on the Mac

The bridge runs on the host; the VCP is not exposed directly to the container:

```text
STM32 ↔ ST-LINK VCP ↔ host/uart_tcp_bridge.py ↔ TCP ↔ TLS server
```

The preserved defaults are `/dev/cu.usbmodem103`, 115200 baud, TCP
`127.0.0.1:4443`, and TLS hostname `stm32-lab.local`. Confirm the actual port.
The board receives laboratory time from the Mac; the current protocol does not
authenticate that time service and does not replace a production time solution.

Recorded Python dependencies, with no automatic installation:

```sh
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r host/requirements.txt
```

The original public certificates are preserved for traceability. CA/server
private keys are not included in Git. Running the original cases requires the
matching keys from the private local backup: place them locally at
`host/certs/ca-key.pem`, `host/certs/server-key.pem`, and
`host/verification_certs/server-key.pem`, preserving their separation and
permissions. Do not replace keys or the CA, or regenerate fixtures, to make a
test pass.

With those keys and the matching firmware/case, the original commands can be
run from the repository root in separate terminals:

```sh
python3 host/tls_verification_server.py --case valid
python3 host/uart_tcp_bridge.py --port /dev/cu.usbmodem103
```

These commands apply to the classical X.509 case and require selecting its
firmware mode. The Python verification server fixes P-256 and cannot serve the
default hybrid mode. The hybrid case requires OpenSSL with support for
`SecP256r1MLKEM768`, `s_server -rev`, and the client's parameters; parameterized
packaging is prepared in [docker/README.md](docker/README.md), including the
classical cases, hybrid positive case, repetitions, and future MTC server
arguments. These Docker files have not been built or tested.

`generate_certs.py` and `generate_verification_fixtures.py` remain explicit
tools: they were not run during the import and reject existing directories.
The first generator now targets the CA header in
`firmware/wolfSSL_TLS13/tls13_lab/`. Use a separate laboratory for a new
generation; preserve earlier fixtures and deliberately update the firmware's
public CA. Do not change global system trust.

These fixtures are dated October 2026. In particular, `future` ceases to be
future-dated on October 20 at 20:56:18 UTC. The current bridge uses the Mac's
actual time; labels alone do not guarantee the expected rejection. See
`host/verification_certs/manifest.json` and `docs/baseline.md`.

## Provenance and validation

The import comes from the verified step-0 backup and preserves the firmware
sources unchanged. Import adaptations are limited to links and paths in the
IDE and two host utilities. Each imported file and its original/final hash
are recorded in `docs/import-manifest.json`.

The full backup, including ELF/map files, wolfSSL Git history, the Python
environment, and laboratory private keys, remains local and private. This
repository supports source recovery; it is not a complete image of the Mac or
the board. Previous functional results were reported by the operator; they are
not new executions of this copy. No performance, peak-memory, or energy
measurement campaign has been validated.

The notices and licenses from ST/CMSIS and the wolfSSL submodule are preserved.
