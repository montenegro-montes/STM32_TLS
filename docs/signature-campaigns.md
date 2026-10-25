# Signature profiles and estimated phase energy

The mode-14 campaign runner keeps its existing UART bridge, TLS servers, KEX
choices, VOUT controls, PCAP layout and consecutive campaigns without reset.
Menu `a` selects authentication separately from the TLS/KEM option. Profiles are:

- P-256/SHA-256 (new isolated credentials, generated through Docker too).
- P-384/SHA-384 and P-521/SHA-512.
- ML-DSA-44, ML-DSA-65 and ML-DSA-87.
- All twelve SLH-DSA variants: SHA2/SHAKE, 128/192/256, s/f.

For every profile the root, MTC authority, cofirmant and server use the same
selected algorithm. This provides a controlled profile comparison; independently
mixing algorithms for these roles is not a menu feature. MTC still requires
native TLS CertificateVerify and Finished after credential verification. Merkle
hashing remains SHA-256 and key exchange remains P-256 or SecP256r1MLKEM768.
Selecting a signature never silently changes KEX or falls back to P-256.
`--prepare-signatures all` includes all 18 profiles, starting with P-256.
Historical P-256 keys, certificates and firmware fixture headers are preserved;
the legacy reset workflow can still use that reference. Normal campaigns use
the generated bundle for every signature, including P-256.

## Prepare isolated credentials and public trust material

The integrated preparation path uses Docker and needs no board, meter or
existing ELF. Rebuild the runner once, then prepare:

```sh
docker build -f docker/Dockerfile -t mt-tls-lab:local .
./bin/stm32-measure --prepare-signatures all
```

It detects the existing MT encoder sources, mounts only their `src/mtc` directory
read-only and runs the Python generator inside the selected runner image. New
keys are written to the local private bundle through a bind mount, under the
operator's UID/GID. The runtime container has no network or device access.
Existing valid bundles are reused, including bundles generated on the Mac.
The header is installed automatically in `firmware/wolfSSL_TLS13/mtc_core`;
any different previous public header is saved under `backups/`. Only public
material is installed in firmware; private keys remain in the bundle.
The runner remembers the bundle and prints exact build/flash instructions.
Use `--mt-source /path/to/MT` if source discovery
fails, or `--prepare-signatures selected --signature 'ML-DSA-44'` to prepare only
one algorithm. OpenSSL must support the requested algorithms; generation failure
preserves partial output for diagnosis and does not activate it.

Generation and public-key checks use the existing `/opt/mtc/openssl.sh` from the
verified base image, including its existing libraries, configuration and OQS
providers. The Dockerfile adds no OpenSSL build, version or replacement. The
host does not select a Homebrew/Conda OpenSSL for this flow. Capability checks
run in Docker before generation; advanced server-key/SPKI checks run there too.
Missing algorithms are reported without changing the toolchain or retrying
with another OpenSSL.
The generator resolves exact key-management names from
`list -public-key-algorithms`, so a provider name such as `mldsa44` is used for
`genpkey` when the native spelling `ML-DSA-44` is not advertised. Signature-list
matching alone is insufficient. Requested profile names remain unchanged, and
actual OpenSSL key names are recorded in the bundle manifest. Hybrid or legacy
Dilithium names are not accepted as substitutes for standardized ML-DSA.
The image ID and generator/version provenance are retained. Docker tools are
not silently replaced with a host executable when an image is old or missing.
The existing `--openssl` option remains relevant to baseline/explicit standalone
tools, not this container credential flow. Existing partial bundles are retained.

Interactive menu `a` selects a signature, and `g` prepares all signatures
(recommended to avoid reprovisioning when switching algorithms) or only the
selected one. At startup, a missing credential manifest automatically runs the
equivalent of `--prepare-signatures all`, before opening any board or meter port.
After preparation the program exits with build/flash instructions; restart it
after flashing. A TLS option with missing/expired/changed credentials automatically
creates a fresh isolated bundle for all signatures. Old keys and bundles
are preserved. The selected ELF is checked for matching public root, CA,
authority and landmark material before any campaign starts. Rebuilding/flashing
is manual; generating credentials alone cannot change the board's trust store.
An ELF content check is not proof of flashed bytes.

The standalone generator remains available for explicit scripting:

Run from the STM32_TLS repository root. The MT checkout supplies the existing
MTC encoder; the helper records its hash. OpenSSL must support every requested
key algorithm. The helper verifies each signature it generates. It refuses to
overwrite an existing output directory and does not modify baseline fixtures.

```sh
python3 host/build_signature_fixtures.py \
  --mt-source /Users/joseantoniomontenegromontes/Desktop/MT \
  --output artifacts/signature-fixtures --signature all
```

Use `--signature 'ML-DSA-44'` or `--signature 'P-256/SHA-256'` instead of `all`
to provision only that profile. Historical baseline fixtures remain preserved.
Private keys stay
in this ignored local directory with restrictive permissions. Keep a private
backup: clearing artifacts deletes these keys too. Generating a replacement
bundle changes trust material and requires rebuilding/flashing its public header.
Fixtures expire after seven days. Existing captures can still be analyzed after
expiry if their saved public hashes match.

The generated `signature_fixture_profiles.h` contains public material only.
Create an isolated ARM build using the installed CubeIDE tools and generated
Release makefiles:

```sh
python3 host/build_firmware.py \
  --output artifacts/signature-build \
  --signature-fixtures artifacts/signature-fixtures
```

Alternatively, refresh and build Release in CubeIDE. The public header has
already been installed by `stm32-measure`; no manual copy is needed. Refresh
also includes the new `mtc_core` and `wolfcrypt_port` sources.

Keep `LAB_RUN_TLS13` at 14. Build/flash once, then disconnect the debugger.
Campaign request v2 explicitly selects generated profile zero for P-256; v1
without signature selection retains the historical baseline. The new firmware
distinguishes these requests and loads generated P-256 public material for
X.509, MTC standalone and MTC landmark. Rebuild/reflash is required for this
distinction. The generated P-256 server also uses the existing patched OpenSSL
backend, matching the other generated signature profiles.
Unprovisioned profiles are rejected by the board before campaign execution.
The build helper records the public header hash in build.json. The host records
fixture, manifest and selected ELF hashes; an ELF hash does not prove flashed
bytes. The generated public header is local provisioning material: do not add
it or private keys to Git inadvertently.

## Server compatibility and execution

The Docker entrypoint now needs the profile catalog, so rebuild the runner:

```sh
docker build -f docker/Dockerfile -t mt-tls-lab:local .
./bin/stm32-measure --elf artifacts/signature-build/Release/wolfSSL_TLS13.elf \
  --signature-fixtures artifacts/signature-fixtures \
  --signature 'ML-DSA-44' --warmups 1 --handshakes 10 \
  --handshake-timeout 120 --attempt-timeout 300
```

Use `--no-meter` to keep TLS/timing evidence without instrument access. Menu `a`
changes signature between campaigns; the six TLS options remain unchanged.
Start with one measured handshake and zero warmups for a newly provisioned
profile, then increase counts. SLH-DSA verification and UART transmission can
be expensive; timeout failures are retained and never replaced by retries.

An older patched OpenSSL image may lack ML-DSA/SLH-DSA TLS SignatureScheme support,
even if its provider can generate the keys. Rebuilding this Dockerfile does not
upgrade that underlying patched OpenSSL. The server explicitly requests the
selected `-sigalgs` value and must reject unsupported values; it must not be
interpreted as a successful campaign or changed to another algorithm. The MTC
OpenSSL build must support both its MTC extension and the selected TLS signature.
All-family server interoperability has not been established by the offline
credential or ARM build checks.

## Estimated energy per attempt and phase

With the updated firmware, the successful PF13/TGI probe starts one hardware
triggered current stream which remains open across the campaign. Its ACK now
includes MCU tick/cycle/clock values for the GPIO origin. DWT is free-running
between attempts; HAL ticks disambiguate its 32-bit wraps. Each attempt retains
its original trace, including nested phase boundaries, without sending extra
diagnostics inside the measured handshake. PF13 stays low for warmups and marks
the measured connect loop as before. Falling edges are not treated as acquisition
stop commands, and subsequent edges are not treated as fresh sample origins.

The host interpolates current samples over trace intervals relative to that
single origin. It writes `phase-energy.csv` and `phase-energy.json` next to
`campaign.json`, and adds `tls_energy_estimated_j` to `attempts.csv`. Statistics
exclude warmups and unsuccessful measured handshakes, while retaining their
individual status for diagnosis. Available phases include CA/authority load,
landmark import, TLS connect, certificate processing, Merkle/cosignatures,
public-key import, application and cleanup. Missing phases remain unavailable.
Nested/inclusive phase energies must not be summed.

These values are **ESTIMATED**: trigger-to-first-sample latency, software marker
latency and clock drift are not calibrated. At 10 kHz the sample interval is
100 microseconds; phases shorter than two sample intervals are unavailable.
No baseline subtraction is performed, and voltage is the configured reference.
The logic analyzer is still needed to check electrical edge timing, instrument
behavior on subsequent edges, and the assumed sample origin. No exact TLS-only
energy or calibration claim follows from an ACK and received samples.

If the cable/probe cannot be confirmed, the runner releases the meter and offers
manual capture. `--no-meter` continues without power acquisition. Older firmware
retains its previous continuous software capture and whole-campaign energy;
it cannot provide the new per-phase estimates.

Existing analysis commands also display the available estimated energy:

```sh
./bin/stm32-analyze artifacts/pcap/campaign-ID/campaign-ID-measured-0001.pcap \
  artifacts/pcap/campaign-ID/campaign-ID-measured-0001.keylog
./bin/stm32-analyze --campaign-dir artifacts/pcap/campaign-ID --csv artifacts/campaign-report
```

Replace `ID` with the actual campaign identifier. Preserve the associated
measurement directory and power files; PCAP alone contains no current samples.

## Validation boundaries

Offline validation covers real wolfCrypt MTC root/authority/cofirmant/credential
verification for each generated profile, landmark import/credential validation,
tampered credential rejection, baseline regressions, campaign protocol, wrap
resolution and synthetic current integration. ARM compilation checks all source
and feature combinations together. It does not establish MCU peak heap/stack,
timing, native TLS network interoperability, instrument retrigger behavior or
calibrated consumption. Confirm those on the physical board, starting with the
unchanged baseline and then each new profile independently.
