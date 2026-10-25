# Optional PF13/TGI synchronization

This document describes `--legacy-reset`. The default launcher now uses
[consecutive campaigns](tls-campaigns.md), with optional automatic acquisition
and per-handshake GPIO pulses. Updated firmware supports a retained GPIO origin
for [estimated phase energy](signature-campaigns.md); legacy single-attempt
alignment metadata cannot be reused for campaign pulses.


Offline tests and ARM builds are recorded in the validation files. The new
firmware has not been flashed or validated on physical hardware by the agent.

## Choose a mode

Default software capture keeps the existing operation and needs no GPIO cable:

```sh
./bin/stm32-measure --legacy-reset
```

Without the meter, keep TLS evidence and timing:

```sh
./bin/stm32-measure --legacy-reset --no-meter
```

To request the additional GPIO synchronization:

```sh
./bin/stm32-measure --legacy-reset --sync-gpio
```

Alternatively toggle **s. Toggle optional GPIO synchronization** between runs.
The displayed setting applies to the next attempt. No-meter operation ignores
the GPIO request and sends no probe. Original firmware remains usable for the
default workflow; requesting GPIO with unsupported firmware falls back to
software capture before TLS selection.

## One-time firmware and wiring

For GPIO support, refresh the repository CubeIDE project, build/flash Release
with `LAB_RUN_TLS13 14`, and disconnect the debugger. The new source compiles
PF13 support in `tls13_lab/lab_energy_config.h`; emitting the trigger remains
disabled until explicitly requested by the host. Setting
`LAB_ENERGY_GPIO_ENABLED=0` removes all energy GPIO initialization if PF13 is
reserved for another purpose. All listed TLS profiles use the same firmware.

For the configured NUCLEO-L4R5ZI-P connection:

```text
Nucleo D7 / PF13 (CN10 pin 2) ------ STLINK-V3PWR TGI
Nucleo GND ----------------------- STLINK-V3PWR GND
Nucleo 3V3 (PF13 VDDIO reference) -- STLINK-V3PWR TVCC / T_VCC
```

The boards need a common ground. If the existing power return already joins
their grounds, the signal connection needs one additional wire. Check connector
orientation before connecting. Keep the established VOUT power setup and board
UART; the V3PWR auxiliary UART is not the TGI connection.

## Probe before TLS, with fallback

1. Wait for the server. With a direct V3PWR, the default automatic reset sends
   `targrst 100m` while acquisition is idle, then requires a new reset-specific
   firmware READY. This happens before hardware arming. `--manual-reset` or
   menu `r` restores manual reset; no-meter operation remains manual.
2. Arm the meter with `trigsrc hw`, `trigdelay 0`, then `start`. Wait for the
   start ACK, not a current sample: the GPIO edge has not occurred yet.
3. Send a nonce-bound SYNC_PROBE. Firmware begins its cycle trace, raises PF13
   at `energy_sync`, and acknowledges the probe without consuming a TLS choice.
4. Require both the matching UART ACK and incoming current samples. Only then
   select TLS with the optional flag retaining the trace origin.
5. Stop/disarm acquisition at attempt completion. Reset for the next attempt.

If firmware lacks support, samples arrive prematurely, the board resets during
the probe, or matching ACK/samples do not arrive within three seconds, the host
returns to software capture **before** sending the TLS choice. An instrument
error that also prevents normal software capture still stops the attempt; the
fallback does not conceal acquisition failures.

After an armed probe, its files remain in `power/`; a separate
`power-software-fallback/` contains the actual software acquisition. Metadata
records the reason and directory. The analyzer discovers the correct directory
automatically. If firmware support is absent before arming, the original idle
capture can switch to software in place. No raw evidence is discarded.

PF13 stays HIGH through TLS, application, cleanup and report. TGI accepts either
edge and repeated triggers can affect acquisition, so firmware emits no falling
end marker. The next reset lowers PF13 after host disarm and before the next
arming. Do not reset during acquisition; such runs cannot establish detailed
phase energy. TGI is not a sampled digital-marker channel.

## Saved analysis

Use the existing offline command; no energy flag is necessary:

```sh
./bin/stm32-analyze artifacts/pcap/YOUR_ATTEMPT.pcap artifacts/pcap/YOUR_ATTEMPT.keylog
```

`python3 ./bin/stm32-analyze ...` also works without changing executable bits.
Whole-acquisition energy is still reported whenever its existing integrity
checks pass. Missing synchronization affects only the detailed section.

Detailed energy additionally requires matching attempt/reset IDs, probe and
selection ACKs, consistent preserved capture metadata/hashes, a complete
successful target trace beginning at `energy_sync`, and sampled coverage of
each requested window. MCU cycles relative to that origin locate phase bounds;
tick spans check clock/wrap consistency. Integration clips sample segments with
linear interpolation. A phase shorter than two sample intervals is unavailable.

Results are explicitly **ESTIMATED**, not calibrated TLS energy. Sample zero is
nominally assumed at the GPIO trigger. Trigger-to-first-sample delay, firmware
marker latency and independent-clock drift remain uncalibrated. At 10 ksample/s,
100 us is sample resolution, not established timing accuracy. Voltage is the
configured VOUT reference, not sampled voltage. No idle baseline is subtracted.

`tls_handshake` covers connect begin/end. `preparation_and_tls` covers
`time_ready` through `checks_end`. Other available windows follow the target
trace, including trust loading, credential processing, application and cleanup.
Inclusive/nested phases overlap and must not be summed. They include UART,
server waits and interrupts inside their boundaries, not just crypto CPU work.
GPIO whole-capture energy includes the earlier probe interval; software and
GPIO whole captures do not have identical boundaries.

## Operator regression checks (not executed by the agent)

```sh
python3 -m unittest discover -s host -p 'test_gpio_sync.py'
python3 -m unittest discover -s host -p 'test_board_reset.py'
python3 -m unittest discover -s host -p 'test_phase_energy.py'
python3 -m unittest discover -s host -p 'test_stlink_v3pwr.py'
python3 -m unittest discover -s host -p 'test_runtime_measurement.py'
python3 -m unittest discover -s host -p 'test_uart_report.py'
python3 -m unittest discover -s host -p 'test_acquisition_analysis.py'
python3 -m unittest discover -s host -p 'test_tls_pcap_analyzer.py'
```

Automatic reset needs the MCU to lose power during the pulse. If another supply
keeps it running, a fresh READY will not appear; after eight seconds the menu
requests manual reset without arming capture or selecting TLS. An instrument
ACK alone is not accepted as a board reboot. The pulse is sent once per attempt.

First repeat a default software run and a no-meter run. Then request GPIO
without the signal cable and confirm fallback plus the same TLS verdict. With
the cable connected and new firmware flashed, confirm probe ACK, sample arrival,
retained origin and estimated phase output. Check all required TLS profiles.
Compare the physical edge and sample timing independently before scientific
claims about alignment accuracy. Prior captures need no rerun for total energy.

ST reference: [UM3291, API 1 hardware/software trigger commands](https://www.st.com/resource/en/user_manual/um3291-getting-started-with-stlinkv3pwr-firmware-stmicroelectronics.pdf).
