# V3PWR thermal preparation

UM3097 section 7.2.3 documents automatic self-calibration after approximately
5 degrees Celsius temperature change, interrupting the sample stream while
OUT remains powered. UM3291 tables 26/27 recommend leaving OUT on for several
minutes and document `temp degc refresh` and `calib`. This is separate from
the saved MCU-to-instrument synchronization fit.

Sources:
- https://www.st.com/resource/en/user_manual/um3097-source-measurement-unit-smu-and-debuggerprogrammer-for-stm32-microcontrollers-stmicroelectronics.pdf
- https://www.st.com/resource/en/user_manual/um3291-getting-started-with-stlinkv3pwr-firmware-stmicroelectronics.pdf

Campaign capture now waits 180 seconds initially with VOUT already confirmed
ON, polling temperature/power every 30 seconds. It then sends `calib`, waits
1.2 seconds after its ACK and verifies VOUT state/reference before arming TGI.
No VOUT voltage change, target reset or command to disable auto-calibration is
sent. GPIO-probe timeouts begin AFTER this preparation. No thermal wait or
instrument command is placed inside measured handshakes.

`--meter-settle-seconds N` configures 0..1800 seconds; default 180. Zero skips
the waiting period, not `calib`. Subsequent campaigns in the same menu reuse
the initial warm-up but recalibrate before each acquisition. Power-on/device
changes invalidate the menu shortcut. Matrix launches warm up the first
pending campaign on each invocation; after a successful complete campaign,
subsequent child commands use zero settling time. Reopening/resuming the
matrix repeats initial settling rather than trusting an old thermal timestamp.
Keep VOUT and the meter connected throughout the matrix; external unplugging
or power changes are not reliably observable by the wrapper's shortcut.

Synchronization-calibration acquisitions use the same preparation. Existing
empirical offset/drift coefficients remain provisional and are not silently
replaced by this internal instrument calibration.

`power/capture.json` records `meter_conditioning`, raw/parsed temperatures,
calibration ACK and monotonic boundaries. Temperature is queried after
acquisition only if both end and summary were received and the reader exited;
otherwise it records UNAVAILABLE without issuing a command into the stream.
Failure to decode temperature is recorded and never fabricated. Missing
before-campaign temperature prevents automatic capture, as do mandatory
calib/supply-check failures. Missing final telemetry is recorded without
invalidating otherwise complete sample data.
`sample_gaps` records up to 128 gap details and
`automatic_calibrations_during_capture` counts instrument warnings.

This reduces risk; it cannot guarantee a loss-free campaign or establish
absolute measurement accuracy. Existing gap rejection and matrix acceptance
rules remain strict. No missing sample is interpolated or assigned zero.

No firmware or Docker rebuild is needed. Example operator commands:

```sh
./bin/stm32-measure
./bin/stm32-measure --meter-settle-seconds 300
./bin/stm32-campaign-matrix --meter-settle-seconds 180
```

The acquisition-source hashes change. Existing matrix checkpoints retain their
strict code-identity check; a mismatch requires a separate `--new-matrix` run,
not silently combining old and new preparation policies. Existing captures,
credentials and synchronization calibrations are not modified by installing
this change. Offline/manual and hardware checks remain pending: no commands,
tests, acquisitions or target operations were executed by the implementation.


## Temperature history and between-campaign cooling

UM3097 table 11 recommends operating conditions of 15..35 degrees Celsius,
with 23 degrees typical. Those conditions must not be applied as a 35-degree
cutoff to the internal board sensor: UM3291 says its power-up reading
approximates ambient temperature, while subsequent refreshes include device
self-heating. Keep ventilation openings clear; avoid changing airflow or
actively forcing the powered instrument to return to room temperature.

The laboratory policy now waits for thermal stability rather than requiring
cooling back to a cold-start reference. It requires at least four readings
spanning 90 seconds within a rolling 120-second window, a range <=0.5 degrees
and absolute fitted trend <=0.2 degrees/minute. The reference is refreshed
from that stable window and `calib` then runs before arming. These are
preventive laboratory thresholds, not manufacturer specifications or proof
of equilibrium at every internal component. The previous reference is retained
as provenance but is not an unreachable cooling target.

Readings are taken every 30 seconds, outside acquisition. Default maximum
additional stability waiting is 600 seconds, configurable with the existing
`--meter-cooldown-max-seconds` option (compatibility name, 0..1800). Initial
powered settling observations can satisfy the stability window; a zero initial
wait still requires observed stability. Missing temperature, VOUT OFF or a
stability timeout prevents automatic capture. VOUT remains ON unless the
operator interrupts, in which case graceful shutdown turns VOUT OFF.

`power/temperature.jsonl` records UTC/monotonic time, preparation/cooling/
post-acquisition phase, raw reply and temperature or unavailability reason.
`capture.json` records the reference, limits, waiting time, before/after values
and observed acquisition rise. Matrix checkpoints accumulate `temperature_history`
for newly completed campaigns and pass the same reference to subsequent child
runs in that invocation. A restarted matrix establishes its initial reference
after settling again. An explicitly supplied `--meter-reference-c` is a sensor
reference, not a temperature measured or guaranteed by the software.

There are no queries during a TLS handshake or ongoing current acquisition.
This logs changes between campaigns; it cannot locate an internal temperature
spike within an individual TLS phase. No firmware or Docker rebuild is needed.
The mocked stability-policy tests are prepared but have not been executed.
