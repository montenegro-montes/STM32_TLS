"""Prepare a six-profile energy campaign and preserve raw, manually captured files."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil


PROFILES = (
    ("x509-p256", 1, 2, "x509", "P-256"),
    ("x509-hybrid", 6, 3, "x509", "SecP256r1MLKEM768"),
    ("mtc-standalone-p256", 7, 9, "mtc-standalone", "P-256"),
    ("mtc-standalone-hybrid", 8, 9, "mtc-standalone", "SecP256r1MLKEM768"),
    ("mtc-landmark-p256", 9, 13, "mtc-landmark", "P-256"),
    ("mtc-landmark-hybrid", 10, 13, "mtc-landmark", "SecP256r1MLKEM768"),
)


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(block)
    return sha.hexdigest()


def plan(directory, repetitions):
    if repetitions < 1:
        raise ValueError("repetitions must be positive")
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    runs = []
    for repetition in range(1, repetitions + 1):
        # Rotate the profile order to avoid always measuring one profile first.
        for offset in range(len(PROFILES)):
            name, menu, mode, case, group = PROFILES[(offset + repetition - 1) % len(PROFILES)]
            runs.append({"run_id": f"r{repetition:03d}-{name}",
                         "repetition": repetition, "profile": name,
                         "menu_scenario": menu, "firmware_mode": mode,
                         "case": case, "group": group, "scenario": "valid",
                         "status": "planned", "operator_client_verdict": None,
                         "power_capture": None, "host_attempt": None,
                         "firmware_elf": None})
    manifest = {"schema": 1, "kind": "stm32-energy-campaign-plan",
                "board": "NUCLEO-L4R5ZI-P", "meter": "STLINK-V3PWR",
                "wiring_validated": False,
                "measurement_boundary": None,
                "proposed_primary_window": {
                    "start": "S0: successful uart_tls_time_sync return",
                    "end": "S3: post-handshake client checks complete, before application write",
                    "instrument_sample_alignment_validated": False},
                "notes": ["No energy or timing observations are created by this plan.",
                          "Do not connect V3PWR OUT until the power path is independently checked.",
                          "Each run needs a new firmware build/flash, server attempt and raw power capture.",
                          "Server status is never a client verdict."],
                "runs": runs}
    (directory / "plan.json").write_text(json.dumps(manifest, indent=2) + "\n")
    (directory / "plan.json").chmod(0o600)
    return directory / "plan.json"


def preserve(directory, run_id, power_file, host_attempt, elf):
    manifest_path = directory / "plan.json"
    manifest = json.loads(manifest_path.read_text())
    matches = [run for run in manifest["runs"] if run["run_id"] == run_id]
    if len(matches) != 1:
        raise ValueError("unknown or duplicate run ID")
    run = matches[0]
    if run["status"] != "planned":
        raise ValueError("run already has evidence; existing evidence is preserved")
    sources = {"power_capture": power_file, "host_attempt": host_attempt,
               "firmware_elf": elf}
    for label, source in sources.items():
        if source is not None and not source.is_file():
            raise ValueError(f"{label} is not a file: {source}")
    if power_file is None:
        raise ValueError("a raw power capture is required")
    target = directory / run_id
    target.mkdir(mode=0o700, exist_ok=False)
    copied = {}
    for label, source in sources.items():
        if source is None:
            continue
        destination = target / (label + source.suffix)
        shutil.copyfile(source, destination)
        destination.chmod(0o600)
        copied[label] = {"source": str(source.resolve()),
                         "file": str(destination.relative_to(directory)),
                         "size": destination.stat().st_size,
                         "sha256": digest(destination)}
    run["status"] = "raw_evidence_saved"
    run.update(copied)
    temporary = directory / "plan.json.tmp"
    temporary.write_text(json.dumps(manifest, indent=2) + "\n")
    temporary.chmod(0o600)
    temporary.replace(manifest_path)
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("plan", help="create a plan without opening hardware")
    create.add_argument("--output", type=Path, required=True)
    create.add_argument("--repetitions", type=int, default=1)
    save = sub.add_parser("preserve", help="copy an existing raw power capture")
    save.add_argument("--campaign", type=Path, required=True)
    save.add_argument("--run-id", required=True)
    save.add_argument("--power-file", type=Path, required=True)
    save.add_argument("--host-attempt", type=Path)
    save.add_argument("--elf", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "plan":
            print(plan(args.output, args.repetitions))
        else:
            print(preserve(args.campaign, args.run_id, args.power_file,
                           args.host_attempt, args.elf))
    except (OSError, ValueError, KeyError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
