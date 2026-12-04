#!/usr/bin/env python3
"""Fit isolated STM32 tau benchmark CSV, excluding repetition 1 per test/size."""
import argparse
import csv
import json
import statistics as stats
from collections import defaultdict
from pathlib import Path

TESTS = ("copy", "aes_gcm_dec", "sha256_update")
SIZES = (256, 512, 1024, 2048, 4096, 8192, 16384)
REPS = 31


def fit(points):
    nmean = stats.mean(n for n, _ in points)
    ymean = stats.mean(y for _, y in points)
    slope = sum((n-nmean)*(y-ymean) for n, y in points) / sum((n-nmean)**2 for n, _ in points)
    return ymean-slope*nmean, slope


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--clock-hz", type=int, default=None,
                        help="override the clock recorded by the firmware")
    parser.add_argument("--host-json", type=Path,
                        help="mode-14 per-attempt host.json with optional UART callback counters")
    args = parser.parse_args()
    data = defaultdict(list)
    reported_clock = None
    done = False
    with args.csv.open(newline="") as source:
        lines = []
        for line in source:
            if line.startswith("# clk_hz="):
                reported_clock = int(line.split("clk_hz=", 1)[1].split()[0])
            elif line.startswith("# done rows="):
                done = True
            elif not line.startswith("#") and line.strip():
                lines.append(line)
    if not done:
        parser.error("CSV incomplete: missing '# done rows=' marker")
    for row in csv.DictReader(lines):
        try:
            key = row["test"], int(row["n"])
            cycles = int(row["cycles"])
        except (KeyError, TypeError, ValueError) as exc:
            parser.error(f"invalid CSV row: {exc}")
        data[key].append(cycles)
    clock = args.clock_hz or reported_clock
    if not clock or clock <= 0:
        parser.error("clock missing; provide --clock-hz")
    if args.clock_hz and reported_clock and args.clock_hz != reported_clock:
        parser.error("--clock-hz disagrees with firmware CSV")
    if set(data) != {(t, n) for t in TESTS for n in SIZES}:
        parser.error("CSV does not contain exactly the expected tests and sizes")
    total = 0.0
    print(f"clock_hz={clock}; each median uses {REPS-1} repetitions")
    for test in TESTS:
        points = []
        for n in SIZES:
            samples = data[test, n]
            if len(samples) != REPS:
                parser.error(f"{test}/{n}: expected {REPS} rows, got {len(samples)}")
            points.append((n, stats.median(samples[1:])))
        intercept, slope = fit(points)
        us_per_byte = slope * 1e6 / clock
        total += us_per_byte
        print(f"{test:15} a={intercept:9.1f} cycles  c={slope:8.3f} cycles/B  {us_per_byte:7.3f} us/B")
    print(f"sum of three isolated slopes: {total:.3f} us/B")
    if args.host_json:
        host = json.loads(args.host_json.read_text())
        diagnostic = host.get('uart_diagnostics') or {}
        calls = diagnostic.get('tau_isr_calls', 0)
        cycles = diagnostic.get('tau_isr_cycles')
        host_clock = (host.get('client_verdict') or {}).get('core_clock_hz')
        if diagnostic.get('status') != 'AVAILABLE' or not calls or cycles is None:
            parser.error('host.json has no valid UART callback counters')
        if host_clock != clock:
            parser.error('host.json clock differs from isolated benchmark clock')
        isr_us = cycles / calls * 1e6 / clock
        print(f"UART callback: {cycles}/{calls} = {isr_us:.3f} us/byte")
        print(f"three slopes plus callback: {total + isr_us:.3f} us/B")
    print("Model reference: 4.3 us/B. UART framing, TLS record and Certificate parsing are excluded.")


if __name__ == "__main__":
    main()
