"""Measure server-flight arrival and exposed connect tail from CSV or sigrok SR.

Channel 0 is the UART IRQ pulse, Channel 1 is AEAD/HashRaw scope, and Channel 2
is the PF13 connect window. Pulse counts approximate received bytes only within
the same window; UART framing and traffic outside connect are not included.
"""
import argparse
import csv
import statistics
import zipfile
import configparser
from pathlib import Path


FIELDS = ('handshake', 'connect_begin_s', 'connect_end_s', 'window_ms',
          'flight_isr_pulses', 'expected_flight_bytes', 'first_flight_isr_s',
          'last_flight_isr_fall_s', 'arrival_ms', 'isr_busy_ms', 'isr_duty',
          'isr_us_per_pulse', 'isr_during_proc_pulses', 'isr_proc_overlap_ms',
          'proc_total_ms', 'proc_before_last_ms',
          'proc_after_last_ms', 'last_proc_end_after_last_isr_ms',
          'tail_after_last_isr_ms', 'proc_bursts', 'status')


def level(value):
    value = value.strip().lower()
    if not value:
        return None
    if value in ('0', 'low', 'false', 'l'):
        return 0
    if value in ('1', 'high', 'true', 'h'):
        return 1
    raise ValueError(f'Invalid digital level: {value!r}')


def read_csv_edges(path, columns):
    edges = {name: [] for name in columns}
    state = {name: None for name in columns}
    first_time = last_time = None
    with path.open(newline='', encoding='utf-8-sig') as source:
        reader = csv.DictReader(source)
        required = {'Time [s]', *columns}
        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            raise ValueError(f'CSV columns must include {sorted(required)}')
        for row in reader:
            raw = (row.get('Time [s]') or '').strip()
            if not raw:
                continue
            t = float(raw)
            if last_time is not None and t < last_time:
                raise ValueError('CSV time is not monotone')
            if first_time is None:
                first_time = t
            last_time = t
            for name in columns:
                new = level(row.get(name) or '')
                if new is not None and new != state[name]:
                    edges[name].append((t, new))
                    state[name] = new
    if first_time is None:
        raise ValueError('CSV has no timed digital samples')
    return edges, first_time, last_time


def read_sigrok_edges(path, columns):
    """Extract transitions from a digital sigrok archive without expanding its samples."""
    import numpy as np

    config = configparser.ConfigParser()
    with zipfile.ZipFile(path) as archive:
        config.read_string(archive.read('metadata').decode())
        device = config['device 1']
        if int(device['unitsize']) != 1:
            raise ValueError('Only one-byte digital sigrok samples are supported')
        rate_text = device['samplerate'].split()
        scale = {'Hz': 1, 'kHz': 1000, 'MHz': 1000000}
        rate = float(rate_text[0]) * scale[rate_text[1]]
        probes = {device[key]: int(key[5:]) - 1 for key in device if key.startswith('probe')}
        bits = {}
        for name in columns:
            if name in probes:
                bits[name] = probes[name]
            elif name.startswith('Channel ') and name[8:].isdigit():
                bits[name] = int(name[8:])
            else:
                raise ValueError(f'Unknown sigrok channel {name!r}; probes: {probes}')
        chunks = sorted((name for name in archive.namelist()
                         if name.startswith('logic-1-')),
                        key=lambda name: int(name.rsplit('-', 1)[1]))
        if not chunks:
            raise ValueError('No digital samples in sigrok archive')
        edges = {name: [] for name in columns}
        offset = 0
        prior = None
        for chunk in chunks:
            data = np.frombuffer(archive.read(chunk), dtype=np.uint8)
            if not len(data):
                continue
            if prior is None:
                for name, bit in bits.items():
                    edges[name].append((0.0, int((data[0] >> bit) & 1)))
            for name, bit in bits.items():
                levels = (data >> bit) & 1
                if prior is not None and levels[0] != ((prior >> bit) & 1):
                    edges[name].append((offset / rate, int(levels[0])))
                changes = np.flatnonzero(levels[1:] != levels[:-1]) + 1
                edges[name].extend(((offset + int(i)) / rate, int(levels[i]))
                                   for i in changes)
            offset += len(data)
            prior = int(data[-1])
    return edges, 0.0, offset / rate


def read_edges(path, columns):
    if path.suffix.lower() == '.sr':
        return read_sigrok_edges(path, columns)
    return read_csv_edges(path, columns)


def high_spans(edges, capture_end):
    start = None
    spans = []
    for t, value in edges:
        if value:
            if start is None:
                start = t
        elif start is not None:
            spans.append((start, t))
            start = None
    if start is not None:
        spans.append((start, capture_end))
    return spans


def overlap_ms(spans, start, end):
    return 1000 * sum(max(0.0, min(end, b) - max(start, a))
                      for a, b in spans)


def merged_spans(spans, gap_s):
    merged = []
    for start, end in spans:
        if merged and start - merged[-1][1] < gap_s:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def analyze(path, isr, proc, hs, flight_bytes=None):
    edges, capture_start, capture_end = read_edges(path, (isr, proc, hs))
    handshake_spans = high_spans(edges[hs], capture_end)
    process_spans = high_spans(edges[proc], capture_end)
    isr_spans = high_spans(edges[isr], capture_end)
    rows = []
    for index, (start, end) in enumerate(handshake_spans, 1):
        complete = any(t == end and value == 0 for t, value in edges[hs])
        if start == capture_start and edges[hs][0][1] == 1:
            complete = False  # The beginning of this connect may be missing.
        # PC8 marks UART receive IRQs. A gap inside a TLS record can exceed
        # 5 ms, so silence alone cannot delimit the flight. The PF13 window
        # and the firmware IRQ count provide the usable bounds here.
        flight = [(s, e) for s, e in isr_spans if start <= s and e <= end]
        clipped_proc = [(max(start, s), min(end, e)) for s, e in process_spans
                        if s < end and e > start]
        isr_during_proc = 0
        isr_proc_overlap_ms = 0.0
        proc_index = 0
        for isr_start, isr_end in flight:
            while (proc_index < len(clipped_proc) and
                   clipped_proc[proc_index][1] <= isr_start):
                proc_index += 1
            if (proc_index < len(clipped_proc) and
                    clipped_proc[proc_index][0] < isr_end):
                isr_during_proc += 1
                for proc_start, proc_end in clipped_proc[proc_index:]:
                    if proc_start >= isr_end:
                        break
                    isr_proc_overlap_ms += max(0.0, min(isr_end, proc_end) -
                                               max(isr_start, proc_start)) * 1000
        bursts = merged_spans(clipped_proc, 1e-3)
        first = flight[0][0] if flight else None
        last = flight[-1][1] if flight else None
        arrival = (last - first) * 1000 if flight else None
        busy = sum(e - s for s, e in flight) * 1000
        proc_before = overlap_ms(clipped_proc, start, last) if flight else None
        proc_after = overlap_ms(clipped_proc, last, end) if flight else None
        after_bursts = [e for s, e in bursts if last is not None and e > last]
        rows.append(dict(
            handshake=index, connect_begin_s=start, connect_end_s=end,
            window_ms=1000 * (end - start), flight_isr_pulses=len(flight),
            expected_flight_bytes=flight_bytes if flight_bytes is not None else '',
            first_flight_isr_s=first if first is not None else '',
            last_flight_isr_fall_s=last if last is not None else '',
            arrival_ms=arrival if arrival is not None else '', isr_busy_ms=busy,
            isr_duty=busy / arrival if arrival else '',
            isr_us_per_pulse=busy * 1000 / len(flight) if flight else '',
            isr_during_proc_pulses=isr_during_proc,
            isr_proc_overlap_ms=isr_proc_overlap_ms,
            proc_total_ms=overlap_ms(clipped_proc, start, end),
            proc_before_last_ms=proc_before if proc_before is not None else '',
            proc_after_last_ms=proc_after if proc_after is not None else '',
            last_proc_end_after_last_isr_ms=1000 * (max(after_bursts) - last)
            if after_bursts else '',
            tail_after_last_isr_ms=1000 * (end - last) if flight else '',
            proc_bursts=len(bursts),
            status=('capture_start' if start == capture_start and flight else
                    'complete' if complete and flight else 'incomplete')))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--isr', default='Channel 0')
    parser.add_argument('--proc', default='Channel 1')
    parser.add_argument('--hs', default='Channel 2')
    parser.add_argument('--flight-bytes', type=int,
                        help='expected wire bytes for reference; does not select pulses')
    parser.add_argument('--csv', type=Path, help='output CSV; default: <capture>-tail.csv')
    args = parser.parse_args()
    if args.flight_bytes is not None and args.flight_bytes <= 0:
        parser.error('Expected flight bytes must be positive')
    rows = analyze(args.capture, args.isr, args.proc, args.hs,
                   args.flight_bytes)
    out = args.csv or args.capture.with_name(args.capture.stem + '-tail.csv')
    with out.open('w', newline='') as output:
        writer = csv.DictWriter(output, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    valid = [r['tail_after_last_isr_ms'] for r in rows if r['status'] == 'complete']
    print(f'handshakes={len(rows)} complete={len(valid)} output={out}')
    if valid:
        print(f'median exposed tail={statistics.median(valid):.3f} ms')


if __name__ == '__main__':
    main()
