"""Compare captured TCP payload with the bridge's recorded TLS byte streams."""
import json
from pathlib import Path
import shutil
import subprocess


def audit_pcap(pcap, evidence_dir, attempt_id):
    pcap = Path(pcap)
    evidence_dir = Path(evidence_dir)
    tshark = shutil.which('tshark')
    if not tshark:
        return {'status': 'unavailable', 'reason': 'tshark is not installed'}
    try:
        events = [json.loads(line) for line in
                  (evidence_dir / 'events.jsonl').read_text().splitlines()]
        connections = [event for event in events
                       if event.get('event') == 'tcp_connected' and
                       event.get('attempt_id') == attempt_id]
        if len(connections) != 1:
            return {'status': 'unavailable', 'reason': 'Expected exactly one bridge TCP connection'}
        local_port = connections[0]['local'][1]
        server_port = connections[0]['remote'][1]
        expected = {
            'client_to_server': (evidence_dir / 'tcp_tx.bin').read_bytes(),
            'server_to_client': (evidence_dir / 'tcp_rx.bin').read_bytes(),
        }
    except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        return {'status': 'unavailable', 'reason': 'Bridge evidence unavailable: ' + str(exc)}
    command = [tshark, '-r', str(pcap), '-o', 'tcp.relative_sequence_numbers:TRUE',
               '-Y', 'tcp.len > 0', '-T', 'fields', '-E', 'separator=|',
               '-e', 'tcp.stream', '-e', 'tcp.srcport', '-e', 'tcp.dstport',
               '-e', 'tcp.seq', '-e', 'tcp.payload']
    try:
        extracted = subprocess.run(command, capture_output=True, text=True,
                                   errors='replace', timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {'status': 'unavailable', 'reason': 'PCAP extraction failed: ' + str(exc)}
    if extracted.returncode:
        return {'status': 'unavailable', 'reason': 'tshark exited with status ' +
                str(extracted.returncode)}
    segments = {'client_to_server': [], 'server_to_client': []}
    streams = set()
    try:
        for line in extracted.stdout.splitlines():
            fields = line.split('|')
            if len(fields) != 5:
                raise ValueError('Unexpected tshark field count')
            stream, source, destination, sequence, payload = fields
            source, destination = int(source), int(destination)
            if source == local_port and destination == server_port:
                direction = 'client_to_server'
            elif source == server_port and destination == local_port:
                direction = 'server_to_client'
            else:
                continue
            streams.add(stream)
            segments[direction].append((int(sequence), bytes.fromhex(payload.replace(':', ''))))
    except ValueError as exc:
        return {'status': 'unavailable', 'reason': 'Malformed tshark extraction: ' + str(exc)}
    if len(streams) != 1:
        return {'status': 'unavailable', 'reason': 'No unique TCP stream for the bridge connection'}
    directions = {}
    for direction, reference in expected.items():
        seen = bytearray(len(reference))
        extra = conflict = 0
        for sequence, payload in segments[direction]:
            for offset, value in enumerate(payload, sequence - 1):
                if offset < 0 or offset >= len(reference):
                    extra += 1
                elif seen[offset]:
                    if reference[offset] != value:
                        conflict += 1
                else:
                    seen[offset] = 1
                    if reference[offset] != value:
                        conflict += 1
        missing = len(reference) - sum(seen)
        directions[direction] = {'bridge_bytes': len(reference),
                                 'missing_pcap_bytes': missing,
                                 'extra_pcap_bytes': extra,
                                 'conflicting_bytes': conflict}
    complete = all(all(values[field] == 0 for field in
                       ('missing_pcap_bytes', 'extra_pcap_bytes', 'conflicting_bytes'))
                   for values in directions.values())
    return {'status': 'matched' if complete else 'mismatch',
            'tcp_stream': next(iter(streams)), 'local_port': local_port,
            'directions': directions}
