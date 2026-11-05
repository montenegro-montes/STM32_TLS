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


def audit_pcap_reconnect(pcap, evidence_dir, attempt_id):
    """Audit both fresh TCP streams against their own bridge session bytes."""
    pcap, evidence_dir = Path(pcap), Path(evidence_dir)
    tshark = shutil.which('tshark')
    if not tshark:
        return {'status': 'unavailable', 'reason': 'tshark is not installed'}
    try:
        events = [json.loads(line) for line in
                  (evidence_dir / 'events.jsonl').read_text().splitlines()]
        connections = [event for event in events
                       if event.get('event') == 'tcp_connected' and
                       event.get('attempt_id') == attempt_id]
        if (len(connections) != 2 or len({e['local'][1] for e in connections}) != 2 or
                len({e.get('session_id') for e in connections}) != 2):
            return {'status': 'unavailable',
                    'reason': 'Expected exactly two distinct bridge TCP sessions'}
        first_session = connections[0]['session_id']
        intents = [e for e in events if e.get('event') == 'frame_rx' and
                   e.get('kind') == 21 and e.get('session_id') == first_session]
        acks = [e for e in events if e.get('event') == 'frame_tx' and
                e.get('kind') == 22 and e.get('session_id') == first_session and
                e.get('complete') is True]
        abort_acknowledged = (len(intents) == len(acks) == 1 and
            intents[0].get('sequence', 0) < acks[0].get('sequence', 0) <
            connections[1].get('sequence', 0) and
            intents[0].get('payload_hex', '') in (
                acks[0].get('payload_hex', '') + '01',
                acks[0].get('payload_hex', '') + '02') and
            acks[0].get('payload_hex', '')[16:32] == first_session)
        raw = {name: (evidence_dir / (name + '.bin')).read_bytes()
               for name in ('tcp_tx', 'tcp_rx')}
        expected = {}
        for connection in connections:
            session = connection['session_id']
            expected[session] = {}
            for stream in ('tcp_tx', 'tcp_rx'):
                chunks = [raw[stream][e['offset']:e['offset']+e['length']]
                          for e in events if e.get('event') == 'bytes' and
                          e.get('attempt_id') == attempt_id and
                          e.get('session_id') == session and e.get('stream') == stream]
                expected[session][stream] = b''.join(chunks)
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
    audits = []
    try:
        rows = [line.split('|') for line in extracted.stdout.splitlines()]
        if any(len(row) != 5 for row in rows):
            raise ValueError('Unexpected tshark field count')
        for connection in connections:
            local, server = connection['local'][1], connection['remote'][1]
            session = connection['session_id']
            streams = set()
            segments = {'client_to_server': [], 'server_to_client': []}
            for stream, source, destination, sequence, payload in rows:
                source, destination = int(source), int(destination)
                if (source, destination) == (local, server):
                    direction = 'client_to_server'
                elif (source, destination) == (server, local):
                    direction = 'server_to_client'
                else:
                    continue
                streams.add(stream)
                segments[direction].append((int(sequence), bytes.fromhex(payload.replace(':', ''))))
            if len(streams) != 1:
                raise ValueError('Expected one PCAP stream per bridge TCP session')
            directions = {}
            for direction, source in (('client_to_server', 'tcp_tx'),
                                      ('server_to_client', 'tcp_rx')):
                reference = expected[session][source]
                seen = bytearray(len(reference))
                extra_positions = {}
                conflict = 0
                for sequence, payload in segments[direction]:
                    for offset, value in enumerate(payload, sequence-1):
                        if offset < 0 or offset >= len(reference):
                            if offset in extra_positions and extra_positions[offset] != value:
                                conflict += 1
                            extra_positions[offset] = value
                        elif seen[offset]:
                            if reference[offset] != value:
                                conflict += 1
                        else:
                            seen[offset] = 1
                            if reference[offset] != value:
                                conflict += 1
                extra = len(extra_positions)
                aborted_tail = (len(audits) == 0 and direction == 'server_to_client' and
                    abort_acknowledged and extra > 0 and
                    min(extra_positions) == len(reference) and
                    max(extra_positions) == len(reference) + extra - 1 and
                    conflict == 0)
                directions[direction] = dict(bridge_bytes=len(reference),
                    missing_pcap_bytes=len(reference)-sum(seen),
                    extra_pcap_bytes=extra, conflicting_bytes=conflict,
                    aborted_unforwarded_bytes=extra if aborted_tail else 0)
            audits.append(dict(session_id=session, tcp_stream=next(iter(streams)),
                               local_port=local, directions=directions))
        if len({item['tcp_stream'] for item in audits}) != 2:
            raise ValueError('Both bridge sessions mapped to one PCAP stream')
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        return {'status': 'unavailable', 'reason': 'PCAP session audit failed: ' + str(exc)}
    complete = all(value['missing_pcap_bytes'] == 0 and
                   value['conflicting_bytes'] == 0 and
                   value['extra_pcap_bytes'] == value['aborted_unforwarded_bytes']
                   for audit in audits for value in audit['directions'].values())
    tail = audits[0]['directions']['server_to_client']['aborted_unforwarded_bytes']
    return {'status': ('matched_with_aborted_tail' if tail else 'matched')
            if complete else 'mismatch',
            'tcp_streams': [item['tcp_stream'] for item in audits],
            'aborted_unforwarded_server_bytes': tail,
            'connections': audits}
