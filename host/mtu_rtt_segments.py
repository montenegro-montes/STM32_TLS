"""Export one row per observed server TCP data segment on the shaped link."""
import argparse
import csv
from decimal import Decimal
import json
from pathlib import Path
import re

from tls_pcap_analyzer import extract, keylog_randoms, unique_tcp_bytes

FIELDS = ('attempt_id','phase','mtu_bytes','configured_rtt_ms','tcp_stream',
          'frame','epoch_ns','relative_to_first_server_ns','tcp_seq','tcp_payload_bytes',
          'ip_bytes','overlap_bytes','retransmission_or_overlap',
          'ack_frame','ack_epoch_ns','ack_rtt_sample_ns')


def matching_streams(rows, randoms):
    """Keep keylog association strict while accepting tshark's colon-formatted hex."""
    found = set()
    for row in rows:
        if '1' not in row['tls.handshake.type'].split(','):
            continue
        for value in row['tls.handshake.random'].split(','):
            normalized = re.sub(r'[^0-9a-f]', '', value.lower())
            if normalized in randoms:
                found.add(row['tcp.stream'])
    return found


def handshake_duration_ns(rows, randoms):
    streams = matching_streams(rows, randoms)
    if len(streams) != 1:
        raise ValueError('Expected exactly one matching ClientHello stream')
    stream = streams.pop()
    selected = [row for row in rows if row['tcp.stream'] == stream]
    hello = [row for row in selected if row['tcp.srcport'] != '4443'
             and '1' in row['tls.handshake.type'].split(',')]
    finished = [row for row in selected if row['tcp.srcport'] != '4443'
                and '20' in row['tls.handshake.type'].split(',')]
    if len(hello) != 1 or len(finished) != 1:
        raise ValueError('ClientHello/Finished boundaries are incomplete or ambiguous')
    start = int(Decimal(hello[0]['frame.time_epoch']) * 1_000_000_000)
    end = int(Decimal(finished[0]['frame.time_epoch']) * 1_000_000_000)
    if end <= start:
        raise ValueError('Client Finished precedes ClientHello')
    return end - start


def overlap(start, end, intervals):
    old = unique_tcp_bytes([(left, right-left) for left, right in intervals])
    new = unique_tcp_bytes([(left, right-left) for left, right in intervals] +
                           [(start, end-start)])
    return end-start-(new-old)


def segment_rows(rows, randoms, *, attempt_id, phase, mtu, rtt_ms):
    streams = matching_streams(rows, randoms)
    if len(streams) != 1:
        raise ValueError('Expected exactly one ClientHello/keylog TCP stream on server link')
    stream = streams.pop()
    selected = [row for row in rows if row['tcp.stream'] == stream]
    finished = [row for row in selected if row['tcp.srcport'] != '4443'
                and '20' in row['tls.handshake.type'].split(',')]
    if len(finished) != 1:
        raise ValueError('Expected exactly one decoded client Finished on server link')
    end_frame = int(finished[0]['frame.number'])
    segments = []
    intervals = []
    origin = None
    for row in selected:
        if int(row['frame.number']) > end_frame or row['tcp.srcport'] != '4443':
            continue
        size = int(row['tcp.len'])
        if not size:
            continue
        ip_size = int(row['ip.len'])
        if ip_size > mtu:
            raise ValueError(f'Captured server IP packet {ip_size} B exceeds applied MTU {mtu} B; check offload/capture point')
        seq = int(row['tcp.seq'])
        epoch = int(Decimal(row['frame.time_epoch']) * 1_000_000_000)
        if origin is None:
            origin = epoch
        repeated = overlap(seq, seq + size, intervals)
        intervals.append((seq, seq + size))
        segments.append(dict(attempt_id=attempt_id, phase=phase, mtu_bytes=mtu,
            configured_rtt_ms=rtt_ms, tcp_stream=stream, frame=int(row['frame.number']),
            epoch_ns=epoch, relative_to_first_server_ns=epoch-origin,
            tcp_seq=seq, tcp_payload_bytes=size, ip_bytes=ip_size,
            overlap_bytes=repeated, retransmission_or_overlap=bool(repeated),
            ack_frame=None, ack_epoch_ns=None, ack_rtt_sample_ns=None))
    if not segments:
        raise ValueError('No server data segments before client Finished')
    # One sample per advancing cumulative ACK: pair it with the most recently
    # captured original server segment newly covered by that ACK. Earlier
    # segments in the same ACK batch remain separate rows and counts.
    highest_ack = 0
    for row in selected:
        frame = int(row['frame.number'])
        if frame > end_frame or row['tcp.srcport'] == '4443' or not row.get('tcp.ack'):
            continue
        ack = int(row['tcp.ack'])
        if ack <= highest_ack:
            continue
        candidates = [item for item in segments
                      if not item['retransmission_or_overlap'] and item['frame'] < frame
                      and highest_ack < item['tcp_seq'] + item['tcp_payload_bytes'] <= ack]
        if candidates:
            item = max(candidates, key=lambda candidate: candidate['frame'])
            ack_epoch = int(Decimal(row['frame.time_epoch']) * 1_000_000_000)
            elapsed = ack_epoch - item['epoch_ns']
            if elapsed >= 0:
                item.update(ack_frame=frame, ack_epoch_ns=ack_epoch,
                            ack_rtt_sample_ns=elapsed)
        highest_ack = ack
    return segments


def analyze(pcap, keylog, *, attempt_id, phase, mtu, rtt_ms):
    rows = extract(pcap, keylog, decode_as_tls=True)
    randoms, _ = keylog_randoms(keylog)
    return (segment_rows(rows, randoms, attempt_id=attempt_id, phase=phase,
                         mtu=mtu, rtt_ms=rtt_ms), handshake_duration_ns(rows, randoms))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pcap', type=Path)
    parser.add_argument('keylog', type=Path)
    parser.add_argument('--attempt-id', required=True)
    parser.add_argument('--phase', choices=('warmup','measured'), required=True)
    parser.add_argument('--mtu', type=int, choices=(1280,1500), required=True)
    parser.add_argument('--rtt-ms', type=int, choices=(0,50,100,150,200,250,300), required=True)
    parser.add_argument('--csv', type=Path, required=True)
    args = parser.parse_args(argv)
    rows, duration = analyze(args.pcap, args.keylog, attempt_id=args.attempt_id,
                   phase=args.phase, mtu=args.mtu, rtt_ms=args.rtt_ms)
    if args.csv.exists():
        raise FileExistsError(args.csv)
    args.csv.parent.mkdir(parents=True, exist_ok=True)
    with args.csv.open('x', newline='') as output:
        writer = csv.DictWriter(output, FIELDS)
        writer.writeheader(); writer.writerows(rows)
    print(json.dumps(dict(segments=len(rows), handshake_duration_ns=duration,
        retransmissions_or_overlaps=sum(row['retransmission_or_overlap'] for row in rows),
        csv=str(args.csv))))


if __name__ == '__main__':
    main()
