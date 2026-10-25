"""Analyze saved TLS/PCAP evidence, STM32 reports and available acquisition energy."""
import argparse
import base64
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import uuid
from acquisition_analysis import analyze_acquisition, print_acquisition

ROOT = Path(__file__).resolve().parents[1]
FIELDS = ('frame.number', 'frame.time_epoch', 'frame.len', 'ip.len',
          'tcp.stream', 'tcp.srcport', 'tcp.dstport', 'tcp.seq', 'tcp.len',
          'tcp.flags.syn', 'tcp.flags.ack',
          'tls.handshake.type', 'tls.handshake.length', 'tls.handshake.random',
          'tls.handshake.extensions_key_share_group',
          'tls.handshake.extensions_server_name', 'tls.handshake.ciphersuite',
          'tls.handshake.certificate', 'tls.handshake.sig_hash_alg',
          'tls.alert_message.desc', 'data.data')
CASES = {'valid': 0, 'wrong-ca': 1, 'wrong-name': 2, 'expired': 3, 'future': 4}
GROUPS = {'P-256': 23, 'SecP256r1MLKEM768': 4587, 'X25519MLKEM768': 4588}
HANDSHAKE_NAMES = {'1': 'ClientHello', '2': 'ServerHello', '8': 'EncryptedExtensions',
                   '11': 'Certificate', '15': 'CertificateVerify', '20': 'Finished'}


def keylog_randoms(path):
    randoms, labels = set(), set()
    for line in Path(path).read_text().splitlines():
        if not line or line.startswith('#'):
            continue
        parts = line.split()
        if len(parts) != 3 or not re.fullmatch('[0-9a-fA-F]{64}', parts[1]) or not re.fullmatch('[0-9a-fA-F]+', parts[2]):
            raise ValueError('Malformed TLS key log line')
        randoms.add(parts[1].lower())
        labels.add(parts[0])
    if not randoms:
        raise ValueError('TLS key log has no traffic secrets')
    return randoms, labels


def extract(pcap, keylog):
    tshark = shutil.which('tshark')
    if not tshark:
        raise ValueError('tshark is required')
    cmd = [tshark, '-r', str(pcap), '-o', 'tls.keylog_file:' + str(keylog),
           '-o', 'tcp.relative_sequence_numbers:TRUE', '-Y', 'tcp',
           '-T', 'fields', '-E', 'separator=|', '-E', 'occurrence=a', '-E', 'aggregator=,']
    for field in FIELDS:
        cmd += ['-e', field]
    run = subprocess.run(cmd, capture_output=True, text=True, errors='replace', timeout=60)
    if run.returncode:
        raise ValueError('tshark extraction failed: ' + run.stderr.strip()[:300])
    rows = []
    for line in run.stdout.splitlines():
        values = line.split('|')
        if len(values) != len(FIELDS):
            raise ValueError('Malformed tshark field row')
        rows.append(dict(zip(FIELDS, values)))
    return rows


def unique_tcp_bytes(segments):
    """Count sequence-space bytes once despite retransmission or overlap."""
    merged = []
    for start, length in sorted(segments):
        end = start + length
        if not merged or start > merged[-1][1]:
            merged.append([start, end])
        else:
            merged[-1][1] = max(end, merged[-1][1])
    return sum(end - start for start, end in merged)


def packet_statistics(selected):
    stats = {}
    for direction in ('client', 'server'):
        packets = [row for row in selected if row['direction'] == direction]
        segments = []
        frame_bytes = ip_bytes = payload_bytes = data_packets = 0
        for row in packets:
            try:
                frame_size = int(row['frame.len'])
                ip_size = int(row['ip.len'])
                payload_size = int(row['tcp.len'])
                sequence = int(row['tcp.seq'])
            except (ValueError, KeyError) as exc:
                raise ValueError('Incomplete TCP packet length/sequence fields') from exc
            if min(frame_size, ip_size, payload_size, sequence) < 0:
                raise ValueError('Negative TCP packet field')
            frame_bytes += frame_size
            ip_bytes += ip_size
            payload_bytes += payload_size
            if payload_size:
                data_packets += 1
                segments.append((sequence, payload_size))
        unique = unique_tcp_bytes(segments)
        stats[direction] = {'packets': len(packets), 'data_packets': data_packets,
                            'captured_frame_bytes': frame_bytes, 'ip_bytes': ip_bytes,
                            'tcp_payload_bytes_captured': payload_bytes,
                            'tcp_payload_bytes_unique': unique,
                            'tcp_retransmitted_or_overlapping_bytes': payload_bytes - unique}
    stats['total'] = {field: stats['client'][field] + stats['server'][field]
                      for field in stats['client']}
    return stats


def handshake_timing(selected):
    """PCAP packet timestamps, not execution times inside the MCU or server."""
    def milestone(direction, handshake_type=None, alert=None, application=False,
                  syn=None, ack=None):
        for row in selected:
            if row['direction'] != direction:
                continue
            if handshake_type and handshake_type not in row['tls.handshake.type'].split(','):
                continue
            if alert is not None and str(alert) not in row['tls.alert_message.desc'].split(','):
                continue
            if application and not row['data.data']:
                continue
            if (syn is not None and row['tcp.flags.syn'].lower() not in
                    (('1', 'true') if syn else ('0', 'false'))):
                continue
            if (ack is not None and row['tcp.flags.ack'].lower() not in
                    (('1', 'true') if ack else ('0', 'false'))):
                continue
            try:
                return {'frame': int(row['frame.number']),
                        'epoch_ns': int(Decimal(row['frame.time_epoch']) * Decimal(1_000_000_000))}
            except (KeyError, ValueError, InvalidOperation) as exc:
                raise ValueError('Invalid packet timestamp') from exc
        return None
    points = {
        'tcp_syn': milestone('client', syn=1, ack=0),
        'tcp_syn_ack': milestone('server', syn=1, ack=1),
        'tcp_final_ack': milestone('client', syn=0, ack=1),
        'client_hello': milestone('client', '1'),
        'server_hello': milestone('server', '2'),
        'encrypted_extensions': milestone('server', '8'),
        'server_certificate': milestone('server', '11'),
        'server_certificate_verify': milestone('server', '15'),
        'server_finished': milestone('server', '20'),
        'client_finished': milestone('client', '20'),
        'client_application': milestone('client', application=True),
        'server_application': milestone('server', application=True),
        'client_close_notify': milestone('client', alert=0),
        'server_close_notify': milestone('server', alert=0),
    }
    pairs = {
        'tcp_syn_to_syn_ack': ('tcp_syn', 'tcp_syn_ack'),
        'tcp_syn_ack_to_final_ack': ('tcp_syn_ack', 'tcp_final_ack'),
        'tcp_setup': ('tcp_syn', 'tcp_final_ack'),
        'tcp_setup_to_client_hello': ('tcp_final_ack', 'client_hello'),
        'tcp_syn_to_client_finished': ('tcp_syn', 'client_finished'),
        'client_hello_to_server_hello': ('client_hello', 'server_hello'),
        'server_hello_to_encrypted_extensions': ('server_hello', 'encrypted_extensions'),
        'encrypted_extensions_to_certificate': ('encrypted_extensions', 'server_certificate'),
        'server_hello_to_certificate': ('server_hello', 'server_certificate'),
        'certificate_to_certificate_verify': ('server_certificate', 'server_certificate_verify'),
        'certificate_verify_to_server_finished': ('server_certificate_verify', 'server_finished'),
        'server_finished_to_client_finished': ('server_finished', 'client_finished'),
        'server_flight': ('server_hello', 'server_finished'),
        'total_handshake': ('client_hello', 'client_finished'),
        'client_finished_to_application': ('client_finished', 'client_application'),
        'application_request_to_response': ('client_application', 'server_application'),
    }
    durations = {}
    coalesced = []
    for name, (start, end) in pairs.items():
        first, last = points[start], points[end]
        duration = last['epoch_ns'] - first['epoch_ns'] if first and last else None
        durations[name] = duration if duration is not None and duration >= 0 else None
        if first and last and first['frame'] == last['frame']:
            coalesced.append(name)
    return {'milestones': points, 'intervals_ns': durations,
            'same_packet_intervals': coalesced,
            'boundary': 'host loopback PCAP packet timestamps; same-packet stages have no separable wire duration'}


def handshake_sizes(selected):
    """Use dissector message lengths only when type/length multiplicity agrees."""
    messages = []
    for row in selected:
        types = [value for value in row['tls.handshake.type'].split(',') if value]
        lengths = [value for value in row['tls.handshake.length'].split(',') if value]
        if len(types) != len(lengths):
            for kind in types:
                messages.append({'direction': row['direction'], 'frame': int(row['frame.number']),
                                 'type': HANDSHAKE_NAMES.get(kind, kind),
                                 'body_bytes': None, 'message_bytes': None})
            continue
        for kind, raw_length in zip(types, lengths):
            try:
                length = int(raw_length)
            except ValueError as exc:
                raise ValueError('Invalid TLS handshake message length') from exc
            if length < 0:
                raise ValueError('Negative TLS handshake message length')
            messages.append({'direction': row['direction'], 'frame': int(row['frame.number']),
                             'type': HANDSHAKE_NAMES.get(kind, kind),
                             'body_bytes': length, 'message_bytes': length + 4})
    return messages


def target_trace_intervals(record):
    """Derive inclusive target intervals from one matching UART report."""
    if not record or not record.get('client_verdict'):
        return None
    report = record['client_verdict']
    points = {item['event']: item for item in report.get('points', [])}
    pairs = {
        'ca_load': ('ca_load_begin', 'ca_load_end'),
        'authority_load': ('authority_begin', 'authority_end'),
        'landmark_import': ('landmark_import_begin', 'landmark_import_end'),
        'tls_connect_inclusive': ('connect_begin', 'connect_end'),
        'certificate_processing_inclusive': ('cert_begin', 'cert_end'),
        'mtc_parse_policy_inclusive': ('mtc_parse_begin', 'mtc_parse_end'),
        'merkle_proof': ('merkle_begin', 'merkle_end'),
        'cosignatures': ('cosign_begin', 'cosign_end'),
        'landmark_proof': ('landmark_proof_begin', 'landmark_proof_end'),
        'peer_public_key_import': ('peer_key_begin', 'peer_key_end'),
        'post_connect_checks': ('connect_end', 'checks_end'),
        'application_inclusive': ('checks_end', 'application_end'),
        'cleanup_inclusive': ('application_end', 'run_end'),
    }
    intervals = {}
    from phase_energy import PHASES
    for name in ('negotiated_parameters_and_authentication_checks','application_send_1000',
                 'application_receive_1000','tls_close_inclusive','local_release_inclusive',
                 'handshake_return_to_uart_tx_complete'):
        pairs[name] = PHASES[name]
    hz = report.get('core_clock_hz')
    cycles_available = (report.get('cycle_counter_enabled') is True and
                        report.get('overflow') is False and isinstance(hz, int) and hz > 0)
    for name, (begin, end) in pairs.items():
        first, last = points.get(begin), points.get(end)
        if not first or not last:
            continue
        tick_ms = (last['target_tick_ms'] - first['target_tick_ms']) & 0xffffffff
        cycle_ns = None
        if cycles_available:
            cycle_delta = (last['target_cycle32'] - first['target_cycle32']) & 0xffffffff
            candidate = cycle_delta * 1_000_000_000 // hz
            if abs(candidate - tick_ms * 1_000_000) <= 2_000_000:
                cycle_ns = candidate
        intervals[name] = {'target_tick_ms': tick_ms,
                           'target_cycle_elapsed_ns': cycle_ns}
    return {'trace_complete': record.get('target_trace_complete') is True,
            'intervals': intervals,
            'detailed_metrics': record.get('client_metrics'),
            'boundary': 'STM32 UART self-reported inclusive phase markers; nested intervals must not be added'}


def certificate_metadata(der):
    """Read public X.509 fields; an MTC credential may not be X.509 DER."""
    openssl = shutil.which('openssl')
    if not der or not openssl:
        return {'format': 'unavailable', 'reason': 'No certificate bytes or OpenSSL CLI'}
    command = [openssl, 'x509', '-inform', 'DER', '-noout', '-text',
               '-subject', '-issuer', '-serial', '-dates', '-nameopt', 'RFC2253']
    try:
        run = subprocess.run(command, input=der, capture_output=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {'format': 'unavailable', 'reason': str(exc)}
    if run.returncode:
        return {'format': 'non-X.509 or undecodable',
                'reason': 'OpenSSL could not parse the certificate entry as X.509 DER'}
    text = run.stdout.decode('utf-8', errors='replace')
    def match(pattern):
        found = re.search(pattern, text, re.MULTILINE | re.IGNORECASE)
        return found.group(1).strip() if found else None
    san_block = match(r'^\s*X509v3 Subject Alternative Name:\s*(?:critical)?\s*\n\s*([^\n]+)')
    dns_names = re.findall(r'DNS:([^,\s]+)', san_block or '')
    return {'format': 'X.509 DER',
            'subject': match(r'^subject\s*=\s*(.+)$'),
            'issuer_claim': match(r'^issuer\s*=\s*(.+)$'),
            'serial_hex': match(r'^serial\s*=\s*([0-9a-f:]+)$'),
            'not_before': match(r'^notBefore\s*=\s*(.+)$'),
            'not_after': match(r'^notAfter\s*=\s*(.+)$'),
            'certificate_signature_algorithm': match(r'^\s*Signature Algorithm:\s*(.+)$'),
            'public_key_algorithm': match(r'^\s*Public Key Algorithm:\s*(.+)$'),
            'public_key_bits': match(r'^\s*Public-Key:\s*\((\d+) bit\)'),
            'public_key_curve': match(r'^\s*ASN1 OID:\s*(.+)$'),
            'san_dns': dns_names}


def lab_ca_trust(der, manifest, intermediates=()):
    """Verify the leaf against the pinned laboratory CA, ignoring time/name."""
    openssl = shutil.which('openssl')
    ca = Path(manifest.get('_ca_path', ROOT / 'host/certs/ca.pem'))
    if not openssl or not ca.is_file() or not der:
        return {'status': 'unavailable', 'reason': 'OpenSSL, CA or leaf unavailable'}
    ca_der = subprocess.run([openssl, 'x509', '-in', str(ca), '-outform', 'DER'],
                            capture_output=True, timeout=20)
    if ca_der.returncode or hashlib.sha256(ca_der.stdout).hexdigest() != manifest['trusted_ca_sha256']:
        return {'status': 'pin_mismatch', 'reason': 'Local CA does not match fixture manifest pin'}
    pem = b'-----BEGIN CERTIFICATE-----\n' + base64.encodebytes(der) + b'-----END CERTIFICATE-----\n'
    with tempfile.TemporaryDirectory(prefix='stm32-cert-') as directory:
        leaf = Path(directory) / 'leaf.pem'
        leaf.write_bytes(pem)
        extra=[]
        if intermediates:
            chain=Path(directory)/'intermediates.pem'
            chain.write_bytes(b''.join(b'-----BEGIN CERTIFICATE-----\n'+base64.encodebytes(cert)+
                                       b'-----END CERTIFICATE-----\n' for cert in intermediates))
            extra=['-untrusted',str(chain)]
        checked = subprocess.run([openssl, 'verify', '-CAfile', str(ca),
                                  '-no-CApath', '-no_check_time', '-purpose', 'sslserver',*extra,str(leaf)],
                                 capture_output=True, timeout=20)
    return {'status': 'trusted_by_lab_ca' if checked.returncode == 0 else 'not_trusted_by_lab_ca',
            'boundary': 'OpenSSL chain/signature/path check with time and hostname omitted'}


def option(command, name):
    try:
        return command[command.index(name) + 1]
    except (ValueError, IndexError):
        return None


def mounted_fixtures(command):
    for index, token in enumerate(command[:-1]):
        if token == '-v' and command[index + 1].endswith(':/fixtures:ro'):
            return Path(command[index + 1].split(':/fixtures:ro')[0])
    return None


def resolve_record_path(pcap, explicit):
    if explicit:
        return Path(explicit)
    name = Path(pcap).stem
    matches = list((ROOT / 'artifacts/menu').glob('*/' + name + '-host.json'))
    matches += list((ROOT / 'artifacts/x509-network').glob('*/' + name + '-host.json'))
    matches += list((ROOT / 'artifacts/mtc-network').glob('*/' + name + '-host.json'))
    matches += list((ROOT / 'artifacts/measurement').glob('*/' + name + '-host.json'))
    if len(matches) > 1:
        raise ValueError('More than one host record matches this attempt; pass --record')
    return matches[0] if matches else None


def resolve_record(pcap, explicit):
    path = resolve_record_path(pcap, explicit)
    return json.loads(path.read_text()) if path else None


def parse_rows(rows, randoms):
    hellos = []
    for row in rows:
        types = row['tls.handshake.type'].split(',')
        if '1' in types:
            hellos.append(row)
    matched = [row for row in hellos if row['tls.handshake.random'].lower() in randoms]
    if len(matched) != 1:
        raise ValueError('ClientHello random does not identify exactly one TLS stream in the key log')
    stream = matched[0]['tcp.stream']
    if not stream:
        raise ValueError('Matched ClientHello has no TCP stream')
    selected = [row for row in rows if row['tcp.stream'] == stream]
    if sum('1' in row['tls.handshake.type'].split(',') for row in selected) != 1:
        raise ValueError('Ambiguous ClientHello in selected TCP stream')
    client_port = matched[0]['tcp.srcport']
    server_port = matched[0]['tcp.dstport']
    if not client_port or not server_port:
        raise ValueError('Selected TCP tuple is incomplete')
    for row in selected:
        pair = (row['tcp.srcport'], row['tcp.dstport'])
        if pair not in ((client_port, server_port), (server_port, client_port)):
            raise ValueError('Conflicting TCP tuple in selected stream')
        row['direction'] = 'client' if pair == (client_port, server_port) else 'server'
    return selected, matched[0], stream


def analyze_rows(rows, randoms, case, group, scenario, manifest, record):
    checks = []
    def check(name, ok, detail):
        checks.append({'name': name, 'status': 'PASS' if ok else 'FAIL', 'detail': detail})
    selected, hello, stream = parse_rows(rows, randoms)
    check('ClientHello SNI', hello['tls.handshake.extensions_server_name'] ==
          ('stm32-lab.local' if case == 'x509' else manifest['expected_dns']),
          hello['tls.handshake.extensions_server_name'])
    server = [r for r in selected if r['direction'] == 'server' and
              '2' in r['tls.handshake.type'].split(',')]
    check('One ServerHello', len(server) == 1, str(len(server)))
    if server:
        group_values = server[0]['tls.handshake.extensions_key_share_group'].split(',')
        check('Negotiated key share', str(GROUPS[group]) in group_values,
              server[0]['tls.handshake.extensions_key_share_group'])
        check('TLS 1.3 AEAD cipher', server[0]['tls.handshake.ciphersuite'] == '0x1301',
              server[0]['tls.handshake.ciphersuite'])
    server_types = [t for r in selected if r['direction'] == 'server'
                    for t in r['tls.handshake.type'].split(',') if t]
    client_types = [t for r in selected if r['direction'] == 'client'
                    for t in r['tls.handshake.type'].split(',') if t]
    check('Server certificate, CertificateVerify and Finished decrypted',
          all(t in server_types for t in ('11', '15', '20')),
          ','.join(server_types))
    certs = [c for r in selected if r['direction'] == 'server'
             for c in r['tls.handshake.certificate'].split(',') if c]
    expected_hash = (manifest['cases'][scenario]['certificate_sha256'] if case == 'x509'
                     else manifest['server_certificate_sha256_der'])
    hashes = []
    certificate_sizes = []
    try:
        der_certificates = [bytes.fromhex(c.replace(':', '')) for c in certs]
        hashes = [hashlib.sha256(der).hexdigest() for der in der_certificates]
        certificate_sizes = [len(der) for der in der_certificates]
    except ValueError:
        pass
    check('Pinned server certificate DER', expected_hash in hashes,
          'observed SHA-256: ' + ','.join(hashes) if hashes else 'certificate unavailable')
    if case=='x509' and manifest.get('x509_depth'):
        expected_wire=list(manifest['cases'][scenario].get('wire_certificate_sha256',[expected_hash]))
        omitted=manifest.get('_omit_intermediate')
        if omitted is not None:del expected_wire[omitted]
        check('Pinned X.509 wire chain order, count and root exclusion',hashes==expected_wire and
              manifest['trusted_ca_sha256'] not in hashes,'D='+str(manifest['x509_depth'])+'; sent='+str(len(hashes)))
    alerts = [{'direction': r['direction'], 'description': int(a, 0)}
              for r in selected for a in r['tls.alert_message.desc'].split(',') if a]
    fatal = [a for a in alerts if a['description'] != 0]
    if scenario == 'valid':
        check('No TLS error alert', not fatal, str(fatal))
    positive = scenario == 'valid'
    requested_signature = option((record or {}).get('command',[]), '--signature')
    if positive and requested_signature:
        from signature_profiles import profile
        expected_scheme = profile(requested_signature).tls_codepoint
        schemes = [value for row in selected if row['direction']=='server' and
                   '15' in row['tls.handshake.type'].split(',')
                   for value in row['tls.handshake.sig_hash_alg'].split(',') if value]
        try:
            matches = len(schemes)==1 and int(schemes[0],0)==expected_scheme
        except ValueError:
            matches = False
        check('Requested authentication signature scheme',matches,
              requested_signature+'; expected '+hex(expected_scheme)+'; observed '+str(schemes))
    finished = '20' in client_types
    check('Client Finished' if positive else 'Client rejects before Finished',
          finished if positive else not finished, str(finished))
    app = [(r['direction'], bytes.fromhex(r['data.data'].replace(':', '')))
           for r in selected if r['data.data']]
    if positive:
        from application_payload import REQUEST, RESPONSE
        legacy_request, legacy_response = ((b'STM32 TLS13 PING\n', b'MAC TLS13 PONG\n')
                                               if case == 'x509' and group == 'P-256'
                                               else (b'PING\n', b'GNIP\n'))
        # TLS records may split the payload; compare complete ordered streams.
        client_data = b''.join(data for direction, data in app if direction == 'client')
        server_data = b''.join(data for direction, data in app if direction == 'server')
        modern = client_data == REQUEST
        expected_request, expected_response = ((REQUEST, RESPONSE) if modern else
                                               (legacy_request, legacy_response))
        check('Application request/response',
              client_data == expected_request and server_data == expected_response,
              ('reverse-line-1000-v1' if modern else 'legacy') +
              '; observed client/server bytes: ' + str((len(client_data), len(server_data))))
        check('Orderly close_notify',
              {a['direction'] for a in alerts if a['description'] == 0} == {'client', 'server'},
              str(alerts))
    else:
        check('No application data after rejected certificate', not app,
              str(len(app)) + ' decrypted application records')
    if record:
        pcap_record = record.get('pcap', {})
        check('Host record belongs to this capture',
              record.get('attempt_id') == Path(pcap_record.get('path', '')).stem,
              str(record.get('attempt_id')))
        verdict = record.get('client_verdict')
        expected_mode = (2 if group == 'P-256' else 3) if case == 'x509' else (9 if case == 'mtc-standalone' else 13)
        check('Matching STM32 UART verdict', bool(verdict and verdict.get('passed') is True and
              verdict.get('result') == 0 and verdict.get('mode') == expected_mode and
              verdict.get('group') == {'P-256': 1, 'SecP256r1MLKEM768': 2, 'X25519MLKEM768': 3}[group] and
              verdict.get('scenario') == (CASES[scenario] if case == 'x509' and group == 'P-256' else 255)),
              'mode/group/scenario/result/passed: ' +
              (str(tuple(verdict.get(k) for k in ('mode', 'group', 'scenario', 'result', 'passed'))) if verdict else 'missing'))
        if case != 'x509':
            check('STM32 MTC credential and native TLS checks',
                  bool(verdict and verdict.get('check_mask') == 1023 and
                       verdict.get('mtc_serial') == manifest['server_serial'] and
                       verdict.get('mtc_signer_mask') == (3 if case == 'mtc-standalone' else 0)),
                  'self-reported check mask/serial/signers: ' +
                  (str(tuple(verdict.get(k) for k in ('check_mask', 'mtc_serial', 'mtc_signer_mask'))) if verdict else 'missing'))
        audit = pcap_record.get('byte_audit', {})
        check('Capture complete against bridge bytes',
              pcap_record.get('complete') is True and audit.get('status') == 'matched' and
              str(audit.get('tcp_stream')) == stream,
              'complete/audit/stream: ' +
              str((pcap_record.get('complete'), audit.get('status'), audit.get('tcp_stream'))))
    return {'tcp_stream': stream, 'checks': checks, 'alerts': alerts,
            'packets': packet_statistics(selected),
            'handshake_messages': handshake_sizes(selected),
            'certificate': {'count': len(certificate_sizes),
                            'leaf_der_bytes': certificate_sizes[0] if certificate_sizes else None,
                            'chain_der_bytes': sum(certificate_sizes) if certificate_sizes else None,
                            'tls_certificate_verify_signature_scheme':
                            [r['tls.handshake.sig_hash_alg'] for r in selected
                             if r['direction'] == 'server' and
                             '15' in r['tls.handshake.type'].split(',') and
                             r['tls.handshake.sig_hash_alg']]},
            'timing': handshake_timing(selected),
            'target_timing': target_trace_intervals(record),
            'record_linked': bool(record), 'client_verdict_source':
            'STM32 UART self-report' if record else 'unavailable',
            'scope': 'host loopback TCP after UART bridge; no physical UART or energy capture'}


def main(argv=None, *, return_result=False):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pcap', type=Path, nargs='?')
    parser.add_argument('keylog', type=Path, nargs='?')
    parser.add_argument('--campaign-dir', type=Path, help='analyze all campaign PCAPs below this folder')
    parser.add_argument('--csv', '--csv-base', dest='csv', type=Path,
                        help='base path for separate captures and statistics CSV files')
    parser.add_argument('--case', choices=('x509', 'mtc-standalone', 'mtc-landmark'))
    parser.add_argument('--group', choices=tuple(GROUPS))
    parser.add_argument('--scenario', choices=tuple(CASES))
    parser.add_argument('--record', type=Path)
    parser.add_argument('--fixtures', type=Path,
                        help='X.509 suite root containing verification_certs')
    parser.add_argument('--json', type=Path, help='save a secrets-free analysis report')
    parser.add_argument('--power-dir', type=Path,
                        help='relocated directory containing capture.json and matching power files')
    args = parser.parse_args(argv)
    if args.campaign_dir:
        if (args.pcap or args.keylog or args.json or args.record or
                args.power_dir or args.case or args.group or args.scenario):
            parser.error('--campaign-dir cannot be combined with PCAP, keylog, --json, --record, --power-dir, --case, --group or --scenario')
        descriptive_name = args.csv is None
        if args.csv is None:
            label = re.sub(r'[^A-Za-z0-9_-]+', '-', args.campaign_dir.name) or 'campaigns'
            stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
            args.csv = ROOT / 'artifacts' / 'analysis' / (label+'-'+stamp+'-'+uuid.uuid4().hex[:8]+'.csv')
        from campaign_analysis import analyze_campaign_folder
        return analyze_campaign_folder(args.campaign_dir, args.csv, main, args.fixtures,
                                       descriptive_name=descriptive_name)
    if not args.pcap or not args.keylog or args.csv:
        parser.error('provide PCAP KEYLOG, or --campaign-dir FOLDER [--csv BASE]')
    try:
        if not args.pcap.is_file() or not args.keylog.is_file():
            raise ValueError('PCAP and TLS key log must exist')
        record_path = resolve_record_path(args.pcap, args.record)
        record = json.loads(record_path.read_text()) if record_path else None
        from analysis_operations import read_details, operation_report, phase_reports, print_operations, print_phase_report
        if record:
            record=dict(record,client_metrics=read_details(record))
        command = record.get('command', []) if record else []
        case = args.case or option(command, '--case')
        group = args.group or option(command, '--group')
        scenario = args.scenario or option(command, '--scenario')
        if case not in ('x509', 'mtc-standalone', 'mtc-landmark') or group not in GROUPS or scenario not in CASES:
            raise ValueError('Specify --case, --group and --scenario or supply a matching host record')
        if case != 'x509' and scenario != 'valid':
            raise ValueError('MTC negative scenarios are not installed')
        from signature_fixtures import recorded_fixture_folder
        saved_fixtures=recorded_fixture_folder(record,case)
        fixtures = args.fixtures or saved_fixtures or mounted_fixtures(command)
        signature_manifest = None
        if ('--generated-credentials' in command or
                option(command, '--signature') not in (None, 'P-256/SHA-256')):
            from signature_fixtures import analysis_fixture
            signature_manifest = analysis_fixture(record, fixtures, case)
        if case == 'x509':
            if not fixtures:
                raise ValueError('X.509 fixture suite required via --fixtures or host record')
            manifest = json.loads((fixtures / 'verification_certs/manifest.json').read_text())
            declared_depth=(record or {}).get('signature_preparation',{}).get('x509_depth')
            if declared_depth is not None:manifest['x509_depth']=declared_depth
            manifest['_omit_intermediate']=int(option(command,'--x509-omit-intermediate')) if option(command,'--x509-omit-intermediate') else None
            if signature_manifest:
                manifest['_ca_path'] = str(fixtures / 'verification_certs/root-ca.pem')
        else:
            directory = 'mtc_network' if case == 'mtc-standalone' else 'mtc_network_landmark'
            manifest = json.loads((ROOT / 'host' / directory / 'manifest.json').read_text())
            if signature_manifest:
                import ssl
                server_der = ssl.PEM_cert_to_DER_cert((fixtures/'server.pem').read_text())
                manifest = dict(signature_manifest,
                    expected_dns='server.mtc.example.com',
                    server_certificate_sha256_der=hashlib.sha256(server_der).hexdigest(),
                    server_credential_id=signature_manifest['mtc_ids'][case],
                    authority_pin_sha256=signature_manifest['files']['authority.mca2'],
                    root_pin_sha256=signature_manifest['files']['root.der'],
                    mts1_sha256=signature_manifest['files']['trusted-subtrees.mts1'])
        randoms, labels = keylog_randoms(args.keylog)
        rows = extract(args.pcap, args.keylog)
        result = analyze_rows(rows, randoms, case, group, scenario, manifest, record)
        selected, _, _ = parse_rows(rows, randoms)
        entries = [value for row in selected if row['direction'] == 'server'
                   for value in row['tls.handshake.certificate'].split(',') if value]
        leaf_der = bytes.fromhex(entries[0].replace(':', '')) if entries else None
        result['certificate']['identity'] = certificate_metadata(leaf_der)
        verdict = record.get('client_verdict') if record else None
        result['certificate']['tls_certificate_verify'] = {
            'signing_key_role': ('server leaf certificate public key' if case == 'x509'
                                 else 'server public key from authenticated MTC credential'),
            'stm32_native_verification_reported':
                (verdict.get('checks') or {}).get('native_certificate_verify')
                if verdict and case != 'x509' else None,
        }
        if case == 'x509':
            trust = lab_ca_trust(leaf_der, manifest,
                                 [bytes.fromhex(e.replace(':','')) for e in entries[1:]])
            result['certificate']['lab_ca_trust'] = trust
            expected_trust = 'not_trusted_by_lab_ca' if scenario == 'wrong-ca' or manifest.get('_omit_intermediate') else 'trusted_by_lab_ca'
            result['checks'].append({'name': 'Issuer trust matches X.509 scenario',
                                     'status': 'PASS' if trust['status'] == expected_trust else 'FAIL',
                                     'detail': trust['status'] + '; time and hostname checked by STM32'})
        else:
            result['certificate']['mtc'] = {
                'credential_id_expected': manifest['server_credential_id'],
                'serial_expected': manifest['server_serial'],
                'authority_pin_sha256': manifest['authority_pin_sha256'],
                'root_pin_sha256': manifest['root_pin_sha256'],
                'landmark_checkpoint_tree_size': manifest.get('source_checkpoint_tree_size'),
                'landmark_checkpoint_root': manifest.get('source_checkpoint_root'),
                'landmark_mts1_sha256': manifest.get('mts1_sha256'),
                'stm32_serial_reported': (record or {}).get('client_verdict', {}).get('mtc_serial')
                if (record or {}).get('client_verdict') else None,
                'stm32_signer_mask_reported': (record or {}).get('client_verdict', {}).get('mtc_signer_mask')
                if (record or {}).get('client_verdict') else None,
            }
        if record:
            recorded_hash = record.get('pcap', {}).get('sha256')
            actual_hash = hashlib.sha256(args.pcap.read_bytes()).hexdigest()
            result['checks'].append({'name': 'Captured file SHA-256',
                                     'status': 'PASS' if recorded_hash == actual_hash else 'FAIL',
                                     'detail': actual_hash})
        result.update(pcap=str(args.pcap), keylog=str(args.keylog),
                      case=case, group=group, scenario=scenario,
                      signature_profile=option(command,'--signature'),
                      x509_depth=int(option(command,'--x509-depth')) if case=='x509' and option(command,'--x509-depth') else None,
                      keylog_labels=sorted(labels),
                      keylog_random_count=len(randoms))
        failed = any(c['status'] == 'FAIL' for c in result['checks'])
        result['status'] = 'FAIL' if failed else 'PASS' if record else 'PARTIAL'
        result['tls_status'] = result['status']
        result['operations']=operation_report((record or {}).get('client_metrics') or
                                             dict(status='NOT_INSTRUMENTED',spans=[]))
        if return_result:
            return result
        result['power'] = analyze_acquisition(record, record_path, args.pcap, args.power_dir)
        campaign=None
        if record and record.get('campaign_id'):
            try:
                campaign=json.loads((record_path.parent/'campaign.json').read_text())
                if campaign.get('campaign',{}).get('campaign_id')!=record['campaign_id']:
                    campaign=None
            except (OSError,ValueError):pass
        energies=phase_reports({record['attempt_id']:record},result['power'],campaign,record_path.parent) if record else {}
        result['operations']=operation_report((record or {}).get('client_metrics') or
            dict(status='NOT_INSTRUMENTED',spans=[]),energies.get((record or {}).get('attempt_id')))
        if args.json:
            args.json.parent.mkdir(parents=True, exist_ok=True)
            with args.json.open('x') as output:
                output.write(json.dumps(result, indent=2) + '\n')
        print(f"{result['status']}  {case} / {group} / {scenario}  TCP stream {result['tcp_stream']}")
        for item in result['checks']:
            print(f"  {item['status']:<4} {item['name']}: {item['detail']}")
        print('  PACKETS AND BYTES (selected TCP stream)')
        for direction in ('client', 'server', 'total'):
            values = result['packets'][direction]
            print(f"    {direction:<7} packets {values['packets']}, with data {values['data_packets']}; "
                  f"IP bytes {values['ip_bytes']}, captured frame bytes {values['captured_frame_bytes']}; "
                  f"unique TCP/TLS bytes {values['tcp_payload_bytes_unique']}, "
                  f"retransmitted/overlap {values['tcp_retransmitted_or_overlapping_bytes']}")
        cert = result['certificate']
        print(f"  CERTIFICATE  leaf DER {cert['leaf_der_bytes']} bytes; "
              f"chain DER {cert['chain_der_bytes']} bytes in {cert['count']} certificate(s)")
        identity = cert['identity']
        if identity['format'] == 'X.509 DER':
            for label, value in (
                ('Subject', identity['subject']), ('Issuer field', identity['issuer_claim']),
                ('Serial', identity['serial_hex']),
                ('Valid from', identity['not_before']), ('Valid until', identity['not_after']),
                ('DNS names', ', '.join(identity['san_dns']) if identity['san_dns'] else None),
                ('Certificate signature', identity['certificate_signature_algorithm']),
                ('Public key', ' '.join(str(v) for v in
                 (identity['public_key_algorithm'], identity['public_key_bits'],
                  identity['public_key_curve']) if v))):
                if value:
                    print(f'    {label:<23} {value}')
        else:
            print('    Format:', identity['format'])
        if case == 'x509':
            print('    Lab CA chain/signature:', cert['lab_ca_trust']['status'],
                  '(time and hostname omitted)')
        else:
            mtc = cert['mtc']
            print('    MTC credential ID expected:', mtc['credential_id_expected'])
            print('    MTC serial expected / STM32 reported:',
                  mtc['serial_expected'], '/', mtc['stm32_serial_reported'])
            print('    MTC signer mask STM32 reported:', mtc['stm32_signer_mask_reported'])
            print('    MTC authority pin SHA-256:', mtc['authority_pin_sha256'])
            if mtc['landmark_checkpoint_tree_size'] is not None:
                print('    Landmark checkpoint tree size:', mtc['landmark_checkpoint_tree_size'])
                print('    Landmark checkpoint root:', mtc['landmark_checkpoint_root'])
                print('    Landmark MTS1 SHA-256:', mtc['landmark_mts1_sha256'])
            print('    MTC issuer/signers require the STM32 credential verdict; issuer DN alone is not proof.')
        if cert['tls_certificate_verify_signature_scheme']:
            print('    TLS CertificateVerify scheme (dissector):',
                  ', '.join(cert['tls_certificate_verify_signature_scheme']))
        print('    TLS CertificateVerify key:', cert['tls_certificate_verify']['signing_key_role'])
        if cert['tls_certificate_verify']['stm32_native_verification_reported'] is not None:
            print('    STM32 native signature check reported:',
                  cert['tls_certificate_verify']['stm32_native_verification_reported'])
        print('  TLS HANDSHAKE MESSAGES (decrypted, body / with 4-byte header)')
        for message in result['handshake_messages']:
            print(f"    {message['direction']:<6} {message['type']:<22} "
                  f"frame {message['frame']}: {message['body_bytes']} / {message['message_bytes']} bytes")
        print('  HANDSHAKE TIMING (host PCAP, milliseconds)')
        for name, nanoseconds in result['timing']['intervals_ns'].items():
            value = 'unavailable' if nanoseconds is None else f'{Decimal(nanoseconds) / Decimal(1_000_000):.3f}'
            suffix = ' (same packet)' if name in result['timing']['same_packet_intervals'] else ''
            print(f"    {name:<42} {value}{suffix}")
        print('  Packet timestamps include transport/bridge waits; they are not MCU crypto or energy measurements.')
        if result['target_timing']:
            print('  STM32 TRACE (self-reported, inclusive; nested phases do not sum)')
            for name, value in result['target_timing']['intervals'].items():
                if name=='post_connect_checks' and 'negotiated_parameters_and_authentication_checks' in result['target_timing']['intervals']:
                    continue  # Legacy JSON alias, displayed once.
                cycles = value['target_cycle_elapsed_ns']
                precise = ('; cycle estimate ' + f'{Decimal(cycles) / Decimal(1_000_000):.3f}' + ' ms'
                           if cycles is not None else '')
                print(f"    {name:<37} {value['target_tick_ms']} ms tick{precise}")
            if not result['target_timing']['trace_complete']:
                print('    Trace completeness not confirmed in the host record.')
        print('  PCAP scope: ' + result['scope'])
        if case != 'x509':
            print('  MTC semantic validation is correlated STM32 self-report, not independently proven by PCAP.')
        if not record:
            print('  No matching host record: STM32 verdict and capture completeness unconfirmed.')
        print('  TLS evidence status: ' + result['tls_status'])
        if result['power'].get('association_scope') != 'campaign':
            print_acquisition(result['power'],include_phases=False)
        print_phase_report(result['operations']['phase_energy'])
        print_operations(result['operations'])
        return 1 if failed else 0
    except (OSError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        if return_result:
            raise
        parser.exit(2, 'Analysis unavailable: ' + str(exc) + '\n')


if __name__ == '__main__':
    raise SystemExit(main())
