"""Session-bound RAM span extension to the unchanged v1 UART client report."""
import struct
from collections import Counter

METRICS = 19
ENTRY = struct.Struct('!HBBIHHiIIIII')
OPERATIONS = dict(enumerate((
    'certificate_verify_processing', 'signature_verify_api', 'ecdhe_keygen',
    'ecdhe_shared_secret', 'mlkem_keygen', 'mlkem_decaps',
    'x509_certificate_parse_verify_policy', 'x509_signature_hash_import_verify',
    'server_finished_processing', 'client_finished_build_send',
    'finished_transcript_hmac', 'hkdf', 'record_encrypt', 'record_decrypt',
    'context_create', 'session_create', 'tls_close', 'local_free',
    'tls_send_callback', 'tls_receive_callback', 'uart_frame_send',
    'application_send', 'application_receive', 'merkle_hash_parts',
    'ephemeral_setup', 'context_configure', 'session_configure', 'uart_tx_drain',
    'x509_identity_or_key_constraints', 'transcript_hash_update',
    'signature_verify_dispatch', 'mtc_authority_hash', 'mtc_signature_import_hash_verify',
    'uart_rx_wire_total', 'uart_tx_wire_total', 'x25519_keygen',
    'x25519_shared_secret', 'client_hello_build_send', 'process_reply',
    'server_hello_processing', 'encrypted_extensions_processing',
    'uart_frame_receive', 'uart_pending_copy', 'uart_tx_blocking'), 1))


def disjoint_duration_ns(spans):
    """Sum one operation's nonoverlapping calls in one execution, or null."""
    if not spans:
        return None
    ordered=sorted(spans,key=lambda row:row['id'])
    if any(row.get('duration_ns') is None or row.get('start_elapsed_ns') is None for row in ordered):
        return None
    if any(a['start_elapsed_ns']+a['duration_ns'] > b['start_elapsed_ns']
           for a,b in zip(ordered,ordered[1:])):
        return None
    return sum(row['duration_ns'] for row in ordered)


def parse_metrics(payload):
    if len(payload) < 24 or payload[16] != 1 or payload[17] & ~3 or payload[23]:
        raise ValueError('Invalid detailed metric header')
    total, first = struct.unpack_from('!HH', payload, 18)
    count = payload[22]
    if total > 1024 or count > 13 or first + count > total or len(payload) != 24 + count * ENTRY.size:
        raise ValueError('Invalid detailed metric length')
    rows = []
    for index in range(count):
        parent, kind, flags, algorithm, position, reserved, result, tick, cycle, end_tick, end_cycle, size = ENTRY.unpack_from(payload, 24 + index * ENTRY.size)
        identity = first + index
        if (kind not in OPERATIONS or reserved or flags & ~7 or
                flags & 4 and not flags & 2 or parent != 65535 and parent >= identity):
            raise ValueError('Invalid metric operation/parent/flags')
        rows.append(dict(id=identity, parent_id=None if parent == 65535 else parent,
                         operation=OPERATIONS[kind], algorithm_code=algorithm,
                         certificate_position=None if position == 65535 else position,
                         api_result=result, verification_valid=bool(flags & 4) if flags & 2 else None,
                         closed=bool(flags & 1), bytes=size if OPERATIONS[kind] in (
                             'uart_frame_send', 'application_send', 'application_receive',
                             'uart_rx_wire_total', 'uart_tx_wire_total',
                             'uart_pending_copy', 'record_decrypt',
                             'transcript_hash_update') else None,
                         start=dict(target_tick_ms=tick, target_cycle32=cycle),
                         end=dict(target_tick_ms=end_tick, target_cycle32=end_cycle)))
    return dict(version=1, boot_id=payload[:8].hex(), session_id=payload[8:16].hex(),
                total=total, first=first, overflow=bool(payload[17] & 1),
                enabled=bool(payload[17] & 2), rows=rows)


def assemble_metrics(report, fragments):
    if not fragments:
        return dict(status='NOT_INSTRUMENTED', reason='No detailed extension in this report', spans=[])
    identities = {(f['boot_id'], f['session_id'], f['total'], f['overflow'], f['enabled']) for f in fragments}
    if len(identities) != 1 or next(iter(identities))[:2] != (report['boot_id'], report['session_id']):
        raise ValueError('Mixed metric report identities')
    total = fragments[0]['total']
    spans = [dict(row) for f in fragments for row in f['rows']]
    if len(spans) != total or sorted(row['id'] for row in spans) != list(range(total)):
        raise ValueError('Missing or duplicate detailed metric fragments')
    spans.sort(key=lambda row: row['id'])
    enabled = fragments[0]['enabled']
    complete = enabled and not fragments[0]['overflow']
    hz = report.get('core_clock_hz')
    origin = spans[0]['start'] if spans else None
    for row in spans:
        row.update(duration_ns=None, cycles=None, energy_j=None, calls=1,
                   energy_status='UNAVAILABLE', inclusive=True)
        ticks = (row['end']['target_tick_ms'] - row['start']['target_tick_ms']) & 0xffffffff
        row['tick_duration_ms'] = ticks
        if complete and row['closed'] and report.get('cycle_counter_enabled') and type(hz) is int and hz > 0:
            cycles = (row['end']['target_cycle32'] - row['start']['target_cycle32']) & 0xffffffff
            wraps = round((ticks * hz / 1000 - cycles) / 2**32)
            cycles += max(0, wraps) * 2**32
            ns = cycles * 10**9 // hz
            if ticks <= 300000 and abs(ns - ticks * 10**6) <= 2 * 10**6:
                row.update(duration_ns=ns, cycles=cycles)
        row['status'] = 'AVAILABLE' if row['duration_ns'] is not None else 'UNAVAILABLE'
        row['algorithm_namespace'] = ('wolfSSL signature OID sum' if row['operation']=='x509_signature_hash_import_verify' else
            'wolfCrypt digest enum' if row['operation']=='hkdf' else
            'primitive family (1=ECDSA, 2=ML-DSA, 3=SLH-DSA)' if row['operation']=='signature_verify_api' else
            'operation-specific; selected signature/group are in the campaign')
        row['api_result'] = None if row['api_result'] == -2147483647 else row['api_result']
        row['completion_status']='RETURNED' if row['api_result'] is not None else 'ABORTED_BY_ENCLOSING_ERROR'
        row['start_elapsed_ns'] = None
        if row['duration_ns'] is not None:
            ticks = (row['start']['target_tick_ms'] - origin['target_tick_ms']) & 0xffffffff
            delta = (row['start']['target_cycle32'] - origin['target_cycle32']) & 0xffffffff
            delta += max(0, round((ticks * hz / 1000 - delta) / 2**32)) * 2**32
            row['start_elapsed_ns'] = delta * 10**9 // hz
        if row['operation'] in ('tls_send_callback', 'tls_receive_callback'):
            row['bytes'] = max(0, row['api_result']) if row['api_result'] is not None else None
        if row['operation']=='uart_frame_send' and row['api_result'] != 0:
            row['bytes']=None  # A failed blocking HAL call may have sent a prefix.
        row['measurement_kind']='counter_snapshot' if row['operation'] in (
            'uart_rx_wire_total','uart_tx_wire_total') else 'execution_span'
        if row['measurement_kind']=='counter_snapshot':
            row.update(duration_ns=None,cycles=None,status='AVAILABLE' if complete else 'UNAVAILABLE')
    from phase_energy import PHASES
    def relative(point):
        ticks=(point['target_tick_ms']-origin['target_tick_ms']) & 0xffffffff
        cycles=(point['target_cycle32']-origin['target_cycle32']) & 0xffffffff
        cycles+=max(0,round((ticks*hz/1000-cycles)/2**32))*2**32
        return cycles*10**9//hz
    points={p['event']:p for p in report.get('points',[])}
    for row in spans:
        row.update(coarse_parent=None, execution_placement='UNKNOWN')
        if row['duration_ns'] is None:
            continue
        start=row['start_elapsed_ns'];end=start+row['duration_ns']
        containers=[]
        for name,(begin,finish) in PHASES.items():
            if begin in points and finish in points:
                first,last=relative(points[begin]),relative(points[finish])
                if first<=start<=end<=last:containers.append((last-first,name))
        if containers:row['coarse_parent']=min(containers)[1]
        if 'connect_begin' in points and end<=relative(points['connect_begin']):
            row['execution_placement']='BEFORE_CONNECT_LOOP'
        elif 'connect_end' in points and start>=relative(points['connect_end']):
            row['execution_placement']='AFTER_CONNECT_LOOP'
        elif 'connect_begin' in points and 'connect_end' in points and relative(points['connect_begin'])<=start<=end<=relative(points['connect_end']):
            row['execution_placement']='WITHIN_CONNECT_LOOP'
    counts = Counter(row['operation'] for row in spans)
    # At entry, CertificateVerify has not necessarily parsed its scheme yet.
    # Its actual crypto child and the negotiated PCAP scheme disambiguate it.
    for row in spans:
        if row['operation']=='certificate_verify_processing':
            row['algorithm_code']=None
            row['algorithm_namespace']='See crypto child and negotiated CertificateVerify scheme'
    availability={}
    for operation in OPERATIONS.values():
        observed=[row for row in spans if row['operation']==operation]
        if not complete:
            state,reason='UNAVAILABLE','Disabled or incomplete detailed instrumentation'
        elif observed:
            state=('AVAILABLE' if all(row['status']=='AVAILABLE' for row in observed) else 'UNAVAILABLE')
            reason='Observed calls; see per-invocation timing/results'
        elif (operation.startswith('mlkem_') and report.get('group')==1 or
              operation.startswith('x509_') and report.get('mode') in (9,13,16,17,18,19,20) or
              operation.startswith('mtc_') and report.get('mode') in (1,2,3)):
            state,reason='NOT_APPLICABLE','Not applicable to this credential/group path'
        else:
            state,reason='NOT_OBSERVED','Not reached or not covered by the enabled API hooks; never interpreted as zero'
        availability[operation]=dict(status=state,reason=reason)
    return dict(version=1, status='AVAILABLE' if complete else 'UNAVAILABLE',
                reason=None if complete else 'Instrumentation disabled or RAM span overflow',
                spans=spans, invocation_counts=dict(counts) if complete else {},
                partial_invocation_counts=dict(counts) if not complete else None,
                availability=availability,
                nested_spans_additive=False,
                tls_bytes_sent=sum(row['bytes'] or 0 for row in spans if row['operation']=='tls_send_callback') if complete else None,
                tls_bytes_received=sum(row['bytes'] or 0 for row in spans if row['operation']=='tls_receive_callback') if complete else None,
                uart_tx_wire_bytes=sum(row['bytes'] or 0 for row in spans if row['operation']=='uart_frame_send') if complete and
                    all(row['bytes'] is not None for row in spans if row['operation']=='uart_frame_send') else None,
                physical_uart_receive_bytes=next((row['bytes'] for row in spans if row['operation']=='uart_rx_wire_total'), None) if complete else None,
                optional_categories=dict(transcript_hash='HashRaw updates only; not every internal hash',
                                         radio_energy='NOT_APPLICABLE', persistent_tls='NOT_IMPLEMENTED'))
