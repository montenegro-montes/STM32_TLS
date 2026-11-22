"""Campaign orchestration using the existing bridge, server preparation and attempt runner."""
import csv
import hashlib
import json
from pathlib import Path
import shutil
import statistics
import subprocess
import time

from campaign_protocol import request
from prepare_run import atomic_text
from scenario_menu import ROOT, execute_attempt, wait_for_board, field
from campaign_capture import CampaignCapture
from campaign_container import CampaignContainer
from signature_profiles import profile as signature_profile


def events(bridge, campaign_id, name):
    with bridge.state_lock:
        return [dict(e) for e in bridge.events if e.get('event') == name and
                (e.get('result') or e.get('summary') or e).get('campaign_id') == campaign_id]


def summarize(rows):
    measured = [r for r in rows if r['phase'] == 'measured']
    successes = [r for r in measured if r['scenario_passed'] and r['handshake_success']]
    samples = [r['duration_ms'] for r in successes if r['duration_ms'] is not None]
    return dict(warmups_recorded=len(rows)-len(measured), measured_recorded=len(measured),
                warmup_scenario_failures=sum(not r['scenario_passed'] for r in rows if r['phase']=='warmup'),
                measured_scenario_failures=sum(not r['scenario_passed'] for r in measured),
                measured_handshake_failures=sum(not r['handshake_success'] for r in measured),
                duration_scope='Successful measured full handshakes only; warmups/errors excluded but retained',
                timing_unit='ms', timing_source='HAL tick', successful_duration_samples=len(samples),
                duration_mean_ms=statistics.mean(samples) if samples else None,
                duration_median_ms=statistics.median(samples) if samples else None,
                duration_min_ms=min(samples) if samples else None,
                duration_max_ms=max(samples) if samples else None)


def run_campaign(args, bridge, directory, scenario, prepare_server, list_ports):
    campaign_id = args.current_campaign_id
    campaign = dict(campaign_id=campaign_id, choice=args.runtime_choice, warmups=args.warmups,
                    handshakes=args.handshakes, timeout_ms=int(args.handshake_timeout*1000),
                    marker=not args.no_marker)
    selection=signature_profile(getattr(args,'signature','P-256/SHA-256'))
    if selection.id or getattr(args,'signature_fixtures',None) is not None:
        campaign['signature']=selection.id
    request('00'*8, **campaign)  # Validate before any server or serial side effect.
    report = dict(schema=2, kind='tls-campaign', campaign=campaign, status='starting',
                  board_validated_by_agent=False, energy_j=None,
                  energy_status='Manual instrument acquisition; no inferred TGI alignment',
                  attempts=[], results=[])
    report['signature_profile']=selection.name
    report['uart_baud_requested']=getattr(args,'baud',115200)
    report['uart_baud_bootstrap']=115200
    report['preparation_reuse']=dict(
        campaign='Command validation/selection only; outside measured handshakes',
        reused='MCU clock, UART/RNG peripheral initialization, global wolfSSL initialization, public fixture bytes',
        per_connection='New context/session, trust import, ephemeral key and protocol state; no session resumption',
        persistent_tls_connections=False, mtc_state_updates_on_board=False)
    report['x509_depth']=getattr(args,'x509_depth',2) if scenario[1]=='x509' else None
    report['x509_omit_intermediate']=getattr(args,'x509_omit_intermediate',None) if scenario[1]=='x509' else None
    args.campaign = campaign
    # Reuse verified key identity only within this campaign and unchanged bytes.
    args.campaign_key_checks = {}
    network_lab = None
    if getattr(args, 'network_mtu', None) is not None:
        from mtu_rtt_lab import NetworkLab
        network_lab = NetworkLab(args.network_mtu, args.network_rtt_ms,
                                 args.network_tools_image, directory / 'server-link',
                                 down_kbps=args.network_down_kbps,
                                 up_kbps=args.network_up_kbps,
                                 queue_limit_packets=args.network_queue_limit_packets)
        report['network_condition'] = dict(mtu_bytes=args.network_mtu,
            configured_rtt_ms=args.network_rtt_ms,
            configured_down_kbps=args.network_down_kbps,
            configured_up_kbps=args.network_up_kbps,
            queue_limit_packets=args.network_queue_limit_packets,
            rate_shaper='proxy_application_relay' if args.network_down_kbps is not None else None,
            rate_chunk_bytes=1200 if args.network_down_kbps is not None else None,
            rate_ip_tcp_header_estimate_bytes=52 if args.network_down_kbps is not None else None,
            half_delay_each_direction_ms=args.network_rtt_ms / 2,
            network_tools_image=args.network_tools_image,
            boundary=('application relay pacing: server-to-proxy bytes paced on proxy-to-client TCP leg; '
                      'uplink paced on proxy-to-server TCP leg' if args.network_down_kbps is not None else
                      'proxy-to-server Docker network; host loopback PCAP is a separate TCP leg'),
            upstream_tcp_policy='established before board TLS permission')
    args.campaign_container = CampaignContainer(network_lab)
    args.runtime_power_capture = None
    args.auto_reset = False
    args.sync_gpio = False  # Per-attempt legacy acquisition is disabled; campaign owns capture.
    from reset_measurement_menu import confirm_vout_power_on
    power = CampaignCapture(args, bridge, directory, confirm_vout_power_on)
    args.campaign_capture_controller = power
    report['power'] = power.info
    rows = report['results']
    adjustment=None
    try:
        if network_lab is not None:
            network_lab.start()
        if getattr(args,'sync_calibration',None) is not None:
            from sync_adjustment import load_adjustment
            adjustment,raw=load_adjustment(args.sync_calibration,args.meter_rate)
            with (directory/'sync-calibration.json').open('xb') as output:output.write(raw)
            report['sync_adjustment']=dict(adjustment,requested=True,applied_to_phase_windows=False,
                selection='automatic-latest-compatible' if getattr(args,'sync_calibration_auto',False) else 'explicit')
        shutil.copyfile(args.elf, directory / 'firmware.elf')
        (directory / 'firmware.elf').chmod(0o600)
        report['firmware_sha256'] = hashlib.sha256((directory / 'firmware.elf').read_bytes()).hexdigest()
        names = ['host/campaign_protocol.py', 'host/campaign_run.py', 'host/runtime_control.py',
                 'host/mtu_rtt_lab.py', 'host/mtu_rtt_proxy.py',
                 'host/mtu_rtt_configure.py', 'host/mtu_rtt_segments.py',
                 'firmware/wolfSSL_TLS13/Core/Src/main.c',
                 'firmware/wolfSSL_TLS13/Core/Inc/user_settings.h',
                 'firmware/wolfSSL_TLS13/mtc_core/mtc_network_client.c',
                 'firmware/wolfSSL_TLS13/hybrid_tests/test_tls_hybrid.c',
                 'host/campaign_container.py', 'host/phase_energy.py', 'host/campaign_phase_energy.py',
                 'host/sync_adjustment.py', 'host/sync_calibration.py',
                 'host/automatic_sync.py',
                 'host/client_metrics.py', 'host/metric_results.py',
                 'firmware/wolfSSL_TLS13/mtc_core/mtc_auth.c',
                 'firmware/wolfSSL_TLS13/mtc_core/mtc_signature.c',
                 'firmware/wolfSSL_TLS13/mtc_core/mtc_merkle.c',
                 'host/x509_depths.py', 'host/build_x509_depths.py',
                 'host/scenario_menu.py', 'host/uart_tcp_bridge.py', 'host/reset_measurement_menu.py',
                 'host/campaign_capture.py', 'host/gpio_sync.py', 'host/stlink_v3pwr.py']
        names += [str(p.relative_to(ROOT)) for p in (ROOT/'firmware/wolfSSL_TLS13/tls13_lab').glob('*.[ch]')]
        names += ['third_party/wolfssl/'+name for name in (
            'src/tls13.c','src/internal.c','wolfcrypt/src/asn.c','wolfcrypt/src/ecc.c',
            'wolfcrypt/src/wc_mlkem.c','wolfcrypt/src/wc_mldsa.c','wolfcrypt/src/wc_slhdsa.c')]
        report['wolfssl']=dict(version='5.9.4',pinned_commit='af7c4e356a82c6074a4446ff6513596b557ecdc1',
                              local_instrumentation=True,source_hashes_in='source_sha256')
        report['source_sha256'] = {name: hashlib.sha256((ROOT/name).read_bytes()).hexdigest() for name in names}
        port = wait_for_board(args, list_ports)
        if port is None or not bridge.start(port):
            raise ValueError('Board UART unavailable; campaign not sent')
        power.start()
        referenced=bool(bridge.snapshot().get('runtime_capabilities',0)&0x2000)
        report['clock_reference']=dict(lse_msi_enabled=referenced,accuracy_verified=False)
        field('MCU clock reference','LSE-referenced MSI enabled' if referenced else
              'Not confirmed (unreferenced or older firmware)')
        if adjustment is not None:
            from sync_adjustment import validate_capture
            validate_capture(adjustment,dict(power.info,capture=power.capture.info if power.capture else {}),referenced)
            report['sync_adjustment']['capture_match_confirmed']=True
            field('Empirical sync adjustment','Requested; raw and adjusted phase results saved separately')
        print('  Campaign mode: no reset or debugger; current capture mode: '+power.info['mode'])
        for index in range(args.warmups + args.handshakes):
            args.campaign_index = index
            command, name, results, attempt_id, preparation = prepare_server(scenario, args, directory, index+1)
            if preparation['firmware_id'] != 'sha256:' + report['firmware_sha256']:
                raise ValueError('ELF changed during campaign; stopping before another attempt')
            if (preparation.get('signature')!=report['signature_profile'] or
                    preparation.get('x509_depth')!=report['x509_depth'] or
                    preparation.get('x509_omit_intermediate')!=report['x509_omit_intermediate']):
                raise ValueError('Signature/depth changed within campaign; refusing mixed results')
            if network_lab is not None:
                network_lab.prepare_server(name)
                report['network_condition']['proxy_interface'] = network_lab.proxy_interface
                if args.network_down_kbps is not None:
                    report['network_condition']['proxy_client_interface'] = network_lab.client_interface
                report['network_condition']['proxy_qdisc'] = network_lab.proxy_qdisc
                report['network_condition']['server_qdisc'] = network_lab.server_qdisc
                if network_lab.rtt_probe is not None:
                    report['network_condition']['rtt_probe'] = network_lab.rtt_probe
            phase = 'warmup' if index < args.warmups else 'measured'
            print(f'  Campaign {campaign_id}: {phase} index {index} (no retries).')
            power.check()
            server_link_pcap = network_lab.start_capture(name, attempt_id) if network_lab is not None else None
            try:
                attempt_options = dict(preparation=preparation)
                if network_lab is not None:
                    attempt_options['proxy_ready'] = network_lab.arm_proxy
                attempt, cancelled = execute_attempt(command, name, attempt_id, index+1, args,
                                                     directory, bridge, results, scenario, **attempt_options)
            finally:
                if network_lab is not None:
                    network_lab.stop_capture()
            if server_link_pcap is not None:
                attempt['server_link_pcap'] = str(server_link_pcap)
                if network_lab.proxy_capture_path is not None:
                    attempt['proxy_link_pcap'] = str(network_lab.proxy_capture_path)
                    attempt['network_qdisc_stats'] = network_lab.qdisc_stats(name)
                attempt['network_condition'] = report['network_condition']
                atomic_text(directory/(attempt_id+'-host.json'), json.dumps(attempt, indent=2)+'\n')
            confirmed_baud = bridge.snapshot().get('uart_baud_confirmed', 115200)
            if confirmed_baud != report['uart_baud_requested']:
                raise ValueError('Campaign UART baud was not confirmed by the board')
            report['uart_baud_confirmed'] = confirmed_baud
            report['attempts'].append(dict(attempt_id=attempt_id, index=index, phase=phase,
                                           host_outcome=attempt.get('outcome'), preparation=preparation))
            if attempt.get('outcome') in ('host_error','campaign_rejected') and not events(bridge,campaign_id,'campaign_ack'):
                raise ValueError(attempt.get('error','Campaign was not accepted'))
            deadline = time.monotonic() + args.handshake_timeout + 5
            found = []
            while time.monotonic() < deadline:
                rejected = events(bridge,campaign_id,'campaign_rejected')
                if rejected:
                    raise ValueError('Target rejected campaign: ' + str(rejected[-1]))
                found = [e['result'] for e in events(bridge, campaign_id, 'campaign_result')
                         if e['result']['index'] == index]
                if found:
                    if len(found) != 1:
                        raise ValueError('Duplicate attempt result; association is ambiguous')
                    row = dict(found[0], attempt_id=attempt_id, scenario=scenario[0])
                    row['signature_profile']=selection.name
                    row['uart_baud_confirmed']=confirmed_baud
                    row['x509_depth']=report['x509_depth']
                    row['x509_omit_intermediate']=report['x509_omit_intermediate']
                    if network_lab is not None:
                        row.update(network_mtu_bytes=args.network_mtu,
                                   network_rtt_ms=args.network_rtt_ms,
                                   network_down_kbps=args.network_down_kbps,
                                   network_up_kbps=args.network_up_kbps,
                                   network_queue_limit_packets=args.network_queue_limit_packets,
                                   server_link_pcap=str(server_link_pcap),
                                   proxy_link_pcap=str(network_lab.proxy_capture_path)
                                   if network_lab.proxy_capture_path is not None else None)
                    if row['phase'] != phase or row['scenario_choice'] != args.runtime_choice:
                        raise ValueError('Target result does not match the requested scenario/phase')
                    rows.append(row)
                    attempt['campaign_result'] = row
                    attempt['signature_preparation'] = preparation
                    atomic_text(directory/(attempt_id+'-host.json'), json.dumps(attempt, indent=2)+'\n')
                    field('Target attempt', f"{phase} {index}: scenario={'PASS' if row['scenario_passed'] else 'FAIL'}, "
                          f"handshake={'accepted' if row['handshake_success'] else 'failed/rejected'}, "
                          f"result={row['result']}, connect={row['duration_ms']} ms")
                    break
                if events(bridge, campaign_id, 'campaign_done') or not bridge.snapshot()['process_alive']:
                    break
                time.sleep(0.05)
            else:
                raise ValueError('No target attempt result before timeout; no replacement handshake will run')
            atomic_text(directory/'campaign.json', json.dumps(report, indent=2)+'\n')
            if not found or cancelled or events(bridge, campaign_id, 'campaign_done'):
                break
        deadline = time.monotonic() + args.handshake_timeout + 2
        while time.monotonic() < deadline:
            done = events(bridge, campaign_id, 'campaign_done')
            if done:
                report['target_done'] = done[-1]['summary']
                summary = report['target_done']
                if summary['completed'] != len(rows):
                    raise ValueError('DONE count differs from retained attempt results')
                measured_rows = [r for r in rows if r['phase']=='measured']
                if (summary['warmups_completed'] != len(rows)-len(measured_rows) or
                    summary['measured_completed'] != len(measured_rows) or
                    summary['measured_scenario_passed'] != sum(r['scenario_passed'] for r in measured_rows) or
                    summary['measured_handshakes_accepted'] != sum(r['handshake_success'] for r in measured_rows)):
                    raise ValueError('DONE summary differs from individual attempt verdicts')
                if summary['status'] != 'aborted' and len(rows) != args.warmups + args.handshakes:
                    raise ValueError('DONE omitted requested attempts')
                report['status'] = summary['status']
                break
            time.sleep(0.05)
        else:
            raise ValueError('Campaign DONE missing; completion is not established')
    except (KeyboardInterrupt, EOFError):
        report.update(status='interrupted', error='Host interrupted; target recovery remains bounded by its GO/attempt timeout')
        raise
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        report.update(status='host-error', error=str(exc))
        print('  Campaign stopped: ' + str(exc))
    finally:
        args.campaign_key_checks = None
        try:
            args.campaign_container.stop()
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            report.update(status='host-error', container_cleanup_error=str(exc))
            print('  Campaign container cleanup failed: '+str(exc))
        finally:
            args.campaign_container = None
        if network_lab is not None:
            try:
                network_lab.stop()
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                report.update(status='host-error', network_cleanup_error=str(exc))
                print('  Network laboratory cleanup failed: '+str(exc))
        bridge.stop()
        report['power'] = power.stop()
        report['energy_status'] = power.info['status']
        report['energy_scope'] = power.info['scope']
        report['acquisition_energy_j'] = power.info.get('metrics', {}).get('acquisition_energy_j')
        args.campaign_capture_controller = None
        from campaign_phase_energy import analyze_campaign_phases
        try:
            report['phase_energy']=analyze_campaign_phases(rows,directory,power.info)
        except (OSError, ValueError, KeyError, TypeError, ArithmeticError, csv.Error) as exc:
            report['phase_energy']=dict(status='UNAVAILABLE',reason=str(exc))
        if adjustment is not None and report.get('sync_adjustment',{}).get('capture_match_confirmed'):
            try:
                report['phase_energy_adjusted']=analyze_campaign_phases(rows,directory,power.info,adjustment)
                adjusted=report['phase_energy_adjusted']
                report['sync_adjustment']['applied_to_phase_windows']=adjusted.get('status')=='ESTIMATED'
                mean=adjusted.get('measured_handshake_energy_mean_estimated_j')
                field('Adjusted estimated handshake mean (mJ)',mean*1000 if mean is not None else 'Unavailable')
                field('Adjusted phase CSV',directory/'phase-energy-adjusted.csv')
                print('  Empirical adjustment only; absolute timing accuracy remains unvalidated.')
            except (OSError, ValueError, KeyError, TypeError, ArithmeticError, csv.Error) as exc:
                report['phase_energy_adjusted']=dict(status='UNAVAILABLE',reason=str(exc))
        field('Current capture', power.info['mode']+' / '+power.info['status'])
        if power.info.get('metrics'):
            field('Whole acquisition energy (mJ)', power.info['metrics']['acquisition_energy_j']*1000)
        if report['phase_energy']['status']=='ESTIMATED':
            mean=report['phase_energy']['measured_handshake_energy_mean_estimated_j']
            field('Estimated handshake mean (mJ)',mean*1000 if mean is not None else 'Unavailable')
            print('  Raw phase energy is ESTIMATED; no synchronization correction is applied to raw values.')
            if report.get('sync_adjustment', {}).get('applied_to_phase_windows'):
                print('  Adjusted results apply the provisional trigger-offset/clock-drift correction; absolute accuracy remains unvalidated.')
            else:
                print('  No provisional synchronization correction was applied to phase energy; absolute accuracy remains unvalidated.')
            field('Phase CSV',directory/'phase-energy.csv')
        else:
            field('TLS-only energy',report['phase_energy'].get('reason','Unavailable'))
        from metric_results import write_metric_results
        try:
            report['operation_metrics']=write_metric_results(directory,report)
            field('Detailed operation metrics',directory/'operation-metrics.csv')
        except (OSError, ValueError, KeyError, TypeError, csv.Error) as exc:
            report['operation_metrics']=dict(status='UNAVAILABLE',reason=str(exc))
        report['statistics'] = summarize(rows)
        report['unreported_indices'] = sorted(set(range(args.warmups+args.handshakes)) - {r['index'] for r in rows})
        atomic_text(directory/'campaign.json', json.dumps(report, indent=2)+'\n')
        with (directory/'attempts.csv').open('x', newline='') as output:
            columns = ['campaign_id','scenario','scenario_choice','index','phase','attempt_id',
                       'uart_baud_confirmed',
                       'scenario_passed','handshake_success','result','ssl_error','duration_ms',
                       'duration_cycles','core_clock_hz','duration_cycle_estimate_ms','timing_unit','timing_scope',
                       'signature_profile','x509_depth','x509_omit_intermediate','tls_energy_estimated_j','phase_energy_status']
            columns+=['tls_energy_adjusted_estimated_j','phase_energy_adjusted_status']
            if network_lab is not None:
                columns+=['network_mtu_bytes','network_rtt_ms','network_down_kbps',
                          'network_up_kbps','network_queue_limit_packets',
                          'server_link_pcap','proxy_link_pcap']
            writer = csv.DictWriter(output, columns, extrasaction='ignore')
            writer.writeheader();writer.writerows(rows)
        field('Campaign status', report['status'])
        field('Saved campaign', directory/'campaign.json')
    return 0 if report['status'] == 'complete' else 1
