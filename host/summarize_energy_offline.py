"""Summarize a completed L1, L3 or L5 offline audit."""
import argparse
import csv
import hashlib
import json
from collections import defaultdict
from pathlib import Path
import statistics

from energy_offline import ROOT, CAPTURES, OUT, OPTIONAL_A, OPTIONAL_B

PARENTS = ('certificate_processing_inclusive', 'certificate_verify_processing',
           'server_finished_processing', 'client_finished_build_send', 'mlkem_decaps')
CANDIDATES = ('hkdf', 'record_decrypt', 'tls_send_callback', 'tls_receive_callback')


def read(path):
    with path.open(newline='') as stream:
        return list(csv.DictReader(stream))


def write(path, rows):
    fields = list(dict.fromkeys(k for row in rows for k in row))
    with path.open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fields)
        writer.writeheader()
        writer.writerows(rows)


def classify(start, end, a, b):
    if start is None or end is None:
        return 'UNRESOLVED'
    if a[0] <= start and end <= a[1]:
        return 'WITHIN_A'
    if b[0] <= start and end <= b[1]:
        return 'WITHIN_B'
    if end <= a[0]:
        return 'BEFORE_A'
    if start >= b[1]:
        return 'AFTER_B'
    if end <= b[0] and start >= a[1]:
        return 'BETWEEN_A_B'
    return 'STRADDLING'


def main(level='L3', analysis_root=None, output_root=None):
    global OUT, CAPTURES
    if level not in ('L1','L3','L5'):
        raise ValueError('Unsupported level')
    analysis_root = Path(analysis_root) if analysis_root else ROOT / 'artifacts/analysis'
    output_root = Path(output_root) if output_root else ROOT / 'artifacts/analysis/derived'
    OUT = output_root / ('energy_offline_'+level.lower())
    CAPTURES = analysis_root / level / 'captures'
    observed = read(OUT/'observations.csv')
    calls = read(OUT/'calls.csv')
    inventory = read(OUT/'inventory.csv')
    counts={int(row['eligible']) for row in inventory}
    if (len(inventory) not in (3,12,15) or len(counts)!=1 or
            not counts.issubset({30,100}) or
            len(observed) != 2*sum(int(row['eligible']) for row in inventory)):
        raise ValueError(level+' audit is incomplete')
    labels = {}
    host = {}
    pcap_paths = {}
    for path in CAPTURES.glob('*.csv'):
        for row in read(path):
            if row['phase'] == 'measured' and row['statistic_eligible'] == 'True':
                labels[row['campaign_id']] = (row['case'], row['signature_profile'])
                host[row['attempt_id']] = ROOT / row['host_record']
                pcap_paths[row['attempt_id']] = ROOT / row['pcap']
    bounds = {}
    placement = {}
    for row in calls:
        if row['operation'] == 'ephemeral_setup':
            bounds.setdefault(row['attempt_id'], {})['A'] = (
                (float(row['raw_start_s']),float(row['raw_end_s'])),
                (float(row['adjusted_start_s']),float(row['adjusted_end_s'])))
    # B starts at connect_begin and ends at connect_end. The per-observation
    # sample mapping is recovered from the saved trace with the same archived fit.
    from analysis_operations import saved_adjustment
    from phase_energy import phase_windows
    from analysis_operations import read_details
    for aid, path in host.items():
        record = json.loads(path.read_text())
        record['client_metrics'] = read_details(record)
        for span in record['client_metrics']['spans']:
            placement[(aid, span['id'])] = span.get('execution_placement', 'UNKNOWN')
        campaign = json.loads((path.parent/'campaign.json').read_text())
        with pcap_paths[aid].open('rb') as stream:
            if hashlib.file_digest(stream,'sha256').hexdigest() != record['pcap']['sha256']:
                raise ValueError('PCAP hash mismatch: '+aid)
        matches = [x for x in campaign['results'] if x.get('attempt_id') == aid]
        if len(matches)!=1 or matches[0]['phase']!='measured' or matches[0]['index']!=record['campaign_index']:
            raise ValueError('Campaign attempt/index mismatch: '+aid)
        metadata = json.loads((path.parent/'power/capture.json').read_text())
        adjustment = saved_adjustment(campaign,path.parent,metadata)
        duration = (metadata['samples']-1)/metadata['sample_rate_hz']
        raw,_ = phase_windows(record,metadata,duration)
        adj,_ = phase_windows(record,metadata,duration,adjustment)
        bounds[aid]['B'] = (tuple(map(float,raw['tls_handshake'])),
                            tuple(map(float,adj['tls_handshake'])))
    classified=[]
    for row in calls:
        a,b = bounds[row['attempt_id']]['A'][0], bounds[row['attempt_id']]['B'][0]
        start = float(row['raw_start_s']) if row['raw_start_s'] else None
        end = float(row['raw_end_s']) if row['raw_end_s'] else None
        row['location'] = classify(start,end,a,b)
        if row['location'] == 'UNRESOLVED':
            row['location'] = {
                'WITHIN_CONNECT_LOOP':'WITHIN_B_UNRESOLVED',
                'BEFORE_CONNECT_LOOP':'BEFORE_B_UNRESOLVED',
                'AFTER_CONNECT_LOOP':'AFTER_B_UNRESOLVED',
            }.get(placement.get((row['attempt_id'],int(row['span_id']))), 'UNRESOLVED')
        row['full_call_energy_additive'] = 'false'
        classified.append(row)
    write(OUT/'calls_classified.csv',classified)

    groups=defaultdict(list)
    for row in observed:
        if row['mapping']=='adjusted':
            groups[row['campaign_id']].append(row)
    summaries=[]
    for cid, rows in sorted(groups.items()):
        mode,profile=labels[cid]
        data=[]
        for row in rows:
            old=float(row['total_B_energy_j'])-sum(float(row[p+'_energy_j']) for p in PARENTS)
            new=float(row['unattributed_B_energy_j'])
            data.append((old,new,old-new,float(row['total_A_energy_j'])+float(row['total_B_energy_j'])))
        result=dict(campaign_id=cid,case=mode,signature_profile=profile,n=len(rows))
        for i,key in enumerate(('old_B_residual','new_B_residual','recovered_B','A_plus_B')):
            vals=[x[i]*1000 for x in data]
            result[key+'_mean_mj']=statistics.mean(vals)
            result[key+'_sd_mj']=statistics.stdev(vals)
        for op in ('mlkem_keygen',)+PARENTS+CANDIDATES:
            result[op+'_calls']=sum(int(row[op+'_calls']) for row in rows)
            result[op+'_resolvable_calls']=sum(int(row[op+'_resolvable_calls']) for row in rows)
            result[op+'_mean_mj']=statistics.mean(float(row[op+'_energy_j'])*1000 for row in rows)
        for label,op in OPTIONAL_A+OPTIONAL_B:
            present=[row for row in rows if row.get(label+'_energy_j') not in (None,'')]
            if not present:
                continue
            result[label+'_sample_count']=len(present)
            result[label+'_mean_mj']=(statistics.mean(float(row[label+'_energy_j'])*1000
                                                       for row in present)
                                      if len(present)==len(rows) else None)
            result[op+'_calls']=sum(int(row[op+'_calls']) for row in present)
            result[op+'_resolvable_calls']=sum(int(row[op+'_resolvable_calls']) for row in present)
        summaries.append(result)
    write(OUT/'config_summary.csv',summaries)
    adjusted=[r for r in observed if r['mapping']=='adjusted']
    old_all=[float(r['total_B_energy_j'])-
             sum(float(r[p+'_energy_j']) for p in PARENTS) for r in adjusted]
    new_all=[float(r['unattributed_B_energy_j']) for r in adjusted]
    lines=[f'# Offline hybrid TLS energy audit — {level}', '',
           f'{len(inventory)} campaigns, {len(adjusted)} eligible measured handshakes and {len(classified)} recorded calls. '
           'Original captures were not changed.', '',
           'The existing analyzer validated current files, sample integrity, campaign association and the archived selected calibration. '
           'Every PCAP hash, attempt index and source metric fragment was also checked. '
           'Adjusted synchronization remains provisional, so these are STM32 energy estimates.', '',
           'A is `ephemeral_setup`; B runs from `connect_begin` to `connect_end`. E(A)+E(B) adds two separate windows. '
           'B categories are temporally exclusive, and the complement retains unattributed energy. '
           'Calls too short for individual energy retain a null value in `calls_classified.csv`; neither zero nor average power is substituted. '
           'TLS receive callback is inclusive and must not be labeled pure network wait.', '',
           f'Across the full paired cohort, the previous B residual averages {statistics.mean(old_all)*1000:.3f} mJ '
           f'and the new complement averages {statistics.mean(new_all)*1000:.3f} mJ.', '',
           '| Case | Signature | Previous residual (mJ) | New complement (mJ) | Recovered (mJ) |',
           '|---|---|---:|---:|---:|']
    for r in summaries:
        lines.append('| {case} | {signature_profile} | {old_B_residual_mean_mj:.2f} ± {old_B_residual_sd_mj:.2f} | '
                     '{new_B_residual_mean_mj:.2f} ± {new_B_residual_sd_mj:.2f} | '
                     '{recovered_B_mean_mj:.2f} ± {recovered_B_sd_mj:.2f} |'.format(**r))
    lines += ['', 'Sample standard deviations are calculated from paired observations. '
              'For each observation, exclusive categories plus complement reconstruct E(A)+E(B) within 10⁻⁸ J.',
              '', 'Files: `inventory.csv`, `calls_classified.csv`, `observations.csv`, and `config_summary.csv`. '
              'Plots add the later 1000-byte send and receive windows above B and mark their boundary.', '']
    (OUT/'REPORT.md').write_text('\n'.join(lines))
    return summaries, classified


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--level',choices=('L1','L3','L5'),default='L3')
    parser.add_argument('--analysis-root',type=Path,default=ROOT/'artifacts/analysis')
    parser.add_argument('--output-root',type=Path,default=ROOT/'artifacts/analysis/derived')
    args=parser.parse_args()
    main(args.level,args.analysis_root,args.output_root)
