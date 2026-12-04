#!/usr/bin/env python3
"""Plot TLS energy plus the later 1000-byte send/receive for L1, L3 or L5.

Uses campaign capture CSVs. New operation marks get separate inclusive figures;
the stacked detailed breakdown requires an audited exclusive interval CSV.
No acquisition, build, TLS execution or hardware access occurs.
"""
import argparse
import csv
import json
from collections import defaultdict
from datetime import date
from pathlib import Path
import math
import statistics as stats

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter

PROJECT = Path(__file__).resolve().parent.parent
DEFAULT_ANALYSIS = PROJECT / 'artifacts/analysis'
CASES = ('x509', 'mtc-standalone', 'mtc-landmark')
CASE_COLORS = ('#263B53', '#8A4B26', '#2D7058')
FIVE = (
    ('Certificate','certificate_processing_inclusive','#3D70A3'),
    ('CertificateVerify','certificate_verify_processing','#E39A45'),
    ('ML-KEM decapsulation','mlkem_decaps','#53A07A'),
    ('Server Finished','server_finished_processing','#A575B5'),
    ('Client Finished','client_finished_build_send','#B998C5'),
)
EXTRA = (
    ('HKDF outside Finished','hkdf','#D3B963'),
    ('Record decryption','record_decrypt','#6DB4B0'),
    ('TLS send callback','tls_send_callback','#A38161'),
    ('TLS receive callback','tls_receive_callback','#7288C5'),
)
NEW_B = (
    ('X25519 shared secret','x25519_shared_secret','#5C987B'),
    ('ServerHello remainder','server_hello_remaining','#8EAB63'),
    ('EncryptedExtensions remainder','encrypted_extensions_remaining','#B7A058'),
    ('ClientHello remainder','client_hello_remaining','#B57E5F'),
    ('Reply processing remainder','process_reply_remaining','#9B8EAC'),
)
APP = (('Send 1000 B (application)','app_send','#C66D4C'),
       ('Receive 1000 B (application)','app_receive','#7A58A0'))
PREP_COMPONENTS = (
    ('Trust-anchor registration / MTC authority validation','credential_load','#496985'),
    ('Landmark import','landmark_import','#6A9D78'),
    ('Trust-anchor registration','x509_verify_outside_load','#C28C4E'),
    ('Other preparation and gaps','other_preparation','#C9D0D8'),
)
PREP_FIGURE_COMPONENTS = (
    ('X25519 and ML-KEM key-share generation','A','#8265A8'),
) + PREP_COMPONENTS

# These are inclusive call spans. They are useful on their own, but may contain
# or overlap other marks and must never be added to the B stack.
NEW_MARKS = (
    ('X25519 key generation','x25519_keygen','Before connect; inclusive'),
    ('ClientHello build/send','client_hello_build_send','Within connect; inclusive'),
    ('ServerHello processing','server_hello_processing','Within connect; inclusive'),
    ('X25519 shared secret','x25519_shared_secret','Within connect; nested in ServerHello'),
    ('X.509 parse, verify and policy','x509_certificate_parse_verify_policy','Within connect; nested in Certificate'),
    ('X.509 signature hash/import/verify','x509_signature_hash_import_verify','All calls; may include CA loading before connect'),
    ('Signature verification dispatch','signature_verify_dispatch','Within connect; nested in CertificateVerify'),
    ('Signature verification API','signature_verify_api','All calls; may include CA loading before connect'),
    ('Finished transcript HMAC','finished_transcript_hmac','Within connect; inclusive'),
    ('HKDF calls','hkdf','Within connect; inclusive'),
    ('Record decryption','record_decrypt','All calls; can include application and close'),
    ('Record encryption','record_encrypt','All calls; can include application and close'),
    ('TLS send callback','tls_send_callback','All calls; can include application and close'),
    ('TLS receive callback','tls_receive_callback','All calls; can include application and close'),
)

CSV_FIELDS = {
    'certificate_processing_inclusive':'stm32_phase_certificate_processing_inclusive_energy_adjusted_estimated_j',
    'certificate_verify_processing':'stm32_op_certificate_verify_processing_energy_adjusted_estimated_j',
    'mlkem_decaps':'stm32_op_mlkem_decaps_energy_adjusted_estimated_j',
    'server_finished_processing':'stm32_op_server_finished_processing_energy_adjusted_estimated_j',
    'client_finished_build_send':'stm32_op_client_finished_build_send_energy_adjusted_estimated_j',
    'B':'stm32_phase_tls_handshake_energy_adjusted_estimated_j',
    'A':'stm32_op_ephemeral_setup_energy_adjusted_estimated_j',
    'mlkem_keygen':'stm32_op_mlkem_keygen_energy_adjusted_estimated_j',
    'app_send':'stm32_phase_application_send_1000_energy_adjusted_estimated_j',
    'app_receive':'stm32_phase_application_receive_1000_energy_adjusted_estimated_j',
    'app_total':'stm32_phase_application_inclusive_energy_adjusted_estimated_j',
}


def read_csv(path):
    with path.open(newline='') as source:
        return list(csv.DictReader(source))


def signature_sort(name):
    if name.startswith('P-'): return (0,name)
    if name.startswith('ML-DSA'): return (1,name)
    if 'SHA2' in name: return (2,name)
    if 'SHAKE' in name: return (3,name)
    return (4,name)


def matrix_campaign_ids(path):
    state=json.loads(path.read_text())
    if state.get('status')!='complete':
        raise ValueError(f'{path}: matrix is not complete')
    slots=state.get('slots',[])
    if len(slots) not in (9,36,45,48) or any(s.get('status')!='complete' or not s.get('campaign_id')
                              for s in slots):
        raise ValueError(f'{path}: expected 9, 36, 45 or 48 completed campaign slots')
    ids=[s['campaign_id'] for s in slots]
    if len(set(ids))!=len(slots):
        raise ValueError(f'{path}: duplicate campaign IDs')
    return set(ids),state['context']['firmware_sha256']


def sample_rows(level, analysis_root, matrix_ids=None, matrix_firmware=None):
    files=sorted((analysis_root/level/'captures').glob('*.csv'))
    if matrix_ids is not None:
        matched=[]
        for path in files:
            first=next(iter(read_csv(path)),None)
            if first and first['campaign_id'] in matrix_ids:
                matched.append(path)
        files=matched
    elif len(files) not in (3,12,15):
        raise ValueError(f'{level}: expected 3, 12 or 15 capture CSVs, found {len(files)}')
    if not files:
        raise ValueError(f'{level}: no captures from the selected matrix')
    rows=[]
    expected_measured=None
    for path in files:
        all_rows=read_csv(path)
        selected=[r for r in all_rows if r['phase']=='measured' and r['statistic_eligible']=='True']
        if expected_measured is None:
            expected_measured=len(selected)
        if len(selected)!=expected_measured or expected_measured not in (30,100):
            raise ValueError(f'{path.name}: expected a consistent 30 or 100 eligible measured observations')
        for row in selected:
            if row['adjustment_status']!='ESTIMATED' or row['phase_energy_status']!='ESTIMATED':
                raise ValueError(f"{row['attempt_id']}: adjusted phase energy unavailable")
            if row['group']!='X25519MLKEM768' or row['case'] not in CASES:
                raise ValueError(f"{row['attempt_id']}: unexpected group or case")
            if row['stm32_op_application_send_bytes']!='1000' or row['stm32_op_application_receive_bytes']!='1000':
                raise ValueError(f"{row['attempt_id']}: application byte count is not 1000/1000")
            values={key:float(row[field]) for key,field in CSV_FIELDS.items()}
            if not all(math.isfinite(x) and x>=0 for x in values.values()):
                raise ValueError(f"{row['attempt_id']}: missing or invalid energy")
            preparation_total=row.get('stm32_phase_pre_handshake_setup_energy_adjusted_estimated_j')
            values['pre_handshake_total']=(float(preparation_total)
                                           if preparation_total not in (None,'') else None)
            if values['pre_handshake_total'] is not None and (not math.isfinite(values['pre_handshake_total']) or
                                                                values['pre_handshake_total'] < 0):
                raise ValueError(f"{row['attempt_id']}: invalid pre-handshake preparation energy")
            if abs(values['app_send']+values['app_receive']-values['app_total'])>1e-8:
                raise ValueError(f"{row['attempt_id']}: application energy does not reconstruct")
            values['other_A']=values['A']-values['mlkem_keygen']
            if values['other_A'] < -1e-8:
                raise ValueError(f"{row['attempt_id']}: key generation exceeds preparation A")
            values['other_A']=max(0.0,values['other_A'])
            values['other_B']=values['B']-sum(values[key] for _,key,_ in FIVE)
            if values['other_B']<0:
                raise ValueError(f"{row['attempt_id']}: B components exceed B")
            values['send_duration_ms']=float(row['stm32_application_send_1000_cycle_ns'])/1e6
            values['receive_duration_ms']=float(row['stm32_application_receive_1000_cycle_ns'])/1e6
            if not math.isfinite(values['send_duration_ms']) or not math.isfinite(values['receive_duration_ms']):
                raise ValueError(f"{row['attempt_id']}: invalid application duration")
            for _,key,_ in NEW_MARKS:
                field=f'stm32_op_{key}_energy_adjusted_estimated_j'
                raw=row.get(field)
                values['mark_'+key]=(float(raw) if raw not in (None,'') else None)
                if values['mark_'+key] is not None and not (math.isfinite(values['mark_'+key]) and values['mark_'+key]>=0):
                    raise ValueError(f"{row['attempt_id']}: invalid {field}")
            values.update(campaign_id=row['campaign_id'],attempt_id=row['attempt_id'],
                          case=row['case'],signature=row['signature_profile'],
                          firmware=row['firmware_sha256'])
            rows.append(values)
    if len(rows)!=expected_measured*len(files) or len({r['firmware'] for r in rows})!=1:
        raise ValueError(f'{level}: observations must share one firmware')
    if matrix_firmware and rows[0]['firmware']!=matrix_firmware:
        raise ValueError(f'{level}: capture firmware differs from matrix checkpoint')
    return rows


def add_detailed(rows, path, required=False):
    if not path.exists():
        if required:
            raise ValueError(f'Detailed audit is missing: {path}')
        return False
    offline={(r['campaign_id'],r['attempt_id']):r for r in read_csv(path) if r['mapping']=='adjusted'}
    expected={(r['campaign_id'],r['attempt_id']) for r in rows}
    if set(offline)!=expected:
        if required:
            raise ValueError('Detailed audit does not match the selected captures')
        print(f'Ignoring unmatched detailed audit: {path}')
        return False
    active_new=[key for _,key,_ in NEW_B if any(
        o.get(key+'_energy_j') not in (None,'') for o in offline.values())]
    for row in rows:
        o=offline[(row['campaign_id'],row['attempt_id'])]
        if abs(float(o['total_B_energy_j'])-row['B'])>1e-8:
            raise ValueError(f"{row['attempt_id']}: detailed B differs from capture CSV")
        preparation = o.get('preparation_excluding_A_energy_j')
        if preparation not in (None, ''):
            row['preparation_excluding_A'] = float(preparation)
            audited_total=float(o['pre_handshake_setup_energy_j'])
            if row['pre_handshake_total'] is None:
                row['pre_handshake_total']=audited_total
            if (not math.isfinite(row['preparation_excluding_A']) or
                    row['preparation_excluding_A'] < 0 or
                    abs(row['preparation_excluding_A'] + row['A'] -
                        row['pre_handshake_total']) > 1e-8 or
                    abs(row['pre_handshake_total'] - audited_total) > 1e-8):
                raise ValueError(f"{row['attempt_id']}: pre-handshake preparation does not reconstruct")
        elif required:
            raise ValueError('Detailed audit predates exclusion of A; rebuild it without --reuse-audit')
        available = all(o.get('prep_'+key+'_energy_j') not in (None, '')
                        for _,key,_ in PREP_COMPONENTS)
        if available:
            for _,key,_ in PREP_COMPONENTS:
                row['prep_'+key] = float(o['prep_'+key+'_energy_j'])
            if (not all(math.isfinite(row['prep_'+key]) and row['prep_'+key] >= 0
                        for _,key,_ in PREP_COMPONENTS) or
                    abs(sum(row['prep_'+key] for _,key,_ in PREP_COMPONENTS) -
                        row['preparation_excluding_A']) > 1e-8):
                raise ValueError(f"{row['attempt_id']}: pre-handshake components do not reconstruct")
        elif required:
            raise ValueError('Detailed audit predates the preparation breakdown; rebuild it without --reuse-audit')
        for _,key,_ in FIVE+EXTRA:
            row['d_'+key]=float(o[key+'_energy_j'])
        for key in active_new:
            value=o.get(key+'_energy_j')
            row['d_'+key]=float(value) if value not in (None,'') else 0.0
        row['d_unattributed_B']=float(o['unattributed_B_energy_j'])
        total=(sum(row['d_'+key] for _,key,_ in FIVE+EXTRA)+
               sum(row['d_'+key] for key in active_new)+row['d_unattributed_B'])
        if abs(total-row['B'])>1e-8:
            raise ValueError(f"{row['attempt_id']}: detailed B does not reconstruct")
    return True


def configure_style():
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10.5,'svg.fonttype':'none',
                         'axes.edgecolor':'#D9E0E5','axes.labelcolor':'#273746',
                         'text.color':'#1B2A36','xtick.color':'#415261','ytick.color':'#415261',
                         'figure.facecolor':'white','axes.facecolor':'white'})


def case_offset(index, count, spacing=.34):
    return (index-(count-1)/2)*spacing


def axes_style(fig,ax,sigs,ylim,cases,enlarged=False):
    if enlarged:
        ax.set_ylabel('Estimated energy (mJ)',fontsize=12.5,labelpad=5)
    else:
        ax.set_ylabel('Estimated energy (mJ)',labelpad=10)
    ax.set_ylim(0,ylim)
    ax.set_axisbelow(True)
    ax.yaxis.grid(True,color='#E7EBEF',linewidth=.8)
    ax.spines[['top','right','bottom']].set_visible(False)
    ax.tick_params(axis='x',length=0,pad=43)
    if enlarged:
        ax.tick_params(axis='x',labelsize=12)
        ax.tick_params(axis='y',labelsize=11.5)
    ax.yaxis.set_major_formatter(FuncFormatter(lambda x,_:f'{x:.0f}'))
    ax.set_xticks([i*1.55 for i in range(len(sigs))],
                  [s.replace('/',' / ').replace('SLH-DSA-','SLH-DSA\n') for s in sigs])
    ax.set_xlim(-.67,(len(sigs)-1)*1.55+.67)
    case_labels={'x509':'X.509','mtc-standalone':'Standalone','mtc-landmark':'Landmark'}
    for i in range(len(sigs)):
        for j,case in enumerate(cases):
            ax.text(i*1.55+case_offset(j,len(cases),.44 if enlarged else .34),-.035,
                    case_labels[case],
                    ha='center',va='top',fontsize=9.5 if enlarged else 8.3,weight='bold',
                    color=CASE_COLORS[CASES.index(case)],transform=ax.get_xaxis_transform())
    fig.subplots_adjust(left=.08,right=.98,top=.78,bottom=.25)


def grouped(rows):
    groups=defaultdict(list)
    for row in rows:
        groups[(row['signature'],row['case'])].append(row)
    sigs=sorted({r['signature'] for r in rows},key=signature_sort)
    cases=tuple(case for case in CASES if any(r['case']==case for r in rows))
    counts={len(v) for v in groups.values()}
    if (cases not in (('x509',),CASES) or not 1<=len(sigs)<=4 or
            set(groups)!={(sig,case) for sig in sigs for case in cases} or
            not counts.issubset({30,60,100}) or
            (cases==('x509',) and (len(sigs)!=3 or
             any(not sig.startswith(('ML-DSA-','SLH-DSA-')) for sig in sigs) or
             any(len(v)!=30 for v in groups.values()))) or
            (cases==CASES and any(len(group)!=(60 if len(rows)==450 and
             case=='x509' and sig.startswith(('ML-DSA-','SLH-DSA-')) else
             100 if len(rows)==1200 else 30)
             for (sig,case),group in groups.items()))):
        raise ValueError('Expected 3 PQ X.509, 12 baseline, or 15 base-plus-repeat campaigns')
    return sigs,groups,cases


def cohort_label(rows, groups):
    campaigns=len({r['campaign_id'] for r in rows})
    label = f'{campaigns} campaigns, {len(groups)} configurations'
    if len(rows) == 450:
        return label + ' · PQ X.509: 60 attempts; others: 30'
    return label + f' · {len(rows)//campaigns} attempts each'


def save(fig,out,name):
    for ext in ('png','svg','pdf'):
        fig.savefig(out/(name+'.'+ext),dpi=220,facecolor='white',bbox_inches='tight')
    plt.close(fig)


def group_detailed_handshake(rows):
    """Combine exclusive audited intervals per observation before averaging."""
    groups = {
        'g_certificate': ('certificate_processing_inclusive',),
        'g_certificate_verify': ('certificate_verify_processing',),
        'g_key_establishment': ('mlkem_decaps', 'x25519_shared_secret', 'hkdf'),
        'g_record_decrypt': ('record_decrypt',),
        'g_transport_callbacks': ('tls_send_callback', 'tls_receive_callback'),
        'g_hello_finished': ('client_hello_remaining', 'server_hello_remaining',
                             'encrypted_extensions_remaining', 'process_reply_remaining',
                             'server_finished_processing', 'client_finished_build_send'),
    }
    for row in rows:
        for target, operations in groups.items():
            # Some of the newer message spans are absent in older audits.
            row[target] = sum(row['d_'+operation] for operation in operations
                              if 'd_'+operation in row)
        grouped_B = sum(row[target] for target in groups) + row['d_unattributed_B']
        if abs(grouped_B - row['B']) > 1e-8:
            raise ValueError(f"{row['attempt_id']}: grouped B does not reconstruct")


def stacked(rows,level,out,detailed=False):
    sigs,groups,cases=grouped(rows)
    fig,ax=plt.subplots(figsize=(15.5,8.4))
    subtitle=f'Adjusted estimate · {cohort_label(rows,groups)} · ±1 SD of the displayed total'
    roman_level={'L1':'I','L3':'III','L5':'V'}[level]
    if not detailed:
        fig.text(.5,.965,f'TLS Handshake and 1000-byte transfer · Level {roman_level}',fontsize=18,weight='bold',ha='center',va='top')
  #  fig.text(.08,.925,subtitle,fontsize=10.2,color='#4A5A68',ha='left',va='top')
    if detailed:
        group_detailed_handshake(rows)
        components = [
            ('Certificate processing', 'g_certificate', '#3D70A3'),
            ('CertificateVerify processing', 'g_certificate_verify', '#E39A45'),
            ('Hybrid key establishment', 'g_key_establishment', '#32935D'),
            ('TLS record decryption', 'g_record_decrypt', '#2A9CC2'),
            ('TLS transport callbacks', 'g_transport_callbacks', '#A63365'),
            ('Handshake message handling', 'g_hello_finished', '#A575B5'),
            ('Unattributed handshake', 'd_unattributed_B', '#C9D0D8'),
            ('Application data (1000 B each way)', 'app_total', '#C66D4C'),
        ]
    else:
        components=list(FIVE)+[('Other B intervals','other_B','#C9D0D8')]
        components+=list(APP)
    maximum=max((r['B']+r['app_total'])*1000 for r in rows)
    ymax=math.ceil(maximum*1.14/50)*50
    axes_style(fig,ax,sigs,ymax,cases,enlarged=detailed)
    for i,sig in enumerate(sigs):
        for j,case in enumerate(cases):
            group=groups[(sig,case)]
            x=i*1.55+case_offset(j,len(cases),.44 if detailed else .34)
            bottom=0.0
            b_mean=stats.mean(r['B']*1000 for r in group)
            for label,key,color in components:
                value=stats.mean(r[key]*1000 for r in group)
                ax.bar(x,value,.29,bottom=bottom,color=color,edgecolor='white',linewidth=.4,
                       label=label if i==0 and j==0 and not (detailed and key=='d_unattributed_B') else None)
                bottom+=value
                if key in ('other_B','d_unattributed_B'):
                    if abs(bottom-b_mean)>1e-7: raise ValueError('B stack mismatch')
                    ax.plot([x-.145,x+.145],[bottom,bottom],color='#243440',linewidth=1.5,zorder=5)
            totals=[(r['B']+r['app_total'])*1000 for r in group]
            if abs(bottom-stats.mean(totals))>1e-7: raise ValueError('Total stack mismatch')
            ax.errorbar(x,bottom,yerr=stats.stdev(totals),fmt='none',color='#25323D',capsize=3,linewidth=1)
            ax.text(x,bottom+ymax*.014,f'{bottom:.1f}'.replace('.',','),ha='center',fontsize=10.5 if detailed else 9.2)
    fig.legend(loc='upper center',bbox_to_anchor=(.5,.85 if detailed else .885),ncol=4 if detailed else 5,
               frameon=False,fontsize=10.5 if detailed else (8.8 if len(components)>12 else 9.1),
               columnspacing=1.0,handlelength=1.5)
    #fig.text(.08,.045,'The dark line marks the end of B. The upper segments are application send and receive, after the handshake.',
    #         fontsize=9.5,color='#4A5A68')
    #fig.text(.08,.023,'The height adds separate windows, not a continuous integral. Receive energy belongs to the measured STM32, not the entire network.',
    #         fontsize=9.5,color='#4A5A68')
    name=f'tls_plus_application_{level}'+('_detailed' if detailed else '')
    save(fig,out,name)



def preparation_figure(rows,level,out):
    if not all('preparation_excluding_A' in row and
               all('prep_'+key in row for _,key,_ in PREP_COMPONENTS) for row in rows):
        return False
    sigs,groups,cases=grouped(rows)
    fig,ax=plt.subplots(figsize=(15.5,7.5))
    roman_level={'L1':'I','L3':'III','L5':'V'}[level]
    #fig.text(.5,.965,f'Handshake Setup · Level {roman_level}',fontsize=18,weight='bold',ha='center',va='top')
    #fig.text(.08,.925,f'time_ready to connect_begin, including key-share setup · {cohort_label(rows,groups)} · mean ± sample SD',
     #        fontsize=10.2,color='#4A5A68',ha='left',va='top')
    summaries=[]
    for sig in sigs:
        for case in cases:
            group=groups[(sig,case)]
            values=[r['pre_handshake_total']*1000 for r in group]
            summaries.append((sig,case,group,stats.mean(values),stats.stdev(values)))
    maximum=max(mean+sd for _,_,_,mean,sd in summaries)
    ymax=max(1,math.ceil(maximum*1.22/10)*10)
    axes_style(fig,ax,sigs,ymax,cases,enlarged=True)
    data=[]
    for sig,case,group,mean,sd in summaries:
        x=sigs.index(sig)*1.55+case_offset(cases.index(case),len(cases),.44)
        bottom=0.0
        for label,key,color in PREP_FIGURE_COMPONENTS:
            values=[r[key if key == 'A' else 'prep_'+key]*1000 for r in group]
            part_mean=stats.mean(values)
            ax.bar(x,part_mean,.29,bottom=bottom,color=color,edgecolor='white',linewidth=.4,
                   label=label if sig==sigs[0] and case==cases[0] and key!='other_preparation' else None)
            bottom+=part_mean
            data.append(dict(level=level,signature_profile=sig,case=case,n=len(group),
                             campaign_count=len({r['campaign_id'] for r in group}),
                             component='key_share_setup' if key == 'A' else key,
                             mean_mj=part_mean,sample_sd_mj=stats.stdev(values),
                             total_mean_mj=mean,total_sample_sd_mj=sd))
        if abs(bottom-mean)>1e-7:
            raise ValueError('Pre-handshake stack does not reconstruct')
        ax.errorbar(x,mean,yerr=sd,fmt='none',color='#25323D',capsize=3,linewidth=1)
        ax.text(x,mean+sd+ymax*.014,f'{mean:.2f}',ha='center',va='bottom',fontsize=10.5,color='#1B2A36')
    fig.legend(loc='upper center',bbox_to_anchor=(.5,.82),ncol=4,frameon=False,fontsize=10.5,
               columnspacing=1.0,handlelength=1.5)
    #fig.text(.08,.045,'Key-share setup includes X25519 and ML-KEM key generation. Components are disjoint; other includes gaps.',
     #        fontsize=9.5,color='#4A5A68')
    save(fig,out,f'pre_handshake_preparation_{level}')
    with (out/f'pre_handshake_preparation_data_{level}.csv').open('w',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=list(data[0]))
        writer.writeheader();writer.writerows(data)
    return True


def application_zoom(rows,level,out):
    sigs,groups,cases=grouped(rows)
    fig,ax=plt.subplots(figsize=(15.5,7.5))
    fig.text(.08,.965,f'1000-byte application transfer · {level}',fontsize=18,weight='bold',ha='left',va='top')
    fig.text(.08,.925,f'After connect_end · {cohort_label(rows,groups)} · send and receive · adjusted estimate · ±1 SD of their sum',
             fontsize=10.2,color='#4A5A68',ha='left',va='top')
    ymax=math.ceil(max(r['app_total'] for r in rows)*1000*1.16/2)*2
    axes_style(fig,ax,sigs,ymax,cases)
    for i,sig in enumerate(sigs):
        for j,case in enumerate(cases):
            group=groups[(sig,case)];x=i*1.55+case_offset(j,len(cases))
            send=stats.mean(r['app_send']*1000 for r in group)
            recv=stats.mean(r['app_receive']*1000 for r in group)
            ax.bar(x,send,.29,color=APP[0][2],label='Send 1000 B' if i==0 and j==0 else None)
            ax.bar(x,recv,.29,bottom=send,color=APP[1][2],label='Receive 1000 B' if i==0 and j==0 else None)
            totals=[r['app_total']*1000 for r in group]
            ax.errorbar(x,send+recv,yerr=stats.stdev(totals),fmt='none',color='#25323D',capsize=2,linewidth=.8)
            ax.text(x,send+recv+ymax*.012,f'{send+recv:.2f}'.replace('.',','),ha='center',fontsize=9)
    fig.legend(loc='upper left',bbox_to_anchor=(.075,.86),ncol=2,frameon=False,fontsize=10)
    fig.text(.08,.045,'These are application windows after the handshake. Each attempt records 1000 bytes sent and 1000 bytes received.',
             fontsize=9.5,color='#4A5A68')
    save(fig,out,f'application_1000B_{level}')



def component_figures(rows, level, out, detailed=False):
    """One standalone figure per measured stage, using per-attempt SDs."""
    sigs, groups, cases = grouped(rows)
    specs = [
        ('Key-share preparation (inclusive)', 'A', 'key_share_preparation', 'Preparation A'),
        ('ML-KEM key generation', 'mlkem_keygen', 'mlkem_keygen', 'Within preparation A'),
        ('Other key-share preparation', 'other_A', 'other_key_share_preparation', 'Preparation A minus ML-KEM key generation'),
    ]
    specs += [(label, key, key, 'TLS handshake window B') for label,key,_ in FIVE]
    specs.append(('Other handshake energy after five stages', 'other_B',
                  'other_handshake_five_stage', 'Five-stage complement within B'))
    specs += [(label, key, key, 'After TLS connect_end') for label,key,_ in APP]
    for label,key,scope in NEW_MARKS:
        field='mark_'+key
        if any(r[field] is not None for r in rows):
            specs.append((label,field,key+'_inclusive',
                          scope+'; may overlap other figures'))
    if detailed:
        specs += [(label, 'd_'+key, key+'_exclusive',
                   'Exclusive interval within B; earlier categories subtracted')
                  for label,key,_ in EXTRA+NEW_B if 'd_'+key in rows[0]]
        specs.append(('Unattributed handshake energy', 'd_unattributed_B',
                      'unattributed_B_detailed', 'Uncovered intervals within B'))
    data=[]
    for label,key,slug,scope in specs:
        fig,ax=plt.subplots(figsize=(13.8,7.0))
        fig.text(.08,.96,f'{label} · {level}',fontsize=18,weight='bold',ha='left',va='top')
        fig.text(.08,.92,f'{scope} · adjusted estimate · {cohort_label(rows,groups)} · mean ± sample SD',
                 fontsize=10,color='#4A5A68',ha='left',va='top')
        available=[[r[key]*1000 for r in group if r[key] is not None]
                   for group in groups.values()]
        complete=[values for values,group in zip(available,groups.values()) if len(values)==len(group)]
        if not complete:
            continue
        ymax=max(stats.mean(values)+stats.stdev(values) for values in complete)
        axis_max=max(ymax*1.20,0.01)
        axes_style(fig,ax,sigs,axis_max,cases)
        ax.yaxis.set_major_formatter(FuncFormatter(
            lambda value,_: f'{value:.3f}' if axis_max < 1 else
                            f'{value:.1f}' if axis_max < 10 else f'{value:.0f}'))
        for i,sig in enumerate(sigs):
            for j,case in enumerate(cases):
                group=groups[sig,case]
                values=[r[key]*1000 for r in group if r[key] is not None]
                if len(values)!=len(group):
                    data.append(dict(level=level,component=slug,scope=scope,
                                     signature_profile=sig,case=case,n=len(values),
                                     campaign_count=len({r['campaign_id'] for r in group}),
                                     mean_mj=None,sample_sd_mj=None,status='UNAVAILABLE'))
                    continue
                mean,sd=stats.mean(values),stats.stdev(values)
                x=i*1.55+case_offset(j,len(cases))
                ax.bar(x,mean,.29,color=CASE_COLORS[CASES.index(case)],edgecolor='white',linewidth=.4)
                ax.errorbar(x,mean,yerr=sd,fmt='none',color='#25323D',capsize=3,linewidth=1)
                value_label = ('0' if mean == 0 else f'{mean:.2f}' if mean >= 1
                               else f'{mean:.3f}' if mean >= 0.01 else f'{mean:.2g}')
                ax.text(x,mean+sd+axis_max*.012,value_label,ha='center',va='bottom',
                        fontsize=8.3,color='#1B2A36')
                data.append(dict(level=level,component=slug,scope=scope,
                                 signature_profile=sig,case=case,n=len(values),
                                 campaign_count=len({r['campaign_id'] for r in group}),
                                 mean_mj=mean,sample_sd_mj=sd,status='AVAILABLE'))
        save(fig,out,f'component_{slug}_{level}')
    with (out/f'component_data_{level}.csv').open('w',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=list(data[0]))
        writer.writeheader();writer.writerows(data)
    return len(specs)


def write_data(rows,level,out):
    sigs,groups,cases=grouped(rows)
    keys=('B','app_send','app_receive','app_total','other_B')
    fields=['level','signature_profile','case','n','campaign_count','firmware_sha256']
    for key in keys:fields += [key+'_mean_mj',key+'_sd_mj']
    for key in ('send_duration_ms','receive_duration_ms'):
        fields += [key+'_mean',key+'_sd']
    with (out/f'figure_data_{level}.csv').open('w',newline='') as stream:
        writer=csv.DictWriter(stream,fields);writer.writeheader()
        for sig in sigs:
            for case in cases:
                group=groups[(sig,case)]
                item=dict(level=level,signature_profile=sig,case=case,n=len(group),
                          campaign_count=len({r['campaign_id'] for r in group}),
                          firmware_sha256=group[0]['firmware'])
                for key in keys:
                    vals=[r[key]*1000 for r in group]
                    item[key+'_mean_mj']=stats.mean(vals)
                    item[key+'_sd_mj']=stats.stdev(vals)
                for key in ('send_duration_ms','receive_duration_ms'):
                    vals=[r[key] for r in group]
                    item[key+'_mean']=stats.mean(vals)
                    item[key+'_sd']=stats.stdev(vals)
                writer.writerow(item)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    selection=parser.add_mutually_exclusive_group(required=True)
    selection.add_argument('--level',choices=('L1','L3','L5'))
    selection.add_argument('--all',action='store_true')
    parser.add_argument('--analysis-root',type=Path,default=DEFAULT_ANALYSIS)
    parser.add_argument('--matrix-state',type=Path,
                        help='Completed matrix checkpoint; select its campaign IDs and ignore older CSVs')
    parser.add_argument('--output-root',type=Path,default=PROJECT/'artifacts/analysis/derived/outputs')
    parser.add_argument('--detailed-root',type=Path,
                        help='Directory containing energy_offline_<level>; defaults to parent of --output-root')
    parser.add_argument('--run-label',default=date.today().strftime('%Y%m%d'),
                        help='Suffix for output folders, e.g. 20261031 or experiment-2')
    figure=parser.add_mutually_exclusive_group()
    figure.add_argument('--only-tls-detailed',action='store_true',
                        help='Reuse the saved detailed audit and regenerate only tls_plus_application_<level>_detailed')
    figure.add_argument('--only-preparation',action='store_true',
                        help='Reuse the saved detailed audit and regenerate only pre_handshake_preparation_<level>')
    args=parser.parse_args()
    configure_style()
    matrix_ids,matrix_firmware=(matrix_campaign_ids(args.matrix_state)
                                if args.matrix_state else (None,None))
    for level in (('L1','L3','L5') if args.all else (args.level,)):
        rows=sample_rows(level,args.analysis_root,matrix_ids,matrix_firmware)
        out=args.output_root/f'consumo-{level}-1000B-{args.run_label}'
        detailed_root=args.detailed_root or args.output_root.parent
        detailed_path=detailed_root/('energy_offline_'+level.lower())/'observations.csv'
        if args.only_tls_detailed or args.only_preparation:
            add_detailed(rows,detailed_path,required=True)
            out.mkdir(parents=True,exist_ok=True)
            if args.only_tls_detailed:
                stacked(rows,level,out,detailed=True)
                print(f'{level}: regenerated only the detailed TLS-plus-application figure in {out}')
            else:
                if not preparation_figure(rows,level,out):
                    raise ValueError(f'{level}: saved audit lacks the preparation breakdown')
                print(f'{level}: regenerated only the pre-handshake preparation figure in {out}')
            continue
        out.mkdir(parents=True,exist_ok=True)
        stacked(rows,level,out)
        application_zoom(rows,level,out)
        detailed=add_detailed(rows,detailed_path,required=args.detailed_root is not None)
        if detailed:
            stacked(rows,level,out,detailed=True)
            preparation_figure(rows,level,out)
        component_figures(rows,level,out,detailed=detailed)
        write_data(rows,level,out)
        print(f'{level}: {len({r["campaign_id"] for r in rows})} campaigns, {len(grouped(rows)[1])} configurations, {len(rows)} observations, '
              f'detailed audit {"used" if detailed else "not used"}, figures in {out}')


if __name__=='__main__':
    main()
