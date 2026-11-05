#!/usr/bin/env python3
"""Plot paired setup, TLS and transaction energy for ML-DSA fallback cases."""
import argparse
import csv
import math
from pathlib import Path
import statistics

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

LEVELS = {'L1': 'ML-DSA-44', 'L3': 'ML-DSA-65', 'L5': 'ML-DSA-87'}
CASES = (
    ('x509', 'X.509'),
    ('mtc-landmark', 'Landmark'),
    ('mtc-standalone', 'Standalone'),
    ('mtc-landmark-expired', 'A1.1\nexpired'),
    ('mtc-landmark-corrupted', 'A1.2\ncorrupted'),
    ('mtc-coverage-reconnect', 'A2\ncoverage'),
    ('mtc-reconnect', 'A3\nselection'),
)
PREP = 'stm32_phase_pre_handshake_setup_energy_adjusted_estimated_j'
TLS = 'stm32_phase_tls_handshake_energy_adjusted_estimated_j'


def read_level(folder, signature, count):
    groups = {}
    for path in sorted(folder.glob('*-captures.csv')):
        with path.open(newline='') as source:
            rows = list(csv.DictReader(source))
        if not rows or rows[0].get('signature_profile') != signature:
            continue
        case = rows[0].get('case')
        if case not in dict(CASES) or case in groups:
            raise ValueError(f'{path}: unknown or repeated ML-DSA case {case}')
        selected = [row for row in rows if row['phase']=='measured']
        if (len(selected) != count or
                any(row.get('statistic_eligible')!='True' or
                    row.get('analysis_status')!='PASS' or
                    row.get('adjustment_status')!='ESTIMATED' or
                    row.get('phase_energy_status')!='ESTIMATED' or
                    row.get('case')!=case or row.get('signature_profile')!=signature or
                    row.get('campaign_id')!=rows[0]['campaign_id']
                    for row in selected)):
            raise ValueError(f'{path}: incomplete or mixed measured attempts')
        values = []
        for row in selected:
            try:
                prep, tls = float(row[PREP])*1000, float(row[TLS])*1000
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError(f"{row['attempt_id']}: missing adjusted phase energy") from exc
            if not all(math.isfinite(v) and v>=0 for v in (prep,tls)):
                raise ValueError(f"{row['attempt_id']}: invalid adjusted phase energy")
            values.append((prep,tls,prep+tls))
        groups[case] = {'campaign_id':rows[0]['campaign_id'], 'values':values}
    missing = [case for case,_ in CASES if case not in groups]
    if missing:
        raise ValueError(f'{signature}: missing cases: {", ".join(missing)}')
    return groups


def figure(level, signature, groups, out):
    summaries = []
    for case,label in CASES:
        item = groups[case]
        row = {'level':level, 'signature_profile':signature, 'case':case,
               'campaign_id':item['campaign_id'], 'n':len(item['values'])}
        for index, metric in enumerate(('pre_handshake_setup','tls_handshake','paired_total')):
            samples=[values[index] for values in item['values']]
            row[metric+'_mean_mj']=statistics.mean(samples)
            row[metric+'_sample_stdev_mj']=statistics.stdev(samples)
        summaries.append(row)
    out.mkdir(parents=True,exist_ok=True)
    with (out/f'mldsa_special_energy_{level}.csv').open('w',newline='') as stream:
        writer=csv.DictWriter(stream,summaries[0].keys())
        writer.writeheader();writer.writerows(summaries)
    fig,axes=plt.subplots(1,3,figsize=(16,5.5),layout='constrained')
    titles=(('pre_handshake_setup','Setup before first TLS connection'),
            ('tls_handshake','TLS connection, including retry'),
            ('paired_total','Setup + TLS connection'))
    colors=['#263B53','#2D7058','#8A4B26','#B86A3B','#B86A3B','#A575B5','#A575B5']
    for ax,(metric,title) in zip(axes,titles):
        means=[row[metric+'_mean_mj'] for row in summaries]
        deviations=[row[metric+'_sample_stdev_mj'] for row in summaries]
        bars=ax.bar(range(len(CASES)),means,color=colors,width=.72,
                    yerr=deviations,capsize=2,error_kw={'elinewidth':.8})
        ax.set_title(title)
        ax.set_ylabel('Estimated energy (mJ)')
        ax.set_xticks(range(len(CASES)),[label for _,label in CASES],fontsize=8)
        ax.set_ylim(0,max(m+s for m,s in zip(means,deviations))*1.16)
        ax.yaxis.grid(True,color='#E7EBEF',linewidth=.7)
        ax.set_axisbelow(True)
        for bar,mean,sd in zip(bars,means,deviations):
            ax.text(bar.get_x()+bar.get_width()/2,mean+sd, f'{mean:.2f}',
                    ha='center',va='bottom',fontsize=7)
    fig.suptitle(f'{signature}: baseline and successful fallback scenarios (n={summaries[0]["n"]} each)')
    fig.text(.5,-.005,'Error bars: sample standard deviation. A2 and A3 include both TLS attempts; totals use paired observations.',
             ha='center',fontsize=9)
    for suffix in ('png','svg','pdf'):
        fig.savefig(out/f'mldsa_special_energy_{level}.{suffix}',dpi=220,bbox_inches='tight')
    plt.close(fig)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--analysis-root',type=Path,required=True,
                        help='Frozen matrix inputs containing L1/L3/L5/captures')
    parser.add_argument('--output-root',type=Path,required=True)
    parser.add_argument('--handshakes',type=int,required=True)
    args=parser.parse_args(argv)
    if args.handshakes<2:
        parser.error('--handshakes must be at least 2')
    for level,signature in LEVELS.items():
        groups=read_level(args.analysis_root/level/'captures',signature,args.handshakes)
        figure(level,signature,groups,args.output_root/'mldsa-special')
    print('ML-DSA special figures: '+str(args.output_root/'mldsa-special'))


if __name__=='__main__':
    main()
