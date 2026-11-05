#!/usr/bin/env python3
"""Rebuild the offline detailed audit and figures for L1, L3 and/or L5.

Requires campaign capture CSVs plus the referenced host JSON, PCAP, current
samples, capture metadata, campaign JSON and archived synchronization fit.
Performs read-only analysis of the STM32 checkout and writes derived outputs
under --output-root. Never builds, flashes, starts TLS or runs hardware.
"""
import argparse
from datetime import date
from pathlib import Path
import subprocess
import sys

HERE=Path(__file__).resolve().parent
DEFAULT_ANALYSIS=HERE.parent/'artifacts/analysis'


def run(args):
    print('+',' '.join(map(str,args)),flush=True)
    subprocess.run(list(map(str,args)),check=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    selection=parser.add_mutually_exclusive_group(required=True)
    selection.add_argument('--level',choices=('L1','L3','L5'))
    selection.add_argument('--all',action='store_true')
    parser.add_argument('--analysis-root',type=Path,default=DEFAULT_ANALYSIS,
                        help='Directory containing L1/L3/L5/captures campaign CSVs')
    parser.add_argument('--output-root',type=Path,default=HERE.parent/'artifacts/analysis/derived',
                        help='Separate directory for derived energy_offline_* and outputs/')
    parser.add_argument('--plot-python',type=Path,default=Path('/usr/local/bin/python3'),
                        help='Python interpreter with matplotlib installed')
    parser.add_argument('--run-label',default=date.today().strftime('%Y%m%d'))
    parser.add_argument('--reuse-audit',action='store_true',
                        help='Use existing observations.csv; still revalidate PCAPs and regenerate summaries/plots')
    args=parser.parse_args()
    levels=('L1','L3','L5') if args.all else (args.level,)
    args.output_root.mkdir(parents=True,exist_ok=True)
    for level in levels:
        common=['--level',level,'--analysis-root',args.analysis_root,'--output-root',args.output_root]
        if not args.reuse_audit:
            run([sys.executable,HERE/'energy_offline.py',*common])
        run([sys.executable,HERE/'summarize_energy_offline.py',*common])
        run([args.plot_python,HERE/'build_energy_figures.py',
             '--level',level,'--analysis-root',args.analysis_root,
             '--detailed-root',args.output_root,
             '--output-root',args.output_root/'outputs',
             '--run-label',args.run_label])


if __name__=='__main__':
    main()
