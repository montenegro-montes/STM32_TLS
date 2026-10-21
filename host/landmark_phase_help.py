#!/usr/bin/env python3
"""Display pending board validation steps; no serial, Docker or verifier calls."""
import argparse
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def section(title):
    print('\n'+'='*72+'\n  '+title+'\n'+'='*72)
def phase_instructions():
    section('PENDING VALIDATION - current source tree')
    print('  Firmware mode and network menu scenario are different selectors.')
    print('  Build Release and flash manually for each firmware mode/group.')
    print('  No tests are started by this help command. Suggested order:')
    print('    1. Mode 8: rerun offline adapter/standalone regressions after parser extraction.')
    print('    2. Modes 2/3: classical and hybrid X.509 regression through current wrappers.')
    print('    3. Mode 9, P-256: menu scenario 7, first real standalone MTC handshake.')
    print('    4. Mode 9, hybrid: menu scenario 8, separate MTC_NETWORK_HYBRID build.')
    print('    5. Mode 10: offline landmark store/membership, 440 planned checks.')
    print('    6. Mode 11: offline complete landmark credential, 1308 planned checks.')
    print('    7. Mode 12: offline landmark TLS adapter, 11 planned cases plus regressions.')
    print('    8. Mode 13, P-256: menu scenario 9, first landmark TLS handshake.')
    print('    9. Mode 13, hybrid: menu scenario 10, separate hybrid build.')
    print('  Modes 8/10/11/12 need no host or bridge. Modes 9/13 need the matching key.')
    print('  Mode 9 remains selected. Earlier screenshots do not validate revised source.')
    print('  Mode 13 landmark TLS needs board validation; energy remains later work.')
    print('  Mode 12/13 procedure: '+str(ROOT/'docs/mtc-landmark-tls-step.md'))
    print('  Full checklist: '+str(ROOT/'docs/pending-validation.md'))
def mtc_landmark_credential_instructions():
    section('COMPLETE LANDMARK CREDENTIAL - offline firmware mode 11')
    print('  Project: '+str(ROOT/'firmware/wolfSSL_TLS13'))
    print('  Set LAB_RUN_TLS13 11; clean/build Release and flash manually.')
    print('  Break at __NOP() after test_mtc_landmark_credential_run(). Reset/resume once.')
    print('  No host, Docker, bridge, live clock or Enter permission is required.')
    print('  Expected debugger results only; never assign these values:')
    metadata=json.loads((ROOT/'docs/mtc-landmark-credential-vectors.json').read_text())
    for name,value in (('mtc_lc_done',1),('mtc_lc_passed',1),('mtc_lc_result',0),
                       ('mtc_lc_checks',metadata['expected_checks']),('mtc_lc_failures',0),
                       ('mtc_lc_first_failure',0),('mtc_lc_regression_result',0),('mtc_lc_auth_result',0)):
        print(f'    {name:<30} = {value}')
    print('  Mode 10 and all earlier offline regressions run first and must pass.')
    print('  On failure save mtc_lc_actual, mtc_lc_expected, mtc_lc_first_failure,')
    print('  mtc_lc_failure_phase and mtc_lc_failure_vector before resetting.')
    print('  Landmark success signer_mask=0 means root-store trust, no leaf cosignatures.')
    print('  This is not a TLS, actual negotiation, CertificateVerify or Finished test.')
    print('  Procedure: '+str(ROOT/'docs/mtc-landmark-credential-step.md'))
def mtc_landmark_tls_instructions():
    section('LANDMARK TLS - offline mode 12, network mode 13')
    print('  Project: '+str(ROOT/'firmware/wolfSSL_TLS13'))
    print('  First set LAB_RUN_TLS13 12, clean/build Release, flash and break after')
    print('  test_mtc_tls_landmark_run(). Expected: mtc_tl_done=1, mtc_tl_passed=1,')
    print('  mtc_tl_result=0, mtc_tl_completed=11, mtc_tl_checks=206, failures=0.')
    print('  Mode 12 needs no host, bridge or Docker and reruns earlier offline modes.')
    print('  Then set LAB_RUN_TLS13 13, build/flash the chosen P-256 or hybrid call.')
    print('  Menu scenarios 9/10 run the matching landmark server with live UTC.')
    print('  Inspect mtc_net_profile=2, landmark store result=0, native')
    print('  CertificateVerify/Finished, selected group and application result.')
    print('  Full procedure: '+str(ROOT/'docs/mtc-landmark-tls-step.md'))
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--landmark-credential',action='store_true',help='show mode-11 details')
    parser.add_argument('--landmark-tls',action='store_true',help='show modes 12/13')
    args=parser.parse_args()
    if args.landmark_tls:mtc_landmark_tls_instructions()
    elif args.landmark_credential:mtc_landmark_credential_instructions()
    else:phase_instructions()
if __name__=='__main__':main()
