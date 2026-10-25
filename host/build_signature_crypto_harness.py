"""Build native verification-only evidence; never flash or start TLS/hardware."""
import argparse
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():parser.error('Output exists; choose a new path')
    args.output.mkdir(parents=True)
    crypto=('aes asn coding ecc error hash hmac integer kdf memory random sha256 sha3 sha512 sp_int signature wc_encrypt wc_mldsa wc_slhdsa wc_mlkem wc_mlkem_poly wc_port wolfmath').split()
    mtc=('mtc_merkle mtc_codec mtc_auth mtc_credential mtc_signature mtc_landmark mtc_landmark_credential test_mtc_merkle test_mtc_codec test_mtc_auth test_mtc_credential').split()
    project=ROOT/'firmware/wolfSSL_TLS13'
    command=['cc','-std=c11','-O1','-ffunction-sections','-fdata-sections',
             '-Wl,-dead_strip' if sys.platform=='darwin' else '-Wl,--gc-sections',
             '-DWOLFSSL_USER_SETTINGS','-D_GNU_SOURCE',
             '-include',str(ROOT/'host/signature_harness_stubs.h'),
             '-I'+str(ROOT/'third_party/wolfssl'),'-I'+str(project/'Core/Inc'),'-I'+str(project/'mtc_core'),
             '-I'+str(project/'tls13_lab')]
    command += [str(ROOT/'third_party/wolfssl/wolfcrypt/src'/(name+'.c')) for name in crypto]
    command += [str(project/'mtc_core'/(name+'.c')) for name in mtc]
    command += [str(ROOT/'host/signature_crypto_harness.c'),'-o',str(args.output/'verify')]
    with (args.output/'build.log').open('x') as output:
        built=subprocess.run(command,stdout=output,stderr=subprocess.STDOUT,timeout=300)
    print('Build log: '+str(args.output/'build.log'));return built.returncode


if __name__=='__main__':raise SystemExit(main())
