"""Build the existing CubeIDE Release configuration in an isolated output tree."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='new output directory; existing files are never replaced')
    parser.add_argument('--toolchain', type=Path, help='directory containing arm-none-eabi-gcc')
    parser.add_argument('--signature-fixtures',type=Path,help='isolated bundle containing the public signature_fixture_profiles.h')
    parser.add_argument('--lab-mode',choices=('9','12','13','14','15','16'),default='14',
                        help='9=Standalone network, 12=offline Landmark, 13=Landmark network, '
                             '14=TLS campaign, 15=isolated client crypto benchmark, '
                             '16=Landmark absent before CH')
    parser.add_argument('--instrumentation',choices=('on','off'),default='on',
                        help='enable/disable detailed RAM spans; coarse trace stays enabled in both builds')
    parser.add_argument('--uart-rx-capacity',type=int,choices=(16384,65536),default=65536,
                        help='UART RX ring bytes; 16 KiB is experimental and limited to MTC network modes')
    args = parser.parse_args()
    if args.uart_rx_capacity!=65536 and args.lab_mode not in ('9','13','16'):
        parser.error('16 KiB UART RX is only supported for MTC network modes 9, 13 and 16')
    source = ROOT/'firmware/wolfSSL_TLS13'
    required_hooks={
        'src/tls13.c':'LAB_SCOPE(lab_scope, LAB_M_CV,',
        'src/internal.c':'LAB_SCOPE(lab_scope, LAB_M_ECDHE_KEYGEN,',
        'wolfcrypt/src/asn.c':'LAB_SCOPE(lab_scope, LAB_M_X509_SIGNATURE,',
        'wolfcrypt/src/ecc.c':'LAB_SCOPE(lab_scope, LAB_M_SIGNATURE,',
        'wolfcrypt/src/wc_mlkem.c':'LAB_SCOPE(lab_scope, LAB_M_MLKEM_KEYGEN,',
        'wolfcrypt/src/wc_mldsa.c':'LAB_SCOPE(lab_scope, LAB_M_SIGNATURE,',
        'wolfcrypt/src/wc_slhdsa.c':'LAB_SCOPE(lab_scope, LAB_M_SIGNATURE,'}
    missing=[name for name,marker in required_hooks.items()
             if marker not in (ROOT/'third_party/wolfssl'/name).read_text()]
    if missing:
        parser.error('Detailed wolfSSL hooks missing: '+', '.join(missing)+
                     '. Apply patches/wolfssl-detailed-metrics.patch as documented before building.')
    generated = source/'Release'
    if not (generated/'makefile').is_file():
        parser.error('Generate Release makefiles by importing/building this project in CubeIDE first')
    tools = sorted(Path('/Applications/STM32CubeIDE.app/Contents/Eclipse/plugins').glob(
        'com.st.stm32cube.ide.mcu.externaltools.gnu-tools-for-stm32.14.3*/tools/bin'))
    gcc = shutil.which('arm-none-eabi-gcc')
    tool = args.toolchain or (tools[-1] if tools else Path(gcc).parent if gcc else None)
    if tool is None or not (tool/'arm-none-eabi-gcc').is_file():
        parser.error('ARM GCC unavailable; use --toolchain with the existing installed toolchain')
    output = args.output.expanduser().resolve()
    if output.exists():
        parser.error('Output already exists; choose a fresh directory to preserve build evidence')
    output.mkdir(parents=True)
    for entry in source.iterdir():
        if entry.name not in ('Release','Debug','.metadata'):
            if entry.name == 'mtc_core' and args.signature_fixtures:
                # Build from an isolated public-header copy; never replace the
                # provisioned CubeIDE source or an earlier fixture bundle.
                shutil.copytree(entry, output/entry.name)
            else:
                (output/entry.name).symlink_to(entry,target_is_directory=entry.is_dir())
    build = output/'Release'
    build.mkdir()
    for path in generated.rglob('*'):
        if path.is_file() and (path.suffix=='.mk' or path.name in ('makefile','objects.list')):
            target = build/path.relative_to(generated)
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(path,target)
    for path in build.rglob('subdir.mk'):
        path.write_text(path.read_text().replace('-DWOLFSSL_USER_SETTINGS',
            '-DWOLFSSL_USER_SETTINGS -DLAB_TLS_METRICS='+('1' if args.instrumentation=='on' else '0')+
            ' -DLAB_RUN_TLS13='+args.lab_mode+
            (' -DUART_TLS_RX_CAPACITY=16384u' if args.uart_rx_capacity==16384 else '')))
    # CubeIDE discovers new C files on refresh. Also include new wrappers in an
    # isolated build made from older generated makefiles, without editing them.
    object_list = build/'objects.list'
    listed = object_list.read_text()
    for folder in ('wolfcrypt_port','mtc_core'):
        extra = [p.stem for p in (source/folder).glob('*.c') if f'./{folder}/{p.stem}.o' not in listed]
        if extra:
            with (build/folder/'subdir.mk').open('a') as out:
                for name in sorted(extra):
                    out.write(f'\nC_SRCS += ../{folder}/{name}.c\nOBJS += ./{folder}/{name}.o\nC_DEPS += ./{folder}/{name}.d\n')
            with object_list.open('a') as out:
                for name in sorted(extra):out.write(f'"./{folder}/{name}.o"\n')
    env = dict(os.environ,PATH=str(tool)+os.pathsep+os.environ.get('PATH',''))
    if args.signature_fixtures:
        bundle=args.signature_fixtures.expanduser().resolve()
        public_header=bundle/'signature_fixture_profiles.h'
        if not public_header.is_file():parser.error('Signature public header is missing')
        manifest=json.loads((bundle/'manifest.json').read_text())
        public_bytes=public_header.read_bytes()
        if hashlib.sha256(public_bytes).hexdigest()!=manifest.get('public_header_sha256'):
            parser.error('Signature public header differs from the bundle manifest')
        local_header=output/'mtc_core/signature_fixture_profiles.h'
        if local_header.is_symlink():parser.error('Isolated public header must not be a symbolic link')
        local_header.write_bytes(public_bytes)
        env['C_INCLUDE_PATH']=str(bundle)+os.pathsep+env.get('C_INCLUDE_PATH','')
    version = subprocess.run([str(tool/'arm-none-eabi-gcc'),'--version'],check=True,capture_output=True,text=True).stdout
    with (output/'build.log').open('x') as log:
        result = subprocess.run(['make','-j4','all'],cwd=build,env=env,stdout=log,stderr=subprocess.STDOUT)
    elf = build/'wolfSSL_TLS13.elf'
    info = dict(returncode=result.returncode,toolchain=version,elf=str(elf),
                elf_sha256=hashlib.sha256(elf.read_bytes()).hexdigest() if elf.is_file() else None,
                flashed=False,hardware_validated=False)
    info['detailed_instrumentation']=args.instrumentation
    info['lab_mode']=int(args.lab_mode)
    info['uart_rx_capacity_bytes']=args.uart_rx_capacity
    if args.signature_fixtures:
        info['signature_public_header_sha256']=hashlib.sha256(public_bytes).hexdigest()
        info['source_public_header_sha256']=(hashlib.sha256(
            (source/'mtc_core/signature_fixture_profiles.h').read_bytes()).hexdigest()
            if (source/'mtc_core/signature_fixture_profiles.h').is_file() else None)
        info['signature_public_header_isolated']=True
    (output/'build.json').write_text(json.dumps(info,indent=2)+'\n')
    print('Build log: '+str(output/'build.log'))
    if result.returncode or not elf.is_file():
        print('Build failed (exit '+str(result.returncode)+'); no ELF was produced. '
              'Inspect the build log and choose a fresh output directory after fixing the error.')
        return result.returncode or 1
    print('ELF: '+str(elf))
    return result.returncode


if __name__=='__main__':
    raise SystemExit(main())
