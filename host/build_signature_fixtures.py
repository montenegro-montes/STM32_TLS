"""Create isolated lab credentials and PUBLIC firmware material for signature campaigns.

Does not replace baseline keys/CAs, start a server, flash, or contact hardware.
Requires an explicit MT encoder checkout and OpenSSL supporting requested keys.
"""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from signature_profiles import PROFILES, profile
from signature_openssl import select_openssl, resolve_key_algorithms


def sha(data):return hashlib.sha256(data).hexdigest()


def credential_ids(caid):
    # Individual retained landmark: caID.kind.log.landmark (kind=1).
    return {'mtc-standalone':caid,'mtc-landmark':caid+'.1.1.1'}


def command(openssl, *args):
    result = subprocess.run([openssl, *map(str,args)], capture_output=True, timeout=600)
    if result.returncode:
        raise ValueError('OpenSSL '+str(args[0])+' failed: '+result.stderr.decode(errors='replace')[-2000:])
    return result.stdout


def key(openssl, selection, path, algorithm=None):
    args = ['genpkey','-algorithm',algorithm or selection.key_algorithm,'-out',path]
    if selection.curve:args += ['-pkeyopt','ec_paramgen_curve:'+selection.curve]
    command(openssl,*args);path.chmod(0o600)
    return command(openssl,'pkey','-in',path,'-pubout','-outform','DER')


def sign(openssl, selection, path, message, directory):
    source = directory/'signing-input.tmp';source.write_bytes(message)
    args = ['pkeyutl','-sign','-rawin','-inkey',path,'-in',source]
    if selection.id < 3:args += ['-digest',('sha256','sha384','sha512')[selection.id]]
    signature = command(openssl,*args)
    # Independently verify every generated signature before publishing fixtures.
    pub = directory/'verify-public.pem';pub.write_bytes(command(openssl,'pkey','-in',path,'-pubout'))
    signature_path = directory/'signature.tmp';signature_path.write_bytes(signature)
    verify = ['pkeyutl','-verify','-rawin','-pubin','-inkey',pub,'-in',source,'-sigfile',signature_path]
    if selection.id < 3:verify += ['-digest',('sha256','sha384','sha512')[selection.id]]
    command(openssl,*verify)
    return signature


def build_one(openssl, selection, directory, core, key_algorithm=None, a2_coverage_pair=False):
    directory.mkdir(mode=0o700)
    now=datetime.now(timezone.utc).replace(microsecond=0)
    first,last=now-timedelta(minutes=5),now+timedelta(days=7)
    stamp=lambda value:core.der(23,value.strftime('%y%m%d%H%M%SZ').encode())
    validity=lambda begin,end:core.seq(stamp(begin),stamp(end))
    sig_oid=('1.2.840.10045.4.3.'+str(selection.id+2) if selection.id<3 else
             '2.16.840.1.101.3.4.3.'+str(selection.id+14))
    alg=core.seq(core.oid(sig_oid))
    caid='32473.'+str(200+selection.id);cosigner='32473.'+str(300+selection.id)
    public={name:key(openssl,selection,directory/(name+'-key.pem'),key_algorithm)
            for name in ('root','ca','cosigner','server')}
    if selection.id>=3:
        for role,spki in public.items():
            fields=core.items(core.content(spki,0x30))
            if not fields or fields[0][2]!=alg:
                raise ValueError(role+' SPKI does not use the standardized OID/parameters for '+selection.name+
                                 '; provider alias is not accepted as an equivalent credential')
    root_name=core.seq(core.der(0x31,core.seq(core.oid('2.5.4.3'),core.der(12,('STM32 isolated '+selection.name).encode()))))
    cn=lambda name:core.seq(core.der(0x31,core.seq(core.oid('2.5.4.3'),core.der(12,name.encode()))))
    ext=lambda oid,value,critical=False:core.seq(core.oid(oid),*( [core.der(1,b'\xff')] if critical else []),core.der(4,value))
    bc=lambda ca:ext('2.5.29.19',core.seq(core.der(1,b'\xff')) if ca else core.seq(),True)
    ku=lambda ca:ext('2.5.29.15',core.der(3,b'\x01\x06') if ca else core.der(3,b'\x07\x80'),True)
    def tbs(serial,issuer,subject,spki,extensions,begin=first,end=last):
        return core.seq(core.der(0xa0,core.integer(2)),core.integer(serial),alg,issuer,
                        validity(begin,end),subject,spki,core.der(0xa3,core.seq(*extensions)))
    def certificate(body,issuer):
        return core.seq(body,alg,core.der(3,b'\0'+sign(openssl,selection,directory/(issuer+'-key.pem'),body,directory)))
    root=certificate(tbs(1,root_name,root_name,public['root'],[bc(True),ku(True)]),'root')
    max_serial=(1<<48)+(1 if a2_coverage_pair else 0)
    ca=certificate(tbs(2,root_name,core.name(caid),public['ca'],
                      [bc(True),ext('2.5.29.15',core.der(3,b'\x02\x04'),True),
                       ext('1.3.6.1.5.5.7.1.38',core.seq(alg,core.integer(1<<48),core.integer(max_serial)),True)]),'root')
    authority=b'MCA2'+core.vec(caid.encode(),1)+core.uint(2,2)
    for identity,spki in ((caid,public['ca']),(cosigner,public['cosigner'])):
        authority+=core.vec(identity.encode(),1)+core.vec(spki,3)
    authority+=core.uint(1,2)+core.uint(1<<48,8)+core.uint(max_serial,8)
    # Isolated negative CA; never overwrite or trust it in firmware.
    alien=certificate(tbs(3,cn('Untrusted'),cn('Untrusted'),public['cosigner'],[bc(True),ku(True)]),'cosigner')
    x509=directory/'x509/verification_certs';x509.mkdir(parents=True)
    (x509/'root-ca.pem').write_bytes(core.pem(root))
    (x509/'server-key.pem').write_bytes((directory/'server-key.pem').read_bytes())
    cases={}
    leaf_extensions=lambda dns:[bc(False),ku(False),ext('2.5.29.37',core.seq(core.oid('1.3.6.1.5.5.7.3.1'))),
                                ext('2.5.29.17',core.seq(core.der(0x82,dns.encode())))]
    for index,case in enumerate(('valid','wrong-ca','wrong-name','expired','future')):
        dns='other.stm32-lab.local' if case=='wrong-name' else 'stm32-lab.local'
        begin,end=(now-timedelta(days=2),now-timedelta(days=1)) if case=='expired' else (
            (now+timedelta(days=1),now+timedelta(days=2)) if case=='future' else (first,last))
        body=tbs(10+index,cn('Untrusted') if case=='wrong-ca' else root_name,cn(dns),public['server'],leaf_extensions(dns),begin,end)
        cert=certificate(body,'cosigner' if case=='wrong-ca' else 'root')
        (x509/(case+'.pem')).write_bytes(core.pem(cert));(x509/(case+'.der')).write_bytes(cert)
        cases[case]=dict(certificate_sha256=sha(cert),dns_name=dns,not_before_utc=begin.isoformat(),not_after_utc=end.isoformat(),
                         expected_wolfssl_error=dict(valid=0,**{'wrong-ca':-188,'wrong-name':-322,'expired':-151,'future':-150})[case])
    (x509/'untrusted-ca.pem').write_bytes(core.pem(alien))
    (x509/'manifest.json').write_text(json.dumps(dict(trusted_ca_sha256=sha(root),cases=cases),indent=2)+'\n')
    original=tbs(20,root_name,cn('server.mtc.example.com'),public['server'],leaf_extensions('server.mtc.example.com'))
    mtc_tbs=core.mtc_tbs(certificate(original,'root'),caid,0)
    entry=core.entry(mtc_tbs);tree_root=core.root([entry])
    sigs=[(identity,sign(openssl,selection,directory/(name+'-key.pem'),
                        core.message(identity,caid,0,1,tree_root),directory)) for identity,name in ((caid,'ca'),(cosigner,'cosigner'))]
    standalone=core.certificate(mtc_tbs,core.proof(0,1,[],sigs))
    landmark=core.certificate(mtc_tbs,core.proof(0,1,[]))
    a2_landmark=a2_standalone=None
    if a2_coverage_pair:
        if not selection.name.startswith('ML-DSA-'):
            raise ValueError('A2 coverage fixtures are restricted to ML-DSA profiles')
        a2_tbs=core.mtc_tbs(certificate(original,'root'),caid,1)
        a2_entry=core.entry(a2_tbs)
        a2_root=core.root([a2_entry])
        a2_sigs=[(identity,sign(openssl,selection,directory/(name+'-key.pem'),
                 core.message(identity,caid,1,2,a2_root),directory))
                 for identity,name in ((caid,'ca'),(cosigner,'cosigner'))]
        a2_standalone=core.certificate(a2_tbs,core.proof(1,2,[],a2_sigs))
        a2_landmark=core.certificate(a2_tbs,core.proof(1,2,[]))
    # The pair server authenticates its Landmark candidate from an MTB2
    # checkpoint. Keep this public bundle separate from the client's MTS1.
    import config_formats as formats
    timestamp=int(now.timestamp())
    checkpoint_entries=[entry,core.entry(a2_tbs)] if a2_coverage_pair else [entry]
    checkpoint_root=core.root(checkpoint_entries)
    checkpoint_size=len(checkpoint_entries)
    checkpoint_sigs=tuple((identity,sign(
        openssl,selection,directory/(name+'-key.pem'),
        core.message(identity,caid,0,checkpoint_size,checkpoint_root,timestamp,1),directory))
        for identity,name in ((caid,'ca'),(cosigner,'cosigner')))
    checkpoint=formats.MCP2Checkpoint(
        checkpoint_size,timestamp,checkpoint_root,checkpoint_sigs,
        tuple((start,end,core.root(checkpoint_entries[start:end]))
              for start,end in core.cover(0,checkpoint_size)))
    trust_bundle=formats.encode_mtb2(formats.MTB2Bundle(
        formats.decode_mca2(authority),checkpoint,1))
    if formats.decode_mtb2(trust_bundle).checkpoint.root_hash!=checkpoint_root:
        raise ValueError('Generated Landmark trust bundle changed root')
    mts1=b'MTS1'+core.uint(1,2)+core.uint(1,2)+core.uint(0,6)+core.uint(1,6)+tree_root
    for kind,cert in (('mtc-standalone',standalone),('mtc-landmark',landmark)):
        folder=directory/kind;folder.mkdir()
        (folder/'server.pem').write_bytes(core.pem(cert))
        (folder/'server-key.pem').write_bytes((directory/'server-key.pem').read_bytes())
        (folder/'trusted-subtrees.mts1').write_bytes(mts1)
    if a2_coverage_pair:
        for kind,cert in (('mtc-standalone-a2',a2_standalone),('mtc-landmark-a2',a2_landmark)):
            folder=directory/kind;folder.mkdir()
            (folder/'server.pem').write_bytes(core.pem(cert))
            (folder/'server-key.pem').write_bytes((directory/'server-key.pem').read_bytes())
    for name,data in (('root.der',root),('ca.der',ca),('authority.mca2',authority),
                      ('trusted-subtrees.mts1',mts1),('trust.bin',trust_bundle)):
        (directory/name).write_bytes(data)
    (directory/'root.pem').write_bytes(core.pem(root));(directory/'ca.pem').write_bytes(core.pem(ca))
    manifest=dict(schema=1,signature_profile=selection.name,signature_id=selection.id,
                  roles=dict(root=selection.name,authority=selection.name,cosigner=selection.name,server=selection.name),
                  ca_id=caid,server_spki_sha256=sha(public['server']),valid_from=int(first.timestamp()),valid_until=int(last.timestamp()),
                  mtc_ids=credential_ids(caid),
                  server_serial=1<<48,source_checkpoint_tree_size=checkpoint_size,source_checkpoint_root=checkpoint_root.hex(),
                  server_pair_checkpoint_range='exact',
                  server_checkpoint_timestamp=timestamp,
                  fixture_variant='two-leaf-a2' if a2_coverage_pair else 'baseline',
                  a2_server_serial=max_serial if a2_coverage_pair else None,
                  a2_landmark_certificate_sha256=sha(a2_landmark) if a2_coverage_pair else None,
                  cases=cases,files={str(p.relative_to(directory)):sha(p.read_bytes()) for p in directory.rglob('*')
                                    if p.is_file() and p.suffix not in ('.tmp',) and '-key.pem' not in p.name})
    (directory/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    for p in directory.rglob('*'):
        if p.is_file():p.chmod(0o600)
    return manifest


def public_header(output, profiles):
    lines=['/* Generated PUBLIC trust material. Never contains private keys. */','#ifndef LAB_SIGNATURE_FIXTURES_H',
           '#define LAB_SIGNATURE_FIXTURES_H']
    rows=[]
    def array(name,data):
        lines.append('static const uint8_t '+name+'[] = {'+','.join('0x%02x'%b for b in data)+'};')
    for folder in profiles:
        m=json.loads((folder/'manifest.json').read_text());prefix='sig'+str(m['signature_id'])
        parts=[]
        for suffix,name in (('root','root.der'),('ca','ca.der'),('config','authority.mca2'),('mts1','trusted-subtrees.mts1')):
            data=(folder/name).read_bytes();array(prefix+'_'+suffix,data);parts.append('{'+prefix+'_'+suffix+',sizeof('+prefix+'_'+suffix+')}')
        digest=lambda data:'{'+','.join('0x%02x'%b for b in hashlib.sha256(data).digest())+'}'
        caid=bytes.fromhex(m['ca_id_binary'])
        a2_pin=('{'+','.join('0x%02x'%b for b in bytes.fromhex(m['a2_landmark_certificate_sha256']))+'}'
                if m.get('a2_landmark_certificate_sha256') else '{0}')
        rows.append('{'+str(m['signature_id'])+','+','.join(parts)+',{' +digest((folder/'root.der').read_bytes())+','+
                    digest((folder/'authority.mca2').read_bytes())+'},'+digest((folder/'trusted-subtrees.mts1').read_bytes())+','+
                    '{'+','.join(str(b) for b in caid)+'},'+str(len(caid))+','+str(m['valid_from'])+'ULL,'+str(m['valid_until'])+'ULL,'+a2_pin+'}')
    lines += ['static const LabSignatureMaterial lab_signature_materials[] = {'+','.join(rows)+'};','#endif']
    output.write_text('\n'.join(lines)+'\n')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--mt-source',type=Path,required=True,help='MT checkout providing src/mtc/core.py')
    parser.add_argument('--openssl',default='openssl')
    parser.add_argument('--container-image-id',help='runner image identity supplied by Docker coordination')
    parser.add_argument('--signature',choices=['all','ml-dsa']+[p.name for p in PROFILES],default='all')
    parser.add_argument('--a2-coverage-pair',action='store_true',
                        help='Generate isolated two-subtree A2 server pairs for selected ML-DSA profiles')
    args=parser.parse_args();os.umask(0o077)
    if args.output.exists():parser.error('Output already exists; use a fresh path to preserve credentials')
    selected=(PROFILES if args.signature=='all' else
              [p for p in PROFILES if p.name.startswith('ML-DSA-')]
              if args.signature=='ml-dsa' else [profile(args.signature)])
    if args.a2_coverage_pair and not any(p.name.startswith('ML-DSA-') for p in selected):
        parser.error('A2 coverage pair requires at least one ML-DSA profile')
    try:
        args.openssl=select_openssl(args.openssl,selected,fixed_toolchain=bool(args.container_image_id))
        aliases=resolve_key_algorithms(args.openssl,selected)
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        parser.error(str(exc))
    encoder=args.mt_source/'src/mtc';sys.path.insert(0,str(encoder))
    import core
    import config_formats
    if not str(Path(core.__file__).resolve()).startswith(str(encoder.resolve())+os.sep):parser.error('Unexpected MT encoder import')
    if not str(Path(config_formats.__file__).resolve()).startswith(str(encoder.resolve())+os.sep):
        parser.error('Unexpected MT configuration codec import')
    args.output.mkdir(parents=True,mode=0o700)
    folders=[]
    for selection in selected:
        folder=args.output/('profile-%02d'%selection.id)
        print('Preparing '+selection.name+' [OpenSSL key: '+aliases[selection.name]+']',flush=True)
        m=build_one(args.openssl,selection,folder,core,aliases[selection.name],
                    args.a2_coverage_pair and selection.name.startswith('ML-DSA-'))
        m['ca_id_binary']=core.relid(m['ca_id']).hex()
        (folder/'manifest.json').write_text(json.dumps(m,indent=2)+'\n');folders.append(folder)
    header=args.output/'signature_fixture_profiles.h';public_header(header,folders)
    index=dict(schema=1,public_header_sha256=sha(header.read_bytes()),profiles=[str(p.relative_to(args.output)) for p in folders],
               openssl_version=command(args.openssl,'version','-a').decode(),encoder_sha256=sha((encoder/'core.py').read_bytes()),
               encoder_identifier_sha256=sha((encoder/'trust_anchor_ids.py').read_bytes()),
               generation_backend='docker' if args.container_image_id else 'explicit-standalone',
               generator_sha256=sha(Path(__file__).read_bytes()),
               container_image_id=args.container_image_id,
               openssl_key_algorithms=aliases,
               hardware_validated=False)
    index['fixture_variant']=('all-with-ml-dsa-a2' if args.a2_coverage_pair and args.signature=='all' else
                              'two-leaf-a2' if args.a2_coverage_pair else 'baseline')
    (args.output/'manifest.json').write_text(json.dumps(index,indent=2)+'\n')
    print('Public firmware header: '+str(header))
    print('The host launcher installs this public header automatically. Rebuild and flash once.')


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        print('Credential generation failed: '+str(exc),file=sys.stderr)
        raise SystemExit(1)
