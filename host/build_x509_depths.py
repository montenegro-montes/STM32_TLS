"""Extend an existing signature profile with isolated D=3/4 X.509 fixtures."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import sys

from build_signature_fixtures import command, key, sign, sha
from signature_profiles import profile
from signature_openssl import resolve_key_algorithms


def build(openssl, source, output, core):
    manifest=json.loads((source/'manifest.json').read_text());selection=profile(manifest['signature_profile'])
    alias=resolve_key_algorithms(openssl,[selection])[selection.name]
    output.mkdir(mode=0o700)
    root=(source/'root.der').read_bytes()
    fields=core.items(core.content(core.items(core.content(root,0x30))[0][2],0x30))
    root_name=fields[5][2];root_public=fields[6][2]
    alg=fields[2][2]
    public={'root':root_public,'server':command(openssl,'pkey','-in',source/'server-key.pem','-pubout','-outform','DER')}
    if (sha(public['server'])!=manifest['server_spki_sha256'] or
            command(openssl,'pkey','-in',source/'root-key.pem','-pubout','-outform','DER')!=root_public):
        raise ValueError('Existing root/server private keys do not match the preserved public material')
    keys={'root':source/'root-key.pem'}
    for name in ('intermediate1','intermediate2'):
        keys[name]=output/(name+'-key.pem');public[name]=key(openssl,selection,keys[name],alias)
    first=datetime.fromtimestamp(manifest['valid_from'],timezone.utc)
    last=datetime.fromtimestamp(manifest['valid_until'],timezone.utc)
    now=datetime.now(timezone.utc)
    name=lambda text:core.seq(core.der(0x31,core.seq(core.oid('2.5.4.3'),core.der(12,text.encode()))))
    names=dict(root=root_name,intermediate1=name('STM32 intermediate 1'),intermediate2=name('STM32 intermediate 2'))
    ext=lambda oid,value,critical=False:core.seq(core.oid(oid),*([core.der(1,b'\xff')] if critical else []),core.der(4,value))
    def identifier(role):
        bits=core.items(core.content(public[role],0x30))[1][1]
        return hashlib.sha1(bits[1:]).digest()  # RFC 5280 subject-key identifier, not a signature.
    def certificate(serial,subject,role,issuer,extensions,begin=first,end=last):
        stamp=lambda t:core.der(23,t.strftime('%y%m%d%H%M%SZ').encode())
        # The preserved root has no explicit SKI. Identify that authority by
        # issuer/serial, avoiding an invented SKI that differs from wolfSSL's
        # NO_SHA fallback hash. Intermediates carry explicit matching SKIs.
        authority=(core.seq(core.der(0xa1,core.der(0xa4,root_name)),core.der(0x82,fields[1][1]))
                   if issuer=='root' else core.seq(core.der(0x80,identifier(issuer))))
        extensions=extensions+[ext('2.5.29.35',authority)]
        tbs=core.seq(core.der(0xa0,core.integer(2)),core.integer(serial),alg,names[issuer],
            core.seq(stamp(begin),stamp(end)),subject,public[role],core.der(0xa3,core.seq(*extensions)))
        return core.seq(tbs,alg,core.der(3,b'\0'+sign(openssl,selection,keys[issuer],tbs,output)))
    for depth in (3,4):
        folder=output/('D'+str(depth))/'verification_certs';folder.mkdir(parents=True)
        chain=[]
        for index in range(1,depth-1):
            role='intermediate'+str(index);issuer='root' if index==1 else 'intermediate1'
            cert=certificate(depth*100+index,names[role],role,issuer,[
                ext('2.5.29.19',core.seq(core.der(1,b'\xff'),core.integer(depth-2-index)),True),
                ext('2.5.29.15',core.der(3,b'\x01\x06'),True),
                ext('2.5.29.14',core.der(4,identifier(role)))])
            chain.insert(0,cert)
        (folder/'root-ca.pem').write_bytes(core.pem(root))
        (folder/'server-key.pem').write_bytes((source/'server-key.pem').read_bytes())
        (folder/'intermediates.pem').write_bytes(b''.join(core.pem(c) for c in chain))
        cases={}
        for index,case in enumerate(('valid','wrong-ca','wrong-name','expired','future')):
            dns='other.stm32-lab.local' if case=='wrong-name' else 'stm32-lab.local'
            begin,end=(now-timedelta(days=2),now-timedelta(days=1)) if case=='expired' else (
                (now+timedelta(days=1),now+timedelta(days=2)) if case=='future' else (first,last))
            if case=='wrong-ca':
                # Reuse the original deliberately untrusted leaf, never a trusted CA.
                cert=(source/'x509/verification_certs/wrong-ca.der').read_bytes();wire=[cert]+chain
            else:
                cert=certificate(depth*100+10+index,name(dns),'server','intermediate'+str(depth-2),[
                    ext('2.5.29.19',core.seq(),True),ext('2.5.29.15',core.der(3,b'\x07\x80'),True),
                    ext('2.5.29.37',core.seq(core.oid('1.3.6.1.5.5.7.3.1'))),
                    ext('2.5.29.17',core.seq(core.der(0x82,dns.encode())))],begin,end)
                wire=[cert]+chain
            (folder/(case+'.pem')).write_bytes(core.pem(cert));(folder/(case+'.der')).write_bytes(cert)
            cases[case]=dict(certificate_sha256=sha(cert),dns_name=dns,not_before_utc=begin.isoformat(),
                not_after_utc=end.isoformat(),expected_wolfssl_error=manifest['cases'][case]['expected_wolfssl_error'],
                wire_certificate_sha256=[sha(c) for c in wire])
        (folder/'manifest.json').write_text(json.dumps(dict(schema=1,x509_depth=depth,
            trusted_ca_sha256=sha(root),server_spki_sha256=manifest['server_spki_sha256'],
            cases=cases),indent=2)+'\n')
        command(openssl,'verify','-CAfile',folder/'root-ca.pem','-no-CApath','-no-CAstore',
                '-untrusted',folder/'intermediates.pem','-verify_hostname','stm32-lab.local',
                '-purpose','sslserver',folder/'valid.pem')
    index=dict(schema=1,source_profile_sha256=sha((source/'manifest.json').read_bytes()),
        server_spki_sha256=manifest['server_spki_sha256'],trusted_ca_sha256=sha(root),
        signature_profile=selection.name,valid_until=manifest['valid_until'],
        files={str(p.relative_to(output)):sha(p.read_bytes()) for p in output.rglob('*')
               if p.is_file() and p.suffix!='.tmp' and '-key.pem' not in p.name})
    (output/'manifest.json').write_text(json.dumps(index,indent=2)+'\n')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--mt-source',type=Path,required=True)
    parser.add_argument('--openssl',default='/opt/mtc/openssl.sh')
    args=parser.parse_args();os.umask(0o077)
    if args.output.exists():parser.error('Output exists; preserve it and choose a fresh path')
    sys.path.insert(0,str(args.mt_source/'src/mtc'));import core
    build(args.openssl,args.profile,args.output,core)


if __name__=='__main__':main()
