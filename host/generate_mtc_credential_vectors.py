#!/usr/bin/env python3
"""Write public complete-credential vectors using explicit MT encoder sources."""
import argparse,hashlib,json,sys
from pathlib import Path

def sha(data):return hashlib.sha256(data).digest()
def render(mt_root,repository):
    sys.path.insert(0,str(mt_root/'src/mtc'))
    import core as c
    import config_formats as cfg
    fixtures=repository/'host/mtc_fixtures/codec';auth=repository/'host/mtc_fixtures/auth'
    input_manifest=json.loads((fixtures/'manifest.json').read_text())
    for name,expected in input_manifest['files_sha256'].items():
        if sha((fixtures/name).read_bytes()).hex()!=expected:raise ValueError('Changed public fixture: '+name)
    auth_meta=json.loads((repository/'docs/mtc-auth-vectors.json').read_text())
    for name,expected in auth_meta['public_files_sha256'].items():
        if sha((auth/name).read_bytes()).hex()!=expected:raise ValueError('Changed authority fixture: '+name)
    root=c.from_pem((auth/'mtc-representation-root.pem').read_bytes());ca=(auth/'mtc-ca.der').read_bytes();config=(auth/'authority.bin').read_bytes()
    a=cfg.decode_mca2(config);now=auth_meta['test_epoch'];host=b'server.mtc.example.com'
    certs=[(fixtures/f'standalone-{i:04d}.der').read_bytes() for i in range(16)]
    all_entries=[]
    for cert in certs:
        outer,_=c.certificate_parts(cert);p=c.proof_components(outer[2][1][1:]);all_entries.append(c.entry(outer[0][2],p['extensions']))
    outer,fields=c.certificate_parts(certs[0]);base_fields=[v[2] for v in fields];base_proof=outer[2][1][1:];p=c.proof_components(base_proof)
    cases=[]
    def add(label,cert=certs[0],dns=host,status=0,policy=0,context=0,clock=now):
        item=dict(label=label,cert=cert,dns=dns,status=status,policy=policy,context=context,clock=clock)
        if status==0:
            o,t=c.certificate_parts(cert);proof=c.proof_components(o[2][1][1:])
            names=c.items(c.content(c.content(t[7][2],0xa3),0x30));matched=None
            for ex in names:
                exfields=c.items(ex[1])
                if exfields[0][2]==c.oid('2.5.29.17'):matched=c.items(c.content(exfields[-1][1],0x30))[0][1]
            if matched is None or matched.lower()!=dns.lower():
                raise ValueError('Positive fixture DNS does not match explicit expected identity: '+label)
            item.update(serial=int.from_bytes(t[1][1],'big'),spki=t[6][2],root=c.root(all_entries[proof['start']:proof['end']]),matched_dns=matched)
        cases.append(item)
    # Expected identities are explicit fixture policy, independent of SAN extraction.
    for i,cert in enumerate(certs):
        expected_dns=host if i==0 else f'member-{i}.lab'.encode('ascii')
        add(f'public-standalone-{i:04d}',cert,dns=expected_dns)
    add('case-insensitive-expected-DNS',dns=host.upper())
    sigs=list(p['signatures']);path=[p['inclusion_proof'][i:i+32] for i in range(0,len(p['inclusion_proof']),32)]
    def make_proof(signatures=sigs,start=p['start'],end=p['end'],nodes=path,ext=p['extensions']):return c.proof(start,end,nodes,signatures,ext)
    def certificate_with(proof=base_proof,changed=None,outer_alg=c.ALG,unused=0):
        f=list(base_fields)
        if changed:
            for key,value in changed.items():f[key]=value
        return c.seq(c.seq(*f),outer_alg,c.der(3,bytes([unused])+proof))
    add('valid-opaque-GREASE',certificate_with(make_proof(sigs+[('32473.999',b'opaque')])))
    add('valid-empty-GREASE',certificate_with(make_proof(sigs+[('32473.999',b'')])))
    add('revocation-list-excludes-serial',policy=2)
    add('disjoint-revocation-list-excludes-serial',policy=10)
    # Error numbers match mtc_credential.h. These vectors are not run here.
    FORMAT=-14603;AUTHORITY=-14604;ISSUER=-14605;SERIAL=-14606;DATE=-14607;NAME=-14608
    PURPOSE=-14609;POLICY=-14610;REVOKED=-14611;INCLUSION=-14612;SIGNATURE=-14613;KEY=-14614;ARG=-14601;LIMIT=-14602
    add('wrong-hostname',dns=b'wrong.example.com',status=NAME)
    for label,dns in [('empty-expected-name',b''),('expected-name-NUL',host+b'\0evil'),
                      ('expected-name-wildcard',b'*.mtc.example.com'),('expected-name-IP',b'127.0.0.1'),
                      ('expected-name-trailing-dot',host+b'.'),('expected-name-empty-label',b'server..example.com')]:add(label,dns=dns,status=ARG)
    add('unauthenticated-context',status=AUTHORITY,context=1)
    add('expired-context',status=AUTHORITY,context=2)
    add('forged-nonzero-marker',status=AUTHORITY,context=3)
    add('unknown-clock',status=AUTHORITY,clock=(1<<64)-1)
    add('wrong-issuer-ID',certificate_with(changed={3:c.name('32473.999')}),status=ISSUER)
    cn=c.seq(c.der(0x31,c.seq(c.oid('2.5.4.3'),c.der(12,b'32473.101'))))
    add('issuer-CN-is-not-CA-ID',certificate_with(changed={3:cn}),status=ISSUER)
    add('serial-zero',certificate_with(changed={1:c.integer(0)}),status=SERIAL)
    add('serial-wrong-log',certificate_with(changed={1:c.integer((2<<48))}),status=SERIAL)
    add('serial-outside-CA-range',certificate_with(changed={1:c.integer(a.max_serial+1)}),status=SERIAL)
    add('serial-uint64-overflow',certificate_with(changed={1:c.integer(1<<64)}),status=SERIAL)
    different_index=next((i for i in range(1,p['end']) if all_entries[i]!=all_entries[0]),None)
    if different_index is not None:
        add('serial-index-does-not-match-path',certificate_with(changed={1:c.integer(a.min_serial+different_index)}),status=SIGNATURE)
    add('serial-negative',certificate_with(changed={1:c.der(2,b'\xff')}),status=FORMAT)
    add('future-leaf',certificate_with(changed={4:c.seq(c.der(23,b'370101000000Z'),c.der(23,b'380101000000Z'))}),status=DATE)
    add('expired-leaf',certificate_with(changed={4:c.seq(c.der(23,b'250101000000Z'),c.der(23,b'260101000000Z'))}),status=DATE)
    add('reversed-validity',certificate_with(changed={4:c.seq(c.der(23,b'280101000000Z'),c.der(23,b'250101000000Z'))}),status=DATE)
    add('invalid-calendar-date',certificate_with(changed={4:c.seq(c.der(23,b'260230000000Z'),c.der(23,b'280101000000Z'))}),status=DATE)
    def change_extension(oid_text,value=None,remove=False,critical=None,append=False):
        extlist=c.items(c.content(c.content(base_fields[7],0xa3),0x30));values=[]
        for ex in extlist:
            f=c.items(ex[1])
            if f[0][2]!=c.oid(oid_text):values.append(ex[2]);continue
            if remove:continue
            iscrit=(len(f)==3) if critical is None else critical
            values.append(c.seq(c.oid(oid_text),*( [c.der(1,b'\xff')] if iscrit else []),c.der(4,value if value is not None else f[-1][1])))
        if append:values.append(c.seq(c.oid(oid_text),*([c.der(1,b'\xff')] if critical else []),c.der(4,value)))
        return c.der(0xa3,c.seq(*values))
    def ex_case(label,oid,value=None,remove=False,critical=None,status=PURPOSE,dns=host,append=False):
        add(label,certificate_with(changed={7:change_extension(oid,value,remove,critical,append)}),dns=dns,status=status)
    ex_case('leaf-is-CA','2.5.29.19',c.seq(c.der(1,b'\xff')))
    ex_case('missing-basic-constraints','2.5.29.19',remove=True)
    ex_case('noncritical-basic-constraints','2.5.29.19',critical=False)
    ex_case('missing-digitalSignature','2.5.29.15',c.der(3,b'\5\x20'))
    ex_case('missing-keyUsage','2.5.29.15',remove=True)
    ex_case('clientAuth-only','2.5.29.37',c.seq(c.oid('1.3.6.1.5.5.7.3.2')))
    ex_case('anyEKU-is-not-explicit-serverAuth','2.5.29.37',c.seq(c.oid('2.5.29.37.0')))
    ex_case('missing-EKU','2.5.29.37',remove=True)
    ex_case('unknown-critical-extension','1.2.3.4',b'',critical=True,append=True)
    ex_case('unsupported-noncritical-extension','1.2.3.5',b'',append=True)
    ex_case('missing-SAN-no-CN-fallback','2.5.29.17',remove=True,status=NAME)
    ex_case('different-SAN','2.5.29.17',c.seq(c.der(0x82,b'other.example.com')),status=NAME)
    ex_case('changed-SAN-and-query-still-needs-signatures','2.5.29.17',c.seq(c.der(0x82,b'other.example.com')),status=SIGNATURE,dns=b'other.example.com')
    ex_case('SAN-embedded-NUL','2.5.29.17',c.seq(c.der(0x82,host+b'\0evil')),status=NAME)
    ex_case('SAN-wildcard','2.5.29.17',c.seq(c.der(0x82,b'*.mtc.example.com')),status=NAME)
    ex_case('SAN-trailing-dot','2.5.29.17',c.seq(c.der(0x82,host+b'.')),status=NAME)
    ex_case('unsupported-SAN-IP','2.5.29.17',c.seq(c.der(0x87,b'\x7f\0\0\1')))
    ex_case('SAN-resource-limit','2.5.29.17',c.seq(*(c.der(0x82,host) for _ in range(33))),status=LIMIT)
    key_candidates=[c.certificate_parts(cert)[1][6][2] for cert in certs]+[value[1] for value in a.signers]
    changed_key=next(value for value in key_candidates if value!=base_fields[6])
    add('different-valid-peer-key',certificate_with(changed={6:changed_key}),status=SIGNATURE)
    alg=c.items(c.content(base_fields[6],0x30))[0][2]
    add('off-curve-peer-point',certificate_with(changed={6:c.seq(alg,c.der(3,b'\0\4'+b'\0'*64))}),status=KEY)
    add('unsupported-peer-curve',certificate_with(changed={6:c.seq(c.seq(c.oid('1.2.840.10045.2.1'),c.oid('1.3.132.0.34')),c.items(c.content(base_fields[6],0x30))[1][2])}),status=KEY)
    add('wrong-inner-proof-algorithm',certificate_with(changed={2:c.seq(c.oid('1.2.840.10045.4.3.2'))}),status=FORMAT)
    add('proof-algorithm-has-parameters',certificate_with(outer_alg=c.seq(c.oid(c.PROOF_OID),c.der(5,b''))),status=FORMAT)
    add('nonzero-signature-unused-bits',certificate_with(unused=1),status=FORMAT)
    plain=c.from_pem((repository/'host/verification_certs/valid.pem').read_bytes())
    add('classical-X509-is-not-MTC',plain,status=FORMAT)
    add('trailing-certificate-byte',certs[0]+b'\0',status=FORMAT)
    add('malformed-proof',certificate_with(base_proof[:-1]),status=FORMAT)
    add('path-does-not-contain-leaf-index',certificate_with(make_proof(start=8,end=16)),status=INCLUSION)
    add('short-inclusion-path',certificate_with(make_proof(nodes=path[:-1])),status=INCLUSION)
    add('extra-inclusion-node',certificate_with(make_proof(nodes=path+[b'\0'*32])),status=INCLUSION)
    changed_path=list(path);changed_path[0]=bytes([path[0][0]^1])+path[0][1:]
    add('altered-inclusion-node',certificate_with(make_proof(nodes=changed_path)),status=SIGNATURE)
    add('changed-MTC-extensions',certificate_with(make_proof(ext=c.encode_mtc_extensions([(7,b'opaque')]))),status=SIGNATURE)
    add('missing-all-cosignatures',certificate_with(make_proof(signatures=[])),status=SIGNATURE)
    add('missing-required-cosigner',certificate_with(make_proof(signatures=sigs[:1])),status=SIGNATURE)
    damaged=list(sigs);who,sig=damaged[1];damaged[1]=(who,sig[:-1]+bytes([sig[-1]^1]))
    add('corrupt-required-cosignature',certificate_with(make_proof(signatures=damaged)),status=SIGNATURE)
    add('landmark-is-not-standalone',(fixtures/'landmark-0000.der').read_bytes(),status=SIGNATURE)
    for label,policy,status in [('revoked-single-serial',1,REVOKED),('revoked-entire-CA-range',3,REVOKED),
                                ('reversed-revocation-range',4,POLICY),('overlapping-revocation-ranges',5,POLICY),
                                ('unordered-revocation-ranges',6,POLICY),('missing-revocation-buffer',7,POLICY),
                                ('too-many-revocation-ranges',8,LIMIT),('missing-explicit-policy',9,ARG)]:add(label,policy=policy,status=status)
    lines=['/* Public full-credential vectors; not a TLS or runtime verdict. */','#ifndef STM32_MTC_CREDENTIAL_VECTORS_H','#define STM32_MTC_CREDENTIAL_VECTORS_H',
           'typedef struct { const uint8_t *cert, *dns, *spki, *root, *matched; size_t cert_len, dns_len, spki_len, matched_len; uint64_t serial, now; int expected; unsigned policy, context; } CredentialVector;']
    def emit(name,data):
        values=data or b'\0';lines.append('static const uint8_t '+name+'[] = {')
        for i in range(0,len(values),12):lines.append('    '+', '.join(f'0x{v:02x}' for v in values[i:i+12])+',')
        lines.append('};');return name
    for name,data in [('cred_root',root),('cred_ca',ca),('cred_config',config),('cred_root_pin',sha(root)),('cred_config_pin',sha(config))]:emit(name,data)
    rows=[];records=[]
    for i,v in enumerate(cases):
        names=[emit(f'cv{i}_{name}',v.get(name,b'')) for name in ('cert','dns','spki','root','matched_dns')]
        rows.append('    {'+', '.join(names)+f', {len(v["cert"])}u, {len(v["dns"])}u, {len(v.get("spki",b""))}u, {len(v.get("matched_dns",b""))}u, UINT64_C({v.get("serial",0)}), UINT64_C({v["clock"]}), {v["status"]}, {v["policy"]}u, {v["context"]}u'+'},')
        records.append({k:(value.hex() if isinstance(value,bytes) else value) for k,value in v.items()}|{'index':i,'cert_sha256':sha(v['cert']).hex()})
    lines+=['static const CredentialVector credential_vectors[] = {',*rows,'};']
    expected=2+sum(6 if v['status']==0 else 3 for v in cases)+2*len(certs[0])+16
    lines+=[f'#define MTC_CRED_EXPECTED_CHECKS {expected}u',f'#define MTC_CRED_TEST_EPOCH UINT64_C({now})',f'#define MTC_CRED_LOG UINT64_C({a.log_number})',f'#define MTC_CRED_MIN_SERIAL UINT64_C({a.min_serial})',f'#define MTC_CRED_MAX_SERIAL UINT64_C({a.max_serial})','#endif','']
    h='\n'.join(lines)
    m={'scope':'Complete restricted standalone server credential; not TLS possession or negotiation',
       'expected_checks':expected,'positive_count':sum(v['status']==0 for v in cases),'negative_count':sum(v['status']!=0 for v in cases),
       'strict_prefix_count':len(certs[0]),'distinct_input_entries':len(set(all_entries)),'distinct_input_peer_keys':len(set(key_candidates[:-2])),'test_epoch':now,'expected_hostname':host.decode(),
       'header_sha256':sha(h.encode()).hex(),'c_verifier_executed':False,
       'oracle_sources_sha256':{n:sha((mt_root/n).read_bytes()).hex() for n in ('src/mtc/core.py','src/mtc/mtc.c','src/mtc/tls.c')},
       'input_codec_manifest_sha256':sha((fixtures/'manifest.json').read_bytes()).hex(),
       'input_auth_manifest_sha256':sha((repository/'docs/mtc-auth-vectors.json').read_bytes()).hex(),'cases':records}
    return h,json.dumps(m,indent=2)+'\n'

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--mt-root',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    h,m=render(a.mt_root.resolve(),Path(__file__).resolve().parents[1]);a.output.mkdir(parents=True,exist_ok=False)
    (a.output/'mtc_credential_vectors.h').write_text(h);(a.output/'mtc-credential-vectors.json').write_text(m)
    print('Generated public vectors; no C/board verification executed.')
if __name__=='__main__':main()
