#!/usr/bin/env python3
"""Generate public offline authority/signature fixtures, without C verification."""
import argparse,base64,hashlib,importlib.util,json,sys
from dataclasses import replace
from datetime import datetime,timezone
from pathlib import Path

def sha(data):return hashlib.sha256(data).digest()
def render(mt_root,repository):
    sys.path.insert(0,str(mt_root/'src/mtc'))
    import core as c
    import config_formats as cfg
    fixtures=repository/'host/mtc_fixtures/auth'
    root_pem=(fixtures/'mtc-representation-root.pem').read_bytes()
    root=c.from_pem(root_pem);ca=(fixtures/'mtc-ca.der').read_bytes();config=(fixtures/'authority.bin').read_bytes()
    authority=cfg.decode_mca2(config)
    def cert_fields(cert):
        outer,fields=c.certificate_parts(cert);return outer,[v[2] for v in fields]
    def epoch(value):
        tag,b,_=value
        text=b.decode();fmt='%y%m%d%H%M%SZ' if tag==23 else '%Y%m%d%H%M%SZ'
        return int(datetime.strptime(text,fmt).replace(tzinfo=timezone.utc).timestamp())
    def window(cert):
        _,fields=c.certificate_parts(cert);times=c.items(fields[4][1]);return [epoch(v) for v in times]
    root_dates=window(root);ca_dates=window(ca);now=max(root_dates[0],ca_dates[0])+86400
    before=max(root_dates[0],ca_dates[0]);after=min(root_dates[1],ca_dates[1])
    original=(repository/'host/mtc_fixtures/codec/standalone-0000.der').read_bytes()
    outer,_=c.certificate_parts(original);tbs=outer[0][2];wire=outer[2][1][1:];parts=c.proof_components(wire)
    leaf_entry=c.entry(tbs,parts['extensions']);leaf=sha(b'\0'+leaf_entry)
    # Root bytes are already generated independently from the same full log.
    codec_meta=json.loads((repository/'docs/mtc-codec-vectors.json').read_text())
    subtree=bytes.fromhex(codec_meta['real_expected_roots'][0])
    bad=[]
    def add(kind,label,data=b'',repin=0,clock=now):bad.append(dict(kind=kind,label=label,data=data,repin=repin,clock=clock))
    damaged=bytearray(ca);damaged[-1]^=1;add(0,'altered-CA-signature',bytes(damaged))
    damaged=bytearray(root);damaged[-1]^=1;add(1,'altered-root-self-signature-with-new-local-pin',bytes(damaged),1)
    add(0,'truncated-CA',ca[:-1]);add(1,'truncated-root-with-new-local-pin',root[:-1],1)
    add(0,'CA-trailing-byte',ca+b'\0');add(2,'authority-trailing-byte',config+b'\0',1)
    add(3,'wrong-root-pin',bytes([sha(root)[0]^1])+sha(root)[1:]+sha(config))
    add(3,'wrong-authority-pin',sha(root)+bytes([sha(config)[0]^1])+sha(config)[1:])
    add(4,'not-yet-valid-clock',clock=before-1);add(4,'expired-clock',clock=after+1)
    def ca_changed(label,change):
        o,fields=cert_fields(ca);change(fields)
        add(0,label,c.seq(c.seq(*fields),o[1][2],o[2][2]))
    def extension_change(fields,oid_text,change):
        exts=c.items(c.content(c.content(fields[7],0xa3),0x30));values=[]
        for value in exts:
            f=[x[2] for x in c.items(value[1])]
            if f[0]==c.oid(oid_text):f=change(f)
            values.append(c.seq(*f))
        fields[7]=c.der(0xa3,c.seq(*values))
    ca_changed('MTC-extension-not-critical',lambda f:extension_change(f,c.MTC_CA_OID,lambda x:[x[0],x[-1]]))
    ca_changed('MTC-extension-wrong-algorithm',lambda f:extension_change(f,c.MTC_CA_OID,lambda x:[*x[:-1],c.der(4,c.seq(c.seq(c.oid('1.2.840.10045.4.3.3')),c.integer(authority.min_serial),c.integer(authority.max_serial)))]))
    ca_changed('MTC-extension-range-mismatch',lambda f:extension_change(f,c.MTC_CA_OID,lambda x:[*x[:-1],c.der(4,c.seq(c.seq(c.oid('1.2.840.10045.4.3.2')),c.integer(authority.min_serial),c.integer(authority.max_serial+1)))]))
    ca_changed('CA-wrong-subject-ID',lambda f:f.__setitem__(5,c.name('32473.999')))
    ca_changed('CA-wrong-key',lambda f:f.__setitem__(6,authority.signers[1][1]))
    ca_changed('CA-missing-keyCertSign',lambda f:extension_change(f,'2.5.29.15',lambda x:[*x[:-1],c.der(4,c.der(3,b'\7\x80'))]))
    def unknown_critical(f):
        content=c.content(c.content(f[7],0xa3),0x30)
        f[7]=c.der(0xa3,c.seq(content,c.seq(c.oid('1.2.3.4'),c.der(1,b'\xff'),c.der(4,b''))))
    ca_changed('CA-unknown-critical-extension',unknown_critical)
    def unknown_noncritical(f):
        content=c.content(c.content(f[7],0xa3),0x30)
        f[7]=c.der(0xa3,c.seq(content,c.seq(c.oid('2.5.29.37'),c.der(4,c.seq(c.oid('1.3.6.1.5.5.7.3.1'))))))
    ca_changed('CA-unsupported-noncritical-EKU',unknown_noncritical)
    for label,value in [
        ('local-CA-ID-mismatch',replace(authority,ca_id='32473.999')),
        ('local-first-signer-not-CA',replace(authority,signers=tuple(reversed(authority.signers)))),
        ('local-CA-key-mismatch',replace(authority,signers=((authority.ca_id,authority.signers[1][1]),('32473.201',authority.signers[0][1])))),
        ('local-single-signer',replace(authority,signers=authority.signers[:1])),
        ('local-three-signers',replace(authority,signers=authority.signers+(('32473.301',authority.signers[1][1]),))),
        ('local-same-key-two-identities',replace(authority,signers=(authority.signers[0],('32473.201',authority.signers[0][1])))),
        ('local-max-serial-mismatch',replace(authority,max_serial=authority.max_serial+1)),
        ('local-wrong-log',replace(authority,log_number=2)),
    ]:add(2,label,cfg.encode_mca2(value),1)
    add(2,'local-zero-log',config[:-18]+b'\0\0'+config[-16:],1)
    add(2,'local-noncanonical-ID',config.replace(b'32473.101',b'02473.101',1),1)
    sigs=list(parts['signatures']);ext=parts['extensions'];path=[parts['inclusion_proof'][i:i+32] for i in range(0,len(parts['inclusion_proof']),32)]
    def proof(sigs,start=parts['start'],end=parts['end']):return c.proof(start,end,path,sigs,ext)
    proof_cases=[]
    def pv(label,data,accepted=False,root_hash=subtree,context=0,clock=now):proof_cases.append(dict(label=label,data=data,accepted=accepted,root=root_hash,context=context,clock=clock))
    pv('two-required-signatures',wire,True)
    pv('two-required-plus-opaque-GREASE',proof(sigs+[('32473.999',b'opaque')]),True)
    pv('two-required-plus-empty-GREASE',proof(sigs+[('32473.999',b'')]),True)
    pv('missing-CA',proof(sigs[1:]));pv('missing-additional',proof(sigs[:1]));pv('no-signatures',proof([]))
    lm=(repository/'host/mtc_fixtures/codec/landmark-0000.der').read_bytes();lm_outer,_=c.certificate_parts(lm)
    pv('landmark-proof-is-not-standalone',lm_outer[2][1][1:])
    pv('only-unknown-identity',proof([('32473.999',sigs[0][1])]))
    for i in range(2):
        altered=list(sigs);identity,signature=altered[i];signature=signature[:-1]+bytes([signature[-1]^1]);altered[i]=(identity,signature)
        pv(f'corrupt-required-signature-{i}',proof(altered))
    pv('wrong-subtree-root',wire,root_hash=bytes([subtree[0]^1])+subtree[1:])
    pv('wrong-signed-interval',proof(sigs,end=parts['end']*2))
    pv('wrong-log-domain',wire,context=1);pv('wrong-CA-domain',wire,context=2)
    pv('expired-authenticated-context',wire,clock=after+1)
    pv('truncated-proof',wire[:-1]);pv('trailing-proof',wire+b'\0')
    lines=['/* Public authority and signature vectors, not runtime evidence. */','#ifndef STM32_MTC_AUTH_VECTORS_H','#define STM32_MTC_AUTH_VECTORS_H',
           'typedef struct { const uint8_t *data; size_t len; unsigned kind, repin; uint64_t now; } BadAuthorityVector;',
           'typedef struct { const uint8_t *proof, *root; size_t len; unsigned accepted, context; uint64_t now; } AuthProofVector;']
    def emit(name,data):
        d=data or b'\0';lines.append('static const uint8_t '+name+'[] = {')
        for i in range(0,len(d),12):lines.append('    '+', '.join(f'0x{x:02x}' for x in d[i:i+12])+',')
        lines.append('};');return name
    for name,data in [('auth_root',root),('auth_ca',ca),('auth_config',config),('auth_root_pin',sha(root)),('auth_config_pin',sha(config)),('auth_tbs',tbs),('auth_proof',wire),('auth_subtree',subtree),('auth_leaf',leaf)]:emit(name,data)
    rows=[]
    for i,v in enumerate(bad):
        name=emit(f'bad_authority_{i}',v['data']);rows.append(f'    {{{name}, {len(v["data"])}u, {v["kind"]}u, {v["repin"]}u, UINT64_C({v["clock"]})}},')
    lines+=['static const BadAuthorityVector bad_authorities[] = {',*rows,'};'];rows=[]
    for i,v in enumerate(proof_cases):
        p=emit(f'auth_p{i}',v['data']);r=emit(f'auth_r{i}',v['root'])
        rows.append(f'    {{{p}, {r}, {len(v["data"])}u, {int(v["accepted"])}u, {v["context"]}u, UINT64_C({v["clock"]})}},')
    lines+=['static const AuthProofVector auth_proofs[] = {',*rows,'};']
    expected=3+2*len(bad)+1+2*len(proof_cases)+3+12
    lines += [f'#define MTC_AUTH_EXPECTED_CHECKS {expected}u',f'#define MTC_AUTH_TEST_EPOCH UINT64_C({now})',f'#define MTC_AUTH_AFTER_EPOCH UINT64_C({after+1})',
              f'#define MTC_AUTH_TEST_LOG UINT64_C({authority.log_number})',f'#define MTC_AUTH_TEST_MIN UINT64_C({authority.min_serial})',f'#define MTC_AUTH_TEST_MAX UINT64_C({authority.max_serial})','#endif','']
    header='\n'.join(lines)
    source_files=['src/mtc/mtc.c','src/mtc/core.py','src/mtc/config_formats.py']
    def extension_summary(cert):
        _,fields=c.certificate_parts(cert)
        return [{'oid_der_hex':c.items(v[1])[0][2].hex(), 'critical':len(c.items(v[1]))==3, 'value_hex':c.items(v[1])[-1][1].hex()} for v in c.items(c.content(c.content(fields[7][2],0xa3),0x30))]
    manifest={'scope':'CA direct-root authentication and subtree cosignatures only; no TLS peer verdict',
              'expected_checks':expected,'root_window':root_dates,'ca_window':ca_dates,'test_epoch':now,
              'root_pin_sha256':sha(root).hex(),'authority_pin_sha256':sha(config).hex(),
              'policy':'P-256/SHA-256, CA AND one distinct locally pinned additional signer',
              'header_sha256':sha(header.encode()).hex(),'c_verifier_executed':False,
              'root_extensions':extension_summary(root),'ca_extensions':extension_summary(ca),
              'public_files_sha256':{name:sha((fixtures/name).read_bytes()).hex() for name in ('mtc-ca.der','mtc-representation-root.pem','authority.bin')},
              'oracle_sources_sha256':{name:sha((mt_root/name).read_bytes()).hex() for name in source_files},
              'bad_authorities':[{k:v for k,v in item.items() if k!='data'}|{'index':i,'data_sha256':sha(item['data']).hex()} for i,item in enumerate(bad)],
              'proof_cases':[{k:(v.hex() if isinstance(v,bytes) else v) for k,v in item.items() if k!='data'}|{'index':i,'proof_sha256':sha(item['data']).hex()} for i,item in enumerate(proof_cases)]}
    return header,json.dumps(manifest,indent=2)+'\n'

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--mt-root',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    h,m=render(a.mt_root.resolve(),Path(__file__).resolve().parents[1]);a.output.mkdir(parents=True,exist_ok=False)
    (a.output/'mtc_auth_vectors.h').write_text(h);(a.output/'mtc-auth-vectors.json').write_text(m)
    print('Generated public fixtures only; no C/board tests executed.')
if __name__=='__main__':main()
