#!/usr/bin/env python3
"""Generate codec fixtures using explicit local MT encoder sources, not C tests."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


def load_oracle(mt_root):
    sys.path.insert(0, str(mt_root / 'src/mtc'))
    spec = importlib.util.spec_from_file_location('_stm32_mtc_codec_oracle', mt_root / 'src/mtc/core.py')
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def byte_array(name, data):
    lines = ['static const uint8_t ' + name + '[] = {']
    data = data or b'\0'
    for start in range(0, len(data), 12):
        lines.append('    ' + ', '.join(f'0x{v:02x}' for v in data[start:start + 12]) + ',')
    return '\n'.join(lines + ['};'])


def render(mt_root, repository):
    c = load_oracle(mt_root)
    fixtures = repository / 'host/mtc_fixtures/codec'
    source_manifest = json.loads((fixtures / 'manifest.json').read_text())
    for name, expected in source_manifest['files_sha256'].items():
        if hashlib.sha256((fixtures / name).read_bytes()).hexdigest() != expected:
            raise ValueError('Public source fixture changed: ' + name)
    originals = [(fixtures / f'standalone-{i:04d}.der').read_bytes() for i in range(16)]
    entries = []
    for cert in originals:
        outer, _ = c.certificate_parts(cert)
        extension = c.proof_components(outer[2][1][1:])['extensions']
        entries.append(c.entry(outer[0][2], extension))
    real = []
    for name in ('standalone-0000.der', 'landmark-0000.der'):
        outer, _ = c.certificate_parts((fixtures / name).read_bytes())
        wire = outer[2][1][1:]
        parts = c.proof_components(wire)
        real.append(dict(label=name, tbs=outer[0][2], wire=wire, parts=parts,
                         root=c.root(entries[parts['start']:parts['end']]), index=0))
    first_fields = c.items(c.content(real[0]['tbs'], 0x30))
    spki = first_fields[6][2]
    x509_ext = c.der(0xa3, c.seq(c.seq(c.oid('2.5.29.19'), c.der(4, b'\x30\0'))))
    fields = [c.der(0xa0, c.integer(2)), c.integer(7), c.ALG, c.name('32473.101'),
              c.seq(c.der(23, b'250101000000Z'), c.der(24, b'20270101000000Z')),
              c.seq(), spki, c.der(0x81, b'\0issuer'), c.der(0x82, b'\0subject'), x509_ext]
    synthetic = c.seq(*fields)
    unknown = c.encode_mtc_extensions([(2, b''), (0x1234, b'alpha'), (0xffff, b'omega')])
    tbs_cases = [(v['label'], v['tbs'], v['parts']['extensions']) for v in real]
    tbs_cases += [('all-optionals', synthetic, b''), ('unknown-extensions', synthetic, unknown)]
    entry_cases = [(label, c.entry(tbs, ext)) for label, tbs, ext in tbs_cases]
    entry_cases += [('null', c.null_entry()), ('null-unknown-extensions', c.null_entry(unknown))]
    proof_cases = [(v['label'], v['wire']) for v in real]
    proof_cases += [('minimal-19-byte', c.proof(0, 1, [])),
                    ('opaque-unknowns-and-grease', c.proof(0, 1, [], [('1', b''), ('2.0', b'opaque')], unknown)),
                    ('uint48-boundary', c.proof((1 << 48)-2, (1 << 48)-1, []))]
    invalid = []
    def bad(kind, label, data, ext=b''):
        invalid.append(dict(kind=kind, label=label, data=data, ext=ext))
    def wire(ext=b'', start=0, end=1, path=b'', signatures=b''):
        return c.vec(ext)+c.uint(start,6)+c.uint(end,6)+c.vec(path)+c.vec(signatures,3)
    sig = lambda identity, signature=b'x': c.vec(identity,1)+c.vec(signature)
    bad(0,'old-uint16-signature-vector', c.proof(0,1,[])[:-1])
    bad(0,'trailing-proof-byte',c.proof(0,1,[])+b'\0')
    bad(0,'duplicate-extension',wire(b'\0\1\0\0'*2))
    bad(0,'unordered-extension',wire(b'\0\2\0\0\0\1\0\0'))
    bad(0,'truncated-extension',wire(b'\0\1\0\2x'))
    bad(0,'extension-limit',wire(c.uint(1,2)+c.vec(b'x'*509)))
    bad(0,'empty-interval',wire(end=0))
    bad(0,'reversed-interval',wire(start=2,end=1))
    bad(0,'misaligned-subtree',wire(start=1,end=3))
    bad(0,'partial-sibling',wire(path=b'x'*31))
    bad(0,'too-many-siblings',wire(path=b'x'*(49*32)))
    bad(0,'duplicate-signer',wire(signatures=sig(b'\1')*2))
    bad(0,'unordered-signer',wire(signatures=sig(b'\2')+sig(b'\1')))
    bad(0,'length-first-signer-order',wire(signatures=sig(b'\1\0')+sig(b'\2')))
    bad(0,'empty-signer-id',wire(signatures=sig(b'')))
    bad(0,'noncanonical-signer-id',wire(signatures=sig(b'\x80\0')))
    bad(0,'unterminated-signer-id',wire(signatures=sig(b'\x81')))
    bad(0,'uint64-signer-component-overflow',wire(signatures=sig(b'\x82'+b'\x80'*8+b'\0')))
    bad(0,'signer-id-limit',wire(signatures=sig(b'\1'*65)))
    bad(0,'signature-limit',wire(signatures=sig(b'\1',b'x'*513)))
    bad(0,'signer-count-limit',wire(signatures=b''.join(sig(bytes([i])) for i in range(1,10))))
    bad(0,'truncated-signature-length',wire(signatures=b'\1\1\0'))
    bad(0,'truncated-signature-value',wire(signatures=b'\1\1\0\2x'))
    bad(0,'uint24-length-overrun',c.proof(0,1,[])[:-3]+b'\xff\xff\xff')
    bad(0,'uint16-extension-overrun',b'\xff\xff'+c.proof(0,1,[])[2:])
    for label, data in [('null-with-payload',c.null_entry()+b'x'),
                        ('unknown-entry-type',b'\0\0\0\2'),
                        ('empty-tbs-entry',b'\0\0\0\1'),
                        ('duplicate-entry-extension',b'\0\10'+b'\0\1\0\0'*2+b'\0\0'),
                        ('unordered-entry-extension',b'\0\10'+b'\0\2\0\0\0\1\0\0'+b'\0\0'),
                        ('wrapped-tbs-log-entry', b'\0\0\0\1'+c.seq(c.entry(synthetic)[4:])),
                        ('trailing-entry-byte',c.entry(synthetic)+b'\0')]:
        bad(1,label,data)
    # Replace individual DER fields without executing the C codec.
    def tbs_bad(label, replacements=None, sequence=None):
        values=list(fields)
        if replacements:
            for index,value in replacements.items(): values[index]=value
        bad(2,label,c.seq(*(values if sequence is None else sequence)))
    body=c.content(synthetic,0x30)
    width=max(1,(len(body).bit_length()+7)//8)
    bad(2,'nonminimal-DER-length',b'\x30'+bytes([0x80+width+1])+b'\0'+len(body).to_bytes(width,'big')+body)
    bad(2,'indefinite-DER-length',b'\x30\x80'+body+b'\0\0')
    bad(2,'trailing-tbs-byte',synthetic+b'\0')
    bad(2,'truncated-tbs',synthetic[:-1])
    tbs_bad('missing-v3-version',sequence=fields[1:])
    tbs_bad('explicit-v1-version',{0:c.der(0xa0,c.integer(0))})
    tbs_bad('negative-serial',{1:c.der(2,b'\xff')})
    tbs_bad('nonminimal-integer',{1:c.der(2,b'\0\7')})
    tbs_bad('nonminimal-short-length',{5:b'\x30\x81\0'})
    tbs_bad('bad-time-format',{4:c.seq(c.der(23,b'250101000000+'),c.der(23,b'260101000000Z'))})
    tbs_bad('bad-validity-fields',{4:c.seq(c.integer(1),c.integer(2))})
    tbs_bad('noncanonical-boolean',{9:c.der(0xa3,c.seq(c.seq(c.oid('2.5.29.19'),c.der(1,b'\1'),c.der(4,b'\x30\0'))))})
    tbs_bad('noncanonical-OID',{2:c.seq(c.der(6,b'\x80\0'))})
    spki_fields=c.items(c.content(spki,0x30))
    tbs_bad('spki-empty-bit-string',{6:c.seq(spki_fields[0][2],c.der(3,b'\0'))})
    tbs_bad('spki-invalid-unused-bits',{6:c.seq(spki_fields[0][2],c.der(3,b'\10x'))})
    tbs_bad('spki-extra-fields',{6:c.seq(spki_fields[0][2],spki_fields[1][2],c.integer(1))})
    tbs_bad('algorithm-extra-parameters',{2:c.seq(c.oid(c.PROOF_OID),c.der(5,b''),c.der(5,b''))})
    tbs_bad('optional-order',sequence=fields[:7]+[fields[8],fields[7],fields[9]])
    tbs_bad('duplicate-optional',sequence=fields+[fields[9]])
    bad(2,'duplicate-builder-extensions',synthetic,b'\0\1\0\0'*2)
    a=c.seq(c.oid('2.5.4.3'),c.der(12,b'A'));b=c.seq(c.oid('2.5.4.3'),c.der(12,b'B'))
    tbs_bad('noncanonical-SET',{5:c.seq(c.der(0x31,b+a))})
    nested=c.seq()
    for _ in range(14): nested=c.seq(nested)
    tbs_bad('DER-depth-limit',{5:nested})
    tbs_bad('DER-node-limit',{5:c.seq(*(c.integer(1) for _ in range(513)))})
    tbs_bad('invalid-Name-schema',{5:c.seq(c.integer(1))})
    tbs_bad('noncanonical-UTF8',{5:c.seq(c.der(0x31,c.seq(c.oid('2.5.4.3'),c.der(12,b'\xc0\x80'))))})
    one_extension=c.seq(c.oid('2.5.29.19'),c.der(4,b'\x30\0'))
    tbs_bad('duplicate-X509-extension-OID',{9:c.der(0xa3,c.seq(one_extension,one_extension))})
    tbs_bad('X509-extension-count-limit',{9:c.der(0xa3,c.seq(*(c.seq(c.oid(f'1.2.3.{i}'),c.der(4,b'')) for i in range(33))))})
    tbs_bad('explicit-default-critical-FALSE',{9:c.der(0xa3,c.seq(c.seq(c.oid('2.5.29.19'),c.der(1,b'\0'),c.der(4,b'\x30\0'))))})
    payload=c.items(c.entry(synthetic)[4:])
    for size in (31,33):
        changed=[v[2] for v in payload];changed[5]=c.der(4,b'x'*size)
        bad(1,f'SPKI-hash-length-{size}',b'\0\0\0\1'+b''.join(changed))
    changed=[v[2] for v in payload];changed[0]=c.der(0xa0,c.integer(1))
    bad(1,'log-entry-v2-profile',b'\0\0\0\1'+b''.join(changed))
    lines=['/* Generated codec vectors; public inputs, no trust assertion. */',
           '#ifndef STM32_MTC_CODEC_VECTORS_H','#define STM32_MTC_CODEC_VECTORS_H',
           '#include <stddef.h>','#include <stdint.h>',
           'typedef struct { const uint8_t *wire, *extensions, *inclusion; size_t len, ext_len, inclusion_len, signatures; uint64_t start, end; } ProofVector;',
           'typedef struct { const uint8_t *tbs, *extensions, *entry, *leaf; size_t tbs_len, ext_len, entry_len; } TbsVector;',
           'typedef struct { const uint8_t *wire; size_t len; unsigned type; } EntryVector;',
           'typedef struct { const uint8_t *wire, *extensions; size_t len, ext_len; unsigned kind; } BadVector;']
    def emit(name,data): lines.append(byte_array(name,data));return name
    proof_rows=[];tbs_rows=[];entry_rows=[];bad_rows=[];details=[]
    for i,(label,wire) in enumerate(proof_cases):
        p=c.proof_components(wire);name=emit(f'cp{i}',wire)
        ext=emit(f'cp{i}_ext',p['extensions']);inc=emit(f'cp{i}_path',p['inclusion_proof'])
        proof_rows.append(f'    {{{name}, {ext}, {inc}, {len(wire)}u, {len(p["extensions"])}u, {len(p["inclusion_proof"])}u, {len(p["signatures"])}u, UINT64_C({p["start"]}), UINT64_C({p["end"]})}},')
        details.append(dict(group='proof',index=i,label=label,wire_hex=wire.hex()))
    for i,(label,tbs,ext) in enumerate(tbs_cases):
        entry=c.entry(tbs,ext);leaf=hashlib.sha256(b'\0'+entry).digest()
        names=[emit(f'ct{i}_{field}',data) for field,data in [('tbs',tbs),('ext',ext),('entry',entry),('leaf',leaf)]]
        tbs_rows.append('    {'+', '.join(names)+f', {len(tbs)}u, {len(ext)}u, {len(entry)}u'+'},')
        details.append(dict(group='tbs',index=i,label=label,tbs_hex=tbs.hex(),extensions_hex=ext.hex(),entry_hex=entry.hex(),leaf_sha256=leaf.hex()))
    for i,(label,entry) in enumerate(entry_cases):
        name=emit(f'ce{i}',entry);entry_rows.append(f'    {{{name}, {len(entry)}u, {c.MTCLogEntry.decode(entry).entry_type}u}},')
        details.append(dict(group='entry',index=i,label=label,wire_hex=entry.hex()))
    for i,v in enumerate(invalid):
        name=emit(f'cb{i}',v['data']);ext=emit(f'cb{i}_ext',v['ext'])
        bad_rows.append(f'    {{{name}, {ext}, {len(v["data"])}u, {len(v["ext"])}u, {v["kind"]}u}},')
        details.append(dict(group='invalid',index=i,label=v['label'],kind=v['kind'],wire_hex=v['data'].hex(),extensions_hex=v['ext'].hex()))
    roots=[emit(f'codec_root{i}',v['root']) for i,v in enumerate(real)]
    for typ,name,rows in [('ProofVector','codec_proofs',proof_rows),('TbsVector','codec_tbs',tbs_rows),('EntryVector','codec_entries',entry_rows),('BadVector','codec_bad',bad_rows)]:
        lines += [f'static const {typ} {name}[] = {{',*rows,'};']
    # Counts mirror the documented target harness; no verifier is executed here.
    expected=sum(2+2*len(w) for _,w in proof_cases)+len(tbs_cases)*7+len(entry_cases)*2+len(invalid)*2+4+16
    lines += [f'#define MTC_CODEC_EXPECTED_CHECKS {expected}u', '#endif','']
    header='\n'.join(lines)
    reference_files=['src/mtc/core.py','src/mtc/mtc.c','src/mtc/trust_anchor_ids.py','src/mtc/reference/draft-ietf-plants-merkle-tree-certs-07.txt']
    manifest={'schema':1,'draft':c.DRAFT,'scope':'codec and Merkle fixture compatibility; no signature or CA authentication',
              'oracle':'Explicit MT Python encoder plus hashlib; no C verification executed',
              'oracle_files_sha256':{name:hashlib.sha256((mt_root/name).read_bytes()).hexdigest() for name in reference_files},
              'public_input_manifest_sha256':hashlib.sha256((fixtures/'manifest.json').read_bytes()).hexdigest(),
              'header_sha256':hashlib.sha256(header.encode()).hexdigest(),'expected_checks':expected,
              'proof_count':len(proof_cases),'tbs_count':len(tbs_cases),'entry_count':len(entry_cases),'invalid_count':len(invalid),
              'real_expected_roots':[v['root'].hex() for v in real],'cases':details}
    return header,json.dumps(manifest,indent=2)+'\n'


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mt-root',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    args=p.parse_args()
    header,manifest=render(args.mt_root.resolve(),Path(__file__).resolve().parents[1])
    args.output.mkdir(parents=True,exist_ok=False)
    (args.output/'mtc_codec_vectors.h').write_text(header)
    (args.output/'mtc-codec-vectors.json').write_text(manifest)
    print('Created codec fixtures; no C/board tests executed.')


if __name__=='__main__': main()
