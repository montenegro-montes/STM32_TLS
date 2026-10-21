#!/usr/bin/env python3
"""Reproduce public candidate material only; no private keys, processes or tests."""
import argparse
from pathlib import Path
import base64,hashlib,json
from datetime import datetime,timezone

def sha(data):return hashlib.sha256(data).hexdigest()
def items(data):
    out=[];pos=0
    while pos<len(data):
        begin=pos;tag=data[pos];pos+=1
        if tag&31==31 or pos==len(data):raise ValueError('DER tag/length')
        n=data[pos];pos+=1
        if n&128:
            width=n&127
            if not 1<=width<=4 or width>len(data)-pos or data[pos]==0:raise ValueError('DER length')
            n=int.from_bytes(data[pos:pos+width],'big');pos+=width
            if n<128:raise ValueError('nonminimal DER length')
        if n>len(data)-pos:raise ValueError('truncated DER')
        out.append((tag,data[pos:pos+n],data[begin:pos+n]));pos+=n
    return out

def cert(data):
    top=items(data)
    if len(top)!=1 or top[0][0]!=48:raise ValueError('Certificate DER')
    outer=items(top[0][1])
    if len(outer)!=3 or outer[0][0]!=48:raise ValueError('Certificate fields')
    fields=items(outer[0][1])
    if len(fields)<7 or fields[0][0]!=160:raise ValueError('v3 Certificate')
    return fields

def clock(value):
    tag,body,_=value;text=body.decode('ascii')
    if tag==23:text=('19' if int(text[:2])>=50 else '20')+text
    elif tag!=24:raise ValueError('Time')
    return int(datetime.strptime(text,'%Y%m%d%H%M%SZ').replace(tzinfo=timezone.utc).timestamp())

def window(data):return [clock(v) for v in items(cert(data)[4][1])]
def pem(data):
    encoded=base64.b64encode(data).decode('ascii')
    return ('-----BEGIN CERTIFICATE-----\n'+'\n'.join(encoded[i:i+64] for i in range(0,len(encoded),64))+'\n-----END CERTIFICATE-----\n').encode()


def generate(inputs, output):
    output.mkdir(parents=True,exist_ok=False)
    core=output/'firmware/wolfSSL_TLS13/mtc_core'
    pub=output/'host/mtc_network'
    core.mkdir(parents=True);pub.mkdir(parents=True)
    provenance=json.loads((inputs/'provenance.json').read_text())
    for name,expected in provenance['public_input_sha256'].items():
        if sha((inputs/name).read_bytes())!=expected:raise ValueError('Public source changed: '+name)
    auth=provenance['auth']
    root_pem=(inputs/'root.pem').read_bytes()
    root_der=base64.b64decode(b''.join(root_pem.splitlines()[1:-1]),validate=True)
    ca=(inputs/'ca.der').read_bytes()
    config=(inputs/'authority.mca2').read_bytes()
    server=(inputs/'server.der').read_bytes()
    if sha(root_der)!=auth['root_pin_sha256'] or sha(config)!=auth['authority_pin_sha256']:
        raise ValueError('Public pin mismatch; no replacement trust material generated')
    if sha(ca)!=auth['public_files_sha256']['mtc-ca.der']:raise ValueError('Public CA mismatch')
    source_manifest=provenance['codec']
    if sha(server)!=source_manifest['files_sha256']['standalone-0000.der']:raise ValueError('Public server mismatch')
    if config[:4]!=b'MCA2' or len(config)<5+config[4]:raise ValueError('MCA2 framing')
    ca_id=config[5:5+config[4]].decode('ascii')
    if not ca_id or any(not p.isdecimal() or str(int(p))!=p for p in ca_id.split('.')):raise ValueError('CA ID')
    server_fields=cert(server);spki=server_fields[6][2]
    windows={'representation_root':window(root_der),'mtc_ca':window(ca),'server':window(server)}
    pub.joinpath('server.pem').write_bytes(pem(server))

    arrays={'network_root_der':root_der,'network_ca_der':ca,'network_authority_mca2':config}
    lines=['/* Prepared public network material. Not an executed TLS result. */',
           '#ifndef STM32_MTC_NETWORK_FIXTURE_H','#define STM32_MTC_NETWORK_FIXTURE_H',
           '#include "mtc_network_client.h"']
    for name,data in arrays.items():
        lines.append(f'static const uint8_t {name}[] = {{')
        for i in range(0,len(data),12):lines.append('    '+', '.join(f'0x{x:02x}' for x in data[i:i+12])+',')
        lines.append('};')
    lines.append('static const MtcTrustPins network_trust_pins = {')
    for pin in (bytes.fromhex(auth['root_pin_sha256']),bytes.fromhex(auth['authority_pin_sha256'])):
        lines.append('    {'+', '.join(f'0x{x:02x}' for x in pin)+'},')
    lines += ['};','#define MTC_NETWORK_EXPECTED_DNS "server.mtc.example.com"','#endif','']
    core.joinpath('mtc_network_fixture.h').write_text('\n'.join(lines))
    core.joinpath('mtc_network_fixture.c').write_text('''/* Explicit laboratory-only provisioning; no embedded private key or old clock. */
    #include "mtc_network_fixture.h"
    int mtc_network_fixture_run(UART_HandleTypeDef *uart, MtcNetworkGroup group)
    {
        /* Explicit empty local revocation list, not global revocation assurance. */
        static const MtcCredentialPolicy policy={NULL,0};
        MtcNetworkConfig config;
        config.representation_root.data=network_root_der;
        config.representation_root.len=sizeof(network_root_der);
        config.ca_certificate.data=network_ca_der; config.ca_certificate.len=sizeof(network_ca_der);
        config.authority_config.data=network_authority_mca2;
        config.authority_config.len=sizeof(network_authority_mca2);
        config.pins=&network_trust_pins; config.policy=&policy;
        config.expected_dns=MTC_NETWORK_EXPECTED_DNS;
        config.expected_dns_len=sizeof(MTC_NETWORK_EXPECTED_DNS)-1;
        config.group=group; config.phase_timeout_ms=120000u;
        return mtc_network_run(uart,&config);
    }
    ''')
    manifest={'schema':1,'status':'prepared, not installed or executed',
        'profile':'local Plants-07/TAI-04 standalone P-256 authentication, two configured signers',
        'source_snapshot':source_manifest['origin_snapshot'],'expected_dns':'server.mtc.example.com',
        'server_credential_id':ca_id,'server_serial':int.from_bytes(server_fields[1][1],'big'),
        'server_certificate_sha256_der':sha(server),'server_certificate_sha256_pem':sha(pem(server)),
        'server_spki_sha256':sha(spki),'root_pin_sha256':auth['root_pin_sha256'],
        'authority_pin_sha256':auth['authority_pin_sha256'],'validity_utc_epoch':windows,
        'valid_from':max(v[0] for v in windows.values()),'valid_until':min(v[1] for v in windows.values()),
        'firmware_material_sha256':sha(core.joinpath('mtc_network_fixture.h').read_bytes()),
        'source_files_sha256':provenance['source_files_sha256'],
        'private_key_copied':False,'historical_test_clock_used':False,'network_or_target_test_executed':False}
    pub.joinpath('manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--inputs',type=Path,default=Path(__file__).resolve().parents[1]/'inputs')
    p.add_argument('--output',type=Path,required=True,help='new directory for generated files')
    args=p.parse_args()
    generate(args.inputs.resolve(),args.output.resolve())
    print('Public material written; no verifier or network/board process executed.')


if __name__=='__main__': main()
