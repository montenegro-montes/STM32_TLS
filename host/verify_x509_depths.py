"""Operator-run Docker TLS checks: root-only fresh clients and omitted intermediates.

This checks OpenSSL interoperability, not STM32/wolfSSL execution or energy.
"""
import argparse
import hashlib
import json
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time


def verify(openssl, base, depths, output):
    records=[];reference=None
    output.mkdir(mode=0o700,parents=True,exist_ok=False)
    for depth in (2,3,4):
        fixtures=(base if depth==2 else depths/('D'+str(depth)))/'verification_certs'
        key=fixtures/'server-key.pem';root=fixtures/'root-ca.pem';leaf=fixtures/'valid.pem'
        public=subprocess.run([openssl,'pkey','-in',str(key),'-pubout','-outform','DER'],capture_output=True,check=True,timeout=30).stdout
        pins=(hashlib.sha256(public).hexdigest(),hashlib.sha256(root.read_bytes()).hexdigest())
        if reference is None:reference=pins
        if pins!=reference:raise ValueError('Root/server public key changed between depths')
        chain=(fixtures/'intermediates.pem').read_bytes() if depth>2 else b''
        import re
        certificates=re.findall(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',chain,re.S)
        manifest=json.loads((fixtures/'manifest.json').read_text())
        for omit in [None]+list(range(1,depth-1)):
            sent=[c for i,c in enumerate(certificates,1) if i!=omit]
            label='D%d-%s'%(depth,'complete' if omit is None else 'omit%d'%omit)
            # Reserve an available loopback port; no target/hardware traffic.
            with socket.socket() as probe:probe.bind(('127.0.0.1',0));port=probe.getsockname()[1]
            wire=output/(label+'-intermediates.pem');wire.write_bytes(b'\n'.join(sent)+b'\n')
            server=[openssl,'s_server','-accept','127.0.0.1:'+str(port),'-tls1_3',
                '-groups','P-256','-ciphersuites','TLS_AES_128_GCM_SHA256','-num_tickets','0',
                '-cert',str(leaf),'-key',str(key),'-www','-naccept','1']
            if sent:server+=['-cert_chain',str(wire)]
            with (output/(label+'-server.log')).open('w') as log:
                process=subprocess.Popen(server,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
                try:
                    deadline=time.monotonic()+10
                    while time.monotonic()<deadline:
                        log.flush()
                        if 'ACCEPT' in (output/(label+'-server.log')).read_text():break
                        if process.poll() is not None:raise ValueError('Server exited before listening: '+label)
                        time.sleep(0.05)
                    else:raise ValueError('No listening server: '+label)
                    client=[openssl,'s_client','-connect','127.0.0.1:'+str(port),'-tls1_3',
                        '-groups','P-256','-ciphersuites','TLS_AES_128_GCM_SHA256','-verify_return_error',
                        '-verify_hostname','stm32-lab.local','-CAfile',str(root),'-no-CApath','-no-CAstore','-showcerts']
                    result=subprocess.run(client,input=b'GET / HTTP/1.0\r\n\r\n',capture_output=True,timeout=20)
                    (output/(label+'-client.log')).write_bytes(result.stdout+result.stderr)
                    observed=re.findall(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',result.stdout,re.S)
                    hashes=[hashlib.sha256(ssl.PEM_cert_to_DER_cert(c.decode())).hexdigest() for c in observed]
                    expected=manifest['cases']['valid'].get('wire_certificate_sha256',
                        [manifest['cases']['valid']['certificate_sha256']])[:]
                    if omit is not None:del expected[omit]
                    passed=(result.returncode==0) if omit is None else (result.returncode!=0 and
                        (b'unable to get local issuer certificate' in result.stderr or b'unable to verify' in result.stderr))
                    wire_checked=hashes==expected
                    passed=passed and (wire_checked or (omit is not None and not hashes)) and manifest['trusted_ca_sha256'] not in hashes
                    records.append(dict(x509_depth=depth,omitted_intermediate=omit,passed=passed,
                        server_spki_sha256=pins[0],root_pem_sha256=pins[1],wire_certificate_sha256=hashes,
                        client_exit_code=result.returncode,client_trust='root only; new process, no session, no default CA path/store'))
                    records[-1]['wire_check']='matched' if wire_checked else 'unavailable after rejected handshake'
                finally:
                    if process.poll() is None:process.terminate()
                    try:process.wait(timeout=3)
                    except subprocess.TimeoutExpired:process.kill();process.wait()
    (output/'verification.json').write_text(json.dumps(dict(scope='OpenSSL Docker TLS only; not STM32',checks=records),indent=2)+'\n')
    if not all(r['passed'] for r in records):raise ValueError('One or more chain TLS checks failed; inspect verification.json/logs')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base',type=Path,required=True);parser.add_argument('--depths',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True);parser.add_argument('--openssl',default='/opt/mtc/openssl.sh')
    args=parser.parse_args();verify(args.openssl,args.base,args.depths,args.output)
