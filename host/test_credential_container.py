"""Prepared Docker credential tests with mocked subprocesses; no containers run."""
import json
import subprocess
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from credential_container import generate_container, checked_container_key, probe_container, execute_container


class CredentialContainerTests(unittest.TestCase):
    def settings(self):
        return SimpleNamespace(image='mt-tls-lab:local')

    def response(self, **extra):
        return SimpleNamespace(returncode=0,stderr='',stdout=json.dumps(dict(
            openssl_version='OpenSSL from existing MTC image',source_commit='existing source commit',**extra))+'\n')

    def test_probe_uses_local_image_and_does_not_open_a_network_or_mount_keys(self):
        args=self.settings()
        with patch('credential_container.require_local_image',return_value='sha256:pinned'), \
                patch('credential_container.subprocess.run',return_value=self.response()) as run:
            result=probe_container(args,'all','ML-DSA-44')
        command=run.call_args.args[0]
        self.assertEqual(command[command.index('--network')+1],'none')
        self.assertNotIn('--mount',command)
        self.assertIn('--read-only',command)
        self.assertEqual(args.image,'sha256:pinned')
        self.assertEqual(result['image_id'],'sha256:pinned')

    def test_generation_uses_container_python_openssl_and_readonly_encoder(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source=root/'MT';(source/'src/mtc').mkdir(parents=True)
            destination=root/'bundles/new';args=self.settings()
            with patch('credential_container.require_local_image',return_value='sha256:pinned'), \
                    patch('credential_container.subprocess.run',return_value=SimpleNamespace(returncode=0)) as run:
                generate_container(args,source,destination,'all','ML-DSA-44')
            command=run.call_args.args[0]
            self.assertEqual(command[command.index('--openssl')+1],'/opt/mtc/openssl.sh')
            self.assertEqual(command[command.index('--output')+1],'/output/new')
            mounts=[command[i+1] for i,value in enumerate(command) if value=='--mount']
            self.assertTrue(any('target=/encoder/src/mtc,readonly' in value for value in mounts))
            self.assertTrue(any('target=/output' in value and 'readonly' not in value for value in mounts))
            self.assertFalse(destination.exists())

    def test_combined_generation_requests_all_profiles_and_a2_pair(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source=root/'MT';(source/'src/mtc').mkdir(parents=True)
            with patch('credential_container.require_local_image',return_value='sha256:pinned'), \
                    patch('credential_container.subprocess.run',return_value=SimpleNamespace(returncode=0)) as run:
                generate_container(self.settings(),source,root/'bundles/new','all-a2','ML-DSA-44')
            command=run.call_args.args[0]
            self.assertEqual(command[command.index('--signature')+1],'all')
            self.assertIn('--a2-coverage-pair',command)

    def test_key_check_exports_no_private_bytes_and_requires_matching_public_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            key=Path(tmp)/'server-key.pem';key.write_text('synthetic private data')
            with patch('credential_container.require_local_image',return_value='sha256:pinned'), \
                    patch('credential_container.subprocess.run',return_value=self.response(server_spki_sha256='expected')) as run:
                self.assertEqual(checked_container_key(self.settings(),key,'expected','ML-DSA-44')['server_spki_sha256'],'expected')
                command=run.call_args.args[0]
                self.assertNotIn('synthetic private data',' '.join(command))
                self.assertTrue(any('target=/private/server-key.pem,readonly' in part for part in command))
            with patch('credential_container.require_local_image',return_value='sha256:pinned'), \
                    patch('credential_container.subprocess.run',return_value=self.response(server_spki_sha256='wrong')), \
                    self.assertRaises(ValueError):
                checked_container_key(self.settings(),key,'expected','ML-DSA-44')

    def test_old_image_error_is_not_a_host_openssl_fallback(self):
        with patch('credential_container.require_local_image',return_value='sha256:old'), \
                patch('credential_container.subprocess.run',return_value=SimpleNamespace(returncode=2,
                      stdout='',stderr='credential_tool.py missing')),self.assertRaisesRegex(ValueError,'Rebuild'):
            probe_container(self.settings(),'all','ML-DSA-44')

    def test_timeout_cleans_up_only_the_owned_container(self):
        with patch('credential_container.subprocess.run',side_effect=[
                subprocess.TimeoutExpired('docker',1),SimpleNamespace(returncode=0)]) as run:
            with self.assertRaises(subprocess.TimeoutExpired):
                execute_container(['docker','run','--rm','image','command'],1)
        started=run.call_args_list[0].args[0]
        name=started[started.index('--name')+1]
        self.assertTrue(name.startswith('stm32-credentials-'))
        self.assertEqual(run.call_args_list[1].args[0],['docker','rm','--force',name])
