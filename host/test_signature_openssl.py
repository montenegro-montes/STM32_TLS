"""Prepared capability tests with simulated binaries; no OpenSSL commands run."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from signature_openssl import select_openssl, installed_candidates, key_algorithm_aliases
from signature_profiles import profile


class SignatureOpenSSLTests(unittest.TestCase):
    def probe(self, command, **unused):
        binary, operation = command[:2]
        if operation=='version':
            return SimpleNamespace(returncode=0,stdout='LibreSSL old' if binary=='/old' else 'OpenSSL compatible',stderr='')
        if operation=='pkeyutl':
            return SimpleNamespace(returncode=0,stdout='',stderr='-rawin -digest')
        if command[1:] == ['list','-public-key-algorithms']:
            return SimpleNamespace(returncode=0,stdout='IDs: { EC, ML-DSA-44, SLH-DSA-SHA2-128s } @ default',stderr='')
        return SimpleNamespace(returncode=0,stdout='EC ECDSA ML-DSA-44 SLH-DSA-SHA2-128s',stderr='')

    def test_old_default_is_skipped_and_compatible_candidate_selected(self):
        with patch('signature_openssl.installed_candidates',return_value=['/old','/new']), \
                patch('signature_openssl.shutil.which',side_effect=lambda p:p), \
                patch('signature_openssl.subprocess.run',side_effect=self.probe) as run:
            self.assertEqual(select_openssl('openssl',[profile(1),profile(3),profile(6)]),'/new')
        self.assertFalse(any('genpkey' in c.args[0] for c in run.call_args_list))

    def test_rawin_support_is_checked_before_inventory(self):
        def probe(command, **unused):
            return SimpleNamespace(returncode=0,stdout='OpenSSL old' if command[1]=='version' else '',stderr='-sign')
        with patch('signature_openssl.installed_candidates',return_value=['/old']), \
                patch('signature_openssl.shutil.which',return_value='/old'), \
                patch('signature_openssl.subprocess.run',side_effect=probe),self.assertRaisesRegex(ValueError,'rawin'):
            select_openssl('openssl',[profile(1)])

    def test_missing_requested_algorithm_is_not_silently_accepted(self):
        with patch('signature_openssl.installed_candidates',return_value=['/new']), \
                patch('signature_openssl.shutil.which',return_value='/new'), \
                patch('signature_openssl.subprocess.run',side_effect=self.probe),self.assertRaisesRegex(ValueError,'ML-DSA-87'):
            select_openssl('openssl',[profile(5)])

    def test_explicit_path_is_not_replaced(self):
        self.assertEqual(installed_candidates('/chosen/openssl'),['/chosen/openssl'])

    def test_provider_key_aliases_are_used_without_changing_requested_profiles(self):
        selected=[profile(1),profile(3),profile(6),profile(17)]
        aliases=key_algorithm_aliases('Provided: { EC } { mldsa44 } { slhdsasha2128s } { slhdsashake256f }',selected)
        self.assertEqual(aliases['P-384/SHA-384'],'EC')
        self.assertEqual(aliases['ML-DSA-44'],'mldsa44')
        self.assertEqual(aliases['SLH-DSA-SHA2-128s'],'slhdsasha2128s')
        self.assertEqual(aliases['SLH-DSA-SHAKE-256f'],'slhdsashake256f')

    def test_native_name_is_preserved_when_advertised(self):
        self.assertEqual(key_algorithm_aliases('{ ML-DSA-44, mldsa44 }',[profile(3)]),
                         {'ML-DSA-44':'ML-DSA-44'})

    def test_description_is_not_treated_as_a_fetch_alias(self):
        aliases=key_algorithm_aliases('Name: ML-DSA-44 implementation\n IDs: { mldsa44 } @ oqsprovider',[profile(3)])
        self.assertEqual(aliases['ML-DSA-44'],'mldsa44')

    def test_hybrid_or_old_dilithium_is_not_a_substitute_for_mldsa(self):
        for inventory in ('dilithium2','p256_mldsa44','Name: ML-DSA signing only'):
            with self.subTest(inventory=inventory),self.assertRaises(ValueError):
                key_algorithm_aliases(inventory,[profile(3)])

    def test_signature_advertised_without_keygen_is_rejected_before_generation(self):
        def probe(command,**kwargs):
            result=self.probe(command,**kwargs)
            if command[1:] == ['list','-public-key-algorithms']:
                result.stdout='EC'
            return result
        with patch('signature_openssl.shutil.which',return_value='/new'), \
                patch('signature_openssl.subprocess.run',side_effect=probe), \
                self.assertRaisesRegex(ValueError,'key-generation'):
            select_openssl('/opt/mtc/openssl.sh',[profile(3)],fixed_toolchain=True)

    def test_fixed_image_toolchain_is_not_replaced_or_advised_to_upgrade(self):
        with patch('signature_openssl.installed_candidates') as discover, \
                patch('signature_openssl.shutil.which',return_value='/new'), \
                patch('signature_openssl.subprocess.run',side_effect=self.probe):
            with self.assertRaisesRegex(ValueError,'toolchain was preserved') as failure:
                select_openssl('/opt/mtc/openssl.sh',[profile(5)],fixed_toolchain=True)
        discover.assert_not_called()
        self.assertNotIn('Install a compatible',str(failure.exception))
