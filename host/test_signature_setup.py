"""Prepared offline tests; no instrument, Docker, firmware build or real keys."""
from contextlib import redirect_stdout
import io
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from signature_setup import (restore_bundle, prepare_credentials, require_firmware_material,
                             local_credentials, install_public_header)


class SignatureSetupTests(unittest.TestCase):
    def setUp(self):
        for replacement in (patch('signature_setup.probe_container',return_value={'image_id':'fake image'}),
                            patch('signature_setup.prepare_x509_depths'),
                            patch('signature_setup.install_public_header',return_value=False)):
            replacement.start()
            self.addCleanup(replacement.stop)

    def settings(self, root):
        return SimpleNamespace(signature='ML-DSA-44',signature_fixtures=root/'artifacts/signature-fixtures',
                               mt_source=None,openssl='openssl',elf=root/'firmware.elf')

    def test_reuse_preserves_existing_keys_without_generator(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);args=self.settings(root)
            with patch('signature_setup.local_credentials',return_value=('unused',{},None)), \
                    patch('signature_setup.remember_bundle'), \
                    patch('signature_setup.generate_container') as run,redirect_stdout(io.StringIO()):
                self.assertFalse(prepare_credentials(args,root,'selected'))
            run.assert_not_called()
            self.assertEqual(args.signature,'ML-DSA-44')

    def test_missing_private_key_requires_preparation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);args=self.settings(root)
            with patch('signature_setup.selected_fixture',return_value=(root,{},None)), \
                    self.assertRaisesRegex(ValueError,'private key is missing'):
                local_credentials(args)

    def test_all_scope_includes_generated_p256(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);args=self.settings(root);seen=[]
            def validate(settings):
                seen.append(settings.signature)
                return ('unused',{},None)
            with patch('signature_setup.local_credentials',side_effect=validate), \
                    patch('signature_setup.remember_bundle'), \
                    patch('signature_setup.generate_container') as generate,redirect_stdout(io.StringIO()):
                self.assertFalse(prepare_credentials(args,root,'all'))
            self.assertEqual(seen[0],'P-256/SHA-256')
            from signature_profiles import PROFILES
            self.assertEqual(len(seen),len(PROFILES))
            generate.assert_not_called()

    def test_ml_dsa_scope_prepares_exactly_three_pair_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);args=self.settings(root);seen=[]
            def validate(settings):
                seen.append(settings.signature)
                return ('unused',{'files':{'trust.bin':'pinned'},
                                  'server_pair_checkpoint_range':'exact'},None)
            with patch('signature_setup.local_credentials',side_effect=validate), \
                    patch('signature_setup.remember_bundle'), \
                    patch('signature_setup.generate_container') as generate,redirect_stdout(io.StringIO()):
                self.assertFalse(prepare_credentials(args,root,'ml-dsa'))
            self.assertEqual(seen,['ML-DSA-44','ML-DSA-65','ML-DSA-87'])
            self.assertEqual(args.signature,'ML-DSA-44')
            generate.assert_not_called()

    def test_selected_p256_uses_the_same_container_generator(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);args=self.settings(root);args.signature='P-256/SHA-256'
            old=args.signature_fixtures;old.mkdir(parents=True)
            def validate(settings):
                if settings.signature_fixtures==old:raise FileNotFoundError('missing P-256')
                return ('unused',{},None)
            def generate(settings,source,destination,scope,signature):
                self.assertEqual((scope,signature),('selected','P-256/SHA-256'))
                destination.mkdir()
                (destination/'manifest.json').write_text(json.dumps({'public_header_sha256':'synthetic'}))
                return SimpleNamespace(returncode=0)
            with patch('signature_setup.local_credentials',side_effect=validate), \
                    patch('signature_setup.encoder_checkout',return_value=root/'MT'), \
                    patch('signature_setup.generate_container',side_effect=generate),redirect_stdout(io.StringIO()):
                self.assertTrue(prepare_credentials(args,root,'selected'))
            self.assertEqual(args.signature,'P-256/SHA-256')

    def test_fresh_bundle_is_remembered_without_overwriting_existing_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);args=self.settings(root);old=args.signature_fixtures;old.mkdir(parents=True)
            (old/'keep-key.pem').write_text('synthetic preserved key')
            def validate(settings):
                if settings.signature_fixtures==old:raise FileNotFoundError('missing')
                return ('unused',{},None)
            def generate(settings,source,destination,scope,signature):
                destination.mkdir()
                (destination/'manifest.json').write_text(json.dumps({'public_header_sha256':'test digest'}))
                return SimpleNamespace(returncode=0)
            with patch('signature_setup.local_credentials',side_effect=validate), \
                    patch('signature_setup.encoder_checkout',return_value=root/'MT'), \
                    patch('signature_setup.generate_container',side_effect=generate),redirect_stdout(io.StringIO()):
                self.assertTrue(prepare_credentials(args,root,'selected'))
            self.assertNotEqual(args.signature_fixtures,old)
            self.assertEqual((old/'keep-key.pem').read_text(),'synthetic preserved key')
            fresh=self.settings(root);fresh.signature_fixtures=None;restore_bundle(fresh,root)
            self.assertEqual(fresh.signature_fixtures,args.signature_fixtures)

    def test_generator_failure_does_not_change_active_bundle_or_write_pointer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);args=self.settings(root);old=args.signature_fixtures
            with patch('signature_setup.local_credentials',side_effect=FileNotFoundError), \
                    patch('signature_setup.encoder_checkout',return_value=root/'MT'), \
                    patch('signature_setup.generate_container',return_value=SimpleNamespace(returncode=1)), \
                    redirect_stdout(io.StringIO()),self.assertRaises(ValueError):
                prepare_credentials(args,root,'selected')
            self.assertEqual(args.signature_fixtures,old)
            self.assertFalse((root/'artifacts/signature-provisioning.json').exists())

    def test_elf_must_contain_selected_public_material(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);args=self.settings(root);folder=root/'profile';folder.mkdir()
            parts=[]
            for name in ('root.der','ca.der','authority.mca2','trusted-subtrees.mts1'):
                value=('synthetic '+name).encode();(folder/name).write_bytes(value);parts.append(value)
            args.elf.write_bytes(b'ELF'+b'\0'.join(parts))
            with patch('signature_setup.selected_fixture',return_value=(folder,{},None)):
                require_firmware_material(args)
                args.elf.write_bytes(b'old unrelated ELF')
                with self.assertRaises(ValueError):require_firmware_material(args)

    def test_preparation_cli_does_not_start_device_setup(self):
        import reset_measurement_menu as menu
        with patch('sys.argv',['stm32-measure','--prepare-signatures','selected','--signature','ML-DSA-44']), \
                patch.object(menu,'restore_bundle'), \
                patch.object(menu,'prepare_credentials',return_value=True) as prepare, \
                patch.object(menu,'configure_meter_at_startup') as devices:
            self.assertEqual(menu.main(),0)
        prepare.assert_called_once();devices.assert_not_called()

    def test_header_install_failure_does_not_generate_new_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);args=self.settings(root)
            with patch('signature_setup.local_credentials',return_value=('unused',{},None)), \
                    patch('signature_setup.install_public_header',side_effect=OSError('read only')), \
                    patch('signature_setup.generate_container') as generate, \
                    redirect_stdout(io.StringIO()), self.assertRaises(OSError):
                prepare_credentials(args,root,'selected')
            generate.assert_not_called()


class DepthPreparationTests(unittest.TestCase):
    def test_all_depths_prepared_and_active_signature_restored(self):
        from signature_setup import prepare_x509_depths
        from signature_profiles import PROFILES
        args=SimpleNamespace(signature='original')
        with patch('signature_setup.selected_fixture',return_value=(Path('/profile'),{},None)), \
                patch('x509_depths.ensure_depth') as ensure,redirect_stdout(io.StringIO()):
            prepare_x509_depths(args,Path('/root'),PROFILES)
        self.assertEqual(ensure.call_count,len(PROFILES)*3)
        self.assertEqual([call.args[3] for call in ensure.call_args_list], [2,3,4]*len(PROFILES))
        self.assertEqual(args.signature,'original')

    def test_failed_depth_generation_restores_selection(self):
        from signature_setup import prepare_x509_depths
        from signature_profiles import PROFILES
        args=SimpleNamespace(signature='original')
        with patch('signature_setup.selected_fixture',return_value=(Path('/profile'),{},None)), \
                patch('x509_depths.ensure_depth',side_effect=ValueError('unsupported')), \
                redirect_stdout(io.StringIO()),self.assertRaises(ValueError):
            prepare_x509_depths(args,Path('/root'),PROFILES)
        self.assertEqual(args.signature,'original')


class PublicHeaderTests(unittest.TestCase):
    def test_only_public_header_is_installed_and_old_header_is_preserved(self):
        with tempfile.TemporaryDirectory() as tmp,redirect_stdout(io.StringIO()):
            root=Path(tmp);bundle=root/'bundle';bundle.mkdir()
            public=b'/* Generated PUBLIC trust material. */\n'
            (bundle/'signature_fixture_profiles.h').write_bytes(public)
            (bundle/'manifest.json').write_text(json.dumps({'public_header_sha256':hashlib.sha256(public).hexdigest()}))
            (bundle/'server-key.pem').write_text('synthetic private key')
            args=SimpleNamespace(signature_fixtures=bundle)
            target=root/'firmware/wolfSSL_TLS13/mtc_core/signature_fixture_profiles.h'
            target.parent.mkdir(parents=True);target.write_bytes(b'previous public header')
            self.assertTrue(install_public_header(args,root))
            self.assertEqual(target.read_bytes(),public)
            self.assertFalse((target.parent/'server-key.pem').exists())
            backups=list((root/'backups').glob('*.h'))
            self.assertEqual(len(backups),1)
            self.assertEqual(backups[0].read_bytes(),b'previous public header')
            self.assertFalse(install_public_header(args,root))

    def test_changed_public_header_does_not_replace_firmware_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);bundle=root/'bundle';bundle.mkdir()
            (bundle/'signature_fixture_profiles.h').write_bytes(b'changed')
            (bundle/'manifest.json').write_text(json.dumps({'public_header_sha256':'wrong pin'}))
            target=root/'firmware/wolfSSL_TLS13/mtc_core/signature_fixture_profiles.h'
            target.parent.mkdir(parents=True);target.write_bytes(b'previous')
            with self.assertRaises(ValueError):install_public_header(SimpleNamespace(signature_fixtures=bundle),root)
            self.assertEqual(target.read_bytes(),b'previous')
