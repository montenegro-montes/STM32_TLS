"""Run the actual firmware dispatcher natively with mocked HAL, UART and TLS clients."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class FirmwareCampaignTests(unittest.TestCase):
    def test_actual_dispatcher_reuses_globals_recovers_and_keeps_warmups_low(self):
        cc=shutil.which('cc')
        if not cc:self.skipTest('Native C compiler unavailable')
        root=Path(__file__).resolve().parents[1]
        project=root/'firmware/wolfSSL_TLS13'
        with tempfile.TemporaryDirectory() as folder:
            binary=Path(folder)/'runtime-test'
            command=[cc,'-std=c11','-Wall','-Wextra','-Werror',
                     '-DLAB_RUNTIME_SOURCE="'+str(project/'tls13_lab/lab_runtime.c')+'"',
                     '-I'+str(project/'tls_verification_tests'),'-I'+str(project/'hybrid_tests'),
                     '-I'+str(project/'mtc_core'),str(root/'host/campaign_runtime_harness.c'),'-o',str(binary)]
            built=subprocess.run(command,capture_output=True,text=True,timeout=30)
            self.assertEqual(built.returncode,0,built.stderr)
            run=subprocess.run([str(binary)],capture_output=True,text=True,timeout=5)
            self.assertEqual(run.returncode,0,run.stderr)


if __name__=='__main__':unittest.main()
