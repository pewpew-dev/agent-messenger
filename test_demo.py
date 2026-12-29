"""Install from a prepared local checkout without network access."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parent


class Demo(unittest.TestCase):
    def test_fresh_install_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'new installation'
            result = subprocess.run([sys.executable, str(ROOT / 'install_local.py'), str(dest)],
                                    cwd=tmp, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('usage: muninn', result.stdout)
            env = dict(os.environ, PATH=str(dest / '.venv/bin') + os.pathsep + os.environ['PATH'])
            help_text = subprocess.check_output(['muninn', '--help'], cwd=tmp, env=env, text=True)
            self.assertIn('usage: muninn', help_text)
            self.assertFalse((dest / '.local/labs').exists())
            self.assertTrue((dest / 'demo.py').is_file())
            subprocess.run([str(dest / '.venv/bin/python'), '-B', '-c',
                            'from online import task_result; from device_unregister import NOTICES'],
                           cwd=dest, env=env, check=True)
            usage = subprocess.run(['muninn', 'join-session'], cwd=tmp, env=env, capture_output=True, text=True)
            self.assertIn('link on stdin only', usage.stderr)

    def test_first_contact_under_15_seconds(self):
        with tempfile.TemporaryDirectory() as tmp:
            start = time.monotonic()
            result = subprocess.run([sys.executable, str(ROOT / 'demo.py')], cwd=tmp,
                                    capture_output=True, text=True, timeout=20)
            elapsed = time.monotonic() - start
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertLess(elapsed, 15)
            self.assertEqual(result.stdout.splitlines()[:3], [
                'alpha.test → beta.test | 첫 연락: 내일 몇 시가 좋을까요?',
                'beta.test | alpha.test 수락',
                'beta.test → alpha.test | 답장 수신: 오후 2시가 좋아요.',
            ])
            print(f'Muninn demo: {elapsed:.3f}s', flush=True)
