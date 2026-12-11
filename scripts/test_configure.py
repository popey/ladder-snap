"""Run the real hook against an owned snapctl fixture; no service is changed."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HOOK = Path(__file__).resolve().parents[1] / 'snap/hooks/configure'


class ConfigureTests(unittest.TestCase):
    def invoke(self, port='', userpass='', get_failure=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            control = root / 'snapctl'
            control.write_text('''#!/bin/sh
case "$1:$2" in
  get:port) [ "$FIXTURE_GET_FAIL" = 0 ] || exit 1; printf '%s\\n' "$FIXTURE_PORT";;
  get:userpass) printf '%s\\n' "$FIXTURE_AUTH";;
  restart:ladder) touch "$FIXTURE_RESTART";;
  *) exit 1;;
esac
''')
            control.chmod(0o700)
            marker = root / 'restart'
            env = {**os.environ, 'PATH': directory + ':' + os.environ['PATH'],
                   'FIXTURE_PORT': port, 'FIXTURE_AUTH': userpass,
                   'FIXTURE_GET_FAIL': str(int(get_failure)), 'FIXTURE_RESTART': str(marker)}
            result = subprocess.run(['bash', str(HOOK)], env=env, capture_output=True, text=True, timeout=5)
            return result, marker.exists()

    def test_valid_ports(self):
        for port in ('', '1', '8080', '65535', '0080'):
            with self.subTest(port=port):
                result, restarted = self.invoke(port)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(restarted)

    def test_invalid_ports_do_not_restart(self):
        for port in ('0', '-1', '65536', '9999999999999999999999999999999999999999',
                     'http', '80\n81', '80 81'):
            with self.subTest(port=port):
                result, restarted = self.invoke(port)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(restarted)
                self.assertNotIn('integer expression expected', result.stderr)

    def test_invalid_auth_does_not_restart_or_disclose_value(self):
        for value in ('fixture-secret', ':fixture-secret', 'fixture-secret:', 'user:fixture-secret:extra'):
            with self.subTest(value=value):
                result, restarted = self.invoke(userpass=value)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(restarted)
                self.assertNotIn('fixture-secret', result.stdout + result.stderr)

    def test_valid_auth(self):
        result, restarted = self.invoke(userpass='fixture:owned-password')
        self.assertEqual(result.returncode, 0)
        self.assertTrue(restarted)

    def test_configuration_read_failure_does_not_restart(self):
        result, restarted = self.invoke(get_failure=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(restarted)


if __name__ == '__main__':
    unittest.main()
