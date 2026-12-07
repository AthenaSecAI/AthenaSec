import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

FILE = Path(__file__).resolve().parents[1] / 'configure.py'
spec = importlib.util.spec_from_file_location('configure', FILE)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ConfigureTests(unittest.TestCase):
    def test_parse(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / '.env'
            path.write_text('CORTEX_URL=https://127.0.0.1:9444\nCORTEX_BLOCK_IP_RESPONDER_ID=abc\n')
            self.assertEqual(module.read_env(path)['CORTEX_BLOCK_IP_RESPONDER_ID'], 'abc')

    def test_backup_preserve_and_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / '.env'
            path.write_text('CUSTOM_SETTING=present\nCORTEX_BLOCK_IP_RESPONDER_ID=\n')
            backup = module.update_env(path, {'CORTEX_BLOCK_IP_RESPONDER_ID': 'id-1'})
            self.assertEqual(backup.read_text(), 'CUSTOM_SETTING=present\nCORTEX_BLOCK_IP_RESPONDER_ID=\n')
            self.assertIn('CUSTOM_SETTING=present', path.read_text())
            self.assertEqual(module.read_env(path)['CORTEX_BLOCK_IP_RESPONDER_ID'], 'id-1')
            self.assertIsNone(module.update_env(path, {}))
            with self.assertRaisesRegex(ValueError, 'refusing overwrite'):
                module.update_env(path, {'CORTEX_BLOCK_IP_RESPONDER_ID': 'other'})

    def test_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / 'target'
            dest.write_text('TEST=1\n')
            link = Path(directory) / '.env'
            link.symlink_to(dest)
            with self.assertRaisesRegex(ValueError, 'symlink'):
                module.update_env(link, {'TEST': '2'})

    def test_status_does_not_write(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / '.env'
            path.write_text('CORTEX_URL=\n')
            before = path.read_bytes()
            self.assertEqual(module.main(['--status', '--backend-env', str(path), '--cortex-key-file', str(Path(directory) / 'absent')]), 0)
            self.assertEqual(path.read_bytes(), before)

    def test_api_error_fails_closed_on_validate(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / '.env'
            path.write_text('CORTEX_URL=https://127.0.0.1:9444\nCORTEX_API_KEY=fake\n')
            with patch.object(module, 'enabled_responders', side_effect=ValueError('offline')):
                self.assertEqual(module.main(['--validate', '--backend-env', str(path)]), 2)

    def test_insecure_requires_loopback(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / '.env'
            path.write_text('CORTEX_URL=https://example.com\nCORTEX_API_KEY=fake\n')
            self.assertEqual(module.main(['--validate', '--insecure-local', '--backend-env', str(path)]), 2)

    def test_api_ids_must_be_present(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / '.env'
            path.write_text('CORTEX_URL=https://127.0.0.1:9444\nCORTEX_API_KEY=fake\n')
            with patch.object(module, 'enabled_responders', return_value={'valid': {'id':'valid'}}):
                self.assertEqual(module.main(['--block-id','bogus','--backend-env',str(path)]), 2)
                self.assertNotIn('CORTEX_BLOCK_IP_RESPONDER_ID=', path.read_text())

if __name__ == '__main__':
    unittest.main()

class DuplicateResponderTests(unittest.TestCase):
    def test_duplicate_ids_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / '.env'
            path.write_text('CORTEX_URL=https://127.0.0.1:9444\nCORTEX_API_KEY=fake\n')
            with patch.object(module, 'enabled_responders', return_value={'same': {'id': 'same'}}):
                self.assertEqual(module.main(['--block-id', 'same', '--unblock-id', 'same', '--backend-env', str(path)]), 2)
                self.assertNotIn('CORTEX_BLOCK_IP_RESPONDER_ID=', path.read_text())
