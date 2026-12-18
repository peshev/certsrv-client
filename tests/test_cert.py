import datetime
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from cert import CertIssuer, write_rotated_file


class RotationTests(unittest.TestCase):
    def test_preserves_every_version_and_skips_existing_backups(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'user.key'
            write_rotated_file(path, b'first')
            self.assertEqual(list(Path(directory).iterdir()), [path])
            Path(f'{path}.2').write_bytes(b'existing backup')
            write_rotated_file(path, b'second')
            write_rotated_file(path, b'third')
            self.assertEqual(path.read_bytes(), b'third')
            self.assertEqual(Path(f'{path}.1').read_bytes(), b'first')
            self.assertEqual(Path(f'{path}.2').read_bytes(), b'existing backup')
            self.assertEqual(Path(f'{path}.3').read_bytes(), b'second')
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_failed_replacement_keeps_original_and_cleans_temporary(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'user.crt'
            path.write_bytes(b'original')
            with patch('cert.os.replace', side_effect=OSError('write failed')):
                with self.assertRaises(OSError):
                    write_rotated_file(path, b'replacement')
            self.assertEqual(path.read_bytes(), b'original')
            self.assertEqual(Path(f'{path}.1').read_bytes(), b'original')
            self.assertEqual(len(list(Path(directory).iterdir())), 2)

    def test_forced_issuance_rotates_once_and_reuses_valid_files(self):
        with tempfile.TemporaryDirectory() as directory, patch('cert.Certsrv') as server:
            paths = {name: Path(directory) / f'user.{extension}' for name, extension in
                     [('private_key_filename', 'key'), ('csr_filename', 'csr'), ('cert_filename', 'crt')]}
            for path in paths.values():
                path.write_bytes(b'previous contents')
            issuer = CertIssuer('example', 'user', 'password', 'User', force=True, **paths)
            ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

            def issue(csr_bytes, template):
                csr = x509.load_pem_x509_csr(csr_bytes)
                now = datetime.datetime.now(datetime.UTC)
                return (x509.CertificateBuilder().subject_name(csr.subject)
                        .issuer_name(csr.subject).public_key(csr.public_key()).serial_number(1)
                        .not_valid_before(now - datetime.timedelta(minutes=1))
                        .not_valid_after(now + datetime.timedelta(days=30))
                        .sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))

            server.return_value.get_cert.side_effect = issue
            certificate = issuer.get_cert()
            for path in paths.values():
                self.assertEqual(Path(f'{path}.1').read_bytes(), b'previous contents')
                self.assertFalse(Path(f'{path}.2').exists())
            key = serialization.load_pem_private_key(paths['private_key_filename'].read_bytes(), None)
            self.assertEqual(certificate.public_key(), key.public_key())
            issuer.force = False
            issuer.get_cert()
            issuer.get_csr()
            server.return_value.get_cert.assert_called_once()
            for path in paths.values():
                self.assertFalse(Path(f'{path}.2').exists())


if __name__ == '__main__':
    unittest.main()
