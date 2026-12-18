#!/usr/bin/env python3

import argparse
import datetime
import getpass
import os
import tempfile
from typing import Tuple

from certsrv import Certsrv, TIMEOUT
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def write_rotated_file(filename, data):
    """Atomically write data, retaining old versions as filename.1, .2, etc.

    Backups use the first unused number and are never overwritten or pruned.
    """
    filename = os.path.abspath(filename)
    fd, temporary = tempfile.mkstemp(prefix=f".{os.path.basename(filename)}.",
                                     dir=os.path.dirname(filename))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if os.path.lexists(filename):
            version = 1
            while True:
                try:
                    os.link(filename, f"{filename}.{version}", follow_symlinks=False)
                    break
                except FileExistsError:
                    version += 1
        os.replace(temporary, filename)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


class CertIssuer(object):
    def __init__(self,
                 server,
                 username,
                 password,
                 cert_template,
                 force=False,
                 private_key_filename=None,
                 csr_filename=None,
                 cert_filename=None,
                 public_key_exponent=65537,
                 key_size=2048,
                 csr_subject_dn=None,
                 cert_min_validity_left=datetime.timedelta(days=7),
                 auth_method="basic",
                 cafile=None,
                 timeout=TIMEOUT):
        if cafile is None:
            if os.path.exists("ca.crt"):
                cafile = "ca.crt"
        self.certsrv = Certsrv(server=server, username=username, password=password, auth_method=auth_method,
                               cafile=cafile, timeout=timeout)
        self.cert_template = cert_template
        self.cert_min_validity_left = cert_min_validity_left
        self.csr_subject_dn = csr_subject_dn or f"CN={username}"
        self.key_size = key_size
        self.public_key_exponent = public_key_exponent
        self.cert_filename = cert_filename or f"{username}.crt"
        self.csr_filename = csr_filename or f"{username}.csr"
        self.private_key_filename = private_key_filename or f"{username}.key"
        self.force = force

    def get_rsa_private_key(self) -> rsa.RSAPrivateKey:
        if os.path.exists(self.private_key_filename):
            private_key = None
            try:
                with open(self.private_key_filename, "rb") as f:
                    private_key = serialization.load_pem_private_key(
                        f.read(),
                        password=None,
                    )
            except ValueError:
                pass
            if private_key:
                assert isinstance(private_key, rsa.RSAPrivateKey), f"Unexpected private key type {type(private_key)}"
                if private_key.key_size == self.key_size and private_key.public_key().public_numbers().e == self.public_key_exponent and not self.force:
                    return private_key

        # Generate a key
        private_key = rsa.generate_private_key(
            public_exponent=self.public_key_exponent,
            key_size=self.key_size,
        )
        write_rotated_file(self.private_key_filename, private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()))
        return private_key

    def get_csr(self, private_key=None) -> x509.CertificateSigningRequest:
        if private_key is None:
            private_key = self.get_rsa_private_key()

        subject_dn = x509.Name.from_rfc4514_string(self.csr_subject_dn)
        if os.path.exists(self.csr_filename):
            csr = None
            try:
                with open(self.csr_filename, "rb") as f:
                    csr = x509.load_pem_x509_csr(f.read())
            except ValueError:
                pass
            if csr:
                if csr.subject == subject_dn and csr.public_key() == private_key.public_key() and not self.force:
                    return csr

        # Generate a CSR
        csr = x509.CertificateSigningRequestBuilder() \
            .subject_name(subject_dn) \
            .sign(private_key, hashes.SHA256())
        write_rotated_file(self.csr_filename, csr.public_bytes(encoding=serialization.Encoding.PEM))
        return csr

    def get_cert(self) -> Tuple[x509.Certificate, bool]:
        private_key = self.get_rsa_private_key()

        if os.path.exists(self.cert_filename):
            cert = None
            try:
                with open(self.cert_filename, "rb") as f:
                    cert = x509.load_pem_x509_certificate(f.read())
            except ValueError:
                pass
            if cert:
                utcnow = datetime.datetime.now(datetime.UTC)
                if cert.public_key() == private_key.public_key() and cert.not_valid_before_utc < utcnow < cert.not_valid_after_utc - self.cert_min_validity_left and not self.force:
                    return cert, False

        csr = self.get_csr(private_key=private_key)

        cert_encoded = self.certsrv.get_cert(csr.public_bytes(encoding=serialization.Encoding.PEM), self.cert_template)

        cert = x509.load_pem_x509_certificate(cert_encoded)
        write_rotated_file(self.cert_filename, cert.public_bytes(encoding=serialization.Encoding.PEM))
        return cert, True


# noinspection unreachable-code
def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Request or reuse a certificate from a Microsoft Active Directory Certificate Services server with the CertSrv web application installed.",
        epilog="Replaced files are retained as <filename>.1, .2, etc.; backups are never pruned.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--server", required=True, help="Certificate server hostname")
    parser.add_argument("--username", required=True,
                        help="Authentication username (certificate path for cert authentication)")
    passwords = parser.add_mutually_exclusive_group()
    passwords.add_argument("--password",
                           help="Authentication password (private key path for cert authentication); prompts if neither password option is supplied")
    passwords.add_argument("--password-file", metavar="PATH",
                           help="Read password from a UTF-8 file, removing one final newline")
    parser.add_argument("--cert-template", required=True, help="Certificate template name")
    parser.add_argument("--auth-method", choices=("basic", "ntlm", "cert"), default="basic",
                        help="Authentication method")
    parser.add_argument("--cafile", help="CA certificate bundle; uses ca.crt when present")
    parser.add_argument("--timeout", type=float, default=TIMEOUT, help="Request timeout in seconds")
    parser.add_argument("--force", action="store_true", help="Regenerate the private key, CSR, and certificate")
    parser.add_argument("--private-key-filename", help="Private key output path; defaults to <username>.key")
    parser.add_argument("--csr-filename", help="CSR output path; defaults to <username>.csr")
    parser.add_argument("--cert-filename", help="Certificate output path; defaults to <username>.crt")
    parser.add_argument("--public-key-exponent", type=int, choices=(3, 65537), default=65537,
                        help="RSA public exponent")
    parser.add_argument("--key-size", type=int, default=2048, help="RSA key size in bits (at least 1024)")
    parser.add_argument("--csr-subject-dn", help="RFC 4514 subject DN; defaults to CN=<username>")
    parser.add_argument("--cert-min-validity-left", type=int, default=7, metavar="DAYS",
                        help="Renew when fewer than this many days of validity remain")
    args = parser.parse_args(argv)
    if not args.timeout > 0 or args.timeout == float("inf"):
        parser.error("--timeout must be a finite positive number")
    if args.key_size < 1024:
        parser.error("--key-size must be at least 1024")
    if args.cert_min_validity_left < 0:
        parser.error("--cert-min-validity-left must be nonnegative")
    args.cert_min_validity_left = datetime.timedelta(days=args.cert_min_validity_left)
    password_file = args.password_file
    del args.password_file
    if password_file is not None:
        try:
            with open(password_file, encoding="utf-8", newline="") as stream:
                args.password = stream.read()
        except (OSError, UnicodeError):
            parser.error("--password-file must be a readable UTF-8 file")
        if args.password.endswith("\r\n"):
            args.password = args.password[:-2]
        elif args.password.endswith("\n"):
            args.password = args.password[:-1]
    elif args.password is None:
        prompt = "Private key path: " if args.auth_method == "cert" else "Password: "
        args.password = getpass.getpass(prompt)
    if args.cafile and str(args.cafile).lower() == "false":
        args.cafile = False
    issuer = CertIssuer(**vars(args))
    cert, changed = issuer.get_cert()
    if changed:
        print(f"New certificate issued and saved to {issuer.cert_filename}")
    else:
        print(f"Existing certificate was not changed at {issuer.cert_filename}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
