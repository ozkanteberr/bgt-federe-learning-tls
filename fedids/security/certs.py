import argparse
import datetime as dt
import ipaddress
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from fedids.config import resolve

SERVER_NAMES = ["superlink", "localhost"]
SERVER_IPS = ["127.0.0.1"]
VALIDITY = dt.timedelta(days=365)


def new_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "KTU BGT FedIDS"),
                      x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def create_ca(common_name: str) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = new_key()
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name(common_name)).issuer_name(name(common_name))
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + VALIDITY)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def create_csr(key: ec.EllipticCurvePrivateKey, dns_names: list[str], ips: list[str]) -> x509.CertificateSigningRequest:
    san = x509.SubjectAlternativeName([*(x509.DNSName(n) for n in dns_names),
                                       *(x509.IPAddress(ipaddress.ip_address(ip)) for ip in ips)])
    return (x509.CertificateSigningRequestBuilder()
            .subject_name(name(dns_names[0]))
            .add_extension(san, critical=False)
            .sign(key, hashes.SHA256()))


def sign_csr(csr: x509.CertificateSigningRequest, ca_key: ec.EllipticCurvePrivateKey, ca_cert: x509.Certificate) -> x509.Certificate:
    now = dt.datetime.now(dt.timezone.utc)
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    return (
        x509.CertificateBuilder()
        .subject_name(csr.subject).issuer_name(ca_cert.subject)
        .public_key(csr.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + VALIDITY)
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )


def write_key(key: ec.EllipticCurvePrivateKey, path: Path) -> None:
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    os.chmod(path, 0o600)


def write_pem(obj: x509.Certificate | x509.CertificateSigningRequest, path: Path) -> None:
    path.write_bytes(obj.public_bytes(serialization.Encoding.PEM))


def issue_server(out_dir: Path, ca_key, ca_cert, dns_names: list[str], ips: list[str]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    key = new_key()
    csr = create_csr(key, dns_names, ips)
    write_key(key, out_dir / "server.key")
    write_pem(csr, out_dir / "server.csr")
    write_pem(sign_csr(csr, ca_key, ca_cert), out_dir / "server.pem")


def generate(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    ca_key, ca_cert = create_ca("FedIDS Root CA")
    write_key(ca_key, out_dir / "ca.key")
    write_pem(ca_cert, out_dir / "ca.crt")
    issue_server(out_dir, ca_key, ca_cert, SERVER_NAMES, SERVER_IPS)

    rogue_key, rogue_cert = create_ca("Rogue CA")
    rogue_dir = out_dir / "rogue"
    rogue_dir.mkdir(exist_ok=True)
    write_key(rogue_key, rogue_dir / "ca.key")
    write_pem(rogue_cert, rogue_dir / "ca.crt")
    issue_server(rogue_dir, rogue_key, rogue_cert, SERVER_NAMES, SERVER_IPS)

    issue_server(out_dir / "wrong_host", ca_key, ca_cert, ["evil.example"], [])


def main() -> None:
    parser = argparse.ArgumentParser(description="Create the FedIDS CA, the SuperLink certificate and negative-test certificates.")
    parser.add_argument("--out", type=Path, default=resolve("certificates"))
    args = parser.parse_args()
    generate(args.out)
    for path in sorted(args.out.rglob("*")):
        if path.is_file():
            print(path.relative_to(args.out))


if __name__ == "__main__":
    main()
