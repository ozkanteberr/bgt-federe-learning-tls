"""Certificate and TLS handshake evidence for the SuperLink: what is trusted, what is negotiated, what is refused."""

import argparse
import hashlib
import json
import socket
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from fedids.config import PROJECT_ROOT

CERTS = PROJECT_ROOT / "certificates"
CERTIFICATE_FILES = {
    "lab_ca": "ca.crt",
    "superlink_server": "server.pem",
    "rogue_ca": "rogue/ca.crt",
    "rogue_server": "rogue/server.pem",
    "wrong_host_server": "wrong_host/server.pem",
}


def extension(cert: x509.Certificate, kind):
    try:
        return cert.extensions.get_extension_for_class(kind).value
    except x509.ExtensionNotFound:
        return None


def describe_certificate(path: Path) -> dict:
    """The fields of a public certificate that matter for chain and hostname validation (no key material)."""
    cert = x509.load_pem_x509_certificate(path.read_bytes())
    san = extension(cert, x509.SubjectAlternativeName)
    basic = extension(cert, x509.BasicConstraints)
    usage = extension(cert, x509.ExtendedKeyUsage)
    public_key = cert.public_key()
    return {
        "file": path.relative_to(PROJECT_ROOT).as_posix() if path.is_relative_to(PROJECT_ROOT) else str(path),
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "self_signed": cert.subject == cert.issuer,
        "serial": hex(cert.serial_number),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "public_key": f"EC {public_key.curve.name}" if hasattr(public_key, "curve") else type(public_key).__name__,
        "signature_algorithm": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None,
        "is_ca": bool(basic and basic.ca),
        "subject_alt_names": ([*san.get_values_for_type(x509.DNSName), *map(str, san.get_values_for_type(x509.IPAddress))]
                              if san else []),
        "extended_key_usage": [oid._name for oid in usage] if usage else [],
        "sha256_fingerprint": hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
    }


def handshake(host: str, port: int, ca_file: Path, server_name: str) -> dict:
    """Open a TLS connection with full verification and report the outcome (never disables verification)."""
    context = ssl.create_default_context(cafile=str(ca_file))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    result = {"connect": f"{host}:{port}", "trusted_ca": ca_file.relative_to(PROJECT_ROOT).as_posix(),
              "server_name": server_name, "check_hostname": context.check_hostname,
              "verify_mode": context.verify_mode.name}
    try:
        with socket.create_connection((host, port), timeout=10) as raw, \
                context.wrap_socket(raw, server_hostname=server_name) as tls:
            peer = x509.load_der_x509_certificate(tls.getpeercert(binary_form=True))
            result.update({"accepted": True, "tls_version": tls.version(), "cipher_suite": tls.cipher()[0],
                           "peer_subject": peer.subject.rfc4514_string(), "peer_issuer": peer.issuer.rfc4514_string()})
    except ssl.SSLCertVerificationError as error:
        result.update({"accepted": False, "error": f"{error.reason}: {error.verify_message}"})
    except ssl.SSLError as error:
        result.update({"accepted": False, "error": str(error)})
    return result


def handshake_checks(host: str, port: int) -> list[dict]:
    """Positive check plus the two client-side refusals: untrusted issuer and a name outside the SAN."""
    checks = [
        ("trusted_ca_and_matching_name", CERTS / "ca.crt", "superlink", True),
        ("untrusted_ca", CERTS / "rogue" / "ca.crt", "superlink", False),
        ("name_not_in_san", CERTS / "ca.crt", "evil.example", False),
    ]
    rows = []
    for name, ca_file, server_name, expected in checks:
        row = {"check": name, "expected_accepted": expected, **handshake(host, port, ca_file, server_name)}
        row["passed"] = row["accepted"] == expected
        rows.append(row)
    return rows


def write_openssl_text(out_dir: Path) -> None:
    """Human-readable `openssl x509 -text` dumps of the public certificates, when the openssl CLI is installed."""
    import shutil
    import subprocess

    if not shutil.which("openssl"):
        return
    for name, relative in CERTIFICATE_FILES.items():
        path = CERTS / relative
        if path.exists():
            dump = subprocess.run(["openssl", "x509", "-in", str(path), "-text", "-noout"], capture_output=True, text=True)
            (out_dir / f"{name}.txt").write_text(dump.stdout, encoding="utf-8")
    ca, server = CERTS / "ca.crt", CERTS / "server.pem"
    verify = subprocess.run(["openssl", "verify", "-CAfile", str(ca), str(server)], capture_output=True, text=True)
    rogue = subprocess.run(["openssl", "verify", "-CAfile", str(ca), str(CERTS / "rogue" / "server.pem")],
                           capture_output=True, text=True)
    (out_dir / "openssl_verify.txt").write_text(
        f"$ openssl verify -CAfile certificates/ca.crt certificates/server.pem\n{verify.stdout}{verify.stderr}\n"
        f"$ openssl verify -CAfile certificates/ca.crt certificates/rogue/server.pem\n{rogue.stdout}{rogue.stderr}",
        encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--no-handshake", action="store_true", help="Only describe the certificates")
    parser.add_argument("--out", type=Path, default=PROJECT_ROOT / "evidence" / "tls")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    report = {"certificates": {name: describe_certificate(CERTS / rel) for name, rel in CERTIFICATE_FILES.items()
                               if (CERTS / rel).exists()}}
    if not args.no_handshake:
        report["handshakes"] = handshake_checks(args.host, args.port)
        for row in report["handshakes"]:
            print(f"{'PASS' if row['passed'] else 'FAIL'}  {row['check']:<30} "
                  f"{row.get('tls_version', '')} {row.get('cipher_suite', '')}{row.get('error', '')}")
    (args.out / "tls_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    write_openssl_text(args.out)
    print(f"Wrote {args.out / 'tls_report.json'}")


if __name__ == "__main__":
    main()
