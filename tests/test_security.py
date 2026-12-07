import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_ssh_private_key, load_ssh_public_key

from fedids.security.certs import generate
from fedids.security.node_keys import write_node_keypair


def load_cert(path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


def test_server_certificate_is_signed_by_our_ca_and_covers_all_hostnames(tmp_path):
    generate(tmp_path)
    ca, server = load_cert(tmp_path / "ca.crt"), load_cert(tmp_path / "server.pem")
    server.verify_directly_issued_by(ca)
    san = server.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert set(san.get_values_for_type(x509.DNSName)) == {"superlink", "localhost"}
    assert [str(ip) for ip in san.get_values_for_type(x509.IPAddress)] == ["127.0.0.1"]
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca


def test_negative_certificates_fail_trust_or_hostname_checks(tmp_path):
    generate(tmp_path)
    ca = load_cert(tmp_path / "ca.crt")
    with pytest.raises((InvalidSignature, ValueError)):
        load_cert(tmp_path / "rogue" / "server.pem").verify_directly_issued_by(ca)
    wrong_host = load_cert(tmp_path / "wrong_host" / "server.pem")
    wrong_host.verify_directly_issued_by(ca)
    san = wrong_host.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "superlink" not in san.get_values_for_type(x509.DNSName)


def test_node_keypair_is_secp384r1_in_openssh_format(tmp_path):
    write_node_keypair(tmp_path, 1)
    private = load_ssh_private_key((tmp_path / "node_1").read_bytes(), None)
    public = load_ssh_public_key((tmp_path / "node_1.pub").read_bytes())
    assert private.curve.name == "secp384r1"
    assert private.public_key().public_numbers() == public.public_numbers()
