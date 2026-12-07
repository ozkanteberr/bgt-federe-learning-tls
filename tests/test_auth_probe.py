from cryptography.hazmat.primitives.asymmetric import ec
from flwr.supercore.primitives.asymmetric import sign_message, verify_signature

from fedids.security.auth_probe import build_probes


def signature_matches(probe) -> bool:
    signature = sign_message(probe.signing_key, probe.signed_timestamp.encode("ascii"))
    return verify_signature(
        probe.claimed_key.public_key(), probe.sent_timestamp.encode("ascii"), signature
    )


def test_only_valid_probe_carries_a_verifiable_fresh_signature():
    owner = ec.generate_private_key(ec.SECP384R1())
    other = ec.generate_private_key(ec.SECP384R1())
    probes = {p.name: p for p in build_probes(owner, other, node_id=7)}

    assert signature_matches(probes["valid"])
    assert not signature_matches(probes["forged_signature"])
    assert not signature_matches(probes["timestamp_swapped_after_signing"])
    assert signature_matches(probes["stolen_node_id"])
    assert probes["stolen_node_id"].claimed_key is other
    assert probes["replayed_old_signature"].sent_timestamp < probes["valid"].sent_timestamp
    assert [p.expected_status for p in probes.values()].count(200) == 1
