import pytest

from aer import generate_keypair, load_private_key, load_public_key, make_checkpoint, verify_log
from aer.chain import read_lines

from .conftest import ACTOR, POLICY


@pytest.fixture
def keys():
    private_pem, public_pem = generate_keypair()
    return load_private_key(private_pem), load_public_key(public_pem)


def _errors(result):
    return [f.code for f in result.findings if f.is_error]


def test_signed_checkpoint_round_trip(make_log, keys):
    path, _ = make_log(4)
    checkpoint = make_checkpoint(verify_log(path), private_key=keys[0])
    assert checkpoint["sequence"] == 3 and checkpoint["signature"]["alg"] == "ed25519"
    assert verify_log(path, checkpoint, keys[1]).ok


def test_log_may_grow_past_a_checkpoint(make_log, keys):
    path, writer = make_log(2)
    checkpoint = make_checkpoint(verify_log(path), private_key=keys[0])
    writer.append(actor=ACTOR, event={"type": "output"}, decision={"verdict": "allow", "policy": POLICY})
    assert verify_log(path, checkpoint, keys[1]).ok


def test_truncation_is_detected_only_with_a_checkpoint(make_log, keys):
    path, _ = make_log(4)
    checkpoint = make_checkpoint(verify_log(path), private_key=keys[0])
    path.write_text("\n".join(read_lines(path)[:2]) + "\n", encoding="utf-8")
    assert verify_log(path).ok
    assert _errors(verify_log(path, checkpoint, keys[1])) == ["E_CHECKPOINT"]


def test_wrong_key_and_missing_key(make_log, keys):
    path, _ = make_log(2)
    checkpoint = make_checkpoint(verify_log(path), private_key=keys[0])
    other = load_public_key(generate_keypair()[1])
    assert _errors(verify_log(path, checkpoint, other)) == ["E_SIGNATURE"]
    assert _errors(verify_log(path, checkpoint)) == ["E_SIGNATURE"]


def test_edited_checkpoint_fails_signature(make_log, keys):
    path, _ = make_log(3)
    checkpoint = make_checkpoint(verify_log(path), private_key=keys[0])
    checkpoint["issued_at"] = "2020-01-01T00:00:00Z"
    assert _errors(verify_log(path, checkpoint, keys[1])) == ["E_SIGNATURE"]


def test_unsigned_checkpoint_warns(make_log):
    path, _ = make_log(2)
    result = verify_log(path, make_checkpoint(verify_log(path)))
    assert result.ok and any(f.code == "W_UNSIGNED_CHECKPOINT" for f in result.findings)


def test_checkpoint_for_another_chain_and_malformed(make_log, keys):
    path, _ = make_log(2)
    checkpoint = make_checkpoint(verify_log(path))
    assert _errors(verify_log(path, {**checkpoint, "chain_id": "other"})) == ["E_CHECKPOINT"]
    assert "E_CHECKPOINT" in _errors(verify_log(path, {"spec": "nope"}))


def test_no_checkpoint_for_an_empty_or_broken_log(tmp_path, make_log):
    empty = tmp_path / "e.jsonl"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(ValueError):
        make_checkpoint(verify_log(empty))
    path, _ = make_log(3)
    lines = read_lines(path)
    path.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
    with pytest.raises(ValueError):
        make_checkpoint(verify_log(path))


def test_public_key_as_jwk(make_log, keys, vectors):
    import json

    from aer.checkpoint import public_key_to_jwk

    path, _ = make_log(2)
    checkpoint = make_checkpoint(verify_log(path), private_key=keys[0])
    jwk = public_key_to_jwk(keys[1])
    assert jwk["kid"] == checkpoint["signature"]["key_id"]
    assert verify_log(path, checkpoint, load_public_key(json.dumps(jwk).encode())).ok
    with pytest.raises(ValueError, match="private key"):
        load_public_key(json.dumps({**jwk, "d": "AAAA"}).encode())
    with pytest.raises(ValueError):
        load_public_key(b'{"kty": "RSA"}')
    published = json.loads((vectors / "checkpoint-public-key.json").read_text(encoding="utf-8"))
    assert published["kid"] == json.loads((vectors / "checkpoint.json").read_text(encoding="utf-8"))["signature"]["key_id"]


def _vector_checkpoint(vectors, name="checkpoint.json"):
    import json

    checkpoint = json.loads((vectors / name).read_text(encoding="utf-8"))
    public_key = load_public_key((vectors / "checkpoint-public-key.json").read_bytes())
    return checkpoint, public_key


@pytest.mark.parametrize(
    ("member", "value", "message"),
    [
        ("chain_id", "", "checkpoint.chain_id: must be a non-empty string"),
        ("chain_id", ["3f1c2a9e"], "checkpoint.chain_id: must be a non-empty string"),
        ("record_hash", "9500630C" + "0" * 56, "checkpoint.record_hash: must be 64 lowercase hexadecimal characters"),
        ("record_hash", 5, "checkpoint.record_hash: must be 64 lowercase hexadecimal characters"),
        ("issued_at", "yesterday", "checkpoint.issued_at: must be RFC 3339 in UTC with a 'Z' suffix"),
        ("issued_at", "2026-11-12T10:01:00.000Z\n", "checkpoint.issued_at: must be RFC 3339 in UTC with a 'Z' suffix"),
        ("issued_at", 1794477660, "checkpoint.issued_at: must be RFC 3339 in UTC with a 'Z' suffix"),
        ("signature", None, "checkpoint.signature: must have exactly alg, key_id and value"),
        ("signature", "gDxD9dx", "checkpoint.signature: must have exactly alg, key_id and value"),
    ],
)
def test_malformed_checkpoint_member_is_a_checkpoint_error(vectors, member, value, message):
    checkpoint, public_key = _vector_checkpoint(vectors)
    checkpoint[member] = value
    result = verify_log(vectors / "valid.jsonl", checkpoint, public_key)
    assert [(f.code, f.message) for f in result.findings] == [("E_CHECKPOINT", message)]


@pytest.mark.parametrize(
    ("member", "value", "message"),
    [
        ("value", 5, "checkpoint.signature.value: must be base64url without padding"),
        ("value", "", "checkpoint.signature.value: must be base64url without padding"),
        ("value", "gDxD9dx/9msDWQQs+LmMCZHo==", "checkpoint.signature.value: must be base64url without padding"),
        ("key_id", 7, "checkpoint.signature.key_id: must be a non-empty string"),
        ("key_id", "", "checkpoint.signature.key_id: must be a non-empty string"),
        ("alg", "rsa", "checkpoint.signature.alg: must be 'ed25519'"),
    ],
)
def test_malformed_signature_member_is_a_checkpoint_error(vectors, member, value, message):
    # A value that is not a string used to raise TypeError out of verify_log.
    checkpoint, public_key = _vector_checkpoint(vectors)
    checkpoint["signature"][member] = value
    result = verify_log(vectors / "valid.jsonl", checkpoint, public_key)
    assert [(f.code, f.message) for f in result.findings] == [("E_CHECKPOINT", message)]


def test_null_signature_is_not_an_unsigned_checkpoint(vectors):
    checkpoint, _ = _vector_checkpoint(vectors, "checkpoint-unsigned.json")
    assert verify_log(vectors / "valid.jsonl", checkpoint).ok
    result = verify_log(vectors / "valid.jsonl", {**checkpoint, "signature": None})
    assert not result.ok
    assert not any(f.code == "W_UNSIGNED_CHECKPOINT" for f in result.findings)


def test_well_formed_signature_of_the_wrong_length_is_a_signature_error(vectors):
    checkpoint, public_key = _vector_checkpoint(vectors)
    for value in ("A", "AAAA", checkpoint["signature"]["value"] + "AA"):
        checkpoint["signature"]["value"] = value
        assert _errors(verify_log(vectors / "valid.jsonl", checkpoint, public_key)) == ["E_SIGNATURE"]


def test_conformance_checkpoints_are_well_formed(vectors):
    from aer.checkpoint import validate_checkpoint

    for name in ("checkpoint.json", "checkpoint-unsigned.json", "checkpoint-forged.json"):
        assert validate_checkpoint(_vector_checkpoint(vectors, name)[0]) == []
