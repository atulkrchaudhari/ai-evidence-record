import json

from aer.cli import main


def test_verify_exit_codes(vectors, capsys):
    assert main(["verify", str(vectors / "valid.jsonl")]) == 0
    assert "VERIFIED: 6 records" in capsys.readouterr().out
    assert main(["verify", str(vectors / "tampered-field.jsonl")]) == 1
    assert "E_RECORD_HASH  line 3" in capsys.readouterr().out
    assert main(["verify", str(vectors / "missing.jsonl")]) == 2


def test_verify_json_with_checkpoint(vectors, capsys):
    code = main([
        "verify", str(vectors / "truncated.jsonl"), "--json",
        "--checkpoint", str(vectors / "checkpoint.json"),
        "--public-key", str(vectors / "checkpoint-public-key.json"),
    ])
    report = json.loads(capsys.readouterr().out)
    assert code == 1 and report["ok"] is False and report["findings"][0]["code"] == "E_CHECKPOINT"


def test_keygen_checkpoint_verify(make_log, tmp_path, capsys):
    path, _ = make_log(3)
    private, public, checkpoint = tmp_path / "k.pem", tmp_path / "k.pub", tmp_path / "cp.json"
    assert main(["keygen", "--private", str(private), "--public", str(public)]) == 0
    assert main(["keygen", "--private", str(private), "--public", str(public)]) == 2
    assert main(["checkpoint", str(path), "--private-key", str(private), "--out", str(checkpoint)]) == 0
    capsys.readouterr()
    assert main(["verify", str(path), "--checkpoint", str(checkpoint), "--public-key", str(public)]) == 0
    assert "VERIFIED: 3 records" in capsys.readouterr().out


def test_checkpoint_refused_for_a_broken_log(vectors, capsys):
    assert main(["checkpoint", str(vectors / "deleted-record.jsonl")]) == 1


def test_hash_command(tmp_path, capsys):
    source = tmp_path / "v.json"
    source.write_text('{ "b": 1, "a": [true, null] }', encoding="utf-8")
    assert main(["hash", str(source), "--show"]) == 0
    digest, canonical = capsys.readouterr().out.split()
    assert canonical == '{"a":[true,null],"b":1}' and len(digest) == 64
    source.write_text("1.5", encoding="utf-8")
    assert main(["hash", str(source)]) == 2


def test_null_checkpoint_file_is_an_input_error(vectors, tmp_path, capsys):
    # It used to be read as "no checkpoint", and a truncated log then verified.
    checkpoint = tmp_path / "cp.json"
    checkpoint.write_text("null\n", encoding="utf-8")
    assert main(["verify", str(vectors / "truncated.jsonl"), "--checkpoint", str(checkpoint)]) == 2
    captured = capsys.readouterr()
    assert "holds null, not a checkpoint" in captured.err and "VERIFIED" not in captured.out
    checkpoint.write_text("[]", encoding="utf-8")
    assert main(["verify", str(vectors / "truncated.jsonl"), "--checkpoint", str(checkpoint)]) == 1
    assert "E_CHECKPOINT  checkpoint: must be an object" in capsys.readouterr().out


def test_line_nested_past_the_parser_limit_fails_verification_with_its_line_number(vectors, tmp_path, capsys):
    path = tmp_path / "log.jsonl"
    path.write_text((vectors / "valid.jsonl").read_text(encoding="utf-8") + "[" * 100_000 + "]" * 100_000 + "\n", encoding="utf-8")
    assert main(["verify", str(path)]) == 1
    captured = capsys.readouterr()
    assert "E_PARSE  line 7: arrays and objects are nested more deeply than this parser can read" in captured.out
    assert "FAILED: 6 records" in captured.out and captured.err == ""


def test_hash_of_input_nested_past_the_parser_limit_is_an_input_error(tmp_path, capsys):
    source = tmp_path / "deep.json"
    source.write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
    assert main(["hash", str(source)]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == "error: arrays and objects are nested more deeply than this parser can read\n"


def test_hash_of_a_value_600_levels_deep(tmp_path, capsys):
    source = tmp_path / "deep.json"
    source.write_text(" [" * 600 + "]" * 600, encoding="utf-8")
    assert main(["hash", str(source), "--show"]) == 0
    assert capsys.readouterr().out.splitlines()[1] == "[" * 600 + "]" * 600
