import json

import pytest

from aer import ChainWriter, verify_log
from aer.chain import read_lines, verify_records

from .conftest import ACTOR, POLICY


def _codes(result):
    return [(f.code, f.line) for f in result.findings if f.is_error]


def test_written_log_verifies(make_log):
    path, writer = make_log(5)
    result = verify_log(path)
    assert result.ok and result.records == 5
    assert result.head == writer.head and result.chain_id == "chain-1"


def test_writer_resumes_an_existing_log(make_log):
    path, first = make_log(2)
    second = ChainWriter(path)
    assert second.head == first.head and second.next_sequence == 2 and second.chain_id == "chain-1"
    second.append(actor=ACTOR, event={"type": "output"}, decision={"verdict": "block", "policy": POLICY})
    assert verify_log(path).ok and verify_log(path).records == 3


def test_writer_refuses_a_broken_log(make_log):
    path, _ = make_log(3)
    lines = read_lines(path)
    path.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="does not verify"):
        ChainWriter(path)


def test_writer_refuses_a_different_chain_id(make_log):
    path, _ = make_log(1)
    with pytest.raises(ValueError, match="chain_id"):
        ChainWriter(path, chain_id="other")


def test_empty_log_verifies_with_zero_records(tmp_path):
    path = tmp_path / "empty.jsonl"
    path.write_text("", encoding="utf-8")
    result = verify_log(path)
    assert result.ok and result.records == 0 and result.head is None


def test_first_record_must_link_to_genesis(make_log):
    path, _ = make_log(3)
    assert _codes(verify_records(read_lines(path)[1:])) == [("E_SEQUENCE", 1), ("E_PREV_HASH", 1)]


def test_boolean_sequence_is_not_read_as_a_number(make_log):
    # In Python True == 1 and True + 1 == 2. A record with "sequence": true
    # must not pass as record 1 or move the expected sequence to 2.
    path, _ = make_log(4)
    lines = read_lines(path)
    record = json.loads(lines[1])
    record["sequence"] = True
    result = verify_records([lines[0], json.dumps(record), lines[2], lines[3]])
    assert _codes(result) == [("E_SCHEMA", 2), ("E_SEQUENCE", 2), ("E_RECORD_HASH", 2)]

    record = json.loads(lines[2])
    record["sequence"] = True
    result = verify_records([lines[0], lines[1], json.dumps(record), lines[3]])
    assert _codes(result) == [("E_SCHEMA", 3), ("E_SEQUENCE", 3), ("E_RECORD_HASH", 3)]


def test_parse_faults_are_reported(make_log):
    path, _ = make_log(2)
    lines = read_lines(path)
    duplicate = lines[1][:-1] + ',"spec":"aer/0.1"}'
    result = verify_records([lines[0], "not json", "", duplicate])
    assert [c for c, _ in _codes(result)] == ["E_PARSE", "E_PARSE", "E_PARSE"]


def test_float_anywhere_in_a_record_is_a_parse_fault(make_log):
    path, _ = make_log(1)
    record = json.loads(read_lines(path)[0])
    record["ext"] = {"score": 0.5}
    assert _codes(verify_records([json.dumps(record)])) == [("E_PARSE", 1)]


def test_duplicate_record_id_and_foreign_chain(make_log, tmp_path):
    path, writer = make_log(1)
    writer.append(actor=ACTOR, event={"type": "input"}, decision={"verdict": "allow", "policy": POLICY}, record_id="r0")
    assert ("E_DUPLICATE_ID", 2) in _codes(verify_log(path))

    other = ChainWriter(tmp_path / "other.jsonl", chain_id="chain-2")
    other.append(actor=ACTOR, event={"type": "input"}, decision={"verdict": "allow", "policy": POLICY})
    spliced = verify_records([read_lines(path)[0], read_lines(tmp_path / "other.jsonl")[0]])
    assert ("E_CHAIN_ID", 2) in _codes(spliced)


def test_timestamp_regression_is_a_warning_not_an_error(tmp_path):
    writer = ChainWriter(tmp_path / "t.jsonl", chain_id="c")
    for stamp in ("2026-01-01T00:00:01.5Z", "2026-01-01T00:00:01.25Z"):
        writer.append(actor=ACTOR, event={"type": "input"}, decision={"verdict": "allow", "policy": POLICY}, timestamp=stamp)
    result = verify_log(tmp_path / "t.jsonl")
    assert result.ok and any(f.code == "W_TIMESTAMP_ORDER" and f.line == 2 for f in result.findings)


def test_published_vectors(vectors):
    from aer import load_public_key, strict_loads

    expected = json.loads((vectors / "expected.json").read_text(encoding="utf-8"))
    for case in expected["cases"]:
        checkpoint = strict_loads((vectors / case["checkpoint"]).read_text(encoding="utf-8")) if "checkpoint" in case else None
        key = load_public_key((vectors / case["public_key"]).read_bytes()) if "public_key" in case else None
        result = verify_log(vectors / case["log"], checkpoint, key)
        assert result.ok is case["ok"], case
        assert [[c, line] for c, line in _codes(result)] == case["errors"], case
        if "warnings" in case:
            assert [[f.code, f.line] for f in result.findings if not f.is_error] == case["warnings"], case


def test_timestamp_order_vector_compares_by_value_and_with_the_preceding_record(vectors):
    from aer import strict_loads

    lines = read_lines(vectors / "timestamp-order.jsonl")
    stamps = [strict_loads(line)["timestamp"] for line in lines]
    result = verify_records(lines)
    assert result.ok and result.records == 7
    assert [(f.code, f.line) for f in result.findings] == [("W_TIMESTAMP_ORDER", 3), ("W_TIMESTAMP_ORDER", 6)]
    # Comparing the timestamps as text gives a different answer, so the vector tells the two apart.
    as_text = [n for n in range(2, 8) if stamps[n - 1] < stamps[n - 2]]
    assert as_text != [3, 6]
    # Line 4 is the instant of line 3 written with nine digits. Line 7 is earlier than line 5 and later than line 6.
    assert stamps[3] != stamps[2] and stamps[3].startswith(stamps[2][:-1])
    assert stamps[5] < stamps[6] < stamps[4]


def test_expected_warnings_are_listed_for_one_case_and_are_all_warning_codes(vectors):
    expected = json.loads((vectors / "expected.json").read_text(encoding="utf-8"))
    listed = [case for case in expected["cases"] if "warnings" in case]
    assert [case["log"] for case in listed] == ["timestamp-order.jsonl"]
    assert all(code.startswith("W_") for case in listed for code, _ in case["warnings"])


def test_integer_out_of_range_is_a_parse_fault(make_log):
    # SPEC 5.1 and section 9 step 1: the line is rejected when parsed, so the chain state does not advance.
    path, _ = make_log(3)
    lines = read_lines(path)
    lines[1] = lines[1].replace('"sequence":1', '"sequence":1,"ext":{"example.count":9007199254740992}')
    assert '"example.count"' in lines[1]
    assert _codes(verify_records(lines)) == [("E_PARSE", 2), ("E_SEQUENCE", 3), ("E_PREV_HASH", 3)]
    lines[1] = lines[1].replace("9007199254740992", "1" + "0" * 5000)
    assert _codes(verify_records(lines)) == [("E_PARSE", 2), ("E_SEQUENCE", 3), ("E_PREV_HASH", 3)]


def test_lone_surrogate_is_a_parse_fault(make_log):
    path, _ = make_log(2)
    lines = read_lines(path)
    lines[1] = lines[1].replace('"sequence":1', '"sequence":1,"ext":{"example.note":"\\ud800"}')
    assert '"example.note"' in lines[1]
    assert _codes(verify_records(lines)) == [("E_PARSE", 2)]


def test_unicode_vector_keeps_composed_and_decomposed_text_apart(vectors):
    import unicodedata

    from aer import compute_record_hash, strict_loads

    first, second, third = (strict_loads(line) for line in read_lines(vectors / "unicode-strings.jsonl"))
    composed, decomposed = first["event"]["source"], second["event"]["source"]
    assert composed != decomposed
    assert unicodedata.normalize("NFC", decomposed) == composed
    assert unicodedata.normalize("NFD", composed) == decomposed
    # A verifier that normalised either string would compute a different hash.
    for record, other in ((first, decomposed), (second, composed)):
        changed = {**record, "event": {**record["event"], "source": other}}
        assert compute_record_hash(record) == record["record_hash"]
        assert compute_record_hash(changed) != record["record_hash"]
    assert any(ord(ch) > 0xFFFF for ch in third["ext"]["example.astral"])
    assert "\x00" in third["ext"]["example.controls"]
    assert third["ext"]["example.separators"] == "\u2028\u2029"


def test_ext_vector_holds_an_empty_object_and_the_integer_limits(vectors):
    from aer import strict_loads

    records = [strict_loads(line) for line in read_lines(vectors / "ext-values.jsonl")]
    assert records[0]["ext"] == {}
    assert records[1]["ext"]["example.max"] == 2**53 - 1
    assert records[1]["ext"]["example.min"] == -(2**53 - 1)
    assert records[2]["ext"]["example.null"] is None
    assert verify_records(read_lines(vectors / "ext-values.jsonl")).findings == []


def test_duplicate_member_vector_would_pass_a_parser_that_keeps_the_last_value(vectors):
    from aer import compute_record_hash

    lines = read_lines(vectors / "duplicate-member.jsonl")
    assert lines[2].count('"verdict"') == 2
    # json.loads keeps the last of two members. Read that way, line 3 is the original record.
    lenient = json.loads(lines[2])
    assert lenient == json.loads(read_lines(vectors / "valid.jsonl")[2])
    assert compute_record_hash(lenient) == lenient["record_hash"]
    assert _codes(verify_records(lines)) == [("E_PARSE", 3), ("E_SEQUENCE", 4), ("E_PREV_HASH", 4)]


def test_vectors_are_reproducible(vectors, tmp_path):
    import importlib.util

    spec = importlib.util.spec_from_file_location("generate_vectors", vectors / "generate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.generate(tmp_path)
    for produced in tmp_path.iterdir():
        assert produced.read_bytes() == (vectors / produced.name).read_bytes(), produced.name


def _nested(depth):
    value = 1
    for _ in range(depth):
        value = [value]
    return value


def test_record_with_a_deeply_nested_ext_value_verifies(tmp_path):
    # SPEC 4.7 permits any value of section 5.1 in ext and sets no depth.
    # At 600 levels the canonical form used to stop with RecursionError.
    path = tmp_path / "deep.jsonl"
    writer = ChainWriter(path, chain_id="chain-1")
    for depth in (0, 600, 0):
        writer.append(
            actor=ACTOR, event={"type": "input"}, decision={"verdict": "allow", "policy": POLICY}, ext={"example.deep": _nested(depth)}
        )
    result = verify_log(path)
    assert result.ok and result.records == 3 and result.head == writer.head
    assert ChainWriter(path).next_sequence == 3


def test_line_nested_past_the_parser_limit_is_a_parse_fault(vectors, tmp_path):
    path = tmp_path / "log.jsonl"
    depth = 100_000
    valid = (vectors / "valid.jsonl").read_text(encoding="utf-8")
    path.write_text(valid + "[" * depth + "]" * depth + "\n", encoding="utf-8")
    result = verify_log(path)
    assert _codes(result) == [("E_PARSE", 7)] and result.records == 6
    assert "nested more deeply" in result.findings[0].message
    # In the middle of a log the chain state does not advance, as for any line that does not parse.
    lines = valid.splitlines()
    path.write_text("\n".join(lines[:2] + ['{"a":' * depth + "1" + "}" * depth] + lines[2:]) + "\n", encoding="utf-8")
    assert _codes(verify_log(path)) == [("E_PARSE", 3)]


def test_writer_refuses_a_record_it_could_not_read_back(make_log):
    path, writer = make_log(2)
    before = path.read_bytes()
    with pytest.raises(ValueError, match="nested more deeply"):
        writer.append(
            actor=ACTOR, event={"type": "input"}, decision={"verdict": "allow", "policy": POLICY}, ext={"example.deep": _nested(100_000)}
        )
    assert path.read_bytes() == before and writer.next_sequence == 2
    writer.append(actor=ACTOR, event={"type": "input"}, decision={"verdict": "allow", "policy": POLICY})
    assert verify_log(path).ok and verify_log(path).records == 3
