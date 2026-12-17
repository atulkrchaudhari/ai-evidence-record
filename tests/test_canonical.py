import hashlib
import json

import pytest

from aer import CanonicalizationError, canonicalize, strict_loads


def test_valid_vectors(vectors):
    cases = json.loads((vectors / "canonicalization.json").read_text(encoding="utf-8"))["valid"]
    assert len(cases) >= 10
    for case in cases:
        canonical = canonicalize(strict_loads(case["input"]))
        assert canonical.decode("utf-8") == case["canonical"], case["name"]
        assert hashlib.sha256(canonical).hexdigest() == case["sha256"], case["name"]


def test_rejected_vectors(vectors):
    for case in json.loads((vectors / "canonicalization.json").read_text(encoding="utf-8"))["rejected"]:
        with pytest.raises(CanonicalizationError):
            canonicalize(strict_loads(case["input"]))


def test_parser_alone_rejects_every_rejected_vector(vectors):
    # SPEC 5.1: the parser rejects these, before any canonical form is built.
    for case in json.loads((vectors / "canonicalization.json").read_text(encoding="utf-8"))["rejected"]:
        with pytest.raises(CanonicalizationError):
            strict_loads(case["input"])


@pytest.mark.parametrize(
    "text",
    [
        "9007199254740992",
        "-9007199254740992",
        '{"a":[1,{"b":9007199254740992}]}',
        pytest.param("1" + "0" * 16, id="17 digits"),
        pytest.param("1" + "0" * 5000, id="5001 digits"),
        pytest.param("-" + "9" * 5000, id="negative, 5000 digits"),
    ],
)
def test_parser_rejects_integers_out_of_range(text):
    with pytest.raises(CanonicalizationError, match="integer outside the range"):
        strict_loads(text)


def test_parser_accepts_the_largest_and_smallest_integers():
    assert strict_loads("[9007199254740991,-9007199254740991,0,-0]") == [2**53 - 1, -(2**53) + 1, 0, 0]


@pytest.mark.parametrize("text", ['"\\ud800"', '["a",{"b":"x\\udc00y"}]', '{"\\udfff":1}', '"\\ude00\\ud83d"'])
def test_parser_rejects_lone_surrogates(text):
    with pytest.raises(CanonicalizationError, match="lone surrogate"):
        strict_loads(text)


@pytest.mark.parametrize(
    ("text", "quoted"),
    [
        ('{"a":1,"a":2}', '"a"'),
        ('{"it\'s":1,"it\'s":2}', '"it\'s"'),
        ('{"\\"":1,"\\"":2}', '"\\""'),
        ('{"é":1,"\\u00e9":2}', '"é"'),
        ('{"\\ud800":1,"\\ud800":2}', '"\\ud800"'),
    ],
)
def test_duplicate_member_message_quotes_the_name_as_json(text, quoted):
    # The name is quoted as JSON, as the TypeScript tool quotes it. A lone surrogate is escaped so the message can be printed.
    with pytest.raises(CanonicalizationError) as caught:
        strict_loads(text)
    assert str(caught.value) == f"duplicate object member: {quoted}"


def test_parser_accepts_a_surrogate_pair():
    assert strict_loads('"\\ud83d\\ude00"') == "\U0001f600"


def test_rfc8785_sorting_example():
    # Member order from RFC 8785 section 3.2.3.
    value = {"€": 1, "\r": 2, "דּ": 3, "1": 4, "\U0001f600": 5, "\u0080": 6, "ö": 7}
    order = list(json.loads(canonicalize(value).decode("utf-8")))
    assert order == ["\r", "1", "\u0080", "ö", "€", "\U0001f600", "דּ"]


def test_canonical_form_is_idempotent():
    value = {"b": [1, {"d": None, "c": "x"}], "a": "é"}
    once = canonicalize(value)
    assert canonicalize(strict_loads(once.decode("utf-8"))) == once


def test_python_only_types_are_rejected():
    for bad in (1.0, float("nan"), {1: "a"}, {"a": b"bytes"}, {"a": {1, 2}}, 2**53):
        with pytest.raises(CanonicalizationError):
            canonicalize(bad)


def test_booleans_are_not_integers():
    assert canonicalize([True, 1, False, 0]) == b"[true,1,false,0]"


def _nested(depth, innermost=1):
    value = innermost
    for _ in range(depth):
        value = [value]
    return value


def test_canonical_form_does_not_depend_on_the_recursion_limit():
    # 50,000 levels is far past the interpreter's recursion limit.
    depth = 50_000
    assert canonicalize(_nested(depth)) == b"[" * depth + b"1" + b"]" * depth
    value = None
    for _ in range(depth):
        value = {"a": value}
    assert canonicalize(value) == b'{"a":' * depth + b"null" + b"}" * depth


def test_parser_and_canonical_form_agree_on_a_value_600_levels_deep():
    text = '{"b":' + "[" * 600 + '{"z":1,"a":[]}' + "]" * 600 + ',"a":0}'
    assert canonicalize(strict_loads(text)) == ('{"a":0,"b":' + "[" * 600 + '{"a":[],"z":1}' + "]" * 600 + "}").encode()


def test_first_fault_in_document_order_is_the_one_reported():
    with pytest.raises(CanonicalizationError, match="floating-point"):
        canonicalize({"a": [1, 1.5], "b": 2**60})
    with pytest.raises(CanonicalizationError, match="integer outside"):
        canonicalize({"a": [2**60, 1.5], "b": "\ud800"})
    with pytest.raises(CanonicalizationError, match="floating-point"):
        canonicalize({"a": 1.5, "\ud800": 1})


def test_value_that_contains_itself_is_rejected():
    array = [1]
    array.append(array)
    with pytest.raises(CanonicalizationError, match="contains itself"):
        canonicalize(array)
    obj = {"a": {}}
    obj["a"]["b"] = obj
    with pytest.raises(CanonicalizationError, match="contains itself"):
        canonicalize(obj)


def test_value_used_twice_is_not_a_cycle():
    shared = [1, {"k": []}]
    assert canonicalize({"x": shared, "y": [shared, shared]}) == b'{"x":[1,{"k":[]}],"y":[[1,{"k":[]}],[1,{"k":[]}]]}'


@pytest.mark.parametrize("opening, closing", [("[", "]"), ('{"a":', "}")])
def test_parser_rejects_nesting_past_its_limit(opening, closing):
    depth = 100_000
    with pytest.raises(CanonicalizationError, match="nested more deeply"):
        strict_loads(opening * depth + "1" + closing * depth)
