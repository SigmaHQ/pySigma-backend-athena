import pytest
from sigma.collection import SigmaCollection

from sigma.backends.athena import athenaBackend


@pytest.fixture
def athena_backend():
    return athenaBackend()


def convert_detection(backend: athenaBackend, detection: str) -> str:
    """Convert a rule with the given detection section and return the WHERE clause."""
    rule = (
        """
title: Escaping test
status: test
logsource:
    category: test_category
    product: test_product
detection:
"""
        + detection
        + """
    condition: sel
"""
    )
    query = backend.convert(SigmaCollection.from_yaml(rule))[0]
    return query.split(" WHERE ", 1)[1]


# -----------------------------------------------------------------------------
# Single quotes: Trino string literals escape them by doubling
# -----------------------------------------------------------------------------


def test_athena_quote_in_equals(athena_backend):
    assert (
        convert_detection(athena_backend, """    sel:\n        fieldA: "O'Brien\"""")
        == "LOWER(fieldA) = 'o''brien'"
    )


@pytest.mark.parametrize(
    "modifier,expected",
    [
        ("contains", "LOWER(fieldA) LIKE '%it''s%' ESCAPE '\\'"),
        ("startswith", "LOWER(fieldA) LIKE 'it''s%' ESCAPE '\\'"),
        ("endswith", "LOWER(fieldA) LIKE '%it''s' ESCAPE '\\'"),
    ],
)
def test_athena_quote_in_like(athena_backend, modifier, expected):
    assert (
        convert_detection(
            athena_backend, f"""    sel:\n        fieldA|{modifier}: "it's\""""
        )
        == expected
    )


def test_athena_quote_in_in_list(athena_backend):
    assert (
        convert_detection(
            athena_backend,
            """    sel:\n        fieldA:\n            - "a'b"\n            - c""",
        )
        == "LOWER(fieldA) IN ('a''b', 'c')"
    )


def test_athena_quote_injection_stays_in_literal(athena_backend):
    assert (
        convert_detection(
            athena_backend, """    sel:\n        fieldA: "x' OR '1'='1\""""
        )
        == "LOWER(fieldA) = 'x'' or ''1''=''1'"
    )


def test_athena_quote_cased(athena_backend):
    assert (
        convert_detection(
            athena_backend, """    sel:\n        fieldA|cased|contains: "Foo'Bar\""""
        )
        == "fieldA LIKE '%Foo''Bar%' ESCAPE '\\'"
    )


# -----------------------------------------------------------------------------
# Backslashes: literal in string literals, escaped only in LIKE patterns
# -----------------------------------------------------------------------------


def test_athena_backslash_in_equals(athena_backend):
    assert (
        convert_detection(
            athena_backend,
            """    sel:\n        fieldA: 'C:\\Windows\\System32\\cmd.exe'""",
        )
        == r"LOWER(fieldA) = 'c:\windows\system32\cmd.exe'"
    )


def test_athena_backslash_in_in_list(athena_backend):
    assert (
        convert_detection(
            athena_backend,
            """    sel:\n        fieldA:\n            - 'C:\\Temp'\n            - 'D:\\Data'""",
        )
        == r"LOWER(fieldA) IN ('c:\temp', 'd:\data')"
    )


def test_athena_backslash_in_like(athena_backend):
    assert (
        convert_detection(
            athena_backend, """    sel:\n        fieldA|endswith: '\\cmd.exe'"""
        )
        == r"LOWER(fieldA) LIKE '%\\cmd.exe' ESCAPE '\'"
    )


# -----------------------------------------------------------------------------
# LIKE wildcards and literal % and _
# -----------------------------------------------------------------------------


def test_athena_wildcard_only(athena_backend):
    assert (
        convert_detection(athena_backend, """    sel:\n        fieldA: '*'""")
        == r"LOWER(fieldA) LIKE '%' ESCAPE '\'"
    )


def test_athena_endswith_literal_percent(athena_backend):
    assert (
        convert_detection(athena_backend, """    sel:\n        fieldA|endswith: 'a%'""")
        == r"LOWER(fieldA) LIKE '%a\%' ESCAPE '\'"
    )


def test_athena_wildcard_in_middle(athena_backend):
    assert (
        convert_detection(athena_backend, """    sel:\n        fieldA: 'foo*bar?'""")
        == r"LOWER(fieldA) LIKE 'foo%bar_' ESCAPE '\'"
    )


def test_athena_cased_wildcard_in_middle(athena_backend):
    assert (
        convert_detection(
            athena_backend, """    sel:\n        fieldA|cased: 'Foo*Bar'"""
        )
        == r"fieldA LIKE 'Foo%Bar' ESCAPE '\'"
    )


def test_athena_like_escaping_does_not_leak_into_in_list(athena_backend):
    # A LIKE expression before an IN list must not change how the IN values are escaped.
    assert (
        convert_detection(
            athena_backend,
            """    sel:\n        fieldA|contains: '50%'\n        fieldB:\n            - 'a_b'\n            - 'c%d'""",
        )
        == r"LOWER(fieldA) LIKE '%50\%%' ESCAPE '\' AND (LOWER(fieldB) IN ('a_b', 'c%d'))"
    )


def test_athena_lowercase_matches_trino_lower(athena_backend):
    # Python's casefold() would turn ß into ss, Trino's lower() keeps it.
    assert (
        convert_detection(athena_backend, """    sel:\n        fieldA: 'Straße'""")
        == "LOWER(fieldA) = 'straße'"
    )


# -----------------------------------------------------------------------------
# Regular expressions
# -----------------------------------------------------------------------------


def test_athena_regex_backslash_unchanged(athena_backend):
    assert (
        convert_detection(
            athena_backend, """    sel:\n        fieldA|re: '\\d+\\.exe$'"""
        )
        == r"REGEXP_LIKE(fieldA, '\d+\.exe$')"
    )


def test_athena_regex_quote(athena_backend):
    assert (
        convert_detection(athena_backend, """    sel:\n        fieldA|re: "it's\"""")
        == "REGEXP_LIKE(fieldA, 'it''s')"
    )


@pytest.mark.parametrize(
    "modifiers,prefix",
    [
        ("i", "(?i)"),
        ("m", "(?m)"),
        ("s", "(?s)"),
        ("i|m|s", "(?ims)"),
    ],
)
def test_athena_regex_flags(athena_backend, modifiers, prefix):
    assert (
        convert_detection(
            athena_backend, f"""    sel:\n        fieldA|re|{modifiers}: 'foo.*bar'"""
        )
        == f"REGEXP_LIKE(fieldA, '{prefix}foo.*bar')"
    )
