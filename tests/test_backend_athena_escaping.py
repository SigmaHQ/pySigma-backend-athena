import pytest
from sigma.collection import SigmaCollection

from sigma.backends.athena import athenaBackend


@pytest.fixture
def athena_backend():
    return athenaBackend()


def convert(backend: athenaBackend, detection: str) -> str:
    return backend.convert(SigmaCollection.from_yaml(f"""
title: Test
status: test
logsource:
    category: test_category
    product: test_product
detection:
{detection}
"""))[0]


@pytest.mark.parametrize(
    "detection,expected",
    [
        pytest.param(
            """
    sel:
        fieldA: 'C:\\Windows\\cmd.exe'
    condition: sel
""",
            "LOWER(fieldA) = 'c:\\windows\\cmd.exe'",
            id="backslash-literal",
        ),
        pytest.param(
            """
    sel:
        fieldA:
            - 'C:\\Windows\\cmd.exe'
            - "it's"
    condition: sel
""",
            "LOWER(fieldA) IN ('c:\\windows\\cmd.exe', 'it''s')",
            id="in-list",
        ),
        pytest.param(
            """
    sel:
        fieldA|endswith: '\\cmd.exe'
    condition: sel
""",
            "LOWER(fieldA) LIKE '%\\\\cmd.exe' ESCAPE '\\'",
            id="backslash-like",
        ),
        pytest.param(
            """
    sel:
        fieldA: "it's"
    condition: sel
""",
            "LOWER(fieldA) = 'it''s'",
            id="quote-literal",
        ),
        pytest.param(
            """
    sel:
        fieldA|startswith: "it'"
    condition: sel
""",
            "LOWER(fieldA) LIKE 'it''%' ESCAPE '\\'",
            id="quote-like",
        ),
        pytest.param(
            """
    sel:
        fieldA|cased|contains: "It's"
    condition: sel
""",
            "fieldA LIKE '%It''s%' ESCAPE '\\'",
            id="quote-cased-like",
        ),
        pytest.param(
            """
    sel:
        fieldA: '50%_off'
    condition: sel
""",
            "LOWER(fieldA) = '50%_off'",
            id="like-chars-literal",
        ),
        pytest.param(
            """
    sel:
        fieldA|contains: '50%_off'
    condition: sel
""",
            "LOWER(fieldA) LIKE '%50\\%\\_off%' ESCAPE '\\'",
            id="like-chars-like",
        ),
        pytest.param(
            """
    sel:
        fieldA|re: '\\d+\\.exe$'
    condition: sel
""",
            "REGEXP_LIKE(fieldA, '\\d+\\.exe$')",
            id="regex-backslash",
        ),
        pytest.param(
            """
    sel:
        fieldA|re: "^it's$"
    condition: sel
""",
            "REGEXP_LIKE(fieldA, '^it''s$')",
            id="regex-quote",
        ),
        pytest.param(
            """
    sel:
        fieldA|re|i|m|s: '^abc'
    condition: sel
""",
            "REGEXP_LIKE(fieldA, '(?ims)^abc')",
            id="regex-flags",
        ),
    ],
)
def test_athena_escaping(athena_backend: athenaBackend, detection: str, expected: str):
    assert (
        convert(athena_backend, detection) == f"SELECT * FROM <TABLE> WHERE {expected}"
    )
