"""
Integration tests: run converted queries against a real Trino instance.

Athena is based on Trino, so the generated SQL is executed in Trino with tables in the memory
connector. Differences between Athena and Trino are not covered by these tests.

The tests expect a Trino server reachable at TRINO_URL (default: http://localhost:8080), e.g.
started with:

    docker run --rm -p 8080:8080 trinodb/trino

If no server is reachable, the tests are skipped, unless TRINO_REQUIRED is set to a non-empty
value (as in CI), in which case they fail.
"""

import json
import os
import urllib.error
import urllib.request

import pytest
from sigma.collection import SigmaCollection

from sigma.backends.athena import athenaBackend

TRINO_URL = os.environ.get("TRINO_URL", "http://localhost:8080").rstrip("/")
TRINO_CATALOG = "memory"
TRINO_SCHEMA = "default"

TEST_DATA = [
    "DROP TABLE IF EXISTS events",
    """
    CREATE TABLE events (
        id integer,
        fieldA varchar,
        fieldB varchar,
        num integer,
        flag boolean,
        ip varchar,
        image varchar,
        commandline varchar,
        quote varchar,
        casefield varchar,
        nullfield varchar,
        "field with space" varchar,
        actor ROW("user" ROW(uid varchar, name varchar)),
        unmapped MAP(varchar, varchar)
    )
    """,
    r"""
    INSERT INTO events VALUES
    (
        1, 'valueA', 'valueB', 10, true, '10.1.2.3', 'C:\Windows\System32\cmd.exe',
        'cmd.exe /c whoami && hostname', 'it''s', NULL, NULL, 'spaced',
        ROW(ROW('u1', 'Alice')), MAP(ARRAY['foo.bar'], ARRAY['Baz'])
    ),
    (
        2, 'valueA', 'other', 3, false, '192.168.1.1', 'C:\Program Files\App\app.exe',
        'app.exe whoami', 'its', NULL, 'set', NULL,
        ROW(ROW('u2', 'Bob')), MAP(ARRAY['foo.bar'], ARRAY['qux'])
    ),
    (
        3, 'valueC', 'valueB', NULL, NULL, '2001:db8::1', NULL,
        'setup.exe --discount=50%_off', NULL, 'MixedCase', NULL, NULL,
        NULL, NULL
    )
    """,
    "DROP TABLE IF EXISTS logins",
    "CREATE TABLE logins (id integer, time timestamp(3), username varchar, outcome varchar)",
    """
    INSERT INTO logins VALUES
    (1, TIMESTAMP '2026-01-01 10:00:00', 'alice', 'failure'),
    (2, TIMESTAMP '2026-01-01 10:01:00', 'alice', 'failure'),
    (3, TIMESTAMP '2026-01-01 10:02:00', 'alice', 'failure'),
    (4, TIMESTAMP '2026-01-01 10:00:00', 'bob', 'failure'),
    (5, TIMESTAMP '2026-01-01 10:30:00', 'bob', 'failure'),
    (6, TIMESTAMP '2026-01-01 10:31:00', 'bob', 'failure'),
    (7, TIMESTAMP '2026-01-01 10:03:00', 'alice', 'success')
    """,
]


def trino_request(url: str, data: bytes = None) -> dict:
    request = urllib.request.Request(
        url,
        data=data,
        method="POST" if data is not None else "GET",
        headers={
            "X-Trino-User": "sigma",
            "X-Trino-Catalog": TRINO_CATALOG,
            "X-Trino-Schema": TRINO_SCHEMA,
        },
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def trino_query(query: str) -> list:
    """Run a SQL statement in Trino and return the result rows as dicts."""
    response = trino_request(f"{TRINO_URL}/v1/statement", query.encode("utf-8"))
    columns = None
    rows = []
    while True:
        if "error" in response:
            pytest.fail(
                f"Query failed in Trino: {query}\n{response['error'].get('message')}"
            )
        if columns is None and "columns" in response:
            columns = [column["name"] for column in response["columns"]]
        rows.extend(response.get("data", []))
        if "nextUri" not in response:
            break
        response = trino_request(response["nextUri"])
    return [dict(zip(columns, row)) for row in rows]


def trino_available() -> bool:
    try:
        return trino_request(f"{TRINO_URL}/v1/info").get("starting") is False
    except (urllib.error.URLError, OSError, ValueError):
        return False


@pytest.fixture(scope="module")
def trino():
    if not trino_available():
        message = f"Trino not reachable at {TRINO_URL}"
        if os.environ.get("TRINO_REQUIRED"):
            pytest.fail(message)
        pytest.skip(message)
    for statement in TEST_DATA:
        trino_query(statement)


def matching_ids(backend: athenaBackend, rules: str) -> set:
    """Convert Sigma rules, run the resulting query in Trino and return the ids of matched rows."""
    queries = backend.convert(SigmaCollection.from_yaml(rules))
    assert len(queries) == 1
    return {row["id"] for row in trino_query(queries[0])}


def detection_rule(detection: str) -> str:
    return f"""
title: Test
status: test
logsource:
    category: test_category
    product: test_product
detection:
{detection}
"""


@pytest.mark.parametrize(
    "detection,expected",
    [
        pytest.param(
            """
    sel:
        fieldA: valueA
        fieldB: valueB
    condition: sel
""",
            {1},
            id="and",
        ),
        pytest.param(
            """
    sel1:
        fieldA: valueC
    sel2:
        fieldB: other
    condition: 1 of sel*
""",
            {2, 3},
            id="or",
        ),
        pytest.param(
            """
    sel:
        fieldA:
            - VALUEA
            - valueC
    condition: sel
""",
            {1, 2, 3},
            id="value-list",
        ),
        pytest.param(
            """
    sel:
        fieldA: valueA
    filter:
        fieldB: valueB
    condition: sel and not filter
""",
            {2},
            id="not",
        ),
        pytest.param(
            """
    sel:
        image|endswith: '.exe'
    condition: not sel
""",
            {3},
            id="not-missing-field",
            marks=pytest.mark.xfail(
                strict=True,
                reason="NOT on a missing (NULL) field evaluates to NULL in SQL, so rows without the field don't match negated conditions",
            ),
        ),
        pytest.param(
            """
    sel:
        casefield: mixedcase
    condition: sel
""",
            {3},
            id="case-insensitive-equals",
        ),
        pytest.param(
            """
    sel:
        casefield|cased: MixedCase
    condition: sel
""",
            {3},
            id="cased-equals",
        ),
        pytest.param(
            """
    sel:
        casefield|cased: mixedcase
    condition: sel
""",
            set(),
            id="cased-equals-no-match",
        ),
        pytest.param(
            """
    sel:
        casefield|cased|contains: dCa
    condition: sel
""",
            {3},
            id="cased-contains",
        ),
        pytest.param(
            """
    sel:
        image: 'C:\\Windows\\System32\\cmd.exe'
    condition: sel
""",
            {1},
            id="backslash-equals",
            marks=pytest.mark.xfail(
                strict=True,
                reason="Backslashes are escaped in plain string literals, but Trino only knows backslash escapes in LIKE patterns with ESCAPE",
            ),
        ),
        pytest.param(
            """
    sel:
        image:
            - 'C:\\Windows\\System32\\cmd.exe'
            - 'C:\\Other\\other.exe'
    condition: sel
""",
            {1},
            id="backslash-value-list",
            marks=pytest.mark.xfail(
                strict=True,
                reason="Backslashes are escaped in plain string literals, but Trino only knows backslash escapes in LIKE patterns with ESCAPE",
            ),
        ),
        pytest.param(
            """
    sel:
        image|contains: system32
    condition: sel
""",
            {1},
            id="contains",
        ),
        pytest.param(
            """
    sel:
        commandline|contains|all:
            - whoami
            - hostname
    condition: sel
""",
            {1},
            id="contains-all",
        ),
        pytest.param(
            """
    sel:
        image|startswith: 'C:\\Program Files\\'
    condition: sel
""",
            {2},
            id="startswith-backslash",
        ),
        pytest.param(
            """
    sel:
        image|endswith: '\\cmd.exe'
    condition: sel
""",
            {1},
            id="endswith-backslash",
        ),
        pytest.param(
            """
    sel:
        image: 'c:\\windows\\\\*\\cmd.exe'
    condition: sel
""",
            {1},
            id="wildcard",
        ),
        pytest.param(
            """
    sel:
        image: 'c:\\windows\\system3?\\cmd.exe'
    condition: sel
""",
            {1},
            id="wildcard-single",
        ),
        pytest.param(
            """
    sel:
        commandline|contains: '50%_off'
    condition: sel
""",
            {3},
            id="like-chars-in-value",
        ),
        pytest.param(
            """
    sel:
        commandline: '*=50%_*'
    condition: sel
""",
            {3},
            id="like-chars-in-wildcard-value",
        ),
        pytest.param(
            """
    sel:
        quote: "it's"
    condition: sel
""",
            {1},
            id="quote-in-value",
            marks=pytest.mark.xfail(
                strict=True,
                reason="Single quotes are escaped with a backslash instead of being doubled, which is a syntax error in Trino",
            ),
        ),
        pytest.param(
            """
    sel:
        quote|startswith: "it'"
    condition: sel
""",
            {1},
            id="quote-in-startswith",
            marks=pytest.mark.xfail(
                strict=True,
                reason="Single quotes are escaped with a backslash instead of being doubled and get lost in LIKE patterns",
            ),
        ),
        pytest.param(
            """
    sel:
        fieldB|re: '^val.*B$'
    condition: sel
""",
            {1, 3},
            id="regex",
        ),
        pytest.param(
            """
    sel:
        fieldB|re|i: '^VALUEB$'
    condition: sel
""",
            {1, 3},
            id="regex-case-insensitive",
            marks=pytest.mark.xfail(
                strict=True,
                reason="Regular expression flags are dropped",
            ),
        ),
        pytest.param(
            """
    sel:
        quote|re: "^it's$"
    condition: sel
""",
            {1},
            id="regex-with-quote",
            marks=pytest.mark.xfail(
                strict=True,
                reason="Single quotes in regular expressions are not escaped, which is a syntax error in Trino",
            ),
        ),
        pytest.param(
            """
    sel:
        ip|cidr: 10.0.0.0/8
    condition: sel
""",
            {1},
            id="cidr",
        ),
        pytest.param(
            """
    sel:
        ip|cidr: '2001:db8::/32'
    condition: sel
""",
            {3},
            id="cidr-ipv6",
        ),
        pytest.param(
            """
    sel:
        num: 10
    condition: sel
""",
            {1},
            id="number",
        ),
        pytest.param(
            """
    sel:
        num|gt: 5
    condition: sel
""",
            {1},
            id="compare-gt",
        ),
        pytest.param(
            """
    sel:
        num|lte: 3
    condition: sel
""",
            {2},
            id="compare-lte",
        ),
        pytest.param(
            """
    sel:
        flag: true
    condition: sel
""",
            {1},
            id="boolean",
        ),
        pytest.param(
            """
    sel:
        nullfield: null
    condition: sel
""",
            {1, 3},
            id="null",
        ),
        pytest.param(
            """
    sel:
        image|exists: true
    condition: sel
""",
            {1, 2},
            id="exists",
        ),
        pytest.param(
            """
    sel:
        image|exists: false
    condition: sel
""",
            {3},
            id="not-exists",
        ),
        pytest.param(
            """
    sel:
        fieldB|fieldref: fieldA
    condition: sel
""",
            set(),
            id="fieldref-no-match",
        ),
        pytest.param(
            """
    sel:
        field with space: spaced
    condition: sel
""",
            {1},
            id="field-with-space",
        ),
        pytest.param(
            """
    sel:
        actor.user.name: alice
    condition: sel
""",
            {1},
            id="nested-field",
        ),
        pytest.param(
            """
    sel:
        unmapped.foo.bar: baz
    condition: sel
""",
            {1},
            id="map-field",
        ),
    ],
)
def test_athena_query_against_trino(trino, detection: str, expected: set):
    backend = athenaBackend(table="events", element_at_fields=["unmapped"])
    assert matching_ids(backend, detection_rule(detection)) == expected


def test_athena_event_count_correlation_against_trino(trino):
    backend = athenaBackend(table="logins")
    rules = """
title: Failed login
name: failed_login
status: test
logsource:
    category: test
detection:
    selection:
        outcome: failure
    condition: selection
---
title: Many failed logins
status: test
correlation:
    type: event_count
    rules:
        - failed_login
    group-by:
        - username
    timespan: 5m
    condition:
        gte: 3
"""
    assert matching_ids(backend, rules) == {3}
