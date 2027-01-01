import pytest
from sigma.collection import SigmaCollection

from sigma.backends.athena import athenaBackend
from sigma.pipelines.athena import athena_pipeline_security_lake_table_name

# The OCSF pipeline is not a dependency of this backend: skip if it isn't installed.
ocsf = pytest.importorskip("sigma.pipelines.ocsf")


def test_ocsf_pipeline_with_security_lake_table_name():
    # The OCSF pipeline maps the field names, the Security Lake pipeline the table name.
    backend = athenaBackend(
        processing_pipeline=ocsf.ocsf_pipeline()
        + athena_pipeline_security_lake_table_name(),
        aws_table_region="eu-west-2",
    )

    assert (
        backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: dns
                product: aws
                service: route53
            detection:
                sel:
                    query|endswith: '.onion'
                condition: sel
        """))
        == [
            "SELECT * FROM amazon_security_lake_table_eu_west_2_route53_2_0 WHERE LOWER(class_name) = 'dns activity' AND LOWER(query.hostname) LIKE '%.onion' ESCAPE '\\'"
        ]
    )


def test_ocsf_pipeline_unmapped_as_map():
    # The OCSF pipeline maps fields without an OCSF attribute to unmapped.<name>.
    backend = athenaBackend(
        processing_pipeline=ocsf.ocsf_pipeline(),
        table="network_activity",
        element_at_fields=["unmapped"],
    )

    assert (
        backend.convert(SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: network_connection
                product: windows
            detection:
                sel:
                    DestinationPort: 3389
                    Initiated: 'true'
                condition: sel
        """))
        == [
            "SELECT * FROM network_activity WHERE type_uid = 400101 AND device.os.type_id = 100 AND dst_endpoint.port = 3389 AND LOWER(element_at(unmapped, 'Initiated')) = 'true'"
        ]
    )
