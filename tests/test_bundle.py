import json

import pytest

from attack_v19_core._bundle import Bundle


@pytest.mark.parametrize(
    "data",
    [
        '{"type":"bundle","objects":[]}',
        '{"type":"bundle","type":"bundle","objects":[{}]}',
        '{"type":"bundle","objects":[{"type":"tool","id":"tool--1"},{"type":"tool","id":"tool--1"}]}',
    ],
)
def test_malformed_bundle_rejected(tmp_path, data):
    path = tmp_path / "fixture.json"
    path.write_text(data)
    with pytest.raises(ValueError):
        Bundle(path, verify=False)


def test_filter_retired_and_recheck_cache_bytes(tmp_path, monkeypatch):
    import hashlib
    from attack_v19_core.download import BUNDLES

    path = tmp_path / "fixture.json"
    path.write_text(
        json.dumps(
            {
                "type": "bundle",
                "objects": [
                    {
                        "type": "attack-pattern",
                        "id": "attack-pattern--1",
                        "revoked": True,
                    },
                    {
                        "type": "attack-pattern",
                        "id": "attack-pattern--2",
                        "x_mitre_deprecated": True,
                    },
                    {"type": "attack-pattern", "id": "attack-pattern--3"},
                ],
            }
        )
    )
    monkeypatch.setitem(
        BUNDLES, path.name, {"sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    )
    assert [x["id"] for x in Bundle(path).select("attack-pattern")] == [
        "attack-pattern--3"
    ]
    path.write_text(path.read_text() + " ")
    with pytest.raises(RuntimeError, match="integrity"):
        Bundle(path)
