"""Regression checks for authenticated parser input."""

import hashlib
from pathlib import Path

import pytest

from attack_v19_core import loader


def test_parser_receives_verified_snapshot(monkeypatch, tmp_path):
    source = tmp_path / "bundle.json"
    original = b'{"type":"bundle","objects":[]}'
    source.write_bytes(original)
    seen = []

    def parse(filename):
        source.write_bytes(b"replacement")
        snapshot = Path(filename)
        assert snapshot != source
        assert snapshot.read_bytes() == original
        seen.append(snapshot)
        return "parsed"

    monkeypatch.setattr(loader, "MitreAttackData", parse)
    assert loader._load_verified_bundle(source, hashlib.sha256(original).hexdigest()) == "parsed"
    assert not seen[0].exists()


def test_wrong_digest_never_reaches_parser(monkeypatch, tmp_path):
    source = tmp_path / "bundle.json"
    source.write_bytes(b"wrong")
    monkeypatch.setattr(loader, "MitreAttackData", lambda _: pytest.fail("parser called"))
    with pytest.raises(RuntimeError, match="integrity check failed"):
        loader._load_verified_bundle(source, "0" * 64)


def test_oversized_cache_never_reaches_parser(monkeypatch, tmp_path):
    source = tmp_path / "bundle.json"
    source.write_bytes(b"1234")
    monkeypatch.setattr(loader, "MAX_BUNDLE_BYTES", 3)
    monkeypatch.setattr(loader, "MitreAttackData", lambda _: pytest.fail("parser called"))
    with pytest.raises(RuntimeError, match="size limit"):
        loader._load_verified_bundle(source, hashlib.sha256(b"1234").hexdigest())
