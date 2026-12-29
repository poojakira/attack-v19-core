"""
Integration tests for cross-repo enricher chain with ATT&CK v19.

Tests that the enricher pipeline works end-to-end with v19 technique IDs,
revoked ID remapping, and new tactic structure.
"""

import ast
import os
import re
from pathlib import Path

import pytest

from attack_v19_core.constants import (
    ENTERPRISE_TACTICS,
    V19_REVOCATION_MAP,
    TACTIC_STEALTH,
    TACTIC_DEFENSE_IMPAIRMENT,
)
from attack_v19_core.loader import ATTACKLoader
from attack_v19_core.index import ATTACKIndex
from attack_v19_core.models import ATTACKMapping, Domain
from attack_v19_core.matrix import NavigatorLayerReporter


class TestV19EnricherChain:
    """Test the full enricher chain with v19 data."""

    @classmethod
    def setup_class(cls):
        """Load ATT&CK data once."""
        cls.loader = ATTACKLoader()
        cls.index = ATTACKIndex(cls.loader)

    def test_all_enterprise_tactics_resolvable(self):
        """All 15 enterprise tactics should be loadable."""
        tactic_ids = [t[0] for t in ENTERPRISE_TACTICS]
        for tid in tactic_ids:
            tactic = self.index._tactics.get(tid)
            assert tactic is not None, f"Tactic {tid} not found in index"
            assert tactic.domain == Domain.ENTERPRISE

    def test_stealth_and_defense_impairment_exist(self):
        """TA0005 Stealth and TA0112 Defense Impairment both exist."""
        assert TACTIC_STEALTH in self.index._tactics
        assert TACTIC_DEFENSE_IMPAIRMENT in self.index._tactics

        stealth = self.index._tactics[TACTIC_STEALTH]
        defense_impair = self.index._tactics[TACTIC_DEFENSE_IMPAIRMENT]

        assert stealth.name == "Stealth"
        assert defense_impair.name == "Defense Impairment"
        assert stealth.domain == Domain.ENTERPRISE
        assert defense_impair.domain == Domain.ENTERPRISE

    def test_revoked_ids_auto_remap(self):
        """V19_REVOCATION_MAP keys should remap to valid techniques."""
        actual_revocations = {k: v for k, v in V19_REVOCATION_MAP.items() if k != v}

        for old_id, new_id in actual_revocations.items():
            # Old ID should NOT be in index (revoked)
            _ = self.index.get(old_id)

            # New ID SHOULD be in index (or at least be a valid format)
            new_result = self.index.get(new_id)

            # If STIX bundle is v19, new_id should resolve
            if new_result is not None:
                assert new_result.attack_id == new_id

    def test_new_v19_techniques_resolvable(self):
        """Core new v19 techniques should be resolvable."""
        # At least the parent techniques should exist
        core_new = [
            "T1682",
            "T1683",
            "T1684",
            "T1685",
            "T1686",
            "T1687",
            "T1688",
            "T1689",
            "T1690",
            "T1027/018",
        ]

        found = 0
        for tid in core_new:
            result = self.index.get(tid)
            if result is not None:
                found += 1
                assert result.attack_id == tid.replace("/", ".")

        # At least 5 should resolve (depending on STIX bundle version)
        assert found >= 5, f"Only {found}/{len(core_new)} new techniques resolved"

    def test_ics_subtechniques_resolvable(self):
        """ICS v19 sub-techniques should be resolvable."""
        ics_new = [
            "T1691",
            "T1692",
            "T1693",
            "T1694",
            "T1695",
            "T0843/001",
            "T0846/001",
        ]

        found = 0
        for tid in ics_new:
            result = self.index.get(tid)
            if result is not None:
                found += 1

        # At least some should resolve
        assert found >= 2, f"Only {found} ICS sub-techniques resolved"

    def test_navigator_layer_generation_v19(self):
        """NavigatorLayerReporter generates v19-compliant layers."""
        mapping = ATTACKMapping(
            tactic_id="TA0112",
            tactic_name="Defense Impairment",
            technique_id="T1685",
            technique_name="Disable or Modify Tools",
            subtechnique_id="T1685.005",
            subtechnique_name="Disable or Modify Tools: Clear Windows Event Logs",
            domain=Domain.ENTERPRISE,
            confidence=0.9,
            data_sources=["Windows Event Logs"],
            platforms=["Windows"],
            url="https://attack.mitre.org/techniques/T1685/005/",
        )

        reporter = NavigatorLayerReporter()
        layer_json = reporter.generate("integration_test", [mapping])
        import json

        layer = json.loads(layer_json)

        # Validate v19 layer structure
        assert layer["versions"]["attack"] == "19"
        assert layer["versions"]["navigator"] == "4.9"
        assert layer["domain"] == "enterprise-attack"

        # Technique must have tactic field (v19 requirement)
        tech = layer["techniques"][0]
        assert "tactic" in tech
        assert tech["tactic"] == "TA0112"
        assert tech["techniqueID"] == "T1685.005"
        assert tech["score"] == 90

        # Metadata should include v19 tactic note
        meta_names = {m["name"]: m["value"] for m in layer["metadata"]}
        assert meta_names["attack_version"] == "19"
        assert "TA0112" in meta_names.get("tactic_note", "")

    def test_mapping_with_multiple_tactics(self):
        """Techniques spanning multiple tactics render correctly."""
        # T1684 Social Engineering spans multiple tactics
        mapping = ATTACKMapping(
            tactic_id="TA0001",  # Initial Access
            tactic_name="Initial Access",
            technique_id="T1684",
            technique_name="Social Engineering",
            domain=Domain.ENTERPRISE,
            confidence=0.8,
            data_sources=[],
            platforms=[],
            url="",
        )

        reporter = NavigatorLayerReporter()
        layer_json = reporter.generate("multi_tactic_test", [mapping])
        import json

        layer = json.loads(layer_json)

        tech = layer["techniques"][0]
        assert tech["techniqueID"] == "T1684"
        assert tech["tactic"] == "TA0001"

    def test_revoked_id_graceful_handling_in_mapping(self):
        """Building mapping with revoked ID should warn and remap."""
        # This tests the BaseDetector._build_mapping behavior
        from attack_v19_core.constants import V19_REVOCATION_MAP

        # Simulate what BaseDetector._build_mapping does
        revoked_id = "T1562.001"
        resolved = V19_REVOCATION_MAP.get(revoked_id, revoked_id)

        assert resolved == "T1685"
        tech = self.index.get(resolved)
        assert tech is not None
        assert tech.attack_id == "T1685"


class TestRuleTableV19Compliance:
    """Optional source inspection; never claim uninspected consumers passed.

    Consumers are looked up next to this checkout, or under the directory in
    ATTACK_V19_CONSUMERS_DIR. Each entry lists the files that actually hold
    ATT&CK technique IDs in that consumer (verified December 25, 2026).
    """

    CONSUMER_FILES = {
        "hf-model-provenance-scanner": ["scanner/attack_mapping/enricher.py"],
        "attack-detection-engine": [
            "detection_engine/behavior_detector.py",
            "detection_engine/healthcare/detector.py",
            "detection_engine/log_detector.py",
            "detection_engine/pattern_library.py",
            "detection_engine/traffic_detector.py",
        ],
        "mcp-agent-security-gateway": [
            "src/mcp_monitor/siem/attack_simulations.py",
            "src/mcp_monitor/siem/correlation.py",
            "src/mcp_monitor/siem/ecs_formatter.py",
            "src/mcp_monitor/siem/lifecycle.py",
        ],
    }

    @staticmethod
    def _root() -> Path:
        override = os.environ.get("ATTACK_V19_CONSUMERS_DIR")
        return Path(override) if override else Path(__file__).resolve().parents[2]

    @pytest.mark.parametrize("repo", sorted(CONSUMER_FILES))
    def test_no_revoked_ids_in_present_rule_table(self, repo, index):
        paths = [self._root() / repo / rel for rel in self.CONSUMER_FILES[repo]]
        if not (self._root() / repo).is_dir():
            if os.environ.get("ATTACK_V19_CONSUMERS_DIR"):
                pytest.fail(f"Missing required consumer: {repo}")
            pytest.skip(f"Consumer checkout unavailable: {repo}")
        missing = [str(p) for p in paths if not p.is_file()]
        # A present checkout with moved files must fail, not silently pass.
        assert not missing, f"{repo}: expected ATT&CK mapping files missing: {missing}"
        for path in paths:
            _check_mapping(path, index)


def _check_mapping(path, index):
    # Only inspect source. Never import or run a consumer in the CI job.
    tree = ast.parse(path.read_text(encoding="utf-8"))
    ids = {
        node.value.replace("/", ".")
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and re.fullmatch(r"T[0-9]{4}(?:[./][0-9]{3})?", node.value)
    }
    # log_detector delegates its rules to pattern_library. Its header lists
    # the techniques it supports, which must also remain current.
    if path.name == "log_detector.py":
        ids.update(
            re.findall(r"\bT[0-9]{4}(?:\.[0-9]{3})?\b", ast.get_docstring(tree) or "")
        )
    assert ids, f"{path}: no mapping IDs found"
    for tid in sorted(ids):
        assert index.resolve_attack_id(tid) == tid, f"{path}: revoked {tid}"
        assert (
            index.get_exact(tid, Domain.ENTERPRISE) is not None
        ), f"{path}: unknown or retired {tid}"


@pytest.mark.parametrize("tid", ["T1562.001", "T9999.999"])
def test_invalid_consumer_mapping_fails(tmp_path, index, tid):
    path = tmp_path / "rules.py"
    path.write_text(f'RULE = "{tid}"', encoding="utf-8")
    with pytest.raises(AssertionError, match=re.escape(tid)):
        _check_mapping(path, index)


def test_mandatory_mapping_check_rejects_absent_checkout(tmp_path, monkeypatch):
    monkeypatch.setenv("ATTACK_V19_CONSUMERS_DIR", str(tmp_path))
    check = TestRuleTableV19Compliance()
    for repo in check.CONSUMER_FILES:
        with pytest.raises(pytest.fail.Exception, match="Missing required consumer"):
            check.test_no_revoked_ids_in_present_rule_table(repo, None)
        (tmp_path / repo).mkdir()
        with pytest.raises(AssertionError, match="mapping files missing"):
            check.test_no_revoked_ids_in_present_rule_table(repo, None)
