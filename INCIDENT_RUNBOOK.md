# Incident runbook for ATT&CK v19 Core

This single-maintainer Python library has no staffed pager or response SLA. Adapt the suggested timing and notification procedures to your own service. Review the [license](LICENSE) before distributing any build.

## Incident 1: MITRE Releases New ATT&CK Version Breaking Consumers

### Symptoms
- Consumers report unknown technique IDs or missing mappings after upstream update.
- CI pipelines fail on STIX validation or schema changes.
- Pydantic model validation errors on newly shaped objects.

### Severity
**High** — Downstream detection/response tooling may lose coverage.

### Immediate Actions (< 1 hour)

1. **Confirm the break**: Check https://github.com/mitre-attack/attack-stix-data for a new release tag.
2. **Pin consumers to current version**: Advise consumers to pin the last known-good Git commit in their requirements.
3. **Open a tracking issue** titled `[BREAKING] ATT&CK vXX compatibility` with:
   - List of breaking schema changes
   - Affected Pydantic models
   - Link to upstream changelog

### Resolution Steps

1. **Compare technique IDs across versions** using the CLI:
   ```bash
   # Look up specific techniques to confirm current definitions
   python -m attack_v19_core lookup T1059
   # List all supported technique ID remaps (revocations)
   python -m attack_v19_core revoked
   ```
2. **Update Pydantic models** to handle new/changed fields:
   - Add `Optional` fields for new attributes.
   - Add model validators for renamed fields.
3. **Update the revocation map** (`V19_REVOCATION_MAP` in `attack_v19_core/constants.py`) if techniques were revoked or deprecated upstream.
4. **Re-download the new bundle** and confirm it loads cleanly:
   ```bash
   python -m attack_v19_core.download
   python -m attack_v19_core lookup T1059
   ```
5. **Run the full test suite** including integration tests:
   ```bash
   ATTACK_V19_CONSUMERS_DIR="$PWD/consumers" python -m pytest tests/ -x --tb=short
   ```
6. **Bump version** (minor or major depending on break severity).
7. **Publish release** — the `release.yml` workflow handles signing + PyPI.
8. **Notify consumers** via GitHub Discussions / changelog.

### Prevention
- Subscribe to MITRE ATT&CK release notifications.
- Run the compatibility check manually when ATT&CK data changes; scheduled CI is intentionally disabled by default for zero-cost operation.
- Maintain consumer pin evidence in [the product brief](docs/PRODUCT.md).

---

## Incident 2: SHA-256 Hash Mismatch on Download

### Symptoms
- `python -m attack_v19_core.download` raises an integrity error.
- Error message: `SHA-256 mismatch: expected <hash_a>, got <hash_b>`.

### Severity
**Critical** — Possible supply-chain attack or data corruption.

### Immediate Actions (< 30 minutes)

1. **Do NOT use the downloaded bundle.** It may be tampered with.
2. **Check the source**:
   - Is the download URL correct? Verify against `attack_v19_core.download.BUNDLES`.
   - Is there a known CDN issue? Check https://status.github.com.
3. **Compare hashes independently**:
   ```bash
   curl -sL <stix_url> | sha256sum
   # Compare against the pinned hash in attack_v19_core/download.py
   ```
4. **Check for upstream legitimate update**:
   - If MITRE pushed a silent update to the same tag (rare but possible), the hash will differ.
   - Verify on the MITRE STIX data repo whether the file was re-uploaded.

### Resolution Steps

**If legitimate upstream change:**
1. Verify the new bundle content manually (spot-check techniques, validate STIX schema).
2. Update the pinned SHA-256 hashes in `attack_v19_core/download.py` with the new values.
3. Run full test suite.
4. Cut a patch release.

**If suspected tampering:**
1. **Alert the maintainer / your team immediately** (adapt to your own alerting; there is no staffed pager for this project).
2. Preserve the observed digest and source metadata. If the rejected bytes still exist, quarantine them outside the trusted cache. The downloader normally discards a rejected candidate.
3. Rotate any credentials used to access the download source.
4. File a security advisory on the GitHub repository.
5. Notify downstream consumers to pin to the last known-good version.
6. Contact MITRE CTID if the upstream source appears compromised.

### Prevention
- Always verify downloads with SHA-256 before loading into memory.
- Re-run `python -m attack_v19_core.download` after any cache refresh; it re-verifies the SHA-256 before use.
- Pin to specific STIX data release tags, not `main`.

---

## Incident 3: Revocation Map Missing Entry

### Symptoms
- Consumer calls `index.get("T1234")` and receives a valid technique object, but MITRE has revoked T1234.
- Detection rules reference revoked techniques without being redirected to replacements.
- `V19_REVOCATION_MAP` does not list a known revocation.

### Severity
**Medium** — Detection coverage may be stale but no integrity issue.

### Immediate Actions (< 2 hours)

1. **Confirm the revocation** on https://attack.mitre.org/techniques/T1234 (or via STIX bundle `x-mitre-deprecated` / revoked-by relationship).
2. **Check the STIX bundle** for the revocation relationship:
   ```python
   from attack_v19_core import ATTACKLoader, ATTACKIndex

   idx = ATTACKIndex(ATTACKLoader())
   # Look for relationship where source_ref is T1234 and relationship_type == "revoked-by"
   ```
3. **Determine scope**: How many revocations are missing? Cross-reference the full STIX revocation list.

### Resolution Steps

1. **Update the revocation map** `V19_REVOCATION_MAP` in `attack_v19_core/constants.py`:
   ```python
   V19_REVOCATION_MAP = {
       # ...
       "T1234": "T1234.001",  # Merged into sub-technique
   }
   ```
2. **Add a test** for the specific revocation:
   ```python
   def test_t1234_revoked():
       assert index.resolve_attack_id("T1234") == "T1234.001"
   ```
3. **Run the revocation completeness check**:
   ```bash
   python -m attack_v19_core revoked
   ```
4. **Patch release** with the updated map.
5. **Notify affected consumers** if they rely on the revoked technique.

### Prevention
- Manual compatibility check: compare `V19_REVOCATION_MAP` (in `attack_v19_core/constants.py`) against STIX bundle relationships; scheduled execution is intentionally disabled by default.
- Add a `test_revocation_completeness` that fails when the map falls behind.
- Include revocation diff in release notes.

---

## Incident 4: Consumer uses deprecated imports

The canonical distribution is `attack-v19-core` and its Python namespace is `attack_v19_core`. The older `attack_core` namespace is a compatibility path. Keep consumers on reviewed commits during migration.

1. Check the active environment with `python -m pip show attack-v19-core` and compare the installed source with the lockfile.
2. Follow the [migration guide](MIGRATION_GUIDE.md) and switch application imports to `attack_v19_core`.
3. Recheck the approved bundles and run the [mandatory consumer checks](README.md#verification) followed by the consumer's own tests.
4. If behavior changes, restore the last working lockfile and matching data. Record the failing ID and the domain for review.

---

## General Incident Response Checklist

- [ ] Incident identified and severity assigned
- [ ] Tracking issue opened with `incident` label
- [ ] Immediate mitigation applied
- [ ] Root cause identified
- [ ] Fix implemented and tested
- [ ] Release published (if code change needed)
- [ ] Consumers notified
- [ ] Post-mortem written (for High/Critical)
- [ ] Prevention measures added to CI/automation
