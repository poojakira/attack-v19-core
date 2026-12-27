# Product Brief: ATT&CK v19 Core

*Reviewed December 25, 2026 against `main` (`471072a`). Supporting library. Not published on PyPI.*

## What it is

A Python library that loads pinned MITRE ATT&CK v19.2 STIX bundles, verifies their SHA-256 hashes, builds typed models and answers lookups: technique by ID, sub-techniques, tactics, platforms, keyword search, and remapping of IDs that v19 revoked. **It is not a detector.** It cannot tell you whether an attack happened, and the number of techniques it knows is not detection coverage.

## Who uses it

| Consumer | How | Verified December 25, 2026 |
| --- | --- | --- |
| Attack Detection Engine | Runtime dependency pinned to commit `087accf` (pyproject and requirements); CI checks out the same commit | Pinned commit is 13 commits behind `main`. This candidate replaces the STIX reader to remove a transitive image dependency. Bundle hashes are identical at both commits |
| HF Model Provenance Scanner | Optional ATT&CK enrichment (`scanner/attack_mapping/`) | Mapping tests pass against `main`; the optional extra now pins Git commit `330875a` (HF #120) |
| MCP Agent Security Gateway | Optional extra pins package version 19.2.0. Its SIEM modules contain ATT&CK IDs as literals | No revoked v19 IDs found in those files |

No external user is known.

## Why downstream developers would use it

| Need | What the library provides |
| --- | --- |
| Version consistency | Pinned v19.2 bundles with expected SHA-256 hashes; download refuses mismatches |
| Stable identifiers | `resolve_attack_id` remaps 29 revoked IDs (for example `T1562` → `T1685`) |
| Typed models | Pydantic models for techniques, tactics, mappings |
| Lookup | 378 techniques and 540 sub-techniques in the loaded enterprise index |
| Machine-readable output | ATT&CK Navigator layer generation |

## Finding during this review: downstream checks always skipped

`tests/test_integration_v19_chain.py::TestRuleTableV19Compliance` scans consumer repositories for revoked IDs. It looked for `<repo>/attack_mapping/enricher.py` in all three consumers. Only the HF scanner has a file there, and at a different path (`scanner/attack_mapping/enricher.py`). The test therefore skipped all three consumers every time, even when they were checked out next to the library.

This change makes three fixes:

- **Real paths:** the test now lists the actual files that hold ATT&CK IDs in each consumer.
- **Override:** an `ATTACK_V19_CONSUMERS_DIR` variable lets CI or a developer point at the consumer checkouts.
- **Fail on moved files:** if a consumer is present but a listed file has moved, the test now fails instead of silently passing.

Results:

| Case | Outcome |
| --- | --- |
| All three consumers checked out | 3 passed |
| Consumers absent | 3 skipped, unchanged from before |
| Negative control: revoked `T1562.001` injected into a copy of the HF enricher | Fails |

## Roadmap

| Item | State | Rationale |
| --- | --- | --- |
| Working downstream revocation check | **Shipped (this change)** | Compatibility claim now has a check that actually runs |
| Run that check in CI by checking out consumers | Implemented in CI | CI, production and upstream validation require the same three SHA-pinned source checkouts |
| Publish to a package index, or document Git pins as the supported install | Planned (owner decision) | HF already uses an immutable Git pin |
| Bump ADE pin to `main` | Optional | Recheck compatibility and dependency constraints before updating |
| Track later ATT&CK releases | Deferred | Requires new pins, hashes and remap review |

## Measures

| Measure | Value |
| --- | --- |
| Test suite | 166 passed (with consumers present), 163 passed + 3 skipped (without) |
| Revoked IDs in consumer mapping files | 0 |
| Detection coverage | Not applicable; this is reference data |
