# Product Brief: ATT&CK v19 Core

**Security tool developers need stable identifiers when ATT&CK changes.** Check the data version and each consumer's mappings before approving an upgrade. A valid technique ID says nothing about whether a detector caught an attack.

## What changed in the integration check

The previous test searched three consumers for the same nonexistent file. A skipped check left compatibility unknown. The revised test uses the [actual source list](../tests/test_integration_v19_chain.py), adds invalid-ID controls and shares the [checkout action](../.github/actions/checkout-consumers/action.yml) across CI, production and upstream validation.

With the pinned sources and verified v19.2 bundles, all three mapping checks passed locally. Pointing the mandatory check at an absent root produced three failures. The invalid-ID controls rejected both a revoked ID and an unknown ID. This checks literal identifiers, including a documented detector header. It cannot test dynamically constructed IDs, deployed package versions or detector behavior.

| Source revision inspected | What the consumer uses | What to verify separately |
| --- | --- | --- |
| [Attack Detection Engine](https://github.com/poojakira/attack-detection-engine/blob/b6abda999dbfdfc2777f817ea4b3046f0516cf7f/pyproject.toml) | Runtime Git pin `087accf` | Test the installed detector before changing the pin |
| [HF scanner](https://github.com/poojakira/hf-model-provenance-scanner/blob/05b7b310b57db1e2ad213e02575eed9b52c4b081/pyproject.toml) | Optional Git pin `330875a` | Install the attack extra, fetch verified bundles and run the scanner mapping tests |
| [MCP gateway](https://github.com/poojakira/mcp-agent-security-gateway/blob/c87053dcc22a0d9d070746e464502a9fb19d30eb/pyproject.toml) | SIEM literals and a version-only optional dependency on 19.2.0 | Confirm a trusted distribution is available before relying on that extra |

## What the index guarantees

The [downloader](../attack_v19_core/download.py) checks pinned digests and the [bundle reader](../attack_v19_core/_bundle.py) verifies the same bytes it parses by default. The loader requires Enterprise, Mobile and ICS. Failing on stale or missing data can delay a release, but avoids silently switching versions. Restrict write access to the pins and cache. The digest alone cannot authenticate a changed pin.

The [index](../attack_v19_core/index.py) resolves 22 release revocations and seven older aliases. For example, `T1562.001` resolves to `T1685`. Use `get_exact` to examine the original ID and check the domain before replacing a rule. Remapping can change the scope of a label.

| v19.2 domain | Parent techniques | Sub-techniques |
| --- | ---: | ---: |
| Enterprise | 222 | 475 |
| Mobile | 77 | 47 |
| ICS | 79 | 18 |
| Across domains | 378 | 540 |

Reproduce with `ATTACKIndex(ATTACKLoader())` and call `count_techniques(domain)` and `count_subtechniques(domain)` once per `Domain`. These are reference records. Track unresolved mappings and time to review pin changes separately as proposed operational measures.

## Reproduce the release decision

Use the [setup instructions](../README.md#quick-start). Place the checkouts at the exact revisions above, under their repository names in a shared directory. Set `ATTACK_V19_CONSUMERS_DIR` to that directory and run `python -m pytest tests/test_integration_v19_chain.py -q -rs`. Require all three consumers to pass. A missing checkout may skip when the variable is unset. Keep the release on hold if any required source or hosted check is missing.

## Release decision · check consumers before packaging

The [manual publication workflow](../.github/workflows/release.yml) now requires the full test suite with the [three pinned sources](../.github/actions/checkout-consumers/action.yml) before building. A previous successful CI run may concern a different revision. Repeating the checks costs runner time and makes a missing consumer or upstream outage a release blocker. Keep the previous trusted pin until the failing dependency is available. Restore moved paths only after confirming where mapping decisions live.

Release maintainers should compare the [MITRE source tag](https://github.com/mitre-attack/attack-stix-data/tree/v19.2) with [pinned hashes](../attack_v19_core/download.py), inspect the original and replacement technique in the same domain, then run each installed consumer on a known input. Test missing data separately. A passing source check cannot authorize a dependency upgrade on its own. The package version alone cannot identify the exact MCP build.

## Roadmap

For a consumer maintainer, the next investment after mandatory verification is an installed-package test per pin. It costs more to provision three environments than to extend literal matching, but can uncover changed imports and differences in runtime resolution. Start with the required detector dependency. Require a reproducible mapping and an observable error on missing data. Defer automatic pin bumps until owners agree on remap semantics.

The proposed release owner should record unresolved or retired literal IDs divided by unique inspected IDs per consumer and median time from pin proposal to signed disposition per release. Use the [mapping checks](../tests/test_integration_v19_chain.py) and review timestamps. Both baselines are **Not measured**. Require zero unresolved IDs in scope, report absent inputs as blocked and track pending reviews separately. Set a review time target only after measuring a cycle. Neither metric covers dynamic IDs or detection quality.


Review the consumer pins before upgrading them. Require fresh dataset hashes and a remap review before adopting a later ATT&CK release. No public package-index availability is assumed.

## Historical local snapshot from December 25, 2026

| Measure | Value |
| --- | --- |
| Test suite | 166 passed (with consumers present), 163 passed + 3 skipped (without) |
| Revoked IDs found in inspected consumer mapping files | 0 |
| Detection coverage | Not applicable; this is reference data |
