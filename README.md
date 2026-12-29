> **READ THIS LICENSE BEFORE USING THIS REPOSITORY.** Owner-controlled new releases are subject to the [proprietary All Rights Reserved LICENSE](LICENSE): copying, modification, and redistribution require written authorization except where law or GitHub's Terms allow. Previously granted MIT rights remain valid for versions covered by that license; see the [historical license](docs/license-history/LICENSE-BEFORE-2026-10-13.txt). Third-party rights remain unaffected.

# ATT&CK v19 Core

**A valid mapping is not proof of a valid detection.** Before upgrading ATT&CK data, check whether downstream rules still reference active techniques.

[![Three pinned consumer sources and the checks required for an upgrade](docs/consumers.svg)](docs/PRODUCT.md)

Detection systems need stable, explainable technique identifiers. This Python library loads pinned MITRE ATT&CK v19.2 STIX bundles, validates their integrity, constructs typed data models and provides consistent technique lookup and remapping for downstream consumers.

**Product brief:** [docs/PRODUCT.md](docs/PRODUCT.md) covers what downstream projects get from the library, which consumers use it at which pin, and the roadmap. Technique inventory is reference data, not detection coverage.

Used as a supporting dependency by the [Attack Detection Engine](https://github.com/poojakira/attack-detection-engine) and [HF Model Provenance Scanner](https://github.com/poojakira/hf-model-provenance-scanner). It is not a detector and cannot establish whether an attack occurred.

## Architecture

```text
Pinned Enterprise / Mobile / ICS STIX bundles
    -> download and integrity verification
    -> validated Pydantic models
    -> domain-aware indexes and ID remapping
    -> mapping API / CLI / Navigator export
```

| Component | Responsibility |
| --- | --- |
| Downloader | Fetch pinned bundles, enforce URL and size constraints, verify expected hashes. |
| Loader | Parse the trusted local data and construct typed objects. |
| Index | Resolve normalized IDs and supported remaps; provide tactic, platform and keyword queries. |
| Mapping | Produce structured ATT&CK mappings and Navigator layer output. |
| CLI | Lookup, list remaps and export technique inventory. |

Dictionary-based ID retrieval is expected constant time with respect to the number of loaded records (excluding input normalization). Tactic and platform queries materialize matching collections; keyword search scans indexed records. These are implementation properties, not measured latency guarantees.

## Quick start

Python 3.10 or later. Review the license before use.

```bash
git clone https://github.com/poojakira/attack-v19-core.git
cd attack-v19-core
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m attack_v19_core.download
attack-v19 lookup T1059 --json
attack-v19 revoked
attack-v19 navigator --output layer.json --domain enterprise
```

The installed console scripts are `attack-v19` and `attack-v19-download`. Use the canonical `attack_v19_core` module for new integrations; `attack_core` is a deprecated compatibility shim. On Windows activate the environment with `.venv\Scripts\Activate.ps1`.

```python
from attack_v19_core import ATTACKLoader, ATTACKIndex
from attack_v19_core.models import Domain

index = ATTACKIndex(ATTACKLoader())
technique = index.get("T1059", Domain.ENTERPRISE)
if technique is not None:
    print(technique.attack_id, technique.name)
```

The CLI's Navigator output is an inventory, not a detection coverage score. Use a trusted cache directory (`ATTACK_DATA_DIR`) and keep integrity verification enabled.

## Verification

- **September 30, 2026 historical local snapshot:** 165 passing parametrized tests on Python 3.12, from 113 test functions in 11 files. This is not a freshly measured result for the current source.
- [Dated CI run](https://github.com/poojakira/attack-v19-core/actions/runs/45212837894) records a later successful workflow at its own source revision. Do not infer the current test count from the workflow conclusion.
- [Historical README at its original commit](https://github.com/poojakira/attack-v19-core/blob/76cf874cd6d8a012c20a76efc06b44907663751d/README.md) preserves prior test, performance, data inventory and poster records.

For release verification, first provision the [three pinned checkouts](.github/actions/checkout-consumers/action.yml) under `consumers/` using the listed repository names and revisions. The mandatory mode fails on missing sources. Without the variable below, local runs can skip missing consumers.

```bash
python -m pip install -e ".[dev]"
python -m attack_v19_core.download
# Point to the root containing the three pinned repository checkouts.
export ATTACK_V19_CONSUMERS_DIR="$PWD/consumers"
python -m pytest tests/ -q -rs
```

A library test cannot prove the behavior of a separately installed consumer. Verify each downstream project's pinned dependency and integration tests before claiming compatibility. See [product validation](PRODUCT_VALIDATION.md) and [production operating contract](PRODUCTION.md).

## Integration boundaries

The library is pinned to v19.2 data. It does not automatically track later versions, guarantee semantic equivalence of remapped IDs, evaluate telemetry or independently verify a detector's accuracy. Domain-specific lookup is preferable when identifiers overlap. Cached data, dependency updates, and changes to upstream STIX structures require explicit revalidation.

## Developer documentation

[Usage](docs/USAGE_GUIDE.md) · [Data model](docs/DATA_MODEL.md) · [Migration](MIGRATION_GUIDE.md) · [Performance baseline](docs/PERFORMANCE_BASELINE.md) · [Runbook](RUNBOOK.md) · [Incident runbook](INCIDENT_RUNBOOK.md) · [Changelog](CHANGELOG.md)

[Security policy](SECURITY.md) · [Provenance](PROVENANCE.md) · [Third-party notices](THIRD_PARTY_NOTICES.md) · [MITRE ATT&CK](https://attack.mitre.org/)

## Security and licensing

Keep runtime credentials outside Git. Use ignored local environment files or a secret manager. Revoke or rotate exposed credentials at their provider before removing them from source and history.

Owner-controlled original material is proprietary / All Rights Reserved; previously granted rights and third-party licenses are preserved. See [LICENSE](LICENSE). Release workflow configuration is not proof that a particular package has been published or signed.

Maintainer: [Pooja Kiran](https://github.com/poojakira).
