# Usage Guide

This guide covers how to use `attack-v19-core` as a library, its integration
points with other tools in the portfolio, and common query patterns.

---

## Installation

```bash
# Install the package and its dependencies
pip install -e .

# Download STIX bundles (required before first use).
# To change the cache directory, set ATTACK_DATA_DIR before downloading.
python -m attack_v19_core.download
```

The default cache directory is `~/attack_data/`. Bundle sizes differ by domain.

---

## Quick Start

```python
from attack_v19_core import ATTACKLoader, ATTACKIndex, ATTACKMappingBuilder
from attack_v19_core.models import Domain

# Load all three domains (Enterprise, Mobile, ICS)
loader = ATTACKLoader()

# Build the in-memory index for fast lookups
index = ATTACKIndex(loader)

# Look up a technique by ID
technique = index.get("T1059")
print(technique.name)  # "Command and Scripting Interpreter"
print(technique.platforms)  # supported platforms for this technique
print(technique.tactic_ids)  # ["execution"]

# Get sub-techniques
subs = index.get_subtechniques_of("T1059")
for s in subs:
    print(f"  {s.attack_id}: {s.name}")
```

---

## API Reference

### ATTACKLoader

Projects selected records from pinned STIX bundles into typed Pydantic models.

```python
from pathlib import Path

loader = ATTACKLoader(stix_dir=Path("~/attack_data"))
```

| Method                          | Returns              | Description                    |
|---------------------------------|----------------------|--------------------------------|
| `get_tactics(domain)`           | `List[Tactic]`       | All tactics for a domain       |
| `get_techniques(domain)`        | `List[Technique]`    | Parent techniques only         |
| `get_subtechniques(domain)`     | `List[SubTechnique]` | Sub-techniques only            |
| `get_groups(domain)`            | `List[Group]`        | Threat groups                  |
| `get_software(domain)`          | `List[Software]`     | Malware and tools              |
| `get_mitigations(domain)`       | `List[Mitigation]`   | Defensive controls             |
| `get_data_sources(domain)`      | `List[DataSource]`   | Detection telemetry sources    |

### ATTACKIndex

O(1) lookup index over all loaded techniques.

```python
index = ATTACKIndex(loader)
```

| Method                                    | Returns                    | Description                          |
|-------------------------------------------|----------------------------|--------------------------------------|
| `get(attack_id, domain=None)`             | `Technique\|SubTechnique\|None` | Lookup with revocation resolution    |
| `get_exact(attack_id, domain=None)`       | `Technique\|SubTechnique\|None` | Lookup without revocation resolution |
| `resolve_attack_id(attack_id)`            | `str`                      | Resolve revoked IDs to current       |
| `by_tactic(tactic_id)`                    | `List[TechniqueOrSub]`     | All techniques under a tactic        |
| `by_platform(platform)`                   | `List[TechniqueOrSub]`     | All techniques for a platform        |
| `get_subtechniques_of(technique_id, domain)` | `List[SubTechnique]`    | Children of a parent technique       |
| `tactic_id_for_phase(phase_name, domain)` | `str`                      | Resolve phase name to tactic ID      |
| `tactic_for_technique(technique)`         | `Tactic\|None`             | Primary tactic for a technique       |
| `parent_for(technique)`                   | `TechniqueOrSub\|None`     | Parent of a sub-technique            |
| `search(keyword)`                         | `List[TechniqueOrSub]`     | Full-text search in name/description |
| `count_techniques(domain=None)`           | `int`                      | Count parent techniques              |
| `count_subtechniques(domain=None)`        | `int`                      | Count sub-techniques                 |

### ATTACKMappingBuilder

Produces `ATTACKMapping` objects with full context for detection findings.

```python
builder = ATTACKMappingBuilder(index)
```

| Method                              | Returns                  | Description                       |
|-------------------------------------|--------------------------|-----------------------------------|
| `build(attack_id, confidence)`      | `ATTACKMapping\|None`    | Build single mapping              |
| `build_many(attack_ids, confidence)`| `List[ATTACKMapping]`    | Build mappings for multiple IDs   |
| `resolve(attack_id)`               | `MappingResolution`      | Check normalization/revocation    |

### ATTACKMatrix

Renders the ATT&CK matrix in multiple output formats.

```python
from attack_v19_core import ATTACKMatrix

matrix = ATTACKMatrix(index)
```

| Method                    | Returns | Description                      |
|---------------------------|---------|----------------------------------|
| `to_dict(domain)`         | `Dict`  | Structured dictionary            |
| `to_json(domain, indent)` | `str`  | JSON string                      |
| `to_csv(domain)`          | `str`  | CSV with headers                 |
| `to_html(domain)`         | `str`  | HTML table with styling          |

---

## Common Query Patterns

### Find all techniques for a specific platform

```python
linux_techniques = index.by_platform("linux")
print(f"{len(linux_techniques)} techniques target Linux")
```

### Check if a technique ID is still valid in v19

```python
resolution = builder.resolve("T1562")
if resolution.was_revoked:
    print(f"T1562 was revoked → now {resolution.resolved_id}")
    # T1562 was revoked → now T1685
```

### Get the full tactic chain for a technique

```python
technique = index.get("T1059")
for phase_name in technique.tactic_ids:
    tactic_id = index.tactic_id_for_phase(phase_name)
    tactic = index._tactics.get(tactic_id)
    print(f"  {tactic.attack_id}: {tactic.name}")
```

### Search techniques by keyword

```python
results = index.search("credential")
for t in results[:5]:
    print(f"{t.attack_id}: {t.name}")
```

### Export ATT&CK Navigator layer

```python
from attack_v19_core.matrix import NavigatorLayerReporter

reporter = NavigatorLayerReporter()
mappings = builder.build_many(["T1059", "T1053", "T1547"], confidence=0.9)
layer_json = reporter.generate("my-detection-tool", mappings)

with open("layer.json", "w") as f:
    f.write(layer_json)
```

### Filter by domain

```python
# ICS-specific techniques
ics_techniques = loader.get_techniques(Domain.ICS)
ics_subs = loader.get_subtechniques(Domain.ICS)
print(f"ICS: {len(ics_techniques)} techniques, {len(ics_subs)} sub-techniques")
```

---

## Integration with Portfolio Tools

The [consumer table](PRODUCT.md) distinguishes source checkouts from installed packages. The scanner's optional Python integration lives in `scanner/attack_mapping/enricher.py`. The gateway uses literal identifiers under `src/mcp_monitor/siem/`. The detector holds rules in several files under `detection_engine/`.

To audit these names without running downstream code, use the [mandatory consumer tests](../README.md#verification). Validate each installed package separately before shipping an upgrade.

## CLI Usage

The library includes a CLI for common operations:

```bash
# Download STIX bundles from MITRE
python -m attack_v19_core.download

# Look up a technique
python -m attack_v19_core lookup T1059

# List all v19 technique ID remaps (revocations)
python -m attack_v19_core revoked

# Generate an ATT&CK Navigator layer
python -m attack_v19_core navigator --output layer.json --domain enterprise
```

---

## Configuration

### Environment Variables

| Variable          | Default              | Description                      |
|-------------------|----------------------|----------------------------------|
| `ATTACK_DATA_DIR` | `~/attack_data`     | Path to STIX bundle directory    |

### Required Files in ATTACK_DATA_DIR

```
~/attack_data/
  ├── enterprise-attack.json
  ├── mobile-attack.json
  └── ics-attack.json
```

---

## Error Handling

The library uses explicit error patterns:

```python
# FileNotFoundError if STIX bundles are missing
try:
    loader = ATTACKLoader()
except FileNotFoundError as e:
    print(f"Run 'python -m attack_v19_core.download' first: {e}")

# Returns None if technique not found (does not raise)
technique = index.get("T9999")
assert technique is None

# MappingBuilder returns None for unknown IDs (logs error)
mapping = builder.build("T9999", 0.5)
assert mapping is None
```

---

## Performance Characteristics

| Operation                    | Time Complexity | Notes                            |
|------------------------------|-----------------|----------------------------------|
| `ATTACKLoader()` construction | O(N)           | Verifies and parses bundle bytes        |
| `ATTACKIndex()` construction  | O(N)           | One pass to build all indexes    |
| `index.get(id)`              | O(1)            | Dictionary lookup                |
| `index.by_tactic(id)`        | O(K)            | K = techniques in that tactic    |
| `index.by_platform(p)`       | O(K)            | K = techniques for that platform |
| `index.search(keyword)`      | O(N)            | Linear scan over all techniques  |
| `builder.build(id, conf)`    | O(1)            | Lookup + object construction     |

Each loader verifies and parses the cached files by default. Reuse the loader and index for repeated queries against the same snapshot. Measure startup separately from lookup.

---

## Testing

```bash
# Provision pinned consumer sources as described in README.md.
export ATTACK_V19_CONSUMERS_DIR="$PWD/consumers"
# Run full test suite
pytest tests/ -q

# Run only model tests
pytest tests/test_models.py -v

# Run integration tests (requires STIX bundles)
pytest tests/test_integration_v19_chain.py -v
```
