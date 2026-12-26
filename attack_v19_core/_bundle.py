"""Read only the object types used by the pinned ATT&CK snapshot.

This is a local projection of the MITRE bundles, not a general STIX parser.
No rendering, image, spreadsheet or network client is needed for lookup.
"""

import hashlib
import json
from pathlib import Path
from typing import Any

from .download import BUNDLES, MAX_BUNDLE_BYTES


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate STIX property")
        result[key] = value
    return result


class Bundle:
    def __init__(self, path: Path, *, verify: bool = True):
        with path.open("rb") as stream:
            raw = stream.read(MAX_BUNDLE_BYTES + 1)
        if len(raw) > MAX_BUNDLE_BYTES:
            raise ValueError("STIX bundle exceeds size limit")
        if verify and hashlib.sha256(raw).hexdigest() != BUNDLES[path.name]["sha256"]:
            raise RuntimeError(
                f"ATT&CK bundle integrity check failed for {path.name}. Re-download with 'python -m attack_v19_core.download --force'."
            )
        # Parse the bytes that were checked, even if the cache path changes.
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        if (
            not isinstance(doc, dict)
            or doc.get("type") != "bundle"
            or not isinstance(doc.get("objects"), list)
            or not doc["objects"]
        ):
            raise ValueError("Expected a non-empty STIX bundle")
        self._objects: dict[str, dict[str, Any]] = {}
        for obj in doc["objects"]:
            if (
                not isinstance(obj, dict)
                or not isinstance(obj.get("type"), str)
                or not isinstance(obj.get("id"), str)
                or not obj["id"].startswith(obj["type"] + "--")
            ):
                raise ValueError("Invalid STIX object or identifier")
            if obj["id"] in self._objects:
                raise ValueError("Duplicate STIX object ID")
            self._objects[obj["id"]] = obj

    def get_object_by_stix_id(self, ref: str) -> dict[str, Any] | None:
        return self._objects.get(ref)

    def select(
        self, *types: str, include_retired: bool = False
    ) -> list[dict[str, Any]]:
        return [
            obj
            for kind in types
            for obj in self._objects.values()
            if obj["type"] == kind
            and (
                include_retired
                or not (obj.get("revoked") or obj.get("x_mitre_deprecated"))
            )
        ]
