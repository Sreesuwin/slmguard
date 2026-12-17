"""OWASP LLM Top 10 (2025) and MITRE ATLAS lookups.

The ATLAS snapshot is generated from the official ``mitre-atlas/atlas-data``
release by ``scripts/update_atlas_snapshot.py`` so technique IDs can be
validated offline (see ``tests/test_taxonomy.py``).
"""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources


@lru_cache
def owasp() -> dict[str, str]:
    return json.loads(resources.files(__package__).joinpath("owasp_llm_2025.json").read_text(encoding="utf-8"))["items"]


@lru_cache
def _atlas() -> dict:
    return json.loads(resources.files(__package__).joinpath("atlas_snapshot.json").read_text(encoding="utf-8"))


def atlas() -> dict[str, str]:
    return _atlas()["techniques"]


def atlas_version() -> str:
    return _atlas()["atlas_version"]


def label(id_: str) -> str:
    if id_ in owasp():
        return f"{id_} {owasp()[id_]}"
    tech = atlas()
    if id_ in tech:
        name = tech[id_]
        if "." in id_[4:] and id_.rsplit(".", 1)[0] in tech:  # sub-technique
            return f"{id_} {tech[id_.rsplit('.', 1)[0]]}: {name}"
        return f"{id_} {name}"
    return id_


def validate(ids: list[str]) -> list[str]:
    """Return ids that are not known OWASP 2025 or ATLAS identifiers."""
    return [i for i in ids if i not in owasp() and i not in atlas()]
