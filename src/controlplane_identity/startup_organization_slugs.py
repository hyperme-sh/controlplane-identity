"""Organization slug allowlist for startup bindings (pack-extensible, neutral defaults)."""
from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path

_DEFAULT_SLUGS = frozenset({"example", "hyperme.sh"})
_PATH_ENV = "CONTROLPLANE_STARTUP_ORGANIZATION_SLUGS_PATH"


def _parse_slugs_doc(raw: str) -> frozenset[str]:
    doc = json.loads(raw)
    if not isinstance(doc, dict):
        raise ValueError("startup organization slugs file must be a JSON object")
    slugs = doc.get("slugs")
    if not isinstance(slugs, list) or not all(isinstance(s, str) and s.strip() for s in slugs):
        raise ValueError("startup organization slugs file requires a non-empty slugs array")
    return frozenset(slugs)


@lru_cache(maxsize=4)
def allowed_organization_slugs(path_env: str) -> frozenset[str]:
    extra: frozenset[str] = frozenset()
    if path_env.strip():
        path = Path(path_env).expanduser().resolve()
        extra = _parse_slugs_doc(path.read_text(encoding="utf-8"))
    return _DEFAULT_SLUGS | extra


def organization_slug_allowed(slug: str) -> bool:
    return slug in allowed_organization_slugs(os.environ.get(_PATH_ENV, ""))