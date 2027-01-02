"""Organization slug allowlist for startup bindings (pack-extensible, neutral defaults)."""
from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path

_DEFAULT_SLUGS = frozenset({"example", "hyperme.sh"})
_PATH_ENV = "CONTROLPLANE_STARTUP_ORGANIZATION_SLUGS_PATH"


def _parse_paths(raw: str) -> tuple[Path, ...]:
    stripped = raw.strip()
    if not stripped:
        return ()
    if stripped.startswith("["):
        try:
            items = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{_PATH_ENV} must be a path or a JSON array of non-empty path strings") from exc
        if not isinstance(items, list) or not all(isinstance(item, str) and item.strip() for item in items):
            raise ValueError(f"{_PATH_ENV} must be a path or a JSON array of non-empty path strings")
        return tuple(Path(item.strip()).expanduser().resolve() for item in items)
    return (Path(stripped).expanduser().resolve(),)


def _parse_slugs_doc(raw: str, path: Path) -> frozenset[str]:
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{_PATH_ENV} file is not valid JSON: {path}") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"{_PATH_ENV} file must be a JSON object: {path}")
    slugs = doc.get("slugs")
    if not isinstance(slugs, list) or not slugs or not all(isinstance(s, str) and s.strip() for s in slugs):
        raise ValueError(f"{_PATH_ENV} file requires a non-empty slugs array: {path}")
    return frozenset(s.strip() for s in slugs)


@lru_cache(maxsize=8)
def allowed_organization_slugs(path_env: str) -> frozenset[str]:
    extra: set[str] = set()
    for path in _parse_paths(path_env):
        if not path.is_file():
            raise FileNotFoundError(f"{_PATH_ENV} file not found: {path}")
        extra.update(_parse_slugs_doc(path.read_text(encoding="utf-8"), path))
    return _DEFAULT_SLUGS | frozenset(extra)


def organization_slug_allowed(slug: str) -> bool:
    return slug in allowed_organization_slugs(os.environ.get(_PATH_ENV, ""))
