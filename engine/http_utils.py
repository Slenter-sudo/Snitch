"""Small request helpers shared by engine.core (send) and engine.orchestrator (async_send)."""

import re
from typing import Any


def _extract_auth_headers(token_or_user: Any) -> dict[str, str]:
    """Build Authorization header from a raw token, 'Bearer ...' string, Account, or None."""
    if token_or_user is None:
        return {}
    raw = getattr(token_or_user, "token", token_or_user)
    if not isinstance(raw, str):
        return {}
    cleaned = raw.strip()
    if not cleaned:
        return {}
    if cleaned.lower().startswith("bearer "):
        return {"Authorization": cleaned}
    return {"Authorization": f"Bearer {cleaned}"}


def _resolve_path(path: str, object_id: Any = None) -> str:
    """Substitute route template placeholders like '{id}' using object_id or PlantedObject.id."""
    resolved = path
    if object_id is not None:
        raw_id = getattr(object_id, "id", object_id)
        resolved = re.sub(r"\{[^{}]+\}", str(raw_id), resolved)
    return resolved if resolved.startswith("/") else f"/{resolved}"
