"""How a saved connector key is bound, and what a response may say about it.

The value stays in the secret store. A response may say whether a key is saved
and whether it can be used, and nothing more: no value, length, mask or fingerprint.
"""

from __future__ import annotations

import hashlib
import json

from sqlalchemy.orm import Session

from .models import utc
from .secret_store import LOCKED, UNUSABLE, Locked, Unusable, describe, open

FIELD = "api_key"
OWNER = "integration"


def binding_for(provider: str, config) -> str:
    """Bind the key to the provider and every setting that says where the source reads.

    A number, such as how many hours of lookups to read, is not part of where it reads.
    The secret name is not part of the binding either.
    """
    from .integrations import registry

    found = registry.find(provider) if isinstance(provider, str) else None
    numbers = {field.key for field in found.fields if field.kind == "number"} if found else set()
    where = {}
    if isinstance(config, dict):
        where = {key: value for key, value in config.items() if key not in numbers}
    try:
        raw = json.dumps({"provider": provider, "where": where}, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError):
        raise Unusable() from None
    return hashlib.sha256(raw.encode()).hexdigest()


def _saved(db: Session | None, owner_id: str) -> dict | None:
    if db is None or not isinstance(owner_id, str) or not owner_id:
        return None
    return describe(db, owner_kind=OWNER, owner_id=owner_id, field=FIELD)


def has_secret(db: Session | None, owner_id: str) -> bool:
    """Say whether this source has a saved key, without opening it."""
    return _saved(db, owner_id) is not None


def view(db: Session, integration) -> dict:
    """The credential metadata for one source. The value, its length and any fingerprint stay out."""
    row = _saved(db, integration.id)
    if row is None:
        return {"source": "server", "saved": False, "saved_at": None, "saved_by": None,
                "revision": None, "problem": None}
    settings = db.info.get("settings")
    problem = LOCKED if settings is None else None
    if settings is not None:
        try:
            open(db, settings, owner_kind=OWNER, owner_id=integration.id, field=FIELD,
                 binding=binding_for(integration.provider, integration.config))
        except Locked:
            problem = LOCKED
        except Unusable:
            problem = UNUSABLE
    return {"source": "stored", "saved": True, "saved_at": utc(row["updated_at"]), "saved_by": row["updated_by"],
            "revision": row["revision"], "problem": problem}
