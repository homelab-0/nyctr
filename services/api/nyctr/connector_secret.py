"""The one place Nyctr reads a connector credential.

A source with a saved key is opened through the secret store. The key is bound
to where that source reads, and a locked or unusable key is refused with no
fallback to the environment. Every other source still uses the server secret
named on it: NYCTR_CONNECTOR_SECRET_ and then only capitals, digits and
underscores, up to 100 characters. Any other name is left unread.

Collection, diagnostics, guests, presence and access all ask `connector_secret`.
"""

from __future__ import annotations

import os
import re

from .secret_store import Locked

SECRET_REF = re.compile(r"NYCTR_CONNECTOR_SECRET_[A-Z0-9_]{1,100}")


def connector_secret(db, integration) -> str | None:
    """Return this source's key.

    A saved key is the stored value, or raises Locked or Unusable. None means
    the server name is missing, not a connector secret name, or unset. A name
    that is set to an empty string returns that empty string, and the caller
    decides whether empty counts as missing.
    """
    owner = getattr(integration, "id", None)
    if db is not None and isinstance(owner, str) and owner:
        from .source_credential import binding_for, has_secret

        if has_secret(db, owner):
            settings = db.info.get("settings")
            if settings is None:
                raise Locked()
            from .secret_store import open as open_secret

            return open_secret(db, settings, owner_kind="integration", owner_id=owner, field="api_key",
                               binding=binding_for(getattr(integration, "provider", ""),
                                                   getattr(integration, "config", None)))
    ref = getattr(integration, "secret_ref", None)
    if not isinstance(ref, str) or SECRET_REF.fullmatch(ref) is None:
        return None
    return os.environ.get(ref)
