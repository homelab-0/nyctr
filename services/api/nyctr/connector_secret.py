"""The one place Nyctr reads a connector credential from the server.

Collection, diagnostics, guests, presence and access ask `connector_secret`.
The name on the source has to match NYCTR_CONNECTOR_SECRET_ and then only
capitals, digits and underscores, up to 100 characters. Any other name is
left unread. The return value is the environment's string, including an
empty one, or None when the name is unset.
"""

from __future__ import annotations

import os
import re

SECRET_REF = re.compile(r"NYCTR_CONNECTOR_SECRET_[A-Z0-9_]{1,100}")


def connector_secret(integration) -> str | None:
    """Return the value stored under this source's secret name.

    None when the name is missing, not a connector secret name, or unset in
    the environment. A name that is set to an empty string returns that empty
    string, and the caller decides whether empty counts as missing.
    """
    ref = integration.secret_ref
    if not isinstance(ref, str) or not SECRET_REF.fullmatch(ref):
        return None
    return os.environ.get(ref)
