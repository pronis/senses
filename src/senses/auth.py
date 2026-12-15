"""Who is calling (Spec 2 rule 5): every sidecar port authenticates, by principal.

`sender` on this endpoint sets the R5 trust tier, so an unauthenticated port
would let any local process claim any tier. One token per caller, not one for
all: `auth` answers *which* caller, so a rule can depend on the name.
"""

from __future__ import annotations

import hmac
from collections.abc import Mapping

# The engine (`jarvis serve`); the pre-migration shared secret authenticates as this one.
GATEWAY = "gateway"
# This sidecar's own adapters, and this sidecar as a client of any other port.
SENSES = "senses"
# The cockpit's server: the only caller that shows the health panel and changes its settings.
SURFACE = "surface"

# An OpenAI-shaped client sends the key as a bearer; the sense adapters send a plain header.
CREDENTIAL_HEADERS = ("authorization", "x-api-key", "api-key", "x-pronis-token")


def presented_token(headers) -> str | None:
    for name in CREDENTIAL_HEADERS:
        value = headers.get(name)
        if not value:
            continue
        if name == "authorization":
            scheme, _, rest = value.partition(" ")
            if scheme.lower() != "bearer":
                continue
            value = rest
        value = value.strip()
        if value:
            return value
    return None


def principal(headers, tokens: Mapping[str, str]) -> str | None:
    """The name of the caller whose token was presented, or None for no/unknown token."""
    presented = presented_token(headers)
    if presented is None:
        return None
    for name, secret in tokens.items():
        if hmac.compare_digest(presented, secret):
            return name
    return None
