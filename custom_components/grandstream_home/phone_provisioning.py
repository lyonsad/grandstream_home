"""Model-specific restricted web-account provisioning metadata.

Source: Grandstream official configuration templates, archive 2026-12-15
(https://www.grandstream.com/support/tools). These P-values are not SIP
credentials. Zero Config inventory is read-only; this module never retrieves
UCM passwords or writes UCM configuration.
"""

from __future__ import annotations

import re
import secrets
import string

import aiohttp

# Verified in the vendor template for each listed model/firmware family.
USER_ACCESS = "8469"
USER_PASSWORD = "196"
GUIDED_MODELS = frozenset(
    {
        "WP816",
        "WP826",
        "WP836",
        "WP810",
        "WP822",
        "WP825",
        "GXV3450",
        "GXV3470",
        "GXV3480",
        "GRP2602P",
        "GRP2612P",
    }
)
# Limit direct EXPERIMENTAL writes to exact versions for which public model
# templates and the reference integration's config_update protocol agree.
# These specific password writes are synthetic-tested, not hardware-tested.
DIRECT_BOOTSTRAP = {
    "WP826": frozenset({"1.0.3.40"}),
    "GRP2602P": frozenset({"1.0.7.74"}),
    "GRP2612P": frozenset({"1.0.15.23"}),
}
GXV = frozenset({"GXV3450", "GXV3470", "GXV3480"})


def new_user_password(model: str) -> str:
    """Unique 24-character password in the vendor's allowed character set."""
    punctuation = "!@#%" if model in GXV else ""
    alphabet = string.ascii_letters + string.digits + punctuation
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(24))
        if valid_new_password(model, value):
            return value


def valid_new_password(model: str, value: str) -> bool:
    """Conservative common policy, with GXV's required special character."""
    punctuation = "!@#%" if model in GXV else ""
    allowed = string.ascii_letters + string.digits + punctuation
    return (
        16 <= len(value) <= 32
        and all(ch in allowed for ch in value)
        and any(ch.isupper() for ch in value)
        and any(ch.islower() for ch in value)
        and any(ch.isdigit() for ch in value)
        and (not punctuation or any(ch in punctuation for ch in value))
    )


def normalized_fingerprint(value: str | None) -> str:
    """Accept only explicit SHA-256 certificate pins, not SHA-1 or MD5."""
    if not value:
        return ""
    candidate = value.strip().replace(":", "").lower()
    if not re.fullmatch(r"[a-f0-9]{64}", candidate):
        raise ValueError("Expected SHA-256 certificate fingerprint")
    return candidate


def tls_policy(verify_ssl: bool, fingerprint: str | None):
    """Pinned TLS overrides normal CA verification, never silently downgrades."""
    fingerprint = normalized_fingerprint(fingerprint)
    return (
        aiohttp.Fingerprint(bytes.fromhex(fingerprint)) if fingerprint else verify_ssl
    )
