"""Read-only GXV34xx adapter based on the vendor's documented HTTPS API.

https://documentation.grandstream.com/knowledge-base/gxv34xx-web-api-user-guide/
Only loginrealm, login, firmware information, account status and uptime are
used. No call-control, contact, provisioning or configuration actions.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any

import aiohttp

from .phone_api import (
    CannotConnect,
    HandsetCertificateError,
    HandsetFingerprintMismatch,
    HandsetTLSError,
    InvalidAuth,
    LoginInfo,
    base_url,
    normalize_mac,
)

GXV_MODELS = frozenset({"GXV3450", "GXV3470", "GXV3480"})
MIN_FIRMWARE = (1, 0, 5, 35)
READS = {
    "loginrealm",
    "login",
    "api-values.get",
    "api-get_accounts",
    "api-get_time",
    "api-get_phone_status",
}


def gxv_secret(username: str, password: str, realm: str, rand: str, mac: str) -> str:
    derived = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(rand), 10000
    )
    mac_digest = hashlib.sha256(mac.encode()).digest()
    signed = hmac.new(mac_digest, derived, hashlib.sha256).hexdigest()
    return hashlib.sha256(f"{username}:{realm}:{signed}".encode()).hexdigest()


def uptime_seconds(value: Any) -> int | None:
    if not isinstance(value, str):
        return None
    match = re.fullmatch(
        r"\s*(\d+)\s*days?,\s*(\d+)\s*hours?,\s*(\d+)\s*minutes?,\s*(\d+)\s*seconds?\s*",
        value,
    )
    if not match:
        return None
    day, hour, minute, second = map(int, match.groups())
    if hour >= 24 or minute >= 60 or second >= 60:
        return None
    return day * 86400 + hour * 3600 + minute * 60 + second


class GXVClient:
    """Use a dedicated per-device cookie jar, without forwarding redirects."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        host: str,
        username: str,
        password: str,
        *,
        verify_ssl: bool | aiohttp.Fingerprint,
        expected_mac: str,
    ):
        self.session, self.host = session, host
        self.username, self._password = username, password
        self.verify_ssl, self.expected_mac = verify_ssl, expected_mac
        self.login_info = None
        self.health_info: dict[str, str] = {}
        self.authenticated = False

    async def _get(self, endpoint: str, params=None, *, login=False):
        if endpoint not in READS:
            raise ValueError("Unsupported handset action")
        try:
            async with self.session.get(
                f"{base_url(self.host)}/cgi-bin/{endpoint}",
                params=params,
                ssl=self.verify_ssl,
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=15),
            ) as response:
                if response.status in {401, 403}:
                    raise InvalidAuth(
                        "Handset rejected authentication; no automatic retry"
                    )
                if response.status != 200:
                    raise CannotConnect(f"GXV API HTTP {response.status}")
                if login:
                    # The guide illustrates the login body as an image. Verify
                    # authentication using required authenticated READs instead.
                    await response.read()
                    return None
                data = await response.json(content_type=None)
        except aiohttp.ServerFingerprintMismatch:
            raise HandsetFingerprintMismatch() from None
        except aiohttp.ClientConnectorCertificateError:
            raise HandsetCertificateError() from None
        except aiohttp.ClientSSLError:
            raise HandsetTLSError() from None
        except (aiohttp.ClientError, TimeoutError, ValueError):
            raise CannotConnect("GXV HTTPS request failed") from None
        if not isinstance(data, dict):
            raise CannotConnect("GXV API returned invalid response")
        if (
            data.get("response") in {"unauthorized", "error"}
            or data.get("body") == "unauthorized"
        ):
            raise InvalidAuth("GXV API rejected session; reauthenticate")
        return data

    async def async_login(self) -> LoginInfo:
        if self.authenticated and self.login_info:
            return self.login_info
        challenge = await self._get("loginrealm")
        mac, realm, rand = (challenge.get(k) for k in ("mac", "realm", "rand"))
        if (
            not all(isinstance(x, str) for x in (mac, realm, rand))
            or normalize_mac(mac) != self.expected_mac
        ):
            raise InvalidAuth("GXV handset identity mismatch")
        if (
            not re.fullmatch(r"[0-9A-Fa-f]{2,256}", rand)
            or len(rand) % 2
            or len(realm) > 256
        ):
            raise CannotConnect("Invalid GXV authentication challenge")
        secret = gxv_secret(self.username, self._password, realm, rand, mac)
        await self._get(
            "login", {"Username": self.username, "Secret": secret}, login=True
        )
        response = await self._get(
            "api-values.get", {"request": "68:vendor_name:hw_rev:and_rev:cpe_version"}
        )
        body = response.get("body")
        if (
            response.get("response") != "success"
            or not isinstance(body, dict)
            or str(body.get("vendor_name", "")).lower() != "grandstream"
        ):
            raise InvalidAuth("GXV login verification failed")
        version = str(body.get("68", ""))
        if (
            not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", version)
            or tuple(map(int, version.split("."))) < MIN_FIRMWARE
        ):
            raise CannotConnect("GXV firmware below required 1.0.5.35")
        # Account status is explicitly authenticated, unlike some public info.
        await self.async_get_accounts()
        # Public firmware status keys checked against a physical GXV3470.
        # Retain a narrow projection only; never expose account or network values.
        for key, target in (
            ("hw_rev", "hardware_revision"),
            ("and_rev", "android_version"),
            ("cpe_version", "cpe_version"),
        ):
            value = body.get(key)
            if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9. _-]{1,32}", value):
                self.health_info[target] = value
        self.login_info = LoginInfo(mac, version, None, False)
        self.authenticated = True
        return self.login_info

    async def async_get_accounts(self):
        data = await self._get("api-get_accounts")
        if data.get("result", data.get("response")) != "success" or not isinstance(
            data.get("body"), list
        ):
            raise InvalidAuth("GXV account-status authentication failed")
        return data["body"]

    async def async_get_uptime(self):
        data = await self._get("api-get_time")
        elapsed = uptime_seconds(data.get("uptime"))
        if elapsed is None:
            raise CannotConnect("GXV returned invalid uptime")
        return elapsed

    async def async_get_phone_status(self):
        data = await self._get("api-get_phone_status")
        status = data.get("body")
        return (
            status
            if data.get("response") == "success" and isinstance(status, str)
            else None
        )

    async def async_logout(self):
        # No documented logout endpoint in the external API. Close the isolated
        # session/cookies and allow firmware to expire it.
        self.authenticated = False
        self.session.cookie_jar.clear()
