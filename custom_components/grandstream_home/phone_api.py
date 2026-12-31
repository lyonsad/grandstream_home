# Adapted from Jon Eklund's MIT-licensed ha-grandstream-phone. See LICENSE-handset-MIT.txt.
"""HTTPS client for the Grandstream WP8x6 handset web API.

Everything that talks to a handset lives here. The protocol was worked out from
the handset's own web UI (firmware 1.0.3.35) and verified against a WP826:

* Login is challenge-response. ``POST /cgi-bin/access`` with
  ``access=sha256(username)`` returns a nonce; ``POST /cgi-bin/dologin`` with
  the plain username and ``sha256(password + nonce)`` returns a session id
  (``sid``). The handset locks the account after five failed logins, so a
  rejected password is never retried here.
* Form POSTs are refused (bare HTML 403) without a same-origin ``Referer``.
* Only the ``sid`` cookie is needed on later requests. It is sent explicitly,
  so the client works on Home Assistant's shared session.
* Settings are read with ``GET /cgi-bin/config_get?pvalues=...`` and written
  with ``PUT /cgi-bin/config_update``. Keys are P-numbers without the ``P``
  (``"334"``), runtime values with a leading colon (``":dnd"``), or a few text
  names (``"sp_vol"``).
* The handset silently ignores some writes (settings the account's role may not
  change, over-length values) while still answering "success", so every write
  is read back.
* An expired session shows up as HTTP 401 on ``api-*`` endpoints but as a
  ``{"status": "session-expired"}`` body on ``config_get``. WP826 firmware
  1.0.1.71 and the GRP2612P (1.0.13.122) instead answer ``config_get`` as usual with every value empty, so each read
  also asks for a setting that is never empty and checks it.
* With the screen dark, Wi-Fi power save can stall the TLS handshake, so
  transport errors are retried once.
* Another login can end our session: on 1.0.3.35 and 1.0.1.71 a second login
  on the same account does, on 1.0.1.87 a logout from another session on it does. With a
  ``takeover_window``, a session that dies that soon after a successful
  request raises ``SessionTakenOver`` instead of logging straight back in,
  which would end the other session in turn.
* The GRP2612P (1.0.13.122) ends every session 10 minutes after login, however
  busy it is. A session that dies at that age is taken as expired instead.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import re
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

import aiohttp

_LOGGER = logging.getLogger(__name__)

# Generous: a handset in Wi-Fi power save can take several seconds to answer.
DEFAULT_TIMEOUT = aiohttp.ClientTimeout(total=20)

ROLE_ADMIN = "admin"
ROLE_USER = "user"

_WRONG_PASSWORD = re.compile(r"^wrong(\d*)$")

# LCD brightness: a setting every model and firmware seen has and never leaves
# empty. Read with every config_get to spot a dead session.
_SESSION_PROBE_KEY = "334"

# The GRP2612P's fixed session lifetime, in seconds, and how far off it an
# expiry may look (request time, rounding).
_SESSION_LIFETIME = 600
_SESSION_LIFETIME_SLACK = 10


class GrandstreamError(Exception):
    """Base class for handset API errors."""


class CannotConnect(GrandstreamError):
    """The handset could not be reached or gave an unusable answer."""


class InvalidAuth(GrandstreamError):
    """The handset rejected the credentials."""

    def __init__(self, reason: str, attempts_left: int | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.attempts_left = attempts_left


class AccountLocked(GrandstreamError):
    """Too many failed logins; the handset refuses logins for a while."""

    def __init__(self, minutes: int | None = None) -> None:
        super().__init__(
            f"account locked for {minutes} minutes" if minutes else "account locked"
        )
        self.minutes = minutes


class PermissionDenied(GrandstreamError):
    """A fresh session was still refused: the account's role lacks access."""


class WriteRejected(GrandstreamError):
    """The handset accepted a write but the values did not change."""

    def __init__(self, keys: Iterable[str]) -> None:
        self.keys = sorted(keys)
        super().__init__(f"handset did not apply: {', '.join(self.keys)}")


class SessionTakenOver(GrandstreamError):
    """The session ended moments after it was last used: another login took it."""


class BootstrapUncertain(GrandstreamError):
    """A credential-change request was sent, but outcome is uncertain."""


class _SessionExpired(Exception):
    """Internal: the request needs a fresh login."""


@dataclass(frozen=True)
class LoginInfo:
    """What the handset reports about itself and the session at login."""

    mac: str
    firmware: str
    role: str | None
    default_password: bool


def normalize_mac(value: str) -> str | None:
    """Normalize an authenticated or provisioned hardware identity."""
    mac = value.replace(":", "").replace("-", "").upper()
    return (
        mac
        if re.fullmatch(r"[0-9A-F]{12}", mac) and mac not in {"0" * 12, "F" * 12}
        else None
    )


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _role_from(reported: str, sid: str) -> str | None:
    """The WP826 reports the role as sha256(role + sid), the GRP2612P as is."""
    for role in (ROLE_ADMIN, ROLE_USER):
        if reported in (role, _sha256(role + sid)):
            return role
    return None


def base_url(host: str) -> str:
    """The handset's web interface, with a bare IPv6 address in brackets."""
    try:
        ipaddress.IPv6Address(host)
    except ValueError:
        return f"https://{host}"
    return f"https://[{host}]"


async def async_get_model_info(
    session: aiohttp.ClientSession,
    host: str,
    timeout: aiohttp.ClientTimeout = DEFAULT_TIMEOUT,
    *,
    verify_ssl: bool | aiohttp.Fingerprint = True,
) -> dict[str, Any]:
    """Fetch the handset's model definition. No login needed.

    Returns the parsed ``/json/configs/model.define.js`` document, which carries
    ``model``, ``vendor_name`` and a ``defines`` map of feature flags.
    """
    url = f"{base_url(host)}/json/configs/model.define.js"
    for attempt in range(2):
        try:
            async with session.get(
                url, ssl=verify_ssl, timeout=timeout, allow_redirects=False
            ) as resp:
                if resp.status != 200:
                    raise CannotConnect(f"model probe HTTP {resp.status}")
                data = await resp.json(content_type=None)
        except (aiohttp.ClientError, TimeoutError, ValueError):
            if attempt == 0:
                _LOGGER.debug("Handset model probe failed; retrying once")
                continue
            raise CannotConnect("model probe failed") from None
        if not isinstance(data, dict) or "model" not in data:
            raise CannotConnect("unexpected model definition")
        return data
    raise AssertionError("unreachable")


class GrandstreamClient:
    """One authenticated session with one handset."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        host: str,
        username: str,
        password: str,
        timeout: aiohttp.ClientTimeout = DEFAULT_TIMEOUT,
        *,
        verify_ssl: bool | aiohttp.Fingerprint = True,
        takeover_window: float | None = None,
        expected_mac: str | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._session = session
        self._verify_ssl = verify_ssl
        self._expected_mac = expected_mac
        self._host = host
        self._base = base_url(host)
        self._username = username
        self._password = password
        self._timeout = timeout
        self._sid: str | None = None
        self._login_info: LoginInfo | None = None
        self._login_lock = asyncio.Lock()
        # Seconds; None means always log straight back in.
        self._takeover_window = takeover_window
        # Looked up at call time, so a patched time.monotonic (tests) applies.
        self._clock = clock or (lambda: time.monotonic())
        self._last_ok: float | None = None
        self._logged_in_at: float | None = None

    @property
    def host(self) -> str:
        return self._host

    @property
    def login_info(self) -> LoginInfo | None:
        """Set after the first successful login."""
        return self._login_info

    # ---- session ---------------------------------------------------------- #

    async def async_login(self) -> LoginInfo:
        """Log in and start a new session.

        Raises ``InvalidAuth`` or ``AccountLocked`` without retrying: each failed
        attempt counts toward the handset's lockout.
        """
        async with self._login_lock:
            try:
                return await self._login()
            except _SessionExpired:
                raise InvalidAuth("login rejected") from None

    async def _login(self) -> LoginInfo:
        self._sid = None
        challenge = await self._request(
            "POST", "/cgi-bin/access", form={"access": _sha256(self._username)}
        )
        if not isinstance(challenge, dict):
            raise CannotConnect("unexpected login challenge")
        nonce = challenge.get("body")
        if challenge.get("response") != "success" or not isinstance(nonce, str):
            raise CannotConnect("unexpected login challenge")

        result = await self._request(
            "POST",
            "/cgi-bin/dologin",
            form={
                "username": self._username,
                "password": _sha256(self._password + nonce),
            },
            retry=False,
        )
        body = result.get("body") if isinstance(result, dict) else None
        if (
            not isinstance(result, dict)
            or result.get("response") != "success"
            or not isinstance(body, dict)
        ):
            raise _login_error(result)

        sid = str(body.get("sid") or "")
        if not sid:
            raise CannotConnect("login succeeded without a session id")
        self._sid = sid
        self._logged_in_at = self._clock()
        self._login_info = LoginInfo(
            mac=str(body.get("mac") or "").upper(),
            firmware=str(body.get("ver") or ""),
            role=_role_from(str(body.get("role") or ""), sid),
            default_password=str(body.get("defaultAuth", False)).lower()
            in {"true", "1"},
        )
        if (
            self._expected_mac
            and normalize_mac(self._login_info.mac) != self._expected_mac
        ):
            self._sid = None
            raise InvalidAuth("handset identity changed")
        return self._login_info

    async def async_logout(self) -> None:
        """End the session. Best effort: a dead session expires on its own."""
        if self._sid is None:
            return
        try:
            await self._request("POST", "/cgi-bin/dologout", form={}, retry=False)
        except (GrandstreamError, _SessionExpired):
            _LOGGER.debug("Handset logout failed")
        finally:
            self._sid = None

    # ---- settings --------------------------------------------------------- #

    async def async_get_values(self, keys: Iterable[str]) -> dict[str, str]:
        """Read settings and runtime values. Keys the handset doesn't know are left out.

        The handset answers every key it's asked for: one it doesn't know comes
        back with an empty value and an empty alias. A real setting that happens
        to be empty (an unset event URL, say) still has its alias, and a runtime
        value (``:dnd``) has no alias but isn't empty, so both survive.
        """
        keys = list(keys)
        asked = keys if _SESSION_PROBE_KEY in keys else [*keys, _SESSION_PROBE_KEY]
        payload = await self._authed(
            "GET",
            "/cgi-bin/config_get",
            params={"pvalues": ",".join(asked)},
            expired=_is_blank_session,
        )
        configs = payload.get("configs") if isinstance(payload, dict) else None
        if not isinstance(configs, list):
            raise CannotConnect("unexpected config_get answer")
        return {
            str(item["pvalue"]): str(item.get("value", ""))
            for item in configs
            if isinstance(item, dict)
            and "pvalue" in item
            and str(item["pvalue"]) in keys
            and (item.get("value") or item.get("alias"))
        }

    async def async_set_values(self, values: Mapping[str, str]) -> None:
        """Write settings, then read them back.

        Raises ``WriteRejected`` when the handset answered "success" but left
        any value unchanged.
        """
        values = {str(k): str(v) for k, v in values.items()}
        payload = await self._authed(
            "PUT",
            "/cgi-bin/config_update",
            json_body={"alias": {}, "pvalue": values},
        )
        if not isinstance(payload, dict) or payload.get("response") != "success":
            raise CannotConnect("config_update failed")
        current = await self.async_get_values(values)
        rejected = [k for k, v in values.items() if current.get(k) != v]
        if rejected:
            raise WriteRejected(rejected)

    async def async_bootstrap_restricted_user(
        self, *, model: str, password: str, replace_enabled: bool
    ) -> None:
        """One-time ADMIN operation, separate from routine settings controls.

        The two P-values are verified in the vendor templates. We never read
        either password back, never retry this request, and depend on an
        independently authenticated restricted-user read to verify success.
        This method deliberately cannot change the admin password or any
        other setting, and only works with an authenticated exact supported
        firmware on verified or explicitly pinned TLS.
        """
        from .phone_provisioning import (
            DIRECT_BOOTSTRAP,
            USER_ACCESS,
            USER_PASSWORD,
            valid_new_password,
        )

        info = self.login_info
        if (
            not info
            or self._username != ROLE_ADMIN
            or info.role != ROLE_ADMIN
            or info.default_password
            or not self._expected_mac
            or normalize_mac(info.mac) != self._expected_mac
            or self._verify_ssl is False
            or info.firmware not in DIRECT_BOOTSTRAP.get(model, ())
            or not valid_new_password(model, password)
        ):
            raise CannotConnect("Restricted account bootstrap is unavailable")
        # Read only the non-secret access flag. Never request P196 or P2.
        access = (await self.async_get_values([USER_ACCESS])).get(USER_ACCESS)
        if access not in {"0", "1"}:
            raise CannotConnect("Cannot verify existing user web access")
        if access == "1" and not replace_enabled:
            raise PermissionDenied("User access is already enabled")
        # A transport failure is ambiguous. Caller must enter verification,
        # not retry the write or try any other credential automatically.
        try:
            reply = await self._request(
                "PUT",
                "/cgi-bin/config_update",
                json_body={
                    "alias": {},
                    "pvalue": {USER_ACCESS: "1", USER_PASSWORD: password},
                },
                retry=False,
            )
        except (GrandstreamError, _SessionExpired):
            raise BootstrapUncertain("User account change not confirmed") from None
        if not isinstance(reply, dict) or reply.get("response") != "success":
            raise BootstrapUncertain("User account change not confirmed")

    # ---- status ----------------------------------------------------------- #

    async def async_get_line_status(self) -> list[dict[str, Any]]:
        """Per-line call state: ``idle``, ``ringing``, ``connected``, ``onhold``."""
        payload = await self._authed(
            "POST", "/cgi-bin/api-get_line_status", form={"line": "-1"}, form_sid=True
        )
        return _success_body(payload, list)

    async def async_get_phone_status(self) -> str:
        """Overall state: ``available``, ``ringing`` or ``busy``."""
        payload = await self._authed(
            "POST", "/cgi-bin/api-get_phone_status", form={}, form_sid=True
        )
        return _success_body(payload, str)

    async def async_get_battery_status(self) -> dict[str, Any]:
        """Battery level, charge status and health. Admin role only."""
        payload = await self._authed("GET", "/cgi-bin/api-get_battery_status")
        if not isinstance(payload, dict) or payload.get("response") != "success":
            raise CannotConnect("unexpected battery answer")
        battery = payload.get("battery")
        if not isinstance(battery, dict):
            raise CannotConnect("unexpected battery answer")
        return battery

    async def async_get_wifi_status(self) -> dict[str, Any]:
        """Wi-Fi connection: signal (0-4), SSID, BSSID, channel."""
        payload = await self._authed("GET", "/cgi-bin/api-wifi_status_get")
        if not isinstance(payload, dict) or payload.get("response") != "success":
            raise CannotConnect("unexpected Wi-Fi answer")
        status = payload.get("status")
        if not isinstance(status, dict):
            raise CannotConnect("unexpected Wi-Fi answer")
        return status

    async def async_get_accounts(self) -> list[dict[str, Any]]:
        """SIP accounts with their registration state."""
        payload = await self._authed("GET", "/cgi-bin/api-get_accounts")
        return _success_body(payload, list)

    # ---- transport -------------------------------------------------------- #

    async def _authed(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        form: dict[str, str] | None = None,
        json_body: Any = None,
        form_sid: bool = False,
        expired: Callable[[Any], bool] | None = None,
    ) -> Any:
        """A request that needs a session. Logs in, or in again, as needed.

        ``expired`` spots a dead session in an answer that otherwise looks fine.
        """
        sid: str | None = None
        for attempt in range(2):
            if self._sid is None or attempt == 1:
                # On the retry, `sid` is the session the handset just refused.
                await self._relogin(stale=sid)
            sid = self._sid
            assert sid is not None
            if form_sid:
                form = {**(form or {}), "sid": sid}
            try:
                payload = await self._request(
                    method,
                    path,
                    params=params,
                    form=form,
                    json_body=json_body,
                    retry=method != "PUT",
                )
                if expired is not None and expired(payload):
                    raise _SessionExpired
            except _SessionExpired:
                if method == "PUT":
                    raise CannotConnect(
                        "write session expired; refresh before retry"
                    ) from None
                if attempt == 1:
                    raise PermissionDenied(
                        f"{path} refused after a fresh login"
                    ) from None
                if self._taken_over():
                    raise SessionTakenOver(
                        f"handset session ended "
                        f"{self._clock() - self._last_ok:.0f} s after it was last used"  # type: ignore[operator]
                    ) from None
                _LOGGER.debug("Handset session expired; logging in again")
            else:
                self._last_ok = self._clock()
                return payload
        raise AssertionError("unreachable")

    def _taken_over(self) -> bool:
        return (
            self._takeover_window is not None
            and self._last_ok is not None
            and self._clock() - self._last_ok < self._takeover_window
            and not self._reached_lifetime()
        )

    def _reached_lifetime(self) -> bool:
        """Whether the session turned 10 minutes old between its last good request and now.

        Only that moment counts: on a handset without the fixed lifetime, an
        older session that dies was still taken over.
        """
        if self._logged_in_at is None or self._last_ok is None:
            return False
        return (
            self._last_ok - self._logged_in_at
            <= _SESSION_LIFETIME + _SESSION_LIFETIME_SLACK
            and self._clock() - self._logged_in_at
            >= _SESSION_LIFETIME - _SESSION_LIFETIME_SLACK
        )

    async def _relogin(self, stale: str | None) -> None:
        """Log in again, unless another task already replaced the stale session.

        Compared with the session the failed request used, not the current one:
        by the time a slow request's 401 arrives, another task may have logged
        in already, and logging in again would end that new session.
        """
        async with self._login_lock:
            if self._sid is not None and self._sid != stale:
                return
            try:
                await self._login()
            except _SessionExpired:
                raise InvalidAuth("login rejected") from None

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        form: dict[str, str] | None = None,
        json_body: Any = None,
        retry: bool = True,
    ) -> Any:
        headers = {
            "X-Requested-With": "XMLHttpRequest",
            "Referer": f"{self._base}/",
        }
        if self._sid:
            headers["Cookie"] = f"sid={self._sid}"
        kwargs: dict[str, Any] = {
            "headers": headers,
            "ssl": self._verify_ssl,
            "timeout": self._timeout,
            "allow_redirects": False,
        }
        if params is not None:
            kwargs["params"] = params
        if json_body is not None:
            kwargs["json"] = json_body
        elif form:
            kwargs["data"] = form
        elif form is not None:
            # An empty body still needs Content-Length: the handset answers 411
            # to a POST without one.
            kwargs["data"] = b""
            headers["Content-Type"] = "application/x-www-form-urlencoded"

        url = f"{self._base}{path}"
        for attempt in range(2 if retry else 1):
            try:
                async with self._session.request(method, url, **kwargs) as resp:
                    if resp.status == 401:
                        raise _SessionExpired
                    if resp.status != 200:
                        raise CannotConnect(f"{method} {path}: HTTP {resp.status}")
                    payload = await resp.json(content_type=None)
            except (aiohttp.ClientError, TimeoutError, ValueError):
                if retry and attempt == 0:
                    _LOGGER.debug("%s %s failed; retrying once", method, path)
                    continue
                raise CannotConnect(f"{method} {path}: connection failed") from None
            if _is_session_expired(payload):
                raise _SessionExpired
            return payload
        raise AssertionError("unreachable")


def _is_session_expired(payload: Any) -> bool:
    if not isinstance(payload, dict) or payload.get("response") != "error":
        return False
    body = payload.get("body")
    return isinstance(body, dict) and body.get("status") == "session-expired"


def _is_blank_session(payload: Any) -> bool:
    """A config_get answer from a dead session, as some firmware gives it: aliases, no values.

    Only the probe key decides. A handset without that setting answers it with
    an empty alias too, and is never mistaken for a dead session.
    """
    configs = payload.get("configs") if isinstance(payload, dict) else None
    if not isinstance(configs, list):
        return False
    return any(
        isinstance(item, dict)
        and str(item.get("pvalue")) == _SESSION_PROBE_KEY
        and item.get("alias")
        and not item.get("value")
        for item in configs
    )


def _success_body(payload: Any, kind: type) -> Any:
    if not isinstance(payload, dict) or payload.get("response") != "success":
        raise CannotConnect("unexpected answer")
    body = payload.get("body")
    if not isinstance(body, kind):
        raise CannotConnect("unexpected answer")
    return body


def _login_error(result: Any) -> GrandstreamError:
    body = result.get("body") if isinstance(result, dict) else None
    if body == "locked":
        minutes = result.get("lockTime")
        return AccountLocked(int(minutes) if str(minutes).isdigit() else None)
    if isinstance(body, str):
        match = _WRONG_PASSWORD.match(body)
        if match:
            left = match.group(1)
            return InvalidAuth("wrong password", int(left) if left else None)
        if body == "user is not allow":
            return InvalidAuth("web access is disabled for this user")
    return CannotConnect("login failed")
