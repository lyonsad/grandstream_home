"""Handset enrollment and reconfiguration; no provision or webhook writes."""

from __future__ import annotations

import aiohttp
import voluptuous as vol
from homeassistant import config_entries
from homeassistant.const import CONF_HOST, CONF_NAME
from homeassistant.helpers.aiohttp_client import async_create_clientsession
from homeassistant.helpers.selector import (
    BooleanSelector,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .const import (
    CONF_DEVICE_TYPE,
    CONF_DEVICE_MODEL,
    CONF_PRODUCT_MODEL,
    CONF_USERNAME,
    CONF_PASSWORD,
    CONF_VERIFY_SSL,
    CONF_USE_HTTPS,
    CONF_PHONE_MAC,
    CONF_PHONE_PBX_ID,
    CONF_PHONE_CONTROL,
    CONF_PHONE_FINGERPRINT,
    DEVICE_TYPE_PHONE,
)
from .phone import CONF_MANAGED_ACCOUNTS, find_pbx, safe_accounts
from .phone_api import (
    AccountLocked,
    BootstrapUncertain,
    PermissionDenied,
    GrandstreamClient,
    GrandstreamError,
    InvalidAuth,
    async_get_model_info,
    normalize_mac,
)
from .phone_provisioning import (
    DIRECT_BOOTSTRAP,
    GUIDED_MODELS,
    new_user_password,
    normalized_fingerprint,
    tls_policy,
    valid_new_password,
)
from .phone_gxv import GXVClient, GXV_MODELS
from .phone_inventory import PHONE_MODEL, VERIFIED_MODELS, phone_ip, phone_unique_id
from .utils import decrypt_password, encrypt_password


async def discover_phone(flow, discovery):
    """Present discovery, but don't contact the handset until enrolled."""
    mac = normalize_mac(str(discovery.get("mac", "")))
    host = phone_ip(discovery.get("ip"))
    model = str(discovery.get("model", "")).upper()
    if not mac or not host or not PHONE_MODEL.fullmatch(model):
        return flow.async_abort(reason="not_grandstream_device")
    await flow.async_set_unique_id(phone_unique_id(mac))
    flow._abort_if_unique_id_configured()
    flow._host, flow._name = host, model
    flow._phone_expected_mac, flow._phone_expected_model = mac, model
    flow.context["title_placeholders"] = {"name": f"{model} ({host})"}
    return await phone_enrollment(flow, None)


MODE = "phone_enrollment_mode"
CONFIRM = "confirm_user_provisioning"
REPLACE = "replace_existing_user"
ADMIN_PASSWORD = "temporary_admin_password"
NEW_PASSWORD = "new_user_password"


async def phone_enrollment(flow, user_input):
    """Offer provisioning choices only for an identified discovered handset."""
    model = flow._phone_expected_model
    options = {"existing": "Use an existing web login"}
    if model in GUIDED_MODELS:
        options["zero_config"] = "Provision restricted user in UCM (guided)"
    if model in DIRECT_BOOTSTRAP:
        options["bootstrap"] = "Temporary admin bootstrap (experimental)"
    if user_input is not None:
        choice = user_input.get(MODE)
        if choice == "existing":
            return await phone_auth(flow, None)
        if choice in options and choice == "zero_config":
            flow._phone_new_password = new_user_password(model)
            return await phone_zero_config(flow, None)
        if choice in options and choice == "bootstrap":
            flow._phone_new_password = new_user_password(model)
            return await phone_admin_bootstrap(flow, None)
    return flow.async_show_form(
        step_id="phone_enrollment",
        data_schema=vol.Schema(
            {vol.Required(MODE, default="existing"): vol.In(options)}
        ),
    )


def _password_field():
    return TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))


def _verify_input(flow, password, verify=True, fingerprint=""):
    """Use only the fixed restricted user after provisioning."""
    return {
        CONF_HOST: flow._host,
        CONF_USERNAME: "user",
        CONF_PASSWORD: password,
        CONF_VERIFY_SSL: verify,
        CONF_PHONE_FINGERPRINT: fingerprint,
        CONF_PHONE_CONTROL: False,
    }


async def phone_zero_config(flow, user_input):
    """Guide a single-device persistent UCM provision; HA does not write UCM.

    User chooses/reviews the password and uses the UCM's existing authorized
    management interface. This avoids copying the stored administrator secret
    or scraping undocumented administrative endpoints.
    """
    if not flow._phone_expected_mac or flow._phone_expected_model not in GUIDED_MODELS:
        return flow.async_abort(reason="not_grandstream_device")
    errors = {}
    defaults = user_input or {}
    password = defaults.get(NEW_PASSWORD, flow._phone_new_password)
    if user_input is not None:
        if not valid_new_password(flow._phone_expected_model, password):
            errors[NEW_PASSWORD] = "phone_password_policy"
        elif not user_input.get(CONFIRM):
            errors[CONFIRM] = "phone_confirm_provisioning"
        else:
            flow._phone_restricted_required = True
            result = await phone_auth(
                flow,
                _verify_input(
                    flow,
                    password,
                    user_input.get(CONF_VERIFY_SSL, True),
                    user_input.get(CONF_PHONE_FINGERPRINT, ""),
                ),
            )
            if result.get("step_id") != "phone_auth":
                flow._phone_new_password = ""
                return result
            errors["base"] = next(
                iter(result.get("errors", {}).values()), "phone_connection"
            )
    return flow.async_show_form(
        step_id="phone_zero_config",
        errors=errors,
        description_placeholders={
            "model": flow._phone_expected_model,
            "host": flow._host,
        },
        data_schema=vol.Schema(
            {
                vol.Required(NEW_PASSWORD, default=password): _password_field(),
                vol.Required(
                    CONF_VERIFY_SSL, default=defaults.get(CONF_VERIFY_SSL, True)
                ): BooleanSelector(),
                vol.Optional(
                    CONF_PHONE_FINGERPRINT,
                    default=defaults.get(CONF_PHONE_FINGERPRINT, ""),
                ): str,
                vol.Required(CONFIRM, default=False): BooleanSelector(),
            }
        ),
    )


async def phone_admin_bootstrap(flow, user_input):
    """Apply just two allowlisted security settings, once, via the handset.

    Temporary admin credentials are never stored in a config entry, returned in
    a form, or logged. Exact firmware and identity and verified/pinned TLS
    are required. Existing enabled user credentials are not overwritten without
    the separate replacement checkbox. A failed/ambiguous write goes directly
    to read-only verification and never retries the credential mutation.
    """
    model = flow._phone_expected_model
    if not flow._phone_expected_mac or model not in DIRECT_BOOTSTRAP:
        return flow.async_abort(reason="not_grandstream_device")
    if getattr(flow, "_phone_bootstrap_sent", False):
        return await phone_bootstrap_verify(flow, None)
    errors = {}
    defaults = user_input or {}
    password = defaults.get(NEW_PASSWORD, flow._phone_new_password)
    if user_input is not None:
        admin = user_input.get(ADMIN_PASSWORD, "")
        fingerprint = defaults.get(CONF_PHONE_FINGERPRINT, "")
        try:
            transport = tls_policy(True, fingerprint)
            normalized_fingerprint(fingerprint)
        except ValueError:
            errors[CONF_PHONE_FINGERPRINT] = "phone_invalid_fingerprint"
        if not valid_new_password(model, password):
            errors[NEW_PASSWORD] = "phone_password_policy"
        if not admin or admin == password:
            errors[ADMIN_PASSWORD] = "phone_invalid_auth"
        if not user_input.get(CONFIRM):
            errors[CONFIRM] = "phone_confirm_provisioning"
        if not errors:
            session = async_create_clientsession(
                flow.hass, cookie_jar=aiohttp.DummyCookieJar(), auto_cleanup=False
            )
            client = GrandstreamClient(
                session,
                flow._host,
                "admin",
                admin,
                verify_ssl=transport,
                expected_mac=flow._phone_expected_mac,
                takeover_window=120,
            )
            try:
                model_info = await async_get_model_info(
                    session, flow._host, verify_ssl=transport
                )
                if (
                    str(model_info.get("model", "")).upper() != model
                    or str(model_info.get("vendor_name", "")).lower() != "grandstream"
                ):
                    errors["base"] = "phone_wrong_device"
                else:
                    info = await client.async_login()
                    if (
                        info.firmware not in DIRECT_BOOTSTRAP[model]
                        or info.role != "admin"
                        or info.default_password
                    ):
                        errors["base"] = "phone_bootstrap_unsupported"
                    else:
                        # Save exclusively in the in-progress config flow for
                        # recovery after a potentially ambiguous write.
                        flow._phone_new_password = password
                        flow._phone_bootstrap_fingerprint = normalized_fingerprint(
                            fingerprint
                        )
                        try:
                            await client.async_bootstrap_restricted_user(
                                model=model,
                                password=password,
                                replace_enabled=bool(user_input.get(REPLACE)),
                            )
                        except PermissionDenied:
                            errors["base"] = "phone_user_exists"
                        except BootstrapUncertain:
                            flow._phone_bootstrap_sent = True
                            flow._phone_bootstrap_uncertain = True
                        else:
                            flow._phone_bootstrap_sent = True
                            flow._phone_bootstrap_uncertain = False
            except AccountLocked:
                errors["base"] = "phone_locked"
            except InvalidAuth:
                errors["base"] = "phone_invalid_auth"
            except GrandstreamError:
                errors["base"] = "phone_connection"
            finally:
                try:
                    await client.async_logout()
                finally:
                    await session.close()
            # Admin is out of scope after logout; only the confirmed limited
            # role is stored by the next stage. No fallback to admin.
            admin = ""
            if getattr(flow, "_phone_bootstrap_sent", False):
                return await phone_bootstrap_verify(flow, None)
    return flow.async_show_form(
        step_id="phone_admin_bootstrap",
        errors=errors,
        description_placeholders={"model": model, "host": flow._host},
        data_schema=vol.Schema(
            {
                vol.Required(ADMIN_PASSWORD): _password_field(),
                vol.Required(NEW_PASSWORD, default=password): _password_field(),
                vol.Optional(
                    CONF_PHONE_FINGERPRINT,
                    default=defaults.get(CONF_PHONE_FINGERPRINT, ""),
                ): str,
                vol.Required(REPLACE, default=False): BooleanSelector(),
                vol.Required(CONFIRM, default=False): BooleanSelector(),
            }
        ),
    )


async def phone_bootstrap_verify(flow, user_input):
    """Only try the new user once per explicit submission, never retry a write."""
    if not getattr(flow, "_phone_bootstrap_sent", False):
        return flow.async_abort(reason="not_grandstream_device")
    errors = {}
    password = (user_input or {}).get(NEW_PASSWORD, flow._phone_new_password)
    if user_input is not None:
        if not user_input.get(CONFIRM):
            errors[CONFIRM] = "phone_confirm_provisioning"
        else:
            result = await phone_auth(
                flow,
                _verify_input(flow, password, True, flow._phone_bootstrap_fingerprint),
            )
            if result.get("step_id") != "phone_auth":
                flow._phone_new_password = ""
                return result
            errors["base"] = result.get("errors", {}).get("base", "phone_connection")
    return flow.async_show_form(
        step_id="phone_bootstrap_verify",
        errors=errors,
        description_placeholders={
            "result": "Unconfirmed" if flow._phone_bootstrap_uncertain else "Accepted"
        },
        data_schema=vol.Schema(
            {
                vol.Required(NEW_PASSWORD, default=password): _password_field(),
                vol.Required(CONFIRM, default=False): BooleanSelector(),
            }
        ),
    )


async def phone_auth(flow, user_input):
    existing = None
    if flow.source == config_entries.SOURCE_REAUTH:
        existing = flow._get_reauth_entry()
    elif flow.source == config_entries.SOURCE_RECONFIGURE:
        existing = flow._get_reconfigure_entry()
    current = existing.data if existing else {}
    errors = {}
    reauth = flow.source == config_entries.SOURCE_REAUTH
    expected_model = current.get(CONF_PRODUCT_MODEL) or flow._phone_expected_model
    expected_mac = current.get(CONF_PHONE_MAC) or flow._phone_expected_mac
    gxv = expected_model in GXV_MODELS
    if user_input is not None:
        host = phone_ip(current.get(CONF_HOST) if reauth else user_input.get(CONF_HOST))
        username = user_input.get(CONF_USERNAME, "").strip()
        password = user_input.get(CONF_PASSWORD, "")
        verify = (
            current.get(CONF_VERIFY_SSL, True)
            if reauth
            else user_input.get(CONF_VERIFY_SSL, True)
        )
        fingerprint = (
            current.get(CONF_PHONE_FINGERPRINT, "")
            if reauth
            else user_input.get(CONF_PHONE_FINGERPRINT, "")
        )
        try:
            fingerprint = normalized_fingerprint(fingerprint)
            transport = tls_policy(verify, fingerprint)
        except ValueError:
            errors[CONF_PHONE_FINGERPRINT] = "phone_invalid_fingerprint"
        control = (
            current.get(CONF_PHONE_CONTROL, False)
            if reauth
            else user_input.get(CONF_PHONE_CONTROL, False)
        )
        if (
            not password
            and existing
            and not reauth
            and host == current.get(CONF_HOST)
            and username == current.get(CONF_USERNAME)
            and verify == current.get(CONF_VERIFY_SSL, True)
            and fingerprint == current.get(CONF_PHONE_FINGERPRINT, "")
        ):
            password = decrypt_password(
                current[CONF_PASSWORD], existing.unique_id or existing.entry_id
            )
        if not host or (flow._phone_expected_mac and host != flow._host):
            errors[CONF_HOST] = "invalid_host"
        elif (
            not password
            or not username
            or (not gxv and username not in {"user", "admin"})
        ):
            errors["base"] = "phone_invalid_auth"
        elif not errors:
            session = async_create_clientsession(
                flow.hass,
                cookie_jar=aiohttp.CookieJar(unsafe=True)
                if gxv
                else aiohttp.DummyCookieJar(),
                auto_cleanup=False,
            )
            client = (
                GXVClient(
                    session,
                    host,
                    username,
                    password,
                    verify_ssl=transport,
                    expected_mac=expected_mac,
                )
                if gxv
                else GrandstreamClient(
                    session, host, username, password, verify_ssl=transport
                )
            )
            try:
                if gxv:
                    # The authenticated vendor/version checks and realm MAC
                    # validate the discovered GXV before use.
                    model, vendor = expected_model, "grandstream"
                else:
                    model_info = await async_get_model_info(
                        session, host, verify_ssl=transport
                    )
                    model = str(model_info.get("model", "")).upper()
                    vendor = str(model_info.get("vendor_name", "")).lower()
                if (
                    not PHONE_MODEL.fullmatch(model)
                    or vendor != "grandstream"
                    or (expected_model and model != expected_model)
                ):
                    errors["base"] = "phone_unsupported"
                elif control and model not in VERIFIED_MODELS:
                    errors["base"] = "phone_unverified_control"
                else:
                    info = await client.async_login()
                    mac = normalize_mac(info.mac)
                    expected_mac = (
                        current.get(CONF_PHONE_MAC) or flow._phone_expected_mac
                    )
                    if not mac or (expected_mac and mac != expected_mac):
                        errors["base"] = "phone_wrong_device"
                    elif info.default_password:
                        errors["base"] = "phone_default_password"
                    elif (
                        getattr(flow, "_phone_bootstrap_sent", False)
                        or getattr(flow, "_phone_restricted_required", False)
                    ) and (username != "user" or (not gxv and info.role != "user")):
                        errors["base"] = "phone_restricted_role"
                    else:
                        accounts = safe_accounts(await client.async_get_accounts())
                        if gxv:
                            await client.async_get_uptime()
                        else:
                            await client.async_get_values(["334"])
                        pbx_id, slots = find_pbx(flow.hass, mac, host, accounts)
                        pbx = (
                            flow.hass.config_entries.async_get_entry(pbx_id)
                            if pbx_id
                            else None
                        )
                        unique_id = phone_unique_id(mac)
                        data = {
                            CONF_DEVICE_TYPE: DEVICE_TYPE_PHONE,
                            CONF_DEVICE_MODEL: DEVICE_TYPE_PHONE,
                            CONF_PRODUCT_MODEL: model,
                            CONF_PHONE_MAC: mac,
                            CONF_HOST: host,
                            CONF_USERNAME: username,
                            CONF_PASSWORD: encrypt_password(password, unique_id),
                            CONF_VERIFY_SSL: verify,
                            CONF_PHONE_FINGERPRINT: fingerprint,
                            CONF_USE_HTTPS: True,
                            CONF_NAME: existing.title
                            if existing
                            else flow._name or model,
                            CONF_PHONE_CONTROL: bool(
                                control and model in VERIFIED_MODELS
                            ),
                            CONF_PHONE_PBX_ID: pbx_id,
                            CONF_MANAGED_ACCOUNTS: [
                                {
                                    **{k: a[k] for k in ("id", "sip_id", "sip_server")},
                                    "pbx_host": pbx.data[CONF_HOST],
                                }
                                for a in accounts
                                if pbx and a["id"] in slots
                            ],
                        }
                        if existing:
                            if existing.unique_id != unique_id:
                                errors["base"] = "phone_wrong_device"
                            else:
                                return flow.async_update_reload_and_abort(
                                    existing,
                                    data_updates=data,
                                    reason="reauth_successful"
                                    if reauth
                                    else "reconfigure_successful",
                                )
                        else:
                            await flow.async_set_unique_id(unique_id)
                            flow._abort_if_unique_id_configured()
                            return flow.async_create_entry(
                                title=data[CONF_NAME], data=data
                            )
            except AccountLocked:
                errors["base"] = "phone_locked"
            except InvalidAuth:
                errors["base"] = "phone_invalid_auth"
            except GrandstreamError:
                errors["base"] = "phone_connection"
            finally:
                try:
                    await client.async_logout()
                finally:
                    await session.close()
    defaults = user_input or current
    schema = {
        vol.Required(
            CONF_USERNAME,
            default=defaults.get(CONF_USERNAME, "gmiadmin" if gxv else "user"),
        ): str if gxv else vol.In(["user", "admin"]),
        vol.Optional(CONF_PASSWORD, default=""): TextSelector(
            TextSelectorConfig(type=TextSelectorType.PASSWORD)
        ),
    }
    if not reauth:
        schema = {
            vol.Required(
                CONF_HOST, default=defaults.get(CONF_HOST, flow._host or "")
            ): str,
            **schema,
            vol.Required(
                CONF_VERIFY_SSL, default=defaults.get(CONF_VERIFY_SSL, True)
            ): BooleanSelector(),
            vol.Optional(
                CONF_PHONE_FINGERPRINT, default=defaults.get(CONF_PHONE_FINGERPRINT, "")
            ): str,
        }
        if not expected_model or expected_model in VERIFIED_MODELS:
            schema[
                vol.Required(
                    CONF_PHONE_CONTROL, default=defaults.get(CONF_PHONE_CONTROL, False)
                )
            ] = BooleanSelector()
    return flow.async_show_form(
        step_id="phone_auth", errors=errors, data_schema=vol.Schema(schema)
    )
