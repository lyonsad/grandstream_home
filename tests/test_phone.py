"""Synthetic handset tests; no household data or network requests."""

import hashlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.exceptions import ConfigEntryAuthFailed, HomeAssistantError
from homeassistant.helpers import frame
from pytest_homeassistant.common import MockConfigEntry, async_test_home_assistant

from custom_components.grandstream_home.const import DOMAIN
from custom_components.grandstream_home.phone_api import (
    GrandstreamClient,
    LoginInfo,
    InvalidAuth,
    WriteRejected,
    CannotConnect,
)
from custom_components.grandstream_home.phone_gxv import (
    GXVClient,
    gxv_secret,
    uptime_seconds,
)
from custom_components.grandstream_home.phone_inventory import (
    normalize_inventory,
    account_ownership,
    phone_ip,
    phone_unique_id,
)
from custom_components.grandstream_home.phone import (
    PhoneCoordinator,
    safe_accounts,
    find_pbx,
    settings_for,
    CONF_MANAGED_ACCOUNTS,
)
from custom_components.grandstream_home.phone_entities import (
    phone_sensors,
    phone_binary_sensors,
    phone_controls,
)
from custom_components.grandstream_home.config_flow import GrandstreamConfigFlow
from custom_components.grandstream_home.ucm_api import UCMClient, UCMError
from custom_components.grandstream_home.utils import encrypt_password

MAC = "000B82123456"
PHONE = "192.0.2.9"
PBX = "192.0.2.6"
UID = phone_unique_id(MAC)
ROW = {
    "mac": "00:0B:82:12:34:56",
    "ip": PHONE,
    "model": "WP826",
    "firmware": "1.0.3.40",
}
ACCOUNTS = [
    {"id": 1, "sip_id": "1005", "sip_server": PBX, "reg": 1},
    {"id": 2, "sip_id": "21", "sip_server": "192.0.2.8", "reg": 0},
]


def test_inventory_is_projected_and_conflicts_rejected():
    assert normalize_inventory([{**ROW, "password": "secret"}]) == [{**ROW, "mac": MAC}]
    assert normalize_inventory([ROW, {**ROW, "ip": "192.0.2.10"}]) == []
    assert normalize_inventory([ROW, {**ROW, "mac": "000B82123457"}]) == []
    assert (
        normalize_inventory(
            [{**ROW, "model": "GDS3710"}, {**ROW, "ip": "https://evil.example"}]
        )
        == []
    )
    assert phone_ip("127.0.0.1") is None
    assert phone_ip("8.8.8.8") is None


@pytest.mark.asyncio
async def test_ip_inventory_paged_no_write():
    client = UCMClient(MagicMock(), PBX, 8089, "tester", "fake")
    client._query = AsyncMock(
        side_effect=[
            {"zero_config": [ROW], "total_page": 2},
            {
                "zero_config": [
                    {"mac": "000B82123457", "ip": "192.0.2.10", "model": "GXV3470"}
                ],
                "total_page": 2,
            },
        ]
    )
    rows = await client.zero_config_phones()
    assert [r["model"] for r in rows] == ["WP826", "GXV3470"]
    assert client._query.await_args_list[0].args == ("listZeroConfig",)
    assert client._query.await_args_list[0].kwargs == {}
    assert client._query.await_args_list[1].kwargs == {"page": "2"}
    client._query = AsyncMock(return_value={"unrelated": "x"})
    with pytest.raises(UCMError):
        await client.zero_config_phones()


def test_accounts_ownership_exact_server_and_extension():
    assert account_ownership(ACCOUNTS, PBX, {"1005", "21"}) == {1}
    assert account_ownership(
        [{"id": 1, "sip_id": "1005", "sip_server": PBX + ":5060"}], PBX, {"1005"}
    ) == {1}
    assert (
        account_ownership(
            [{"id": 1, "sip_id": "1005", "sip_server": PBX + "/other"}], PBX, {"1005"}
        )
        == set()
    )
    assert safe_accounts(
        [*ACCOUNTS, {"id": 3, "sip_id": "", "password": "private"}]
    ) == [
        {"id": 1, "sip_id": "1005", "sip_server": PBX, "reg": True},
        {"id": 2, "sip_id": "21", "sip_server": "192.0.2.8", "reg": False},
    ]


def session_responses(*data):
    session = MagicMock()
    calls = []

    def request(*args, **kw):
        calls.append((args, kw))
        response = MagicMock()
        row = data[len(calls) - 1]
        response.status = row[0] if isinstance(row, tuple) else 200
        response.json = AsyncMock(
            return_value=row[1] if isinstance(row, tuple) else row
        )
        response.read = AsyncMock(return_value=b"ok")
        ctx = MagicMock()
        ctx.__aenter__ = AsyncMock(return_value=response)
        ctx.__aexit__ = AsyncMock(return_value=False)
        return ctx

    session.request.side_effect = request
    session.get.side_effect = request
    return session, calls


def auth_response(mac=MAC):
    return (
        {"response": "success", "body": "nonce"},
        {
            "response": "success",
            "body": {
                "sid": "synthetic",
                "mac": mac,
                "ver": "1.0.3.40",
                "role": "user",
                "defaultAuth": False,
            },
        },
    )


@pytest.mark.asyncio
async def test_web_api_verified_transport_and_no_wrong_mac_retries():
    session, calls = session_responses(*auth_response("000B82123457"))
    client = GrandstreamClient(session, PHONE, "user", "dummy", expected_mac=MAC)
    with pytest.raises(InvalidAuth):
        await client.async_login()
    assert len(calls) == 2
    assert all(c[1]["ssl"] is True and c[1]["allow_redirects"] is False for c in calls)
    assert calls[1][1]["data"]["password"] == hashlib.sha256(b"dummynonce").hexdigest()


@pytest.mark.asyncio
async def test_write_readback_and_no_replay():
    session, calls = session_responses(
        *auth_response(),
        {"response": "success"},
        {"configs": [{"pvalue": "334", "value": "40", "alias": "brightness"}]},
    )
    client = GrandstreamClient(session, PHONE, "user", "dummy", expected_mac=MAC)
    await client.async_login()
    with pytest.raises(WriteRejected):
        await client.async_set_values({"334": "50"})
    assert len([c for c in calls if c[0][0] == "PUT"]) == 1
    session, calls = session_responses(*auth_response(), (401, {}))
    client = GrandstreamClient(session, PHONE, "user", "dummy", expected_mac=MAC)
    await client.async_login()
    with pytest.raises(CannotConnect):
        await client.async_set_values({"334": "50"})
    assert len(calls) == 3


@pytest.mark.asyncio
async def test_gxv_documented_api_no_provisioning():
    challenge = {"mac": "00:0B:82:12:34:56", "realm": "fixture", "rand": "00112233"}
    session, calls = session_responses(
        challenge,
        {},
        {
            "response": "success",
            "body": {"68": "1.0.5.47", "vendor_name": "Grandstream"},
        },
        {"result": "success", "body": ACCOUNTS},
        {"uptime": "0 day, 4 hours, 51 minutes, 6 seconds"},
    )
    client = GXVClient(
        session, PHONE, "gmiadmin", "dummy", verify_ssl=True, expected_mac=MAC
    )
    info = await client.async_login()
    assert info.firmware == "1.0.5.47"
    assert await client.async_get_uptime() == 17466
    expected = gxv_secret(
        "gmiadmin", "dummy", challenge["realm"], challenge["rand"], challenge["mac"]
    )
    assert calls[1][1]["params"] == {"Username": "gmiadmin", "Secret": expected}
    assert all(c[1]["allow_redirects"] is False for c in calls)
    assert uptime_seconds("1 day, 25 hours, 0 minutes, 0 seconds") is None
    with pytest.raises(ValueError):
        await client._get("api-sys_operation")
    session, calls = session_responses({**challenge, "mac": "00:0B:82:12:34:57"})
    client = GXVClient(
        session, PHONE, "gmiadmin", "dummy", verify_ssl=True, expected_mac=MAC
    )
    with pytest.raises(InvalidAuth):
        await client.async_login()
    assert len(calls) == 1


@pytest.fixture
async def local_hass(tmp_path):
    async with async_test_home_assistant(config_dir=str(tmp_path)) as hass:
        frame.async_setup(hass)
        yield hass


def mock_pbx(hass):
    e = MockConfigEntry(
        domain=DOMAIN,
        title="Test PBX",
        unique_id="ucm_test",
        data={"device_type": "UCM", "host": PBX},
    )
    e.add_to_hass(hass)
    e.runtime_data = {
        "ucm": SimpleNamespace(
            last_update_success=True,
            data={
                "accounts": {"1005": {}, "21": {}},
                "phone_inventory": normalize_inventory([ROW]),
            },
        )
    }
    return e


def phone_entry(hass, *, control=True, pbx=None, model="WP826"):
    data = {
        "device_type": "PHONE",
        "host": PHONE,
        "phone_mac": MAC,
        "product_model": model,
        "username": "user",
        "password": encrypt_password("dummy", UID),
        "phone_control": control,
    }
    if pbx:
        data["phone_pbx_id"] = pbx.entry_id
        data[CONF_MANAGED_ACCOUNTS] = [
            {"id": 1, "sip_id": "1005", "sip_server": PBX, "pbx_host": PBX}
        ]
    e = MockConfigEntry(
        domain=DOMAIN, title="Synthetic handset", unique_id=UID, data=data
    )
    e.add_to_hass(hass)
    return e


def fake_handset():
    api = AsyncMock()
    api.host = PHONE
    api.login_info = LoginInfo(MAC, "1.0.3.40", "user", False)
    api.async_login.return_value = api.login_info
    api.async_get_accounts.return_value = ACCOUNTS
    api.async_get_values.return_value = {"334": "40", "8352": "5", ":unread_vm_2": "2"}
    api.async_get_line_status.return_value = [{"state": "idle", "number": "private"}]
    api.async_get_phone_status.return_value = "available"
    api.async_get_wifi_status.return_value = {
        "signal": 3,
        "connected": True,
        "ssid": "private",
    }
    return api


@pytest.mark.asyncio
async def test_mixed_pbx_enrollment_preserves_non_pbx_entities(
    local_hass: HomeAssistant,
):
    pbx = mock_pbx(local_hass)
    assert find_pbx(local_hass, MAC, PHONE, safe_accounts(ACCOUNTS)) == (
        pbx.entry_id,
        {1},
    )
    entry = phone_entry(local_hass, pbx=pbx)
    session = AsyncMock()
    api = fake_handset()
    with (
        patch(
            "custom_components.grandstream_home.phone.GrandstreamClient",
            return_value=api,
        ),
        patch(
            "custom_components.grandstream_home.phone.async_get_model_info",
            return_value={"model": "WP826"},
        ),
    ):
        coordinator = PhoneCoordinator(local_hass, entry, session)
        await coordinator._async_setup()
        coordinator.data = await coordinator._async_update_data()
        assert coordinator.managed_slots == {1}
        names = [
            e.name
            for e in phone_sensors(coordinator) + phone_binary_sensors(coordinator)
        ]
        assert (
            "Account 1 unread voicemail" not in names
            and "Account 1 SIP registered" not in names
        )
        assert (
            "Account 2 unread voicemail" in names
            and "Account 2 SIP registered" in names
        )
        assert "Wi-Fi signal" in names and "Call state" in names
        assert "private" not in repr(coordinator.data)
        assert len(phone_controls(coordinator, "number")) == 2
        await coordinator.write("334", "50")
        api.async_set_values.assert_awaited_once_with({"334": "50"})
        with pytest.raises(HomeAssistantError):
            await coordinator.write("2", "bad")
        await coordinator.close()
        session.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_unknown_model_poll_only_and_auth_stop(local_hass):
    entry = phone_entry(local_hass, model="WP825")
    api = fake_handset()
    session = AsyncMock()
    with (
        patch(
            "custom_components.grandstream_home.phone.GrandstreamClient",
            return_value=api,
        ),
        patch(
            "custom_components.grandstream_home.phone.async_get_model_info",
            return_value={"model": "WP825"},
        ),
    ):
        coordinator = PhoneCoordinator(local_hass, entry, session)
        await coordinator._async_setup()
        coordinator.data = await coordinator._async_update_data()
        assert settings_for("WP825") == {} and not coordinator.control
        assert not phone_controls(coordinator, "number")
        api.async_get_accounts.side_effect = InvalidAuth("denied")
        with pytest.raises(ConfigEntryAuthFailed):
            await coordinator._async_update_data()
        n = api.async_get_accounts.await_count
        with pytest.raises(ConfigEntryAuthFailed):
            await coordinator._async_update_data()
        assert api.async_get_accounts.await_count == n
        await coordinator.close()


@pytest.mark.asyncio
async def test_discovery_flow_does_not_contact_phones(local_hass):
    flow = GrandstreamConfigFlow()
    flow.hass = local_hass
    flow.context = {"source": "integration_discovery"}
    with patch(
        "custom_components.grandstream_home.phone_config.async_create_clientsession"
    ) as session:
        result = await flow.async_step_integration_discovery({**ROW, "mac": MAC})
        assert (
            result["type"] == FlowResultType.FORM
            and result["step_id"] == "phone_enrollment"
        )
        assert flow.unique_id == UID
        session.assert_not_called()


@pytest.mark.asyncio
async def test_manual_phone_flow_enrolls_safe_credentials_and_control(local_hass):
    flow = GrandstreamConfigFlow()
    flow.hass = local_hass
    flow.context = {"source": "user"}
    result = await flow.async_step_user(
        {"host": PHONE, "device_type": "PHONE", "name": "Test handset"}
    )
    assert result["step_id"] == "phone_auth"
    from homeassistant.helpers.selector import BooleanSelector

    fields = {str(key): val for key, val in result["data_schema"].schema.items()}
    assert isinstance(fields["verify_ssl"], BooleanSelector)
    assert isinstance(fields["phone_control"], BooleanSelector)
    api = fake_handset()
    session = AsyncMock()
    with (
        patch(
            "custom_components.grandstream_home.phone_config.async_create_clientsession",
            return_value=session,
        ),
        patch(
            "custom_components.grandstream_home.phone_config.GrandstreamClient",
            return_value=api,
        ),
        patch(
            "custom_components.grandstream_home.phone_config.async_get_model_info",
            return_value={"model": "WP826", "vendor_name": "Grandstream"},
        ),
    ):
        result = await flow.async_step_phone_auth(
            {
                "host": PHONE,
                "username": "user",
                "password": "dummy",
                "verify_ssl": True,
                "phone_control": True,
            }
        )
        assert result["type"] == FlowResultType.CREATE_ENTRY
        assert result["data"]["phone_mac"] == MAC and result["data"]["phone_control"]
        assert result["data"]["password"] != "dummy"
        assert not api.async_set_values.called
        session.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_gxv_discovered_flow_enrolls_only_readonly(local_hass):
    from custom_components.grandstream_home.phone_gxv import GXV_MODELS

    flow = GrandstreamConfigFlow()
    flow.hass = local_hass
    flow.context = {"source": "integration_discovery"}
    assert "GXV3470" in GXV_MODELS
    result = await flow.async_step_integration_discovery({**ROW, "model": "GXV3470"})
    assert result["step_id"] == "phone_enrollment"
    result = await flow.async_step_phone_enrollment(
        {"phone_enrollment_mode": "existing"}
    )
    assert result["step_id"] == "phone_auth"
    from homeassistant.helpers.selector import BooleanSelector

    fields = {str(key): val for key, val in result["data_schema"].schema.items()}
    assert isinstance(fields["verify_ssl"], BooleanSelector)
    assert "phone_control" not in fields
    api = fake_handset()
    api.async_get_uptime.return_value = 234
    session = AsyncMock()
    with (
        patch(
            "custom_components.grandstream_home.phone_config.async_create_clientsession",
            return_value=session,
        ),
        patch(
            "custom_components.grandstream_home.phone_config.GXVClient",
            return_value=api,
        ),
    ):
        result = await flow.async_step_phone_auth(
            {
                "host": PHONE,
                "username": "gmiadmin",
                "password": "dummy",
                "verify_ssl": True,
                "phone_control": True,
            }
        )
        assert result["errors"]["base"] == "phone_unverified_control"
        api.async_login.assert_not_awaited()
        result = await flow.async_step_phone_auth(
            {
                "host": PHONE,
                "username": "gmiadmin",
                "password": "dummy",
                "verify_ssl": True,
                "phone_control": False,
            }
        )
        assert result["type"] == FlowResultType.CREATE_ENTRY
        assert (
            result["data"]["product_model"] == "GXV3470"
            and not result["data"]["phone_control"]
        )
        api.async_get_uptime.assert_awaited_once()
        assert not api.async_set_values.called


@pytest.mark.asyncio
async def test_full_handset_lifecycle_no_gds_path(local_hass):
    from homeassistant.config_entries import ConfigEntryState
    from custom_components.grandstream_home import async_setup_entry, async_unload_entry
    from custom_components.grandstream_home import (
        sensor,
        binary_sensor,
        number,
        select,
        switch,
    )

    entry = phone_entry(local_hass)
    entry.mock_state(local_hass, ConfigEntryState.SETUP_IN_PROGRESS)
    api = fake_handset()
    session = AsyncMock()
    with (
        patch(
            "custom_components.grandstream_home.phone.GrandstreamClient",
            return_value=api,
        ),
        patch(
            "custom_components.grandstream_home.phone.async_get_model_info",
            return_value={"model": "WP826"},
        ),
        patch(
            "custom_components.grandstream_home.phone.async_create_clientsession",
            return_value=session,
        ),
        patch.object(
            local_hass.config_entries,
            "async_forward_entry_setups",
            new_callable=AsyncMock,
        ) as forward,
        patch.object(
            local_hass.config_entries,
            "async_unload_platforms",
            new_callable=AsyncMock,
            return_value=True,
        ),
    ):
        assert await async_setup_entry(local_hass, entry)
        assert forward.await_count == 1
        entities = []
        for component in (sensor, binary_sensor, number, select, switch):
            await component.async_setup_entry(local_hass, entry, entities.extend)
        assert entities
        assert len({entity.unique_id for entity in entities}) == len(entities)
        assert all(
            entity.device_info.identifiers == {(DOMAIN, UID)} for entity in entities
        )
        assert await async_unload_entry(local_hass, entry)
        api.async_logout.assert_awaited_once()
        session.close.assert_awaited_once()


def test_provisioning_password_and_tls_policy():
    from custom_components.grandstream_home.phone_provisioning import (
        new_user_password,
        valid_new_password,
        normalized_fingerprint,
        tls_policy,
    )
    import aiohttp

    for model in ("WP826", "GXV3470"):
        values = {new_user_password(model) for _ in range(16)}
        assert len(values) == 16
        assert all(
            len(value) == 24 and valid_new_password(model, value) for value in values
        )
    assert not valid_new_password("WP826", "123")
    assert isinstance(tls_policy(False, "AB:" * 31 + "AB"), aiohttp.Fingerprint)
    with pytest.raises(ValueError):
        normalized_fingerprint("1234")


@pytest.mark.asyncio
async def test_direct_bootstrap_only_two_keys_and_no_retry():
    from custom_components.grandstream_home.phone_api import (
        BootstrapUncertain,
        PermissionDenied,
    )
    from custom_components.grandstream_home.phone_provisioning import new_user_password

    password = new_user_password("WP826")
    auth = (
        {"response": "success", "body": "nonce"},
        {
            "response": "success",
            "body": {
                "sid": "test",
                "mac": MAC,
                "ver": "1.0.3.40",
                "role": "admin",
                "defaultAuth": False,
            },
        },
    )
    disabled = {"configs": [{"pvalue": "8469", "value": "0", "alias": "enableUser"}]}
    enabled = {"configs": [{"pvalue": "8469", "value": "1", "alias": "enableUser"}]}
    session, calls = session_responses(*auth, disabled, {"response": "success"})
    client = GrandstreamClient(
        session, PHONE, "admin", "dummy", expected_mac=MAC, verify_ssl=True
    )
    await client.async_login()
    await client.async_bootstrap_restricted_user(
        model="WP826", password=password, replace_enabled=False
    )
    assert len(calls) == 4
    assert calls[-1][0][0] == "PUT"
    assert calls[-1][1]["json"] == {
        "alias": {},
        "pvalue": {"8469": "1", "196": password},
    }
    assert "196" not in calls[-2][1]["params"]["pvalues"] and "2" not in calls[-2][1][
        "params"
    ]["pvalues"].split(",")
    session, calls = session_responses(*auth, enabled)
    client = GrandstreamClient(
        session, PHONE, "admin", "dummy", expected_mac=MAC, verify_ssl=True
    )
    await client.async_login()
    with pytest.raises(PermissionDenied):
        await client.async_bootstrap_restricted_user(
            model="WP826", password=password, replace_enabled=False
        )
    assert len(calls) == 3 and all(c[0][0] != "PUT" for c in calls)
    session, calls = session_responses(*auth, disabled, (401, {}))
    client = GrandstreamClient(
        session, PHONE, "admin", "dummy", expected_mac=MAC, verify_ssl=True
    )
    await client.async_login()
    with pytest.raises(BootstrapUncertain):
        await client.async_bootstrap_restricted_user(
            model="WP826", password=password, replace_enabled=True
        )
    assert len(calls) == 4
    session, calls = session_responses(*auth)
    client = GrandstreamClient(
        session, PHONE, "admin", "dummy", expected_mac=MAC, verify_ssl=False
    )
    await client.async_login()
    with pytest.raises(CannotConnect):
        await client.async_bootstrap_restricted_user(
            model="WP826", password=password, replace_enabled=False
        )
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_zero_config_guided_flow_verifies_without_writes(local_hass):
    from custom_components.grandstream_home.phone_config import (
        MODE,
        CONFIRM,
        NEW_PASSWORD,
    )

    flow = GrandstreamConfigFlow()
    flow.hass = local_hass
    flow.context = {"source": "integration_discovery"}
    assert (await flow.async_step_integration_discovery(ROW))[
        "step_id"
    ] == "phone_enrollment"
    assert (await flow.async_step_phone_enrollment({MODE: "zero_config"}))[
        "step_id"
    ] == "phone_zero_config"
    password = flow._phone_new_password
    api = fake_handset()
    session = AsyncMock()
    with (
        patch(
            "custom_components.grandstream_home.phone_config.async_create_clientsession",
            return_value=session,
        ) as make_session,
        patch(
            "custom_components.grandstream_home.phone_config.GrandstreamClient",
            return_value=api,
        ) as client,
        patch(
            "custom_components.grandstream_home.phone_config.async_get_model_info",
            return_value={"model": "WP826", "vendor_name": "Grandstream"},
        ),
    ):
        result = await flow.async_step_phone_zero_config(
            {NEW_PASSWORD: password, CONFIRM: False}
        )
        assert result["errors"][CONFIRM] == "phone_confirm_provisioning"
        make_session.assert_not_called()
        result = await flow.async_step_phone_zero_config(
            {NEW_PASSWORD: password, CONFIRM: True, "verify_ssl": True}
        )
        assert result["type"] == FlowResultType.CREATE_ENTRY
        assert (
            result["data"]["username"] == "user"
            and result["data"]["password"] != password
        )
        assert client.call_args.args[2:4] == ("user", password)
        assert (
            not api.async_set_values.called
            and not api.async_bootstrap_restricted_user.called
        )


@pytest.mark.asyncio
async def test_admin_bootstrap_only_stores_verified_user_and_never_replays(local_hass):
    from custom_components.grandstream_home.phone_config import (
        MODE,
        CONFIRM,
        NEW_PASSWORD,
        REPLACE,
        ADMIN_PASSWORD,
    )
    from custom_components.grandstream_home.phone_api import BootstrapUncertain

    flow = GrandstreamConfigFlow()
    flow.hass = local_hass
    flow.context = {"source": "integration_discovery"}
    await flow.async_step_integration_discovery(ROW)
    result = await flow.async_step_phone_enrollment({MODE: "bootstrap"})
    assert result["step_id"] == "phone_admin_bootstrap"
    password = flow._phone_new_password
    admin = fake_handset()
    admin.async_login.return_value = LoginInfo(MAC, "1.0.3.40", "admin", False)
    admin.async_bootstrap_restricted_user.side_effect = BootstrapUncertain(
        "not confirmed"
    )
    user = fake_handset()
    session = AsyncMock()
    with (
        patch(
            "custom_components.grandstream_home.phone_config.async_create_clientsession",
            return_value=session,
        ),
        patch(
            "custom_components.grandstream_home.phone_config.GrandstreamClient",
            side_effect=[admin, user],
        ) as client,
        patch(
            "custom_components.grandstream_home.phone_config.async_get_model_info",
            return_value={"model": "WP826", "vendor_name": "Grandstream"},
        ),
    ):
        result = await flow.async_step_phone_admin_bootstrap(
            {
                ADMIN_PASSWORD: "sample-admin",
                NEW_PASSWORD: password,
                CONFIRM: True,
                REPLACE: True,
            }
        )
        assert result["step_id"] == "phone_bootstrap_verify"
        assert "sample-admin" not in repr(result)
        assert admin.async_bootstrap_restricted_user.await_count == 1
        admin.async_logout.assert_awaited_once()
        result = await flow.async_step_phone_admin_bootstrap(
            {
                ADMIN_PASSWORD: "sample-admin",
                NEW_PASSWORD: password,
                CONFIRM: True,
                REPLACE: True,
            }
        )
        assert result["step_id"] == "phone_bootstrap_verify"
        assert admin.async_bootstrap_restricted_user.await_count == 1
        result = await flow.async_step_phone_bootstrap_verify(
            {NEW_PASSWORD: password, CONFIRM: True}
        )
        assert result["type"] == FlowResultType.CREATE_ENTRY
        assert result["data"]["username"] == "user"
        assert "sample-admin" not in repr(result["data"])
        assert result["data"]["password"] != password
        assert client.call_args.args[2:4] == ("user", password)
        assert not user.async_bootstrap_restricted_user.called
