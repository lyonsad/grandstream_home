# Unified Grandstream Home handset beta

This is a separate follow-on to UCM support, not a replacement for the
tested PBX integration or a change to the upstream UCM pull request.

## Architecture

* UCM owns extension status, registration, voicemail, trunks, PBX health and
  optional call services. Existing UCM config entries and entity IDs remain.
* The UCM coordinator optionally reads `listZeroConfig` every five minutes.
  It exposes the inventory as a diagnostic count and local attributes, and
  suggests enrollment of recognizable physical handset models. This is not a
  registration/online test. No handset is contacted by discovery. The action
  was observed on UCM6301 firmware 1.0.35.20 with a **separate** read-only API
  account; other account permissions and models require validation.
* A physical handset is identified by its MAC, not extension or its DHCP
  address. A phone has its own config entry, credential and HTTP coordinator.
  If an exact MAC+IP inventory match and configured SIP server+extension match
  are available, UCM owns that account's telephony entities. A phone with
  multiple accounts, including a separate provider, retains distinct local
  account data where applicable. Phone and extension devices are deliberately
  not merged: several phones may share an extension, or one phone may have
  several SIP accounts.
* On restart, a confirmed enrollment mapping can be retained while the PBX
  is unavailable, provided the configured PBX and handset account identity
  still agree. Reconfigure after SIP account changes, DHCP changes, or PBX
  replacement. No automatic credential transmission to changed addresses.
* Physical settings are opt-in. Control requests are serialized, restricted
  to a whitelist of exposed settings, range checked and read back; a write
  is never retried after a transport/session failure. Authentication failure
  stops polling and requests reauthentication. No automatic Action URLs,
  ordinary auto-answer, provisioning, reboots or dial commands are added.
* Phone polling uses HTTPS from HA to each opted-in phone (TCP 443, standard
  vendor port). The new beta does not need phone-initiated callbacks or any
  incremental inbound firewall rule. Keep UCM, GDS/GSC and NAS settings intact.

## Install the beta and enroll

1. In HACS / Marketplace select Grandstream Home in the contributor's fork,
   enable pre-releases, choose v1.0.3-beta.6, then restart HA. Retain your normal
   backup and keep beta 4 available for rollback.
2. Verify the existing UCM health, extensions, trunks and SNMP readings.
   Inspect **Zero Config phones** under the UCM device's diagnostics. Discovery
   notifications appear under Settings → Devices & Services. If no inventory
   appears, check the existing HTTPS API account permissions and optional
   Discover handsets setting under Reconfigure; do not grant call control or
   admin indiscriminately. A denied action leaves UCM health functioning.
3. Open a discovered phone or manually add a device of type PHONE. Enable the
   handset's HTTPS web interface and choose an enrollment method (below). Enter
   its own non-default web account if it already exists.
   The WP8x6/GRP implementation defaults to the restricted `user` account.
   The GXV34xx vendor API uses its configured web API login (documented default
   username `gmiadmin`); enter the actual configured credential, not the UCM
   password. Verify TLS using trusted device certificates if available.
   An independently verified SHA-256 certificate fingerprint can be supplied
   instead of CA verification. Disabling verification is an explicit choice only
   on a trusted isolated LAN and is not accepted for temporary admin bootstrap.
   Manual enrollment without an existing inventory match uses the WP8x6-style
   API; GXV34xx requires discovery to establish the expected device MAC first.
4. Leave controls **off** initially. The supported handset models report
   available metrics according to capabilities and account permissions.
   Unsupported models are experimental; if the API is incompatible, leave
   them in Zero Config inventory without repeatedly trying credentials.
5. For supported WP826, GRP2602P or GRP2612P, enable controls on Reconfigure
   only after monitoring works. Some properties are unavailable depending on
   firmware and user permissions. Test a reversible setting such as brightness
   once and verify the actual phone. Zero Config may overwrite runtime settings
   at its next provisioning; there are no UCM configuration writes in beta 6.

## Restricted-account enrollment (beta 6)

For a discovered, recognized handset, choose one of three paths:

* **Existing web login**: use an existing handset-specific restricted account.
  No provisioning occurs. Verify the role and permissions on the phone.
* **Provision restricted user in UCM (guided)**: generates a unique masked
  password to copy to the UCM. Open Device Management → Zero Config, edit
  that individual handset, then Advanced Settings → Modify Custom Settings →
  Add New Field. Set the following P-values, save and explicitly update the
  handset. Wait for provisioning to complete before confirming in HA. This
  preserves the setting through future provisioning. Never change the global
  template or other handsets merely to enroll one phone.

  | Vendor P-value | Setting |
  | --- | --- |
  | P8469 | User web access enabled (1) |
  | P196 | Existing fixed end-user account password (new unique value) |

  This updates the existing fixed `user` account, not a newly named account.
  Do not overwrite an existing user password without checking who uses it.
  The admin password (P2) and SIP account credentials are not changed.
  The HA flow only attempts the restricted login after you confirm that you
  applied the change. For GXV34xx the vendor web API's ability to accept a
  restricted user login still needs hardware validation; no fallback to admin
  is performed. Use the existing web API login path if appropriate.
* **Temporary admin bootstrap (experimental)**: only WP826 firmware 1.0.3.40,
  GRP2602P firmware 1.0.7.74 and GRP2612P firmware 1.0.15.23. Supply the
  handset's existing non-default administrator password in HA (for instance
  from your authorized UCM configuration) and either a trusted certificate or
  independently verified SHA-256 pin. The flow checks vendor, model, MAC,
  firmware and administrator role, confirms your explicit consent and does
  not replace an already enabled end-user password without separate consent.
  It sends only the two P-values above to the handset once; if the result is
  uncertain, the flow moves to verification without repeating the write.
  The admin password is used transiently and never saved to HA's config
  entry. The resulting entry retains only the verified restricted login.
  UCM provisioning can overwrite this local change, so the guided UCM path
  is preferable for managed phones. Direct password writes have synthetic
  test coverage only; do not treat this as proven on physical devices.

The P-values and password policy were checked against the official
[Grandstream configuration template archive dated December 15, 2026](https://www.grandstream.com/hubfs/Support%20Tools/config-template-12152026.zip):
GXV34x0 1.0.5.47, WP8x5 1.0.11.83, WP8x6 1.0.3.40, GRP260x 1.0.7.74,
GRP26xx 1.0.15.23. See the vendor's [Zero Config guide](https://documentation.grandstream.com/knowledge-base/zero-config-guide/)
for individual-device custom settings. The public HTTPS API does not
document a supported way to retrieve stored Zero Config admin passwords or
write these template fields. HA does not scrape the UCM, retrieve secrets
from it, or change its configuration. Bootstrapping is never automatic.
Do not send credentials in logs, diagnostics, screenshots or support tickets.

## Deleted PBX extensions

Configured but unregistered extensions remain visible. An extension deleted
at the PBX is retired from HA after two successful complete nonempty
extension inventory polls confirm its absence. Failed, incomplete, malformed
or empty inventories never trigger automatic removal. Manual device removal
is available only after a fresh complete inventory confirms the extension
is absent. Recreated extensions can be discovered again. Review automations
that referenced a genuinely deleted extension.

## Compatibility and limitations

| Models | Beta 6 support | Evidence |
| --- | --- | --- |
| WP826, GRP2602P, GRP2612P | Polling, opt-in display and sound controls | Reference project tested its own implementation; this port tested with synthetic API fixtures only |
| GXV3450/3470/3480 firmware 1.0.5.35+ | Experimental documented read-only HTTPS API: uptime, firmware, account status, standalone phone status | Vendor API documentation and synthetic responses; no physical test of this adapter |
| WP825 and other models with a matching WP8x6-style API | Experimental read-only monitoring; no settings-control writes | Exact firmware/API unverified |
| WP820, older GXV, GHP and other models without compatible API | UCM inventory; direct enrollment may fail safely | Model-specific adapters need separate validation |

The limited user role cannot read live battery percentage on the WP826
reference firmware. No low-battery event sensor is created without a
reliable data source. Phone webhooks are deliberately not included in this
beta; UCM WSS remains optional/experimental. No caller names, numbers or
call history are emitted by this port. On GXV, session termination prompts
reauthentication rather than blindly retrying. Vendor guide does not
document an external API logout endpoint for GXV: the local session is closed.

The direct handset API client was adapted from the MIT-licensed
[ha-grandstream-phone](https://github.com/eklundjon/ha-grandstream-phone)
at commit 921436f9fc1594a28de10fbcbf7867572fed1d53. See
`custom_components/grandstream_home/LICENSE-handset-MIT.txt`. Its model
setting attributions and protocol behavior informed the independent
Grandstream Home coordinator and entity design. GXV authentication and reads
follow the [vendor guide](https://documentation.grandstream.com/knowledge-base/gxv34xx-web-api-user-guide/).
The reference project remains independent; no claim of endorsement.

## Network

UCM-only discovery requires only the existing UCM HTTPS API access. For
direct monitoring, add a separate internal policy permitting **only** HA to
the selected handset(s) on their verified HTTPS management port (443 by
default). Do not broaden the existing UCM policy or add a reverse policy;
stateful return traffic is covered. No NAT or internet exposure is needed.
On a segmented LAN, provision and test one handset at a time.

## Rollback

Reconfigure UCM to turn off handset discovery. Remove or disable handset
entries to stop polling; no device callbacks are installed. If you opted into credential provisioning,
restore any previous end-user settings through authorized handset or UCM
configuration; removing an HA entry does not undo the handset password change.
Beta 5 does not support SHA-256 pin enrollment; keep beta 6 or reconfigure
using the trusted certificate path before proceeding with a downgrade. Before downgrading to beta 4 remove the new phone
entries (the older version does not recognize PHONE); existing UCM, GDS/GSC
and NAS entries are untouched.

## Automated validation

The beta uses the existing UCM regression tests plus synthetic tests covering
handset enrollment, mixed-PBX account ownership, no duplicate phone/extension
telemetry, authentication/MAC validation, certificate and redirect policy,
write read-back and no replay, UCM permission denial isolation, documented
GXV challenge-response and uptime, guarded credential enrollment,
non-replay of password changes, certificate pins, safe extension retirement,
and setup/unload across all new platforms.
These do not establish live phone compatibility. Hardware validation is the
next step, not a condition silently assumed complete.
