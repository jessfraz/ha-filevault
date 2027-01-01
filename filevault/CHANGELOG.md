# Changelog

## 0.1.29

- Use the extra width for recovery and connection checks without expanding
  private details or changing the unlock flow.

## 0.1.28

- Separate the last observation from connection details and recovery steps.
  Keep unsuccessful checks, prerequisites and confirmation prompts explicit.

## 0.1.27

- Show the first recovery status directly below the title and refresh control
  in Home Assistant. Keep the full header when opened separately.

## 0.1.26

- Keep the current state and saved connection together on small screens.

## 0.1.25

- Show the reason a connection check is unavailable. Keep the loading hint
  current while retrying the initial status request.

## 0.1.24

- Use the same App Kit release as the other Home Assistant apps.

## 0.1.23

- Show the Mac state and available unlock action above connection details on
  narrow screens. Keep host identity verification and single-attempt recovery
  intact.

## 0.1.22

- Show SSH progress as informational and reserve warning colors for recovery
  states that need attention.

## 0.1.11

- Keep the one-click version repair usable when an older app prevents
  the integration from starting.

## 0.1.10

- Show specific version repair failures and allow retrying the version check.

## 0.1.9

- Match the Home Assistant App and Marketplace icons to the sidebar.

## 0.1.8

- Repair app and companion version mismatches from Home Assistant Repairs.

## 0.1.7

- Fix select spacing and let Dependabot track App Kit releases.

## 0.1.6

- Share the app shell, controls, and themes with HA App Kit.
- Recover private state after native restores without following external links
  or changing nested mounts.
- Update the bundled SQLite dependency for its current security advisory.

## 0.1.5

- Report functional failures and stale status in native Home Assistant Repairs.
- Validate the adapter with the official Home Assistant 2026.11 fixtures.

## 0.1.4

- Read cached status and safe configuration health through HA authentication
  with `--transport home-assistant`, using the installed integration.
- Keep transport credentials separate and preserve native read and unlock behavior.

## 0.1.3

- Expire stale HA status instead of retaining a running observation.
- Expose safe observation freshness and configuration counts on the status sensor.
- Match the app header and source footer to the other apps.

## 0.1.2

- Send the HA ingress session and recovery grant in one Cookie header so native
  unlock and identity confirmation work through the real HA ingress proxy.
- Report rejected requests without assuming the allowed-user settings are wrong.

## 0.1.1

- Add `ha-filevault unlock`: use the configured Mac, enter one password, and
  wait for independently verified normal runtime through Home Assistant.
- Keep native recovery separate from browser grants and read-only integration
  tokens, with the same SSH trust, cooldown, and no-retry checks.

## 0.1.0

- Promote FileVault from experimental after repeated supervised Mac unlocks.
- Tuck completed SSH activity, connection checks, and manual SSH unlock into
  expandable sections while the Mac is confirmed Running. Expand recovery
  tools again when status is unavailable or an operation needs attention.
- Follow the automatic system theme, matching Shipments and Maintenance.

## 0.1.0-alpha.10

- Reject distrusted emSign certificate paths with refreshed trust roots and
  certificate verification.

## 0.1.0-alpha.9

- Show SSH online when LAN SSH is reachable and Tailscale is offline. Only
  verified FileVault preboot evidence displays Locked; manual SSH stays available.

## 0.1.0-alpha.8

- Show Locked when trusted LAN SSH is reachable and Tailscale is offline.
- Wait for SSH authentication and verified macOS startup after one password
  attempt, including the disconnect that can occur during FileVault unlock.
- Show live SSH activity and the final result in the dialog and recovery page.
- Separate connection failures from cooldown, with a countdown and retry time.
- Keep submitted attempts running when the browser navigates away, without
  resending the password.

## 0.1.0-alpha.5

- Add ingress-only connection checks for both shared-profile endpoints, with
  separate DNS, TCP port, and SSH identity results before authentication.
- Keep checks bounded, cancelable, and independent of password recovery and
  boot-phase evidence. Report only resolver IPs; never change DNS or trust.

## 0.1.0-alpha.4

- Match Shipments and Maintenance with transparent outlined safe icons, neutral
  fills, and light/dark variants. Preserve app and integration asset placement.
- Add bounded read-only Assist tools for status and configuration health,
  gated by entity exposure and current user read permission.
- Add native diagnostics with an allowlisted, redacted payload and no backend
  request, connection identifiers, credentials or raw exception text.
- Package opt-in attention, runtime-returned and daily-status notification
  blueprints with configurable targets, notification actions and debounce.
- Keep recovery and configuration unchanged; no automatic credentials, unlock,
  restart or power-cycle actions are added.

## 0.1.0-alpha.3

- Replace duplicate targets with one Mac connection shared by manual SSH and
  automatic observations, including an optional Tailscale address.
- Add deterministic private migration with conflict reporting and an explicit
  HA upgrade preflight; prevent unattended schema-changing updates.
- Use fresh, identity-verified Tailscale responses as positive normal-runtime
  evidence. Treat timeout, stale data, DNS failure and absence as ambiguous.
- Make missing preboot enrollment a setup note rather than an invalid profile.
- Show the shared connection and keep normal status checks independent of login
  passwords or client keys. Verify the full new/changed host confirmation flow.

## 0.1.0-alpha.2

- Add permanent manual password SSH with separate first-connection and changed
  server identity confirmation. Remember public host identities, never
  passwords.
- Permit explicit manual attempts for unknown or running phases; retain exact
  connection identity, one attempt, and no automatic retry or false unlock
  claim.
- Keep the dashboard running with safe errors for incomplete phase profiles.
  Reuse existing target settings without changing them or enrollment flags.
- Observe trusted SSH reachability independently of phase calibration.
- Match current sibling light/dark palettes and preserve identical app and
  integration brand icons.

## 0.1.0-alpha.1

- Add a manually calibrated SSH phase-identity profile, one password method,
  fresh same-connection key exchange, and separate pinned runtime confirmation.
- Reject unverified, shared, changed, or certificate identities; keep recovery
  disabled by default. No general preboot signature or real Mac validation.
- Add native multiarch HA app packaging, explicit ingress/user/origin options,
  an optional internal read-only status API, icons, and source release
  artifacts.
- Exercise authentication, disconnects, rejection, cancellation, identity
  conflicts, and absence of runtime proof with synthetic SSH servers.
