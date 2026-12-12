# OpenID and phone provisioning notes

Updated 2026-12-05 from the recent troubleshooting sessions and the checked-out
Git branches. This file records implementation context that is not part of the
user-facing setup guide. Do not put credentials, tokens, or provisioning
payloads here.

## Current branch diagnosis

The `provisioning-rework` baseline is based on `upstream/main` at `d8788a2`;
it does not share a merge base with the local fork's `main` branch. The
`b2c-login-support` branch carries that baseline forward. Comparing the trees
showed why the old B2C web login stopped working:

- Local `main` includes `resources/classes/open_id_azure_b2c.php`, registers
  `open_id_azure_b2c` in `open_id.methods`, and configures
  `azure_b2c_username_mapping` for matching a FusionPBX user.
- `upstream/main` and `provisioning-rework` do not contain that authenticator.
  They contain `open_id_microsoft.php`, the generic Microsoft Entra
  authenticator, which uses Microsoft's `/common/v2.0` discovery endpoint.
  That is not the tenant-and-policy-specific Azure B2C endpoint used by the
  old authenticator.
- `provisioning-rework` adds `intsol_provisioning.php` for phone provisioning.
  It does not restore B2C as a FusionPBX login method. Its new callback routing
  is separate from the normal login flow; it deliberately avoids creating a
  FusionPBX user session for phone provisioning.
- If the migrated `open_id.methods` setting still names `open_id_azure_b2c`,
  the current dispatcher cannot load that class and exits without starting
  authentication. Switching to `open_id_microsoft` is not a substitute for a
  B2C policy login.

Therefore the direct cause was the missing B2C login authenticator/configuration
in the upstream-based branch, not the phone provisioning handler. The
`b2c-login-support` branch restores B2C login as a separate authenticator,
retains the existing bare callback URI through the session-bound authenticator
name, and adds state, nonce, audience, issuer, expiration, and PKCE checks.
Phone provisioning remains a separate flow. As in the existing Microsoft
authenticator, the ID-token signature is not cryptographically verified; the
current implementation relies on the HTTPS token exchange and validates the
token's nonce and claims.

## Provisioning flow and findings

- Keep the app installed under `/app/open_id/` and keep
  `azure_b2c_redirect_uri` exactly equal to the URI already registered in Azure
  B2C (default: `https://{$domain_name}/app/open_id/open_id.php`).
- The phone starts the flow at `intsolmsp.php?port=<local-listener-port>`.
  Azure returns to the existing `open_id.php` callback, which routes a
  session-bound provisioning transaction to `intsol_provisioning.php`; this
  path must not create a FusionPBX login session or disrupt normal login.
- The old provisioning entry point cleared the PHP session and appended an
  encoded `open_id.php?...` path to `logout_destination`. This likely explains
  the observed malformed URL and Nginx 404, but the live server configuration
  and logs were not available to confirm the exact server-side cause.
- Phone identity matching is against enabled records in `v_extensions`, not
  `v_users` and not an extension-to-user association. The intended default is
  `azure_b2c_provision_username_mapping=email=description`; put the matching
  Azure email value in each extension's `description`. Matching is
  case-insensitive. This intentionally allows a phone user without a FusionPBX
  user record.
- Discovery requires valid HTTPS `authorization_endpoint` and
  `token_endpoint`; `userinfo_endpoint` is optional. The identity claim is
  read from the ID token first, with UserInfo as a fallback when available.
  Provisioning accepts an ID-token response without an access token when the
  required claim is in the ID token. Provider error codes/descriptions are
  logged in shortened form; token values must not be logged.
- Earlier failures included validating the mapping against the wrong database
  object and requiring a `userinfo_endpoint` or access token unnecessarily.
  The current code uses the FusionPBX settings object's database, validates
  the configured extension field, and reports which required endpoint is
  invalid.
- The browser asks the user to select when multiple enabled extensions match.
  The browser then reports whether the phone's local listener accepted the
  configuration. The generated SIP account transport is TLS, as expected by
  the PBX. Azure sign-in and the provisioning page use HTTPS; the browser
  hands the payload to the phone over HTTP on loopback. Live Azure tenant
  end-to-end testing has not been performed.

## Related phone-client troubleshooting

The phone-side work is in the sibling `IntSolMS` source tree, not this app
repository. Recent session findings:

- Start the UI before launching the browser; GET probes must not consume the
  one-shot provisioning response. Stage a received payload and apply it after
  the current process exits, so shutdown cleanup cannot erase the new config.
  An HTTP 404 with no payload should leave the UI usable rather than waiting
  indefinitely for a browser ping.
- Improve apply-error reporting without displaying or logging payload contents
  or passwords. A Windows profile-cache flush can return `FALSE` despite a
  successful write; treating that result as a provisioning failure produced a
  misleading Windows error 2. The latest session reported this as corrected
  in the `Release-cacheflush` build. Retry using the latest build before
  diagnosing another server failure.
- The preceding source/build work included a successful changed-source compile
  and a separately built x64 executable; earlier full builds were blocked by a
  missing `SQLiteCpp/SQLiteCpp.h`. A live phone/Azure end-to-end test remains
  necessary.

## B2C login session variables

Azure B2C login must populate the same core FusionPBX session fields in both
the normal login path and the multiple-account selection path:
`domain_name`, `domain_uuid`, `username`, `user_uuid`, `user_email`, and
`authorized`. The shared helper in `open_id_azure_b2c.php` now sets those
fields before `authentication::create_user_session()` finishes the login.
This is required for dashboards and domain-dependent pages to avoid blank
content after an OIDC login. The provisioning flow must remain separate and
must not populate or reuse a FusionPBX user session.

The callback dispatcher now also restores the standard top-level, nested user,
domain, and authentication-plugin session values immediately after
`authentication::create_user_session()`. This is intentionally generic across
OIDC authenticators and prevents a dashboard or custom app from finding a
partially populated session.

The cloud-login callback now also hydrates `contact_uuid`, `user_email`, and
contact details from `v_users`/`v_contacts` before session creation. This aligns
OIDC login results with the fields normally returned by the database login
plugin and prevents dashboard and invoice widgets from relying on values that
were absent only in cloud-login sessions.

The callback now passes a domain-and-user-specific `settings` object to
`create_user_session()`, matching database login. It also registers the OIDC
plugin and method in `$_SESSION['authentication']`; this prevents cloud sessions
from retaining the pre-login/global settings context.

The invoice dashboard reads
`$_SESSION['intsol']['wave_customer_id']['text']`. The callback now loads
enabled `v_domain_settings` rows into the same session structure after
`create_user_session()`, so cloud login and database login receive the same
domain-setting keys. This is the specific session dependency observed in the
read-only server inspection of `app/sdxinvoices/resources/dashboard/invoices.php`.

## Validation and deployment status

Recent server-side iterations reported PHP syntax checks and `git diff --check`
passing. Those checks do not prove the live Azure tenant flow. The
`provisioning-rework` baseline was clean at `12ab36e` before this feature branch
was created. Verify the deployed commit and FusionPBX `open_id.methods`
setting before attributing a live failure to the latest code.
On `b2c-login-support`, `git diff --check` passes. PHP CLI is unavailable in the
current environment, so the new PHP changes have not been syntax-linted or
tested against a live Azure tenant.
