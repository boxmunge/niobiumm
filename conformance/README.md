# OpenID conformance job

The OpenID Foundation's conformance suite, run against a `test-hooks` box: the **Basic OP**
(`oidcc-basic-certification-test-plan`) and **Config OP** (`oidcc-config-certification-test-plan`)
plans, with `server_metadata=discovery` and `client_registration=static_client`.

It costs CI minutes, so it is `workflow_dispatch` only (`.github/workflows/conformance.yml`):
never on a push, a pull request or a schedule, and never on a workstation. Dispatch it on the
branch to check. A failure outside `expected-failures.json` and `expected-skips.json` fails the
job; read the HTML reports in the `conformance-report` artifact.

## What runs

- The suite at `release-v5.3.5` (commit `246b2c14b8562012b02d0ac462d667fe49e1a937`), built by its
  own Maven builder container; the jar is cached on that commit.
- `compose.yml`: the suite's MongoDB, server and nginx, plus Caddy standing in for the reverse
  proxy (contract §3), all images pinned by digest. Caddy answers as `auth.example.com` on the
  compose network (`tls internal`), adds the proxy token, overwrites `X-Forwarded-For` and
  forwards `/r/*` to a relay on the runner's port 7441.
- `crates/niobiumm/tests/conformance_box.rs`: the real binary, realm `conf`, two suite clients,
  one seeded member, `front` started with `--conformance-autologin` and
  `--conformance-pkce-waiver` (both clients). Both flags exist only in `test-hooks` builds
  : `compile_error!` refuses `test-hooks` in a release build and CI's
  `release-feature-guard` job proves it.
- `run.sh` wires it together and runs the suite's own `scripts/run-test-plan.py`. The suite is
  served on port 443, not 8443: a registered redirect URI has no port (contract schema), so
  the callback is `https://localhost.emobix.co.uk/test/a/niobiumm/callback`.

## Step 0: what the suite does (read at the pinned tag)

- **(a) PKCE.** Only `oidcc-ensure-request-with-valid-pkce-succeeds` ever sends a
  `code_challenge`. Every other Basic OP module sends none
  (`SetupPkceAndAddToAuthorizationRequest` is used in that one module), and the contract
  requires S256 for every client. The waiver is therefore needed, for the two suite clients only.
- **(b) TLS validation.** The suite does not validate the TLS certificate of the system under
  test: its back-channel HTTP client trusts every certificate and skips host-name checks
  (`AbstractCondition.createHttpClient`), and its HtmlUnit browser is Selenium's
  `HtmlUnitDriver` (`BrowserControl`), which the suite's own self-signed, wrong-name nginx
  certificate already relies on. So Caddy's root is not mounted anywhere.
- **(c) Cookie jars.** One `CookieManager` per `BrowserControl`, and one `BrowserControl` per
  test module (`TestRunner`): every module starts with an empty jar, shared by that module's
  own authorizations. `prompt=none` with no prior login therefore sees no session.
- **(d) Second client.** Only `oidcc-refresh-token` (`AbstractOIDCCMultipleClient`).

## The expected lists

Each entry carries its contract clause in `comment`. They were derived from the suite's source
and have **not been confirmed by a run**: the suite's matching is exact (a condition name, a
result), and an entry that does not happen also fails the run ("expected failure did not
happen"). On the first dispatch, adjust a mismatch to what the suite reports, and keep a clause
on every entry. Never widen the lists without one.

- `expected-failures.json`: userinfo with the token in a POST body (§4.1, §4.6); `request`,
  `request_uri` and `claims` refused (§4.2, §4.3); POST to `/authorize` (§4.1); ES256 only
  (§4.2, §4.5: `oidcc-idtoken-signature` and the discovery check for RS256); a reused code
  does not revoke the access token it issued (§4.4).
- `expected-skips.json`: the `email`, `address` and `phone` scope modules and the unsigned ID
  token module, which the suite skips because discovery does not list them (§4.2, §4.5).
- Not listed, because the pinned plans produce nothing for them: `response_type` other than
  `code` (neither plan sends one) and `display`, `ui_locales` and `claims_locales` (the modules
  succeed, since unknown parameters are ignored, §1).
