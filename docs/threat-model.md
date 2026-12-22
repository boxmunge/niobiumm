# niobiumm threat model

Status: draft. Short and proportional by design.

## Who and what

niobiumm is the identity provider for apps run by **one owner on their own VPS**. That owner has root and holds the backups. The people who sign in are the owner's users: a small community, customers or colleagues. They hold passkeys and nothing else.

The thing being protected is **"only the people the owner invited, with the roles the owner gave them, can get into the owner's apps, and taking access away sticks."**

We are not defending the owner from themselves, the box from its own root, or the apps from their own bugs. We are making sure the IdP doesn't become the weakest link, and that when an app or the IdP has a bad day, the damage stays small.

## Assets, in order of value

1. **Signing keys.** With them, anyone can be anyone in a realm until rotation.
2. **Realm sessions and refresh families.** These are live access for one user.
3. **Client secrets.** These let someone redeem codes and refresh tokens for one app.
4. **The membership and role state**: who is in, who is disabled, what roles they hold.
5. **The revocation journal.** It is what makes a restore safe.
6. **Personal data:** display names and sign-in times. There is no email, phone or password, by design.

## Adversaries we design for

| Adversary | Can | Design response |
|---|---|---|
| **Internet stranger** | Send anything to the auth host and to gated hosts. | Small surface. Exact matching everywhere. No enumeration. Panic-free parsers, fuzzed. Rate limits that live in the store, not in one process's memory. |
| **Someone holding a leaked link** (invite, or a code in a log) | Redeem it before the intended person. | Invite tokens sit in the URL fragment, so they never reach logs. They are single-use and short-lived, and the admin page shows who redeemed them. Codes last 60 seconds, are single-use, and are bound to the client, the redirect and PKCE. |
| **A malicious or compromised member app** on the same box | Its own client secret; its own users' tokens; network access inside its project. | Tokens carry only its roles. It cannot reach `front` except through Caddy, cannot reach `signer` or `admin` at all, and cannot redeem another client's codes or refresh tokens. |
| **A member app with an XSS bug** | Script in its own origin. | The IdP lives on a separate origin (the auth host). The app's origin never touches WebAuthn. Gate cookies are `HttpOnly`, and are stripped before requests reach the app. |
| **A former member** | Old cookies, old refresh tokens, passkeys still on their devices; possibly a backup from before they were removed. | Disable ends everything in one transaction. Restore and rollback never revive revoked access (journal replay, key replacement, secret invalidation). |
| **Remote code execution in `front`** (the worst realistic bug) | Anything `front`'s uid can do: read and write the realm member stores, mint sessions, ask the signer to sign. | It cannot read signing keys (separate container, no mount). It cannot write the configuration (clients, secrets, redirect URIs, gate routes, roles, public keys) or the journal: one is read-only and the other isn't mounted. It cannot replace the signer socket (read-only mount), cannot reach the admin socket, and has no egress. On amd64 it runs under its own measured seccomp allowlist (`deploy/seccomp/front.json`), which anything it execs inherits: `memfd_create`, `ptrace` and the namespace calls are refused. That limits what injected code can do, not whether it runs: `front` can still write a file to its data mount and exec it, under the same allowlist. arm64 runs Docker's runtime default profile until it is measured. Every signature is audited by the signer, outside `front`'s reach. **Honest limits:** while the bug is live, it can mint tokens for any realm user and write member data. That means it can plant a passkey on an admin account, or grant roles, and those plants **survive the fix**. The recovery is to restore a snapshot from before the incident and finalise with `replay_until_seq` set to the last journal entry before the incident. Finalise then rejects only the access that `front` granted after that point, and keeps everything the operator did in response. `admin` stamps every journal line's time and origin itself, so the timeline can't be forged. The signer audit and the realm audit help find that point. |
| **A confused control plane** (bug, stale state, rebuilt box) | Send wrong or partial specs over the admin socket. | Nothing is removed by omission. Revisions guard against stale writers. Caps apply. Every refusal names the field and the fix. Applies are transactional. |

**Owner configuration is not an attack surface.** Everything on the admin socket, the brand included, comes from the box owner. It is validated to catch mistakes and keep output well-formed, not to defend against the owner. Branding lives in the `admin`-written configuration, so a compromise of `front` can't change how the pages look.

## Adversaries we explicitly do not design for

- **The box's root, or the owner.** Root can read the keys volume and the stores. The admin socket trusts whoever can connect to it, and only root can.
- **The hosting provider, or a whole-VPS snapshot rollback.** If the provider rolls back the whole disk, the journal and witness roll back too, and the IdP cannot tell. This is documented as a residual risk. Detecting it would need an external witness, which may come later.
- **A compromised user device or synced passkey provider.** That user's account is compromised. Disable or reinvite is the remedy, and it is immediate.
- **Nation-state and side-channel attacks** on shared hardware.
- **Availability under a determined DDoS.** Rate limits keep one realm's abuse from starving the others and keep the box responsive. Absorbing a flood is the job of the network in front of the box.

## Trust boundaries

```
 Internet ──TLS──▶ Caddy ──(boxmunge-idp-ingress, proxy token)──▶ front ──unix──▶ signer
                    │                                                │
                    │ forward_auth (gate check)                      └─ realm stores, journal (rw)
                    ▼
              project apps (never see gate cookies or X-Boxmunge-* from clients)

 boxmunge root ──unix (admin.sock, 0600)──▶ admin ──unix──▶ signer
```

1. **Internet → Caddy.** TLS, and only the routed paths.
2. **Caddy → `front`.** A dedicated network that only Caddy shares, plus a proxy token on every request. Project containers can't reach `front` directly.
3. **`front` → `signer`.** A narrow signing protocol: a strict claim schema, known realms only, rate-limited and audited. There is no "sign these bytes".
4. **Host root → `admin`.** Filesystem permissions on the socket.
5. **Realm ↔ realm.** A separate store file per realm, separate keys, separate cookie names, and issuer-checked tokens. Several realms on one auth host **share a browser origin**. The IdP's own pages render no user-supplied markup, so this is acceptable, and it is documented.

## The properties we commit to, and test

1. A token, cookie, code or id from realm A is never accepted in realm B, including ids crafted to collide.
2. A code or refresh token is honoured only for the client it was issued to and only at its exact redirect URI.
3. PKCE S256 is required for every flow, including the gate.
4. Revocation is immediate at the IdP: disable, sign-out, passkey removal and reinvite. Access tokens already issued live at most 5 minutes, and userinfo rejects them sooner.
5. Restore, and rollback of the IdP, never revive revoked access.
6. Signing keys never exist in `front`'s container or in any backup.
7. No secret, token, code, invite token or ceremony state ever appears in logs or audit records.
8. Every error path in the gate fails closed.
9. No input to any endpoint can crash a process (no panics on input; fuzzed).
10. Account recovery means an admin re-invite, which wipes the old credentials first. Nothing else can attach a passkey to an existing account.

## Residual risks we accept and document

- **Whole-VPS provider rollback** is undetected (see above).
- **An RCE in `front`** can mint tokens while it is live, and can plant member data (passkeys, role grants) that survives the fix until an incident restore (see above). Routing the admin page's writes through `admin` would close this, at a large cost in complexity. That is deliberately not done in 0.1.
- **A raw rollback of the data directory alone on the same box** (which needs root) can bring back refresh tokens that were rotated but never otherwise revoked, because rotations aren't journaled. Every explicit revocation is journaled, so any rollback that crosses one is detected.
- **A crafted SQLite file planted by a compromised `front`** is parsed by `admin`. This is mitigated by SQLite's defensive mode, by `trusted_schema=OFF`, by refusing symlinks and by verifying the schema hash on every open and every write, all on top of SQLite's extensive fuzzing record. A parser bug in SQLite itself remains a residual risk.
- **Realms sharing an auth host share an origin.** A bug in the IdP's own page rendering could cross between them.
- **A synced passkey provider compromise** is outside our reach.
- **Shared `sub` across a realm's member apps:** two apps in one realm can correlate a user. That is inherent to SSO, and documented.
- **No external audit before 1.0.** Reviews are internal and adversarial, which is why the regression checklist and the fuzzing campaign exist.
