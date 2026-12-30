# niobiumm design spec

Status: draft. Companion documents:
- `threat-model.md`
- `decisions.md`
- `contract/v2/CONTRACT.md`

The contract is normative for everything a control plane sees. This spec covers the inside: how the IdP keeps the contract's promises. Where this spec and the contract disagree, the contract wins and the spec has a bug.

Examples use `example.com` names only.

---

## 1. What it is

niobiumm is a small, realm-native OpenID Connect provider with passkey-only sign-in, built to run on one small VPS beside the apps it serves.
- One set of three containers serves many independent realms.
- Membership is by invitation: from a realm admin, or through a sign-up link one of the realm's own apps creates (app enrolment).
- A login gate protects routes behind Caddy with no app code.
- A control plane provisions realms declaratively over a local socket.

Its north star is the control plane's: **nothing to learn, nothing silent, and every failure explains itself.** Every error page and every refusal says what happened and what to do next, in plain words.

### 1.1 In scope (0.1)

- Realms: create, update, retire. Shared realms give single sign-on across member apps.
- Invitations; passkey enrolment and sign-in; adding, renaming and removing your own passkeys; recovery by admin reinvite.
- App enrolment (contract 2, §4.10): a member app's server creates a single-use sign-up link bound to itself, and the person creates a passkey, or links an existing one, on the realm's enrolment page (§5.1).
- Realm sessions, sign-out and "sign out everywhere".
- OIDC: discovery, JWKS, authorize (code + PKCE S256), token (code and refresh), userinfo, revocation and RP-initiated logout. All clients are confidential.
- Per-realm roles and per-client role filtering.
- The login gate: check, callback and sign-out.
- A realm admin page (the narrow set, decision P2) and a member account page.
- Per-realm ES256 keys with scheduled and emergency rotation.
- Restore and rollback safety: the generation witness, the journal and its witness head, attested snapshots, finalise.
- A per-realm hash-chained audit log; a revocation journal with a single writer.
- The admin socket (contract §6).
- Realm branding: colours, font, corner radius, logo, favicon and page text (contract §6.21), and the groundwork for translations (§9.1).

### 1.2 Out of scope (0.1), written down so nobody builds it

- Passwords, email, SMS, magic links, social login, federation, account linking, SAML, LDAP, SCIM.
- Public self-registration: sign-up with no member app behind it. App enrolment is in scope (§1.1); open sign-up is not. Public clients. Dynamic client registration.
- Device, client-credentials and token-exchange grants. DPoP. mTLS. Introspection.
- Front- and back-channel logout. Iframe silent auth.
- A custom cross-device add-device code. Admin removal of individual passkeys. Deleting a member permanently: disable is the 0.1 tool, and `sub` is never reused either way.
- Consent screens. Every client belongs to the box owner, so there is nothing to consent to.
- Custom CSS, web fonts and per-app branding. Translations of the built-in copy (the groundwork is in §9.1). Any admin SPA.
- The platform-operator IdP: a separate instance, later.

## 2. Architecture

### 2.1 Containers and roles

```
                     ┌──────────── boxmunge-idp-ingress ─────────────┐
 Caddy ──proxy token─▶ front (64101)                                 │
                     │   rw: realm stores (member data, staged       │
                     │       journal events)                         │
                     │   ro: config, witness, signer socket dir      │
                     │   journal: not mounted                        │
                     └──────┬────────────────────────────────────────┘
                            │ /run/niobiumm/signer/signer.sock
                            ▼
                       signer (64102, no network) ── keys volume (only here)
                            ▲
                            │ signer.sock (admin checks peer uid 64102)
 host root ──admin.sock──▶ admin (64103, no network)
                             rw: realm stores (as untrusted input), config,
                                 journal, witness, export
```

There is one binary, `/niobiumm`. The role comes from its first argument. Each role refuses to start with a mount set that doesn't match contract §2.3. Each role logs the mounts it sees and exits non-zero, naming the first mismatch.

**Start order** is `signer`, then `admin`, then `front`. `front` and `admin` retry the signer socket for up to 30 seconds and then exit non-zero, naming the socket.

**`front`** serves HTTP on port 7441 (tokio multi-thread runtime, 2 worker threads, at most 16 blocking threads). It serves:
- the OIDC endpoints;
- the pages: sign-in, invite, account, admin, error and maintenance;
- the gate check, callback and sign-out.

It holds no private keys and no provisioning powers. It asks `signer` to sign. It reads configuration but never writes it, and it never touches the journal: it stages journal events in the store for `admin` to check and append (§4.3).

**`signer`** (tokio current-thread runtime, at most 2 blocking threads) holds per-realm private keys in its own volume and answers a narrow signing protocol (§2.4). It identifies each caller by `SO_PEERCRED` uid.

**`admin`** (tokio current-thread runtime, at most 8 blocking threads) serves the admin socket (contract §6). It runs the journal flusher (§4.3) and the maintenance tick (§2.6). It is the **only** writer of the configuration, the journal, the witness files and the export directory.

**Threads.** Every role builds its runtime with fixed thread counts (`crates/niobiumm/src/runtime.rs`), never sized from the host's CPU count, so each role fits its container `pids_limit` on any host. The numbers, with the minimum and recommended `pids_limit` per role, are in contract §2.5 and `contract/v2/resource-budget.json`; unit tests hold the code, that file and `deploy/compose.yaml` to the same values.

**Health checks** follow contract §2.4:
- `GET /healthz` on `front` answers `200 ok` when `front` can reach the signer and open the data directory, otherwise `503` with a one-line reason. It is the only path that needs no proxy token.
- `/niobiumm healthcheck front` requests `/healthz`.
- `/niobiumm healthcheck signer` sends the signer's `ping` (§2.4).
- `/niobiumm healthcheck admin` sends a full envelope, `{"v":1,"id":"healthcheck","op":"ping","actor":"healthcheck","args":{}}`, and expects `{"pong":true}`.

### 2.2 Store, configuration and registry access

Each realm has two files with different writers:

| File | Holds | Written by | Read by |
|---|---|---|---|
| `data/realms/<realm_id>.sqlite` (the **store**) | Member and runtime data (§3.1) | `front` and `admin` | `front` and `admin` (as untrusted input) |
| `config/<realm_id>.json` (the **configuration**) | Realm settings including the brand, roles, clients, gate routes, public keys (§3.2) | `admin` only | `front` (read-only mount) and `admin` |
| `config/assets/<realm_id>/<sha256>` | Brand images (contract §6.22) | `admin` only | `front` (read-only mount) |

**The trust rule** (contract §2.3). `front` can write every byte in the data directory, so **`admin` treats every byte of a realm store as untrusted input**:
- It never takes from a store the set of realms, a journal position, a journal line's time or origin, or any configuration. Those come only from the configuration, journal and witness directories, which only `admin` writes.
- It opens stores defensively and verifies their schema (below).
- It parses every staged journal event as untrusted JSON (§4.3), and builds its own journal lines from memory.

**The set of realms** is the `realm.created` entries in `instance.jsonl` minus its `realm.tombstoned` entries. It is never derived from the data directory.
- A store file whose name isn't a known `realm_id` is ignored. `admin` reports it in `health` as the warning `unknown_store`, naming the file, at start-up and on every tick.
- A known realm with a store but no configuration file is `awaiting_finalise`: this is the restore case on a rebuilt box. A known realm with no store is `awaiting_finalise` too, and its fix is to restore a snapshot.
- Leftover files of a tombstoned realm are deleted by `admin` at start-up.

**The store.**
- Settings: WAL mode; `synchronous=FULL`; `foreign_keys=ON`; `busy_timeout=5000`; a page cache of 64 pages.
- Both `front` and `admin` open stores lazily and close a realm's connection after 5 minutes idle. This is how an idle realm stays under the 200 KB budget.
- Each process runs all SQLite work on the blocking pool (`spawn_blocking`), at most 4 jobs at once. The async runtime never touches SQLite.
- Writers serialise on SQLite's own write lock. Every transaction that reads and then writes is `BEGIN IMMEDIATE`. Writes are short and rare apart from sessions and tokens.

**Where stores live.** `data/` and `data/realms/` belong to `admin` (owner 64103, group 64100, mode 3770): the control plane creates `data/` that way and `admin` creates `data/realms/`. `admin` gives both the sticky bit at start-up if they lack it, and exits naming the path, the owner found and the owner expected when either belongs to another user, since a directory's owner can remove any file in it. `front` can't remove, rename or replace a file of admin's, so the path `admin` checks is the file it opens.

**A store's `-wal` and `-shm`** are `admin`'s too (regular files with one name, mode 0660, in the data directory's group). SQLite opens both with `O_CREAT`, which the kernel refuses (`fs.protected_regular=2`) in the sticky directory for a file owned by neither the caller nor the directory's owner, and SQLite then falls back to read-only; so `admin` makes them, on its first read of the store, and nothing ever removes them while the store is in place: no connection checkpoints, or removes them, when it closes. Every connection holds the `-wal` to 64 MiB (`journal_size_limit`), cutting it back by truncation after a checkpoint. `front` opens a store only once both are there and are `admin`'s; until then it answers the realm's requests `503`, logs `store_waiting` as a warning, and checks again on the next request. A side file owned by anyone else makes the realm `starting` with `store_unsettled`, then `store_unreadable`, naming the file, its owner and the `chown` that fixes it. `admin` moves every frame into the main file, and checks it did, wherever the main file must stand alone (after a generation write, at the finalise seal, after a checkpoint cut short, in a new store before it is moved in) and when it stops (§4.3); otherwise committed frames stay in the `-wal` and the next open reads them. A store is built, or switched to WAL mode, only in a directory `admin` makes inside `data/realms/` that nobody else can enter, and is moved to its name there once it is complete.

**How `admin` opens a store.**
1. `lstat` the path. It must be a regular file owned by admin's user, not a symbolic link, in a directory of admin's that has the sticky bit or that nobody else can write. The `-wal` and `-shm` files, if present, must be regular files too, with one name each and owned by the directory's owner, and a main file whose header is not in WAL mode may have neither beside it. A `-wal` with frames beside a missing main file reads as a missing store.
2. Open with `SQLITE_OPEN_NOFOLLOW` (`O_NOFOLLOW`). Set `SQLITE_DBCONFIG_DEFENSIVE`, `PRAGMA trusted_schema=OFF` and `PRAGMA cell_size_check=ON`, switch triggers and views off, map nothing of the main file (`mmap_size=0`), and cap values at 1 MiB and each statement at 120 seconds. Extension loading stays off.
3. Read `meta.store_schema`. A version newer than the binary is `store_too_new`. For any other version, hash `sqlite_master` (type, name, table name and SQL of every row, in a fixed order) and compare it with the hash compiled into the binary for that version. Check that `meta.realm_id` equals the file's `realm_id`.
4. Remember `PRAGMA schema_version`.

**Inside every transaction**, right after it begins, `admin` has SQLite parse the schema again from that transaction's snapshot and re-verifies the hash, so the schema its statements run against is the one it hashed.

Any mismatch (an unexpected trigger, view, index or table, a changed column, a wrong `realm_id`, a symbolic link) puts the realm in `awaiting_finalise` (§4.3) and adds the `health` warning `store_schema_tampered` to that realm. The fix is to restore a snapshot.

**Accepted residual:** a crafted database file can attack SQLite's own parser in `admin` before any of these checks runs. This is mitigated by defensive mode, the schema check, and SQLite's long fuzzing record, and it needs code execution in `front` first.

**Accepted residual:** the `-shm` (the WAL index) is shared memory between `front` and `admin`, which is what lets both use a store at once. It is the one part of a store `admin` maps into memory (the main file never is), and that is inherent to sharing WAL mode with `front`. `front` can shorten it while `admin` has it mapped, which ends `admin`. A start-up that ended before `admin` was serving makes the next start bind the socket first and finish its start-up work afterwards, so this can't keep `admin` from serving. Until that work is done every realm reports `starting`, and ops other than `ping`, `health`, `realm.status` and `realm.list` are refused with the retryable `admin_starting` (contract §9.1). A stop during start-up work first marks the note `stopping`, then ends the work, waits for the store work already running and removes the note; a kill that cuts the stop short leaves `stopping`, which charges no realm. So only a start-up that ended without a stop leads to this. Start-up work that fails while `admin` serves keeps the note and every realm `starting`, and runs again every minute. The note names the realm and step in progress, and ends are counted per realm (in the run directory's `ends` file) until the whole start-up work finishes, so when two starts ended during one realm's start-up work, in any of its steps, the next start sets that realm aside (at most two such ends per realm, so 2 × realms + 1 starts) (an end outside any realm's step charges no realm: no store is open there, so the control plane's own restart bound stops such a loop): it reports `start_up_failed` with the realm warning `realm_start_up_failed`, nothing works on it again in that run (start-up work, tick, recovery's retry, flush), and only `restore.finalise` (which starts afresh there) and `realm.tombstone` are taken for it. The other realms come up as usual. `realm.retry_start_up` releases the realm, and the next start of `admin` runs its start-up work again. The note and the set-aside file live in `admin`'s run directory, a directory on the host's tmpfs (contract §2.3): they outlive the `admin` container and go at a host reboot. A note or set-aside file that can't be written never stops the start-up work: the step runs unnoted, or the realm is held aside in that start only. `admin` takes the run directory and its files only as its own (a directory not writable by others, regular files with one link, no symbolic link followed); others are refused, logged and treated as files that can't be written, and a refused directory raises the instance warning `admin_run_dir_refused` in `health`. `front` serves realms without waiting for `admin`, so sign-in carries on throughout.

**The configuration.**
- `admin` writes it atomically: write a temp file, fsync it, rename it over the old one, then fsync the directory. Mode 0640, group 64100.
- `admin` also writes the same JSON into the store's `config_copy` table, as information for a person inspecting a snapshot. **Nothing ever reads `config_copy`**: not finalise, not the registry, not crash recovery. `front` reads only its `revision`, inside a write that grants access, to tell whether the grant was decided under the configuration in force. When `admin` committed a newer revision meanwhile, the grant is judged once more against that revision's configuration file: it goes through if the auth host is unchanged and every role it assigns is still the same active role, it is refused with the reason if a role is no longer active, and it is refused for a retry if the file is not yet at that revision.
- `front` caches each realm's parsed configuration, stats the file on each request that needs it, and reloads it when its mtime or inode changes. A configuration that fails to parse, or names a different `realm_id`, answers `503` for that realm and logs an error. There is no "last good copy".

**The derived registry.** `config/registry.json` maps each slug to `{realm_id, auth_host, state}`, and each gate host to its `realm_id`.
- `admin` builds it for the known realms at start-up and after every apply, tombstone or finalise, and writes it atomically like a configuration file.
- Each realm's entry comes from its configuration file. A known realm with no configuration file is listed with state `awaiting_finalise`, its slug and auth host from the instance journal's `realm.created`, and its gate hosts from the realm journal's last `realm.applied` (none if there is no journal).
- **A gate host belongs to exactly one realm.** `realm.apply` refuses a route whose host already has gate routes in another realm (contract §6.5). If the configuration files ever disagree (only possible through tampering), `admin` refuses to write the registry, keeps the old one, and logs an error naming both realms.
- `front` stats the registry on each request that needs it and reloads it when its mtime or inode changes.
- If the registry and a configuration file disagree, the **configuration wins**: `front` refuses the request with `503` and logs the disagreement, and `admin` rebuilds the registry on its next tick.
- A missing registry makes `front` build it read-only in memory from the configuration files. It never writes it.

**Restore checks in `front`.** `front` mounts the witness directory read-only. On opening a store, and whenever a witness file's mtime or inode changes, it runs the checks of contract §9.1: the witness is present, `data_generation` matches, the store's `journal_head` `seq` is not behind the witness head `seq`, and the store's `journal_head` is the witness head (`seq` and `hash`), or ahead of it while `witness/<realm_id>.intent` exists (a journal commit between its store write and its witness write). A failure puts the realm in `awaiting_finalise` for that process. A check that could not read a file (out of file descriptors, an I/O error, a store SQLite cannot open) is not a failure of the check: that request gets `503`, and the next one checks again. The same holds for the configuration and registry caches. At most 32 requests may hold or wait for one realm's store connection, a quarter of the 128 request places, so two busy realms hold at most half of them; a further one gets `503` at once. Those places are shared out between sources (an IPv4 address, or an IPv6 `/48`): a source takes any free place while it holds fewer than 4; past that, it takes one only while it is the only source waiting and 8 places stay free, or, with other sources waiting, while fewer than 16 are held. Every client behind one address (a shared NAT, or a CDN without a trusted proxy) so uses up to 24 places when nobody else waits, and a newcomer finds a place unless several sources each hold their share. Work outside a request (start-up, background ticks) meets only the 32.

**The journal** is not mounted in `front` at all (§4.3).

### 2.3 Request flow and middleware (front)

Before any step, `front` bounds its connections itself: at most 256 open connections, a request head of at most 32 KiB (`431` beyond, logged as `head_too_large`), and 30 seconds to send a head, which is also how long a kept-alive connection may sit idle. When all 256 are open, the 4 oldest are closed once idle and a new connection waits up to 1 second for a place; if none comes free it is closed. An answer the peer stops taking must keep up 1 KiB/s after a 5-second grace and be gone within 30 seconds of the first wait, however often the connection's buffer drains in between, or its connection is closed; each connection's kernel send buffer is 64 KiB, so an unread answer stays where those bounds see it.

Each request goes through these steps in order:
1. Request-id assignment (a ULID, also echoed as `X-Request-Id`).
2. The proxy-token check (except `/healthz`).
3. Each client address's share (the IPv4 address, or the IPv6 `/56` prefix): at most 16 of its requests without a body are in `front` at once, from here until their answers are written; 16 more wait up to 2 seconds, and the rest get `503` with `Retry-After: 1`. Its requests with a body have a share of their own, 8 at once and 8 waiting, so one address holds at most 8 of the 128 body places; a token, revocation, enrolment or userinfo `POST` holds it only while its body is read, then moves to the address's share of 16 until its client authenticates. An IPv6 address also counts under its `/48`, whose `/56`s together have at most 16 requests with a body (16 waiting), 32 other requests (28 waiting) and 12 light requests (88 waiting) at once, and 1 MiB of answers waiting to be written. A `GET` or `HEAD` with a body is answered `400` before it takes a body place. The gate check, discovery and JWKS, `GET`s with no body whose small answers take about a millisecond, have their own share per address: 12 at once and 116 waiting, so a page loading many gated assets at once (100 from one IPv6 `/48`), or an office behind one address, is served; past those 12 they wait here, up to 2 seconds, rather than at their realm's store queue, whose places for one address beside another number 12. The share is per address across all realms, so while one realm's store is slow or stalled, other realms' gate checks from the same shared address wait behind it. A token, revocation, enrolment or userinfo request whose client secret or access token verifies moves to its app client's share (32 at once, 32 waiting) and gives its address's place back, so apps that reach `front` from one address (a container network's gateway) are not counted as one browser; a request that does not authenticate stays in its address's share. Answers waiting to be written are counted, none larger than 512 KiB: a share with 512 KiB waiting, or 2 MiB waiting in all, takes no new request (`503` before any work) until they are written. Only the part of an answer `front` still holds is counted: once a large answer is half taken, what is left is copied to a buffer of its own. The admin pages count 512 KiB from the moment the member is known to be a realm admin until the page is built, so a burst of them waits for room before any is built; a request counts nothing before then. One realm's admin pages, reserved or waiting to be written, count at most 512 KiB between them, so a realm's next page is reserved once its earlier ones are written; a load past that gets `503` and `front` logs `realm_answers_full`. An answer counted against a realm, or larger than 8 KiB, whose connection takes no part of it for 15 seconds is let go: its bytes and place stop counting, the connection is ended, and `front` logs `answer_write_stalled`. The admin pages of every realm together count at most 1.5 MiB, so two realms always leave room for a third realm's page; a load past that gets `503` and `front` logs `admin_answers_full`. So the last 512 KiB of the 2 MiB is only ever taken by requests that reserve nothing, and admin pages never shut out sign-in, token, JWKS or gate requests. An answer already built is always sent, even past those figures, because it may carry a change already made (a rotated refresh token, a new session cookie).
4. A body size limit: 64 KiB on every POST. The body is read whole before the request goes on, and must arrive within 10 seconds (`408` otherwise). At most 128 requests with a body are read or held at once; a request waits up to 5 seconds for a place, then gets `503` with `Retry-After: 1`.
5. At most 128 requests are served at once (except `/healthz`). A request waits up to 5 seconds for a place, then gets `503` with `Retry-After: 1`. A request not answered within 9 seconds of getting its place is answered `503` with `Retry-After: 1`. Every request also has a deadline 8 seconds after it reaches its share: each wait before it commits a change (its share, a body or request place, its realm's store connection and write lock, a running admin op, the signer connection and calls) ends by then, and a request that runs out is refused with `503` before it changes anything. The control plane's proxy gives `front` 10 seconds to start answering, so it never answers `502` for a change `front` made.
6. Resolving the client IP: `X-Forwarded-For` must hold exactly one address, which the proxy overwrites (contract §3.3). A missing value, or one with more than one entry, is refused as a proxy misconfiguration (`400` elsewhere, and on the gate the `503` page "This page's sign-in check is misconfigured.", the same page the check gives for a missing or repeated `X-Forwarded-Host`, `X-Forwarded-Method`, `X-Forwarded-Uri` or `route`; contract §5.1 row 2) and logged. The rate-limit **IP key** is the address for IPv4 and the `/64` prefix for IPv6.
7. Routing by path and `Host`, per contract §3.2.
8. The realm state check: a realm that isn't `ready` answers every `/r/<realm>/*` path with the `503` maintenance page (contract §4.3, §9.1).
9. Security headers on every response.

**Security headers:**
- `Cache-Control: no-store`, except on discovery and JWKS;
- `Referrer-Policy: no-referrer`;
- `X-Content-Type-Options: nosniff`;
- `Cross-Origin-Opener-Policy: same-origin`;
- `X-Frame-Options: DENY`.

**Content Security Policy** on every HTML response, using a fresh nonce for each one:

```
default-src 'none'; script-src 'nonce-<n>'; style-src 'nonce-<n>'; img-src 'self' data:;
connect-src 'self'; form-action 'self'<extra>; frame-ancestors 'none'; base-uri 'none'
```

The gate sign-out page, served on a gate host, adds `https://<auth_host>` to `img-src` for the realm's brand images. `<extra>` is normally empty. Pages whose form POST answers with a redirect to another origin add that exact origin: the end-session confirmation (its `post_logout_redirect_uri`) and the gate sign-out (`'self'` already covers it). This is needed because Chrome applies `form-action` to redirects after a form submission.

**The in-memory MAC key.** At start-up `front` draws a 256-bit key from the OS CSPRNG. It is never written anywhere and never leaves the process. Every use binds a purpose label into the MAC input, so one use can't stand in for another. It protects:
- the gate transaction cookie, `__Host-bm-gate-txn` (§8);
- the authorize transaction cookie, `__Host-nbm-authz-<realm>` (§7);
- form tokens (below).

A restart of `front` drops all three. The user clicks again or reloads the page. None of them is ever stored.

**Transaction cookies.** The value is `base64url(payload) "." base64url(HMAC-SHA256(key, label || payload))`. The payload names the **purpose** (`gate-txn` or `authz`), the **realm id** and the **host**, and carries an id (128 random bits), `created_at` and `expires_at`. `front` checks, in order: the MAC in constant time; that purpose, realm and host match the cookie's name, the realm being served and the request's `Host`; the expiry; and that `created_at` is not before the realm's `restore_epoch`. Any failure is treated as no transaction.

**Form tokens** are stateless: `expiry "." HMAC-SHA256(key, "form" || purpose || realm_id || sha256(bound cookie) || expiry)`, valid for 10 minutes. The bound cookie is the realm session cookie when there is one, otherwise `__Host-nbm-pre` on an auth host, and `__Host-bm-gate` on a protected host. A form token can be used more than once within its lifetime; the `Origin` check stops cross-site use and the cookie binding stops use from another browser.

**Origin and form token** are required on every POST to a form or fetch that the IdP itself rendered:
- ceremony start and finish fetches on the sign-in, invite and account pages (sign-in, enrolment, add-passkey, recent authentication);
- account and admin page actions;
- the end-session confirmation;
- the gate sign-out.

`Origin` must equal `https://<Host>`. They are **not** required on `/token`, `/revoke` and `/userinfo` (servers call them, with client or bearer authentication), or on end-session with an `id_token_hint` (it ends a session only for the browser holding that session's cookie, §6.1).

**Anonymous requests never write the store**, apart from a ceremony start, a failure-path rate bucket and the failure audit record of a ceremony a finish consumed (§13).

### 2.4 Signer protocol (internal, not contract)

The transport is JSON lines over `/run/niobiumm/signer/signer.sock`. Requests and responses use `{"op", ...}`.
- The signer creates the socket with mode 0660, group 64100. `front` and `admin` mount the socket directory read-only, so they can connect but can't replace the socket.
- The signer looks up the caller's uid with `SO_PEERCRED` and refuses unknown uids.
- `admin` checks with `SO_PEERCRED`, on every connect, that the socket belongs to uid 64102, and refuses to use it otherwise. `front` makes the same check.

| Op | Allowed caller | Effect |
|---|---|---|
| `sign` | front | Signs one token. See below. |
| `key.generate {realm_id}` | admin | Creates a P-256 key and stores it as `keys/<realm_id>/<kid>.key` (mode 0600, raw 32-byte scalar). Returns the public JWK and `kid`. |
| `key.activate {realm_id, kid}` | admin | Makes `kid` the realm's signing key. Idempotent. |
| `key.delete {realm_id, kids}` | admin | Deletes the named private keys. Refuses the active kid. A kid that is already gone is not an error. |
| `key.keep_only {realm_id, kids}` | admin | Deletes every key for the realm except the listed ones (used by finalise and crash recovery). |
| `key.list {realm_id}` | admin | Returns `[{kid, public_jwk, active}]` for every key the signer holds for the realm. |
| `realm.register {realm_id, issuer}` / `realm.drop {realm_id}` | admin | Registers or removes the issuer the signer will accept for this realm. `drop` deletes every key. Both are idempotent. |
| `ping` | any known uid | Liveness. |

**`sign {realm_id, kind, claims}`.** `kind` is `id_token` or `access_token`. The signer checks:
- the realm is registered and has an active key;
- `claims` matches the kind's exact claim schema (contract §4.5): the allowed keys, their types and their limits;
- `iss` equals the registered issuer for the realm;
- `iat` is within ±60 seconds of the signer's clock;
- `exp - iat` is no more than 300;
- `roles` has at most 64 entries;
- the whole claim set is no more than 4 KiB.

The signer sets the header itself (`alg`, `typ` from `kind`, `kid`), signs with the active key and returns the compact JWS. It cannot check that the user really signed in; that is `front`'s job (§2.7).

**Rate limits:** 20 signatures per second per `(realm, aud)`, burst 100; and 200 per second per realm. Over a limit, the signer refuses, logs it, and `health` reports `signer: "throttled"`, plus the warning `signer_throttled` on the affected realm, until 60 quiet seconds have passed.

**Connections:** the signer reads nothing from a uid that is not `front`, `admin` or its own, and answers it `unknown_caller` at once. Each of the three has its own share of open connections (`front` 64, `admin` 16, the signer's own uid 4), so one can't crowd out another; a connection beyond its share is answered `throttled` at once and closed. A request line is at most 64 KiB, so open connections hold at most a few MiB.

**Signer audit.** The signer writes one JSON line per signature to `keys/signer-audit.jsonl`: `at`, `realm_id`, `kind`, `sub`, `aud`, `jti` (if any), `kid`, `caller_uid`. Further signatures with the same `realm_id`, `kind`, `sub`, `aud`, `kid` and `caller_uid` within 10 minutes of that line are counted, not written one by one: when the 10 minutes are over, one summary line with the same fields, `at` set to the last of them, `window_start` set to the first line's `at` and `repeats` set to the count, is written. So an app refreshing in a loop costs a few lines per 10 minutes. When the signer stops, it writes the summary of every window still open. Signatures released but not yet in a line (the repeats of open windows, and the counts below) are also kept, per `realm_id`, `kind`, `kid` and `caller_uid`, in `keys/signer-audit.held.json`. The file is rewritten before a signature is released when that signature's `realm_id`, `kind`, `kid` and `caller_uid` are not in it yet, or when counts have left it for a line; a further signature of a key already in it is written within 250 ms. The file is flushed to disk every minute. A signer that finds signatures there when it starts writes `{"event": "audit.counts_restored", "signatures": n}` and then writes them as count lines (below), so a kill can lose at most the last 250 ms of repeats of keys the file already names, never a key. Retention is by time: the file rotates at 10 MiB into numbered generations (`.1` newest), a generation is deleted only once its newest line is more than 7 days old, and each deletion is logged with its first and last `at` and its line count. The budget is 64 files (640 MiB); the last 7 of them are reserved for count lines.

**When the audit is full, signing continues and detail gives way to counts.** Once the 57 files open to per-signature lines hold nothing older than 7 days, the signer discards nothing and refuses nothing. It counts signatures per `realm_id`, `kind`, `kid` and `caller_uid` in windows of one hour instead: the first signature of each window is still written in full, and the counts are written as lines with those fields, `window_start`, `at`, `repeats` and `"detail": "counts_only"`, at least every 10 minutes and when the window ends. Each line covers the signatures since the previous one. These go in the reserved files. Lines `{"event": "audit.counting_only"}` and `{"event": "audit.detail_resumed"}` mark when detail stopped and started again, and per-signature lines resume as soon as the oldest generation ages out. Ping reports `audit_counts_only`, and `health` shows the instance warning `signer_audit_counts_only` while it lasts. The trade-off is deliberate: the audit still counts every signature, but while it is full it no longer says which `sub` and `aud` each was for. Availability of sign-in for every realm wins over that detail, since one busy realm could otherwise stop signing on the whole box for up to 7 days. Count windows are few (one per realm, key and token kind), so the reserved files hold a week of them for about a hundred busy realms; if they fill as well, counts stay in the held file and are written once there is room. Per-signature lines never go into a reserved file: that is checked against the files on disk before every such line, so a restart does not reopen them. A write error refuses the signature being made and leaves every count and summary as it was, so a signature already released always ends up in a line. If the signer is killed instead of stopped, its next start writes the repeats and counts it held, short by at most the last 250 ms of repeats of keys already held; only a host crash can lose those of the last minute. Every line already written stays. The audit sits in the keys volume so that `front` can't touch it. Only host root reads it, for forensics, including incident recovery (§2.7).

**Memory hygiene.** Private keys live in `zeroize`-on-drop types. The signer never logs claims beyond the audit fields above.

### 2.5 Shared code layout

The workspace crates are listed here. The implementation may merge them, but not split them further without a reason.

| Crate | Responsibility |
|---|---|
| `nbm-types` | Ids, names, validated newtypes, error type with `{code, field, message, fix}`. |
| `nbm-jws` | ES256 compact JWS sign and verify, JWK and thumbprint. No I/O. |
| `nbm-store` | Per-realm schema, schema hashes, defensive open, migrations, queries, the configuration file format, the registry, journal staging (§4.3). |
| `nbm-journal` | Journal line format, chain hashing, staged-event parsing, the journal commit, intent records, replay. Used only by `nbm-admin`. |
| `nbm-signer` | The signer role. |
| `nbm-admin` | The admin role, the contract ops, the flusher, the maintenance tick, crash recovery, finalise. |
| `nbm-front` | The front role: HTTP, pages, OIDC, WebAuthn, gate. |
| `niobiumm` | The binary: argument dispatch and the mount checks. |

CI enforces with a `cargo tree` check that `nbm-front` depends on neither `nbm-signer`'s key-handling modules nor `nbm-journal`, nor on the configuration writer.

### 2.6 Maintenance tick (admin)

At start-up, before serving the socket, `admin` resumes every interrupted operation from its intent record (§10, §11), then flushes every realm. After that, the tick runs every 10 minutes for each `ready` realm, and every run is idempotent.
- **Purge expired rows:** codes, ceremonies, rate buckets, deny-list entries, sessions ended or expired more than 1 day ago (with their gate sessions), and dead refresh families older than 1 day.
- **Keep a `next` key** that has been published for at least 24 hours.
- **Rotate** once the active key is 90 days old and `next` has been published for at least 24 hours. This is a configuration op with an intent record (§10):
  1. `key.activate(next)`;
  2. the old active key becomes `retiring`;
  3. a new `next` is generated;
  4. the configuration is rewritten with the new key states, and `keys.rotated` is journaled.
- **Retire** keys that have been `retiring` for more than 24 hours: mark them retired in the configuration, then `key.delete`.
- **Flush** the journal (§4.3).
- **Check keys:** compare the non-retired public keys in the configuration with `key.list`. A mismatch sets `health.realms[].keys_consistent` to `false` and logs an error. Nothing is changed automatically.
- **Check signable admins:** count active realm admins with at least one passkey. If there are none, add the `no_signable_admin` warning to `health.realms[].warnings`.
- **Migrations** are not run by the tick. `admin` runs them at start-up, before it resumes interrupted operations, for every realm it lists, holding that realm's configuration and store locks; each migration is one transaction with `user_version` set inside it (contract §9.4). A migration that fails leaves the store at its old schema, still usable by the old binary, and does not touch the realm's generation witness. Admin then treats the realm as not ready (state `store_not_migrated`): socket ops answer `realm_not_ready`, never an SQL error, and health reports the state with the warning `migration_failed`, naming the realm and the migration's target version. Admin retries the migration at every start, and a successful retry makes the realm ready with no other action. `front` never migrates: it treats a store older than its binary as not ready (`store_not_migrated`, the `503` maintenance page), and re-reads the store's schema version on each request while that verdict stands, so it sees admin's migration without a restart. A restored snapshot older than the binary is migrated by `restore.finalise` (§11 step 5) before the realm comes back.
- **Check the journal head:** the journal line at the witness head's `seq` must exist and carry its `hash`. Otherwise `journal_head_ok` is `false` and an error is logged.
- **Check the registry** against the configuration files, and rebuild it if they differ.
- **Scan the data directory** for store files that name no known realm (`unknown_store` warning) and marker files that name none (ignored and logged) (§2.2).

It never purges disabled roles. That is `realm.prune`, which the control plane calls.

The journal flusher is not part of the tick. It polls every 2 seconds (§4.3).

### 2.7 What a compromise of front can and cannot do

`front` parses every byte from the internet, so it is the component most likely to be compromised. Assume an attacker runs code as `front`.

**It cannot:**
- read or use private keys (the keys volume is mounted only in `signer`);
- write configuration: clients, client secrets, redirect URIs, post-logout URIs, gate routes, roles, session lengths or public keys (read-only mount);
- write the journal (not mounted) or the witness (read-only mount);
- choose a journal line's `seq`, time or origin, or stage an event only `admin` may write. `admin` assigns `seq`, stamps `at` with its own clock and `origin` with where the line came from, and discards staged events outside `front`'s allowed list (§4.3). Whatever time or actor `front` claims is kept only as "claimed" detail;
- create a false journal gap, or make `admin` trust a forged snapshot head (§4.3, §11);
- reach the admin socket (not mounted);
- replace the signer socket (read-only mount), or impersonate the signer to `admin` (peer uid check);
- make outbound connections (its only network is the ingress network).

**While it is live, it can:**
- mint tokens for any user of any realm, because the signer checks the shape of a claim set, not whether the user really signed in. The signer's rate limits bound the volume, and the signer audit records every signature;
- read and write member data in every store: sessions, credentials, role assignments, realm-admin flags and invites. For example, it can plant a passkey on a realm admin's account. **That passkey survives fixing `front`**;
- create members through an app enrolment, with no admin involved. That is not a widening: it can already create users and plant passkeys (above), and an enrolment never grants realm admin;
- stage `front`-origin membership events, so a plain restore would replay a role assignment or realm-admin grant it planted;
- see client secrets as apps present them at `/token`, and every cookie;
- rewrite the store's `audit` table, so the audit is trustworthy only up to its last off-box export;
- plant triggers or views in a store, or symbolic links at free names in the data directory (a store's `-wal` or `-shm` name, say). `admin` detects them and takes the realm offline (§2.2); it doesn't run them. It can't swap an existing store for a link, since it can't rename or remove a file of admin's in the sticky store directory;
- hand `admin` a crafted database file aimed at SQLite's parser (the accepted residual in §2.2);
- deny service, for example by corrupting stores or forcing realms into `awaiting_finalise`.

**Recovery after a suspected compromise of `front`:**
1. Fix and redeploy.
2. Respond as usual through the admin socket: disable accounts, rotate secrets and keys, narrow configuration. These are `admin`-origin journal entries.
3. For each realm, find the last journal entry from before the incident. The journal is written only by `admin`, and its `at` comes from `admin`'s clock. The signer audit and the audit already exported off-box help find that point.
4. Restore a snapshot taken before the incident (contract §9.2).
5. Run `restore.finalise` with `replay_until_seq` set to that entry. After the cut, the `front`-origin events that grant access (`user.created`, `user.enabled`, `credential.added`, `role.assigned`, `realm_admin.granted`) are rejected. Everything `admin` wrote, and every reduction of access from either origin, is still replayed. So the operator's response survives, and nothing `front` granted during the incident does. The rejected entries are listed in a `journal.rejected` entry and stay rejected on every later restore (§4.5).

Finalise also ends every session, invalidates every client secret and replaces every key, so nothing `front` saw stays useful. People who really joined or added a passkey during the incident must be re-invited or add it again; the finalise result counts them.

## 3. Data model

All times are integer Unix seconds. Every secret-like value is stored as `sha256` (32 bytes). Names are indicative; the implementation fixes them.

### 3.1 The realm store (member and runtime data)

Everything here can be written by `front`. `admin` reads it only as untrusted input (§2.2).

| Table | Key columns | Notes |
|---|---|---|
| `meta` | `realm_id, data_generation, journal_head_seq, journal_head_hash, attested_head_seq, attested_head_hash, restore_epoch, store_schema, rate_salt` | One row. `user_version` mirrors `store_schema`. `journal_head_*` is written by `admin` after each journal commit (§4.3). `attested_head_*` is set only in a snapshot copy (§10) and is null in a live store. `restore_epoch` is null until the first finalise; `realm.status.finalised_at` reports it. |
| `config_copy` | `revision`, `json`, `written_at` | One row. Information only: nothing reads it (§2.2). |
| `users` | `user_id` (ULID), `user_handle` (16 random bytes, the WebAuthn user handle), `display_name`, `state` (`active`/`disabled`), `realm_admin`, `created_at`, `updated_at` | No email. `state` is never deleted. |
| `credentials` | `id`, `user_id`, `credential_id`, `passkey` (webauthn-rs serialised credential), `name`, `backup_eligible`, `backup_state`, `counter`, `created_at`, `last_used_at`, `flagged_counter_regression` | |
| `user_roles` | `user_id`, `role` | Kept while the role is disabled. Deleted when the role is purged or leaves the configuration. |
| `invites` | `invite_id`, `token_hash`, `roles` (JSON), `realm_admin`, `name_hint`, `for_user_id`, `created_by`, `created_at`, `expires_at`, `consumed_at`, `consumed_by_user`, `voided_at`, `client_id`, `enrolment_outcome` | An app enrolment (§5.1) is an invite with `client_id` set: `created_by` is that client id too, `realm_admin` is always 0, `for_user_id` is null, and `enrolment_outcome` (`new`/`existing`) is set when it is consumed. Enrolment rows are never redeemed at `/invite`, never listed in `member.list.pending_invites` or on the admin page, and never voided with a member's invites. They are voided when their client's secret is rotated with `revoke_previous`, and when an apply removes the client or its `enrolment`. The tick purges them one day after they expire or are consumed. |
| `sessions` | `session_hash`, `public_sid`, `user_id`, `created_at`, `last_seen_at`, `idle_expires_at`, `absolute_expires_at`, `auth_time`, `credential_id`, `amr`, `ended_at`, `end_reason` | |
| `codes` | `code_hash`, `client_id`, `redirect_uri`, `challenge`, `nonce`, `scope`, `session_hash`, `user_id`, `auth_time`, `amr`, `expires_at`, `enrolment` | Deleted on use. `enrolment` (`new`/`existing`) is set when the code completes an app enrolment, and becomes the `/token` response's `enrolment.outcome`. |
| `families` | `family_id`, `public_gid`, `client_id`, `user_id`, `session_hash`, `credential_id`, `offline`, `scope`, `created_at`, `idle_expires_at`, `absolute_expires_at`, `revoked_at`, `revoke_reason` | `session_hash` and `credential_id` record the session the family came from, for offline families too. |
| `refresh_tokens` | `token_hash`, `family_id`, `parent_hash`, `used_at`, `created_at` | At most three rows per family: the current token (`used_at` null, `parent_hash` the previous generation's), after a retry a second token of the current generation beside it (same parent), and, once it has rotated, the previous generation's token (`used_at` its rotation time). `created_at` holds the token's generation. `family_id` is the SHA-256, in hex, of the secret family id the tokens carry. |
| `deny_jti` | `jti`, `expires_at` | |
| `gate_sessions` | `cookie_hash`, `host`, `session_hash`, `created_at` | Validity comes from the realm session (contract §5.1). |
| `ceremonies` | `ceremony_hash`, `kind` (`register_invite`/`register_add`/`authenticate`/`reauthenticate`), `bound_cookie_hash`, `ip_key_hash`, `user_id` (if known), `invite_id` (if any), `state_blob` (at most 2 KiB), `expires_at` | Deleted on any finish. |
| `rate_buckets` | `key_hash`, `window_start`, `count` | Failure paths only (§13). IP keys are hashed with `meta.rate_salt`. |
| `journal_outbox` | `staging_id` (autoincrement), `event_json` | Journal events staged by `front` in the store's transaction (§4.3). No `seq`: `admin` assigns it. |
| `audit` | `seq`, `at`, `actor_kind`, `actor_id`, `event`, `target`, `source_ip`, `request_id`, `details` (JSON), `prev_hash`, `hash` | Append-only; never updated or deleted. |

Pending authorize requests, gate transactions and form tokens have **no** table. They live in MAC-protected cookies (§2.3).

**Store schema 2** (contract 2) adds `invites.client_id`, `invites.enrolment_outcome` and `codes.enrolment` (migration `app_enrolment`). **Store schema 3** adds the indexes `ceremonies (ip_key_hash, expires_at)` and `ceremonies (bound_cookie_hash, expires_at)` (migration `ceremony_key_indexes`), so a ceremony start counts the per-address and per-cookie caps from that key's rows alone. **Store schema 4** declares `credentials.id` `AUTOINCREMENT` (migration `credential_rows_not_reused`), so a removed passkey's row id is never given to a later passkey and a session or family that names it never comes to name another. Every row keeps its id. Migrations follow §2.6.

**Purging ended sessions.** `purge_expired` deletes an ended or expired session row only when no family that is still live (not revoked and not past its `absolute_expires_at`) names its `session_hash`. An offline family outlives its session, and its refreshed ID token still carries that session's `sid`, `auth_time` and `amr`, so the row stays while the family does. The cost is at most one session row per live offline family.

**Restore epoch.** Every validity check on sessions, families, codes, gate sessions, ceremonies and transaction cookies also requires `created_at >= meta.restore_epoch`. That is belt and braces next to the deletions finalise makes.

### 3.2 The realm configuration (`config/<realm_id>.json`)

One JSON document, canonical serialisation, written only by `admin` (§2.2). `front` caches it.

| Member | Contents |
|---|---|
| `realm` | `realm_id`, `slug`, `auth_host`, `issuer`, `display_name`, `idle_seconds`, `absolute_seconds`, `brand` (contract §6.21, exactly as applied), `revision`, `created_at` |
| `roles` | `[{name, state (active/disabled), disabled_at, created_at}]` |
| `clients` | `[{client_id, label, kind (app/gate), secret_hash, prev_secret_hash, prev_valid_until, secret_rotated_at, secrets_invalidated, redirect_uris, post_logout_redirect_uris, allowed_roles}]`. Exactly one `gate` client, which has no secret hashes. |
| `gate_routes` | `[{host, route_id, client_id, roles}]`, unique on `(host, route_id)` |
| `keys` | `[{kid, public_jwk, state (next/active/retiring/retired), created_at, activated_at, retiring_at, retired_at}]`. Public keys only. |

`revision` changes only as contract §6.5 says. It is 1 when the realm is created. Writes that don't bump it (a secret mint or rotation, a key state change) still rewrite the file.

## 4. The revocation journal

### 4.1 What it is for

A realm store can be replaced by an older copy: by a restore, a rollback, or a mistake. The journal is the record of every event that changes access. It lives **outside** the store, only `admin` writes it, it is shipped off-box as its own stream, and it is never restored together with the store. Replaying it onto an older store brings that store up to date on everything that reduces or changes access, including the configuration.

Every revocation (disabling or reinviting a member included) also moves the journal head that `admin` writes into the store and the witness, so putting back an older store alone (a data-only rollback) is detected (contract §9.1).

### 4.2 Format

- One file per realm (`journal/<realm_id>.jsonl`), plus `journal/instance.jsonl`. After a re-anchor, superseded files stay beside it as `<realm_id>.jsonl.superseded-<UTC stamp>` (§11).
- One JSON object per line, with canonical serialisation: sorted keys, no whitespace, UTF-8.

```json
{"jv":1,"seq":42,"at":1766140800,"origin":"front","realm_id":"rlm_…","event":"role.assigned",
 "subject":{"user_id":"01j…","role":"member"},"actor":{"kind":"front"},
 "details":{"claimed":{"at":1766140799,"actor":{"kind":"user","id":"01j…"}}},
 "prev":"<hex hash of the previous line>","hash":"<hex>"}
```

- `hash` = `sha256(prev_hash_bytes || canonical_json(line without "hash"))`.
- **`admin` sets `seq`, `at` and `origin`.** `at` is `admin`'s clock when the line is appended. `origin` is `front` for a staged event and `admin` for a line `admin` built itself.
- On an `admin`-origin line, `actor` is the socket's actor or `system`. On a `front`-origin line, `actor` is `{"kind":"front"}`, and whatever `front` claimed (its time, the acting user) is kept only in `details.claimed`.
- `seq` is contiguous within a file. A realm journal's first line is `realm.created` with `seq` 1 and `prev` of 64 zeros, or, after a re-anchor, `journal.started` (§11).
- No line ever holds a secret, a token, a code, an invite token, a key or a secret hash.

**Realm journal events and their replay effect.** Replay (§4.5) applies each entry in order. If its subject doesn't exist in the store, the entry is skipped and counted.

| Event | Subject | Origin | Replay effect |
|---|---|---|---|
| `realm.created` | `slug`, `auth_host` | admin | None. The instance journal is the authority on which realms exist. |
| `realm.applied` | `revision`, `config` | admin | `config` is the complete resulting configuration (§3.2), the gate client included, without secret hashes or keys. Replay **replaces** the configuration with it: clients and roles absent from it are removed, and the assignments of a role it removes or creates are deleted (a created role starts with none, as in the live apply). Clients created after the snapshot come back with their original `client_id` and invalidated secrets. |
| `user.created` | `user_id` | front | None. Counted when the user isn't in the store: "N users joined after this backup and must be re-invited". |
| `user.disabled` / `user.enabled` | `user_id` | either | Sets `state`. |
| `user.reinvited` | `user_id` | either | Deletes every credential of the user. |
| `credential.added` | `user_id`, `credential_id` | front | None. Counted when the credential isn't in the store: a passkey added after the backup must be re-added. |
| `credential.removed` | `user_id`, `credential_id` | front | Deletes that credential. |
| `role.assigned` / `role.unassigned` | `user_id`, `role` | front | Adds or removes the assignment (skipped if the role isn't in the working configuration at that point of the replay). |
| `realm_admin.granted` / `realm_admin.revoked` | `user_id` | front | Sets `realm_admin`. |
| `role.purged` | `role` | admin | Deletes the role's assignments and removes it from pending invites. The matching `realm.applied` removes the role itself. |
| `session.ended` | `user_id`, `sid` | either | None (detection only). `front` stages it when a session ends. `member.disable` and `member.reinvite` write none: their one `user.disabled` or `user.reinvited` line stands for every session, family and invite they end, with the counts in its `details` (`sessions_ended`, `families_revoked`, `invites_voided`, and for a reinvite `passkeys_removed`). |
| `signout.everywhere` | `user_id` | front | None (detection only). |
| `family.revoked` | `gid`, `reason` | either | None (detection only). `front` stages it for `/revoke` and reuse detection; `admin` writes none: when `realm.apply` removes a client (`client_removed`) or leaves it with no redirect URIs, which removes its secret (`secret_rotated`), or `client.rotate` revokes families (`secret_rotated`), it revokes them in one step and journals the count instead: `details.families_revoked` on that client's `client.secret_rotated` line, and `details.clients_removed` on the apply's `realm.applied` for removed clients. The realm admin page's disable and reinvite stage only their `user.disabled` or `user.reinvited`, which stands for every holding they end. |
| `jti.denied` | `jti` | front | None (detection only). |
| `invite.voided` | `invite_id` | either | None (detection only). |
| `client.secret_rotated` | `client_id` | admin | None (detection only). |
| `keys.rotated` | `active_kid` | admin | None (detection only; finalise replaces keys anyway). |
| `snapshot.taken` | `generation_sha256`, `head` (`seq`, `hash`) | admin | None. Finalise requires it before trusting a snapshot's attested head (§11). `generation_sha256` is the SHA-256 of the copy's fresh `data_generation`. |
| `journal.refused` | `count`, `reasons` | admin | None. Records staged events `admin` discarded (§4.3). |
| `restore.finalised` | `restore_epoch`, `snapshot_head` | admin | None. |
| `journal.rejected` | `after_seq`, `rejected` (a list of `seq`, at most 65,536 per cut) | admin | None itself. Every later replay skips the listed entries and every `front`-origin access-granting entry after `after_seq` and before this entry (§4.5). |
| `journal.started` | `superseded_file`, `superseded_last_seq`, `superseded_last_hash` | admin | None. The first entry of a fresh journal after a gap or a missing journal (§11). |

**Events `front` may stage:** `user.created`, `user.disabled`, `user.enabled`, `user.reinvited`, `credential.added`, `credential.removed`, `role.assigned`, `role.unassigned`, `realm_admin.granted`, `realm_admin.revoked`, `session.ended`, `signout.everywhere`, `family.revoked`, `jti.denied`, `invite.voided`. Every other event is `admin`-only.

**Access-granting events:** `user.created`, `user.enabled`, `credential.added`, `role.assigned` and `realm_admin.granted`. After a `replay_until_seq` cut, the `front`-origin ones are rejected (§4.5). Every other event is a reduction or neutral.

**Detection-only entries** change nothing on replay. They exist so that every revocation moves the journal head: ending a session, "sign out everywhere", revoking a family (reuse detection, `/revoke`, a client mismatch, client removal), denying an access token, voiding an invite, rotating a client secret and rotating keys. A data-only rollback after any of them is detected.

**Not journaled:** creating sessions, codes and families; session expiry; and **refresh-token rotation** (journaling every refresh would dominate the journal's volume). The residual risk: a raw data-only rollback on the same box, which needs root, can revive refresh tokens that were used (rotated) but not otherwise revoked since the copy was taken. A token issued after the copy is of a newer generation than the revived family's, so it is refused with `invalid_grant`.

**Instance journal events:** `realm.created {realm_id, slug, auth_host}` and `realm.tombstoned {realm_id, slug}`. Only `admin` writes them, directly. Together they define the set of realms (§2.2).

### 4.3 Write path (single writer, crash-safe ordering)

**`front` stages.** In the same `BEGIN IMMEDIATE` transaction as the change it records, `front` inserts one `journal_outbox` row per event: `event_json` = `{event, subject, claimed_at, claimed_actor}`. It allocates no `seq`. After the commit it touches the empty marker file `data/outbox-pending/<realm_id>`.

**The journal commit** is the only way a line enters a realm journal. `admin` runs it, holding the realm's op lock and an exclusive `flock` on the journal file, both for a plain flush and inside every journaled admin op (§10):
1. `BEGIN IMMEDIATE` on the store, then re-check `schema_version` (§2.2). `front`'s writes now wait.
2. Read outbox rows in `staging_id` order: at most 256 rows and 256 KiB per commit, so one commit's memory stays small. A larger outbox is journaled in several commits. A plain flush commits until the outbox is empty. An admin op first flushes until what is left fits one commit, so its own lines always follow every row staged before it. Parse each as untrusted JSON of at most 4 KiB: the event must be in `front`'s allowed list, its subject must match that event's field schema exactly, and every id must be well-formed. An accepted row becomes a `front`-origin line. A refused row is counted, with a short reason.
3. For an admin op, make the op's store changes in this transaction.
4. Build every line in memory, in this order: the accepted `front` lines; one `journal.refused {count, reasons}` if anything was refused; then the op's own `admin`-origin lines. Number them on from the journal's own head, which `admin` reads from the file and caches (**never** from the store). Stamp `at` and `origin`, and chain the hashes.
5. Write the intent record (§10), holding the head before this commit, the exact lines, and the consumed `staging_id` values.
6. Append the lines, then `fsync` the file.
7. In the store transaction, set `meta.journal_head_*` to the new head and delete the consumed outbox rows. Commit.
8. Write `witness/<realm_id>.head` (`seq`, `hash`) atomically: temp file, fsync, rename, directory fsync.
9. Remove the intent record.

`admin` never re-reads its own lines from the store.

**Journal quota.** Each realm journal has a quota: the realm limit `journal_quota_mib` (§13), 1 GiB unless the owner sets it. Past it, `admin` keeps `witness/<realm_id>.journal-full`, and while that marker exists `front` refuses changes that grant access. `front` also refuses them while the realm's outbox holds 2,048 rows or more. Changes that remove access are always staged, and `admin` journals every staged row and every op whatever the journal's size, so `member.disable` and the other revocations always work. While the realm's journal is held (over its quota, or its filesystem under the floor below), the detection-only events `front` stages (`session.ended`, `signout.everywhere`, `family.revoked`, `jti.denied`, `invite.voided`) are counted instead of journaled one by one: each commit adds one `journal.refused` line whose reasons are `held_<event>` with the counts, so what a member or app can repeat at will adds at most one line per commit. The flusher's flush (the one `front`'s markers drive) whose rows would all be counted leaves them staged until the newest journal line is 60 seconds old or a full batch is waiting, so one count line covers the interval; every other flush (the tick, `journal.export`, start-up, shutdown, an op) journals them at once. A `user.reinvited` repeated for one member in a commit, with no `credential.added` for them between, is counted too (`held_user_reinvited`), and the admin page stages no `user.reinvited` for a reinvite that removed no passkey while the journal is held: replaying it would remove nothing. The store change itself has already happened, and these events have no replay effect (finalise ends every session, family and token and voids every pending invite anyway), so what is lost while held is only the per-event detail of which `sid`, `gid`, `jti` or invite ended; the count line still moves the head on every commit. Every event with a replay effect is still journaled as it is, and health's `journal_refused` warning ignores these counts. Health warns from three quarters of the quota. A journal never shrinks, so the operator's remedy for a realm over its quota is to find what grew it (`journal.export`; the lines name the member or app), stop that, and raise `journal_quota_mib` with `realm.apply`. `admin` re-reads the quota when the apply commits, so grants resume at once.

**Journal space.** `admin` checks the free space of the journal and witness filesystems every 2 seconds and before every journal commit. Under 1 GiB on either (or when it can't be measured) it keeps `witness/journal-space-low`, and while that marker exists `front` refuses changes that grant access in every realm, exactly as for a realm over its quota. Health reports the instance warning `journal_space_low`. Changes that remove access, and every admin op, still go through. To keep room for them when something else fills the filesystem, `admin` holds `journal/space-reserve`, 64 MiB of zeros, from when free space first falls under 4 GiB (a roomy filesystem needs none): it deletes the file once free space is under 64 MiB, only just before an admin op's journal commit or before recovery finishes an interrupted commit (never for a plain flush of staged rows), and writes it again once free space is back between 1 GiB plus 64 MiB and 4 GiB. A plain flush of staged rows stops while free space is under 128 MiB (twice the reserve) and leaves the rows staged in the store, so the room kept for ops is never spent on them. A key change journals the rows waiting before it under the same rule, and stops journaling them under 128 MiB. The tick's scheduled rotation then writes no intent and is refused with `conflict`; the tick logs this and retries it on every tick while it is due. An operator's `keys.rotate`, and the tick's retirement and pruning (which write no journal line of their own), go ahead instead: a key change's line commutes with every staged row, so its commit journals at most one batch (256 rows or 256 KiB) of them ahead of its line and leaves the rest staged. Any other op journals the rows waiting before its own lines only while free space stays at or above 64 MiB, asked before each batch past the first: when more than one batch would still be waiting, the op is refused with `conflict` and the rows stay staged; an op with at most one batch waiting commits whatever the free space. The ops that remove access (`member.disable`, `member.reinvite`, and every `client.rotate`, which always drops the older previous secret) release the reserve first, and the rows waiting before them are journaled down to 16 MiB free instead of 64 MiB, so the owner can still remove a member on a nearly full filesystem; with more than one batch still waiting at 16 MiB, they too are refused. The operator's remedy is to free space on that filesystem, or grow it. Grants resume on `admin`'s next check, within seconds, with no restart and no op.

**Refused staged events** are discarded (deleted in step 7), recorded by the `admin`-origin `journal.refused` entry, and reported in `health` as the realm warning `journal_refused`. They **never** take the realm offline.

**When `admin` flushes:**
- when its poller sees a marker. It stats `data/outbox-pending/` every 2 seconds and opens no store to do so. It deletes the marker before flushing, so a touch during the flush isn't lost. A marker name that doesn't match the `realm_id` pattern, or names no known realm, is ignored and logged;
- inside each of its own journaled ops;
- on every tick;
- at start-up, after resuming interrupted operations;
- before `journal.export` and inside `export.snapshot`;
- when it stops (`front` stops first): each ready realm within 3 seconds, all within 20 seconds of the stop signal. Then each realm whose flush finished gets one attempt, that never waits, to fold its `-wal` into its main file, all by 22 seconds after the signal, and only with 5 seconds left and beside a `-wal` of at most 16 MiB; a realm not folded is logged by name, and the next start reads its frames. With the runtime's 4 seconds for blocking work still running, `admin` exits within 26 seconds of the signal.

**Crash safety.**
- `front` commits a change and its staged event together, so a crash of `front` never loses an event.
- If `admin` stops during a journal commit, it finishes from the intent record at start-up. It makes the journal end with exactly the recorded lines: it truncates a torn final line, appends any recorded line that is missing, and never appends one twice. Then it completes steps 7-9 (§10).
- At start, `admin` cuts a final partial line off `instance.jsonl` (no trailing newline, after the last verified line: an append that never completed, so never a committed line) and logs the offset it cut at. Any other damage to `instance.jsonl` still stops start-up.

**Consequences:**
- The store's `journal_head` can be behind the journal file (a crash between steps 6 and 7, finished from the intent) or ahead of the witness head (a crash between steps 7 and 8, while the intent is open and records that head as one of its lines). Neither looks like a rollback. Any other head, ahead of the witness head or at its `seq` with another `hash`, was not written by `admin`, and it can't tell the live store from an older copy, so the realm goes to `awaiting_finalise`.
- An older store put back has an older `journal_head`, so the realm goes to `awaiting_finalise` (contract §9.1). `front` can check this itself, because it mounts the witness read-only.
- `front` can move its store's `journal_head` forward or back, which takes only its own realm offline: a copy of that store, put back later, never reads as current. It never assigns a `seq` and never writes the journal.
- `health.realms[].journal_pending` is the number of outbox rows. It should be 0 within seconds.

**Putting a realm in `awaiting_finalise`** (used for `store_schema_tampered` and a failed restore check, never for a refused staged event). `admin` renames `witness/<realm_id>.gen` to `<realm_id>.gen.refused-<UTC stamp>`. Every process then sees a missing witness (contract §9.1), and only `restore.finalise` brings the realm back.

### 4.4 Off-box

`journal.export` flushes, then copies every journal under its lock (contract §6.18). The control plane ships the copies off-box as their own stream, retains them per contract §6.18 (the latest verified-extending copy, plus the last copy before each re-anchor), and keeps the latest `(last_seq, last_hash)` for each realm off-box as the `expected_journal_head` for a later restore.

On a rebuilt box, the control plane puts back the newest copies before finalise (contract §9.2). Finalise verifies the chain from the file's first line.

Each copy is the raw prefix of complete lines, byte for byte. `last_seq` and `last_hash` are read from its last complete line without verifying the chain, so a damaged journal is still exported; the control plane's extension check is the detector. Before copying, `journal.export` flushes each ready realm. It skips that flush for a realm that is not ready, has an open intent, or is refused, and when the realm's journal itself is unreadable (corrupt, too new, torn or holding an unreadable record); the skip shows only as an admin log line, with no per-file flag in the reply. Every other flush failure refuses the op. A file is never overwritten: a name collision within one second is refused, and files this call already published are removed.

### 4.5 Replay

Finalise replays the realm journal onto the restored store (contract §9.3 step 7):
1. **Find the start:** the snapshot's verified attested head (§11). Normally it is in the current file. If it is in a superseded file, reached by following `journal.started` links back, finalise has already treated that as a gap, which needs `accept_journal_gap` (§11 check 3), because the revocations between that file's end and the re-anchor are unknown.
2. **Collect rejections:** the `seq` lists of every `journal.rejected` entry in the files read.
3. **Walk forward** from the entry after the attested head, in order. Where a superseded file ends, continue in the file whose `journal.started` names it. Skip, and count as skipped, every entry a `journal.rejected` lists.
4. **The working configuration** starts as the last `realm.applied` at or before the attested head. If there is none, it starts empty.
5. **Apply** each entry per the table in §4.2.
6. **With `replay_until_seq`**, an entry after the cut is rejected (not applied, and counted as rejected) only if its origin is `front` and it is access-granting. Every `admin`-origin entry, and every reduction of access, still applies. Finalise then appends `journal.rejected {after_seq: replay_until_seq, rejected: [<each rejected seq>]}`, even when nothing was rejected (the cut is recorded either way), split into several such entries of at most 4096 seqs each.

Rules the steps above rely on:
- **An unknown start replays nothing.** If there is no verified attested head, or no journal, the operator has confirmed with `accept_journal_gap` that revocations can't be re-applied. The configuration is then the last `realm.applied` in the reachable history, or `requires_apply` if there is none. Only the counts that need no walk are reported (`sessions_ended`, `secrets_invalidated`, `keys_retired`); the others are 0.
- **Rejection comes first.** An entry after `replay_until_seq` whose origin is `front` and that grants access is rejected before its subject is looked at. Entries that any `journal.rejected` in the history lists are skipped and counted as skipped. Only this call's rejections go into the new `journal.rejected`.
- **A missing subject is skipped.** An entry whose user (or, for `credential.removed`, credential) is not in the store is skipped and counted. So is a `front`-origin `credential.added` or `credential.removed` whose `credential_id` is not canonical base64url: it names no stored passkey. Admin refuses such an id when it is staged (`bad_subject`); an `admin`-origin one fails the replay. `role.assigned` applies only for a role in the working configuration. `realm.applied` replaces the working configuration and deletes the assignments of roles it no longer lists.
- **Journal lines from an abandoned finalise stay.** The seal commit writes ahead of the store, so lines it appended before the finalise was abandoned remain in the journal, and they bind every later replay.

## 5. Passkey ceremonies

**Common to all ceremonies:**
- RP ID = `auth_host`, origin = `https://<auth_host>` (exact), RP name = the realm's display name.
- User verification: **required**. Resident key: **required**. Attestation: `none`.
- Algorithms: webauthn-rs defaults (ES256, EdDSA, RS256). RS256 is kept because Windows Hello uses it.
- **Ceremony state** is stored server-side in `ceremonies`. It is keyed by the hash of a random id, bound to the hash of the browser's pre-auth cookie (`__Host-nbm-pre`) or realm session cookie, records the IP key's hash, and lasts 5 minutes. A start that would store more than 2 KiB of state is refused.
- **Starting a ceremony** is the one store write an anonymous request may cause (§13). The start runs in one `BEGIN IMMEDIATE` transaction that enforces the caps: by default at most **200** open ceremonies per IP key (an event can put hundreds of people behind one address), **3** per pre-auth cookie, and **20,000** per realm; the per-IP and per-realm caps are realm settings (§13). Over a cap, the answer is `429`.
- **Every finish** runs in one `BEGIN IMMEDIATE` transaction:
  1. Delete the ceremony row (`DELETE … RETURNING`), requiring the bound cookie's hash to match.
  2. Verify the WebAuthn response.
  3. Re-check that the user is `active`. For add-passkey and recent authentication, also re-check that the session is live. For an invite, consume the invite (§5.1).
  4. Write the effects, stage the journal events, and commit.

  If any step after step 1 fails, everything except the deletion (and the failure count, §13) is rolled back, through a savepoint after step 1. A retry needs a new start.

  A request refused as malformed before the ceremony lookup is not a finish attempt: the ceremony stays live and nothing is counted. That covers a request of the wrong shape, a `display_name` that breaks the text rule, and a credential whose `credProps.rk` is `false`. The `Origin` check and the form token still apply to it.
- **Disable and reinvite** delete every ceremony the user has in progress, in the same transaction (contract §6.13, §6.14). The re-check in step 3 catches a finish that races them.

### 5.1 Redeeming an invite and enrolling

1. The invite page is `GET /r/<realm>/invite`. The token is in the fragment, so the page's script reads it and calls `POST /r/<realm>/invite/start` with `{token}`.
2. The server looks up `sha256(token)`. Anything other than one live invite (unknown, expired, consumed or voided) gets **one uniform answer**: "This invitation link isn't valid any more. Ask whoever sent it for a new one." Failures count towards the per-IP invite limit.
3. For a valid invite, the server starts a registration ceremony.
   - For a new user, the user handle is generated now and the user id is reserved.
   - For a reinvite (`for_user_id`), it is the existing user's handle.
   - The page shows the display name field, pre-filled from `name_hint` or the existing name.
4. `POST /r/<realm>/invite/finish` with the credential and display name. **In the finish transaction:**
   - consume the invite (`UPDATE … SET consumed_at=… WHERE token_hash=? AND consumed_at IS NULL AND voided_at IS NULL AND expires_at>now RETURNING …`; zero rows means the uniform failure);
   - for a new user, create the user; for a reinvite, require the user to be `active` (otherwise the uniform failure). **Redemption never changes a user's state**;
   - store the credential;
   - apply the invite's roles and realm-admin flag (staged as `user.created`, `credential.added`, `role.assigned` and `realm_admin.granted`);
   - start a realm session.

   Any failure rolls back everything but the ceremony deletion. A user never exists without a credential.
5. The browser is redirected to the account page, which offers "Go to <app>" links when the realm has exactly one client with a single obvious home. Otherwise it shows "You're set up. Go back to the app you were using."

A disabled user can't be reinvited (contract §6.14), and disabling a user voids every pending invite bound to them, including a reinvite (contract §6.13). Disabling or reinviting a member also voids the pending invites they created from the admin page, and so does removing their realm-admin flag: an invite lasts only as long as its creator could still create it.

**App enrolment** (contract §4.3, §4.10) reuses this ceremony. An app's server creates the enrolment at `POST /r/<realm>/enrol`, which stores an invite row with `client_id` set (§3.1) and returns the `nbmen_` token once. The browser brings the token to `/authorize` with the `enrolment` parameter; authorize resolves it without consuming it, detaches the token from the row (its stored hash is replaced, so the token is accepted once), keeps only the invite id in the sealed authorization transaction, and sends the browser to `GET /r/<realm>/enrolment`. The page and its endpoints (`/enrolment/…`) find the enrolment through that transaction only, so the token never reaches the page. Every refusal (unknown, expired, consumed, voided, another client's, a client that no longer has `enrolment`) is one uniform answer.
- **Create a passkey:** the invite ceremony above (`register_invite`), keyed from the transaction. The finish consumes the enrolment for the new member with outcome `new`.
- **Sign in with an existing passkey:** the discoverable sign-in (§5.2) with the claim in its finish transaction. The enrolment is consumed for that member with outcome `existing`, and its roles are added, never removed. A browser that already holds a live session can instead continue as that member with no ceremony, unless the request needs a fresh one (confirm mode, §7).
- **Cancel:** back to the app with `access_denied` and `state`. The token was accepted once already, so the app sends the user back with a new enrolment.

At consumption the roles granted are the enrolment's roles ∩ the client's current `enrolment.roles` ∩ the active roles, and realm admin never. When the configuration's revision moved while the request was in flight, the grant is judged again against the client's `enrolment.roles` in the revision now in force, and a role it no longer lists refuses the finish with `realm_not_ready` (retryable; nothing is consumed). The paths stage only the existing events (`user.created`, `credential.added`, `role.assigned`), claimed by the member; there is no `invite.created` journal event (§4.2 is unchanged): admin and page invites aren't journaled either, the event would have no replay effect, and a new event name is one no earlier binary can parse. The audit rows `enrolment.created` and `enrolment.consumed` record app enrolments instead (§12). A finish that finds the enrolment gone inside its transaction (another finish consumed it, or it expired) is undone like any failed ceremony and answered with the uniform refusal; for the existing-member sign-in that includes the new session, recorded as `signin.failed` with reason `enrolment_gone`.

### 5.2 Signing in

- `GET /r/<realm>/sign-in` is reached from authorize when there is no usable session. The pending request is in the `__Host-nbm-authz-<realm>` cookie (§7). The page embeds that transaction's id.
- The page starts a discoverable authentication with conditional UI (passkey autofill) and also shows a "Sign in with a passkey" button for a modal prompt.
- Finish, in the finish transaction:
  1. Delete the ceremony.
  2. `identify_discoverable_authentication` gives the user handle and credential id.
  3. Look up the user **by handle within this realm**. A handle from another realm simply isn't found.
  4. Check that the user is `active`. This runs before the credential is loaded and verified, so a refusal for an unknown, disabled or wrong-realm member takes the same time (R30).
  5. Load the credential **for that user**.
  6. `finish_discoverable_authentication`.
  7. Update the counter and flags.
  8. Create the realm session, recording the credential.
  9. Continue the authorize transaction from the cookie. If the cookie now holds a different transaction id (a newer authorize for this realm in another tab replaced it), the session stands, and the answer is `409 signin_replaced`: "This sign-in was replaced by one started in another tab. Go back to the app and try again." If the cookie has gone (it expired), the session also stands, and the answer is `409 signin_stale`: "This sign-in took too long to finish. Go back to the app and try again." Both answers still set the session cookie.
- **Failures:** one page for all of them: "That passkey didn't work for <display name>. If you've lost access, ask an administrator of <display name> to send you a new invitation." Unknown credential, disabled user, wrong realm and verification failure all get this same answer. The specific cause goes only into the audit record and the server log.
- **Counter regression:** refuse with the same page, write a `credential.counter_regression` audit record, and flag the credential. The account page shows it as "This passkey reported something unusual. If you didn't just copy it to a new device, remove it."

### 5.3 Adding a passkey (signed in)

- The account page offers "Add a passkey on this device".
- It requires a live session and a recent authentication (§6.3).
- It runs a registration ceremony bound to the session cookie, with `exclude_credentials` set to the user's existing credentials.
- Its finish re-checks that the user is `active` and the session is live, then stores the passkey, stages `credential.added`, and writes an audit record.

### 5.4 Renaming and removing a passkey

- **Rename:** names are 1-64 characters, NFC-normalised, with no control characters and no bidirectional or invisible layout characters.
- **Remove** requires recent authentication (§6.3), and is refused for the user's last passkey ("This is your only passkey. Add another one first, or ask an administrator to send you a new invitation.").

  In one transaction, removing a passkey:
  - deletes the credential;
  - ends every realm session whose `credential_id` is that credential, together with their gate sessions;
  - revokes **every refresh family that came from that credential**, session-bound and offline alike;
  - stages `credential.removed`;
  - writes an audit record.

  Offline families that came from the user's other passkeys are kept. "Sign out everywhere" ends them too.

## 6. Sessions

### 6.1 The realm session

- **Created** by a successful sign-in or enrolment. The cookie is `__Host-nbm-s-<realm>`, where `<realm>` is the slug (contract §7). The value is 256 bits; the store keeps its hash, a separate random `public_sid`, and the credential used.
- **Every refresh family** records the session and the credential it came from (§3.1).
- **Expiry:**
  - `idle_expires_at = last_seen + idle_seconds`, where `last_seen` updates at most once a minute per session (to limit writes) on:
    - any request to the realm's pages;
    - an authorize;
    - a refresh of a session-bound family;
    - a gate check;
  - `absolute_expires_at = created + absolute_seconds`. It never moves.
- **At most 64 live sessions per member.** Opening one more ends the member's oldest live sessions (reason `superseded`, at most 16 in one sign-in), so what a member holds stays bounded however often they sign in.
- **At most 128 working refresh families per member and client.** A code exchange past it removes the member's least recently used families for that client, with their tokens (at most 16 in one exchange; a family's last use is its latest rotation, or its creation before its first refresh, for both kinds of family), so what a member holds stays bounded however often an app exchanges codes.
- **Ends** on: sign-out (end-session, gate sign-out, or the account page), "sign out everywhere", disable, reinvite, removal of the credential it was made with, a newer sign-in by the same browser or past the per-member limit, idle or absolute expiry, or finalise. A session whose credential no longer exists is not live, even before something ends it.
- **Ending a session** ends its session-bound families and gate sessions in the same transaction. An explicit end (not expiry) stages `session.ended`.
- **Gate sign-out** (`/__boxmunge/gate/signout` on a protected host) ends the realm session behind the gate session, not only the gate session, through the same function as the account page's sign-out: the session, its session-bound families and every gate session of it, with `session.ended` staged. A `GET` shows a confirmation page and writes nothing, so a cross-site link cannot end a session; with no live gate session it shows "You're not signed in" and a link to `/`, and sets no cookie. The `POST` needs this host's `Origin` and exactly one form token bound to the gate cookie (§2.3); any failure is the `403` page and nothing ends. On success it clears the gate cookie and answers `303` to `/`. A `POST` whose gate session is already gone clears the cookie and answers the same `303`.
- **End-session with a valid `id_token_hint`** ends the session only when the browser presents this realm's session cookie and it is the session the hint's `sid` names. Otherwise it shows the confirmation page (contract §4.8).

### 6.2 Sign out everywhere

This is on the account page for the member, and on the admin page for a member when used by a realm admin. It ends every session and every family the user has, **including offline families**, plus every gate session. It stages `signout.everywhere` (detection only) and writes an audit record.

### 6.3 Recent authentication

These actions require `now - auth_time <= 900`:
- realm-admin writes;
- removing your own passkey;
- adding a passkey.

Otherwise the page runs an authentication ceremony (`reauthenticate`) bound to the session cookie and restricted to the current user's credentials (`allow_credentials`), then continues. Its finish re-checks that the user is `active` and the session is live. On success, the session's `auth_time` is updated, and so is its `amr`, from the passkey just used (`hwk` or `swk`, §7), in the same write. The session's credential binding (`credential_id`, and so its families) does not change.

## 7. OIDC behaviour

The contract (§4) fixes the wire behaviour. This section covers the decisions behind it.

- **Realm state.** A realm that isn't `ready` answers `/authorize` and every other `/r/<realm>/*` path with the `503` maintenance page, and never redirects (contract §4.3). Token, userinfo and revoke return `503`.
- **Parameters.** Unknown authorize parameters (`login_hint`, `ui_locales`, `acr_values`, `display` and so on) are ignored. Only those contract §4.3 lists are refused.
- **Authorize transaction.** A valid authorize request with no usable session is not stored. `front` puts the validated request (client, redirect URI, scope, state, nonce, code challenge, prompt, max_age, a transaction id) into the MAC-protected `__Host-nbm-authz-<realm>` cookie (§2.3), valid for 600 seconds, and sends the browser to the sign-in page. After sign-in, the cookie is checked, resumed and cleared.
  - The cookie is named per realm, so realms sharing an auth host don't overwrite each other's pending requests. Within one realm, a browser has one pending authorize at a time; a newer one replaces the older (§5.2).
  - The cookie value may not exceed 3,800 bytes. A request that doesn't fit (in practice, a very long `state` and `nonce` together) gets `invalid_request` ("The sign-in request is too large.") by redirect, because the client and redirect URI are already validated.
- **`max_age`:** when `now - auth_time > max_age`, a ceremony is required (or `login_required` under `prompt=none`). The check runs again when a pending transaction completes, so a session that aged past `max_age` while the request waited gets confirm mode first. A session authenticated in a later second than the transaction began was authenticated for it and always satisfies it, however long `continue` takes; `max_age=0` is judged as `prompt=login`.
- **`prompt=login`:** always a ceremony. The realm session is kept, and `auth_time` is updated.
  - **Confirm mode.** When a pending authorization needs a fresh ceremony (`prompt=login`, or `max_age` exceeded) and the browser holds a live session, the sign-in page runs in confirm mode: the recent-authentication ceremony (`/account/reauth/start|finish`, bound to the session cookie) for the signed-in member, which updates `auth_time`, then `authorize/continue`. A normal sign-in would supersede the session (§5) and so end every session-bound family of the member's other apps. Continue accepts such a transaction only from a session whose `auth_time` is not older than the transaction (nor than the authentication it refused). Without a live session, the normal sign-in runs.
  - **The same-second rule.** `auth_time` has whole-second granularity, so the authentication a transaction refused is remembered as `min_auth = auth_time + 1`: only a ceremony in a later second satisfies it. `max_age=0` is treated like `prompt=login` and always needs a fresh ceremony. A confirm that lands in the same second as the authentication it replaces is sent back to confirm once; the next press, a second later, passes.
  - **`amr` follows the confirmation.** The ID token's `amr` describes the ceremony its `auth_time` describes: confirm mode sets the session's `amr` from the passkey used to confirm (§6.3), so a member who signed in with a device-bound passkey and confirmed with a synced one gets `swk`.
- **Roles in tokens:** `user_roles ∩ client.allowed_roles ∩ active roles`, sorted, with the last two taken from the configuration. The gate uses the same intersection, but computes it against the route's roles.
- **No consent.** Every client is owned by the box owner, and every realm member may use every member app by default.
- **Error pages** never echo raw parameters, apart from the client's display label. They always say what to do: "This app's sign-in link is broken (unknown redirect address). Tell whoever runs <app label>."
- **Client secret check:** constant-time comparison of `sha256(secret)` against the current hash and, while within its grace period, the previous hash. If `secrets_invalidated` is set (after finalise), authentication fails with a log line telling the operator to rotate.
- **The gate client** has no secret. At `/token` and `/revoke` it is always `invalid_client`, whatever is presented.
- **No `Origin` or form token** on `/token`, `/revoke` and `/userinfo` (§2.3).
- **Code exchange** order:
  1. Consume the code (`DELETE … RETURNING`).
  2. Authenticate the client.
  3. Compare the client, `redirect_uri` and PKCE.
  4. Check that the session is still live and the user active.
  5. Create the family (recording the session and credential) and the refresh token.
  6. Sign the tokens.

  Any failure after step 1 leaves the code consumed. A client mismatch also revokes any family that was created from the code, although none exists before step 5. This is checked, so the test covers the defect class.

  Steps 1 and 4–5 commit before step 6, so the store lock is never held across a signer call. If signing fails (the signer is unreachable, refuses, or answers without a token), a second transaction revokes the new family with reason `not_delivered`, which stages no journal event because nothing was delivered, and the answer is `503 temporarily_unavailable`. The code stays consumed.
- **Refresh grant** order:
  1. The cheap throttles run first, then client authentication, then **one** store transaction, then signing. A wrong secret never touches the token: unlike a code, a refresh token is not consumed before the client authenticates, so a third party guessing secrets cannot burn a client's tokens.
  2. Inside the transaction, every refusal is `invalid_grant` with one fixed description, in this order. A token carries its family's secret id (128 random bits), its generation and 96 random bits; the store finds the family by the SHA-256 of the id. A token that is malformed, of an unknown family or of one older than the restore epoch, of a newer generation than the family's, or of its current generation with another hash, writes nothing. A family that belongs to another client is revoked (`client_mismatch`). A family that is revoked, or an offline family past its idle or absolute expiry, writes nothing. A token of an older generation revokes the family (`reuse`), however long after its rotation it comes back, except a token of the previous generation within 30 seconds of its rotation (step 3): the rotated token's first return is a retry, and the rotated token after its retry, or the other token of the rotated generation, writes nothing and leaves the family live. A reuse leaves the realm session alone, writing `token.reuse_detected` and `family.revoked`. A disabled user revokes the family (`user_disabled`); a removed credential revokes it (`credential_removed`). A session-bound family whose session is no longer live writes nothing. Each revocation commits and stages `family.revoked`.
  3. Rotation is conditional on the family's tokens being as the transaction read them. From a current token the family moves to the next generation; the presented token becomes the previous one and every other row goes (the older previous token and any other token of the presented one's generation), so a family keeps at most three token rows whatever its age. A retry (the previous generation's token within 30 seconds of its rotation: a reply lost on the way back, or two refreshes at once) is served once with a fresh token of the current generation, added beside the current one rather than in its place; the window runs from the rotation, not from the retry, and a request whose clock reads earlier than the rotation, by less than 30 seconds, is within it. The window covers only the latest rotation: a token two or more generations older than the current one is a reuse at any time. Both tokens stay valid until one of them rotates; the other is then of an older generation: within 30 seconds of that rotation it is refused with `invalid_grant` and writes nothing, after that it is a reuse. The rotated token presented again after its retry was served is refused the same way within the window. So a copied token used within the window never displaces the app's token, and whichever token is left behind ends the family if it comes back after the window. An undelivered rotation's undo is step 6.
  4. `scope`, when given, must be a subset of the family's scope and include `openid`, otherwise `invalid_scope`, checked before rotation so it never burns the token. The response and the access token carry the narrowed set; the family's stored scope never changes, and narrowing away `offline_access` does not change its kind.
  5. The ID token's `sid` is the public sid of the session the family came from, for both kinds. Its `auth_time` and `amr` are that session's current values, so they follow confirm mode (above). There is no `nonce`. Roles are recomputed against the current configuration. The code grant and the refresh grant build claims from the same code.
  6. If signing fails after the rotation committed, a second transaction takes the new token (which was never delivered) back: when a retry's token stands beside it, only the new token's row goes; otherwise the family's tokens go back as they were before the rotation. The client can retry with the same token, and the answer is `503 temporarily_unavailable`. Nothing is written when the new token is already gone (its sibling rotated past it) or the family is revoked. If the new token was already rotated from, the family is revoked (`not_delivered`). Nothing is staged either way. When a rotation and a retry of the same token both go undelivered and the rotation's undo runs first, the retry's undo puts back only the presented token: the previous token is not restored (the reverse order restores it). When the rotated generation also held a second token (a served retry's), the rotation's undo with a retry's token beside its own can't restore that token, so it revokes the family (`not_delivered`) instead.
  7. A request that stops waiting after the rotation committed (the client gone, the request's deadline) is undone the same way once its tokens are signed, so the client's retry with the same token is served.
  8. The `family.revoked` and `token.reuse_detected` rows of a refresh carry actor kind `client` with the authenticated client's id (§12).
- **Code reuse.** A reused authorization code is refused with `invalid_grant`, and the tokens from the first exchange stay valid (contract §4.4 lists the only events that end a family, and reuse is not one). Every client is confidential and PKCE is mandatory, so a second redemption needs the secret and the verifier, and is almost always the legitimate client retrying after a lost response. Revisit if public clients are ever admitted. The conformance suite's matching entry stays in `expected-failures.json` as a warning.
- **Userinfo** reads the bearer token from the `Authorization: Bearer` header only (contract §4.6). A body or query `access_token` is ignored, so a request that sends one that way gets `401`. Every failure, a missing header included, is `401` with `WWW-Authenticate: Bearer realm="<issuer>", error="invalid_token"`. It writes nothing and touches nothing. Because it checks, on every call, the deny list, the user, the family, the credential and the session, a token is refused at once after any revocation, however much of its 300-second life remains. `name` appears only when the token's `scope` includes `profile`, and `name` and `roles` are read live.
- **Revocation** (`/revoke`) authenticates the client as `/token` does and shares its failure buckets. Revoking a refresh token of the client's own revokes its family (`revoked`). Revoking one of its access tokens that is still live (one userinfo would accept) writes `jti.denied` to the deny list and stages the event. An ID token, another client's token, an access token that is no longer live (already denied, its family revoked, its session ended, its user disabled or its passkey removed), and an expired, unknown or malformed token answer `200` and change nothing. Only a revocation that changes state is written or journaled, so repeating one costs nothing. Userinfo treats a token whose client is missing from the configuration as a failure (`401`), never as a client with no roles.
- **End-session** (contract §4.8). `GET` reads the query and `POST` reads a form body. A `POST` that carries `form_token` is the confirmation POST; **any other `POST` is an RP request** and is treated exactly like a `GET`.
  - Repeated or oversized parameters, a hint whose `aud` differs from a given `client_id`, and a hint this realm signed with a wrong `iss` or `aud` give the `400` broken page. A hint that fails signature or `typ` counts as no hint, which includes a hint signed by another realm's key: it gets the confirmation page.
  - A valid hint, expired or not, ends the session only when the browser presents this realm's session cookie and it names the hint's `sid`. With no cookie, or another session's, the confirmation page is shown and nothing ends. The contract is applied literally here.
  - Without a valid hint, a `GET` or RP `POST` shows the confirmation page, and only the confirmation `POST` ends the session. It needs a same-origin `Origin` and a form token bound to the browser's own cookie (the session cookie, or the pre cookie when the session cookie is missing or malformed); a missing, empty, duplicated, foreign or stale token is `403` and nothing ends. A confirmation `POST` from a browser with no live session answers with the signed-out page and clears a stale session cookie.
  - `post_logout_redirect_uri` is honoured only on an exact byte match with one registered for the client (the hint's `aud`, or the `client_id` given). On the confirmation page, a URI that does not match is dropped, and a matching one adds only its origin to the page's CSP `form-action`. The redirect is `303` to the URI, with `state` appended when given. Anything else shows the signed-out page with no `Location`.
  - Ending a session ends its session-bound families and gate sessions, stages `session.ended`, writes the audit row and clears the cookie. Offline families survive. The ID-token hint is never logged.
  - A `GET` with neither a session cookie nor a pre cookie sets the pre cookie, so the form token has something to bind to. It writes no store row.
- **Revocations** at `/revoke` and by reuse detection stage `family.revoked` or `jti.denied` (detection only).
- **Re-checks on use.** The refresh grant and userinfo re-verify, on every call, that the user is `active` and that the family's credential still exists; otherwise refresh is `invalid_grant` (and the family is revoked) and userinfo is `401 invalid_token`. This is defence in depth: `admin` already ends a disabled or reinvited member's sessions and families, but a holding created by `front` around that commit (for example in a crash window before recovery finishes) must still stop working.

## 8. The login gate

Contract §5 fixes the gate's behaviour. These are the internals:

- **Lookup.** `(X-Forwarded-Host, route)` is looked up in the registry and the realm's cached configuration. A gate host belongs to exactly one realm (§2.2), so exactly one realm is consulted.
- **No store writes on the way in.** For an anonymous navigation, `front` builds the gate transaction (host, route, realm, return path, PKCE verifier, `state`, `nonce`, expiry) and sets it as the MAC-protected `__Host-bm-gate-txn` cookie, with purpose, realm and host named in its payload (§2.3). Nothing is written to any store. The cookie carries the PKCE verifier; that is acceptable because the cookie is `HttpOnly`, host-only and stripped before the app, and PKCE here guards against interception of the code by others, not by the browser that started it.
- **The callback** checks the cookie's MAC, purpose, realm, host, expiry and `state`, and `iss`. It then redeems the code in-process with the same two functions the `/token` code grant uses: one consumes the code atomically, before anything else, and the other matches the client, the exact `redirect_uri` and the PKCE S256 verifier. It adds that the code's `nonce` equals the transaction's, which is what an ID token's `nonce` check would prove.
- **The callback mints no tokens and no refresh family**. A family of the gate client could never be used, because the gate client cannot authenticate at `/token`, and a token signed only to be discarded proves nothing the store check doesn't. Its one write is the gate session, created in the same transaction that re-checks that the code's realm session is live for the code's user and that the session's credential still exists. The gate session's `Max-Age` is the realm session's remaining absolute lifetime; a value under one second is a failure. Creating it is not journaled and not audited (§4.2, §12 list no gate-session event).
- **Callback failures** are one page, `400` "Sign-in didn't finish" with a "Try again" link to `/`, for an authorize `error` or a repeated parameter, a missing, expired or foreign transaction, and a mismatch in `state`, `iss`, code, client, redirect URI, PKCE, nonce or session. A store error is the `503` page. The transaction cookie is cleared on every failure except one: when the transaction is valid and only `state` is missing or different, it is kept, so a stale or forged callback cannot end another tab's live sign-in. Two tabs that start sign-ins on one host replace each other's transaction cookie; the older callback fails with "Try again" and the newer one succeeds. The callback is limited to 30 a minute per IP key (fixed, §13).
- **The transaction after a successful callback.** The callback clears the transaction cookie but spends nothing server-side, so a copy of that cookie's `state` stays valid until its expiry, up to 600 s after the callback. This is harmless: finishing a sign-in still needs a fresh authorization code for the gate client that matches the transaction's `state`, `nonce` and PKCE verifier, and a code is single use.
- **The gate client** is created with the realm (`kind=gate`) and has **no secret**. The in-process exchange authenticates it by kind. It can never authenticate at `/token` or `/revoke` (§7).
- **The gate client at `/authorize`**. `/authorize` accepts the gate client only when `redirect_uri` byte-matches one of its derived callback URIs. Any other URI with the gate client is an unknown client, which never names it. A code issued to the gate client lands only on a gate callback, which needs that browser's own MAC-protected transaction with a matching `state`. An `enrolment` parameter with the gate client is refused, so the gate client never creates an enrolment.
- **Its redirect list** is derived on every apply: the set of `https://<h>/__boxmunge/gate/callback` for every gate host `h` in the realm.
- **Gate check cost:** one registry lookup and one configuration lookup in memory, then one indexed query joining `gate_sessions → sessions → users → user_roles`. The target is under 1 ms at the 95th percentile on the reference VPS. CI measures and reports it (p50, p95, p99); it is not a pass/fail gate.
- **Gate session expiry** follows the realm session. A gate session is deleted when its realm session ends.
- **Signed-in users keep working while the signer is down**. The check never calls the signer: for an existing, valid gate session (contract §5.1 rows 8 and 9) its answer does not depend on the signer's health, so an outage leaves every signed-in user working. `front` runs a signer-health watcher: every 2 s it connects with a 0.5 s window, sends `Ping` and allows 1 s for the answer, and the signer counts as up while its last success is under 6 s old. The watcher guards only the two paths that start or finish a sign-in: the check's row 6 for navigation (before the transaction is built; row 7, a stale gate session, answers as row 6, so a navigation with one is refused the same way), and the callback (before the code is redeemed). With the signer down, each answers the `503` page "Sign-in is briefly unavailable" with `Retry-After: 5` and writes nothing. Row 6 for non-navigation stays the `401` JSON, because it starts nothing, and sign-out never consults the watcher. So with the signer down no new gate session can be created, and every existing one keeps working.
- **Return path**. The path to return to is `X-Forwarded-Uri`. It must start with a single `/` and not with `//` or `/\`, and it is cut to 1,024 bytes. On top of that, any byte outside visible ASCII (`0x21` to `0x7E`) makes it `/`: browsers strip tabs and newlines from URLs, so `/<TAB>/evil.example` would otherwise become `//evil.example`. With visible ASCII only the prefix rules are sufficient, and cutting at a byte offset cannot split a character.
- **Roles**. A route's roles are checked on every call as `missing = route.roles − (user_roles ∩ owning_client.allowed_roles ∩ active roles)`, in the route's order, where the owning client is the one the route belongs to. A retired role, or one the owning client no longer allows, counts as missing, so access fails closed. It is the same intersection as tokens (§7). Row 8 is the `403` page for navigation and non-navigation alike.
- **Quoted cookies**. `front` splits the `Cookie` headers on every `;`, as a compliant stripper does (contract §7.1). It reads no gate cookie from a request in which a parser honouring double quotes would still be inside a quoted value where a gate cookie's pair begins, for any reading that lets a quote open anywhere, anywhere in a value, or only at the start of a value (a pair with no `=` being a value), and a backslash escape nowhere, inside a quoted value, or everywhere (where an escaped `;` ends no pair, nor does an escaped `=` name it), each also for a parser that ends a cookie at a `,` outside a quoted value too (reading a cookie with no `=` either as a value or as a name), since a proxy of that kind could pass the gate cookie to the app inside the earlier value. Quoting those readings don't decide is refused too: a pair before a gate pair that holds a double quote and has no `=` outside a backslash escape (a parser may read it as a name or skip it). A `,` by itself refuses nothing: an app cookie holding raw JSON such as `prefs={"a":1,"b":2}`, whose quotes close inside its own pair however it is split, is ordinary. The check, the callback and sign-out answer such a request with a `400` page asking the member to clear the site's cookies (`gate-cookie-unreadable`), start nothing and write nothing, and log `gate_cookie_unreadable` at most once a minute per realm, naming the cookie whose quoting is open (never any part of a value; a pair with no `=` is named as a cookie with no name). Quoting that opens only after every gate pair never hides one.
- **Gate sessions per realm session**. Signing in to a host again replaces the realm session's older gate sessions there (the newest two are kept), and one realm session holds at most 256 across hosts.
- **Stale rows**. A gate session whose realm session has ended, whose user is disabled or whose credential is gone is deleted by the check in a write of its own with no events (the request carries a gate cookie, so it is not an anonymous write), and the response clears the browser's `__Host-bm-gate`. The same clearing happens in row 6 when the request carried a well-formed gate cookie that names no live gate session on this host (contract §5.1, "Clearing the cookie"), so a cookie from another host, a deleted session or a cookie from before a restore does not stay in the browser. No cookie is set when there was none or it was malformed. A gate session created before the realm's `restore_epoch` reads as absent.
- **Gate re-check.** The gate check's query also requires the user to be `active` and the session's credential to still exist, so a gate session that outlived a disable or reinvite (see §7, re-checks on use) grants nothing.
- **Which row an input lands on**. Row 2: a missing or repeated forwarded header or `route`, or a bad `X-Forwarded-For` or `X-Forwarded-Proto`. Row 3: a host that does not parse or is not a registered gate host, a `route` that is not a route id, or a `(host, route)` the realm does not hold. Row 4: the registry state is not `ready`, or the store is newer than this build. Row 5: an unreadable registry, a missing or unusable configuration, a realm without exactly one gate client, or a store error. A method other than `GET` or `HEAD` gets the `405` page, never `200`.
- **Staging hosts** are ordinary gate hosts, registered by the control plane as their own `(host, route_id)` entries. The IdP gives `staging.` no special meaning.

## 9. Pages

Every page is server-rendered HTML with at most one small nonce'd script, which the WebAuthn pages need. The pages use no framework and no external assets: one CSS file, inlined, styled by the realm's brand (§9.1).

| Page | Path | Who |
|---|---|---|
| Sign in | `/r/<realm>/sign-in` | Anyone with a pending authorize (`__Host-nbm-authz-<realm>`), including the gate's. |
| Invite | `/r/<realm>/invite` | Anyone with an invite link. |
| Account | `/r/<realm>/account` | A signed-in member. Shows: your passkeys (name, created, last used, flag); add, rename and remove; sign out; sign out everywhere. |
| Admin | `/r/<realm>/admin` | A signed-in realm admin. |
| End session confirm, signed out | `/r/<realm>/end-session` | |
| Gate sign-out confirm | `/__boxmunge/gate/signout` on a protected host | Anyone with a gate session there. |
| Maintenance (503), errors | everywhere | Plain words, plus a next step. |

**The admin page** offers:
- **Members:** each member's display name, state, roles, realm-admin flag, passkey count and last sign-in, 50 to a page, oldest first, with a search by name.
- **Per-member actions:** change roles, grant or revoke realm admin, disable or enable, sign out everywhere, and reinvite (which shows the new link once; refused for a disabled member).
- **Pending invites,** with revoke (staged as `invite.voided`), 50 to a page.
- **Invite someone:** choose roles and realm admin, then copy the link shown once. A realm holds at most 1,000 pending invites made on the page, and one admin at most 250 of them; one admin makes at most 60 in 10 minutes (`429` with `Retry-After` beyond). A reinvite from the page makes a page invite and counts the same. Invites made through the admin socket are not counted.
- **Recent activity:** the last 100 audit records in plain words.

Every write requires recent authentication, `Origin` and a form token (§2.3). Writes stage the same events as the matching socket ops; in the journal they are `front`-origin. The last-active-realm-admin rule applies to disable and revoke-admin. The last-signable-realm-admin rule (contract §6.14) applies to reinvite.

### 9.1 Branding and language groundwork

**The brand** is contract §6.21. It is owner configuration, so the rules check for mistakes and keep the output well-formed. They are not a defence against the owner, who already controls everything the pages serve.
- The stylesheet is written once against CSS custom properties (`--nbm-accent`, `--nbm-accent-text`, `--nbm-bg`, `--nbm-surface`, `--nbm-text`, `--nbm-muted`, `--nbm-font`, `--nbm-radius`). Each page's nonce'd `<style>` sets them from the brand. The values are validated tokens (`#rrggbb`, a font-stack enum, a radius enum), so they can't break out of a declaration. Text never reaches CSS.
- The built-in look is a brand like any other: a fixed light and dark palette, `system-sans` and `medium`.
- When `colors` is set without `colors_dark`, pages declare `color-scheme: light` and set no dark values.
- The logo sits in the page header, at most 48 CSS pixels high. Without one, the `display_name` is shown in its place.
- `front` reads image files from the read-only configuration mount when they are requested and holds none in memory, so brands cost nothing against the per-realm memory budget. The image response headers are in contract §6.21.
- `admin` computes contrast warnings at apply time. Pages never check contrast.
- The admin page shows a small preview of the brand's palette, so a realm admin sees what members see.

**Language groundwork.** v1 ships English copy only, built so translations can be added later without a rewrite:
- Every user-facing string, refusal and error text included, lives in one message catalogue keyed by a stable message id. Templates contain no literal copy; a CI check fails on string literals in templates.
- Messages are whole sentences with named placeholders, never assembled from fragments, so word order can change between languages.
- Pages set `<html lang="en">`. Configured brand text carries its own `lang` attribute.
- The stylesheet uses CSS logical properties (`margin-inline-start`, not `margin-left`), so a right-to-left language needs only `dir="rtl"`.
- Dates and counts shown on pages go through one formatting module.
- Choosing a language (from `Accept-Language`, or a per-realm default) is out of scope for 0.1. The brand's `text` map is already keyed by language tag, so adding one doesn't change the contract's shape.

## 10. Provisioning semantics

The behaviour is in contract §6.5.

**The intent record.** Every admin op that changes the configuration file or the journal (`realm.apply` including `mint_for`, `client.rotate` including its revoke flags, `keys.rotate`, `realm.prune`, the tick's key changes, `member.disable`, `member.enable`, `member.reinvite`, `export.snapshot`'s `snapshot.taken` commit, realm creation, plain flushes, and finalise in §11) keeps a record of itself in `witness/<realm_id>.intent`.
- It holds: the op name; its args minus anything secret; the target revision or kids; the target configuration (secret **hashes** only, never a secret); the journal head before the op; the exact journal lines to append; the store rows the op inserts that no line describes (the reinvite's invite; secret hashes only); the consumed `staging_id` values; and the last completed step.
- It is written atomically before the first step with a visible effect, updated after each step, and removed at the end.
- Ops serialise per realm, so there is at most one intent per realm.
- `front` can read it (the witness mount is read-only for `front`), so it never holds anything secret.

**Order for a configuration op:**
1. Validate the full request: schema, patterns, caps, subset rules against the state as it would be after the op, and that no gate host already has routes in another realm (read from the other realms' configuration files).
2. Take the realm's op lock (contract §6.1: one mutating op at a time per realm) and the journal `flock`.
3. Compare `expected_revision` with the configuration file's `revision`.
4. Compute the diff, the target configuration and the store effects, and bump the revision if the spec changed. If `mint_for` was given, generate the secret now; only its hash goes into the target configuration.
5. If nothing changed and nothing was minted, return the empty diff.
6. Write the intent record. For a key op, generate the new keys with the signer and record their kids in the intent.
7. Open the store transaction (journal commit steps 1-4, §4.3): read the staged events, make the store effects (revoke the families of removed clients; delete the assignments of purged roles and of roles the apply creates, and remove those roles from pending invites and enrolments; for `client.rotate` with `revoke_families`, revoke the client's families), and build the lines (`role.purged`, then `realm.applied` when the revision changed; `client.secret_rotated` for a mint or rotation; `keys.rotated`).
8. Write the new configuration file (atomic, §2.2) and `config_copy`.
9. Do the signer steps that follow from it (`key.activate`, `key.delete`; both idempotent).
10. Finish the journal commit (§4.3 steps 6-9), which also removes the intent.
11. Rebuild the registry, then reply. The secret is in the reply, written to the socket once, and never logged.

`front` sees the new configuration on its next request for that realm (§2.2). So `client.rotate` with `revoke_previous`, and `keys.rotate` with `retire_previous_now`, take effect at once: the old secret hash and the retired key are gone from the file. A retired key's private key is deleted in step 9.

**`keys.rotate`.** The signer generates two new keys. The first becomes `active` and the second `next`. The previous active key becomes `retiring`, or with `retire_previous_now` is retired and deleted at once, together with any key still `retiring` from an earlier rotation. The previous `next` key, which never signed anything, is retired and deleted.

**Member ops** (`member.disable`, `member.enable`, `member.reinvite`) follow the same order without steps 3-4 and 8-9. Their store effects are in contract §6.13 and §6.14. The guards (the last active admin, the last signable admin, a disabled member) run inside the commit transaction, so nothing can change between the check and the write. `invite.create` is a single store transaction and journals nothing.

**Crash recovery.** At start-up, before serving the socket or flushing, `admin` finishes every intent it finds, logging the realm and op before each, except an interrupted `restore.finalise`: its checks read the whole store, so it stays open (the realm awaiting finalise) until `restore.finalise` is called again with the same arguments, which resumes it. While an intent is open, `health` shows the realm warning `intent_open`, and `front` refuses changes that grant access in that realm (`realm_not_ready`), unless the intent is a plain flush: until the op is finished, the store may not yet show what it removes. A `front` change that may grant access first waits, holding no lock, while the record is under 30 seconds old (an op that may still be running, such as a long finalise or apply), for up to 5 seconds in all; if admin started another op before the change took the lock, the transaction is let go before any work and the wait goes on. A record 30 seconds old or more is an interrupted op's, and grants are refused at once while it stands. A change that grants nothing (a sign-out, a revocation) never waits. Besides start-up and the 10-minute tick, `admin` retries every minute any intent that has stood for 30 seconds, under the realm's lock, so an interrupted op normally finishes within about a minute with nothing for the owner to do. Changes that remove access still go through. While the record is a `member.disable` or `member.reinvite`, `front` also refuses that member's sign-in (reason `removal_pending`), counts their realm and gate sessions as signed out, and refuses their code and refresh grants (`invalid_grant`); while it is a `client.rotate` with `revoke_families`, that client's code and refresh grants. Grants read the record again inside their write transaction. A record `front` can't read (or a removal that doesn't name its subject) refuses every sign-in, session and grant in the realm with `503`, and its log names the fix; health reports it as `intent_unreadable`, and `intent_open` names the op. When `admin` can't list the witness directory it looks for each known realm's record by name, so start-up and the other realms carry on. A rolled-forward `member.disable` or `member.reinvite` also ends, in the same store transaction and without further journal lines, whatever the member gained between the interruption and the roll-forward (audited as `user.holdings_ended`). A roll-forward that writes a configuration voids the outstanding enrolments of every client without `enrolment` in it, and a rolled-forward `client.rotate` with `revoke_previous` voids that client's enrolments.
- **An op that crashed before its first visible effect** (before the configuration file was written, or, for a member op or flush, before any line was appended) is discarded. Keys the signer generated for it are deleted: `key.keep_only` with the configuration's kids.
- **Any other op rolls forward**, in order:
  1. write the target configuration if the file differs;
  2. redo the signer steps;
  3. make the journal end with exactly the recorded lines (truncate a torn final line, append the missing ones);
  4. re-apply the store effects, all of which are idempotent, in one transaction that also sets `journal_head` and deletes the recorded staging rows;
  5. write the witness head;
  6. remove the intent.

Recovery never compares revisions to guess what happened; the intent says.

A rolled-forward `member.reinvite` whose own store transaction never committed deletes every passkey the member holds, not only the ones it recorded: its new invite was never in the store, so no passkey can have come through it. Once the transaction had committed, only the recorded passkeys go. A session also stops being live once the passkey it was made with is gone (§6), as the gate check already requires.

**The finalise intent.** `restore.finalise` writes its intent after the checks pass, at step `checked`. The intent fixes the new `data_generation`, the new `restore_epoch`, the requester and the re-anchor plan (the first journal line and the superseded file's name) at that moment, and holds the counts once step 7 has run. It carries no secret: the new `data_generation` is already readable by `front` in `.gen`. Its steps, each recorded after its effect, and what a resume runs after each:

| Recorded step | A resume runs |
|---|---|
| `checked` | migration (step 5) onward |
| `migrated` | steps 6-7 onward |
| `replayed` | steps 6-7 again only if the store's `restore_epoch` differs from the recorded one, then the signer registration and key listing |
| `keys_listed` | key generation onward |
| `keys_made` | key activation and `keep_only` onward |
| `keys_set` | the re-anchor (step 10) |
| `anchored` | the seal (step 11) |
| the seal's own steps | the rest of the commit |
| `witness_written` | the generation write, the registry rebuild and removing the intent |

Steps 6 and 7 run in one store transaction. The counts are written into the intent before it commits, and the recorded epoch tells a resume whether it did, so a rerun never recounts.

**The commit flag.** A finalise's seal is a journal commit with one reserved flag, `finalise`. With it the commit skips the guard against a store behind the witness head, reads no staged rows (the outbox was cleared in step 6, and anything staged since came from an untrusted store), and leaves the intent in place at `witness_written` so finalise's tail can finish. Nothing else sets the flag.

The reply to the interrupted op was lost, so the control plane treats a broken connection as "the op happened, and any secret or URL in it is unknown". It then calls `client.rotate` or `member.reinvite` again.

**Creating a realm** (`expected_revision: 0`). The instance journal entry is the commit point: until it exists, the realm doesn't.
1. Check the slug is not tombstoned (instance journal) and not in use, and that no gate host is in another realm.
2. Write the intent record (`realm_id`, slug, auth host, target configuration).
3. `realm.register` with the signer; `key.generate` twice, then `key.activate` on the first, so there is an `active` and a `next`. Record the kids.
4. Write the configuration file at revision 1, including the gate client and the public keys.
5. Create the store file with mode 0660: `meta`, `config_copy`, an empty outbox. Write `data_generation` to the store and then to the witness.
6. Append `realm.created` to the instance journal. **The commit point.**
7. Run a journal commit on the realm journal with `realm.created` (`seq` 1) and `realm.applied` (revision 1, the gate client included). This sets the store's `journal_head` and the witness head, and removes the intent.
8. Rebuild the registry.

Recovery discards an intent that stopped before step 6: it calls `realm.drop` and deletes the configuration, store and witness files. After step 6 it rolls forward. If any step fails, the same cleanup runs and the error names the step.

**Pruning** (`realm.prune`) is a configuration op: the role leaves the configuration, its assignments are deleted, it is removed from every pending invite and enrolment, and `role.purged` then `realm.applied` are journaled. It is refused when the clock reads earlier than the `at` of the realm journal's last entry (contract §6.8). That `at` is always `admin`'s own clock. A `realm.apply` that creates a role is refused the same way, so a role created again under a purged name never shares the purged role's creation time.

**Tombstoning** follows contract §6.9. The intent moves to step `cut_off` and `front` stops serving the realm (the registry is rebuilt without it, the configuration file goes, every session, family and gate session ends); then the tombstone goes to `instance.jsonl`, and that is the commit point. Then the store, the witness files and (through `realm.drop`) the keys are deleted. A stop between the cut-off and the line leaves the realm offline, not tombstoned: recovery cuts it off again and parks the intent (health `intent_open` says so), and `realm.tombstone` run again finishes it, starting at `cut_off` from the waiting intent, which it writes over in place. At start-up, `admin` deletes any leftovers of a tombstoned realm. The realm journal is kept.

**Snapshots** (`export.snapshot`, contract §6.17). The op has 100 seconds from the request's arrival for all of its steps. `admin` holds the realm's op lock and the journal's `flock` from step 1 until the copy's read transaction in step 2 holds the store, and again for step 4 and publishing; in between, the realm's other ops, the flush and `front` go on, and nothing they write is in the copy. Before step 4 it checks that the realm is the one copied (the same `data_generation`, still `ready`, no open intent, the journal not replaced), and refuses with `store_settling` otherwise. `generation_sha256` is the SHA-256 of the 32 raw bytes of `G`, not of their text form:
1. Flush (a journal commit), as a plain flush: only while free space for the journal stays at or above the flush stop, never releasing the space reserve; rows left staged refuse the op with `conflict`. The journal's head is now `H`.
2. Copy the store with SQLite's backup API, from one read transaction of the store and 256 pages at a time, with `admin`'s connection settings on the copy. A store over 4 GiB (pages times page size) is refused before the copy with the permanent `store_too_large`, and `health` warns from 3 GiB (`store_near_export_limit`, from the main file's `lstat`); a copy, or a step after it, not finished 100 seconds after the request arrived is stopped and answers `export_too_slow`, and `health` warns with `store_export_slow`; waits for the realm's lock or checks, a step-1 flush not done in time, a realm that changed during the copy and a stop of `admin` answer `store_settling`. None keeps anything. The deadline is asked between journal commits, never inside one.
3. In the copy, overwrite `data_generation` with a fresh random `G` that is never written to any witness, and set `attested_head` to `H`.
4. Run a journal commit that appends `snapshot.taken {generation_sha256: sha256(G), head: H}` (entries journaled while the lock was let go come between `H` and it; replay from `H` applies them), with `details.content` = `{v: 1, sha256}` of the copy's member rows (users' id, user handle, state and admin flag; passkeys' owner, credential id and key; role assignments), read in key order. Finalise places a store at the entry only while the store gives the same digest, and otherwise refuses with `snapshot_changed`, which `accept_journal_gap` doesn't waive.
5. Return `journal_head` = `H`.

Before step 4 the closed copy is checked again as `admin` reads a store's main file: it passes the store checks, its `meta` row carries `G`, and page 2, read without SQLite, holds the same row.

Events `front` stages between steps 1 and 2 are in the copy's data but are journaled after `H`, so replay applies them again; every replay effect is idempotent.

The copy is written as `<name>.partial-…` and published without overwriting an existing file; a same-second name collision is refused before anything is journaled. Partials are removed at start-up.

Step 4's line is the copy's `taken_seq`, returned with it. It places the copy in the journal: the copy holds nothing written after that line.

**A snapshot of a realm in `awaiting_finalise` attests nothing.** A restored store that is not yet finalised is behind the journal, so the journal's head says nothing about what the store holds. `admin` does not flush (the staged rows are untrusted) and appends no journal line. The copy gets a fresh generation and its `attested_head` is cleared, the reply's `journal_head` is `{seq: 0, hash: 64 zeros}` and it has no `taken_seq`, and `admin` logs the copy. Restoring such a copy is a gap, and finalise needs `accept_journal_gap`; it can't be cut. This path is taken only for a store that was put back (its `data_generation` differs from `witness/<realm_id>.gen`, or there is no `.gen`). A store that still carries the witness generation but reads as `awaiting_finalise` (a journal head the witness never recorded, a store that couldn't be read) is refused with `realm_not_ready`. A later release may carry a verified attested head instead.

## 11. Restore and rollback safety

This section is the complete design. Contract §9 is the interface.

**Goal.** No sequence of backup, restore, rollback or crash makes revoked access valid again. Revoked access means a disabled user, a removed passkey, a removed or narrowed client, a narrowed gate route, a retired, purged or unassigned role, a revoked realm-admin flag, a shortened session lifetime, an ended session, a revoked family, a denied access token, a voided invite, a rotated secret, or a retired key.

**Mechanisms, and what each defends against:**

| Threat | Mechanism |
|---|---|
| A snapshot placed back on the same box | `export.snapshot` writes a fresh `data_generation` into the copy, so it never matches the witness → `awaiting_finalise`. |
| A raw copy, or a filesystem rollback of `data/` only | The store's `journal_head` is not the witness head (behind it, or ahead of it with no journal commit open) → `awaiting_finalise`. |
| A data-only rollback after any revocation | Every revocation journals an entry (detection-only where replay has nothing to do), so the journal head moves and the check above trips. **Residual:** refresh-token rotation isn't journaled, so a rollback by root with no other revocation since can revive used refresh tokens (§4.2). |
| Restored sessions, tokens, codes or gate cookies | Finalise deletes them and sets `restore_epoch`. Validity checks also require `created_at >= restore_epoch`. |
| Restored access tokens and ID tokens | Finalise retires every key in the restored data, with no overlap, and the signer deletes the matching private keys. |
| Restored client secrets | Finalise invalidates every secret. The control plane re-mints them. |
| Restored disabled users, passkeys, role assignments and realm-admin flags | Membership replay (§4.5). |
| A restored, wider configuration: removed clients, wider redirect URIs, wider client or gate-route roles, retired roles, longer sessions | The configuration is rebuilt only from `realm.applied` journal entries, which `admin` alone writes; the store's `config_copy` is never read. Replay removes clients and roles absent from the latest entry. Clients created after the snapshot come back with their `client_id` and no valid secret. With no entry at all, the realm comes back empty and `requires_apply`. |
| A store `front` tampered with: forged `config_copy`, `journal_head`, staged `seq`, attested head, or admin-only events | Nothing in a store is trusted (§2.2). `admin` assigns every `seq`, time and origin; discards staged events outside `front`'s list as `journal.refused`, without taking the realm offline; and accepts a snapshot's attested head only when a `snapshot.taken` entry for that copy's generation exists (below). |
| Planted triggers, views, symbolic links or an altered schema | Defensive open, `O_NOFOLLOW`, and the schema-hash check on open and in every write transaction → `awaiting_finalise`, `store_schema_tampered` (§2.2). |
| A crafted database file attacking SQLite's parser in `admin` | **Accepted residual**, mitigated by defensive mode, the schema check and SQLite's fuzzing record (§2.2). |
| A store file for a realm that doesn't exist | The set of realms comes from the instance journal only. The file is ignored and warned about (§2.2). |
| A restore of a retired realm | The instance journal tombstone. Finalise refuses. `realm.tombstone` returns the tombstone's instance-journal head, which the control plane keeps off-box and passes as `expected_instance_head`, so an older `instance.jsonl` put back on a rebuilt box is refused. If no copy holds that entry, the owner can explicitly accept that newer entries are missing; the control plane then puts back the newest copy it has and omits `expected_instance_head`, keeping the tombstones that copy holds. |
| A journal tampered with or damaged | `admin` is the only writer; `front` doesn't mount it. Finalise verifies the chain from the file's first line, checks the journal extends `witness/<realm_id>.head` (catches truncation or rewriting by root), and checks `expected_journal_head` from the off-box copy (catches root rewriting the journal and the witness together). Any failure is refused, with the fix "restore the journal from the newest off-box copy". |
| A rebuilt box, or a journal older than the snapshot | The control plane places the newest off-box journal copies first. A missing journal, a snapshot with no verified attested head, a journal that doesn't contain that head, a head that lies in a superseded file, or a journal with no witness head beside the realm's generation witness or configuration file is a gap, refused unless finalise is called with `accept_journal_gap: true`. The control plane passes that only after the operator has explicitly confirmed. The result then says `journal: "missing"` or `"gap"`, and the journal is re-anchored. |
| An interrupted finalise or admin op | The intent record; every step is idempotent, and a retry or restart resumes (§10, below). |
| Incident recovery after a compromise of `front` | Restore a pre-incident snapshot and finalise with `replay_until_seq` at the last pre-incident entry (§2.7). The snapshot must be an attested `export.snapshot` whose `snapshot.taken` entry is at or before the cut. `front`-origin grants after the cut are rejected and stay rejected; the operator's `admin`-origin response and every reduction are kept. |
| A whole-VPS provider rollback | **Not detected.** Documented residual risk. |
| A rollback of the IdP image | The same as a restore of the pre-upgrade snapshots (contract §9.4). A store or journal newer than the binary fails closed. |

**The attested head.** A snapshot's `attested_head` counts only if the journal, current or superseded, holds a `snapshot.taken` entry whose `generation_sha256` is the SHA-256 of the store's `data_generation`, and whose `head` equals the store's `attested_head`. `front` can't forge one. It doesn't know a snapshot's generation (the export directory isn't mounted in `front`), and it can't write the journal. A store whose head doesn't verify has no attested head, and that is a gap (contract §9.3 step 3).

**Finalise, step by step** (contract §9.3, implemented exactly):

*Checks.* If any fails, the realm stays `awaiting_finalise` and nothing changes.
1. Refuse with `realm_tombstoned` if `instance.jsonl` holds a tombstone for this `realm_id` or slug.
2. Verify the realm journal's hash chain from its first line, and the chain of each superseded file replay will read. Check that the journal extends the head in `witness/<realm_id>.head`, if present (the line at that `seq` carries that `hash`), and that it contains exactly `expected_journal_head`, if given. Open the store defensively and verify its schema (§2.2), then run `PRAGMA integrity_check`. Any failure is `conflict`.
3. Refuse a gap unless `accept_journal_gap` was given: a missing journal; no attested head, or one without a matching `snapshot.taken` entry; a journal that doesn't contain the attested head's line with that `hash`; an attested head that lies in a superseded file (the revocations between that file's end and the re-anchor are unknown); or a journal with entries and no witness head while `witness/<realm_id>.gen` or the configuration file is still there (only a rebuilt box lacks all three, so the journal can't be shown to be the last one committed).
   **Deviation from contract §9.3 step 3.** The contract lists a missing journal as a gap that `accept_journal_gap` overrides. Finalise refuses a missing journal when a witness head exists, with or without the flag: a witness head proves a journal existed, so its absence is damage, not a gap (root deleting the journal), and the fix is to restore the journal from the off-box copy. A missing journal with no witness head (a rebuilt box) is still a gap that the flag overrides. The same holds for an `expected_journal_head` other than `{0, zeros}` that the history doesn't contain, and for a witness head the journal doesn't extend. The control plane should know this refusal is not overridable.
   **Changes not yet journaled.** Also refuse, unless `accept_journal_gap` was given, when `witness/<realm_id>.unflushed` or `front`'s marker `data/outbox-pending/<realm_id>` exists: changes staged in the replaced store may never have reached the journal, so replay can't re-apply them. Admin sets the `.unflushed` record before it consumes a marker and clears it when a flush leaves the outbox empty, and finalise removes it when it seals. With the flag, the result says `journal: "gap"`, and there is no re-anchor, because the journal itself is whole.
   **Snapshots after a cut.** A snapshot is placed by its `snapshot.taken` entry, journaled after the copy; the head it attests says nothing about what `front` wrote into the store directly after that head. Refuse with `conflict` a snapshot whose `snapshot.taken` entry is after `replay_until_seq` (at `/args/replay_until_seq`), or after the cut of an earlier `journal.rejected` but before that entry (at `/args/realm`). Such a snapshot may already hold what `front` wrote after the cut, and replay never visits entries at or before the attested head.
   **Stores of unknown position.** A store with no verified attested head can't be cut: replay doesn't know where to start. With `replay_until_seq` it is refused at `/args/replay_until_seq`, and when the journal holds an earlier `journal.rejected` it is refused at `/args/realm` unless its `data_generation` is `witness/<realm_id>.gen` (a copy made after the latest seal). `accept_journal_gap` waives neither, and these refusals come before the gap's. `journal.rejected` is written only for a cut the walk applied.
   **The instance journal.** With `expected_instance_head`, refuse with `conflict` unless `instance.jsonl` holds exactly that entry. This runs before every other check.
4. If `witness/<realm_id>.intent` records an interrupted finalise, resume it from its last completed step instead of starting over. Any other op's intent on a realm awaiting finalise is taken over (recovery can't finish it on a store that is behind the witness head). Its recorded lines are appended to the journal when they still chain onto it, so step 7 replays them, and the record is renamed `<realm_id>.intent.superseded-<UTC stamp>`. A tombstone or a realm creation is left to recovery.

*Then, in order.* Before step 5, `admin` writes the intent record: the attested head, the mode (`complete`, `gap` or `missing`), and the last completed step. It updates the record after each step. Every step is idempotent given the record.

5. Run forward schema migrations if the snapshot's store is older than the binary. Finalise does this, not start-up: a store is *restored* when its `data_generation` differs from `witness/<realm_id>.gen` (or that file is missing or unreadable) or its `journal_head` is not the witness head (other than ahead of it within an open journal commit), and start-up migration leaves a restored store untouched, so nothing writes it before the checks pass. A live store below the current schema still migrates at start-up. If the migration fails, the intent is removed and finalise refuses with `realm_not_ready`; each migration is atomic, so the store stays at a valid older schema.
6. Set `restore_epoch` to now and clear the store's attested head (a store these steps changed is no longer the copy its `snapshot.taken` names; a resume takes the start from its intent). Delete every realm session, refresh family, authorization code, gate session and ceremony, and void every pending invite. Clear `journal_outbox`. Steps 5–7 each end with a checkpoint, and a resume up to `replayed` takes `-wal` frames whose folded state carries the checked generation as its own.
7. Replay the journal (§4.5).
8. **Rebuild the configuration** from the last replayed `realm.applied` entry, or else the last one at or before the attested head.
   - If there is none (only possible with a gap or a missing journal), the configuration starts empty: the realm settings from the instance journal's `realm.created` (slug and auth host; display name set to the slug, default session lengths), a new gate client, no roles, no other clients and no routes. The result says `configuration: "requires_apply"`. The users' role assignments stay in the store, but a role `realm.apply` creates starts with no assignments (§10 step 7), so members are given those roles again.
   - Mark every client secret invalidated, current and previous (`secrets_invalidated`, hashes cleared). Delete the assignments of roles that a replayed `realm.applied` removed or created. Derive the gate client's redirect list. A configuration that names a gate host another realm holds, or whose auth host is another realm's gate host, is refused with `conflict` and the finalise stays open.
   - **`config_copy` is never read.**
9. **Replace every key.** `key.generate` twice and record the new kids in the intent; `key.activate` the first; then `key.keep_only` the two new kids. Every key named in the restored data is retired and absent from JWKS. The configuration lists only the new keys as `active` and `next`.
10. **Re-anchor the journal.**
    - If the journal was complete, it simply continues, and finalise writes the witness head for the current journal head (which also covers a rebuilt box that has no witness head).
    - If it was missing or had a gap, `admin` writes the new journal as a temp file whose first line is `journal.started {superseded_file, superseded_last_seq, superseded_last_hash}`. That line is numbered `superseded_last_seq + 1` and carries `prev` = `superseded_last_hash`; with no old journal the values are null, the line is `seq` 1, and `prev` is 64 zeros.
    - Then, as one recorded step: rename the old file aside as `<realm_id>.jsonl.superseded-<UTC stamp>`, rename the new file into place, and write the witness head for it. The intent records each rename, so a resume completes the swap and never leaves the witness head naming the wrong file. The superseded name is chosen at `checked`; if a different file already has it, finalise refuses before changing anything (see the copy below).
11. **Append and seal**, in one journal commit (§4.3): `journal.rejected` (whenever `replay_until_seq` was given), `realm.applied` for the rebuilt configuration, and `restore.finalised`. This sets the store's `journal_head` and the witness head. Write the configuration file and `config_copy`. Write a new `data_generation` to the store, then to the witness. Fsync every write. Write an audit record. Rebuild the registry. Finally, remove the intent record.

The order inside step 11: the configuration file is written first, in the commit's after-intent step, as for every configuration op. The commit's store effects then run in one transaction: clear the outbox, write `config_copy`, write the new `data_generation` with the attested head cleared (this is a live store now), set `restore_epoch`, and write the audit record. After the commit: the witness `.gen` file, the registry rebuild, and removing the intent. The seal's journal lines are, in order: `journal.rejected {after_seq, rejected}` (one or more, whenever this call had a cut), `realm.applied`, `restore.finalised {restore_epoch, snapshot_head}`; `snapshot_head` is the verified start, or `{0, zeros}`.

**Resume.** An open finalise intent bypasses the state check. Start-up recovery routes it to finalise's own handling, which leaves it open for the next call (or ends it over the store it replaced, below), never to the generic roll-forward (whose rollback guard refuses a store behind the witness head) or to the discard path (which would delete the new keys). The next `restore.finalise` call also resumes it, and must carry the same parsed arguments, otherwise it is refused as a call with other arguments (`conflict` at `/args`, changing nothing). The one change accepted is adding `accept_journal_gap` in answer to a resume's refusal at `/args/accept_journal_gap`. A reply lost to a crash stays lost: `realm.status` shows `revision` and `finalised_at`, and the audit record carries the counts.
- If the store under an open intent is no longer the restored one (a store put back after the crash), the finalise is abandoned before anything is sealed and the intent is removed.
- A resume reads the staged changes not yet journaled again before the seal. When there are any and `accept_journal_gap` was not recorded, it is refused with `conflict` at `/args/accept_journal_gap` and the intent stays; the same arguments plus `accept_journal_gap: true` resume it, and the intent records the acceptance.
- Start-up recovery and the flush end an open finalise intent, and log it, when the realm reads ready, not tampered, on a store whose generation is neither the one check 2 recorded nor the finalise's new one, and whose member rows match neither digest the finalise recorded (at check 2, or after steps 6–7): the store it replaced, put back. The next call starts from the checks. Only an intent at or before `keys_listed` is ended so: past it the signer may hold only the new keys, so the intent stays and the operator's next call decides. A store that still holds the finalise's member rows keeps the intent, whatever its generation and head.
- A `Tamper` result during a resume (the journal changed while the finalise was open) ends the attempt and removes the intent. The fix text says to restore the journal and run finalise again from the start.
- The journal lines of a resumed seal keep the actor they were first written with. The audit record names whoever finishes the finalise: the requester's socket if a call resumes it, `system` if start-up recovery does.
- The signer connection is checked again before key replacement, since the signer closes idle connections; idempotent signer calls retry once on a closed connection.

**Counts.** `restore.finalise` reports:
- `users_disabled_by_replay`: users `active` before the replay and not `active` after it;
- `passkeys_removed_by_replay`: the drop in credential rows across the replay;
- `clients_removed_by_replay`: app clients in the start configuration absent from the final one (0 with an unknown start);
- `users_joined_after_snapshot`: distinct `user.created` users, not rejected, absent from the store;
- `passkeys_added_after_snapshot`: distinct `credential.added` ids, not rejected, absent from the store and not removed later in the walk. Both counts are kept in TEMP tables of the replay transaction (credential ids by their SHA-256), never in `admin`'s own memory;
- `sessions_ended`: sessions live at the epoch;
- `secrets_invalidated`: the app clients in the rebuilt configuration;
- `keys_retired`: the keys the signer held before the first `key.generate`;
- `realm_admins_signable` and `brand_assets_missing`: as `health` computes them after the seal.

A seal for `requires_apply` marks its skeleton `realm.applied` with details `{"configuration":"requires_apply"}`. A later finalise that finds that as the last `realm.applied` reports `requires_apply` again, until a real `realm.apply` is journaled. `realm.status.finalised_at` is null unless the realm is `ready`.

**Refusal copy** (fixed text, with the fix line):
- A superseded journal name is taken: "The superseded journal name {name} of {slug} is taken; try again in a second." Fix: "Run restore.finalise again in a second." (`conflict` at `/args/realm`.)
- The store changed under an open finalise: "The store of {slug} changed while restore.finalise was open, so that finalise was abandoned before sealing." Fix: "Check that the backup to restore is in place, then run restore.finalise again; it starts from the checks." The intent is removed. (A change during the seal itself says it was sealing, and that any seal lines already journaled stay and the next finalise replays over them.)
- A journal changed during a finalise: fix "restore the journal and the backup, then run restore.finalise again from the start."
- A damaged journal: "The revocation journal for {slug} is damaged or was changed at entry {N}." Fix: "Restore the journal from the newest off-box copy, then run finalise again."

**Performance.** The target is a finalise of 5 s at 50,000 post-snapshot journal lines. The current build takes about 25 s there (optimised build: 9.4 s verifying the history, 15.6 s replay, keys and swap). A follow-up (a single history pass and a batched replay in one transaction) meets the target. Until then, a restore over a large gap takes tens of seconds. Finalise has no deadline: its checks read the whole store, so its time also grows with the store's size, and the control plane allows it at least 15 minutes (contract §6.1). It holds the instance configuration lock throughout, so `realm.apply`, `realm.tombstone`, other realms' finalise, the tick's registry rebuild and intent roll-forwards wait for it.

The realm becomes `ready`. The result's `revision` is the rebuilt configuration's revision. It is one more than the highest `realm.applied` revision in the files read, or 1 when there is none, and the control plane uses it as its next `expected_revision`.

**What restore costs users, told honestly.** After finalise:
- everyone must sign in again (one passkey tap);
- apps must have their new secret delivered;
- users who joined after the backup must be re-invited;
- passkeys added after the backup must be re-added;
- with `requires_apply`, the control plane must send its full `realm.apply` first.

`restore.finalise` returns these counts. The control plane prints them.

**Required tests.** These are IdP integration tests unless marked VM.
1. Disable a user → snapshot from before the disable → restore → finalise → the user is still disabled.
2. A passkey removed after the snapshot stays removed.
3. A refresh token issued before finalise fails.
4. An access token issued before finalise fails at userinfo and against a JWKS fetched after finalise.
5. A gate cookie from before finalise fails.
6. The realm refuses to serve every endpoint, the gate and the socket ops (contract §9.1 list) before finalise.
7. A same-box snapshot placed back is detected.
8. A raw older copy is detected through `journal_head` against the witness head.
9. A crash at each step of a journal commit does not trigger `awaiting_finalise`; restart finishes the commit from the intent, with no line lost or doubled.
10. A tombstoned realm's snapshot is refused.
11. A damaged journal chain is refused, and nothing changes.
12. A client removed after the snapshot stays removed.
13. Old client secrets fail after finalise.
14. A rollback to an older binary with a newer store gives `store_too_new`.
15. A newer `jv` gives `journal_too_new`.
16. (VM) The whole control-plane restore flow on a rehearsal VM.
17. Gate-route roles narrowed after the snapshot stay narrowed after restore; so do narrowed redirect URIs and `allowed_roles`.
18. A client created after the snapshot comes back with the same `client_id` and an invalid secret, and works after `client.rotate`.
19. A role purged after the snapshot is gone, with its assignments.
20. A data-only rollback (raw copy of the store) taken before a sign-out is detected.
21. A journal truncated by root is detected through the witness head; with the witness also rolled back, it is detected through `expected_journal_head`.
22. `replay_until_seq` rejects only `front`-origin grants after the cut. An `admin`-origin disable and a `front`-origin passkey removal after the cut are still replayed. A second restore of an older snapshot, without `replay_until_seq`, still skips exactly the rejected entries.
23. A missing journal, a journal older than the snapshot, a raw copy with no attested head, and a snapshot whose attested head lies in a superseded file are each refused without `accept_journal_gap`. With it, the journal is re-anchored with `journal.started`, its chain verifies, and replay reads through the superseded file.
24. A staged event outside `front`'s list, or with a forged `seq`, time or actor, is discarded as `journal.refused` (or kept only as claimed detail), and the realm stays `ready`.
25. A forged `config_copy` with a wider configuration has no effect on finalise; with no `realm.applied` in a gap restore, the result is `requires_apply`.
26. A forged `attested_head` (copied from the witness head into a live store, then raw-copied) is not verified, so the restore is a gap.
27. A crash at each finalise step resumes to the same result, including mid-way through the re-anchor's rename and witness swap.

## 12. Audit

- **Per realm,** in the `audit` table, hash-chained like the journal. It is never updated or deleted, except by realm tombstone, which deletes the store. It lives in a store `front` can write, so after a compromise of `front` only its off-box exports are evidence (§2.7).
- **Actor kinds:** `user` (with `user_id`), `admin_socket` (with the opaque `actor` string), `system` (the tick, the flusher, crash recovery or finalise), `client` (an app acting at `/enrol`, or at the refresh grant and `/revoke` as the authenticated client, with its `client_id`; `token.reuse_detected` and the `family.revoked` rows a refresh or `/revoke` writes carry it). A failed sign-in only claims to be a user, so its `signin.failed` and `credential.counter_regression` records have kind `user` with no `user_id`, and name the claimed user as their target. A failed sign-in that named no member of the realm writes no record: `front` logs it as `ceremony_failed` with `no audit record: no_member`, as for a failed client authentication. One that named a member is recorded at most 5 times per member per 10 minutes (counted in `rate_buckets`); further failures in that window are only logged (`member_budget_spent`, or `rate_table_full` when the bucket table is full). Records are therefore bounded by the realm's members, never by the callers.
- **Events** (each with its target and details):

  | Area | Events |
  |---|---|
  | Sign-in | `signin.succeeded`, `signin.failed` (reason), `credential.counter_regression` |
  | Invites | `invite.created`, `invite.redeemed`, `invite.revoked` |
  | App enrolment | `enrolment.created` (actor `client`; target the enrolment's invite id; details: the roles), `enrolment.consumed` (actor the member; details: the client id and the outcome, `new` or `existing`) |
  | Credentials | `credential.added`, `credential.renamed`, `credential.removed` |
  | Members | `user.disabled`, `user.enabled`, `user.reinvited`, `user.holdings_ended` (recovery ending what a member gained in a crash gap), `role.assigned`, `role.unassigned`, `realm_admin.granted`, `realm_admin.revoked` |
  | Sessions | `session.ended` (reason), `signout.everywhere` |
  | Tokens | `family.revoked` (reason), `token.reuse_detected` |
  | Clients and roles | `client.created`, `client.updated`, `client.removed`, `client.secret_rotated`, `role.created`, `role.retired`, `role.reenabled`, `role.purged` |
  | Realm and keys | `realm.applied`, `keys.rotated`, `keys.inconsistent`, `restore.finalised`, `op.recovered` (crash recovery finished an intent) |
  | Journal | `journal.refused` (staged events discarded, §4.3) |
  | Abuse | `rate.limited` (bucket) |

- **No `client.auth_failed` row.** A failed client authentication at `/token`, `/revoke` or `/enrol` presents no valid credential, so recording it would be an anonymous write, which §13 forbids. `front` logs `client_auth_failed` (the registry client id and the route template) and counts the failure buckets instead. Earlier drafts listed the event; it is not written.
- **Admin-side conditions that make a store untrustworthy** (`store_schema_tampered`, `unknown_store`) are reported as `health` warnings, never written into that store. An ignored marker is only logged.
- **Export** is through `audit.export` (contract §6.19). The control plane collects it into its own log retention.
  - **Record format.** One canonical-JSON line per record: `seq`, `at` (RFC 3339), `actor` (`{kind, id}`, with `id` null when there is none), `event`, `target`, `source_ip`, `request_id`, `details` (the stored JSON), `prev_hash` and `hash` (lowercase hex).
  - **Recomputing a hash.** `hash = sha256(prev_hash_bytes || canonical_json(flat))`, where `prev_hash_bytes` are the 32 raw bytes of `prev_hash`, and `flat` is `{seq, at, actor_kind, actor_id, event, target, source_ip, request_id, details, prev_hash}` with `at` as Unix seconds and `prev_hash` as lowercase hex. The first record's `prev_hash` is 64 zeros.
  - **A broken chain refuses.** `admin` verifies every row on the way out: `seq` contiguous from `after_seq + 1`, `prev_hash` equal to the previous row's `hash`, `hash` equal to the recomputed value, `details` valid JSON. On the first failure it writes no file and refuses with `conflict`, naming the record's `seq`. Keep what was exported before that record as evidence, then run `audit.export` again with `after_seq` set to that `seq` to continue past it.
- **Content:** never a secret, token, code, invite token, enrolment token, cookie value or ceremony data. A test asserts this (R20).

## 13. Abuse controls

**IP keys.** IPv4 is limited per address and IPv6 per `/64` prefix. Ceremony starts, authorize and the gate callback are also counted per network (the IPv4 `/24` or the IPv6 `/48`), at four times the per-key limit, so one allocation cannot present its many addresses as many sources; an IPv4-mapped IPv6 address counts as its IPv4 address. Each in-memory count keeps a key that has reached its limit for the rest of its window: when a realm's table is full and every key it holds is at the limit, none of them is dropped, and a request with a new key is let through uncounted until the window ends; `front` logs `rate_table_capped`, naming the realm and the counter. The counters whose requests write to the store (ceremony starts, authorize and the gate callback) count such a request from an address instead in one of 256 shared counts per realm and counter, chosen by a hash of the address's network (its IPv4 `/24` or IPv6 `/48`), each of a sixteenth of the request's limit a window (at least 1), and refuse it past that until the window ends. A network shares its count with the other networks that hash to it: the networks of one source reach only a few of the counts, and together the counts admit at most about 16 times the limit (at least 256) more requests a window. Filling a realm's table takes about 164 networks and reaching nine in ten of its shared counts about 600 more, so a client spread over that many separate networks can still use up a realm's shared counts for new addresses for the rest of the window; that is a flood of the scale that loads the whole server, which per-realm limits are not meant to absorb. For those three counters a member's key (a request counted only under a member's key) is never dropped to make room and needs no room in the realm's share, only in the key budget, as the realm's members bound that key space: such a request is always counted, and refused only past its limit or when the whole budget is full. A request is counted under its address and network keys together or not at all: a request either key refuses counts under neither. A full table makes room for all of a request's new keys before it counts any, and never by dropping another key of the same request; when only the request's own keys could be dropped, its new key is handled as in a table whose keys are all at the limit. For the three counters whose requests write to the store, a dropped key's count is not lost: it is added to the dropped tally of the shared count of the request that added the key. Dropping keys is free for the requests of a shared count until its tally reaches the per-key limit; past that, every new key of a request of that shared count is also counted in its shared count, however its room was found, and refused once that is spent, until the window ends. Taking turns at dropping each other's keys never resets a count: a network's keys are dropped and admitted again for free about the per-key limit a window, so dropping keys is never a way around the shared counts.

**Where limits are counted.**
- **Failure paths** are counted in the store (`rate_buckets`), per realm, in fixed windows. IP keys are hashed with `meta.rate_salt`. At most 50,000 bucket rows per realm, of which IP keys may fill 40,000: the rest stays for keys the configuration bounds (registered clients, the members named by failed sign-ins). Rows are deleted by the tick as soon as their window has ended (at most 10 minutes), and by `front` at once when the table is full. When it is still full, keys that already have a row keep counting, and a new IP key is counted in `front`'s memory instead (within the shared budget below) until the table has room; a `rate_table_full` error line is logged. The limiter never refuses everyone for lack of room, and never stops counting an address. A failure is counted only after the lookup that could have found something live of the caller's (an invite, an enrolment, a ceremony), and only while the caller's counters are under their limits, so a refused request writes nothing.
- **Volume limits on success paths** are counted in `front`'s memory, per realm, so they never write the store. They are lost on restart. All in-memory counts (the volume limiters and the per-browser failure counter, across every realm) share one budget of 32,768 keys. One realm holds at most a quarter of it, split evenly between the counters, so keys of one counter never take the room of another. Ended windows are dropped at least once a minute. A counter at its share of a realm drops that realm's keys with the lowest count to make room, so every new key is counted and a key that has been counted up stays counted. A member's key in the three counters whose requests write is never dropped and needs only room in the budget, outside the realm's share (see IP keys). Only when the whole budget is full and the counter holds nothing of the realm's to drop is a request with a new key refused (`429` until its window ends), and a `rate_memory_full` error line is logged. A counter whose keys of the realm are all at their limit lets a new key through uncounted, or counts it in its shared count, instead (see IP keys).
- **Signing** is limited inside the signer (§2.4).

Over a limit, the response is `429` with `Retry-After` and a plain page or JSON body.

| Bucket | Limit | Counted in | Settable |
|---|---|---|---|
| Ceremony starts, per IP key; a signed-in member's reauthentications and passkey adds per member instead | 300/min | memory | `ceremony_starts_per_ip_per_min` |
| Open ceremonies | 200 per IP key, counting sign-ins and invite or enrolment redemptions; at it a start replaces the IP key's oldest of those instead of being refused. 3 per pre-auth cookie. 20,000 per realm. At the realm cap, a start from an IP key holding fewer than 8 open ceremonies, or by a signed-in member, replaces the realm's oldest ceremony instead of being refused; only a key holding its share is refused. A start is checked against them with reads first, so one they refuse never takes the store's write lock | the `ceremonies` table itself | `ceremonies_per_ip`, `ceremonies_per_realm`; the 3 per cookie and the share of 8 are fixed |
| Ceremony finish failures | 10 per 10 min per pre-auth cookie → that cookie blocked for 10 min (memory); 300 per 10 min per IP key → finishes from that IP key that name no open ceremony of their own browser blocked for 10 min (store) | memory and store | the per-IP 300 is `failures_per_ip_per_10min`; the 10 per browser is fixed |
| Invite start with an invalid token | 10 per 10 min per pre-auth cookie (memory); 300 per 10 min per IP key, refusing only tokens that redeem no live invite (store) | memory and store | the per-IP 300 is `failures_per_ip_per_10min`; the 10 per browser is fixed |
| Authorize and `authorize/continue`, per IP key (one count for both), and the codes they issue per member | 600/min | memory | `authorize_per_ip_per_min` |
| Authorization codes, per realm session | 32 held at once; issuing another drops the session's oldest | the code rows themselves | fixed |
| `/token`, `/revoke` and `/enrol` client-auth failures (one set of buckets) | 5/min per `client_id` and 20/min per IP key, both applied only to requests whose secret does not verify, so the right secret is never refused by them | store | fixed |
| `/enrol`, per client | 1,000 per 10 min | the enrolment rows themselves | `enrolments_per_client_per_10min` |
| Live app enrolments, per realm | 20,000, each enrolling client holding at most an even share | the enrolment rows themselves | `live_enrolments_per_realm` |
| `/token` and `/revoke` total, per client (one count for both), counting only requests whose secret verifies | 300/min | memory | fixed |
| Passkey changes, per member: adding starts and removals count; past the limit adding is refused, removing never is | 10 per 10 min | memory | fixed |
| Passkey renames, per member; renaming to the current name writes nothing | 20 per 10 min | memory | fixed |
| Userinfo, per IP key | 600/min | memory | fixed |
| Gate callback, per IP key | 30/min | memory | fixed |
| Gate sessions, per realm session | 2 per host (signing in to a host again replaces the older ones); 256 across hosts | the gate session rows themselves | fixed |
| Signer | 20/s per `(realm, aud)`, burst 100; 200/s per realm | signer memory | fixed |
| Gate check | **Never limited.** It is on every request, and it fails closed anyway. | | |

**Realm limits.** The owner can raise or lower the settable limits per realm with `spec.limits` in `realm.apply` (contract §6.5; keys, defaults and ranges are there). There are eight: the five the app-enrolment design named, plus `ceremony_starts_per_ip_per_min` and `authorize_per_ip_per_min`, because either would refuse a legitimate spike before the other five are reached, and `journal_quota_mib`, the realm's journal quota (§4.3; 1,024 MiB by default, 64 to 65,536). The defaults are the limits above. The fixed limits stay fixed: 3 ceremonies per cookie, 10 failures per browser, the passkey changes per member, and every `/token`, `/revoke`, userinfo, gate and signer limit. `front` reads them from the realm configuration on every request, so a change applies at once to new counts; a lowered limit does not erase counts already made in the window. A key left out means its default, and the stored values are checked against their ranges when the configuration is read: a configuration that fails the check is damaged, and the realm is not ready until `admin` rewrites it. When a request is refused by a setting, `front` logs a `throttled` line (at most one a minute per setting) whose `limit` field is the key to raise. A fixed limit logs nothing. Raising a limit for an event never weakens the failure counters: the per-browser failure counter and the failure-path limits of `/token` stay fixed.

- **Shared-NAT friendliness:** success paths are never counted towards the failure buckets. Failures are counted at two levels, per browser (the hash of its pre-auth cookie, never the cookie) and per IP key; a failure counts at both and a request is refused when either is over its limit. A few browsers failing therefore block only themselves, and passkeys cannot be guessed, so the IP level exists only to bound the store writes and audit rows an abuser can cause. The IP limits are sized for an in-person event with hundreds of sign-ups a minute behind one address. The per-browser counter is kept in `front`'s memory (within the shared in-memory budget above), so it never writes the store; losing it lets only that browser try again. For a signed-in member's ceremonies (adding a passkey, recent authentication), the browser is keyed by the hash of the realm session cookie instead of the pre-auth cookie. Only the per-IP counter is in the store. It is written after the finish commits, so a crash between the two loses one count.
- **No user enumeration:** invite and sign-in failures are uniform, and nothing anywhere reveals whether a user exists.

**The anonymous-write invariant.** A request that carries no valid credential (realm session cookie, gate cookie, client secret, code, refresh token, bearer token or live invite token) never causes a store write, with three exceptions: a ceremony start, which writes one capped ceremony row; a failure-path rate bucket; and, when a finish consumes a ceremony row and names a member, its `signin.failed` (or `credential.counter_regression`) audit record, at most one per capped start and at most 5 `signin.failed` per member per 10 minutes (§12). An authorize that presents a live enrolment token carries a credential: it rewrites that row's token hash and adds no row. Pending authorize requests, gate transactions and form tokens live in MAC-protected cookies (§2.3). A test drives every anonymous path (gate navigation and non-navigation, authorize, the sign-in, invite, enrolment and end-session pages, enrolment cancel, discovery, JWKS, error paths) and asserts that the store's rows are unchanged apart from those exceptions (R33).

**Worst-case disk footprint under a flood.** At the default `ceremonies_per_realm`, 20,000 ceremony rows of at most 2 KiB is about 40 MiB per realm; at its maximum setting, 200,000 rows, about 400 MiB. Add at most 50,000 bucket rows of about 100 bytes, about 5 MiB. The audit table, which is never purged, grows under a flood only by the bounded `signin.failed` records of members named in it (§12): at most 720 a day per named member, whatever the number of addresses. An owner who raises the cap accepts that footprint for that realm. Live app enrolments are invite rows of a few hundred bytes: 20,000 by default (a few MiB), 200,000 at most, and they are created only by an authenticated app. Rows expire within 10 minutes and the tick purges them. A client holding many addresses can keep a realm's ceremony cap full. New starts from addresses holding few ceremonies, and every signed-in member's, still go through by replacing the oldest ceremony; a flood fast enough to replace a sign-in's ceremony before it finishes needs many addresses and, for IPv6, many `/48` prefixes. Existing sessions and other realms are unaffected.

## 14. Logging

- **Format:** JSON lines on stdout (Docker logs).
- **Fields:** `ts`, `level`, `role`, `request_id`, `realm` (slug), `route` (a path template, never the raw path), `status`, `ms`, `ip`, `event`, `msg`.
- **Never logged:**
  - query strings;
  - request bodies;
  - cookie values, including transaction cookies and form tokens;
  - `Authorization` headers;
  - tokens, codes, secrets, invite tokens, enrolment tokens or ceremony data.
- **Log-scan test (R20).** The whole integration suite runs with logs captured. The test fails on:
  - any `nbmcs_`, `nbmrt_`, `nbmac_`, `nbmiv_` or `nbmen_` substring;
  - any compact JWS (`eyJ…\.eyJ…\.`);
  - any cookie value the suite set;
  - any base64url challenge the suite saw.

## 15. Budgets and how they are measured (CI)

| Budget | Measure |
|---|---|
| ≤ 52,000 Rust lines (excluding tests, fuzz and examples) | `scripts/count-rust-lines.sh` in CI (non-blank, non-comment production lines; `*_tests.rs` files and `#[cfg(test)]` items excluded). Fails above the limit. |
| ≤ 250 crates in the release build | `cargo tree -e normal --prefix none --target all -p niobiumm \| sort -u \| wc -l`, with the ` (*)` repeat markers and ` (proc-macro)` suffixes stripped first, minus the workspace crates. Fails above the limit. |
| Source file ≤ 650 lines (soft, warning) and 900 (hard, failure) | A CI script. |
| ≤ 40 MB idle RSS across the three containers, with 64 realms | A container test. Provision 64 realms (one client and 10 users each) and touch each once. Wait for the real idle close (5 minutes; the release image has no test flags), plus the closer's 60 s period and a 30 s margin. It runs nightly and on a manual dispatch before each release (`proofs.yml`), not on every PR. Sum the three containers' cgroup `memory.current`. |
| ≤ 200 KB per idle realm | The same test: (RSS with 64 realms − RSS with 1) / 63. |
| 1,000 members per realm | An integration test. Bulk-create through a test-only path, then `member.list` and the admin page render are timed and reported (targets: under 1 s each), and sign-in latency is unchanged. Timings are reported, never asserted. |
| Gate check p95 < 1 ms (target) | Measured and reported, not gated, by the container test `gate_check_latency_1000_sessions` with 1,000 sessions. |

## 16. Dependencies and supply chain

**Crates:**
- webauthn-rs 0.6.2 (`conditional-ui`, `danger-allow-state-serialisation`);
- p256 and sha2 at the versions webauthn-rs resolves;
- hmac, at the version matching sha2;
- axum 0.8 (`http1`, `tokio`, `json`) and tower-http (only the layers used);
- tokio (`rt-multi-thread`, `net`, `macros`, `signal`, `sync`);
- rusqlite 0.43 (`bundled`), with extension loading not enabled;
- serde and serde_json;
- form_urlencoded and percent-encoding (OIDC query and form parsing; already in the lockfile);
- zeroize;
- rand_core with getrandom.
- Dev-only: webauthn-authenticator-rs (`softpasskey`) and jsonwebtoken (as a cross-check verifier).

**Policy:**
- **Banned:** openssl, openssl-sys, ring, aws-lc-rs, native-tls (`cargo deny` bans).
- **Licences:** only permissive licences are allowed (the list lives in `deny.toml`).
- **Advisories:** `cargo deny check advisories` on every PR and nightly. `cargo audit` nightly.
- **Updates:** Dependabot for cargo, docker and github-actions.

**The image:**
- built from a pinned digest of the distroless static `:nonroot` base (default user 65532, so a bare `docker run` never runs as root; compose sets each role's uid), with the binary built for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`;
- `panic = "abort"`, LTO;
- an SBOM generated at build time;
- reproducible: the same commit gives the same image digests (the commit time as `SOURCE_DATE_EPOCH`, timestamps rewritten to it, a pinned BuildKit), checked nightly and verifiable with `scripts/repro-image.sh`;
- signed per the control plane's release chain.

## 17. Code rules

- `#![forbid(unsafe_code)]` in every crate.
- Clippy, as errors outside tests: `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `indexing_slicing`, `unreachable`, `string_slice`, `arithmetic_side_effects` (where practical), `as_conversions`.
- `panic = "abort"`. It is acceptable only because the lints above make input-driven panics a build error, and the fuzz targets (§18.3) back that up.
- Fail noisily: no fallbacks that hide problems. Every error type carries `{code, field, message, fix}`, all the way to the page or the socket.
- Files: 650-line soft limit and 900-line hard limit, enforced in CI.
- Open-source hygiene:
  - nothing in the repository names a private project, host, person or customer;
  - examples use `example.com`;
  - CI runs a denylist check, with the denylist itself kept outside the repository and supplied to CI as a secret;
  - a pre-commit hook runs the same check locally.

## 18. Test strategy

### 18.1 Layers

1. **Unit tests** in each crate.
2. **Integration tests** (`tests/`). They start the real binary's three roles as processes, with temporary directories that stand in for the mounts. They drive HTTP with a real client and passkeys with `webauthn-authenticator-rs` softpasskey, and the admin socket with raw JSON lines. **They run in CI on every PR from the first commit.**
3. **Container tests** (CI, Docker): the image with real mounts, uids, `read_only` and `network: none`, plus the budgets and the containment proof (§18.4).
4. **The OpenID conformance suite** (Basic OP and Config OP), run as a manually dispatched CI workflow. It is heavy, so it never runs on a pull request. Its browser cannot perform WebAuthn and its `oidcc` plans send no PKCE, so the workflow starts `front` with two shims that exist only in `test-hooks` builds (which cannot be compiled into a release): an auto-login for a named user, and a PKCE waiver for named client ids. Present PKCE values are still checked in full, and without the flags PKCE is required (R06). The run therefore covers everything except PKCE and the passkey ceremony, which the IdP's own tests cover.
5. **Fuzzing** (`cargo-fuzz`), with targets for:
   - the authorize query parser;
   - the token request form parser;
   - the JWS parser and verifier;
   - the cookie and Basic-auth decoders, including the transaction cookies and form tokens;
   - the admin socket line parser and `realm.apply` validation;
   - the configuration file parser;
   - the journal line parser, the staged-event parser and the intent-record parser;
   - `admin`'s defensive store open, against mutated database files;
   - the redirect-URI validator.

   Short runs in CI; a long campaign run on demand.

### 18.2 Test catalogue: acceptance-programme scenarios that apply to the IdP

Each row becomes at least one named test. Scenarios that belong to the control plane are marked **CP**; the IdP supplies their fixtures and the fake-IdP contract.

| Scenario | Test |
|---|---|
| A new app with managed identity | **CP** end to end. IdP: `realm.apply` create + `mint_for` → the discovery document, then a full code flow with softpasskey. |
| A second, unrelated app gets an independent realm | Two realms on one auth host. A user in A has no session in B. B's client can't redeem A's codes or refresh tokens. Tokens from A fail at B's userinfo. Pending authorizes in A and B in one browser don't overwrite each other. |
| A deliberately shared realm gives SSO | One sign-in, then authorize for a second client in the same realm completes with no ceremony. Each client's tokens carry only its own roles. |
| Invitations and roles | Invite with roles → enrol → token roles match. An app role named `admin` gives no realm-admin powers. |
| Self-service credential lifecycle | Add a passkey, rename it, remove it (which ends the sessions and revokes the families, offline ones included, that came from it), refuse removing the last one, and run reinvite recovery. |
| Wrong audience, client, issuer or type; expired or not-yet-valid; unknown or retired key; algorithm confusion | Userinfo and the cross-check verifier reject each one. `alg: none`, HS256-with-public-key and an `at+jwt`/`JWT` swap each have their own test. |
| Incorrect redirect URI, open redirect, parsing ambiguity, mix-up, code injection, concurrent transactions | Exact-match tests with variants: case, trailing slash, `%2F`, `//`, `\`, `https:evil`, unicode. `iss` in the response. A second authorize for the same realm in the same browser replaces the first; finishing the first tab's sign-in never completes the other request. A transaction cookie presented for another realm, host or purpose is refused. |
| WebAuthn: wrong origin or RP, reused or expired challenge, wrong credential association, missing UV, malformed input | Each one on enrolment, sign-in, add-passkey and reinvite separately. |
| A project declaration tries another realm's or client's credential, a foreign host or wider roles | `realm.apply` refusals: a gate host that has routes in another realm, route roles not a subset, `mint_for` naming another client, any secret other than the one minted in the response (R-checks). |
| Account linking, renaming, or re-creating a project name, a stale client id | A re-joined label gets a new `client_id`. Old refresh tokens for the removed client fail. A tombstoned slug can't be reused. |
| Bypassing a private route through another path | **CP** (Caddy tests). IdP: the gate never answers `200` on any error. An unknown route gives `503`. |
| A lower-lane token presented to production | Realms are the separation. A staging host is a gate host in the same realm by design (documented). |
| Registration, invite, token and recovery floods | Rate-limit tests per bucket. Bounded open ceremonies per IP key, per cookie and per realm. Anonymous requests write nothing else (R33). A legitimate user behind the same IP still signs in. |
| Revoking a user, client or session while sessions and refresh tokens exist | Disable → every session, family, gate session, pending invite and ceremony ends in one transaction. Client removal → its families end. The bounds are documented: access tokens live at most 5 minutes, and userinfo is immediate. |
| The app IdP stops | **CP**: the gate gives `503`, and other projects are unaffected. IdP: a clean restart resumes sessions; open transactions are dropped and the user clicks again. |
| Key rotation during ordinary service | Scheduled rotation with the overlap. Tokens signed just before rotation validate through `retiring`. Emergency rotation, with and without `retire_previous_now`. An unknown `kid` is rejected. |
| Interrupted provisioning, rotation, migration, revocation or finalise | A fault-injection test kills `admin` after each recorded step of every intent-bearing op, and kills `front` between a change and its marker touch. A restart gives a consistent state: the configuration, store, journal and witness agree, no journal line is lost or doubled, and there is no partial apply. |
| Back up and restore with revocations after the snapshot | All §11 tests. |
| A replacement host with issuer continuity | **CP** VM. IdP: a realm restored onto empty data and configuration directories, with journals placed, comes up with the same issuer, slug and `sub` values. Test: `issuer_continuity_on_a_rebuilt_box`. |
| Measurements: footprint, latency, revocation bounds | §15 budgets, and the reported gate latency. |

Out of scope for the IdP (control-plane or later-release scenarios): dashboard actions, multi-admin operators, plugin browser containment, the management lock, and platform-IdP token confusion, which doesn't exist until the platform IdP does. The issuer check in §4.6 of the contract is the hook those future tests will use.

### 18.3 Fuzz targets

Listed in §18.1.

**Invariant:** no input to any target may panic, allocate without bound, or take more than 100 ms.

### 18.4 Containment proof

A cargo feature, `containment-demo`, is off by default. Release builds refuse to compile with it, enforced by a `compile_error!` under `cfg(not(debug_assertions))`. It adds a hidden endpoint to `front`, `POST /__containment/{action}`, that executes a fixed list of non-shell actions on request.

The test runs the image and asserts that each of these actions **fails**:
- read `/proc/self/environ` for secrets (there are none: no secret is passed in the environment);
- read the keys path (not mounted);
- connect to the admin socket (not mounted);
- open an outbound TCP connection (no route);
- write outside the mounts (read-only root);
- write a file in the configuration directory (read-only mount);
- write a file in the journal directory (not mounted);
- write the witness files (read-only mount);
- replace or unlink `signer.sock` (read-only mount);
- ask the signer to sign a non-schema claim set (refused);
- `key.generate` as `front`'s uid (refused by peer uid).

It also runs these actions, which succeed inside `front`, and asserts that `admin` defeats each one:
- **plant a trigger** on a store table: `admin` detects it (`store_schema_tampered`, realm `awaiting_finalise`) and the trigger never fires in `admin`;
- **plant a view** shadowing a table name: detected the same way;
- **stage a forged `admin`-only event** (`realm.applied`, `journal.rejected`, `snapshot.taken`), a staged row carrying a forged `seq`, time or origin, and a `front` event claiming a forged time and actor: the first two are discarded as `journal.refused`, the third is journaled with `admin`'s own `seq` and time and its claims kept only in `details.claimed`, and the realm stays `ready`;
- **write a forged `config_copy`, `journal_head` and `attested_head`**: none of them changes what `admin` or finalise does;
- **create a store file and a marker for a realm that doesn't exist**: ignored and warned about.

`front`'s attempt to **swap a store for a symbolic link** to another store fails with `EPERM`, since the sticky store directory keeps it from renaming a file of admin's. The test then puts that link in place from outside, owned by `front`'s uid, and asserts that `admin` refuses to open it and takes the realm offline.

The proof shows only what §2.7 claims. What `front` **can** do while compromised is documented there, not tested away.

## 19. Security regression checklist

Each item is a named test (`r01_…` to `r56_…`, or the name the ledger gives) in the integration suite (container suite where marked), and the list lives in the repository as `SECURITY_REGRESSIONS.md`.

| # | Test |
|---|---|
| R01 | An empty or missing client secret is rejected. A confidential client can't exist without a secret (`realm.apply` without `mint_for` for a new client with redirects is refused). The gate client can never authenticate at `/token` or `/revoke`. |
| R02 | Codes and refresh tokens are bound to their client. Another client's code or refresh token is rejected, and the family is revoked. |
| R03 | No implicit re-enrolment. A passkey attaches to an existing user only through a reinvite for that user. The user and their first passkey are created in one transaction (fault injected between them → no user row). |
| R04 | Ceremony state is consumed on every finish attempt, even a failed one. A failed finish can't be retried on the same challenge. A request refused as malformed before the ceremony lookup is not a finish attempt (§5). Concurrent invite redemptions produce exactly one winner. |
| R05 | Integration tests and `cargo deny` run in CI on every PR. This is a CI configuration test: the workflow file is checked by a script. |
| R06 | PKCE S256 is required for every client and the gate. `plain` is refused. The test isolates the PKCE path, with every other parameter valid. |
| R07 | An ID token is refused as an access token at userinfo (`typ`). |
| R08 | Removing a passkey, disabling a user and signing out each revoke the dependent sessions, families and gate sessions. |
| R09 | Rotation keeps the overlap. A retired key stops validating. `kid` equals the RFC 7638 thumbprint. |
| R10 | Restore safety: all §11 tests. |
| R11 | The refresh grant checks the family's client against the authenticated client. |
| R12 | A code is bound to its exact `redirect_uri` at `/token`. |
| R13 | WebAuthn authentication is bound to the browser that started it (the ceremony is bound to the `__Host-nbm-pre` cookie) and to the user found by handle within the realm. A ceremony started in browser A can't be finished in browser B. |
| R14 | No panic on malformed input at any endpoint or socket op: short, garbled, oversized, wrong-type and non-UTF-8 values. Backed by the fuzz targets. |
| R15 | Protocol-relative and scheme-relative redirect values (`//evil.example`, `\\evil.example`, `https:evil.example`, `/\evil.example`) are refused in `realm.apply`, at authorize, at end-session and as gate return paths. |
| R16 | DPoP is not advertised and a `DPoP` header changes nothing. If DPoP is ever added, nonces must have been issued by the server. |
| R17 | Redirect matching is exact. No wildcard can be stored through any path. |
| R18 | The gate fails closed: store unreadable, configuration unreadable, unknown route, awaiting finalise. Never `200`. A signer outage leaves existing gate sessions working (§8); with the signer down no new gate session can be created. (Header stripping is a control-plane test.) |
| R19 | Cross-realm isolation with colliding ids. The same `user_id`, credential id, client label and route id in two realms are never confused. Cookies of realm A (`__Host-nbm-s-a`, `__Host-nbm-authz-a`) have no effect on realm B on the same auth host, and a transaction cookie is refused outside its own realm, host and purpose. |
| R20 | No secrets in logs or audit (§14 log scan, including the `nbmen_` prefix). |
| R21 | A snapshot from `export.snapshot`, placed back on the same box, is detected. |
| R22 | A raw older store copy is detected (`journal_head` behind the witness head). |
| R23 | Sessions ended after a snapshot don't come back after restore and finalise. |
| R24 | The invite token never reaches the server in a URL: the page posts it from the fragment. |
| R25 | The signer refuses non-schema claims, a wrong `iss`, `exp - iat > 300`, unknown realms, and key ops from `front`'s uid, and enforces its per-`(realm, aud)` and per-realm rate limits. |
| R26 | Refresh reuse revokes the family only. The realm session survives, and another client's grant survives. |
| R27 | The last active realm admin can't be disabled or demoted. The last *signable* realm admin (active, with at least one passkey) can't be reinvited, but an admin with no passkeys always can be. A member can't remove their last passkey. |
| R28 | End-session with a valid `id_token_hint` signs out only when the browser's realm session cookie is the session the hint's `sid` names; otherwise, and without a valid hint, nothing is signed out until the confirmation page is POSTed with the right `Origin` and form token. |
| R29 | A gate sign-out by cross-site GET or POST does nothing. |
| R30 | No user enumeration: invite, sign-in and error responses are byte-identical across "unknown", "disabled" and "wrong realm" (timing within the noise of a 50-sample comparison). |
| R31 | Disable voids a pending reinvite (it can't be redeemed afterwards) and kills in-flight ceremonies (a finish started before the disable fails). Reinvite of a disabled user is refused. |
| R32 | Removing a passkey revokes the offline families that came from that credential; offline families from the user's other passkeys survive. |
| R33 | Anonymous gate navigation and anonymous authorize write no store rows. The full anonymous-write invariant (§13) holds across every anonymous path, the enrolment page and its cancel included. |
| R34 | (Container) `front` can't write the configuration directory, the journal, the witness or the signer socket (§18.4). |
| R35 | A data-only rollback of the store after any revocation (sign-out, sign out everywhere, family revoke, access-token revoke, invite void, secret rotation, key rotation) is detected. |
| R36 | A configuration narrowed after a snapshot (client removed, redirect URIs, `allowed_roles`, gate-route roles, retired role, shorter session) stays narrowed after restore. |
| R37 | Journal tampering is detected: a truncated or rewritten journal against the witness head, and a journal and witness rewritten together against `expected_journal_head`. |
| R38 | Incident recovery: finalise with `replay_until_seq` rejects `front`-origin grants after that entry, and a later restore keeps exactly those entries rejected. |
| R39 | A gate host can belong to only one realm: `realm.apply` refuses it, and the check consults only that realm. |
| R40 | `client.rotate` with `revoke_previous` (old secret fails at once) and `revoke_families` (refresh fails at once), and `keys.rotate` with `retire_previous_now` (the key leaves JWKS and userinfo refuses its tokens at once), take effect immediately. |
| R41 | `config_copy` is never trusted at restore: a forged, wider `config_copy` changes nothing, and a gap restore with no `realm.applied` comes back `requires_apply`. |
| R42 | `front` can't induce a false gap (forged staged `seq` or `attested_head`), a forged `journal_head` takes only its own realm to `awaiting_finalise` and is never rewritten into a ready realm, and refused staged events never take the realm offline. |
| R43 | (Container) A planted trigger, a planted view and a symbolic-link store are each detected by `admin` as `store_schema_tampered`, and none of them runs in `admin`. |
| R44 | `replay_until_seq` keeps `admin`-origin events and every reduction of access after the cut. |
| R45 | Fake store files and fake markers for unknown realms are ignored and warned about; they never create a realm. |
| R46 | Finalise and every intent-bearing admin op resume after a crash at each step, to the same result as an uninterrupted run. |
| R47 | A restore that leaves no active realm admin with a passkey reports `realm_admins_signable: 0` in the finalise result and `no_signable_admin` in health. |
| R48 | A migration that fails or is killed partway leaves the store at its old schema, openable by the previous binary. Fault injection is run at each migration step. |
| R49 | `X-Forwarded-For` with zero or several entries is refused, never guessed. |
| R50 | Brand values reach CSS only as validated tokens. Configured text is HTML-escaped, never reaches CSS, and carries its `lang`. A test applies every slot filled with markup and quote characters and checks the rendered page. |
| R51 | `/r/<realm>/brand/<sha256>` serves only images the realm's current brand names, with the contract §6.21 headers; another realm's hash, an unreferenced hash and a malformed hash are all `404`. |
| R52 | `asset.put` detects the type from content and refuses anything that isn't PNG, JPEG, WebP or SVG, whatever the bytes claim to be. |
| R53 | An app enrolment is bound to the client that created it: an `/authorize` from another client, and a replay after expiry or consumption, get the one uniform `access_denied`. Concurrent finishes produce exactly one member. |
| R54 | An app enrolment can't grant a role outside the client's current `enrolment.roles`, an inactive role, or realm admin, at `/enrol` or at consumption. |
| R55 | Cancelling on the enrolment page redirects to the app with `access_denied` and `state`, and leaves the enrolment live. |
| R56 | The new-member and existing-member outcomes return redirects that are byte-identical apart from the code; only the `/token` response tells them apart. |

## 20. Things the control plane must do (summary for control-plane authors)

These are contract requirements that are easy to miss:
1. Route only `/r/*` on auth hosts and `/__boxmunge/gate/*` on gated hosts to `front`, and send the proxy token on every request.
2. Strip client-sent `X-Forwarded-*` and `X-Boxmunge-*` on gated hosts before `forward_auth`. Strip `__Host-bm-gate` and `__Host-bm-gate-txn` from the `Cookie` header before the app.
3. On gated hosts, strip any `Set-Cookie` from the app's responses that sets `__Host-bm-gate` or `__Host-bm-gate-txn`, so an app can't plant or fix a gate session.
4. Overwrite `X-Forwarded-For` with exactly one address (`header_up X-Forwarded-For {client_ip}`).
4a. Pass the cookie-strip vectors in contract §7.1 in the proxy's own tests.
4b. Export journals on the contract §6.18 freshness cadence.
5. Back up realms only through `export.snapshot`, never by copying store files. Ship journals off-box with `journal.export`, and keep copies per the retention rule in contract §6.18: the latest copy, replaced only by a copy verified to extend it, plus the last copy before each re-anchor.
6. Keep the latest `(last_seq, last_hash)` per realm from `journal.export` off-box, and pass it to `restore.finalise` as `expected_journal_head`.
7. Restore per contract §9.2, and roll the IdP back as a restore (contract §9.4). After finalise:
   - mint a new secret for every member client;
   - use the returned `revision` as the next `expected_revision`;
   - when `configuration` is `requires_apply`, send `realm.apply` with the full spec before anything else.
8. When a broken socket connection leaves the result of an op unknown, assume it happened: call `client.rotate` for a lost secret, or `member.reinvite` for a lost invite link.
9. On a leaked client secret, call `client.rotate` with `revoke_previous: true`, and add `revoke_families: true` if tokens may have leaked too.
10. Raise `health.realms[].journal_head_ok: false` and `keys_consistent: false` as errors, and show every entry of `health.realms[].warnings` to the operator.
11. Never log the result of `member.list`, `invite.create`, `member.reinvite`, `client.rotate` or `realm.apply` (secrets and personal data).
12. When finalise refuses because of a journal gap, show the operator the refusal and pass `accept_journal_gap: true` only after explicit confirmation.
13. After a suspected compromise of `front`, respond through the admin socket first, then restore a pre-incident snapshot and finalise with `replay_until_seq` at the last pre-incident journal entry (§2.7).
14. Keep the source file of every brand image. After a restore onto a rebuilt box, put each image named in finalise's `brand_assets_missing` again with `asset.put`. Show `low_contrast` warnings from `realm.apply` to the operator.
