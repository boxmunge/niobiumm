# Security regressions

Each item below is a named integration test (`r01_…` to `r56_…`, or the name its `Test:` line gives). The `Test:` line is filled in as the test lands. Source: spec §19.

## R01

An empty or missing client secret is rejected. A confidential client can't exist without a secret (`realm.apply` without `mint_for` for a new client with redirects is refused). The gate client can never authenticate at `/token` or `/revoke`.

Test: admin part: `create_new_client_without_mint_for_refused`, `mint_for_gate_only_client_refused` (nbm-admin/tests/apply.rs); `/token` half: `r01_empty_or_missing_secret_refused`, `r01_gate_client_never_authenticates` (nbm-front/src/oidc/token/client_auth_tests.rs); `/revoke` half: `r01_revoke_gate_client_and_empty_secret_refused` (nbm-front/src/oidc/revoke_tests.rs).

## R02

Codes and refresh tokens are bound to their client. Another client's code or refresh token is rejected, and the family is revoked.

Test: code half: `r02_other_clients_code_refused_and_no_family` (nbm-front/src/oidc/token/grant_tests.rs; a code is consumed before any family exists, so there is none to revoke); refresh half: `r11_refresh_checks_family_client` (nbm-front/src/oidc/token/refresh_tests.rs), which revokes the family on a client mismatch.

## R03

No implicit re-enrolment. A passkey attaches to an existing user only through a reinvite for that user. The user and their first passkey are created in one transaction (fault injected between them → no user row).

Test: `r03_reinvite_attaches_to_existing_user_only` (nbm-front/src/ceremony/invite_tests.rs); `r03_fault_between_user_and_credential_leaves_no_user` (niobiumm/tests/ceremonies_faults_e2e.rs: a real abort at `front.enrol.after_user`, then no member and the invite still redeems).

## R04

Ceremony state is consumed on every finish attempt, even a failed one. A failed finish can't be retried on the same challenge. Concurrent invite redemptions produce exactly one winner.

Test: `r04_failed_finish_cannot_retry`, `r04_concurrent_redemptions_one_winner` (nbm-front/src/ceremony/invite_tests.rs).

## R05

Integration tests and `cargo deny` run in CI on every PR. This is a CI configuration test: the workflow file is checked by a script.

Test: `scripts/check-ci-config.sh` (run by the `ci` workflow's config job).

## R06

PKCE S256 is required for every client and the gate. `plain` is refused. The test isolates the PKCE path, with every other parameter valid.

Test: app clients: `r06_plain_or_missing_pkce_refused_in_isolation` (nbm-front/src/oidc/authorize/errors_tests.rs), `r06_wrong_or_malformed_verifier_refused` (nbm-front/src/oidc/token/grant_tests.rs); the gate: `row6_redirect_shape_and_writes_nothing` (nbm-front/src/gate/redirect_tests.rs, always `S256`), `callback_refusals_set_no_session` (nbm-front/src/gate/callback_tests.rs, a wrong verifier fails).

## R07

An ID token is refused as an access token at userinfo (`typ`).

Test: `confusion_id_token_as_access_refused`, `confusion_access_as_id_hint_refused` (nbm-front/src/oidc/bearer_tests.rs); `r07_id_token_refused_at_userinfo` (nbm-front/src/oidc/userinfo_tests.rs).

## R08

Removing a passkey, disabling a user and signing out each revoke the dependent sessions, families and gate sessions.

Test: session part: `r08_sign_out_revokes_session_families_gate_sessions`, `r08_remove_revokes_dependents` (nbm-front/src/account/actions_tests.rs); the disable half is in the R31 tests, page part `page_disable_stages_socket_equivalent_events` (nbm-front/src/admin/members_effects_tests.rs) and, against the real binary, `admin_page_end_to_end` (niobiumm/tests/admin_e2e.rs: the disable's `session.ended` and `family.revoked` reach the journal); the gate-session half is pending.

## R09

Rotation keeps the overlap. A retired key stops validating. `kid` equals the RFC 7638 thumbprint.

Test: signer and admin part: `kid_is_rfc7638_thumbprint` (nbm-signer/tests/signer.rs), `keys_rotate_new_active_and_next_previous_retiring` (nbm-admin/tests/config_ops.rs); validation part: `r09_next_and_retiring_keys_verify`, `confusion_retired_key_refused`, `confusion_unknown_kid_refused` (nbm-front/src/oidc/bearer_tests.rs).

## R10

Restore safety: all §11 tests.

Test: finalise half: nbm-admin/tests/finalise.rs, finalise_checks.rs, finalise_scenarios.rs, finalise_resume.rs, and the real-binary `restore_end_to_end` (niobiumm/tests/restore_e2e.rs). Real tokens, codes, gate cookies and secrets (spec §11 tests 3, 4, 5, 6's endpoint half and 13): `r10_restored_credentials_never_work_again` and `r10_gap_restore_resets_the_same_way` (niobiumm/tests/restore_tokens_e2e.rs). Issuer continuity on a rebuilt box (spec §18): `issuer_continuity_on_a_rebuilt_box` (niobiumm/tests/restore_rebuilt_box_e2e.rs). Spec §11 test 16: (VM) the whole control-plane restore flow on a rehearsal VM.

## R11

The refresh grant checks the family's client against the authenticated client.

Test: `r11_refresh_checks_family_client` (nbm-front/src/oidc/token/refresh_tests.rs).

## R12

A code is bound to its exact `redirect_uri` at `/token`.

Test: `r12_redirect_uri_must_match_exactly` (nbm-front/src/oidc/token/grant_tests.rs).

## R13

WebAuthn authentication is bound to the browser that started it (the ceremony is bound to the `__Host-nbm-pre` cookie) and to the user found by handle within the realm. A ceremony started in browser A can't be finished in browser B.

Test: `r13_ceremony_bound_to_browser`, `r13_handle_from_other_realm_not_found` (nbm-front/src/ceremony/signin_tests.rs).

## R14

No panic on malformed input at any endpoint or socket op: short, garbled, oversized, wrong-type and non-UTF-8 values. Backed by the fuzz targets.

Test: socket part (admin and signer sockets): `bad_json_refused_and_the_connection_survives`, `a_non_utf8_line_is_bad_json`, `oversize_line_refused_and_closed` (nbm-admin/tests/socket.rs), `bad_lines_get_error_responses` (nbm-signer/tests/signer.rs); the fuzz targets (`fuzz/fuzz_targets/`, run by `fuzz/run.sh`; spec §18.3) `authorize_query`, `end_session_query`, `token_form`, `redirect_uri`, `cookie_header`, `txn_cookie`, `form_token`, `jws`, `socket_line`, `realm_apply`, `config_file`, `journal_line`, `journal_line_diff`, `journal_file`, `staged_event`, `intent_record`, `store_open`, `journal_history` and `finalise_args`; front skeleton: `malformed_headers_refused_cleanly` (nbm-front/src/mw/client_ip.rs), `host_case_and_port_refused` (nbm-front/src/http/router_tests.rs); each front endpoint's malformed-input tests sit with that endpoint's own tests.

## R15

Protocol-relative and scheme-relative redirect values (`//evil.example`, `\\evil.example`, `https:evil.example`, `/\evil.example`) are refused in `realm.apply`, at authorize, at end-session and as gate return paths.

Test: validation part: `redirect_uri_r15_variants_refused` (nbm-types/tests/vectors.rs); authorize half: `r15_redirect_variants_never_redirect` (nbm-front/src/oidc/authorize/errors_tests.rs); end-session half: `r15_post_logout_variants_never_redirect` (nbm-front/src/oidc/end_session/flow_tests.rs); gate return paths: `return_path_rules` (nbm-front/src/gate/redirect_tests.rs: `//evil.example`, `/\evil.example`, a tab inside the path, `https:evil.example`, `\\evil.example`, a non-ASCII byte and 2,000 bytes each become `/` or are cut to 1,024 bytes) and the `Location` assertion in `callback_creates_session_bound_to_host_realm_session` (nbm-front/src/gate/callback_tests.rs).

## R16

DPoP is not advertised and a `DPoP` header changes nothing. If DPoP is ever added, nonces must have been issued by the server.

Test: `discovery_no_dpop` (nbm-front/src/oidc/discovery_tests.rs), `r16_dpop_header_changes_nothing` (nbm-front/src/oidc/token/grant_tests.rs).

## R17

Redirect matching is exact. No wildcard can be stored through any path.

Test: validation part: `redirect_uri_r15_variants_refused` (nbm-types/tests/vectors.rs, includes `https://*.example/cb`); authorize half: `r17_redirect_match_is_exact` (nbm-front/src/oidc/authorize/errors_tests.rs); end-session half: `r15_post_logout_variants_never_redirect` (nbm-front/src/oidc/end_session/flow_tests.rs, which includes a trailing slash, an upper-case host and an added query); gate matching: `gate_client_authorize_accepts_only_derived_callbacks`, `gate_client_with_app_uri_is_broken_page`, `resume_rechecks_gate_callback_list` (nbm-front/src/oidc/authorize/gate_client_tests.rs: the gate client at authorize matches only its derived callback URIs, byte for byte).

## R18

The gate fails closed: store unreadable, configuration unreadable, unknown route, awaiting finalise. Never `200`. A signer outage never changes the answer for an existing gate session, which keeps working; with the signer down, no new gate session can be created: the sign-in redirect and the callback answer the clear `503` page and write nothing. (Header stripping is a control-plane test.)

Test: unit half: `r18_check_fails_closed`, `signer_outage_keeps_existing_gate_session_working` (nbm-front/src/gate/check_tests.rs), `callback_signer_down_is_clear_page_and_code_unspent`, `callback_unusable_config_is_503_and_code_unspent` (nbm-front/src/gate/callback_tests.rs); end to end against the real binary (niobiumm/tests/gate_e2e.rs): `r18_gate_fails_closed_end_to_end` (a valid gate session, then an unreadable configuration file, then a tombstoned realm: each answer is `503`, never `200`) and `signer_outage_keeps_gate_sessions_working` (the signer process killed: the existing session checks `200` for 15 s, a browser with no gate cookie gets `503` `gate-signer-down` within 8 s, and signs in within 8 s of the signer's return).

## R19

Cross-realm isolation with colliding ids. The same `user_id`, credential id, client label and route id in two realms are never confused. Cookies of realm A (`__Host-nbm-s-a`, `__Host-nbm-authz-a`) have no effect on realm B on the same auth host, and a transaction cookie is refused outside its own realm, host and purpose.

Test: front skeleton half: `txn_cookie_wrong_realm_host_purpose_refused` (nbm-front/src/cookies/txn.rs), `authz_cookie_is_read_by_the_served_realm_slug` (nbm-front/src/http/router_tests.rs); admin page part: `admin_of_other_realm_has_no_power` (nbm-front/src/admin/write_tests.rs); authorize half (user ids, credential ids, client labels, codes, session and authorization cookies): `r19_colliding_ids_across_realms`, `r19_authz_and_session_cookies_never_cross_realms` (niobiumm/tests/oidc_e2e.rs); refresh, userinfo and hint half (spec §18.2, a second app): `r19_refresh_and_userinfo_never_cross_realms` (niobiumm/tests/oidc_tail_e2e.rs; a hint from another realm is no hint there, so end-session shows the confirmation page and ends nothing: `end_session_hint_from_other_realm_ends_nothing`, nbm-front/src/oidc/end_session/flow_tests.rs); colliding gate route ids: `r19_colliding_route_ids_two_realms` (nbm-front/src/gate/check_tests.rs: the same route id on two realms' hosts, and a gate session row in the other realm's store grants nothing).

## R20

No secrets in logs or audit (§14 log scan, including the `nbmen_` prefix).

Test: admin half: `member_list_never_logged`, `invite_token_only_in_reply` (niobiumm/tests/members_e2e.rs); front skeleton half: `log_scan_finds_no_secrets` (niobiumm/tests/front_skeleton.rs) and the scan the harness runs when it is dropped (nbm-testkit/src/harness.rs); front ceremony half: the scan after every test in niobiumm/tests/ceremonies_e2e.rs and ceremonies_faults_e2e.rs, with every cookie, form token, ceremony id, challenge and invite token noted; admin page part: `page_invite_link_shown_once` (nbm-front/src/admin/invites_tests.rs) and the scan after every test in niobiumm/tests/admin_e2e.rs, with the page's invite and reinvite links noted; token half: the scan after every test in niobiumm/tests/oidc_e2e.rs, with every code, ID token, access token, refresh token, client secret and authorization cookie noted, and the log checks in `code_exchange_returns_verified_tokens`, `signer_down_at_token_fails_closed` and `signer_refusal_or_no_token_fails_closed` (nbm-front/src/oidc/token/grant_tests.rs); tail half: the scan after every test in niobiumm/tests/oidc_tail_e2e.rs, with every refresh, access and ID token, hint and cookie noted, and `hint_never_logged` (nbm-front/src/oidc/end_session/flow_tests.rs); gate half: the scan after every test in niobiumm/tests/gate_e2e.rs, with every gate cookie, transaction cookie, `state`, `nonce`, code, form token and session cookie noted, `check_never_logs_request_data` (nbm-front/src/gate/check_tests.rs) and `callback_never_logs_secrets` (nbm-front/src/gate/callback_tests.rs). Export part: `audit_export_holds_no_secrets` (nbm-admin/tests/audit_export.rs), `exports_hold_no_secrets` (niobiumm/tests/exports_e2e.rs). App enrolment part: `nbmen_` is one of the scanned prefixes (nbm-testkit/src/logscan.rs), and the scan after `enrolment_end_to_end` (niobiumm/tests/enrolment_e2e.rs) with every enrolment token, code, ID, access and refresh token, client secret, authorization transaction id and cookie noted; the cookies of `oidc_code_flow_end_to_end` are noted too.

## R21

A snapshot from `export.snapshot`, placed back on the same box, is detected.

Test: `snapshot_has_fresh_generation_never_in_witness`, `placed_back_snapshot_is_awaiting_finalise` (nbm-admin/tests/export_snapshot.rs), `snapshot_placed_back_detected_by_admin_and_front` (niobiumm/tests/exports_e2e.rs).

## R22

A raw older store copy is detected (`journal_head` behind the witness head).

Test: `store_behind_the_witness_head_is_awaiting_finalise` (nbm-admin/tests/realms.rs), `rollback_detected_store_behind_witness_refused_and_nothing_written` (nbm-journal/tests/commit.rs), `store_behind_witness_refuses_before_writing` (nbm-admin/tests/recover_retry.rs). Export part: `raw_copy_before_disable_detected_by_admin_and_front` (niobiumm/tests/exports_e2e.rs).

## R23

Sessions ended after a snapshot don't come back after restore and finalise.

Test: `r23_ended_sessions_stay_ended_even_copied_back` (niobiumm/tests/restore_sessions_e2e.rs): the reset, and the snapshot's rows copied back after finalise still refused by `restore_epoch`. The admin-level half is `runtime_is_reset` (nbm-admin/tests/finalise.rs).

## R24

The invite token never reaches the server in a URL: the page posts it from the fragment.

Test: `r24_token_only_from_fragment` (nbm-front/src/ceremony/invite_tests.rs); `r24_invite_url_fragment_only` (niobiumm/tests/ceremonies_e2e.rs: the URL shape, and no access-log `route` or `msg` holds the token).

## R25

The signer refuses non-schema claims, a wrong `iss`, `exp - iat > 300`, unknown realms, and key ops from `front`'s uid, and enforces its per-`(realm, aud)` and per-realm rate limits.

Test: `sign_refuses_extra_claim_and_wrong_kind_claims`, `sign_refuses_wrong_iss`, `sign_refuses_long_exp`, `sign_refuses_unknown_realm`, `key_ops_refused_from_front_uid`, `sign_rate_limit_per_aud`, `sign_rate_limit_per_realm` (nbm-signer/tests/signer.rs).

## R26

Refresh reuse revokes the family only. The realm session survives, and another client's grant survives.

Test: `r26_reuse_revokes_family_only` (nbm-front/src/oidc/token/refresh_tests.rs); against the real binary, with the winner's new token dead too and the session still signing on silently: `r26_reuse_end_to_end` (niobiumm/tests/oidc_tail_e2e.rs).

## R27

The last active realm admin can't be disabled or demoted. The last *signable* realm admin (active, with at least one passkey) can't be reinvited, but an admin with no passkeys always can be. A member can't remove their last passkey.

Test: socket half: `disable_last_active_admin_refused`, `reinvite_last_signable_admin_refused`, `reinvite_admin_without_passkeys_allowed`, `disable_only_signable_admin_allowed_and_health_warns` (nbm-admin/tests/member_state.rs); page part: `r27_page_disable_last_active_admin_refused`, `r27_page_revoke_last_active_admin_refused`, `r27_page_reinvite_last_signable_admin_refused`, `r27_page_reinvite_admin_without_passkeys_allowed`, `r27_page_disable_with_another_admin_ok`, `two_admins_revoke_each_other_one_refused` (nbm-front/src/admin/members_tests.rs); page and socket against the real binary: `r27_page_and_socket_agree` (niobiumm/tests/admin_e2e.rs); member clause: `last_passkey_refused_with_copy` (nbm-front/src/account/actions_tests.rs); a page write while the admin socket holds a member op's intent is refused with `admin_busy` and goes through once the intent is gone: `member_write_refused_while_member_intent_open` (nbm-front/src/admin/members_tests.rs).

## R28

End-session with a valid `id_token_hint` signs out only when the browser's realm session cookie is the session the hint's `sid` names; otherwise, and without a valid hint, nothing is signed out until the confirmation page is POSTed with the right `Origin` and form token.

Test: `r28_hint_with_matching_cookie_signs_out`, `r28_hint_without_cookie_or_other_sid_ends_nothing`, `r28_no_hint_needs_confirm_post` (nbm-front/src/oidc/end_session/flow_tests.rs); the duplicate and the stale-cookie cases: `duplicate_form_token_is_forbidden`, `confirm_post_with_stale_or_malformed_cookie_clears_it`; against the real binary: `oidc_tail_end_to_end` (niobiumm/tests/oidc_tail_e2e.rs).

## R29

A gate sign-out by cross-site GET or POST does nothing.

Test: `r29_cross_site_get_does_nothing`, `r29_cross_site_post_does_nothing` (nbm-front/src/gate/signout_tests.rs: a `GET` only shows the confirmation page; a `POST` with no `Origin`, another host's `Origin` or a form token bound to another cookie ends nothing); end to end: `gate_end_to_end` (niobiumm/tests/gate_e2e.rs: a `POST` with no `Origin` and one from the auth host are `403` and the gate session still checks `200`).

## R30

No user enumeration: invite, sign-in and error responses are byte-identical across "unknown", "disabled" and "wrong realm" (timing within the noise of a 50-sample comparison).

Test: `r30_failures_byte_identical` (nbm-front/src/ceremony/signin_tests.rs); `r30_failure_timing_within_noise` (niobiumm/tests/ceremonies_faults_e2e.rs: 50 samples per class on separate addresses, byte-identical replies, medians within the noise bound).

## R31

Disable voids a pending reinvite (it can't be redeemed afterwards) and kills in-flight ceremonies (a finish started before the disable fails). Reinvite of a disabled user is refused.

Test: admin half: `disable_voids_pending_reinvite`, `reinvite_disabled_user_refused`, `disable_ends_everything_in_one_commit` (nbm-admin/tests/member_state.rs); ceremony-finish half: `r31_disable_kills_in_flight_ceremonies` (niobiumm/tests/ceremonies_faults_e2e.rs); page part: `page_disable_stages_socket_equivalent_events`, `page_reinvite_disabled_refused` (nbm-front/src/admin/members_effects_tests.rs).

## R32

Removing a passkey revokes the offline families that came from that credential; offline families from the user's other passkeys survive.

Test: `r32_remove_revokes_offline_from_that_credential_only` (nbm-front/src/account/actions_tests.rs).

## R33

Anonymous gate navigation and anonymous authorize write no store rows. The full anonymous-write invariant (§13) holds across every anonymous path, the enrolment page and its cancel included.

Test: front skeleton half: `anonymous_paths_write_nothing` (niobiumm/tests/front_skeleton.rs); ceremony part: `anonymous_ceremony_paths_write_only_ceremonies_and_buckets` (niobiumm/tests/ceremonies_e2e.rs); admin page part: `anonymous_admin_get_redirects_and_writes_nothing` (nbm-front/src/admin/page_tests.rs) and the admin paths in `anonymous_paths_write_nothing`; authorize part: `anonymous_authorize_sets_txn_and_writes_nothing` (nbm-front/src/oidc/authorize/flow_tests.rs) and the authorize, continue and `/token` paths in `anonymous_paths_write_nothing` (a refused `/token` request moves only the failure buckets); app enrolment part: `enrolment_cancel_redirects_access_denied_with_state` (nbm-front/src/oidc/enrolment/page_tests.rs: an anonymous authorize with an enrolment, the enrolment page and cancel leave the store unchanged); userinfo, `/revoke` and end-session part: `anonymous_paths_write_nothing` also sends userinfo with no token, `/revoke` with bad client authentication, and a GET and a bad POST to end-session, and `anonymous_get_sets_pre_cookie_only` (nbm-front/src/oidc/end_session/flow_tests.rs); gate half: `row6_redirect_shape_and_writes_nothing` (nbm-front/src/gate/redirect_tests.rs) and the gate paths in `anonymous_paths_write_nothing` (a check that starts a sign-in, a fetch, an unknown route, the callback with no transaction, and the sign-out `GET` with no cookie and `POST` with no `Origin`).

## R34

(Container) `front` can't write the configuration directory, the journal, the witness or the signer socket (§18.4).

Test: compose part: `front_cannot_reach_admin_socket`, `compose_settings_match_contract`; containment proof: `containment_proof_in_containers` (the write, egress, socket and signer refusals) (niobiumm/tests/containers).

## R35

A data-only rollback of the store after any revocation (sign-out, sign out everywhere, family revoke, access-token revoke, invite void, secret rotation, key rotation) is detected.

Test: `r35_sign_out_rollback_detected`, `r35_sign_out_everywhere_rollback_detected`, `r35_family_revoke_rollback_detected`, `r35_access_token_revoke_rollback_detected`, `r35_invite_void_rollback_detected`, `r35_secret_rotation_rollback_detected` and `r35_key_rotation_rollback_detected` (niobiumm/tests/rollback_detect_e2e.rs). The box stops front first and admin by SIGTERM (normally its final flush journals the front-origin revocations; the deterministic proof is `sigterm_flushes_staged_events_before_admin_exits` in niobiumm/tests/shutdown.rs). Disable is covered by `raw_copy_before_disable_detected_by_admin_and_front` (niobiumm/tests/exports_e2e.rs).

## R36

A configuration narrowed after a snapshot (client removed, redirect URIs, `allowed_roles`, gate-route roles, retired role, shorter session) stays narrowed after restore.

Test: `narrowed_config_stays_narrowed`, `client_removed_stays_removed` (nbm-admin/tests/finalise_scenarios.rs).

## R37

Journal tampering is detected: a truncated or rewritten journal against the witness head, and a journal and witness rewritten together against `expected_journal_head`.

Test: journal part: `chain_detects_rewrite`, `chain_detects_truncation_against_witness`, `witness_hash_mismatch_detected` (nbm-journal/tests/chain.rs), `a_truncated_journal_is_head_not_ok` (nbm-admin/tests/realms.rs); the finalise part: `damaged_chain_refused_nothing_changes`, `truncated_journal_detected_by_witness`, `journal_and_witness_rewritten_detected_by_expected_head` (nbm-admin/tests/finalise_checks.rs).

## R38

Incident recovery: finalise with `replay_until_seq` rejects `front`-origin grants after that entry, and a later restore keeps exactly those entries rejected.

Test: `cut_rejects_only_front_grants` (nbm-admin/src/ops/finalise/replay_tests.rs), `replay_until_seq_rejects_front_grants_and_sticks` (nbm-admin/tests/finalise_scenarios.rs).

## R39

A gate host can belong to only one realm: `realm.apply` refuses it, and the check consults only that realm.

Test: `gate_host_in_other_realm_refused_naming_realm`, `unknowable_gate_hosts_of_another_realm_refuse_new_routes` (nbm-admin/tests/apply.rs, apply_integrity.rs), `registry_refuses_shared_gate_host` (nbm-store/tests/registry.rs); check half: `r19_colliding_route_ids_two_realms` (nbm-front/src/gate/check_tests.rs: the check resolves the realm from the registry by host and consults only that realm).

## R40

`client.rotate` with `revoke_previous` (old secret fails at once) and `revoke_families` (refresh fails at once), and `keys.rotate` with `retire_previous_now` (the key leaves JWKS and userinfo refuses its tokens at once), take effect immediately.

Test: admin part (the configuration and journal effect): `client_rotate_revoke_previous_removes_prev_hash`, `client_rotate_revoke_families_journals_detection_entry`, `keys_rotate_retire_previous_now_deletes_private_key` (nbm-admin/tests/config_ops.rs); `every_fault_point_recovers_to_uninterrupted_result` (niobiumm/tests/fault_points.rs) covers `client.rotate` with `revoke_families` under a real abort. Immediacy at the front: `r40_revoke_families_refresh_fails_at_once` (refresh is `invalid_grant` and userinfo with a live access token is `401`) and `r40_retire_previous_now_userinfo_refuses` (a token from the retired key gets `401` once front has reloaded the configuration) (niobiumm/tests/oidc_tail_e2e.rs).

## R41

`config_copy` is never trusted at restore: a forged, wider `config_copy` changes nothing, and a gap restore with no `realm.applied` comes back `requires_apply`.

Test: `forged_config_copy_ignored`, `gap_without_applied_requires_apply` (nbm-admin/tests/finalise_scenarios.rs).

## R42

`front` can't induce a false gap (forged `journal_head`, staged `seq` or `attested_head`), and refused staged events never take the realm offline.

Test: journal part: `commit_refused_rows_journaled_and_realm_stays_ready` (nbm-journal/tests/commit.rs), `staged_*` (nbm-journal/tests/staged.rs); container: `containment_proof_in_containers` (niobiumm/tests/containers); process level: `containment_plants_defeated_process_level` (niobiumm/tests/containment_e2e.rs). The finalise half is R41's.

## R43

(Container) A planted trigger, a planted view and a symbolic-link store are each detected by `admin` as `store_schema_tampered`, and none of them runs in `admin`.

Test: store part: `planted_trigger_detected_as_tampered`, `planted_view_detected`, `admin_open_refuses_symlink` (nbm-store/tests/open.rs), `a_tampered_store_is_awaiting_finalise_with_a_health_warning` (nbm-admin/tests/realms.rs); container: `containment_proof_in_containers` (niobiumm/tests/containers); process level: `containment_plants_defeated_process_level` (niobiumm/tests/containment_e2e.rs).

## R44

`replay_until_seq` keeps `admin`-origin events and every reduction of access after the cut.

Test: `cut_rejects_only_front_grants` (nbm-admin/src/ops/finalise/replay_tests.rs), `replay_until_seq_rejects_front_grants_and_sticks` (nbm-admin/tests/finalise_scenarios.rs).

## R45

Fake store files and fake markers for unknown realms are ignored and warned about; they never create a realm.

Test: admin part: `health_lists_unknown_store_top_level` (nbm-admin/tests/realms.rs); container: `containment_proof_in_containers` (niobiumm/tests/containers); process level: `containment_plants_defeated_process_level` (niobiumm/tests/containment_e2e.rs).

## R46

Finalise and every intent-bearing admin op resume after a crash at each step, to the same result as an uninterrupted run.

Test: admin part (every intent-bearing op, real process abort at every admin fault point): `every_fault_point_recovers_to_uninterrupted_result`, `every_fault_point_has_a_scenario` (niobiumm/tests/fault_points.rs); in-process steps in nbm-admin/tests/recover_ops.rs, recover_lifecycle.rs, recover_retry.rs. Finalise: the finalise scenarios of the same `every_fault_point_recovers_to_uninterrupted_result`, and the in-process resume steps in nbm-admin/tests/finalise_resume.rs. Member ops (`member.disable`, `member.enable`, `member.reinvite`) at every commit point and their `.commit` points: same tests; in-process steps in nbm-admin/tests/recover_members.rs.

## R47

A restore that leaves no active realm admin with a passkey reports `realm_admins_signable: 0` in the finalise result and `no_signable_admin` in health.

Test: `no_signable_admin_after_restore` (nbm-admin/tests/finalise_scenarios.rs).

## R48

A migration that fails or is killed partway leaves the store at its old schema, openable by the previous binary. Fault injection is run at each migration step.

Test: `migration_failure_leaves_old_schema`, `later_step_failure_keeps_earlier_steps`, `fault_after_user_version_before_commit_rolls_back` (nbm-store/tests/migrate.rs).

## R49

`X-Forwarded-For` with zero or several entries is refused, never guessed.

Test: `xff_rules`, `malformed_headers_refused_cleanly` (nbm-front/src/mw/client_ip.rs); `layer_order_keeps_xff_inside_the_token` (nbm-front/src/http/router_tests.rs: the header is read only inside the proxy-token layer).

## R50

Brand values reach CSS only as validated tokens. Configured text is HTML-escaped, never reaches CSS, and carries its `lang`. A test applies every slot filled with markup and quote characters and checks the rendered page.

Test: `r50_every_slot_escaped_with_lang` (nbm-front/src/pages/mod_tests.rs), `r50_applied_brand_renders_escaped` (niobiumm/tests/front_pages.rs).

## R51

`/r/<realm>/brand/<sha256>` serves only images the realm's current brand names, with the contract §6.21 headers; another realm's hash, an unreferenced hash and a malformed hash are all `404`.

Test: `r51_brand_route_serves_only_named_images`, `svg_served_with_sandbox_csp` (niobiumm/tests/front_pages.rs), `brand_route_rejects_non_hex_before_lookup` (nbm-front/src/http/brand_tests.rs).

## R52

`asset.put` detects the type from content and refuses anything that isn't PNG, JPEG, WebP or SVG, whatever the bytes claim to be.

Test: `asset_put_refuses_bad_input`, `detect_types` (nbm-store/tests/assets.rs), `asset_put_types_and_cap` (nbm-admin/tests/apply_brand.rs).

## R53

An app enrolment is bound to the client that created it: an `/authorize` from another client, and a replay after expiry or consumption, get the one uniform `access_denied`. Concurrent finishes produce exactly one member.

Test: `enrolment_bound_to_creating_client` (nbm-front/src/oidc/enrolment/page_tests.rs), `enrolment_concurrent_finishes_one_member` (nbm-front/src/oidc/enrolment/create_tests.rs), `claim_consume_miss_rolls_back` (nbm-front/src/oidc/enrolment/claim_tests.rs); the replay after consumption against the real binary in `enrolment_end_to_end` (niobiumm/tests/enrolment_e2e.rs).

## R54

An app enrolment can't grant a role outside the client's current `enrolment.roles`, an inactive role, or realm admin, at `/enrol` or at consumption.

Test: `enrol_roles_subset_and_active`, `enrol_default_roles_must_be_active` (nbm-front/src/oidc/enrol_tests.rs), `enrolment_cannot_grant_outside_enrolment_roles_or_admin` (nbm-front/src/oidc/enrolment/create_tests.rs), `claim_grants_only_roles_still_grantable` (nbm-front/src/oidc/enrolment/claim_tests.rs).

## R55

Cancelling on the enrolment page redirects to the app with `access_denied` and `state`, and leaves the enrolment live.

Test: `enrolment_cancel_redirects_access_denied_with_state` (nbm-front/src/oidc/enrolment/page_tests.rs).

## R56

The new-member and existing-member outcomes return redirects that are byte-identical apart from the code; only the `/token` response tells them apart.

Test: `new_and_existing_redirects_identical_but_code` (nbm-front/src/oidc/enrolment/claim_tests.rs); the outcomes at `/token` against the real binary in `enrolment_end_to_end` (niobiumm/tests/enrolment_e2e.rs).
