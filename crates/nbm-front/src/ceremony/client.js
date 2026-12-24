// The ceremony script. Every word it shows comes from the server: error bodies carry their own
// message, and everything else is looked up in the form's data-msgs attribute.
//
// A browser honours a passkey prompt only while the press that asked for it is fresh, so the
// first thing a press waits for is always the authenticator. Every ceremony a page may need is
// started before the press: when the page loads, and again while it sits idle, or, on pages
// that start one only for the person, as they start pressing. A press that finds none ready
// waits for the one starting (or starts one); when it is ready while the press still counts as
// fresh (where the browser says so), the press goes on to the authenticator, and otherwise it
// asks for another press.
//
// This file is the first part of a page script: the Rust side wraps it, the ceremony modes
// (ceremonies.js) and any page-specific part (admin.js) after it, in one function, then sets
// up every [data-mode] element.
"use strict";
// Ceremonies are started again this often while the page is idle.
const REFRESH_MS = 240000;
// A ceremony the server started lives five minutes; one older than this is not used, so its
// finish never arrives after the server has let it go.
const LIVE_MS = 270000;
// A recent authentication stops counting here this long before the server's limit, so an
// action sent just in time never arrives just too late.
const RECENT_MARGIN_S = 30;
const nowS = () => Math.floor(Date.now() / 1000);

// What the forms of one page share: the recent-authentication ceremony, by its start URL, and
// until when (unix seconds) the last authentication counts.
const page = { reauth: {}, recentUntil: null };
const recent = () => page.recentUntil !== null && nowS() < page.recentUntil - RECENT_MARGIN_S;

// Calls `tick` every REFRESH_MS, and at once when a hidden page is shown again after longer
// than that (browsers slow the timers of hidden pages).
const whileIdle = (tick) => {
  let last = Date.now();
  const run = () => {
    last = Date.now();
    tick();
  };
  setInterval(run, REFRESH_MS);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible" && Date.now() - last > REFRESH_MS) run();
  });
};

// Keeps one server ceremony ready. `start` resolves like postJson; `live` is the ready
// ceremony or null; `pending` the start under way or null (a settled start is never pending,
// so one whose ceremony has grown too old is started again); `drop` forgets the ceremony once
// a finish has been sent for it. Only the latest start makes its ceremony the ready one.
const keeper = (start) => {
  let current = null;
  let startedAt = 0;
  let inflight = null;
  return {
    live: () => (current && Date.now() - startedAt < LIVE_MS ? current : null),
    pending: () => inflight,
    drop: () => {
      current = null;
    },
    begin: () => {
      current = null;
      const run = (async () => {
        const started = await start();
        if (inflight !== run) return started;
        inflight = null;
        if (started.ok) {
          current = started.data;
          startedAt = Date.now();
        }
        return started;
      })();
      inflight = run;
      return run;
    },
  };
};

// base64url (no padding) <-> ArrayBuffer.
const fromB64u = (s) => {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out.buffer;
};

const toB64u = (buf) => {
  let bin = "";
  for (const b of new Uint8Array(buf)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

// A fresh copy of the server's options with every binary field decoded; the original is
// never touched, so the same options can be decoded again on a retry.
const decodeOptions = (options) => {
  const pk = { ...options.publicKey, challenge: fromB64u(options.publicKey.challenge) };
  const ids = (list) => list.map((c) => ({ ...c, id: fromB64u(c.id) }));
  if (pk.user) pk.user = { ...pk.user, id: fromB64u(pk.user.id) };
  if (pk.excludeCredentials) pk.excludeCredentials = ids(pk.excludeCredentials);
  if (pk.allowCredentials) pk.allowCredentials = ids(pk.allowCredentials);
  return { ...options, publicKey: pk };
};

// Asks the authenticator for a new passkey from the server's creation options and returns
// the answer in the shape the server reads.
const createPasskey = async (options) => {
  const cred = await navigator.credentials.create(decodeOptions(options));
  return {
    id: cred.id,
    rawId: toB64u(cred.rawId),
    type: cred.type,
    response: {
      attestationObject: toB64u(cred.response.attestationObject),
      clientDataJSON: toB64u(cred.response.clientDataJSON),
    },
    extensions: cred.getClientExtensionResults(),
  };
};

// Asks the authenticator for an assertion and returns it in the shape the server reads. With
// a `signal` the request keeps the server's own mediation (conditional, behind the field);
// without one it is the explicit request a press makes. Options are decoded afresh.
const getAssertion = async (options, signal) => {
  const decoded = decodeOptions(options);
  const cred = await navigator.credentials.get(
    signal ? { ...decoded, signal } : { publicKey: decoded.publicKey },
  );
  const r = cred.response;
  return {
    id: cred.id,
    rawId: toB64u(cred.rawId),
    type: cred.type,
    response: {
      authenticatorData: toB64u(r.authenticatorData),
      clientDataJSON: toB64u(r.clientDataJSON),
      signature: toB64u(r.signature),
      userHandle: r.userHandle ? toB64u(r.userHandle) : null,
    },
    extensions: cred.getClientExtensionResults(),
  };
};

// The page modes whose actions may need a recent authentication; a page part adds its own.
const RECENT_MODES = new Set(["add", "account"]);

// Sets up one ceremony form (or a page's script root); a page may carry several.
const setup = (form) => {
  const msgs = JSON.parse(form.dataset.msgs);
  // An id the page did not carry is a bug; the reader still gets a sentence, never "undefined".
  const say = (id) => (Object.prototype.hasOwnProperty.call(msgs, id)
    ? msgs[id]
    : msgs["msg.unexpected"]);

  // The page's own status line when it has one, else an alert made for the form.
  const show = (text) => {
    let out = form.querySelector("[data-status], [role=alert]");
    if (!out) {
      out = document.createElement("p");
      out.setAttribute("role", "alert");
      form.prepend(out);
    }
    out.textContent = text;
    out.hidden = false;
  };

  const clear = () => {
    const out = form.querySelector("[data-status], [role=alert]");
    if (out) out.hidden = true;
  };

  // POSTs `body` as JSON to `url`. Resolves to {ok: true, data} or {ok: false, status, error,
  // retryAfter}, where `error` is the server's {code, field, message, fix} or one made from
  // data-msgs, and `retryAfter` the seconds of a Retry-After header (0 without one).
  const postJson = async (url, body) => {
    let resp;
    try {
      resp = await fetch(url, {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
    } catch (_) {
      return { ok: false, status: 0, error: { code: "network", message: say("msg.network") } };
    }
    let data = null;
    try {
      data = await resp.json();
    } catch (_) {
      data = null;
    }
    if (resp.ok && data !== null) return { ok: true, data };
    const error = data && data.error
      ? data.error
      : { code: "unexpected", message: say("msg.unexpected") };
    const retryAfter = Number(resp.headers.get("retry-after")) || 0;
    return { ok: false, status: resp.status, error, retryAfter };
  };

  // Shows a failed result: the server's message, then its fix when it has one.
  const showError = (result) => {
    const e = result.error;
    show(e.fix ? `${e.message} ${e.fix}` : e.message);
  };

  // What to tell the person when the authenticator did not answer: a decline or an abort is
  // a cancellation, a passkey this device already holds says so, anything else is unexpected.
  const declinedMsg = (e) => {
    if (["NotAllowedError", "AbortError"].includes(e.name)) return say("msg.cancelled");
    if (e.name === "InvalidStateError") return say("msg.already_on_device");
    return say("msg.unexpected");
  };

  // A failed result for an authenticator that did not answer.
  const declined = (e) => ({ ok: false, status: 0, error: { code: "cancelled", message: declinedMsg(e) } });

  // Waits for `starting` (a ceremony start) and makes it the press's answer: the start's
  // refusal; or, with `ceremony` (its keeper) and `go`, the press going on to `go` with the
  // ready ceremony while the browser still counts the press as fresh (it says so through
  // navigator.userActivation; a browser that does not say is asked again); or a request to
  // press again.
  const ready = async (starting, ceremony, go) => {
    const started = await starting;
    if (!started.ok) return started;
    const live = ceremony ? ceremony.live() : null;
    const fresh = navigator.userActivation ? navigator.userActivation.isActive : false;
    if (live && go && fresh) return go(live);
    return { ok: false, status: 0, error: { code: "again", message: say("msg.press_again") } };
  };

  // The page's one recent-authentication ceremony, kept ready from shortly before the last
  // authentication stops counting. A form that may need it but has no data-recent-until is a
  // bug, and says so.
  const reauthKeeper = () => {
    const d = form.dataset;
    if (d.recentUntil === undefined) return null;
    if (page.recentUntil === null) page.recentUntil = Number(d.recentUntil);
    if (page.reauth[d.reauthStartUrl]) return page.reauth[d.reauthStartUrl];
    const k = keeper(() => postJson(d.reauthStartUrl, { form_token: d.reauthStartToken }));
    k.busy = false;
    k.finish = (ceremony, credential) => postJson(d.reauthFinishUrl, {
      form_token: d.reauthFinishToken,
      ceremony: ceremony.ceremony,
      credential,
    });
    const soon = () => nowS() >= page.recentUntil - RECENT_MARGIN_S - REFRESH_MS / 1000;
    // Also called by a press that holds `busy`: the press is done with any ceremony by then, so
    // readying the next one at once saves the press a stale client clock would otherwise cost.
    k.keepReady = () => (soon() && !k.live() ? k.begin() : null);
    whileIdle(() => {
      if (!k.busy && soon()) k.begin();
    });
    k.keepReady();
    page.reauth[d.reauthStartUrl] = k;
    return k;
  };

  // The press's one authenticator call, as a recent authentication with the ceremony kept
  // ready. Resolves like postJson; on success the last authentication counts from now.
  const reauthenticate = async (reauth, ceremony) => {
    let credential;
    try {
      credential = await getAssertion(ceremony.options, null);
    } catch (e) {
      return declined(e);
    }
    reauth.drop();
    const proved = await reauth.finish(ceremony, credential);
    if (proved.ok) {
      page.recentUntil = proved.data.recent_until;
    } else {
      await reauth.begin();
    }
    return proved;
  };

  // Runs `action` (a function that posts) for a press whose action needs a recent
  // authentication. When the last one no longer counts, the press's first step is the
  // authenticator, with the ready ceremony, and the action follows. A refusal of the action
  // for want of one is an ordinary failure that the next press answers, never a loop.
  const withRecent = async (reauth, action) => {
    if (!recent()) {
      const ceremony = reauth.live();
      if (!ceremony) return ready(reauth.begin());
      const proved = await reauthenticate(reauth, ceremony);
      if (!proved.ok) return proved;
    }
    const result = await action();
    if (!result.ok && result.error.code === "reauth_required") {
      page.recentUntil = 0;
      await reauth.keepReady();
    }
    return result;
  };

  const ui = { form, say, show, clear, showError, postJson, declinedMsg, declined, ready };
  const run = modes[form.dataset.mode];
  if (!run) {
    show(say("msg.unexpected"));
    return;
  }
  if (RECENT_MODES.has(form.dataset.mode)) {
    const reauth = reauthKeeper();
    if (!reauth) {
      show(say("msg.unexpected"));
      return;
    }
    ui.reauth = reauth;
    ui.withRecent = (action) => withRecent(reauth, action);
    ui.reauthenticate = (ceremony) => reauthenticate(reauth, ceremony);
  }
  run(ui);
};

// One entry per page mode; a page whose mode has no entry is a bug and says so.
const modes = {};

// Every form's Enter presses its button instead of submitting the page.
const pressOnEnter = (form, button) => {
  form.onsubmit = (e) => {
    e.preventDefault();
    button.click();
  };
};
