// The ceremony pages' modes: invite, enrolment, sign-in, confirm, add a passkey and the account
// form. This part follows client.js in the same page script and uses its helpers (setup's ui,
// keeper, whileIdle, createPasskey, getAssertion, recent, pressOnEnter) and registers each
// mode in its `modes`.

// A registration page (invite, app enrolment): `start` and `finish` are what each endpoint is
// sent beside the page's own fields, naming the invite or enrolment. On the invite page the
// name field and button appear only once a ceremony has started. With `onPress` (the
// enrolment page, which any site can send a browser to) they show at once, the page carrying
// the name, and the ceremony is started only when the person starts pressing the button, by
// pointer (pointerdown) or keyboard (Enter or Space keydown), or submits the form; never by
// the page itself, nor by touching, focusing or typing in the field, and it is not kept
// fresh while idle. A press that finds it still starting waits for it: one press is enough.
const register = async (ui, start, finish, onPress) => {
  if (!window.PublicKeyCredential) {
    ui.show(ui.say("msg.unsupported"));
    return;
  }
  const d = ui.form.dataset;
  const step = ui.form.querySelector("[data-step]");
  const input = step.querySelector("input");
  const button = step.querySelector("button");
  pressOnEnter(ui.form, button);
  const ceremony = keeper(() => ui.postJson(d.startUrl, { form_token: d.startToken, ...start }));
  // The authenticator's answer to a ceremony whose finish refused only the name: a corrected
  // name is sent with the same answer, without asking the authenticator again.
  let answered = null;
  let busy = false;
  let done = false;
  if (onPress) {
    const prepare = () => {
      if (busy || done || ceremony.pending() || ceremony.live()) return;
      ceremony.begin();
    };
    button.addEventListener("pointerdown", prepare);
    button.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") prepare();
    });
    step.hidden = false;
  } else {
    const first = await ceremony.begin();
    if (!first.ok) {
      ui.showError(first);
      return;
    }
    input.value = first.data.display_name;
    step.hidden = false;
    whileIdle(async () => {
      if (busy || done) return;
      answered = null;
      const again = await ceremony.begin();
      if (!again.ok) ui.showError(again);
    });
  }
  // The press: its first wait is the authenticator, or the finish when it already answered.
  const press = async (live) => {
    let credential = answered && answered.ceremony === live ? answered.credential : null;
    answered = null;
    if (!credential) {
      try {
        credential = await createPasskey(live.options);
      } catch (e) {
        ui.show(ui.declinedMsg(e));
        return;
      }
    }
    const finished = await ui.postJson(d.finishUrl, {
      form_token: d.finishToken,
      ceremony: live.ceremony,
      credential,
      display_name: input.value,
      ...finish,
    });
    if (finished.ok) {
      done = true;
      location.assign(finished.data.next);
      return;
    }
    ui.showError(finished);
    // The server keeps the ceremony for these two refusals; any other consumed it.
    const code = finished.error.code;
    if (code === "name_invalid") answered = { ceremony: live, credential };
    if (["name_invalid", "passkey_not_resident"].includes(code)) return;
    ceremony.drop();
    const again = await ceremony.begin();
    if (!again.ok) ui.showError(again);
  };
  button.onclick = async () => {
    if (busy || done) return;
    ui.clear();
    input.value = input.value.trim();
    if (!input.reportValidity()) return;
    busy = true;
    button.disabled = true;
    const live = ceremony.live();
    const pending = ceremony.pending();
    const result = live ? press(live) : ui.ready(pending || ceremony.begin(), ceremony, press);
    const answer = await result;
    if (answer) ui.showError(answer);
    if (done) return;
    busy = false;
    button.disabled = false;
  };
};

// The invite page: the token travels in the fragment, so it is read once, removed from the
// address bar and kept in memory.
modes.invite = async (ui) => {
  const token = location.hash.slice(1);
  history.replaceState(null, "", location.pathname);
  if (!token) {
    ui.show(ui.say("invite.invalid"));
    return;
  }
  return register(ui, { token }, {});
};

// "Already have a passkey": a discoverable sign-in on the enrolment page whose finish also
// claims the enrolment. Its ceremony is started only when the person starts pressing the
// button, by pointer (pointerdown) or keyboard (Enter or Space keydown), so it is usually
// ready by the click; never by the page itself, and not kept fresh while idle. A press that
// finds none ready waits for the one starting (or starts one) and goes on while it is still
// fresh, else asks for another press.
const claim = (ui, button, named) => {
  if (!window.PublicKeyCredential) return;
  const b = button.dataset;
  const d = ui.form.dataset;
  const ceremony = keeper(() => ui.postJson(b.claimStart, { form_token: d.startToken, ...named }));
  let busy = false;
  let done = false;
  const prepare = () => {
    if (busy || done || ceremony.pending() || ceremony.live()) return;
    ceremony.begin();
  };
  button.addEventListener("pointerdown", prepare);
  button.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") prepare();
  });
  // The press with a ceremony ready: its first wait is the authenticator. The server consumed
  // the ceremony whatever it answered, so a refusal starts the next one; when that start is
  // refused too, its refusal is the one shown, since it is what the next press would meet.
  const signIn = async (live) => {
    let credential;
    try {
      credential = await getAssertion(live.options, null);
    } catch (e) {
      return ui.declined(e);
    }
    ceremony.drop();
    const finished = await ui.postJson(b.claimFinish, {
      form_token: d.finishToken,
      ceremony: live.ceremony,
      credential,
      ...named,
    });
    if (finished.ok) return finished;
    const again = await ceremony.begin();
    return again.ok ? finished : again;
  };
  button.onclick = async () => {
    if (busy || done) return;
    ui.clear();
    busy = true;
    button.disabled = true;
    const live = ceremony.live();
    const pending = ceremony.pending();
    const result = live ? signIn(live) : ui.ready(pending || ceremony.begin(), ceremony, signIn);
    const answer = await result;
    if (answer.ok) {
      done = true;
      location.assign(answer.data.next);
      return;
    }
    ui.showError(answer);
    busy = false;
    button.disabled = false;
  };
};

// "Continue as" the signed-in member: one POST and no ceremony. A request that needs a fresh
// authentication is sent to the sign-in page's confirm mode; a session that is gone reloads
// the page, which then offers the sign-in.
const continueAs = (ui, button, named) => {
  const b = button.dataset;
  let busy = false;
  button.onclick = async () => {
    if (busy) return;
    ui.clear();
    busy = true;
    button.disabled = true;
    const answer = await ui.postJson(b.continueUrl, { form_token: b.token, ...named });
    if (answer.ok) {
      location.assign(answer.data.next);
      return;
    }
    if (answer.error.code === "not_signed_in") {
      location.reload();
      return;
    }
    ui.showError(answer);
    busy = false;
    button.disabled = false;
  };
};

// The enrolment page: every endpoint finds the enrolment through the authorization the page
// belongs to; no token ever reaches the page. Beside the registration, a member who already
// has a passkey signs in with it, or, already signed in, continues as themselves.
modes.enrolment = (ui) => {
  const named = { txn: ui.form.dataset.txn };
  const signInButton = ui.form.querySelector("[data-claim-start]");
  if (signInButton) claim(ui, signInButton, named);
  const continueButton = ui.form.querySelector("[data-continue-url]");
  if (continueButton) continueAs(ui, continueButton, named);
  return register(ui, named, named, true);
};

// The sign-in page: a conditional request waits behind the field so the browser can offer a
// passkey there; the button aborts it and asks again, explicitly, with the same ceremony.
modes["sign-in"] = async (ui) => {
  if (!window.PublicKeyCredential) {
    ui.show(ui.say("msg.unsupported"));
    return;
  }
  const d = ui.form.dataset;
  const button = ui.form.querySelector("button");
  // A browser without conditional mediation, or one that fails the probe, has the button only.
  let conditionalOk = false;
  try {
    const probe = PublicKeyCredential.isConditionalMediationAvailable;
    conditionalOk = probe ? await probe.call(PublicKeyCredential) : false;
  } catch (_) {
    conditionalOk = false;
  }
  const ceremony = keeper(() => ui.postJson(d.startUrl, { form_token: d.startToken }));
  let controller = null;
  let busy = false;
  let done = false;
  button.disabled = true;
  pressOnEnter(ui.form, button);
  // Stops the conditional request at once; its rejection is silent.
  const disarm = () => {
    if (controller) controller.abort();
    controller = null;
  };
  // Sends the assertion. The server consumed the ceremony whatever it answers, so the next
  // try needs a new one; a sign-in that went through but lost its authorization request
  // leaves the session standing and nothing more to try.
  const complete = async (live, credential) => {
    busy = true;
    button.disabled = true;
    ceremony.drop();
    const finished = await ui.postJson(d.finishUrl, {
      form_token: d.finishToken,
      ceremony: live.ceremony,
      credential,
      txn: d.txn || null,
    });
    if (finished.ok) {
      done = true;
      location.assign(finished.data.next);
      return;
    }
    ui.showError(finished);
    if (["signin_replaced", "signin_stale"].includes(finished.error.code)) {
      done = true;
      return;
    }
    await renew();
    busy = false;
    button.disabled = false;
  };
  // Waits behind the field for the browser to offer a passkey. Only an abort is silent.
  const arm = () => {
    const live = ceremony.live();
    if (!conditionalOk || done || !live) return;
    disarm();
    const mine = new AbortController();
    controller = mine;
    (async () => {
      let credential;
      try {
        credential = await getAssertion(live.options, mine.signal);
      } catch (e) {
        if (!mine.signal.aborted) ui.show(ui.declinedMsg(e));
        return;
      }
      if (mine.signal.aborted || busy) return;
      controller = null;
      await complete(live, credential);
    })();
  };
  // Starts a new ceremony and waits behind the field with it. A refusal is shown as the
  // server worded it; the button stays usable, so a press tries again.
  const renew = async () => {
    disarm();
    const started = await ceremony.begin();
    if (started.ok) arm();
    else ui.showError(started);
    return started;
  };
  whileIdle(() => {
    if (!busy && !done) renew();
  });
  button.onclick = async () => {
    if (busy || done) return;
    ui.clear();
    disarm();
    busy = true;
    button.disabled = true;
    const live = ceremony.live();
    if (live) {
      let credential = null;
      try {
        credential = await getAssertion(live.options, null);
      } catch (e) {
        ui.show(ui.declinedMsg(e));
        arm();
      }
      if (credential) {
        await complete(live, credential);
        return;
      }
    } else {
      const answer = await ui.ready(renew());
      ui.showError(answer);
    }
    busy = false;
    button.disabled = false;
  };
  await renew();
  button.disabled = false;
};

// The confirm page (prompt=login, or max_age passed, with a live session): the press is a
// recent authentication with the member's own passkey, and the pending authorization then
// continues where the page says. A refused finish consumed its ceremony, so a new one is
// started for the next press; a session that is gone sends the page back to sign-in.
modes.confirm = async (ui) => {
  if (!window.PublicKeyCredential) {
    ui.show(ui.say("msg.unsupported"));
    return;
  }
  const d = ui.form.dataset;
  const button = ui.form.querySelector("button");
  const ceremony = keeper(() => ui.postJson(d.startUrl, { form_token: d.startToken }));
  let busy = false;
  let done = false;
  button.disabled = true;
  pressOnEnter(ui.form, button);
  // Starts a ceremony; without a session the reloaded page is the ordinary sign-in.
  const begin = async () => {
    const started = await ceremony.begin();
    if (!started.ok && started.error.code === "not_signed_in") {
      done = true;
      location.reload();
    }
    return started;
  };
  // The press with a ceremony ready: its first wait is the authenticator.
  const prove = async (live) => {
    let credential;
    try {
      credential = await getAssertion(live.options, null);
    } catch (e) {
      return ui.declined(e);
    }
    ceremony.drop();
    const proved = await ui.postJson(d.finishUrl, {
      form_token: d.finishToken,
      ceremony: live.ceremony,
      credential,
    });
    if (!proved.ok) await begin();
    return proved;
  };
  whileIdle(() => {
    if (!busy && !done) begin();
  });
  button.onclick = async () => {
    if (busy || done) return;
    ui.clear();
    busy = true;
    button.disabled = true;
    const live = ceremony.live();
    const result = live ? prove(live) : ui.ready(begin());
    const answer = await result;
    if (done) return;
    if (answer.ok) {
      done = true;
      location.assign(d.nextUrl);
      return;
    }
    ui.showError(answer);
    busy = false;
    button.disabled = false;
  };
  const first = await begin();
  if (done) return;
  if (!first.ok) ui.showError(first);
  button.disabled = false;
};

// The add-a-passkey form. Its ceremony can start only while the last authentication counts,
// so it is started on load and while idle only then; otherwise the press is the recent
// authentication, and the passkey gets a press of its own.
modes.add = async (ui) => {
  if (!window.PublicKeyCredential) {
    ui.show(ui.say("msg.unsupported"));
    return;
  }
  const d = ui.form.dataset;
  const button = ui.form.querySelector("button");
  const ceremony = keeper(() => ui.postJson(d.startUrl, { form_token: d.startToken }));
  let busy = false;
  let done = false;
  pressOnEnter(ui.form, button);
  // Starts the add ceremony when the last authentication counts. Resolves like postJson,
  // or to null when it did not try.
  const refresh = async () => {
    if (!recent()) return null;
    const started = await ceremony.begin();
    if (!started.ok && started.error.code === "reauth_required") {
      page.recentUntil = 0;
      await ui.reauth.keepReady();
    }
    return started;
  };
  // Gets ready whatever the next press needs, and asks for it.
  const prepare = async () => {
    const started = recent() ? await refresh() : null;
    if (started && !started.ok && started.error.code !== "reauth_required") return started;
    if (started && started.ok) return ui.ready(started);
    return ui.ready(ui.reauth.live() ? { ok: true } : ui.reauth.begin());
  };
  // The press with an add ceremony ready: its first wait is the authenticator.
  const create = async (live) => {
    let credential;
    try {
      credential = await createPasskey(live.options);
    } catch (e) {
      return ui.declined(e);
    }
    const finished = await ui.postJson(d.finishUrl, {
      form_token: d.finishToken,
      ceremony: live.ceremony,
      credential,
    });
    if (finished.ok) return finished;
    // The server keeps the ceremony only when the browser said the passkey is not
    // discoverable; any other refusal consumed it, so the next try needs a new one.
    if (finished.error.code !== "passkey_not_resident") {
      ceremony.drop();
      await refresh();
    }
    return finished;
  };
  // The press when the last authentication no longer counts: its first wait is the
  // authenticator, for the recent authentication; then the add ceremony is started.
  const confirm = async (live) => {
    const proved = await ui.reauthenticate(live);
    if (!proved.ok) return proved;
    const started = await refresh();
    if (started && !started.ok) return started;
    return { ok: false, status: 0, error: { code: "again", message: ui.say("msg.reauth_confirmed") } };
  };
  whileIdle(() => {
    if (!busy && !done) refresh();
  });
  button.onclick = async () => {
    if (busy || done) return;
    ui.clear();
    busy = true;
    button.disabled = true;
    ui.reauth.busy = true;
    const live = ceremony.live();
    const proof = recent() || live ? null : ui.reauth.live();
    let result;
    if (live) result = create(live);
    else if (proof) result = confirm(proof);
    else result = prepare();
    const answer = await result;
    ui.reauth.busy = false;
    if (answer.ok) {
      done = true;
      location.assign(answer.data.next);
      return;
    }
    ui.showError(answer);
    busy = false;
    button.disabled = false;
  };
  const first = await refresh();
  if (first && !first.ok && first.error.code !== "reauth_required") ui.showError(first);
};

// The account form: rename, remove and the two sign-outs. Each is one POST; removing a
// passkey needs a recent authentication, which the press provides first when it is due.
// Success goes where the server says.
modes.account = async (ui) => {
  const d = ui.form.dataset;
  const post = (url, body) => () => ui.postJson(url, { form_token: d.accountToken, ...body });
  const passkey = (row) => Number(row.dataset.passkey);
  const actions = {
    rename: (row) => post(d.renameUrl, {
      passkey: passkey(row),
      name: row.querySelector("input").value,
    })(),
    remove: (row) => ui.withRecent(post(d.removeUrl, { passkey: passkey(row) })),
    "sign-out": () => post(d.signOutUrl, {})(),
    "sign-out-everywhere": () => post(d.signOutEverywhereUrl, {})(),
  };
  const buttons = [...ui.form.querySelectorAll("button")];
  let busy = false;
  let done = false;
  ui.form.onsubmit = (e) => {
    e.preventDefault();
    const row = document.activeElement.closest("[data-passkey]");
    if (row) row.querySelector("button").click();
  };
  buttons.forEach((button) => {
    button.onclick = async () => {
      if (busy || done) return;
      ui.clear();
      busy = true;
      ui.reauth.busy = true;
      const action = actions[button.dataset.action](button.closest("[data-passkey]"));
      buttons.forEach((b) => { b.disabled = true; });
      const result = await action;
      ui.reauth.busy = false;
      busy = false;
      if (result.ok) {
        done = true;
        location.assign(result.data.next);
        return;
      }
      ui.showError(result);
      buttons.forEach((b) => { b.disabled = false; });
    };
  });
};
