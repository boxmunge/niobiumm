// The admin pages' part of the page script, after client.js and ceremonies.js and in the same
// function: it uses client.js's setup, postJson, withRecent and pressOnEnter, and shows only
// the copy the page's data-msgs carries.
//
// Every admin write needs a recent authentication, so every press goes through withRecent:
// when the last authentication no longer counts, the press's first wait is the authenticator.
// Disable, the new invitation and sign out everywhere take two presses: the first only swaps
// the button for a confirm and a cancel, so the confirm press is the one that may reach the
// authenticator.

// An admin write refused while the control plane finishes a change is sent once more after
// the server's Retry-After, never longer than this.
const BUSY_WAIT_MAX_S = 10;

// The confirm copy of the actions that take two presses: for another member, then for the
// admin acting on themselves.
const CONFIRMS = {
  disable: ["admin.confirm.disable", "admin.confirm.disable_self"],
  reinvite: ["admin.confirm.reinvite", "admin.confirm.reinvite_self"],
  signout: ["admin.confirm.signout", "admin.confirm.signout_self"],
};

const adminPage = (ui) => {
  const root = ui.form;
  const d = root.dataset;
  const checked = (scope, name) => [...scope.querySelectorAll(`input[name=${name}]:checked`)]
    .map((i) => i.value);
  const user = (b) => ({ user_id: b.dataset.user });

  // The JSON body of each action, read from the page at the press.
  const bodies = {
    invite: () => {
      const form = root.querySelector("[data-form=invite]");
      const hint = form.querySelector("input[name=name_hint]").value.trim();
      return {
        roles: checked(form, "role"),
        realm_admin: form.querySelector("input[name=realm_admin]").checked,
        name_hint: hint === "" ? null : hint,
      };
    },
    revoke: (b) => ({ invite_id: b.dataset.invite }),
    roles: (b) => ({ ...user(b), roles: checked(root, "role") }),
    admin: (b) => ({ ...user(b), realm_admin: b.dataset.value === "true" }),
    state: (b) => ({ ...user(b), state: b.dataset.value }),
    signout: user,
    reinvite: user,
  };

  // The POST a press sends, as a function for withRecent. A refusal for a busy control plane
  // is shown and, when the server asks for a wait this page is willing to make, sent once
  // more; the refusal's words are cleared first, since they ask for a repeat the page makes
  // itself. No authenticator call is repeated: recent authentication still counts.
  const post = (b) => {
    const body = { form_token: d.adminToken, ...bodies[b.dataset.action](b) };
    const send = () => ui.postJson(b.dataset.url, body);
    return async () => {
      const first = await send();
      if (first.ok || first.error.code !== "admin_busy") return first;
      if (first.retryAfter <= 0 || first.retryAfter > BUSY_WAIT_MAX_S) return first;
      ui.showError(first);
      await new Promise((resolve) => { setTimeout(resolve, first.retryAfter * 1000); });
      ui.clear();
      return send();
    };
  };

  // Which confirm copy a button needs, or null when one press does.
  const confirmOf = (b) => {
    const a = b.dataset.action;
    const key = a === "state" && b.dataset.value === "disabled" ? "disable" : a;
    const pair = Object.prototype.hasOwnProperty.call(CONFIRMS, key) ? CONFIRMS[key] : null;
    if (!pair) return null;
    return pair[d.self === "true" ? 1 : 0];
  };

  // The link a new invitation answers with, shown once in a read-only field with a copy
  // button, and, unless `next` is null, a button that goes on to `next` (the page again, with
  // the link gone). It goes nowhere else: not the address bar, not storage, not the console.
  const linkBox = root.querySelector("[data-link]");
  // A page restored from the back/forward cache never shows the link again.
  addEventListener("pagehide", () => { linkBox.replaceChildren(); });
  const showLink = (url, next) => {
    const note = document.createElement("p");
    note.textContent = ui.say("admin.link.once");
    const field = document.createElement("input");
    field.type = "text";
    field.readOnly = true;
    field.value = url;
    const copy = document.createElement("button");
    copy.type = "button";
    copy.textContent = ui.say("admin.link.copy");
    // A browser that refuses the clipboard, or has none, leaves the link selected for a
    // manual copy.
    copy.onclick = () => {
      if (!navigator.clipboard) {
        field.select();
        return;
      }
      navigator.clipboard.writeText(field.value).then(
        () => { copy.textContent = ui.say("admin.link.copied"); },
        () => { field.select(); },
      );
    };
    const parts = [note, field, copy];
    if (next !== null) {
      const onward = document.createElement("button");
      onward.type = "button";
      onward.textContent = ui.say("admin.link.done");
      onward.onclick = () => {
        done = true;
        location.assign(next);
      };
      parts.push(onward);
    }
    linkBox.replaceChildren(...parts);
    field.focus();
    field.select();
  };

  let busy = false;
  let done = false;
  const lock = (on) => {
    root.querySelectorAll("button").forEach((b) => { b.disabled = on; });
  };

  // What a reply asks of the page. A new invitation for the admin themselves ended their
  // session and removed their passkeys: the link is their way back, and the page is finished
  // (only the link's own buttons, made after the lock, stay live).
  const settle = (b, answer) => {
    if (!answer.ok) {
      ui.showError(answer);
      return;
    }
    if (answer.data.withheld) {
      // The member's access is gone, but no invitation was made: the page says why.
      ui.show(ui.say("admin.link.withheld"));
      return;
    }
    if (!answer.data.url) {
      done = true;
      location.assign(answer.data.next);
      return;
    }
    const ended = d.self === "true" && b.dataset.action === "reinvite";
    if (ended) done = true;
    if (b.dataset.action === "invite") root.querySelector("[data-form=invite]").reset();
    showLink(answer.data.url, ended ? null : answer.data.next);
  };

  // The press that sends `b`'s action: its first wait is withRecent, whose first wait is the
  // authenticator when the last authentication no longer counts. Resolves to whether the
  // action went through. A fault in the page itself is said on the page and still thrown.
  const perform = async (b) => {
    ui.clear();
    busy = true;
    ui.reauth.busy = true;
    lock(true);
    let answer = { ok: false };
    try {
      answer = await ui.withRecent(post(b));
      settle(b, answer);
    } catch (e) {
      ui.show(ui.say("msg.unexpected"));
      throw e;
    } finally {
      busy = false;
      // A finished page keeps its reauth idle timer stopped and its controls locked.
      if (!done) {
        ui.reauth.busy = false;
        lock(false);
      }
    }
    return answer.ok;
  };

  // The first press of a two-press action: the button gives way to a confirm and a cancel.
  // The confirm press is the action's press; a failed one leaves the confirm in place.
  const arm = (b, id) => {
    const yes = document.createElement("button");
    yes.type = "button";
    yes.textContent = ui.say(id);
    const no = document.createElement("button");
    no.type = "button";
    no.textContent = ui.say("admin.confirm.cancel");
    const disarm = () => {
      yes.remove();
      no.remove();
      b.hidden = false;
    };
    yes.onclick = async () => {
      if (busy || done) return;
      if (await perform(b)) disarm();
    };
    no.onclick = () => {
      if (busy || done) return;
      ui.clear();
      disarm();
      b.focus();
    };
    b.hidden = true;
    b.after(yes, no);
    yes.focus();
  };

  root.querySelectorAll("button[data-action]").forEach((b) => {
    b.onclick = async () => {
      if (busy || done) return;
      const id = confirmOf(b);
      if (id) {
        ui.clear();
        arm(b, id);
        return;
      }
      await perform(b);
    };
  });
  const invite = root.querySelector("[data-form=invite]");
  if (invite) pressOnEnter(invite, invite.querySelector("button[data-action=invite]"));
};

modes.admin = adminPage;
modes["admin-member"] = adminPage;
RECENT_MODES.add("admin");
RECENT_MODES.add("admin-member");
