// The ceremony pages in a real browser: enrol from an invite, sign out and in, add a second
// passkey, a recent-authentication-gated removal after the last authentication went stale,
// and the catalogue copy when the authenticator refuses. The flows build on each other, so
// they run in order on one page.
// Not covered: the user-activation rules (nothing may wait between the press and the WebAuthn call). Chromium does not require a fresh press
// for navigator.credentials, so an await before the WebAuthn call would still pass here.
"use strict";
const { test, expect, addAuthenticator, conditionalSwitch, watch, ORIGIN } = require("../support/fixtures");

const REALM = "acme";
const ACCOUNT = `/r/${REALM}/account`;
const SIGN_IN = `/r/${REALM}/sign-in`;
// Past the server's 900 s recent-authentication window, well inside the 10-day idle limit.
const AGE_S = 1020;

// The text a form's data-msgs carries for `id`.
const msg = (page, mode, id) => page.locator(`form[data-mode="${mode}"]`).evaluate(
  (f, key) => JSON.parse(f.dataset.msgs)[key],
  id,
);
const alertOf = (page, mode) => page.locator(`form[data-mode="${mode}"] [role=alert]`);
const passkeys = (page) => page.locator(`form[data-mode="account"] li[data-passkey]`);
// A wait armed before the action that triggers it. Its rejection is observed at once, so a
// test that fails earlier never leaves it unhandled; the later `await` still sees it.
const responseTo = (page, suffix, timeout = 15000) => {
  const p = page.waitForResponse((r) => new URL(r.url()).pathname.endsWith(suffix), { timeout });
  p.catch(() => {});
  return p;
};

test.describe.configure({ mode: "serial" });

let page;
let watcher;
let first;
let conditional;

test.beforeAll(async ({ browser }) => {
  page = await browser.newPage();
  watcher = await watch(page);
  first = await addAuthenticator(page);
  conditional = await conditionalSwitch(page);
});

test.afterEach(() => {
  expect(watcher.problems()).toEqual([]);
});

test.afterAll(async () => {
  // A console error or CSP event that arrived after the last test's own check.
  expect(watcher.problems()).toEqual([]);
  await page.close();
});

test("an invite link enrols a passkey and lands signed in on the account page", async ({ box }) => {
  await page.goto(await box.invite());
  // The token is read from the fragment and taken out of the address bar.
  await expect(page).toHaveURL(`${ORIGIN}/r/${REALM}/invite`);
  const step = page.locator('form[data-mode="invite"] [data-step]');
  await expect(step).toBeVisible();
  await expect(step.locator("input")).toHaveValue("Ann");
  await step.locator("button").click();
  await page.waitForURL(`${ORIGIN}${ACCOUNT}`);
  await expect(passkeys(page)).toHaveCount(1);
  expect(await first.credentials()).toHaveLength(1);
});

// Signs out from the account page, runs `then` once the sign-out went through, and expects
// a passkey sign-in that lands back on the account page.
const signOutThen = async (then) => {
  const signedOut = responseTo(page, "/account/sign-out");
  // Armed before the click: with conditional mediation the sign-in follows the sign-out by
  // itself. Its clock spans `then`, hence the longer limit.
  const signedIn = responseTo(page, "/sign-in/finish", 30000);
  await page.locator('button[data-action="sign-out"]').click();
  expect((await signedOut).status()).toBe(200);
  await then();
  expect((await signedIn).status()).toBe(200);
  await page.waitForURL(`${ORIGIN}${ACCOUNT}`);
  await expect(passkeys(page)).toHaveCount(1);
};

test("after signing out, the passkey offered behind the field signs in again", async () => {
  await signOutThen(async () => {});
});

test("after signing out, pressing the button signs in with the passkey", async () => {
  conditional(false);
  await signOutThen(async () => {
    // The sign-out reply sends the page to sign in by itself; let that navigation land
    // before ours, or ours is interrupted.
    await page.waitForURL(new RegExp(SIGN_IN));
    // The session is gone: the account page sends the browser to sign in.
    await page.goto(ACCOUNT);
    await expect(page).toHaveURL(new RegExp(SIGN_IN));
    const button = page.locator('form[data-mode="sign-in"] button');
    await expect(button).toBeEnabled();
    await button.click();
  });
  conditional(true);
});

test("a second passkey is added from the account page", async () => {
  const add = page.locator('form[data-mode="add"] button');
  const started = responseTo(page, "/account/passkeys/add/start");
  await page.reload();
  expect((await started).status()).toBe(200);
  // The authenticator that already holds this account's passkey says so, in the page's words.
  await add.click();
  await expect(alertOf(page, "add")).toHaveText(await msg(page, "add", "msg.already_on_device"));
  // A second device makes the second passkey.
  await first.remove();
  const second = await addAuthenticator(page);
  // The account page it lands on readies the next add in the background; let that finish,
  // or the next test's restart of front cuts it off mid-flight (a 502 from the proxy).
  const readied = responseTo(page, "/account/passkeys/add/start");
  await add.click();
  await page.waitForURL(`${ORIGIN}${ACCOUNT}`);
  await expect(passkeys(page)).toHaveCount(2);
  expect((await readied).status()).toBe(200);
  expect(await second.credentials()).toHaveLength(1);
});

test("a removal after the last authentication went stale prompts and succeeds on one press", async ({ box }) => {
  const rows = await passkeys(page).evaluateAll((lis) => lis.map((li) => Number(li.dataset.passkey)));
  // The session was made with the first passkey; removing the newer one leaves it standing.
  const newest = Math.max(...rows);
  await box.age(AGE_S);
  await page.clock.setSystemTime(Date.now() + AGE_S * 1000);
  const started = responseTo(page, "/account/reauth/start");
  await page.reload();
  expect((await started).status()).toBe(200);
  const stale = await page.locator('form[data-mode="account"]').evaluate(
    (f) => Number(f.dataset.recentUntil) < Date.now() / 1000,
  );
  expect(stale).toBe(true);
  const reauthed = responseTo(page, "/account/reauth/finish");
  const removed = responseTo(page, "/account/passkeys/remove");
  await page.locator(`li[data-passkey="${newest}"] button[data-action="remove"]`).click();
  expect((await reauthed).status()).toBe(200);
  expect((await removed).status()).toBe(200);
  await expect(passkeys(page)).toHaveCount(1);
  await expect(passkeys(page)).not.toHaveAttribute("data-passkey", String(newest));
});

test("an authenticator that fails user verification gets the catalogue copy", async ({ box, browser }) => {
  const other = await browser.newPage();
  const otherWatcher = await watch(other);
  const auth = await addAuthenticator(other);
  await auth.setUserVerified(false);
  await other.goto(await box.invite());
  const step = other.locator('form[data-mode="invite"] [data-step]');
  await expect(step).toBeVisible();
  await step.locator("button").click();
  await expect(alertOf(other, "invite")).toHaveText(await msg(other, "invite", "msg.cancelled"));
  await expect(other).toHaveURL(`${ORIGIN}/r/${REALM}/invite`);
  expect(await auth.credentials()).toHaveLength(0);
  await other.close();
  expect(otherWatcher.problems()).toEqual([]);
});
