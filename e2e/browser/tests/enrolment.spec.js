// App enrolment in a real browser (contract §4.3, §4.10): the box's app `club` asks `/enrol`
// for a sign-up token, and authorize with it shows the enrolment page. First a new member
// creates a passkey there and lands on club's callback with a code; then, signed out, a second
// token is claimed by signing in with that passkey on the page. The app's callback never
// reaches the network: a route answers it and the request is captured as the browser sends it.
"use strict";
const crypto = require("node:crypto");
const { test, expect, addAuthenticator, watch, ORIGIN } = require("../support/fixtures");

const REALM = "acme";
const PAGE = `/r/${REALM}/enrolment`;
const ISSUER = `${ORIGIN}/r/${REALM}`;
const CALLBACK = "https://club.example.com/auth/callback";
const isCallback = (url) => `${url.origin}${url.pathname}` === CALLBACK;

// An authorize URL for `client` carrying the sign-up `token`, with a fresh PKCE pair and state.
const authorizeUrl = (client, token) => {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const q = new URLSearchParams({
    response_type: "code",
    client_id: client,
    redirect_uri: CALLBACK,
    scope: "openid profile",
    state: crypto.randomBytes(8).toString("hex"),
    code_challenge: crypto.createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
    enrolment: token,
  });
  return { url: `/r/${REALM}/authorize?${q}`, state: q.get("state") };
};

test.describe.configure({ mode: "serial" });

let context;
let page;
let watcher;
const captured = [];

test.beforeAll(async ({ browser }) => {
  context = await browser.newContext();
  // A glob rather than a predicate: nothing may slip past the matcher to the network (the
  // query string is covered by the trailing `**`).
  await context.route(`${CALLBACK}**`, (route) => {
    return route.fulfill({ status: 200, contentType: "text/html", body: "<!doctype html><title>app</title>" });
  });
  // Capture every callback request as the browser issues it, so a redirect is seen even if
  // the route never answers it.
  context.on("request", (req) => {
    const u = new URL(req.url());
    if (isCallback(u) && !captured.some((c) => c.href === u.href)) captured.push(u);
  });
  page = await context.newPage();
  watcher = await watch(page);
  await addAuthenticator(page);
});

// The app's callback resolves to the proxy, which has no such app and answers 404; that load
// is the fake app's, not the IdP's, so it is not a problem of the page under test.
const ownProblems = () =>
  watcher.problems().filter((p) => !/\(https:\/\/club\.example\.com\/auth\/callback\?/.test(p));

test.afterEach(() => {
  expect(ownProblems()).toEqual([]);
});

test.afterAll(async () => {
  expect(ownProblems()).toEqual([]);
  await context.close();
});

// The one callback captured since `before`, after checking its state and issuer.
const landed = (before, state) => {
  expect(captured).toHaveLength(before + 1);
  const url = captured[before];
  expect(isCallback(url)).toBe(true);
  expect(url.searchParams.get("state")).toBe(state);
  expect(url.searchParams.get("iss")).toBe(ISSUER);
  expect(url.searchParams.get("code")).toMatch(/^nbmac_[A-Za-z0-9_-]{43}$/);
  expect(url.searchParams.get("error")).toBeNull();
};

test("a new member creates a passkey on the enrolment page and lands on the app", async ({ box }) => {
  const { client, token } = await box.enrolment();
  const before = captured.length;
  const { url, state } = authorizeUrl(client, token);
  await page.goto(url);
  await page.waitForURL(`${ORIGIN}${PAGE}`);
  // The token never reaches the page: the address bar is the page's own path.
  expect(page.url()).not.toContain("nbmen_");
  const step = page.locator('form[data-mode="enrolment"] [data-step]');
  await expect(step).toBeVisible();
  await expect(step.locator("input")).toHaveValue("Eve");
  // The registration's ceremony starts only when the person presses, never with the page;
  // the press waits for it and goes on to the authenticator: one press is enough.
  const starts = [];
  page.on("request", (r) => {
    if (new URL(r.url()).pathname === `${PAGE}/start`) starts.push(r);
  });
  await page.waitForTimeout(500);
  expect(starts).toHaveLength(0);
  // Nor by touching the field area: clicking its label or into the field, typing there or
  // tabbing out of it is not a decision to sign up.
  const field = step.locator("input");
  await step.locator("label").click();
  await field.click();
  await field.press("End");
  await field.pressSequentially("e");
  await field.press("Backspace");
  await field.press("Tab");
  await page.waitForTimeout(500);
  expect(starts).toHaveLength(0);
  await expect(field).toHaveValue("Eve");
  const button = step.locator("button");
  const started = page.waitForResponse((r) => new URL(r.url()).pathname === `${PAGE}/start`);
  await button.click();
  expect((await started).status()).toBe(200);
  await page.waitForURL(isCallback, { timeout: 30000, waitUntil: "commit" });
  expect(starts).toHaveLength(1);
  landed(before, state);
});

test("signed out, an existing member claims a second enrolment by signing in", async ({ box }) => {
  await context.clearCookies();
  const { client, token } = await box.enrolment();
  const before = captured.length;
  const { url, state } = authorizeUrl(client, token);
  await page.goto(url);
  await page.waitForURL(`${ORIGIN}${PAGE}`);
  const claim = page.locator("button[data-claim-start]");
  await expect(claim).toBeVisible();
  // The sign-in's ceremony starts only when the button is pressed, never with the page; the
  // press waits for it and goes on, so the passkey the first test created answers the page's
  // sign-in from one press.
  const started = page.waitForResponse((r) => new URL(r.url()).pathname === `${PAGE}/claim/start`);
  await claim.click();
  expect((await started).status()).toBe(200);
  await page.waitForURL(isCallback, { timeout: 30000, waitUntil: "commit" });
  landed(before, state);
});
