// Authorize in a real browser: a member enrols, then a fake app (`shop`) sends the browser to
// authorize; it signs in with its passkey and lands on the app's callback with a code and the
// realm's issuer. A second app (`blog`) then authorizes silently from the same session. The
// apps' callbacks never reach the network: page.route answers them and keeps the URL.
"use strict";
const crypto = require("node:crypto");
const { test, expect, addAuthenticator, watch, ORIGIN } = require("../support/fixtures");

const REALM = "acme";
const ACCOUNT = `/r/${REALM}/account`;

const callback = (label) => `https://${label}.example.com/auth/callback`;
const isCallback = (label) => (url) => `${url.origin}${url.pathname}` === callback(label);

// An authorize URL for `clientId` at `label`'s callback, with a fresh PKCE pair, state and nonce.
const authorizeUrl = (clientId, label) => {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const q = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: callback(label),
    scope: "openid profile",
    state: crypto.randomBytes(8).toString("hex"),
    nonce: crypto.randomBytes(8).toString("hex"),
    code_challenge: crypto.createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
  });
  return { url: `/r/${REALM}/authorize?${q}`, state: q.get("state") };
};

test.describe.configure({ mode: "serial" });

let context;
let page;
let watcher;
let clients;
let issuer;
const captured = [];

test.beforeAll(async ({ browser, box }) => {
  clients = await box.apps();
  context = await browser.newContext();
  for (const label of ["shop", "blog"]) {
    // A glob rather than a predicate: the callback hosts do not resolve here, so nothing may
    // slip past the matcher to the network (the query string is covered by the trailing `**`).
    await context.route(`${callback(label)}**`, (route) => {
      return route.fulfill({ status: 200, contentType: "text/html", body: "<!doctype html><title>app</title>" });
    });
  }
  // Capture every callback request as the browser issues it, so a redirect is seen even if
  // the route below never answers it.
  context.on("request", (req) => {
    const u = new URL(req.url());
    if (["shop", "blog"].some((l) => isCallback(l)(u)) && !captured.some((c) => c.href === u.href)) {
      captured.push(u);
    }
  });
  page = await context.newPage();
  watcher = await watch(page);
  await addAuthenticator(page);
});

// The apps' callbacks resolve to the proxy, which has no such app and answers 404; that load
// is the fake app's, not the IdP's, so it is not a problem of the page under test.
const ownProblems = () =>
  watcher.problems().filter((p) => !/\(https:\/\/(shop|blog)\.example\.com\/auth\/callback\?/.test(p));

test.afterEach(() => {
  expect(ownProblems()).toEqual([]);
});

test.afterAll(async () => {
  expect(ownProblems()).toEqual([]);
  await context.close();
});

// The one callback captured since `before`, after checking its state and issuer.
const landed = (before, label, state) => {
  expect(captured).toHaveLength(before + 1);
  const url = captured[before];
  expect(isCallback(label)(url)).toBe(true);
  expect(url.searchParams.get("state")).toBe(state);
  expect(url.searchParams.get("iss")).toBe(issuer);
  expect(url.searchParams.get("code")).toMatch(/^nbmac_[A-Za-z0-9_-]{43}$/);
  expect(url.searchParams.get("error")).toBeNull();
};

test("an app's authorize sends a signed-out browser to sign in, then back with a code", async ({ box }) => {
  await page.goto(await box.invite());
  const step = page.locator('form[data-mode="invite"] [data-step]');
  await expect(step).toBeVisible();
  await step.locator("button").click();
  await page.waitForURL(`${ORIGIN}${ACCOUNT}`);
  const discovery = await page.evaluate(
    (realm) => fetch(`/r/${realm}/.well-known/openid-configuration`).then((r) => r.json()),
    REALM,
  );
  issuer = discovery.issuer;
  expect(issuer).toBe(`${ORIGIN}/r/${REALM}`);

  // Signed out: the session cookie is gone, the passkey stays on the authenticator.
  await context.clearCookies();
  const before = captured.length;
  const { url, state } = authorizeUrl(clients.shop, "shop");
  await page.goto(url);
  // The sign-in page continues the authorization; the passkey behind the field answers it.
  await page.waitForURL(isCallback("shop"), { timeout: 30000, waitUntil: "commit" });
  landed(before, "shop", state);
});

test("a second app authorizes silently from the same session", async () => {
  const signIns = [];
  const onRequest = (r) => {
    if (new URL(r.url()).pathname.endsWith("/sign-in")) signIns.push(r.url());
  };
  page.on("request", onRequest);
  const before = captured.length;
  const { url, state } = authorizeUrl(clients.blog, "blog");
  await page.goto(url);
  await page.waitForURL(isCallback("blog"), { waitUntil: "commit" });
  page.off("request", onRequest);
  landed(before, "blog", state);
  expect(signIns).toEqual([]);
});
