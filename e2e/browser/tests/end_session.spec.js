// End-session in a real browser: a member signs in, then an app sends the browser to
// end-session with no hint. The confirmation page renders, and its button signs out and lands
// on the app's registered post-logout URI. That landing proves CSP `form-action` lets the
// redirect through. The app's pages never reach the network: page.route answers them and
// the callback is captured from the context's request events.
"use strict";
const { test, expect, addAuthenticator, watch, ORIGIN } = require("../support/fixtures");

const REALM = "acme";
const ACCOUNT = `/r/${REALM}/account`;
const SESSION_COOKIE = `__Host-nbm-s-${REALM}`;
const SIGNED_OUT = "https://shop.example.com/signed-out";

test.describe.configure({ mode: "serial" });

let context;
let page;
let watcher;
let clients;
const captured = [];

test.beforeAll(async ({ browser, box }) => {
  clients = await box.apps();
  context = await browser.newContext();
  await context.route(`${SIGNED_OUT}**`, (route) => {
    return route.fulfill({ status: 200, contentType: "text/html", body: "<!doctype html><title>app</title>" });
  });
  context.on("request", (req) => {
    const u = new URL(req.url());
    if (`${u.origin}${u.pathname}` === SIGNED_OUT && !captured.some((c) => c.href === u.href)) {
      captured.push(u);
    }
  });
  page = await context.newPage();
  watcher = await watch(page);
  await addAuthenticator(page);
});

// The app's host resolves to the proxy, which has no such app and answers 404; that load is
// the fake app's, not the IdP's, so it is not a problem of the page under test.
const ownProblems = () =>
  watcher.problems().filter((p) => !/\(https:\/\/shop\.example\.com\/signed-out/.test(p));

test.afterEach(() => {
  expect(ownProblems()).toEqual([]);
});

test.afterAll(async () => {
  expect(ownProblems()).toEqual([]);
  await context.close();
});

const sessionCookie = async () => (await context.cookies()).find((c) => c.name === SESSION_COOKIE);

test("end-session with no hint asks, then signs out and lands on the app's post-logout URI", async ({ box }) => {
  await page.goto(await box.invite());
  const step = page.locator('form[data-mode="invite"] [data-step]');
  await expect(step).toBeVisible();
  await step.locator("button").click();
  await page.waitForURL(`${ORIGIN}${ACCOUNT}`);
  expect(await sessionCookie()).toBeTruthy();

  const q = new URLSearchParams({
    client_id: clients.shop,
    post_logout_redirect_uri: SIGNED_OUT,
    state: "bye-1",
  });
  await page.goto(`/r/${REALM}/end-session?${q}`);
  const form = page.locator('form[method="post"]');
  await expect(form).toBeVisible();
  // The confirmation alone ends nothing.
  expect(await sessionCookie()).toBeTruthy();
  expect(captured).toHaveLength(0);

  await form.locator("button").click();
  await page.waitForURL((url) => `${url.origin}${url.pathname}` === SIGNED_OUT, { waitUntil: "commit" });
  expect(captured).toHaveLength(1);
  expect(captured[0].searchParams.get("state")).toBe("bye-1");
  expect(await sessionCookie()).toBeUndefined();
});
