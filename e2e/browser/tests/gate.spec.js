// The login gate in a real browser (contract §5): a member signs in with an invite, then visits
// the protected host, which the proxy gates as the reference Caddy configuration does. The
// browser lands back on the page it asked for, served by the stub app, which never sees the gate
// cookie. The sign-out page renders under the CSP, its button signs out, and the next visit
// goes to the sign-in page. Redirects are captured from the context's request events.
"use strict";
const { test, expect, addAuthenticator, conditionalSwitch, watch, ORIGIN, SITE } = require("../support/fixtures");

const REALM = "acme";
const GATE_COOKIE = "__Host-bm-gate";
const SIGN_IN = `${ORIGIN}/r/${REALM}/sign-in`;

test.describe.configure({ mode: "serial" });

let context;
let page;
let watcher;
const requests = [];

test.beforeAll(async ({ browser, box }) => {
  await box.gate();
  context = await browser.newContext();
  context.on("request", (req) => requests.push(req.url()));
  page = await context.newPage();
  watcher = await watch(page);
  await addAuthenticator(page);
  // The sign-in page must not sign the browser back in by itself after sign-out.
  (await conditionalSwitch(page))(false);
});

// The stub app's own pages on the protected host are not the IdP's; only the gate's own paths
// are under test, so a problem logged for any other path there is filtered out.
const ownProblems = () =>
  watcher.problems().filter((p) => !/\(https:\/\/site\.example\.com\/(?!__boxmunge)/.test(p));

test.afterEach(() => {
  expect(ownProblems()).toEqual([]);
});

test.afterAll(async () => {
  expect(ownProblems()).toEqual([]);
  await context.close();
});

const gateCookie = async () => (await context.cookies(SITE)).find((c) => c.name === GATE_COOKIE);

test("a member signs in at the gate, signs out there, and is sent to sign in again", async ({ box }) => {
  await page.goto(await box.invite());
  const step = page.locator('form[data-mode="invite"] [data-step]');
  await expect(step).toBeVisible();
  await step.locator("button").click();
  await page.waitForURL(`${ORIGIN}/r/${REALM}/account`);
  expect(await gateCookie()).toBeUndefined();

  // The gate sends the browser through authorize and the callback, then back to `/docs`.
  await page.goto(`${SITE}/docs`);
  await expect(page).toHaveURL(`${SITE}/docs`);
  await expect(page.locator("#path")).toHaveText("/docs");
  expect(requests.filter((u) => u.startsWith(`${SITE}/__boxmunge/gate/callback?`))).toHaveLength(1);
  expect(await gateCookie()).toBeTruthy();
  // The app receives no gate cookie, though the browser holds one.
  await expect(page.locator("#echo-cookie")).not.toContainText(GATE_COOKIE);

  // The sign-out page asks first, with no CSP violation; its button posts and lands on `/`.
  await page.goto(`${SITE}/__boxmunge/gate/signout`);
  const form = page.locator('form[method="post"]');
  await expect(form).toBeVisible();
  expect(await gateCookie()).toBeTruthy();
  const landed = page.waitForRequest(`${SITE}/`);
  await form.locator("button").click();
  await landed;
  expect(await gateCookie()).toBeUndefined();

  // A new visit finds no session and goes to the realm's sign-in page.
  await page.goto(`${SITE}/docs`);
  await page.waitForURL(SIGN_IN, { waitUntil: "commit" });
});
