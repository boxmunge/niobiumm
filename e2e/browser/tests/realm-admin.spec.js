// The admin pages in a real browser: an admin enrolled from an invite reaches the admin page
// from the account page, invites someone (the link is shown once, in a read-only field),
// revokes that invitation, then disables another member through the two-press confirm after
// the last authentication went stale, so the confirm press is the recent authentication.
// Runs after ceremonies.spec.js on the same box; it moves the box's clock relative to where
// that file left it.
"use strict";
const { test, expect, addAuthenticator, watch, ORIGIN } = require("../support/fixtures");

const REALM = "acme";
const ACCOUNT = `/r/${REALM}/account`;
const ADMIN = `/r/${REALM}/admin`;
// Past the server's 900 s recent-authentication window, well inside the 10-day idle limit.
const AGE_S = 1020;

// The text the page's script root carries in data-msgs for `id`.
const msg = (page, id) => page.locator("[data-mode][data-msgs]").first().evaluate(
  (root, key) => JSON.parse(root.dataset.msgs)[key],
  id,
);
const responseTo = (page, suffix, timeout = 15000) => {
  const p = page.waitForResponse((r) => new URL(r.url()).pathname.endsWith(suffix), { timeout });
  p.catch(() => {});
  return p;
};

// Enrols from `url` on `page` under `name` and waits for the account page.
const enrol = async (page, url, name) => {
  await page.goto(url);
  const step = page.locator('form[data-mode="invite"] [data-step]');
  await expect(step).toBeVisible();
  await step.locator("input").fill(name);
  await step.locator("button").click();
  await page.waitForURL(`${ORIGIN}${ACCOUNT}`);
};

test.describe.configure({ mode: "serial" });

let context;
let page;
let watcher;

test.beforeAll(async ({ browser }) => {
  context = await browser.newContext({ permissions: ["clipboard-read", "clipboard-write"] });
  page = await context.newPage();
  watcher = await watch(page);
  await addAuthenticator(page);
});

test.afterEach(() => {
  expect(watcher.problems()).toEqual([]);
});

test.afterAll(async () => {
  expect(watcher.problems()).toEqual([]);
  await context.close();
});

test("an admin reaches the admin page from the account page", async ({ box }) => {
  await page.clock.setSystemTime(Date.now() + box.offset() * 1000);
  await enrol(page, await box.inviteAdmin(), "Ada");
  await page.locator(`a[href="${ADMIN}"]`).click();
  await page.waitForURL(`${ORIGIN}${ADMIN}`);
  await expect(page.locator('div[data-mode="admin"]')).toBeVisible();
});

test("an invitation link is shown once and the invitation can be revoked", async () => {
  const form = page.locator('form[data-form="invite"]');
  await form.locator('input[name="role"][value="member"]').check();
  await form.locator('input[name="name_hint"]').fill("Bea");
  const invited = responseTo(page, "/admin/invites");
  await form.locator('button[data-action="invite"]').click();
  const reply = await invited;
  expect(reply.status()).toBe(200);
  expect(JSON.parse(reply.request().postData())).toMatchObject({ roles: ["member"], realm_admin: false, name_hint: "Bea" });
  const box = page.locator("[data-link]");
  await expect(box.locator("p")).toHaveText(await msg(page, "admin.link.once"));
  const field = box.locator("input");
  await expect(field).toHaveValue(new RegExp(`^${ORIGIN}/r/${REALM}/invite#.+`));
  await expect(field).toHaveAttribute("readonly", "");
  const copy = box.locator("button").first();
  await expect(copy).toHaveText(await msg(page, "admin.link.copy"));
  await copy.click();
  await expect(copy).toHaveText(await msg(page, "admin.link.copied"));
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(await field.inputValue());
  // The link went nowhere else, and the form is ready for the next invitation.
  expect(page.url()).toBe(`${ORIGIN}${ADMIN}`);
  await expect(form.locator('input[name="name_hint"]')).toHaveValue("");
  await expect(form.locator('input[name="role"][value="member"]')).not.toBeChecked();

  // Shown once: Done loads the page again, which lists the invitation without its link.
  await box.getByRole("button", { name: await msg(page, "admin.link.done") }).click();
  await expect(page.locator("li[data-invite]", { hasText: "Bea" })).toHaveCount(1);
  await expect(page.locator("[data-link]")).toBeEmpty();
  const pending = page.locator("li[data-invite]", { hasText: "Bea" });
  await expect(pending).toHaveCount(1);
  const revoked = responseTo(page, "/admin/invites/revoke");
  await pending.locator('button[data-action="revoke"]').click();
  expect((await revoked).status()).toBe(200);
  await page.waitForURL(`${ORIGIN}${ADMIN}`);
  await expect(page.locator("li[data-invite]", { hasText: "Bea" })).toHaveCount(0);
});

test("disabling a member takes a confirm press, which is the recent authentication when stale", async ({ box, browser }) => {
  // A second member, enrolled on a browser of their own.
  const other = await browser.newContext();
  const otherPage = await other.newPage();
  await otherPage.clock.setSystemTime(Date.now() + box.offset() * 1000);
  await addAuthenticator(otherPage);
  await enrol(otherPage, await box.invite(), "Cleo");
  await other.close();

  const offset = await box.ageBy(AGE_S);
  await page.clock.setSystemTime(Date.now() + offset * 1000);
  // Both pages are stale on load, so each readies the recent authentication before any
  // press; the admin page's is done before the member page is opened.
  const adminStarted = responseTo(page, "/account/reauth/start");
  await page.goto(ADMIN);
  expect((await adminStarted).status()).toBe(200);
  const memberPath = await page.locator("tr", { hasText: "Cleo" }).locator("a").getAttribute("href");
  const started = responseTo(page, "/account/reauth/start");
  await page.goto(memberPath);
  expect((await started).status()).toBe(200);
  const root = page.locator('div[data-mode="admin-member"]');
  const stale = await root.evaluate((r) => Number(r.dataset.recentUntil) < Date.now() / 1000);
  expect(stale).toBe(true);

  const disable = root.locator('button[data-action="state"][data-value="disabled"]');
  const confirmText = await msg(page, "admin.confirm.disable");
  const cancelText = await msg(page, "admin.confirm.cancel");
  // The first press only arms the confirm; cancel puts the button back.
  await disable.click();
  await expect(disable).toBeHidden();
  await root.getByRole("button", { name: cancelText }).click();
  await expect(disable).toBeVisible();
  await expect(root.getByRole("button", { name: confirmText })).toHaveCount(0);

  await disable.click();
  const reauthed = responseTo(page, "/account/reauth/finish");
  const changed = responseTo(page, "/admin/members/state");
  await root.getByRole("button", { name: confirmText }).click();
  expect((await reauthed).status()).toBe(200);
  const reply = await changed;
  expect(reply.status()).toBe(200);
  expect(JSON.parse(reply.request().postData())).toMatchObject({ state: "disabled" });
  // The member page again, now offering Enable.
  await expect(page.locator('button[data-action="state"][data-value="active"]')).toBeVisible();
});
