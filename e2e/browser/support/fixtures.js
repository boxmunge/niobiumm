// Fixtures: one box and one proxy per worker, a Chromium that resolves the auth host to the
// proxy and trusts its certificate, and per-page helpers (a virtual authenticator, and a
// watch for console errors and CSP violations).
"use strict";
const base = require("@playwright/test");
const { startBox } = require("./box");
const { AUTH_HOST, SITE_HOST, startProxy } = require("./proxy");

const ORIGIN = `https://${AUTH_HOST}`;
const SITE = `https://${SITE_HOST}`;

const test = base.test.extend({
  box: [async ({}, use) => {
    const box = await startBox();
    const target = { port: box.port };
    const proxy = await startProxy(box.proxy_token, target);
    // How far ahead front's clock runs, in seconds; every spec in the worker shares it.
    let offset = 0;
    const age = async (secs) => {
      target.port = await box.age(secs);
      offset = secs;
    };
    await use({
      ...box,
      proxy,
      // Restarts front with its clock `secs` ahead and points the proxy at it.
      age,
      // Moves front's clock `secs` further ahead; returns the new offset.
      ageBy: async (secs) => {
        await age(offset + secs);
        return offset;
      },
      offset: () => offset,
    });
    await proxy.close();
    await box.stop();
  }, { scope: "worker", timeout: 16 * 60 * 1000 }],

  browser: [async ({ playwright, box }, use) => {
    const browser = await playwright.chromium.launch({
      args: [
        // Apps' callback hosts (*.example.com) resolve too, so a redirect to one never dies in DNS
        // before a test's route can answer it. The protected host is one of them: the proxy
        // gates it, and its certificate names it.
        `--host-resolver-rules=MAP ${AUTH_HOST} 127.0.0.1:${box.proxy.port},MAP ${SITE_HOST} 127.0.0.1:${box.proxy.port},MAP *.example.com 127.0.0.1:${box.proxy.port}`,
        `--ignore-certificate-errors-spki-list=${box.proxy.spkiHash}`,
      ],
    });
    await use(browser);
    await browser.close();
  }, { scope: "worker" }],

  baseURL: ORIGIN,
});

// Adds a CTAP2 platform authenticator to `page` that holds discoverable credentials, verifies
// the user and answers without a touch. Returns its CDP handle.
const addAuthenticator = async (page) => {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return {
    credentials: async () => (await cdp.send("WebAuthn.getCredentials", { authenticatorId })).credentials,
    setUserVerified: (isUserVerified) => cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified }),
    remove: () => cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId }),
  };
};

// Records console errors, uncaught page errors and CSP violations on `page` for the rest of
// its life; `problems()` lists them.
const watch = async (page) => {
  const seen = [];
  page.on("console", (m) => {
    if (m.type() === "error") seen.push(`console error: ${m.text()} (${m.location().url})`);
  });
  page.on("pageerror", (e) => seen.push(`page error: ${e.message}`));
  await page.exposeFunction("__nbmCspViolation", (v) => seen.push(`CSP violation: ${v}`));
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (e) => {
      window.__nbmCspViolation(`${e.violatedDirective} blocked ${e.blockedURI} at ${e.sourceFile}:${e.lineNumber}`);
    });
  });
  return { problems: () => [...seen] };
};

// Lets the test say whether `page` offers conditional mediation (a passkey behind the field).
// The virtual authenticator answers a conditional request at once, as if the person picked
// the passkey from autofill; turning it off leaves a page with the button only, the path of
// a browser without conditional mediation. Returns the switch.
const conditionalSwitch = async (page) => {
  let on = true;
  await page.exposeFunction("__nbmConditional", () => on);
  await page.addInitScript(() => {
    const pkc = window.PublicKeyCredential;
    const real = pkc.isConditionalMediationAvailable.bind(pkc);
    pkc.isConditionalMediationAvailable = async () => (await window.__nbmConditional()) && real();
  });
  return (value) => {
    on = value;
  };
};

module.exports = { test, expect: base.expect, addAuthenticator, conditionalSwitch, watch, ORIGIN, SITE };
