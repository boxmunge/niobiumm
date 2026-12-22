// The box: the real `niobiumm` started by the ignored `browser_box` test of the niobiumm
// crate, driven over its stdin. See crates/niobiumm/tests/browser_box.rs for the protocol.
"use strict";
const { spawn } = require("node:child_process");
const path = require("node:path");
const readline = require("node:readline");

const REPO = path.resolve(__dirname, "../../..");
const PREFIX = "NBM-E2E ";
// The first start may compile the launcher; CI builds it in an earlier step.
const READY_MS = 15 * 60 * 1000;
const REPLY_MS = 60 * 1000;

const startBox = async () => {
  const child = spawn(
    "cargo",
    ["test", "-p", "niobiumm", "--features", "test-hooks", "--test", "browser_box", "--",
      "--ignored", "--exact", "browser_box", "--nocapture"],
    { cwd: REPO, stdio: ["pipe", "pipe", "inherit"] },
  );
  const exited = new Promise((resolve) => child.on("exit", (code, signal) => resolve({ code, signal })));
  const waiting = [];
  const early = [];
  const runnerLines = [];
  readline.createInterface({ input: child.stdout }).on("line", (line) => {
    if (!line.startsWith(PREFIX)) {
      runnerLines.push(line);
      return;
    }
    const msg = JSON.parse(line.slice(PREFIX.length));
    const next = waiting.shift();
    if (next) next(msg);
    else early.push(msg);
  });
  // The next message, or a loud failure naming what the runner printed.
  const reply = (ms, what) => new Promise((resolve, reject) => {
    if (early.length) {
      resolve(early.shift());
      return;
    }
    const timer = setTimeout(() => reject(new Error(`box: no ${what} within ${ms} ms`)), ms);
    waiting.push((msg) => {
      clearTimeout(timer);
      resolve(msg);
    });
    exited.then(({ code, signal }) => {
      clearTimeout(timer);
      reject(new Error(`box exited (${code ?? signal}) before ${what}:\n${runnerLines.join("\n")}`));
    });
  });
  const expectEvent = (msg, event) => {
    if (msg.event !== event) throw new Error(`box: expected ${event}, got ${JSON.stringify(msg)}`);
    return msg;
  };
  const command = async (line, event) => {
    child.stdin.write(`${line}\n`);
    return expectEvent(await reply(REPLY_MS, event), event);
  };
  const ready = expectEvent(await reply(READY_MS, "ready"), "ready");
  return {
    ...ready,
    // A new invite URL (https://auth.example.com/r/<realm>/invite#<token>).
    invite: async () => (await command("invite", "invite")).url,
    // The same, for an invite that makes a realm admin (named Ada).
    inviteAdmin: async () => (await command("invite-admin", "invite")).url,
    // Adds the app clients `shop` and `blog`; returns their client ids by label.
    apps: async () => (await command("apps", "apps")).clients,
    // Adds the client `site` with gate routes `web` and `ops` on site.example.com (the
    // proxy gates that host); returns the host.
    gate: async () => (await command("gate", "gate")).host,
    // A sign-up token from the app client `club` (added on first use, with `enrolment`
    // granting `member`): `{ client, token }`. Its secret stays in the box.
    enrolment: async () => {
      const { client, token } = await command("enrolment", "enrolment");
      return { client, token };
    },
    // Restarts front with its clock `secs` ahead; returns front's new port.
    age: async (secs) => (await command(`age ${secs}`, "aged")).port,
    // Ends the box. Its exit status carries the harness's secret scan over every log.
    stop: async () => {
      child.stdin.end();
      const { code, signal } = await exited;
      if (code !== 0) {
        throw new Error(`box exited ${code ?? signal}; runner output:\n${runnerLines.join("\n")}`);
      }
    },
  };
};

module.exports = { startBox };
