// The reverse proxy in front of `front`, as a deployment has one: TLS for the realm's auth
// host, and the three headers `front` requires (the proxy token, the client address and
// `X-Forwarded-Proto: https`). The browser is pointed at it by host-resolver rules, so the
// page's origin is exactly `https://auth.example.com`, the relying party's origin.
"use strict";
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const AUTH_HOST = "auth.example.com";
// A protected host, gated as the reference Caddy configuration gates one (see `gateRequest`).
const SITE_HOST = "site.example.com";
// The cookies the proxy strips between the browser and the app (contract §7, §7.1).
const GATE_COOKIES = ["__Host-bm-gate", "__Host-bm-gate-txn"];
// A documentation address (RFC 5737) as the client, so rate limits see one steady client.
const CLIENT_IP = "198.51.100.7";

// A throwaway self-signed certificate for the auth host, and its SPKI hash, which the
// browser is told to trust (--ignore-certificate-errors-spki-list).
const makeCert = () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nbm-e2e-cert-"));
  try {
    const key = path.join(dir, "key.pem");
    const cert = path.join(dir, "cert.pem");
    execFileSync("openssl", [
      "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
      "-keyout", key, "-out", cert, "-days", "2", "-subj", `/CN=${AUTH_HOST}`,
      "-addext", `subjectAltName=DNS:${AUTH_HOST},DNS:${SITE_HOST}`,
    ], { stdio: ["ignore", "ignore", "pipe"] });
    const pem = { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
    const spki = new crypto.X509Certificate(pem.cert).publicKey.export({ type: "spki", format: "der" });
    return { ...pem, spkiHash: crypto.createHash("sha256").update(spki).digest("base64") };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
};

// The cookie or `Set-Cookie` name of a pair: the text before `=`, without surrounding blanks.
const nameOf = (pair) => pair.split("=", 1)[0].trim();

// The request `Cookie` lines the app may receive (contract §7.1): every pair named like a
// gate cookie is dropped (names are exact and case-sensitive), a line left empty goes away.
const stripCookieLines = (lines) =>
  lines
    .map((line) => line.split(";").filter((pair) => !GATE_COOKIES.includes(nameOf(pair))).map((p) => p.trim()).join("; "))
    .filter((line) => line !== "");

// The app's `Set-Cookie` lines that may reach the browser: those not naming a gate cookie.
const stripSetCookies = (list) => list.filter((line) => !GATE_COOKIES.includes(nameOf(line)));

const escapeHtml = (s) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);

// The protected host as the reference Caddy configuration serves it. The gate's own paths
// (`/__boxmunge/gate/*`) go to `front` with `Host` kept. Every other request first asks
// `GET /gate/check?route=<web|ops>` with the forwarded headers and its cookies: a `200` is
// served by a stub app that echoes the `Cookie` header it would receive; anything else is
// relayed as is, `Set-Cookie` included.
const gateRequest = (req, res, target, token) => {
  const proxyHeaders = { "x-idp-proxy": token, "x-forwarded-for": CLIENT_IP, "x-forwarded-proto": "https" };
  const fail = (e) => {
    res.writeHead(502, { "content-type": "text/plain" });
    res.end(`e2e proxy: front unreachable: ${e.message}`);
  };
  const route = req.url.startsWith("/ops/") || req.url === "/ops" ? "ops" : "web";
  const check = http.request(
    {
      host: "127.0.0.1",
      port: target.port,
      method: "GET",
      path: `/gate/check?route=${route}`,
      headers: {
        host: AUTH_HOST,
        ...proxyHeaders,
        "x-forwarded-host": req.headers.host,
        "x-forwarded-method": req.method,
        "x-forwarded-uri": req.url,
        ...Object.fromEntries(["cookie", "accept", "sec-fetch-mode"].filter((h) => req.headers[h]).map((h) => [h, req.headers[h]])),
      },
    },
    (up) => {
      if (up.statusCode !== 200) {
        res.writeHead(up.statusCode, up.rawHeaders);
        up.pipe(res);
        return;
      }
      up.resume();
      const echoed = stripCookieLines(req.headers.cookie ? [req.headers.cookie] : []).join("\n");
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><title>stub app</title><p id="path">${escapeHtml(req.url)}</p><pre id="echo-cookie">${escapeHtml(echoed)}</pre>`);
    },
  );
  check.on("error", fail);
  check.end();
};

// Starts the proxy on an ephemeral loopback port. `target.port` is read per request, so
// pointing it at a restarted front takes effect at once.
const startProxy = async (token, target) => {
  const { key, cert, spkiHash } = makeCert();
  const server = https.createServer({ key, cert }, (req, res) => {
    const host = (req.headers.host ?? "").split(":", 1)[0];
    if (host === SITE_HOST && !req.url.startsWith("/__boxmunge/gate/")) {
      gateRequest(req, res, target, token);
      return;
    }
    const headers = { ...req.headers };
    for (const h of Object.keys(headers)) {
      if (h.startsWith("x-forwarded-") || h === "x-idp-proxy") delete headers[h];
    }
    headers["x-idp-proxy"] = token;
    headers["x-forwarded-for"] = CLIENT_IP;
    headers["x-forwarded-proto"] = "https";
    const upstream = http.request(
      { host: "127.0.0.1", port: target.port, method: req.method, path: req.url, headers },
      (up) => {
        res.writeHead(up.statusCode, up.rawHeaders);
        up.pipe(res);
      },
    );
    upstream.on("error", (e) => {
      res.writeHead(502, { "content-type": "text/plain" });
      res.end(`e2e proxy: front unreachable: ${e.message}`);
    });
    req.pipe(upstream);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    port: server.address().port,
    spkiHash,
    close: () => new Promise((resolve) => {
      server.close(resolve);
      server.closeAllConnections();
    }),
  };
};

module.exports = { AUTH_HOST, SITE_HOST, startProxy, stripCookieLines, stripSetCookies };
