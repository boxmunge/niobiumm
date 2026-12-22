// The proxy's cookie stripping against the published vectors (contract §7.1,
// contract/v2/vectors/cookie-strip.json). Plain Node: no box and no browser.
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const { test, expect } = require("@playwright/test");
const { stripCookieLines, stripSetCookies } = require("../support/proxy");

const vectors = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, "../../../contract/v2/vectors/cookie-strip.json"), "utf8"),
);

// The `name=value` pairs of the lines the app would receive, across lines.
const pairsOf = (lines) => lines.flatMap((l) => l.split(";").map((p) => p.trim()).filter(Boolean));
const names = (pairs) => pairs.map((p) => p.split("=", 1)[0].trim());

for (const v of vectors.request) {
  test(`request vector ${v.id}: ${v.note}`, () => {
    const got = pairsOf(stripCookieLines(v.cookie_lines));
    if (v.app_pairs_one_of) {
      expect(v.app_pairs_one_of).toContainEqual(got);
    } else {
      expect(got).toEqual(v.app_pairs);
    }
    // Whatever else a vector allows, the app never receives a gate cookie.
    expect(names(got).filter((n) => vectors.strip_names.includes(n))).toEqual([]);
  });
}

for (const v of vectors.response) {
  test(`response vector ${v.id}: ${v.note}`, () => {
    expect(stripSetCookies(v.set_cookie)).toEqual(v.browser_receives);
  });
}
