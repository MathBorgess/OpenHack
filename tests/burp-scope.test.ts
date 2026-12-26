import { describe, expect, test } from "bun:test";
import { parseBurpScope } from "../src/shared/burpScope";

/** A trimmed copy of a real Burp target-scope export (Tinder's public program shape). */
const TINDER = {
  target: {
    scope: {
      advanced_mode: true,
      exclude: [
        { enabled: true, file: "^/.*", host: "^go\\.tinder\\.com$", port: "^80$", protocol: "http" },
        { enabled: true, file: "^/.*", host: "^go\\.tinder\\.com$", port: "^443$", protocol: "https" },
        { enabled: true, file: "^/.*", host: "^gotinder\\.imgix\\.net$", port: "^443$", protocol: "https" },
      ],
      include: [
        { enabled: true, file: "^/.*", host: "^.*\\.tinder\\.com$", port: "^80$", protocol: "http" },
        { enabled: true, file: "^/.*", host: "^.*\\.tinder\\.com$", port: "^443$", protocol: "https" },
        { enabled: true, file: "^/.*", host: "^.*\\.gotinder\\.com$", port: "^443$", protocol: "https" },
        { enabled: true, file: "^/.*", host: "^.*\\.tstaging\\.tools$", port: "^443$", protocol: "https" },
      ],
    },
  },
};

describe("parseBurpScope", () => {
  test("maps include host regexes to OpenHack scope globs and dedupes http/https", () => {
    const { includes, excludes, warnings } = parseBurpScope(TINDER);
    // `*.tinder.com` appears for both port 80 and 443 → one deduped entry; standard ports add no suffix.
    expect(includes).toEqual(["*.tinder.com", "*.gotinder.com", "*.tstaging.tools"]);
    expect(excludes).toEqual(["go.tinder.com", "gotinder.imgix.net"]);
    expect(warnings).toEqual([]);
  });

  test("a non-standard port becomes a :port suffix; standard ports do not", () => {
    const { includes } = parseBurpScope({ target: { scope: {
      include: [
        { enabled: true, host: "^api\\.staging\\.example\\.com$", port: "^8443$", protocol: "https" },
        { enabled: true, host: "^web\\.example\\.com$", port: "^443$", protocol: "https" },
      ],
    } } });
    expect(includes).toEqual(["api.staging.example.com:8443", "web.example.com"]);
  });

  test("disabled entries are skipped without a warning", () => {
    const { includes, warnings } = parseBurpScope({ target: { scope: {
      include: [
        { enabled: false, host: "^.*\\.disabled\\.com$", port: "^443$", protocol: "https" },
        { enabled: true, host: "^.*\\.live\\.com$", port: "^443$", protocol: "https" },
      ],
    } } });
    expect(includes).toEqual(["*.live.com"]);
    expect(warnings).toEqual([]);
  });

  test("a host regex too complex to map cleanly is skipped with a warning, not crammed into scope", () => {
    const { includes, warnings } = parseBurpScope({ target: { scope: {
      include: [
        { enabled: true, host: "^(a|b)\\.example\\.com$", port: "^443$", protocol: "https" }, // alternation
        { enabled: true, host: "api\\.example\\.com", port: "^443$", protocol: "https" },      // unanchored
        { enabled: true, host: "^ok\\.example\\.com$", port: "^443$", protocol: "https" },
      ],
    } } });
    expect(includes).toEqual(["ok.example.com"]);
    expect(warnings.length).toBe(2);
    expect(warnings.every((w) => w.startsWith("include:"))).toBe(true);
  });

  test("a non-Burp object yields no scope and a clear warning, never throwing", () => {
    expect(parseBurpScope({ hello: "world" })).toEqual({ includes: [], excludes: [], warnings: ["Not a Burp scope file: no target.scope found."] });
    expect(parseBurpScope(null).warnings.length).toBe(1);
    expect(parseBurpScope("nope").warnings.length).toBe(1);
  });

  test("tolerates a bare { scope: {...} } without the target wrapper", () => {
    const { includes } = parseBurpScope({ scope: { include: [{ enabled: true, host: "^app\\.example\\.com$", port: "^443$" }] } });
    expect(includes).toEqual(["app.example.com"]);
  });
});
