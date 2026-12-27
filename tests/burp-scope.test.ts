import { describe, expect, test } from "bun:test";
import { parseBurpScope } from "../src/shared/burpScope";
import { scopeError } from "../src/shared/pentest";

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
  test("maps include host regexes and preserves explicit port restrictions", () => {
    const { includes, excludes, warnings } = parseBurpScope(TINDER);
    // Explicit ports (including 80 and 443) stay attached so the egress proxy does not widen to all ports.
    expect(includes).toEqual(["*.tinder.com:80", "*.tinder.com:443", "*.gotinder.com:443", "*.tstaging.tools:443"]);
    expect(excludes).toEqual(["go.tinder.com:80", "go.tinder.com:443", "gotinder.imgix.net:443"]);
    expect(warnings).toEqual([]);
  });

  test("preserves both standard and non-standard explicit ports; omits port only when unrestricted", () => {
    const { includes, warnings } = parseBurpScope({ target: { scope: {
      include: [
        { enabled: true, host: "^api\\.staging\\.example\\.com$", port: "^8443$", protocol: "https" },
        { enabled: true, host: "^web\\.example\\.com$", port: "^443$", protocol: "https" },
        { enabled: true, host: "^any\\.example\\.com$", port: "", protocol: "any" },
      ],
    } } });
    expect(includes).toEqual(["api.staging.example.com:8443", "web.example.com:443", "any.example.com"]);
    expect(warnings).toEqual([]);
  });

  test("disabled entries are skipped without a warning", () => {
    const { includes, warnings } = parseBurpScope({ target: { scope: {
      include: [
        { enabled: false, host: "^.*\\.disabled\\.com$", port: "^443$", protocol: "https" },
        { enabled: true, host: "^.*\\.live\\.com$", port: "^443$", protocol: "https" },
      ],
    } } });
    expect(includes).toEqual(["*.live.com:443"]);
    expect(warnings).toEqual([]);
  });

  test("path-restricted, non-single-port, and protocol-only entries are refused with warnings instead of widening scope", () => {
    const { includes, warnings } = parseBurpScope({ target: { scope: {
      include: [
        { enabled: true, host: "^api\\.example\\.com$", port: "^443$", file: "^/approved/.*", protocol: "https" },
        { enabled: true, host: "^multi\\.example\\.com$", port: "^(80|443)$", file: "^/.*" },
        { enabled: true, host: "^prefix\\.example\\.com$", port: "^80", file: "^/.*" },
        { enabled: true, host: "^proto\\.example\\.com$", port: "", protocol: "https" },
        { enabled: true, host: "^ok\\.example\\.com$", port: "^443$", file: "^/.*", protocol: "https" },
      ],
    } } });
    expect(includes).toEqual(["ok.example.com:443"]);
    expect(warnings.length).toBe(4);
    expect(warnings[0]).toContain("path-restricted");
    expect(warnings[1]).toContain("port pattern");
    expect(warnings[2]).toContain("port pattern");
    expect(warnings[3]).toContain("protocol-restricted");
  });

  test("a host regex too complex to map cleanly is skipped with a warning, not crammed into scope", () => {
    const { includes, warnings } = parseBurpScope({ target: { scope: {
      include: [
        { enabled: true, host: "^(a|b)\\.example\\.com$", port: "^443$", protocol: "https" }, // alternation
        { enabled: true, host: "api\\.example\\.com", port: "^443$", protocol: "https" },      // unanchored
        { enabled: true, host: "^ok\\.example\\.com$", port: "^443$", protocol: "https" },
      ],
    } } });
    expect(includes).toEqual(["ok.example.com:443"]);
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
    expect(includes).toEqual(["app.example.com:443"]);
  });

  test("scopeError honors port-restricted wildcard entries", () => {
    expect(scopeError("https://api.gotinder.com/v2/profile", ["*.gotinder.com:443"])).toBeUndefined();
    expect(scopeError("http://api.gotinder.com/v2/profile", ["*.gotinder.com:443"])).toBeDefined();
    expect(scopeError("https://api.gotinder.com:8443/", ["*.gotinder.com:443"])).toBeDefined();
  });
});
