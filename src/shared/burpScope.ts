/**
 * Import a Burp Suite target-scope export into OpenHack engagement scope.
 *
 * A Burp scope file looks like `{ target: { scope: { include: [...], exclude: [...] } } }`,
 * where each entry is `{ enabled, protocol, host, port, file }` and host/port/protocol/file are
 * REGEX strings (e.g. host `^.*\.tinder\.com$`, port `^443$`). This module converts the host
 * patterns into OpenHack scope entries (host or `*.host`, with an optional `:port`).
 *
 * It is pure and does nothing on its own: the result only pre-fills the engagement form. OpenHack's
 * scope stays INCLUDE-ONLY (the egress proxy blocks everything outside it), so Burp's `exclude`
 * hosts cannot be auto-enforced — they are returned separately so the caller can record them as
 * out-of-scope notes and warn. Authorization and the consent dialog are unchanged.
 */

/** A valid OpenHack scope entry: `host`, `*.host`, or either with `:port`. Matches the engagement schema's host regex. */
const SCOPE_ENTRY = /^(\*\.)?[a-z0-9.-]+(:\d{1,5})?$/i;

export interface BurpScopeImport {
  /** OpenHack scope globs from the enabled `include` entries (deduped, order-preserving). */
  includes: string[];
  /** Hosts from the enabled `exclude` entries. Advisory only — OpenHack cannot auto-enforce these. */
  excludes: string[];
  /** Human-readable notes about entries that were skipped or couldn't be mapped cleanly. */
  warnings: string[];
}

interface BurpEntry {
  enabled?: unknown;
  protocol?: unknown;
  host?: unknown;
  port?: unknown;
  file?: unknown;
}

/** Turn one Burp host regex into a host (or `*.host`). Returns null when it can't map cleanly. */
function hostFromRegex(raw: string): string | null {
  let s = raw.trim();
  if (!s) return null;
  // Require anchors so we don't silently accept a loose substring pattern.
  if (!s.startsWith("^") || !s.endsWith("$")) return null;
  s = s.slice(1, -1);
  // A leading `.*\.` (or the already-unescaped `.*.`) is a subdomain wildcard.
  let wildcard = false;
  if (s.startsWith(".*\\.")) { wildcard = true; s = s.slice(4); }
  else if (s.startsWith(".*.")) { wildcard = true; s = s.slice(3); }
  // Unescape literal dots; anything else regex-special means we can't map it to a plain host.
  s = s.replace(/\\\./g, ".");
  if (!/^[a-z0-9.-]+$/i.test(s)) return null;
  s = s.toLowerCase();
  return wildcard ? `*.${s}` : s;
}

/** Unrestricted Burp file/path regexes that match the whole host. Anything else is a path restriction. */
function fileIsUnrestricted(file: unknown): boolean {
  if (file === undefined || file === null) return true;
  if (typeof file !== "string") return false;
  const f = file.trim();
  return f === "" || f === "^/.*" || f === "^/.*$" || f === "/.*" || f === ".*" || f === "^.*$";
}

/**
 * Turn a Burp port regex (e.g. `^443$`, `^80$`, `^8443$`) into an explicit `:port` suffix.
 *
 * OpenHack's egress proxy treats a portless entry as "any port", so explicit ports (including 80 and 443)
 * MUST be preserved rather than dropped, and non-single-port regexes (e.g. `^(80|443)$` or `^80\d\d$`)
 * are refused with a warning instead of silently widening scope to all ports.
 */
function portSuffix(port: unknown): { suffix?: string; warn?: string } {
  if (port === undefined || port === null) return { suffix: "" };
  if (typeof port !== "string") return { warn: `couldn't map port pattern ${JSON.stringify(port)}` };
  const trimmed = port.trim();
  if (!trimmed || trimmed === ".*" || trimmed === "^.*$") return { suffix: "" };
  // Require either both anchors (`^443$`) or bare digits (`443`), so a prefix like `^80` isn't misread.
  const m = /^(?:\^(\d{1,5})\$|(\d{1,5}))$/.exec(trimmed);
  if (!m) return { warn: `couldn't map port pattern ${JSON.stringify(port)}` };
  const num = Number(m[1] ?? m[2]);
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    return { warn: `port ${JSON.stringify(port)} is out of range` };
  }
  return { suffix: `:${num}` };
}

function entryToScope(entry: BurpEntry): { value?: string; warn?: string } {
  if (entry.enabled === false) return {};                       // disabled: silently skipped
  if (typeof entry.host !== "string") return { warn: "an entry had no host pattern" };
  const host = hostFromRegex(entry.host);
  if (!host) return { warn: `couldn't map host pattern ${JSON.stringify(entry.host)}` };
  if (!fileIsUnrestricted(entry.file)) {
    return {
      warn: `skipped path-restricted entry ${JSON.stringify(entry.host)} (file ${JSON.stringify(entry.file)}); OpenHack allowlists whole hosts/ports only`,
    };
  }
  const { suffix, warn: portWarn } = portSuffix(entry.port);
  if (portWarn) return { warn: `${portWarn} for ${JSON.stringify(entry.host)}` };
  if (!suffix && typeof entry.protocol === "string") {
    const proto = entry.protocol.trim().toLowerCase();
    if (proto === "http" || proto === "https") {
      return {
        warn: `skipped protocol-restricted entry ${JSON.stringify(entry.host)} (protocol ${JSON.stringify(entry.protocol)} without a single port); OpenHack allowlists hosts/ports only`,
      };
    }
  }
  const value = `${host}${suffix ?? ""}`;
  if (!SCOPE_ENTRY.test(value)) return { warn: `mapped host ${JSON.stringify(value)} is not a valid scope entry` };
  return { value };
}

/** Add `value` to `list` if not already present (case-insensitive), preserving first-seen order. */
function pushUnique(list: string[], value: string): void {
  if (!list.some((item) => item.toLowerCase() === value.toLowerCase())) list.push(value);
}

/**
 * Parse a Burp scope export (already JSON-parsed) into OpenHack scope.
 * Never throws: malformed input yields empty lists and a warning.
 */
export function parseBurpScope(raw: unknown): BurpScopeImport {
  const result: BurpScopeImport = { includes: [], excludes: [], warnings: [] };
  const scope = (raw as { target?: { scope?: unknown } } | null)?.target?.scope
    ?? (raw as { scope?: unknown } | null)?.scope;   // tolerate a bare `{ scope: {...} }`
  if (!scope || typeof scope !== "object") {
    result.warnings.push("Not a Burp scope file: no target.scope found.");
    return result;
  }
  const { include, exclude } = scope as { include?: unknown; exclude?: unknown };
  const read = (entries: unknown, into: string[], label: string): void => {
    if (entries === undefined) return;
    if (!Array.isArray(entries)) { result.warnings.push(`${label} is not a list.`); return; }
    for (const entry of entries) {
      if (!entry || typeof entry !== "object") continue;
      const { value, warn } = entryToScope(entry as BurpEntry);
      if (value) pushUnique(into, value);
      else if (warn) result.warnings.push(`${label}: ${warn}`);
    }
  };
  read(include, result.includes, "include");
  read(exclude, result.excludes, "exclude");
  if (!result.includes.length && !result.excludes.length && !result.warnings.length) {
    result.warnings.push("No enabled scope entries found in the file.");
  }
  return result;
}
