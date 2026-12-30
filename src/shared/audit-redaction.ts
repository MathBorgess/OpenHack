/** Defence in depth for audit text crossing a local boundary. Also apply the
 * engagement's literal redactor at read time. Never execute returned markup. */
export function scrubAuditText(text: string): string {
  return text.replaceAll("\0", "")
    .replace(/("(?:value|raw_value|credential_value|header_value|command|cmd|script|payload|body|stdin)"\s*:\s*)"(?:[^"\\]|\\.)*"/gi, '$1"[redacted]"')
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, "[redacted]")
    .replace(/\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:\s*[^\r\n]*/gi, "$1: [redacted]")
    .replace(/\b(Bearer|Basic)\s+[\w.+/~=-]+/gi, "$1 [redacted]")
    .replace(/(https?:\/\/)[^/\s@]+@/gi, "$1[redacted]@")
    .replace(/\b(?:sk-|gh[pousr]_|glpat-|ohmb_|ohb_|xox[baprs]-|AKIA)[\w.-]+|\beyJ[\w-]+\.eyJ[\w-]+\.[\w-]*/g, "[redacted]")
    .replace(/(\b[\w.-]*(?:password|passwd|pwd|passphrase|secret|api[_-]?key|private[_-]?key|token|session[_-]?id|authorization|cookie|csrf|xsrf|jwt|sid)\b["']?\s*[:=]\s*)(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s&,;\]}]+)/gi, (_, prefix: string) => prefix + (prefix.includes('"') ? '"[redacted]"' : "[redacted]"));
}

const privateField = /password|passwd|passphrase|secret|token(?!s\b)|(?:api|access|private)[_-]?key|cookie|authorization|session[_-]?id|csrf|xsrf|jwt|^([a-z_]*headers|pwd|sid|command|cmd|script|payload|body|stdin|value|raw_value|credential_value|header_value|encrypted_content|thinking)$/i;

/** Scrub nested strings, including property names. Do not copy opaque
 * command bodies to the audit view. */
export function scrubAuditValue(value: unknown, redact: (text: string) => string, depth = 0): unknown {
  if (depth > 24) return "[omitted]";
  if (typeof value === "string") return scrubAuditText(redact(value));
  if (Array.isArray(value)) return value.map(item => scrubAuditValue(item, redact, depth + 1));
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(Object.entries(value).map(([key, item]) => [
    scrubAuditText(redact(key)), privateField.test(key) ? "[redacted]" : scrubAuditValue(item, redact, depth + 1),
  ]));
}
