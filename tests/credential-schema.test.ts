import { describe, expect, test } from "bun:test";
import { credentialSchema } from "../src/shared/pentest";

/** The login-method marker on a test account: password (default) vs. an emailed one-time code. */
describe("credentialSchema login method", () => {
  test("defaults method to password", () => {
    const parsed = credentialSchema.parse({ label: "A", role: "user", username: "a@b.test", password: "pw" });
    expect(parsed.method).toBe("password");
  });

  test("an email_code account signs in with no password", () => {
    const parsed = credentialSchema.parse({ method: "email_code", label: "Member", role: "user", username: "a@inbox.test" });
    expect(parsed.method).toBe("email_code");
    expect(parsed.password).toBe("");
  });

  test("a password account must carry a password", () => {
    expect(credentialSchema.safeParse({ method: "password", role: "user", username: "a@b.test", password: "" }).success).toBe(false);
    expect(credentialSchema.safeParse({ role: "user", username: "a@b.test", password: "pw" }).success).toBe(true);
  });

  test("username is always required and unknown keys are rejected", () => {
    expect(credentialSchema.safeParse({ method: "email_code", role: "user" }).success).toBe(false);
    expect(credentialSchema.safeParse({ role: "user", username: "a@b.test", password: "pw", extra: 1 }).success).toBe(false);
  });
});
