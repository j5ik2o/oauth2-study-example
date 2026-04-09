import { createHash, randomBytes } from "node:crypto";
import { describe, it, expect } from "vitest";

import { verifyPkceS256 } from "../src/crypto/pkce.js";

function makePair() {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

describe("verifyPkceS256", () => {
  it("accepts a matching verifier/challenge pair", () => {
    const { verifier, challenge } = makePair();
    expect(verifyPkceS256(verifier, challenge)).toBe(true);
  });

  it("rejects a tampered verifier", () => {
    const { challenge } = makePair();
    const otherVerifier = randomBytes(32).toString("base64url");
    expect(verifyPkceS256(otherVerifier, challenge)).toBe(false);
  });

  it("rejects a tampered challenge", () => {
    const { verifier } = makePair();
    expect(verifyPkceS256(verifier, "wrong-challenge")).toBe(false);
  });

  it("rejects an empty verifier", () => {
    const { challenge } = makePair();
    expect(verifyPkceS256("", challenge)).toBe(false);
  });
});
