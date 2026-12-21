// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { canPrepareWalletDraft, prepareWalletPassDraft } from "./walletPassDraft";

const source = {
  id: "12345678-1234-4321-abcd-123456789abc",
  credential_type: "press_credential",
  revoked_at: null,
  commit_id: "ab".repeat(32),
  details: { email: "secret@example.test", claim: "secret details" },
  issued_pq_signature: { key_id_hex: "cd".repeat(32), signature_hex: "secret signature" },
  revoked_pq_signature: null,
  holder_key: "secret holder",
  issuer: "secret mutable issuer name",
  opening: { m: "secret opening", r: "secret randomness" },
  api_key: "secret api key",
};
const check = {
  valid: true,
  fresh_acceptance: true,
  revocation_verdict: "NOT_REVOKED_AS_OF",
  is_revoked: false,
};

describe("wallet pass draft", () => {
  it("projects only the allowlisted fields and never claims validity", () => {
    const draft = prepareWalletPassDraft(source, check, 100);
    expect(draft).toEqual({
      schema: "olympus-wallet-pass-draft/v1",
      status: "requires_verification",
      display: { title: "Press credential", expires_at_unix: null },
      credential_reference: {
        id: source.id,
        commit_id: source.commit_id,
        issuer_key_id: source.issued_pq_signature.key_id_hex,
      },
      verification: {
        qr_payload: null,
        notice:
          "Not proof of validity. Verify the original credential and current revocation state.",
      },
    });
    expect(JSON.stringify(draft)).not.toContain("secret");
  });

  it.each([
    { valid: false },
    { fresh_acceptance: false },
    { fresh_acceptance: undefined },
    { is_revoked: true },
    { revocation_verdict: "UNANCHORED" },
    { revocation_verdict: "MALFORMED" },
    { revocation_verdict: "REVOKED" },
    { expired: true },
  ])("refuses an ineligible verification response: %j", (override) => {
    expect(() => prepareWalletPassDraft(source, { ...check, ...override }, 100)).toThrow(
      /fresh credential acceptance/,
    );
  });

  it.each([
    { credential_type: "authority_sbt" },
    { credential_type: "custom-secret" },
    { credential_type: "__proto__" },
    { commitment: { version: 2, hex: "ab".repeat(32) } },
    { revoked_at: "2026-12-19T00:00:00Z" },
    { revoked_pq_signature: { key_id_hex: "cd".repeat(32) } },
    { issued_pq_signature: null },
    { commit_id: "ab".repeat(32) + "\n" },
    { id: "12345678-1234-4321-abcd-123456789abc\n" },
    { id: "../../admin" },
  ])("never prepares a draft for an ineligible source: %j", (override) => {
    const input = { ...source, ...override };
    expect(canPrepareWalletDraft(input)).toBe(false);
    expect(() => prepareWalletPassDraft(input, check, 100)).toThrow(/not eligible/);
  });

  it("includes signed-expiry metadata but refuses expired or inconsistent values", () => {
    const expiring = { ...source, details: { expires_at: 200 } };
    expect(
      prepareWalletPassDraft(expiring, { ...check, expired: false }, 100).display.expires_at_unix,
    ).toBe(200);
    expect(() => prepareWalletPassDraft(expiring, { ...check, expired: false }, 200)).toThrow(
      /expiry/,
    );
    expect(() => prepareWalletPassDraft(expiring, check, 100)).toThrow(/expiry/);
    expect(() => prepareWalletPassDraft(source, { ...check, expired: false }, 100)).toThrow(
      /expiry/,
    );
  });

  it.each([null, "200", 200.5, -1, Number.MAX_SAFE_INTEGER])(
    "refuses malformed expiry %j",
    (expires_at) => {
      expect(() =>
        prepareWalletPassDraft(
          { ...source, details: { expires_at } },
          { ...check, expired: false },
          100,
        ),
      ).toThrow(/expiry/);
    },
  );
});
