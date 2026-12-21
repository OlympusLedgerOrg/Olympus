// SPDX-License-Identifier: Apache-2.0

/**
 * Local, vendor-neutral presentation draft. This is deliberately NOT a signed
 * wallet pass, credential, proof of possession, or authorization token.
 * Wallet adapters must independently revalidate before issuing a real pass.
 */
export const WALLET_DRAFT_SCHEMA = "olympus-wallet-pass-draft/v1";

const DISPLAY_TYPES = {
  press_credential: "Press credential",
  foia_requester: "FOIA requester",
  court_observer: "Court observer",
  research_clearance: "Research clearance",
} as const;

type DisplayType = keyof typeof DISPLAY_TYPES;

export type WalletDraftSource = {
  id: string;
  credential_type: string;
  revoked_at: string | null;
  commit_id: string;
  details: Record<string, unknown>;
  issued_pq_signature: { key_id_hex: string } | null;
  revoked_pq_signature: unknown;
  commitment?: unknown;
};

export type WalletDraftCheck = {
  valid?: boolean;
  fresh_acceptance?: boolean;
  revocation_verdict?: string;
  is_revoked?: boolean;
  expired?: boolean;
};

export type WalletPassDraft = {
  schema: typeof WALLET_DRAFT_SCHEMA;
  status: "requires_verification";
  display: {
    title: string;
    expires_at_unix: number | null;
  };
  // Correlatable metadata, for a future trusted resolver, not a public QR.
  credential_reference: {
    id: string;
    commit_id: string;
    issuer_key_id: string;
  };
  verification: {
    qr_payload: null;
    notice: "Not proof of validity. Verify the original credential and current revocation state.";
  };
};

const HEX_32 = /^[a-f0-9]{64}$/;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;

function isHex32(value: unknown): value is string {
  return typeof value === "string" && value.length === 64 && HEX_32.test(value);
}

function displayType(credentialType: string): credentialType is DisplayType {
  return Object.hasOwn(DISPLAY_TYPES, credentialType);
}

/** Conservative first-pass allowlist; system and private credentials are excluded. */
export function canPrepareWalletDraft(source: WalletDraftSource): boolean {
  return (
    displayType(source.credential_type) &&
    source.revoked_at === null &&
    source.revoked_pq_signature === null &&
    (source.commitment === null || source.commitment === undefined) &&
    typeof source.id === "string" &&
    source.id.length === 36 &&
    UUID.test(source.id) &&
    isHex32(source.commit_id) &&
    isHex32(source.issued_pq_signature?.key_id_hex)
  );
}

export function prepareWalletPassDraft(
  source: WalletDraftSource,
  check: WalletDraftCheck,
  nowUnix = Math.floor(Date.now() / 1000),
): WalletPassDraft {
  const issuerKeyId = source.issued_pq_signature?.key_id_hex;
  if (
    !canPrepareWalletDraft(source) ||
    !displayType(source.credential_type) ||
    !isHex32(issuerKeyId)
  ) {
    throw new Error("This credential is not eligible for a wallet draft.");
  }
  // In particular, a historical claimed-time signature check is insufficient.
  // This is a UX gate based on the node's current response, NOT a signed
  // assertion that the draft or its contents have been independently verified.
  if (
    check.valid !== true ||
    check.fresh_acceptance !== true ||
    check.revocation_verdict !== "NOT_REVOKED_AS_OF" ||
    check.is_revoked !== false ||
    check.expired === true
  ) {
    throw new Error("The node did not confirm fresh credential acceptance.");
  }

  let expiresAt: number | null = null;
  if (Object.hasOwn(source.details, "expires_at")) {
    const expiry = source.details.expires_at;
    if (
      typeof expiry !== "number" ||
      !Number.isSafeInteger(expiry) ||
      expiry <= nowUnix ||
      expiry > 253402300799 ||
      check.expired !== false
    ) {
      throw new Error("Credential expiry is invalid, inconsistent or has passed.");
    }
    expiresAt = expiry;
  } else if (check.expired !== undefined) {
    throw new Error("Credential expiry is inconsistent.");
  }

  return {
    schema: WALLET_DRAFT_SCHEMA,
    status: "requires_verification",
    display: {
      title: DISPLAY_TYPES[source.credential_type],
      expires_at_unix: expiresAt,
    },
    credential_reference: {
      id: source.id,
      commit_id: source.commit_id,
      issuer_key_id: issuerKeyId,
    },
    verification: {
      qr_payload: null,
      notice: "Not proof of validity. Verify the original credential and current revocation state.",
    },
  };
}
