# Olympus proofs

This directory holds the pinned RISC Zero canonicalization guest that the
Olympus Rust/Tauri runtime verifies receipts against:

```text
proofs/
└── zkvm/
    ├── build_canonicalization_guest.sh   reproducible guest build
    └── canonicalization/
        ├── guest/                         guest source (own Cargo workspace)
        ├── host-tools/                    receipt tooling (own Cargo workspace)
        ├── olympus_canonicalization_guest.elf   committed, pinned guest image
        ├── olympus_canonicalization_guest.id    its image ID
        └── receipt-fixture.json           test receipt
```

See [`zkvm/canonicalization/README.md`](zkvm/canonicalization/README.md) for the
guest, its reproducible build, and how the image ID is pinned.

## No Groth16

Olympus left Groth16 (ADR-0045). The Circom circuits, the vendored circomlib,
the snarkjs tooling, the trusted-setup and Phase 2 ceremony scripts, and the
committed development ceremony artifacts that used to live here were deleted in
ADR-0045 step 7. No proof Olympus serves or checks needs a trusted setup:

- record existence is the depth-32 BLAKE3 snapshot path
  (`GET /monitor/proof/{content_hash}`) under an SLH-DSA-signed
  format-3 checkpoint (ADR-0048);
- canonicalization is a RISC Zero succinct receipt from the guest above,
  composed with a BLAKE3 SMT membership proof under a signed shard root
  (`/zk/verify` statement `canonicalization_receipt_inclusion`);
- redaction V5 is an SLH-DSA signature over a BLAKE3 Merkle fold of
  hiding leaves (ADR-0030, ADR-0048), not a SNARK.

## Security notes

- A canonicalization receipt is verified against the image ID derived from the
  committed guest ELF; RISC Zero development-mode receipts are invalid.
- Local RISC Zero proving is enabled only by the `zkvm-prover` feature on a
  supported Linux environment (including WSL2). Receipt verification remains
  available on native Windows and the other supported desktop targets.

## References

- [ADR-0045 leave Groth16](../docs/adr/ADR-0045-leave-groth16.md)
- [ADR-0040 RISC Zero canonicalization receipts](../docs/adr/ADR-0040-risc-zero-canonicalization-receipts.md)
- [ADR-0030 redaction signed Merkle replay](../docs/adr/ADR-0030-redaction-signed-merkle-drop-groth16.md)
- [Court evidence runbook](../docs/reference/court-evidence.md)
