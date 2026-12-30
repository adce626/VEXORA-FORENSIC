# VEXORA audit and seal threat model

This document states what VEXORA's audit chain, seal, package signatures, and
external checkpoints protect against, and what they do not.

## Assets

- Case evidence: image hash, typed findings, reports, plugin runs, and the audit trail.
- Chain of custody: who did what, when, and whether the case was sealed or reopened.
- Handover integrity: a package that a third party can verify without the database,
  engine, or network.

## Adversaries

1. **Accidental or ordinary modification.** A user or tool edits the SQLite file,
   replaces a report, or changes a row in the audit table without access to the
   analyst signing key.
2. **A copied package edited in transit.** Someone rewrites files, the manifest,
   the audit export, or the seal fields and hands the package to a verifier.
3. **Local database tampering without the private key.** Someone with file-system
   access to `forensic-studio.db` tries to delete or alter audit rows and
   recompute the plain SHA-256 chain.
4. **Out of scope:** an attacker who has full control of the analyst's Windows
   account or machine while the application is unlocked. Such an attacker can use
   the DPAPI-protected signing key through the app, replace binaries, or read all
   case data. The signatures prove consistency with a key, not the analyst's
   identity beyond possession of that key.

## Controls

### Audit hash chain

Each audit row commits to the previous row with SHA-256. The chain makes
single-row edits, deletions, and reordering visible to `verify_chain` and to
`vexora-verify`. A plain SHA-256 chain is **not** a secret-key MAC: someone who
can rewrite the whole database can recompute every link. For that reason the
chain alone is treated as tamper-evident against partial edits, not as proof
against a full database rewrite.

### Seal (Ed25519, on by default)

Sealing makes an Ed25519 signature with the analyst key (`analyst.key`, created
on first seal, stored outside the case and database, and DPAPI-encrypted at rest
on Windows). The signed preimage is domain-separated and covers the case id,
sealing time, chain head, image SHA-256, report list, and the hash of the run
records. An old-version seal, or one whose signature is missing or wrong, is
rejected by `vexora-verify`.

The analyst can turn signing off for one seal. Such a seal records
`signature=none` in the audit trail, its package carries no signature field at
all, and both checkers accept it only as **unsigned** (`"unsigned": true` with
`--json`; the exit code is still 0). It detects accidental change. It does not
stop someone who edits the package and recomputes its hashes.

This also weakens signed packages against a determined editor: removing every
signature and rebuilding the audit chain turns a signed package into an unsigned
one. A partial removal, or one that leaves the audit trail as it was, is
rejected. A recipient who expects a signed package must treat "unsigned" as a
failure.

### Package manifest (Ed25519)

Every case package, except one around an unsigned seal, carries `packageSignature` over the manifest (including all
file hashes, the seal fields, and the chain heads). Editing any file or metadata
field in the ZIP invalidates the signature.

### External audit-head checkpoints

The database is the live system of record; a checkpoint is a signed snapshot
written outside it under `<case>/checkpoints/audit-head-<utc>.json`. It records
the global head and entry count plus the case subchain head and count. The
checkpoint signature uses a separate domain (`VEXORA-AUDIT-CHECKPOINT-V1`), so
it cannot be replayed as a seal or package signature.

To detect a full database rewrite, copy the checkpoint off the machine (print it,
commit it to a protected repository, or store it with the case recipient). When
the database claims a different head or entry count for the same history, the
mismatch is evidence of rewriting. A checkpoint only covers the moment it was
exported; export a new one after material case changes and at handover.

## Guarantees

- Without the analyst private key, altering a signed case, report, package file,
  manifest field, or checkpoint is detected by verification.
- Partial database edits that leave the chain inconsistent are detected.
- Rewriting the whole audit chain is detected only when compared with an external
  checkpoint or a signed package/seal from before the rewrite.
- The signature proves integrity and possession of the analyst key. It does not
  prove a legal identity; bind the public key fingerprint to the examiner out of
  band if identity matters.
- Reopening a sealed case is allowed with a written reason and is appended to the
  chain, so the post-reopen history remains visible.
