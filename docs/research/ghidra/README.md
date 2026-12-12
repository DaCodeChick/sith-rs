# Sith Engine Research — Index

Research records for the **sith-rs** reconstruction of the Sith game engine.
Current target: **Star Wars: DroidWorks** (1998, Lucas Learning Ltd).

This directory is a **writable research artifact**. It records evidence,
provenance, and open questions. It does **not** commit to an implementation
architecture; the reconstruction language (Rust) is out of scope for this phase.

## Documents

| Document | Scope | Status |
|---|---|---|
| [droidworks/00-research-foundation.md](droidworks/00-research-foundation.md) | R0 — corpus inventory, hashes, provenance, Ghidra state | Current |
| [droidworks/01-engine-lineage.md](droidworks/01-engine-lineage.md) | R1 — Sith lineage, symbol correspondence, build paths | Current |
| [droidworks/02-compiler-runtime-middleware.md](droidworks/02-compiler-runtime-middleware.md) | R2 — compiler, CRT, middleware, third-party | Current |
| [droidworks/03-cog-scripting.md](droidworks/03-cog-scripting.md) | R4 — COG subsystem anchors and native registration | Current |
| [droidworks/04-research-roadmap.md](droidworks/04-research-roadmap.md) | Prioritized next steps, open questions, blockers | Current |
| [droidworks/05-milestone2-symbols-and-mutation.md](droidworks/05-milestone2-symbols-and-mutation.md) | **Milestone 2:** function-name recovery to 1311/1319 (99.4%); false-string defect at `0x415130`/`0x415350` diagnosed and corrected; GOB dispatch/global findings; P2 mutation validation **PASSED**; 207/207 data symbols; COG interpreter full semantic closure; type recovery and application | Current (§64/§69/§70 carry audit corrections) |
| [droidworks/06-milestone2-integrity-audit.md](droidworks/06-milestone2-integrity-audit.md) | **Milestone 2 integrity audit (read-only):** both reported defects closed; inventory reconciliation; §64/§69 exemption retracted; address-keyed audit ledger. **Part I's vtable and mis-aligned-address findings are RETRACTED in Part II** (wrong file-offset mapping) — 99/122 `_vtbl` declarations are genuine, not 39 | Part I superseded by Part II |
| [droidworks/07-milestone3-resource-system.md](droidworks/07-milestone3-resource-system.md) | **Milestone 3:** GOB archive format validated on 5,616/5,616 entries across all four original archives; directory-keyed resource resolution (no cross-archive search); basename hashing; `Gob` = 172 bytes. Two of its own claims (§3.1 locking scope, §3.7 basename uniqueness) were proved false in Milestone 4 and corrected in place | Current (annotated corrections) |
| [droidworks/08-milestone4-lifecycle-and-hostservices.md](droidworks/08-milestone4-lifecycle-and-hostservices.md) | **Milestone 4:** entry-to-shutdown call chain; 14 cascading gated init steps; three-layer host-service hook chain that is never restored; single-call message loop; teardown order and five verified asymmetries; HostServices type migration deliberately not performed | Current |
| [droidworks/09-milestone5-segment-architecture.md](droidworks/09-milestone5-segment-architecture.md) | **Milestone 5 (in progress):** 20-byte segment object layout; virtual slot contracts and app overrides; `dwApp_vtbl` adds no slots; `dwSegment_SignalQuit` name contradicted by behaviour; idle-only message pump; host-supplied tick clock (HostServices slots 0x00/0x2C); cue-playlist sequencer | Current |
| [symbol-ledger.md](symbol-ledger.md) | Applied Ghidra mutations, verification status, backlogs | Living |

## Reading order

Start with `droidworks/00-research-foundation.md` for target identity and
provenance, then `01-engine-lineage.md` for the central correspondence result,
then `symbol-ledger.md` for exactly what was changed in the Ghidra database.

## Confidence vocabulary

Per the project evidence hierarchy:

- **VERIFIED** — directly supported by conclusive binary/behavioral evidence
- **CORROBORATED** — multiple consistent sources, not yet conclusive
- **INFERRED** — incomplete but meaningful evidence
- **HYPOTHESIS** — plausible, needs investigation
- **UNKNOWN** — insufficient evidence

## Evidence hierarchy (authoritative order)

1. Original DroidWorks executable behavior and binary evidence
2. Original DroidWorks resources and data files
3. Authentic original debugging symbols, assertions, diagnostics, developer docs
4. Verified correspondence with OpenJKDF2
5. Other Sith engine implementations and technical documentation
6. Reasoned hypotheses

**OpenJKDF2 is never authoritative where it conflicts with the DroidWorks
executable.** See the Immutable Reference Policy in the project brief.

## Immutable references

| Reference | Location | Revision | Policy |
|---|---|---|---|
| OpenJKDF2 | `/Users/schala/Documents/GitHub/OpenJKDF2` | `08ebbaa0e5b0c25f57972802c9965fd0e89f379c` | Read-only; never modified, committed, or auto-updated |
| DroidWorks game corpus | `/Users/schala/Downloads/Star Wars - DroidWorks` | see foundation doc | Read-only research material |

The OpenJKDF2 checkout was verified **clean** (`git status --porcelain` empty)
at the recorded revision. No file in it was modified during this research.

## Current position

**Milestone 2 is complete** as an integrity/reconciliation milestone. The COG interpreter is fully
characterised, the database has been audited for collateral damage, and both originally reported
defects are closed. See `droidworks/06-milestone2-integrity-audit.md` for the audit ledger and for
the five proposed actions awaiting authorization. **Milestone 3 has not been started.**
## Correction notice (recovery session)

`droidworks/06-milestone2-integrity-audit.md` **Part I** contained raw-byte conclusions that were
**retracted in Part II** after the audit was found to read the binary at `VA − ImageBase` instead of
mapping through the PE section table. Part I remains in the file unaltered for provenance; **Part II
is authoritative.** Headline corrections: 99/122 (not 39) declared vtables are genuine, `0x5201B8`
is a real vtable, and the symbol-file `void*[N]` extents are proven to be "distance to next symbol"
region markers rather than slot counts.
