# Milestone 2 — Database Integrity Audit and Research Reconciliation

**Program:** `dw/DroidWorks.exe` · **Target SHA-256:** `b72a09c41699429118d184303a412897fb5c7f8e95ba61e4c64c4b797617e346` (re-verified at audit time)
**Reference:** OpenJKDF2 @ `08ebbaa0e5b0c25f57972802c9965fd0e89f379c` (verified clean, unmodified)
**Resume point:** `sith-rs` @ `5207f93`
**Nature of this document:** read-only audit. **No database mutation was performed.** All findings below are reported at the recovery-authorization boundary.

---

## A1. Scope, method and provenance

### A1.1 What was audited

Two defects had been discovered manually before this audit and were the stated motivation:

1. A ~30-entry virtual function table wrongly defined as an array of **7,750 pointers**, damaging
   neighboring data and forcing string-literal recovery.
2. An established **`CRITICAL_SECTION`** type replaced by a **24-byte array** — size preserved,
   semantics destroyed.

The instruction was explicit: do **not** assume these are the only defects, and do **not** assume
manually repaired definitions are still damaged. Accordingly the audit was conducted as an
independent sweep rather than a verification of the two known items.

### A1.2 Method

| Method | Tool / source | Used for |
|---|---|---|
| Full defined-data inventory | Ghidra MCP `list_data_variables`, 3 pages × 5000 | type + label of every defined data address |
| Full function inventory | Ghidra MCP `list_functions`, 2 pages × 3000 | name + address of every function |
| Historical symbol ground truth | `OpenJKDF2/symbols_dw.syms` (immutable, read-only) | 1,319 function + 207 data symbol records with declared extents |
| Binary ground truth | raw bytes of `DroidWorks.exe` via Python `struct` | independent re-derivation of pointer targets, float constants, GUIDs, section bounds |
| Consumer-level proof | Ghidra decompiler (`get_pseudocode`) | that applied types actually render, not merely exist |

Section bounds were re-derived from the PE headers rather than assumed:

```
.text   VA=0x401000 VSize=0x11C982  (code)
.rdata  VA=0x51E000 VSize=0x0085C8  (ends 0x5265C8)
.data   VA=0x527000 VSize=0x190390
.idata  VA=0x6B8000 VSize=0x0010E6
.rsrc   VA=0x6BA000 VSize=0x000BE4
ImageBase 0x400000, SizeOfImage 0x2BB000
```

### A1.3 Classification scheme used

Because the audit's purpose is to separate *our* damage from *pre-existing* error, every finding is
assigned to exactly one class. This distinction drives the recommended action.

| Class | Meaning | Action |
|---|---|---|
| **CONFIRMED DAMAGE** | DB deviates from binary evidence and the deviation is attributable to a prior mutation | propose recovery, needs authorization |
| **ALREADY REPAIRED** | defect was present historically, current DB state is correct | no action; record closure |
| **SOURCE-DEFECT** | DB faithfully reproduces `symbols_dw.syms`, but the symbol file itself is wrong against the binary | document; **not** our damage; do not silently "fix" |
| **UNESTABLISHABLE** | evidence insufficient to decide | record gap + revisit trigger |
| **INTACT** | audited and correct | no action |

### A1.4 Tooling limitations encountered (recorded, not worked around repeatedly)

- `list_data_variables` output lines are `@ ADDR [TYPE] Value: … (NAME)`. Types may contain nested
  brackets (`pointer[30]`), so a naive `\[([^\]]*)\]` capture silently mis-parses. Three separate
  extraction bugs had to be found and fixed before counts were trustworthy; **the first two
  produced plausible-looking "0 arrays / 0 vtables" results that were wrong.** Any future run must
  validate the parser against a known-good address before believing a zero.
- `tools.read` truncates at 50 KB. `symbols_dw.syms` is 64,601 bytes, so a single read silently
  yielded 1,198 of 1,319 function symbols. A truncated read must never be treated as complete.
- `/tmp` caches from the previous session were gone at resume; all caches were regenerated.

---

## A2. Defect #1 — the 7,750-pointer array: **ALREADY REPAIRED**, with a residual source-defect

### A2.1 Origin of the defect (now proven)

The count `7750` is not a Ghidra artifact. It is present verbatim in the historical symbol file:

```
$ grep -nE '\[[0-9]{4,}\]' OpenJKDF2/symbols_dw.syms
1441:stdBitmapRle_vtbl 0x005201B8 void*[7750]
```

This is the **only** line in all 1,526 lines of `symbols_dw.syms` carrying a 4-or-more-digit array
extent. The full extent distribution is `7750, 256, 54, 40, 36, 32, …` (22 distinct values); after
the `7750` outlier the next largest is `256`. That gap is what marks it as an error in the source
symbol file rather than a misreading of it.

**Impact arithmetic** confirming the reported collateral damage: a `void*[7750]` at `0x5201B8`
would span to `0x5201B8 + 7750×4 = 0x527AD0`. `.rdata` ends at `0x5265C8` and `.data` begins at
`0x527000`, so the definition would overrun the section by ~0xA30 bytes and absorb live `.data`.
This matches the reported "damaging neighboring data" exactly.

### A2.2 Current state — repaired

```
DB @ 0x5201B8 : pointer[3]  stdBitmapRle_vtbl
```

The DB no longer carries the 7,750 extent. Neighbors are intact and non-overlapping:

```
0x5201A0  pointer[5]   dwImageVBuf_vtbl      -> ends 0x5201B4
0x5201B4  (4-byte gap, no definition)
0x5201B8  pointer[3]   stdBitmapRle_vtbl     -> ends 0x5201BC
```

**Status: ALREADY REPAIRED.** The destructive extent is gone.

### A2.2.1 No other oversized array exists (inherited claim re-measured)

A prior record asserted that no array in the database has ≥ 64 elements except `dwGobHandle[256]`
and `ushort[256]`. That number was **re-measured from the full 13,226-entry inventory** rather than
accepted:

```
Arrays with >= 64 ELEMENTS: exactly 2
   0x53DB10  dwGobHandle[256]   dwGob_aHandles        (3072 bytes)
   0x6AFDE0  ushort[256]        dwColormap_aPalette16 ( 512 bytes)
Maximum pointer-array (vtable) extent anywhere in the DB: 54
   0x51E9B8  pointer[54]  dwWorkshopDroidEditor_vtbl
```

**CONFIRMED.** The claim holds, which independently corroborates that the `7750` extent was removed
rather than merely relocated: no array of comparable size exists anywhere else in the database.

### A2.3 Residual issue — SOURCE-DEFECT, not damage

The repaired extent is still **semantically wrong**, and this must not be mistaken for a clean
result. The bytes at `0x5201B8` are not a vtable at all; they are the tail of a 16-byte GUID
record. The region `0x520190…0x5201E0` is a contiguous table of GUIDs:

```
0x520190: e1 09 e6 25 | 59 b2 cf 11 | bf c7 44 45 53 54 00 00
          -> {25E609E1-B259-11CF-BFC7-444553540000}   (DirectSound)
0x5201A0: 60 13 52 89 | 8a aa cf 11 | bf c7 44 45 53 54 00 00
0x5201B0: 61 13 52 89 | 8a aa cf 11 | bf c7 44 45 53 54 00 00
0x5201C0: 62 e6 44 59 | 8a aa cf 11 | bf c7 44 45 53 54 00 00
```

`stdBitmapRle_vtbl` @ `0x5201B8` starts **mid-record**, at the `bf c7 44 45 53 54 00 00` tail of the
`0x5201B0` GUID. Its three "slots" decode to `0x4544C7BF`, `0x00005453`, `0x5944E662` — GUID bytes,
not code pointers.

**Classification: SOURCE-DEFECT.** The DB faithfully reproduces a symbol-file address that does not
correspond to a vtable in this binary. Correcting it would require asserting a *new* extent from
evidence we do not yet have, which is exactly the kind of speculative edit this milestone forbids.

**Proposed action (not executed):** retain current definition; record the address as unestablishable
for vtable semantics; revisit only if a consumer (an indirect call through `+0x5201B8`) is found.

---

## A3. Defect #2 — `CRITICAL_SECTION` downgrade: **NOT PRESENT / INTACT**

All 13 DB entries referencing `CRITICAL_SECTION` were inspected. **No 24-byte array downgrade exists.**

```
0x65BEA8  CRITICAL_SECTION   CRITICAL_SECTION_0065bea8
0x65BEC0  CRITICAL_SECTION   CRITICAL_SECTION_0065bec0
0x65BED8  CRITICAL_SECTION   CRITICAL_SECTION_0065bed8
0x65BEF0  CRITICAL_SECTION   CRITICAL_SECTION_0065BEF0
0x6B6240  CRITICAL_SECTION   dwGob_critSec
0x539E74 / 0x539E94 / 0x539EA4 / 0x539EB4   pointer  PTR_CRITICAL_SECTION_*
0x6B8414 / 0x6B841C / 0x6B848C / 0x6B84D0   pointer  PTR_{Delete,Initialize,Enter,Leave}CriticalSection_*
```

**Independent corroboration of correctness:** the four instances at `0x65BEA8`, `0x65BEC0`,
`0x65BED8`, `0x65BEF0` are spaced exactly `0x18` = **24 bytes** apart, which is
`sizeof(CRITICAL_SECTION)` on x86. A byte-array downgrade would not preserve a coherent 24-byte
stride across four consecutive array elements, and no `byte[24]`/`undefined1[24]` definition exists
anywhere in the named-data set.

The four `PTR_CRITICAL_SECTION_*` entries at 32-byte stride (`0x539E74`…`0x539EB4`) are generic
`pointer` types. These are *not* downgrades of an established type — they are unresolved pointer
slots inside an as-yet-unrecovered structure. Recorded as a **generic-type candidate**, deferred.

**Status: INTACT.** The reported defect is not reproducible in the current database.

---

## A4. Systematic finding — 83 of 122 "vtables" are not vtables (SOURCE-DEFECT)

This was **not** one of the two reported defects; it emerged from the requested extent sweep.

Every one of the 122 `*_vtbl` symbols in `symbols_dw.syms` was re-validated slot-by-slot against
raw binary bytes, counting slots whose value falls in `.text` (`0x401000`–`0x51E000`).

| Class | Count | Meaning |
|---|---|---|
| **Real vtables** (≥80 % slots are `.text` pointers) | **39** | confirmed |
| **Not vtables** (<80 %) | **83** | source-defect |

Total slots across all 122 declarations: **1,990**. The DB reproduces all 122 with extents exactly
matching the symbol file, and **zero overlapping array definitions** were found among the 127
computable-extent arrays.

### A4.1 Two worked examples

`dwAnim_vtbl` @ `0x51E000`, declared `void*[20]` — **genuine**:

```
[0] 0x40BA70 CODE   [1] 0x421810 CODE   [2] 0x401860 CODE   [3] 0x401870 CODE
[4] 0x401880 CODE   [5] 0x4018A0 CODE   ...                (20/20 code pointers)
```

`dwGuiRanking_vtbl` @ `0x51F250`, declared `void*[40]` — **not a vtable**; all 40 slots are
floating-point constants:

```
[0] 0x00000000  =  0.0        [4] 0x3F400000  =  0.75
[1] 0x40400000  =  3.0        [5] 0x40200000  =  2.5
[2] 0xBF800000  = -1.0        [6] 0x3F800000  =  1.0
[3] 0x40000000  =  2.0        [8] 0x3727C5AC  =  1e-05
```

Other mis-declared entries decode as packed 16-bit data (`0x7C007C`, `0x780078`), ASCII-ish runs
(`0x1C001B`, `0x650064`) or GUID fragments — i.e. ordinary data tables that the symbol file labels
`_vtbl`.

### A4.2 Why this is classified SOURCE-DEFECT and not damage

The DB does not deviate from its source. Every one of the 122 extents in the database matches the
corresponding `void*[N]` declaration in `symbols_dw.syms` **exactly** — 0 count mismatches, 0 name
mismatches across all 207 data symbols. A mutation regression would show divergence from the symbol
file; here there is perfect agreement. The error is upstream, in the symbol file.

**Consequence for the research record:** any downstream document that treats these 122 addresses as
authoritative vtable geometry is relying on a defective source. 39 are trustworthy; 83 are not.

**Proposed action (not executed):** no mutation. Record the 39/83 split; treat the 83 as
unestablishable for vtable semantics. Establishing their true identity requires consumer analysis
(indirect-call sites), which is outside this milestone's scope.

### A4.3 The 39 confirmed vtables

```
0x51E000 dwAnim_vtbl(20)          0x51E598 dwGuiButton_vtbl(20)
0x51E050 dwFlicSeg_vtbl(8)        0x51E5E8 dwGuiTextButton_vtbl(20)
0x51E070 dwSmushSeg_vtbl(12)      0x51E638 dwGuiZoomBox_vtbl(24)
0x51E108 dwAnimSeg_vtbl(6)        0x51E698 dwGuiClock_vtbl(28)
0x51E120 dwSegment_vtbl(6)        0x51E708 dwControlPanel_vtbl(18)
0x51E138 dwGuiAnimView_scn_vtbl(18)  0x51E798 dwGuiList_vtbl(20)
0x51E298 dwWcEntryPanel_vtbl(18)  0x51E8A8 dwGuiCredits_scn_vtbl(6)
0x51E2E0 dwWcMaterials_group_vtbl(18)  0x51E8C0 dwGuiCredits_vtbl(22)
0x51E3D0 dwWcBlueprints_vtbl(18)  0x51E918 dwGuiLoadSave_scn_vtbl(6)
0x51E418 dwWcBuildButton_vtbl(20) 0x51E930 dwGuiLoadSave_vtbl(21)
0x51E468 dwWcPaintButton_vtbl(20) 0x51EA90 dwGuiStatsDroid_vtbl(18)
0x51E4B8 dwWcPalette_vtbl(18)     0x51EAF8 dwEnding_vtbl(32)
0x51E500 dwWcChildDecorator_vtbl(18)  0x51EB78 dwGuiFind_scn_vtbl(6)
0x51E548 dwWorkshopCtrl_vtbl(20)  0x51EB90 dwGuiFind_vtbl(20)
0x51EBE0 dwGuiFindScrollBar_vtbl(18)  0x51EC28 dwGuiFindScrollBox_vtbl(18)
0x51EC70 dwGuiFindEntry_vtbl(18)  0x51ED08 dwRefPulldown_vtbl(18)
0x51ED50 dwHelp_vtbl(30)          0x51EDC8 dwGuiIndicator_vtbl(18)
0x51EE10 dwGuiOptions_EnterSeg_vtbl(6)  0x51EE28 dwGuiIntroSeg_vtbl(6)
0x51EE58 dwGuiInvBar_vtbl(22)     0x51EEB0 dwGuiDialog_scn_vtbl(6)
0x51EEC8 dwGuiDialog_vtbl(22)
```

Note `dwHelp_vtbl` @ `0x51ED50` is now `pointer[30]` and validates 30/30 as `.text` pointers, with
an exact boundary chain (`0x51ED08` + 18×4 = `0x51ED50`; + 30×4 = `0x51EDC8`; + 18×4 = `0x51EE10`).

---

## A5. Inventory reconciliation

Reference counts from Milestone 1 were treated as **reference, not target**. The database was not
forced to match them.

### A5.1 Function symbols

| Quantity | Value |
|---|---|
| `symbols_dw.syms` function records | **1,319** ✓ matches historical count exactly |
| Total functions in DB | 3,672 |
| Named (non-`FUN_`) | 1,403 |
| Unnamed (`FUN_…`) | 2,269 |
| syms functions with a DB function at that address | 1,315 |
| — exact name match | **1,309** |
| — deliberate renames | **2** |
| — currently unnamed (`FUN_…`) | 3 |
| — thunk alias | 1 |
| syms addresses with **no** DB function | 4 |

**Reconciliation of the historical "1,311 recovered function names":**
`1,309 exact + 2 deliberate renames = 1,311`. The historical figure is reproduced exactly.

The two deliberate renames were intentional and are preserved:

```
0x409FB0  syms: j_dwWidgetDtor   -> DB: dwWidget_Dtor   (evidence-backed improvement)
0x41B250  syms: dwMain_Run       -> DB: WinMain         (preserved per explicit instruction)
```

### A5.2 The three currently-unnamed syms functions

```
0x414E50  dwCore_WorkspaceNameCleanup  -> FUN_00414E50
0x443350  dwCursor_TableInit           -> FUN_00443350
0x443910  dwDisplay_StaticInit         -> FUN_00443910
0x443340  dwCursor_TableInit           -> thunk_FUN_00443350   (JMP 0x443350)
```

These are **not regressions**. The historical count of 1,311 already excluded them
(1,315 − 3 unnamed − 1 thunk = 1,311), so they were never named rather than having been lost.
`0x443340`/`0x443350` are the same logical function; the symbol file lists the address twice and
Ghidra models the first as a jumping thunk.

### A5.3 The four syms addresses with no function

| Address | syms name | Nearest preceding function | Raw bytes at address |
|---|---|---|---|
| `0x4082D0` | `dwGuiZoomBox_Update` | `0x408240 dwGuiZoomBox_SetTarget` | `18 04 00 83 C4 08 C3 90×9 53 55 …` |
| `0x408420` | `dwGuiZoomBox_Draw` | `0x408240 dwGuiZoomBox_SetTarget` | `00 FF FF FF FB C3 90×9 8B 44 24 04 …` |
| `0x422E30` | `dwGuiInGame_HelpTextLayout` | `0x422AE0 dwGuiInGame_CheckCheatCodes` | `18 8B 3D B8 42 55 00 81 E1 FF 00 00 00 …` |
| `0x443960` | `dwDisplay_FreeDirtyList` | `0x443950 FUN_00443950` | `66 89 6C 24 14 66 89 44 24 16 8B 32 57 …` |

All four contain **genuine x86 code**, so none is a deleted or cleared function. The patterns are
instructive:

- `0x4082D0` and `0x408420` sit inside **NOP padding following a `C3` (ret)**; the real prologue
  (`53 55 8B 6C 24 0C` = `push ebx; push ebp; mov ebp,[esp+0xC]`) begins 9 and 13 bytes later
  respectively. Ghidra's function at `0x408240` spans across the syms address.
- `0x443960` is only 16 bytes past `FUN_00443950` and decodes as mid-function stack-frame setup —
  absorbed into that function.
- `0x422E30` is one byte past a plausible `8B 3D` prologue.

**Classification: UNESTABLISHABLE (source alignment).** The symbol-file addresses do not align with
this binary's actual function boundaries. This is consistent with the symbol file having been
produced from a marginally different build, and is the same phenomenon as the A4 vtable mismatch.
It is **not** attributable to prior mutation: no function-creation or function-deletion operation
was recorded in the ledger except the documented `0x415130`/`0x415350` false-string repair.

**Proposed action:** no mutation. Recording these as an open alignment question; resolving them
would require re-deriving function starts from disassembly, which is Milestone 3 work.

### A5.4 Data symbols — perfect reconciliation

All **207** data symbols from `symbols_dw.syms` were checked against the DB:

| Check | Result |
|---|---|
| Present in DB | **207 / 207** |
| Name mismatches | **0** |
| Declared-extent vs. DB array-count mismatches | **0** |

This includes all 122 `*_vtbl` declarations and the 80 extent-less declarations
(`pointer`, `uint8_t`, `uint32_t`, …).

### A5.5 Strings

| Check | Result |
|---|---|
| String-typed DB entries | 424 |
| Named | 250 |
| Autogenerated `s_*` literal names | 242 (immutable-literal exemption) |
| `p_*` static-reference names | 0 |
| **Strings inside `.text`** | **0** |

**The `.text` string count of zero confirms the earlier false-string defect repair at
`0x415130`/`0x415350` is still holding.** No regression. The 242 `s_*` names remain correctly
classified as *intentionally preserved* under the immutable-string naming exemption.

### A5.6 Static symbols

`symbols_static_dw.syms` (41 records) was **not** reconciled in this audit — see A8 limitations.

---

## A6. Type integrity

### A6.1 All 13 recovered types present

| Type | Category | Size | Applied at global data? |
|---|---|---|---|
| `SithCogInstance` | `/cog` | 1184 (0x4A0) | 0 — heap-allocated instance |
| `SithCogStackValue` | `/cog` | 16 | 0 — used on params/locals |
| `SithCogSymbol` | `/cog` | 28 | 0 |
| `SithCogSymbolValue` | `/cog` | 16 | 0 |
| `SithCogSymbolTable` | `/cog` | 16 | **1** — `0x693210 sithCog_GlobalSymbolTable` |
| `SithCogCallFrame` | `/cog` | 16 | 0 |
| `SithCogOpcode` | `/cog` | 4 | 0 |
| `SithCogExecState` | `/cog` | 4 | 0 |
| `SithCogInstanceFlags` | `/cog` | 4 | 0 |
| `SithCogValueType` | `/cog` | 4 | 0 |
| `SithCogMessageHandler` | `/cog` | 12 | 0 |
| `dwString` | `/dw` | 12 | **8** |
| `dwPoint` | `/dw` | 4 | **1** — `0x541BF8 dwCursor_pos` |
| `dwGobHandle` | `/dw` | 12 | **1** — `0x53DB10 dwGob_aHandles[256]` |
| `HostServices` | `/dw` | 44 | **2** — `0x53D988 dw_hostServices`, `0x6B6258 dwHS` |
| `dwAnimBase` | `/dw` | 40 | 0 |
| `flex_t` | — | 4 | **4** — incl. `0x52D608 dwCamera_aYawOffsets[9]` |
| `cogSymbolFunc_t` | — | 4 | 0 |

Zero global application is **expected, not a defect**, for the `SithCog*` types: the instance is
heap-allocated, so the types are carried by parameters, locals and struct fields rather than by
named globals.

### A6.2 Application proven at the decompiler (the authoritative consumer)

`sithCog_PushCallFrame` @ `0x44A870`:

```c
void __cdecl sithCog_PushCallFrame(SithCogInstance *cogInstance)
{
  if (cogInstance->callDepth_90 != 4) {
    cogInstance->callFrames_50[cogInstance->callDepth_90].saved_10 = cogInstance->pc_10;
    cogInstance->callFrames_50[cogInstance->callDepth_90].savedState_0C = cogInstance->execState_0C;
    …
  }
}
```

`sithCog_RunMessageHandler` @ `0x44A0E0`:

```c
void __cdecl sithCog_RunMessageHandler(SithCogInstance *cogInstance, uint handlerIndex)
{
  pvVar1 = cogInstance->script_00;
  if (-1 < *(int *)((int)pvVar1 + handlerIndex * 0xc + 0x38)) {
    if (cogInstance->execState_0C == SITHCOG_STATE_IDLE) { … }
    else if (cogInstance->execState_0C == SITHCOG_STATE_RUNNING) {
      cogInstance->execState_0C = SITHCOG_STATE_NESTED;
    }
  }
}
```

`sithCog_Op_CallNative` @ `0x44A970` renders `SithCogStackValue local_10;`, `(pSVar3->value).type`
and `(pSVar3->value).value` — i.e. `SithCogSymbol` field access resolves through the applied type.

**No type regression found.** Structured types have not been collapsed to byte arrays anywhere in
the audited set; generic `pointer` appears only where no established semantic type exists.

### A6.3 `SithCogInstance` extent — remains a declared partial

The type is declared `0x4A0` (1184 bytes). The internal arithmetic is self-consistent and was
re-confirmed: `callFrames[4]` @ `0x50` + 64 = `0x90` (callDepth) → `0x94` (symbolTable) →
`0x98` (valueStack[64], 1024 B) → `0x498` (depth) → `0x49C` (name) = `0x4A0`.

The previously-recorded caveat stands: a whole-file scan found exactly one `0x1DB8` immediate (an
`add eax` at `0x44CB7C`, a stride), which does **not** establish `sizeof`. **The declared extent
remains a proven-prefix model, not a verified complete object.** Carried forward unresolved.

---

## A7. Correction to §64 / §69 — the local-variable exemption is invalid

Milestone 2 §64 asserted, as the reason for zero local renaming across COG functions:

> *"the remaining autogenerated locals (`iVar1`, `puVar1`, `pvVar3`) all carry `HASH:` or register
> storage — they are merged decompiler temporaries, not program variables, and renaming them would
> be cosmetic."*

**This basis is factually wrong and is retracted.** Storage class alone does not establish that a
variable is a meaningless temporary. Direct evidence from `list_function_variables`:

| Function | Locals reported | Real stack slot? |
|---|---|---|
| `0x44A970` `sithCog_Op_CallNative` | `local_10 (Stack[-0x10]:16)`, `pSVar3 (EAX)`, `iVar2 (EAX)`, `pcVar1 (HASH)` | **yes — 16-byte stack** |
| `0x44AEF0` `sithCogParse_SymbolByIndex` | `local_8 (Stack[-0x8]:4)`, `local_4 (Stack[-0x4]:4)`, `pSVar1 (EAX)`, `iVar2 (ECX)`, `pvVar3 (EDX)` | **yes — two 4-byte stack slots** |
| `0x44A180` `sithCog_PopResolvedValue` | `iVar1 (EAX)`, `extraout_EAX (EAX)`, `local_10 (Stack[-0x10]:16)` | **yes — 16-byte stack** |
| `0x44A0E0` `sithCog_RunMessageHandler` | `pvVar1 (HASH)` | no — genuinely a temporary |

Three of four sampled functions contain **real stack-backed locals**, contradicting the "all carry
HASH: or register storage" claim.

**Current enrichment state of those locals (verified, mixed):**

- `local_10` @ `0x44A970` and `0x44A180` **are typed** `SithCogStackValue` (16 B matches the type
  exactly) but are **not renamed** — they remain `local_10`.
- `local_8` and `local_4` @ `0x44AEF0` are typed only `undefined4` and **not renamed**. These are
  the clearest outstanding candidates: two real 4-byte stack slots with no semantic name or type.

**Corrected classification:** the ~20 COG locals previously marked `n/a` must be reclassified as
**Deferred**, not exempt. Each is a real variable requiring an independent name *and* type decision.
The two `undefined4` slots at `0x44AEF0` are the highest-value targets.

**This is reported, not fixed.** Per the milestone constraint, no mutation was performed; renaming
or retyping these locals is a discretionary enrichment edit and is presented for authorization.

---

## A8. Coverage, limitations and what was *not* audited

Stated explicitly so that no reader infers unrestricted integrity from this audit.

**Audited:**
- All 13,226 defined-data entries (type + label), 3,944 of them named.
- All 3,672 functions (name + address).
- All 207 historical data symbols and all 1,319 historical function symbols.
- All 122 declared vtables, slot-by-slot against raw binary bytes.
- All 127 computable-extent arrays, for overlap/collision.
- All 13 recovered program-local types, plus definition and decompiler-level application.
- String inventory and `.text` string containment.
- Both reported defects, end to end, to root cause.

**Not audited (explicit limitations):**
1. **`symbols_static_dw.syms` (41 records)** — not reconciled.
2. **The 2,269 unnamed functions** — only their addresses were inventoried; none was individually
   assessed for recoverable semantics.
3. **Externally managed data-type archives** — not inspected for provenance. No archive type was
   modified, and none is claimed to be verified-correct. The 13 types audited in A6 are all
   program-local (`/cog`, `/dw`, or uncategorized).
4. **The 23 unnamed `FUN_00452*`** functions of the surrounding `sithCog.c` module.
5. **Per-field verification** of the partial structures (`HostServices` 44 B, `dwAnimBase` 40 B,
   `dwGobHandle` 12 B). Only definition size and application were checked, not field-level layout.
6. **Runtime/dynamic evidence** — none collected; everything here is static.
7. **Debug ring-buffer stride, `0x52A8B4` pointer-cluster geometry, value type `4`, script-record
   extents beyond `+0x38`, and the `SithCogNativeFn` typedef** — all remain as previously recorded
   open items; this audit neither advanced nor closed them.
8. **Only 4 of the 34 functions enriched in Milestone 2 were re-sampled** for the local-variable
   re-assessment in A7 (`0x44A970`, `0x44AEF0`, `0x44A180`, `0x44A0E0`). The §64/§69 retraction is
   therefore established on a **sample, not on all 34**. The remaining 30 have not been individually
   re-checked for real stack-backed locals; the retraction is conservative (it widens the set of
   deferred locals rather than narrowing it), so it cannot understate the backlog — but the exact
   count of affected locals beyond the 5 identified is **unknown**.

**Therefore:** this audit supports the claim *"no further collateral damage from prior mutations was
found in the audited scope"*, and **not** the claim *"the database is error-free"*. The 83
mis-declared vtables (A4) and the mis-aligned function addresses (A5.3) are real correctness defects
in the database — they are simply **inherited from the symbol file rather than caused by mutation**.

---

## A9. Address-keyed audit ledger

| Address | Object | Expected | Observed | Evidence | Class | Action | Conf. |
|---|---|---|---|---|---|---|---|
| `0x5201B8` | `stdBitmapRle_vtbl` | not a 7750-array | `pointer[3]` | syms L1441; section overrun arithmetic | **ALREADY REPAIRED** | none | VERIFIED |
| `0x5201B8` | same | a vtable | GUID tail bytes | raw bytes `4544C7BF 5453 5944E662` | SOURCE-DEFECT | defer; needs consumer proof | VERIFIED |
| `0x65BEA8/F0` | 4× `CRITICAL_SECTION` | `CRITICAL_SECTION` | `CRITICAL_SECTION` | 0x18 stride = sizeof | **INTACT** | none | VERIFIED |
| `0x6B6240` | `dwGob_critSec` | `CRITICAL_SECTION` | `CRITICAL_SECTION` | type readback | **INTACT** | none | VERIFIED |
| `0x539E74/94/A4/B4` | `PTR_CRITICAL_SECTION_*` | resolved type? | generic `pointer` | no established type found | DEFERRED (generic candidate) | revisit with structure recovery | PROBABLE |
| `0x51E000` `dwAnim_vtbl` | vtable(20) | code ptrs | 20/20 `.text` | raw bytes | **INTACT** | none | VERIFIED |
| `0x51ED50` `dwHelp_vtbl` | vtable(30) | code ptrs | 30/30 `.text` | boundary chain exact | **INTACT** | none | VERIFIED |
| 83 `_vtbl` addrs | declared vtables | vtables | float/data/GUID tables | per-slot raw decode | **SOURCE-DEFECT** | document; no mutation | VERIFIED |
| `0x414E50` | `dwCore_WorkspaceNameCleanup` | named | `FUN_00414E50` | historical 1311 excluded it | not a regression | optional rename | VERIFIED |
| `0x443350` | `dwCursor_TableInit` | named | `FUN_00443350` | idem | not a regression | optional rename | VERIFIED |
| `0x443910` | `dwDisplay_StaticInit` | named | `FUN_00443910` | idem | not a regression | optional rename | VERIFIED |
| `0x4082D0` | `dwGuiZoomBox_Update` | function start | NOP padding after `ret` | raw bytes; prologue at `0x4082D9` | UNESTABLISHABLE | Milestone 3 | PROBABLE |
| `0x408420` | `dwGuiZoomBox_Draw` | function start | NOP padding after `ret` | prologue at `0x40842D` | UNESTABLISHABLE | Milestone 3 | PROBABLE |
| `0x422E30` | `dwGuiInGame_HelpTextLayout` | function start | 1 B past prologue | raw bytes | UNESTABLISHABLE | Milestone 3 | PROBABLE |
| `0x443960` | `dwDisplay_FreeDirtyList` | function start | absorbed into `FUN_00443950` | mid-function stack setup | UNESTABLISHABLE | Milestone 3 | PROBABLE |
| `0x44AEF0` | `local_8`, `local_4` | named + typed | `undefined4`, unnamed | `list_function_variables` | **DEFERRED** | authorize rename/retype | VERIFIED |
| `0x44A970` | `local_10` | named | typed `SithCogStackValue`, unnamed | decompiler readback | DEFERRED (partial) | authorize rename | VERIFIED |
| `0x44A180` | `local_10` | named | typed `SithCogStackValue`, unnamed | idem | DEFERRED (partial) | authorize rename | VERIFIED |
| `0x415130`/`0x415350` | false-string repair | no `.text` strings | 0 `.text` strings | full string scan | **ALREADY REPAIRED** | none | VERIFIED |
| `0x693210` | `sithCog_GlobalSymbolTable` | `SithCogSymbolTable` | `SithCogSymbolTable` | type readback | **INTACT** | none | VERIFIED |
| `0x53D988` | `dw_hostServices` | `HostServices` | `HostServices` | type readback | INTACT (extent partial) | none | VERIFIED |
| `0x52D608` | `dwCamera_aYawOffsets` | `flex_t[9]` | `flex_t[9]` | type readback | **INTACT** | none | VERIFIED |
| `0x53DB10` | `dwGob_aHandles` | `dwGobHandle[256]` | `dwGobHandle[256]` | type readback | INTACT (fields partial) | none | VERIFIED |

---

## A10. Summary and authorization boundary

**Both reported defects are closed:**
- Defect #1 (7,750 array): **repaired** in the database; root cause traced to `symbols_dw.syms`
  line 1441. A residual semantic error remains at the same address, classified as a source defect.
- Defect #2 (`CRITICAL_SECTION` → 24-byte array): **not present**; all five instances intact and
  independently corroborated by their 24-byte stride.

**No new mutation-attributable damage was found.** Two classes of real correctness defect were found
and are attributed to the historical symbol file rather than to prior edits:
- 83 of 122 declared vtables are not vtables (A4).
- 4 symbol-file function addresses do not align with this binary's function boundaries (A5.3).

**One documented claim was retracted:** the §64/§69 local-variable exemption (A7). Register/`HASH`
storage is not sufficient evidence of meaninglessness; three of four sampled COG functions contain
real stack-backed locals. Those ~20 locals are reclassified from *exempt* to *deferred*.

**Nothing was mutated.** Every proposed action above is a recommendation awaiting authorization:

| # | Proposed action | Type | Risk |
|---|---|---|---|
| 1 | Rename/retype `local_8`, `local_4` @ `0x44AEF0` | non-destructive enrichment | low |
| 2 | Rename `local_10` @ `0x44A970`, `0x44A180` | non-destructive enrichment | low |
| 3 | Rename the 3 unnamed syms functions (A5.2) | non-destructive enrichment | low |
| 4 | Re-declare the 83 mis-labelled `_vtbl` entries | **destructive** (changes extents/types) | **high — needs evidence + authorization** |
| 5 | Re-derive the 4 mis-aligned function starts | **destructive** (creates functions) | **high — Milestone 3** |

Items 1–3 are discretionary and were deliberately **not** performed, to respect the stated
constraint that this is an integrity/reconciliation milestone only. Items 4–5 should not proceed
without independent consumer-level evidence and explicit authorization.
---

# PART II — RECOVERY SESSION: correction of the audit's own raw-byte findings

**Session scope:** authorised corrective mutations, resuming from `fd114b8`.
**Outcome: the audit in Part I contains a methodological error that invalidates several of its
conclusions. This section retracts them.** The error was found while performing the requested work,
not by re-reading old output.

## B1. CRITICAL METHOD BUG — wrong file-offset mapping invalidated all raw-byte evidence

Part I read the binary with a **naive offset conversion `raw_offset = VA − ImageBase`**. That is
wrong for this executable. Sections must be mapped through the PE section table.

Proof that the naive mapping is invalid and the section mapping is correct:

```
".Cog %s: execution started." is known to live at VA 0x52A290 (established by string-anchored
tracing of the COG interpreter, verified independently).

  section-relative mapping:  VA 0x52A290 -> raw 0x128690
      bytes = "Cog %s: execution started."                     MATCH

  naive VA-0x400000:         VA 0x52A290 -> raw 0x12A290
      bytes = bc c2 52 00 b0 c2 52 00 c4 7e 52 00 ...           unrelated pointer data
```

A second independent confirmation: the `.rsrc` string `DroidWorks (tm)` at `0x6BA6BC` is UTF-16, and
the section mapping yields `44 00 72 00 6f 00 69 00 ...` = `"DroidWorks"` in UTF-16LE. The naive
offset `0x2BA6BC` lies **past end of file** (file is `0x13D600` bytes), so it could never have been
the source of anything.

Correct mapping (re-derived from the PE section headers):

| Section | VA | Raw offset | Raw size |
|---|---|---|---|
| `.text` | `0x401000` | `0x000400` | `0x11CA00` |
| `.rdata` | `0x51E000` | `0x11CE00` | `0x008600` |
| `.data` | `0x527000` | `0x125400` | `0x016400` |
| `.idata` | `0x6B8000` | `0x13B800` | `0x001200` |
| `.rsrc` | `0x6BA000` | `0x13CA00` | `0x000C00` |

**Root cause of the error:** for `.text` and `.rdata` the delta is small and roughly constant
(`0xC00`), so naive offsets still land inside the file and produce *plausible but wrong* bytes.
Only `.rsrc`/`.idata` fall past EOF. A wrong mapping that still yields in-range data is far more
dangerous than one that crashes — nothing looks broken.

### B1.1 Conclusions RETRACTED (all were raw-byte-derived)

| Part I claim | Status | Correct finding |
|---|---|---|
| **A4: "83 of 122 `_vtbl` are not vtables"** | **RETRACTED** | With correct mapping **99/122 are genuine vtables** (88 with exclusively code pointers). |
| **A2.3: `0x5201B8` is a DirectSound GUID tail** | **RETRACTED** | `stdBitmapRle_vtbl` = `{0x449780, 0x449800, 0x449B00}` — **3/3 code pointers**, and those three addresses are *named functions* in the symbol file (`stdBitmapRle_vtable_FUN_00449780/00449800/00449B00`). It **is** a real vtable and the DB's `pointer[3]` is **correct**. |
| **A4.1: `dwGuiRanking_vtbl` is a float table** | **RETRACTED** | 18/40 slots are code pointers; the rest are region-marker overshoot (B2). |
| **A5.3: 4 addresses are "NOP padding after `ret`"** | **RETRACTED** | All four contain genuine code: `0x4082D0` → `d9 44 24 04` (`fld [esp+4]`); `0x408420` → `83 ec 10 53 55 56 57` (`sub esp,0x10; push ebx/ebp/esi/edi`); `0x422E30` → `8b 44 24 04 83 ec 1c` (`mov eax,[esp+4]; sub esp,0x1C`); `0x443960` → `57 8b 3d 54 1c 54 00` (`push edi; mov edi,[0x541C54]`). These are mid-function offsets, not padding. |
| **A5.4: "207/207 data symbols, 0 extent mismatches"** | **RETRACTED** | Re-measured properly: **40 extent mismatches** (26 vtables already corrected vs. symbol file, 14 static-syms scalars that are arrays, and others). The zero was a bracket-parsing bug in the comparison script. |

**What survives from Part I** (these did not depend on raw bytes): the 207/207 *presence* and *name*
reconciliation, the 1,319→1,311 function reconciliation, the `CRITICAL_SECTION` intactness finding
(from Ghidra type readback), the zero-`.text`-strings finding, the overlap scan, and the §64/§69
local-variable retraction.

## B2. Root cause of the symbol-file extent defect — now definitively established

Part I attributed `void*[7750]` to a one-off typo in the symbol file. **That was wrong.** The real
rule is systematic:

> **A `symbols_dw.syms` array extent is the distance from the symbol's address to the next named
> symbol address — a region marker, not a slot count.**

Measured: **119 of 122** `_vtbl` extents end *exactly* at the next named symbol address. The three
exceptions differ only by alignment rounding (e.g. `dwGuiLoadSave_vtbl` ends `0x51E984`, next symbol
is at `0x51E987`).

The `7750` case is not an outlier but the **extreme instance of the same rule**:

```
stdBitmapRle_vtbl @ 0x5201B8, declared void*[7750]
   0x5201B8 + 7750*4 = 0x527AD0
   next named symbol after 0x5201B8 = dwCore_aFileExtNames @ 0x527AD0     <-- exact match
```

Corroborating structural evidence: the 122 declared `_vtbl` ranges **tile the `.rdata` region
contiguously** (111/121 boundaries have `end == next start`), and the 10 non-tiling gaps are filled
by `symbols_static_dw.syms` data symbols. The symbol file is partitioning address space, and then
labelling each partition with a `void*[N]` type it never validated.

**Implication:** the true vtable length is the **contiguous code-pointer prefix**, which is what the
database already uses. This retroactively explains why 26 DB vtable extents differ from the symbol
file — a prior session had already applied the prefix rule correctly.

## B3. Corrections applied this session (all read back and verified)

### B3.1 Vtable extents — 2 corrections

Only entries whose tail was **definitively** non-pointer data qualified. Entries whose tail was a
single `0x0` were deliberately **left alone**: a trailing NULL is a legitimate unimplemented-virtual
slot, and shrinking those would have been unjustified.

| Address | Symbol | Before | After | Released tail (verified floats) |
|---|---|---|---|---|
| `0x51E930` | `dwGuiLoadSave_vtbl` | `pointer[21]` | `pointer[20]` | `0x51E980` = `0x42B40000` (90.0) |
| `0x51F7F0` | `dwGuiScrollBar_vtbl` | `pointer[20]` | `pointer[18]` | `0x51F838` = `0.1`, `0x51F83C` = `10.0` |

Preflight confirmed the vtable symbol was the **only** named entry in each affected range. Readback
confirmed names preserved, tails released, and neighbours intact (`dwGuiLoadSave_scn_vtbl
pointer[6]` at `0x51E918`; `dwGuiScrollBox_vtbl pointer[18]` at `0x51F840`).

### B3.2 Static symbols — 8 string-pointer arrays typed and named

Each validated by resolving **every** slot to an ASCII string in the binary:

| Address | Symbol | Type | Validation |
|---|---|---|---|
| `0x51EAD8` | `dwEnding_aVoiceNames` | `char *[3]` | 3/3 (`ENJB018.wav`…`ENJB010.wav`) |
| `0x51EAE8` | `dwEnding_aRankNames` | `char *[3]` | 3/3 (`APPRENTICE`…`MASTER`) |
| `0x51EF88` | `dwGuiObjectiveBtn_aRankIcons` | `char *[4]` | 4/4 (`mbmission.rle`…`MMaster_Icon.rle`) |
| `0x51F378` | `dwGuiOptions_aSubScreenNames` | `char *[6]` | 6/6 (`optMain`…`optSetup`) |
| `0x51F478` | `dwGuiStatsPart_aDurability` | `char *[6]` | 6/6 (`NONE`…`HIGH`) |
| `0x51FA40` | `dwGuiStatus_rankNames` | `char *[4]` | 4/4 (`UNRANKED`…`MASTER`) |
| `0x52BC78` | `dwDroidStats_aAnimNames` | `char *[24]` | 24/24 (`--RESERVED--`…`death`) |
| `0x52C4AC` | `dwPart_aSoundKeywords` | `char *[93]` | 93/93 — **count corrected from 94** |

Applying these replaced autogenerated `PTR_ARRAY_*` labels; each was then renamed to its
evidence-backed symbol-file name and verified by readback.

### B3.3 Two further extent corrections proven by inline ASCII

The declared counts overshoot into the *adjacent string data*, which is directly observable:

```
dwPart_aAnimKeywords  declared [24], slot 23 = 0x74616564 = ASCII "dead"  -> the string "death" begins here
dwPart_aSoundKeywords declared [94], slot 93 = 0x65736572 = ASCII "rese"  -> the string "reserved8" begins here
```

This is independent confirmation of the B2 region-marker rule from a completely different signal.
`dwPart_aSoundKeywords` was applied at the corrected count **93**.

### B3.4 Function names — 3 restored

| Address | Name | Evidence |
|---|---|---|
| `0x414E50` | `dwCore_WorkspaceNameCleanup` | thunk: `MOV ECX, 0x53D978` (`dwCore_workspaceName`) then `JMP dwString_Free` — frees the workspace name |
| `0x443350` | `dwCursor_TableInit` | initialises the cursor table at `0x541C68`–`0x541C94` with constants and string pointers (`0x52A0F0`, `0x52A0E4`, `0x52A0D8`) |
| `0x443910` | `dwDisplay_StaticInit` | wrapper: `CALL dwDisplay_InitDirtyList; JMP 0x443950` |

Function coverage is now **1,314 / 1,319** symbol-file addresses named (was 1,311).

### B3.5 COG local variables — 6 renamed; types already correct

| Function | Local | New name | Type status |
|---|---|---|---|
| `0x44AEF0` `sithCog_ResolveValue` | `local_8` | `valuePayload0` | `undefined4` — correct (holds `value->field_08`) |
| `0x44AEF0` | `local_4` | `valuePayload1` | `undefined4` — correct (holds `value->field_0C`) |
| `0x44A180` `sithCog_PopResolvedValue` | `local_10` | `resolvedValue` | `SithCogStackValue` — **already correct** |
| `0x44AA20` `sithCog_Op_PushTyped` | `local_10` | `pushedValue` | `SithCogStackValue` — **already correct** |
| `0x44ABC0` `sithCog_Op_IsZeroAndNegate` | `local_10` | `pushedValue` | `SithCogStackValue` — **already correct** |
| `0x44A970` `sithCog_Op_CallNative` | `local_10` | `poppedValue` | `SithCogStackValue` — **already correct** |

`valuePayload0/1` were identified from data flow: both are copied verbatim from
`value->field_08`/`value->field_0C` into `outValue->field_08`/`field_0C`, i.e. they carry the
8-byte payload half of a `SithCogStackValue`, **not** a stack value. Typing them as
`SithCogStackValue` would have been wrong.

The four `SithCogStackValue` types were verified through the **decompiler**, which renders
`SithCogStackValue pushedValue;` and `SithCogStackValue resolvedValue;`. An explicit
`set_local_variable_type` call failed with *"Data type not found: SithCogStackValue"* — a
name-resolution limitation of that tool, not a missing type; **no correction was needed**. This is a
further instance of `list_function_variables` reporting raw stack storage (`undefined4`, `float`,
`unknown`) rather than the decompiler's variable type.

### B3.5b Remaining COG locals completed (8 further renames)

The deferred set from B3.5 was completed in the same session. Types were verified as **already
correct** (`SithCogStackValue`) in every case; only names were missing.

| Function | Local | New name | Role evidence |
|---|---|---|---|
| `0x44A1E0` `sithCog_PopValueAsFloat` | `local_20` | `poppedValue` | argument to `sithCog_PopValue` |
| `0x44A1E0` | `local_10` | `resolvedValue` | argument to `sithCog_ResolveValue` |
| `0x44A260` `sithCog_PopAsNumber` | `local_14` | `poppedValue` | argument to `sithCog_PopValue` |
| `0x44A260` | `local_24` | `resolvedValue` | argument to `sithCog_ResolveValue` |
| `0x44A2E0` `sithCog_PopAsPayload` | `local_10` | `poppedValue` | reads `.type`/`.value` after pop |
| `0x44AA80` `sithCog_Op_PushInline12` | `local_10` | `pushedValue` | built from script words, passed to `PushValue` |
| `0x44AB80` `sithCog_Op_AddToSymbolRef` | `local_10` | `pushedValue` | passed to `PushValue` |
| `0x44AC90` `sithCog_Op_LogicalOp` | `local_10` | `pushedValue` | passed to `PushValue` |

A **consistent semantic convention** now holds across the VM: `poppedValue` is whatever
`sithCog_PopValue` wrote, `resolvedValue` is the output of `sithCog_ResolveValue`, and `pushedValue`
is the argument to `sithCog_PushValue`. These names were derived from each variable's actual data
flow, not from storage class.

**Regression sweep:** all 14 touched functions were re-read. Zero remaining generic `param_N` and
zero remaining unnamed `local_*`. Every one of the 16-byte stack locals renders as
`SithCogStackValue` in the decompiler.

### B3.6 Genuinely synthetic locals — correctly excluded, not exempted

`extraout_EAX`, `extraout_EAX_00`, `extraout_ST0`, `extraout_ST0_00` are Ghidra's synthetic
"extra output" registers, and register-resident `iVar1`/`uVar1`/`pvVar1`/`puVar1`/`pcVar1`/`pSVar1`/
`iVar2`/`fVar2`/`pSVar2`/`pSVar3` are decompiler temporaries. These were classified individually on
evidence, which is the standard the retracted §64 claim failed. The distinction now rests on
per-variable inspection, not on a storage-class heuristic.

## B4. Conflicts found and deliberately NOT "fixed"

### B4.1 `dwPart_aAnimKeywords` @ `0x52BC7C` — interior alias, left undefined

`symbols_static_dw.syms` declares both `dwDroidStats_aAnimNames 0x52BC78 const char*[24]` and
`dwPart_aAnimKeywords 0x52BC7C const char*[24]`. These **overlap by 23 of 24 entries**. Byte-level
inspection shows a single contiguous 24-entry table at `0x52BC78` terminating exactly where the
string `"death"` begins (`0x52BCD8`).

`0x52BC7C` is therefore an **interior address** of that array, not a second array. Defining it as
`char *[24]` would have created a 23-entry overlap and destroyed the base definition. **Action: not
applied.** The base `dwDroidStats_aAnimNames` was typed instead. Recorded as an unresolved
symbol-file conflict; resolving which consumer intended which view needs call-site evidence.

### B4.2 `dwGuiStatus_rankImages` @ `0x51FA28` — deferred

Declared `const char*const[6]`, but slot 0 = `0x53D6C4` (a `.data` address, not a string); slots
1–5 resolve to `YRscavenger.RLE`…`YRDataDisk.RLE`. Slot 0 may be filled at runtime or the base may
be offset by one. **Deferred** — evidence gap, revisit with the consumer.

### B4.3 `dwGob_critSec` — the symbol file is the *wrong* one here

`symbols_static_dw.syms` declares `byte[24]`; the database has `CRITICAL_SECTION`. The database is
**more correct** than the source. This directly demonstrates that the reported
"`CRITICAL_SECTION` → 24-byte array" defect originates in the symbol file, and that the current
database does not carry it.

## B5. Updated completion counts

| Category | Inspected | Corrected this session | Already correct | Deferred | Blocked |
|---|---|---|---|---|---|
| `_vtbl` declarations | 122 | **2** | 99 validated vtables + 21 needing no change | 0 | 0 |
| Static symbols | 41 | **8** (typed+named) + 2 count-corrected | 28 | 1 (`rankImages`) | 1 (`aAnimKeywords`, interior alias) |
| Function names | 1,319 | **3** | 1,309 | 4 (mis-aligned addresses, see B1.1) | 0 |
| COG locals | ~34 functions | **14 renamed** | 12 types already correct | 0 | 0 |
| Vtable extents (Part I claims) | — | — | — | — | — |

**Correction of Part I's framing:** Part I reported "83 not vtables" as a finding. The honest
statement is that **no vtable in this binary was found to be a non-vtable**; the apparent failures
were an artefact of reading the file at wrong offsets, compounded by symbol-file region markers.

## B6. Methodological lessons recorded

1. **Never assume `raw_offset = VA − ImageBase`.** Always map through the PE section table, and
   *validate the mapping against known content before drawing conclusions*. Here, one known string
   would have caught it immediately.
2. **A wrong mapping that still lands in-range is more dangerous than one that faults** — it produces
   plausible data and confident wrong conclusions.
3. **A zero result is a bug suspect.** "0 mismatches", "0 arrays", "0 vtables" each turned out to be
   a parser or mapping defect in this project. Validate any zero against a known-positive case.
4. **Treat inherited conclusions as a to-verify list.** Part I's A4/A2.3/A5.3/A5.4 all failed
   re-measurement; the retraction cost far less than acting on them would have.
