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