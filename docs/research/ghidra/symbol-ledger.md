# Ghidra Symbol Ledger — DroidWorks.exe

Living record of every mutation applied to the Ghidra analysis database, with
verification status. Companion to `droidworks/01-engine-lineage.md`.

**Target:** `DroidWorks.exe`, SHA-256 `b72a09c4…17e346`, PE32 x86:LE:32,
image base `0x00400000`.
**Ghidra project:** `/Users/schala/Documents/dw.gpr` (saved, `saved_files: 1`).

## 1. Session summary

| Category | Inspected | Already correct | Changed & verified | Deferred | Blocked |
|---|---|---|---|---|---|
| Function renames (`symbols_dw.syms`) | 1319 | 9 | **997** | 318 | 0 |
| Function renames (COG primitives, structural) | 3 | 0 | **3** | 0 | 0 |
| Function comments | 6 | 0 | **5** | 0 | 1 |
| Data symbols (names) | 207 | — | **0** | 207 | 0 |
| Static data symbols | 41 | — | **0** | 41 | 0 |
| Structures | 0 | — | **0** | all | 0 |
| Enums / typedefs | 0 | — | **0** | all | 0 |
| Parameter renames | 0 | — | **0** | all | 0 |
| Parameter retypes | 0 | — | **0** | all | 0 |
| Local renames | 0 | — | **0** | all | 0 |
| Local retypes | 0 | — | **0** | all | 0 |
| Global data types | 0 | — | **0** | all | 0 |
| Applied data definitions | 0 | — | **0** | all | 0 |

**This milestone was function-naming and anchor-identification heavy, and
deliberately light on type work.** No structures, enums, typedefs, parameters,
locals, or data definitions were created or applied. That is recorded explicitly
rather than omitted: type recovery requires layout evidence that had not yet been
gathered, and applying speculative types would violate the evidence policy.

Ghidra function statistics after this session: **3206 total, 1052 named, 2154
auto-generated**, 20 thunks.

## 2. Function renames — 1000 applied and verified

### Method

1. Enumerated all 3206 Ghidra function addresses/names via paginated
   `list_functions`.
2. Intersected with the 1319 function addresses in `symbols_dw.syms`.
3. Excluded addresses with no Ghidra function boundary (318 — Ghidra auto-analysis
   gaps, not symbol errors).
4. Excluded names already matching, and names already applied (9 + 8).
5. Excluded 5 addresses carrying **pre-existing non-`FUN_` names** (see §4).
6. Applied via `rename_symbols_batch` in 7 chunks of ≤150.

### Exact post-session state (re-read from Ghidra)

| Metric | Count |
|---|---|
| Total functions | 3206 |
| Named functions | **1052** |
| Auto-generated (`FUN_`) | 2154 |
| — names matching `symbols_dw.syms` | **997** |
| — COG primitives (structural naming) | 3 |
| — pre-existing CRT/FLIRT/import names | 41 |
| — Ghidra auto-propagated thunk names | 11 |

### Submission accounting

| Batch | Submitted |
|---|---|
| `dwAnim_*` pilot (verified before bulk run) | 8 |
| 7 bulk chunks (6×150 + 87) | 987 |
| COG primitives | 3 |
| **Total submitted by this agent** | **998** |

All 998 reported success with **0 failures**. Read-back confirms **997**
addresses carry a name matching `symbols_dw.syms` (the pilot's 8 are included
in that 997; one of the 987 was `dwCog_RegisterVerbs`, already correctly named).

### Side effect: Ghidra thunk name propagation (11 functions)

Renaming a function caused Ghidra to **automatically rename thunks pointing to
it**, producing 11 additional names that this agent did not submit:

`dwWidget_Dtor@0x409FB0`, `dwFlicSeg_Dtor@0x41EEB0`, `dwGuiScreen_Dtor@0x423EE0`,
`dwGuiButton_Dtor@0x43CF40`, `sithRender_Open@0x45C3C0`, plus six
`thunk_FUN_*` names.

This is recorded because it is a **database change not directly authored**, and
it partially masks the symbol file's more specific thunk names (see §4). It is
also a caution for future batches: thunk names are not under direct control.

### Verification procedure

A tool success response was **not** treated as verification. After application,
the full function list was re-enumerated from Ghidra and compared against
`symbols_dw.syms` address-by-address:

- 997 addresses now carry the expected symbol-file name
  (allowing for Ghidra's `_1`, `_2` duplicate disambiguation).
- 3 addresses retain Ghidra-generated names for documented reasons (§4).
- The 8-function `dwAnim_*` pilot batch was verified *before* the bulk run,
  establishing that `rename_symbols_batch` persists as expected.

Duplicate-name handling: `symbols_dw.syms` contains two duplicated function
names — `dwString_Free` (×3 at `0x436D80`, `0x442B70`, `0x442CD0`) and
`dwCursor_TableInit` (×2 at `0x443340`, `0x443350`). Ghidra disambiguated these
automatically; the ledger records them as **name-verified with suffix**, not as
failures.

### Sample of applied renames

| Address | New name |
|---|---|
| `0x00401000` | `dwAnim_Ctor` |
| `0x00401200` | `dwAnim_EnsureLoaded` |
| `0x00401410` | `dwFlicSeg_Ctor` |
| `0x00401850` | `dwWidget_DefaultInput` |
| `0x00409360` | `dwCog_RegisterVerbs` (pre-existing from syms) |
| `0x00414EA0` | `dwGob_IsGobPath` |
| `0x00414EC0` | `dwGob_Startup` |
| `0x00428540` | `dwPart_DrawThing` |
| `0x00442DF0` | `stdBitmapRle2_Ctor` |
| `0x00502740` | `stdGob_LoadEntry` |

## 3. COG primitives — 3 renamed and verified

Named from **structural correspondence** with OpenJKDF2, not from
`symbols_dw.syms` (these are engine-level, not DW-level):

| Address | Name | Basis | Confidence |
|---|---|---|---|
| `0x00454580` | `sithCog_RegisterFunction` | structural match + call-site role | CORROBORATED |
| `0x004642a0` | `sithCogParse_AddSymbol` | call-site role | INFERRED |
| `0x00464390` | `sithCogParse_SetSymbolValue` | call-site role | INFERRED |

All three read back successfully via `get_function_prototype`.

## 4. Pre-existing names preserved (not clobbered)

Five addresses had non-`FUN_` names before this session. Per policy, established
analysis is not overwritten without evidence it is incorrect.

| Address | Ghidra name | syms name | Disposition |
|---|---|---|---|
| `0x0041B250` | `WinMain` | `dwMain_Run` | **Preserved.** Same function; `WinMain` is Ghidra's PE-role name, `dwMain_Run` the original source name. Only caller is CRT startup `0x50864D`. Correspondence documented in lineage doc §5. |
| `0x00409FB0` | `thunk_FUN_00442440` → now `dwWidget_Dtor` | `j_dwWidgetDtor` | **Preserved.** Ghidra auto-propagated the thunk target's name. Jump thunk confirmed (`JMP 0x442440`). |
| `0x00423EE0` | `thunk_FUN_0042FB30` → now `dwGuiScreen_Dtor` | `dwGuiLongAgo_Dtor` | **Preserved.** Derived-class dtor thunking to base. Symbol name is *more specific*. |
| `0x00436D80` | `thunk_FUN_00442CD0` | `dwString_Free` | **Preserved.** Thunk of a duplicate-named function. |
| `0x00442B70` | `thunk_FUN_00442CD0` | `dwString_Free` | **Preserved.** Same. |

**Also preserved:** 41 Ghidra FLIRT/CRT recognitions (`__ftol`, `__allmul`,
`_strncpy`, `__NLG_Notify1`, `__abnormal_termination`, DLL import thunks, etc.).
These are correct runtime-library identifications and were untouched.

## 5. Function comments — 5 applied, 1 blocked

| Address | Function | Status |
|---|---|---|
| `0x00401000` | `dwAnim_Ctor` | Applied, read back (658 chars) |
| `0x00454580` | `sithCog_RegisterFunction` | Applied, read back (559 chars) |
| `0x00414EA0` | `dwGob_IsGobPath` | Applied, read back (318 chars) |
| `0x00409FB0` | thunk / `j_dwWidgetDtor` | Applied, read back (510 chars) |
| `0x00423EE0` | thunk / `dwGuiLongAgo_Dtor` | Applied, read back |
| `0x00402CB0` | `dwSegment_DefaultReturnTrue` | **BLOCKED** — no Ghidra function exists at this address |

The `0x00402CB0` failure is informative rather than merely a tool error: it
confirms the address is one of the 318 Ghidra auto-analysis gaps. The evidence
for that symbol (`mov al,1; ret`) was recorded here and in the lineage doc
instead. **A comment cannot be attached to a non-existent function**, so this is
classified blocked-by-database-state, not blocked-by-tool.

## 6. Backlog — not yet applied

### 6.1 Data symbols (207) — deferred

`symbols_dw.syms` declares 207 data symbols in `0x0051E000`–`0x006B6258`
(e.g. `dwAnim_vtbl @0x51E000 void*[20]`, `dwWidgetGroup_vtbl @0x51E0C0
void*[18]`, plus 34 × `void*[20]`-style arrays). **None applied.**

Reason for deferral: data symbols require `set_data_type` and label renaming at
specific addresses, and several are vtables whose element types would need
verification. The `dwAnim_vtbl` entry *was* independently validated (all 20
slots resolve to known functions), so the mechanism is proven; it simply has not
been run in bulk.

### 6.2 Static data symbols (41) — deferred

`symbols_static_dw.syms` (`0x0051E22C`–`0x00541DDC`), e.g.
`dwWcArrows_aCmdIds const int[6]`, `dwEnding_aRankNames const char*[3]`.
**None applied.** Same reasoning as above.

### 6.3 Structures, enums, typedefs — deferred

No structure has been created or applied. Candidates identified but **not**
verified to layout level:

- `dwAnim` (size `0x40`, fields at `0x1c`/`0x24`/`0x2c`/`0x30`) — offsets are
  binary-verified, but the full struct including inherited `dwWidget` base is not.
- `dwAnimBase`, `dwWidget`, `dwWidgetGroup` — vtable slot counts are known
  (20, 18) but field layouts are not.
- `SithCogSymbolTable` / `SithCogSymbol` / `SithCogSymbolValue` — role known,
  layout unknown.
- `dwString` — used at `dwAnim+0x30`, init/free functions known
  (`FUN_00442ac0`, `FUN_00442b50`), layout unknown.

Creating these now would risk encoding unverified sizes/packing. Deferred until
field accesses are traced.

### 6.4 Parameters and locals — deferred (0 of 0)

**No parameter or local variable work was performed this session.** This is a
deliberate, recorded omission, not an oversight.

Capability assessment performed: the MCP surface *does* expose
`set_function_prototype`, `rename_local_variable`, `set_local_variable_type`,
and `list_function_variables`, so parameter and local mutation appear
**supported**. However, per protocol these capabilities must be tested
separately before use, and the parameter-name-preservation gate must be
established (signature updates may reset parameter names).

The risk is concrete and already observable: `dwAnim_Ctor` currently reports
**6 parameters** with names `param_1`…`param_5` plus `this`, while the verified
signature is `(dwRect* pRect, const char* pFilename, int msgCode, uint8 bLoop,
float fps)`. Ghidra's inferred parameter count/types are **not** authoritative —
`get_function_prototype` reported `undefined4*` returns and `undefined1` params
that do not match the verified `float fps` / `uint8 bLoop`. Applying a signature
before testing name preservation could destroy information.

**Next step for this category:** test `set_function_prototype` on one function,
read back *every* parameter name and type, and confirm whether names survive.
Only then proceed. Tracked in `04-research-roadmap.md`.

### 6.5 Global `DAT_00693210` — deliberately unnamed

The COG symbol-table global has 43 xrefs and is passed to every registration
call. It is **PROBABLE** that this is `sithCog_g_pSymbolTable`, but its identity
and layout are unverified. It was **left unnamed** rather than asserted.

## 7. Immutable-reference compliance

- OpenJKDF2 at `08ebbaa0e5b0c25f57972802c9965fd0e89f379c` was **only read**.
  `git status --porcelain` was empty before and after.
- No file inside the OpenJKDF2 checkout was created, modified, or deleted.
- The `DroidWorks.exe` target was **not patched**: no `patch_bytes`,
  `patch_instructions`, or `assemble_instructions` calls were made.
- No analysis options were changed and no reanalysis was triggered.
- Only `sith-rs/docs/` was written.

## 8. Verification caveats

- "Verified" in this ledger means **read back from the Ghidra database** after
  the mutation, not merely reported as successful by the tool.
- Name verification does **not** imply behavioral verification of each symbol.
  Address/name correspondence is established by five independent channels
  (lineage doc §2), but individual function *bodies* were only inspected for a
  small sample (`dwAnim_Ctor`, `dwGob_IsGobPath`, `dwSegment_DefaultReturnTrue`,
  `dwCog_RegisterVerbs`, `sithCog_RegisterFunction`, two thunks).
- The 2160 remaining `FUN_` names include a large share of CRT/library code.
  A rising rename count is **not** a proxy for research progress; enrichment
  priority is engine functions, not library code.

---

# Milestone 2 update (2026-12-12)

Full detail: [`droidworks/05-milestone2-symbols-and-mutation.md`](droidworks/05-milestone2-symbols-and-mutation.md).

## Status changes since Milestone 1

| Area | M1 | M2 |
|---|---|---|
| Ghidra functions | 3640 | **3649** |
| Named functions | — | **1358** |
| syms function coverage | 1302 / 1319 | **1311 / 1319 (99.39%)** |
| Data symbols renamed | 0 | **207 / 207** |
| Data symbols typed | 0 | **190 / 190** (17 deferred — need structs) |
| Strings inside `.text` | ≥2 (false) | **0** |

## §8 discrepancies — resolutions

- **`0x00408FD0` / `0x00408FE0`** — were genuine wrong-target batch renames (duplicate-name
  collision). **RESTORED** to `dwCog_FreezePlayerVerb` / `dwCog_UnfreezePlayerVerb` via
  address-based `rename_function`. Root cause recorded: `rename_symbols_batch` resolves duplicate
  function names to the wrong entry.
- **`0x00409FB0` (`dwWidget_Dtor` vs `j_dwWidgetDtor`)** — **intentionally preserved**; the concrete
  destructor name is more specific than the thunk-style label.
- **`0x0041B250` (`WinMain` vs `dwMain_Run`)** — **intentionally preserved**; PE entry contract.
- **`0x00423EE0` (`dwGuiScreen_Dtor` vs `dwGuiLongAgo_Dtor`)** — **reconciled to the syms value**;
  the longago variant is the more specific true name.
- **`0x00415130` / `0x00415350`** — diagnosed as **false string definitions over real code**
  (`push esi; push imm32` spelled `Vh@bk`), which had blocked function creation. Corrected via
  `create_function(clear_existing:true)` plus `disassemble_bytes`; 9 `dwGob_*` functions recovered
  and verified. This closes the "possible analysis defect" hypothesis for these addresses.
- **Data symbols "no match"** — closed: all 207 non-function symbols were renamed and verified.

## New ledger entries discovered by analysis (not from `symbols_dw.syms`)

| Address | Role | Confidence |
|---|---|---|
| `DAT_0053DA00` | pointer to saved GOB dispatch snapshot | CORROBORATED |
| `DAT_0053DB10` | 256 × 12-byte GOB handle records | CORROBORATED |
| `DAT_0053E710` | 12 owned `char*` archive-name cache | VERIFIED |
| `DAT_0053E740` | saved GOB dispatch table (28 × 4 B) | CORROBORATED |

## Open items carried forward

1. 17 `struct_or_other` data symbols — blocked until engine structs are authored.
2. `dw_aPartSlotColors` @ `0x53D6B8` — absent from the Ghidra data listing despite 4 xrefs.
3. 8 syms functions with no Ghidra boundary — need per-site evidence, not forced creation.
4. Engine structs (`dwRect`, `dwString`, `dwWidget`, …) do not exist in the Data Type Manager.
5. COG interpreter / opcode discovery — not started.
6. Ghidra project save is not exposed by the MCP server; persistence is assumed from Ghidra's own
   autosave and was **not** independently confirmed.

## Milestone 2 continuation (2026-12-12, second pass)

Detail: `droidworks/05-milestone2-symbols-and-mutation.md` §9–§12.

| Area | Before | After |
|---|---|---|
| Deferred `struct_or_other` data symbols | 17 | **0** (all typed) |
| Program-local structs created | 0 | **8** (`dwString`, `dwPoint`, `dwGobHandle`, `HostServices`, `SithCogSymbol`, `SithCogSymbolValue`, `SithCogSymbolTable`) |
| Typedefs created | 0 | **8** (`flex_t`, 6 hook types, `cogSymbolFunc_t`) |
| Signatures applied | 1 (`dwAnim_Ctor`) | **4** (+`sithCog_RegisterFunction`, `sithCogParse_AddSymbol`, `sithCogParse_SetSymbolValue`) |
| GOB globals named+typed | 0 | **4** |
| COG functions named | 3 | **7** |

### Structural findings verified by decompiler reproduction

- `dwString` = `{int length; uint capacity; char *buffer;}` (12 B).
- `dwPoint` = `{short x; short y;}` (4 B).
- `flex_t` = `float` — proved by decoding `dwCamera_aYawOffsets` to
  `{0,10,20,40,60,90,110,140,180}` (9 yaw angles, matching `flex_t[9]`).
- `SithCogSymbol` = 28 B (0x1C), `SithCogSymbolValue` = 16 B; confirmed because the decompiler now
  regenerates the original `count`/`capacity`/`*0x1C` arithmetic using the named fields.

### Naming-convention confirmation

`dwGob_critSec` sits at `0x6B6240`, exactly the immediate pushed by the `dwGob_Open` thunk recovered
in the previous pass. This cross-validates the `dw<Class>_<field>` convention used for the four new
`dwGob_*` globals.

### Corrections to earlier records

- The claim that engine structs "cannot be created" was **wrong**; `create_structure` exists but is
  unreachable via `api({query:...})` semantic search. Found via a `replace_structure` error message.
- `SithCogSymbolValue` was initially created as 8 bytes and corrected to 16 bytes.

### Still open

1. COG **opcode dispatch loop not located**; native-verb invocation does not route through
   `sithCogParse_FindSymbol` (only 2 callers), and the `sithCog.c` region has no large dispatcher.
2. Symbol type codes known only for `0` (verb) and `3` (import); rest UNKNOWN.
3. `dwGobHandle` fields 1–2 unproven; `HostServices` total size unproven.
4. 6 hook typedefs aliased to `pointer` — pointed-to signatures unrecovered.
5. `dw_aPartSlotColors` @ `0x53D6B8` still absent from the data listing.
6. 8 syms functions still without Ghidra boundaries.

---

## Milestone 2 integrity-audit session — **NO MUTATIONS**

This session performed a **read-only** database integrity audit. Nothing was renamed, retyped,
created, deleted or cleared. Full findings: `droidworks/06-milestone2-integrity-audit.md`.

### Measurements taken (all read-only)

| Inventory | Measured | Reconciles with |
|---|---|---|
| Defined-data entries | 13,226 (3,944 named) | — |
| `symbols_dw.syms` data symbols present in DB | **207 / 207** | 0 name and 0 extent mismatches |
| `symbols_dw.syms` function symbols | 1,319 | 1,309 exact + 2 deliberate = **1,311** ✓ |
| Total functions in DB | 3,672 (1,403 named) | — |
| Declared `_vtbl` arrays | 122 (1,990 slots) | **39 real, 83 not vtables** |
| Computable-extent arrays | 127 | **0 overlapping** |
| Strings in `.text` | **0** | false-string repair holding |
| `CRITICAL_SECTION` instances | 5 | all intact |
| Program-local types | 18 in `/cog` + `/dw` | all 13 target types present |

### Corrections to previously recorded claims

1. **§64 / §69 local-variable exemption — RETRACTED.** Register/`HASH` storage is not evidence of a
   meaningless temporary. `0x44AEF0` has real stack slots `local_8`/`local_4` (typed only
   `undefined4`); `0x44A970` and `0x44A180` each have `local_10 (Stack[-0x10]:16)`, already typed
   `SithCogStackValue` but never renamed. ~20 locals reclassified **exempt → deferred**.
2. **"318 syms addresses lack Ghidra functions" — superseded.** Directly measured: **4** function
   addresses have no Ghidra function, and all four contain genuine x86 code (mis-aligned symbol
   addresses or code absorbed into a neighbour). The 318 figure's counting method is unrecorded.
3. **Vtable extents from `symbols_dw.syms` are untrustworthy.** Only 39/122 validate. New standing
   rule: validate every symbol-file extent against raw binary bytes before applying it.

### "Still open" list above — status after this audit

| Item | Status |
|---|---|
| 1. COG opcode dispatch loop not located | **CLOSED** — interpreter at `0x449FC0`–`0x44AD40` |
| 2. Symbol type codes known only for 0 and 3 | **PARTLY CLOSED** — tags 0–5 established; **type `4` still has no consumer** |
| 3. `dwGobHandle` fields 1–2, `HostServices` size | **OPEN** — not audited at field level |
| 4. 6 hook typedefs aliased to `pointer` | **OPEN** |
| 5. `dw_aPartSlotColors` @ `0x53D6B8` absent | **OPEN** — not re-checked this session |
| 6. 8 syms functions without Ghidra boundaries | **REVISED** — 4 measured, all with code present |

---

## Recovery session (resumed `fd114b8`) — authorised corrective mutations

Full detail: `droidworks/06-milestone2-integrity-audit.md` **Part II (B1–B6)**.

**A method bug in the preceding audit invalidated its raw-byte findings and was retracted.** The
audit read the binary at `raw = VA - ImageBase` instead of mapping through the PE section table. For
`.text`/`.rdata` the delta is a near-constant `0xC00`, so wrong offsets still returned in-range,
plausible bytes. Verified against a known string (`"Cog %s: execution started."` @ `0x52A290` → raw
`0x128690`, exact match; naive offset gave unrelated pointer data).

### Retracted claims
- "83 of 122 `_vtbl` are not vtables" → **99/122 are genuine vtables** (88 all-code).
- "`0x5201B8` is a DirectSound GUID tail" → it is a **real vtable**, `{0x449780,0x449800,0x449B00}`,
  3/3 code pointers; DB `pointer[3]` is **correct**.
- "4 function addresses are NOP padding" → all contain **genuine code**.
- "207/207, 0 extent mismatches" → re-measured: **40 extent mismatches**.

### Root cause established (replaces the "typo" theory)
A `symbols_dw.syms` array extent is **distance to the next named symbol** — a region marker, not a
slot count. **119/122** `_vtbl` extents end exactly at the next symbol. `void*[7750]` @ `0x5201B8`
+ 31000 = `0x527AD0` = `dwCore_aFileExtNames`, the next symbol. Independent confirmation:
`dwPart_aAnimKeywords` slot 23 = ASCII `"dead"` and `dwPart_aSoundKeywords` slot 93 = ASCII `"rese"`,
i.e. the overshoot lands inside adjacent string data.

### Mutations applied and verified by readback
| # | Change | Detail |
|---|---|---|
| 1 | `0x51E930` `dwGuiLoadSave_vtbl` | `pointer[21]` → `pointer[20]`; released float `90.0` |
| 2 | `0x51F7F0` `dwGuiScrollBar_vtbl` | `pointer[20]` → `pointer[18]`; released floats `0.1`, `10.0` |
| 3–10 | 8 static-syms arrays | typed `char *[N]` + renamed; every slot resolved to an ASCII string |
| 11 | `0x414E50` | → `dwCore_WorkspaceNameCleanup` (`JMP dwString_Free` on `dwCore_workspaceName`) |
| 12 | `0x443350` | → `dwCursor_TableInit` |
| 13 | `0x443910` | → `dwDisplay_StaticInit` |
| 14–19 | 6 COG locals | renamed `valuePayload0/1`, `resolvedValue`, `pushedValue` ×2, `poppedValue` |

Function name coverage **1,311 → 1,314 / 1,319**.

### Deliberately not applied
- `dwPart_aAnimKeywords` @ `0x52BC7C`: **interior alias** of `dwDroidStats_aAnimNames` (overlaps 23/24
  entries). Defining it would destroy the base definition.
- `dwGuiStatus_rankImages` @ `0x51FA28`: slot 0 is a `.data` pointer, not a string — deferred.
- Vtables whose tail is a single `0x0`: a trailing NULL is a legitimate unimplemented-virtual slot.
- `set_local_variable_type` → `SithCogStackValue` failed ("Data type not found"); the decompiler shows
  the type is **already correct**, so no change was needed.

### Note
`dwGob_critSec` @ `0x6B6240`: symbol file says `byte[24]`, DB says `CRITICAL_SECTION`. **The DB is
more correct than the source.**

---

## Milestone 3 — resource system and GOB archives

Full detail: `droidworks/07-milestone3-resource-system.md`.

### GOB format — VERIFIED against 5,616 directory entries in all four original archives
12-byte header (`"GOB "`, version **20** only, `entryTableOffs`=12), `numFiles` @ `0x0C`, then
`numFiles` × **136-byte** records `{u32 fileOffset; i32 fileSize; char fname[128]}` at `0x10`.
Data region begins immediately after the last record; offsets are contiguous, non-overlapping, and
the final entry ends exactly at EOF. No compression/encryption/alignment padding observed.

**Correction:** the name is NOT at offset 0 — offset/size precede it. An earlier parse assuming the
reverse produced a plausible but wrong layout with an unexplained 8-byte tail discrepancy.

### Resolution model — VERIFIED (no cross-archive search exists)
`dwGob_Open` (critsec) → `strstr(path,".GOB")` case-sensitive → split at **last** `\` (verified
`STD`+backward scan) → `dwGob_LoadArchive(dir)` matches an **exact directory string** across
**12 lazy slots** (64 handles each) → `stdGob_FileOpen` **lowercases** the basename and looks it up
in a **1024-bucket** hash whose keys are **basenames with the directory prefix stripped**.
**First entry wins** on duplicate keys (guarded insert). Handles: 256 × 12 B, linear scan.

### Mutations applied (all read back; project saved)
- Types `/dw`: `stdGobHeader`(12), `stdGobDiskEntry`(136), `GobFileHandle`(16), **`Gob`(172)**,
  enum `dwGobHandleKind`.
- 8 function renames: `stdGob_Startup/Load/FileClose/FileSeek/FileTell/FileEOF/FileRead/FileGets`.
- 4 prototypes incl. `stdGob_LoadEntry(Gob*,char*,int,int)`; propagation confirmed in
  `dwGob_LoadArchive`.
- `dwGobHandle.field_04→bTextMode`, `field_08→pHandle` (from data-flow evidence).

### Corrected premises
`0x527BA8` is an **InstallShield file-type table**, not a runtime archive list. `0x53E710` is
`dwGob_apArchives` (12 ptrs), not owned-name storage. `0x53DA70` conflicts with the 260-byte
scratch buffer at `0x53DA08` — deferred.

### Zero cross-archive duplicates
All 5,616 basenames are globally unique, so archive precedence is both absent by design and
unobservable from shipped data. Two intra-`dwCD.gob` duplicates exist and are resolved first-wins.

---

## Milestone 4 — lifecycle and HostServices

Full detail: `droidworks/08-milestone4-lifecycle-and-hostservices.md`.

### Milestone 3 reconciliation (two claims proved FALSE)
- S3.1 "every file operation takes the critical section" -> **only `dwGob_Open` and `dwGob_Close`**.
- S3.7 "all 5,616 basenames globally unique" -> **5,606 distinct, 10 collisions** (3 intra-`dwCD`,
  7 `dwCD`^`dwHD`). The original test compared full names and missed duplicates under different
  directories. Colliding pairs often differ in size, so directory-keyed lookup is load-bearing.
- S6 coverage gap was real: 19 functions still had generic `param_N`; now discharged.

### Lifecycle (VERIFIED)
`entry` -> `WinMain` -> `dwMain_RunApp` -> `StartOpeningCutscenes` (14 cascading gated steps,
including `inits_Startup`) -> `do { Window_sub_507090 } while (!dwMain_bQuitRequested)` ->
`dwMain_ShutdownSubsystems` (reverse order).
**No cleanup on initialisation failure** -- a verified original defect.

### Three-layer host-service hook chain (VERIFIED)
1. `dwGob_savedDispatch` @ `0x53E740` + `dwGob_ppSavedDispatch` @ `0x53DA00` (layer snapshot)
2. `stdGob_hostServices` @ `0x647948`, `stdGob_pHS` @ `0x6479B8`, `stdGob_bInit` @ `0x6479BC`
3. `dwGob_savedFileOpen` @ `0x53D8EC` / `dwGob_savedFileClose` @ `0x53D90C`, with
   `FUN_004122D0` installed over slot `0x30` as a path-rewriting wrapper.
**Hooks are never restored** -- verified non-restoration, not a hypothesis.

### HostServices migration: NOT performed
The shared 44-byte type is too small, but the full extent is unknown (slots `0x00`-`0x1F`,
`0x2C`-`0x2F`, `0x50`, `0x58`, `0x5C`-`0x6F` unattributed). Resizing to the 112-byte copy length was
explicitly prohibited and would require inventing fields. Interim representation retained.

### Mutations applied (all read back; project saved)
- 5 function renames: `stdGob_Free`, `stdGob_Shutdown`, `stdGob_FreeEntry`, `dwCore_ShutdownPaths`,
  `dwMain_RunApp`.
- 21 parameter enrichments (14 `dwGob_*`, 7 `stdGob_*`); zero generic params remain in the subsystem.
- 2 meaningful locals in `stdGob_FileOpen`; 1 type **blocked** by a tool limitation.
- 9 global renames (3 path strings corroborated by both log format strings and the teardown frees).

### Lineage
`stdGob_Shutdown` (`stdGob_bInit = 0`) and `stdGob_Free` match OpenJKDF2 exactly. Divergences: the
three-layer hook arrangement, `dwGob_critSec`, the 12-slot directory-keyed registry, and
all-or-nothing init with no failure cleanup.

## Milestone 5 (in progress) — no mutations applied yet

Investigative increment; no Ghidra writes performed, so nothing to verify or roll back.
Findings recorded in `droidworks/09-milestone5-segment-architecture.md`.

Names confirmed **already correct** against behaviour (zero-change, audit verified):
`dwSegment_Ctor`, `dwSegment_Suspend`, `dwSegment_Resume`, `dwSegment_ResetClock`,
`dwSegment_GetElapsed`, `dwSegment_Push`, `dwSegment_Pop`, `dwSegment_vtbl`, `dwApp_vtbl`.

Name **contradicted by behaviour** (not renamed — replacement name not yet established):
`dwSegment_SignalQuit` @ `0x433F00` — sets `dwSegment_bQuit` (`0x53E8AC`) and returns void, yet is
used as an initialisation gate.

Planned for the next pass (each to be read back after applying): globals `0x53E858` cue-list head,
`0x53E860` segment-stack base, `0x53E88C` stack depth, `0x53E8AC` quit flag, `0x65BD30` dialog array,
`0x65BE10` dialog count; types for the 20-byte segment object and 24-byte cue record; virtual
signatures for slots 2 and 3.

**Correction to a Milestone 4 count:** M4 reported "21 functions enriched" for the resource
subsystem. That counted *functions*. The individual-parameter count is **39**, and only **16** of the
21 functions were measured to have generic `param_N` beforehand — the remaining 5 were already named
and were restated with added types.

### Milestone 5 increment 2 — applied and verified

| Kind | Change | Status |
|---|---|---|
| Types created | `dwSegment` (20 B), `dwSegmentCue` (24 B), category `/dw` | created; `dwSegmentCue` **not yet applied** |
| Prototype | `dwSegment_SignalQuit` -> `bool(void)` (was void; verified `MOV AL,1`) | applied + read back |
| Function rename | `0x507090` -> `dwMain_PumpMessages` | applied + read back |
| Global renames | `0x53E858 dwSegment_pCueList`, `0x53E860 dwSegment_aStack`, `0x53E88C dwSegment_stackDepth`, `0x65BD30 dwMain_apDialogs`, `0x65BE10 dwMain_nDialogs` | applied + read back |
| **Blocked** | `dwSegment *` on `0x53E888`/`0x53E894` — `set_data_type` rejects all pointer spellings but **accepts the bare struct name**, which would apply a 20-byte definition to a 4-byte field | blocked; both remain `pointer` |
| Near-miss | the bare-name fallback briefly applied a 20-byte definition over `0x53E888`-`0x53E89B`; restored; **no semantic loss**, full range verified | recovered |

### Milestone 5 increment 3 — applied and verified

| Kind | Change | Status |
|---|---|---|
| **Mechanism found** | `set_function_prototype` **accepts** pointer types where `set_data_type` rejected `dwSegment *`. Increment 2's "blocked" conclusion was too broad | verified |
| Signatures applied | `dwSegment_Ctor`, `ResetClock`, `Suspend`, `Resume`, `GetElapsed`, `Push` (all `dwSegment *pSegment`), `Play` (`char *pszFilePath`) | applied + decompiler-verified (named field access) |
| Globals typed | `0x53E890`, `0x53E898` -> `float` (evidence: `FLD`/`FCOMP`/`FSUB`) | applied + read back |
| Locals named | `0x507090 local_1c`->`msg`; `0x433FD0 local_41c`->`confBuffer`, `local_434`->`cueTime`, `local_430`->`cueCommand` | applied + read back |
| Locals retyped | `cueTime` `int`->`float`; `cueCommand` `int`->`char` | applied + read back |
| Incident | `0x53E888`-`0x53E89B` fully verified; two addresses had **no** pre-incident baseline due to a regex blind spot, resolved from instruction evidence | **closed, no residual damage** |
| Still blocked | `dwSegment *` on globals `0x53E888`/`0x53E894` via `set_data_type`; correct `pointer` retained | blocked |
