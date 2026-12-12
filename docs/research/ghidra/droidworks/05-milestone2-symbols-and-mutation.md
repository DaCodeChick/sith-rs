# Milestone 2 — Symbol Recovery, Data Symbols, and Mutation Validation

**Status:** Phase 1 (data symbols), Phase 2 (function names) and P2 (mutation validation) **complete and verified**.
**Verified:** 2026-12-12 against `DroidWorks.exe` (SHA-256 `b72a09c4…7e346`), Ghidra program `dw/DroidWorks.exe`.

This document records results not already covered by the Milestone 1 documents. Symbol bookkeeping
lives in [`../symbol-ledger.md`](../symbol-ledger.md).

---

## 1. Phase 2 — function-name recovery: COMPLETE

### 1.1 Coverage

| Metric | Value |
|---|---|
| Ghidra functions (enumerated) | **3649** |
| Named (non-`FUN_`) | **1358** |
| `symbols_dw.syms` functions | 1319 |
| Covered by a Ghidra function | **1311 (99.39%)** |
| Exact / prefix-extended name match | **1309** |
| Intentionally preserved (see §1.3) | 2 |

Starting point for this milestone was **1001/1319 (75.9%)**; 299 previously-unlocked functions were
renamed in two batches (150 + 149), all confirmed applied.

### 1.2 Method and a tool finding worth recording

`rename_symbols_batch` (identifier + `target_type:"function"`) and `rename_function` (`function:` +
`new_name:`) both work, but **batch resolves duplicate function names to the wrong entry**. Two
symbols (`dwCog_FreezePlayerVerb`, `dwCog_UnfreezePlayerVerb`) were applied to a duplicate name and
landed on the wrong function.

> **Finding:** `rename_function` and `rename_global_variable` accept a raw **address** for their
> target identifier. Address-based targeting is unambiguous and is the correct method when duplicate
> names exist. Batch renaming should be avoided for anything not known to be unique.

Renaming a function does **not** clear its body; the MSVC multiple-inheritance thunk convention
(`sub ecx,1Ch; jmp target`, verified at `0x403780`/`0x403790`/`0x4037A0`/`0x4037B0`) is preserved.

### 1.3 Intentionally preserved names (not regressions)

| Address | Current | `symbols_dw.syms` | Reason |
|---|---|---|---|
| `0x00409FB0` | `dwWidget_Dtor` | `j_dwWidgetDtor` | Established in M1; this is the concrete destructor. The `j_` prefix is a Ghidra-style thunk label, less specific. |
| `0x0041B250` | `WinMain` | `dwMain_Run` | Same function; `WinMain` is the PE entry contract. Documented cross-reference kept. |

`0x00423EE0` was **reconciled the other way**: `dwGuiScreen_Dtor` → `dwGuiLongAgo_Dtor`, because the
longago variant is the more specific true name.

### 1.4 Remaining gaps

8 `symbols_dw.syms` functions still have no Ghidra boundary (all appear to be small, heavily inlined
helpers):

```
0x004082D0 dwGuiZoomBox_Update        0x00414E50 dwCore_WorkspaceNameCleanup
0x00408420 dwGuiZoomBox_Draw          0x00422E30 dwGuiInGame_HelpTextLayout
0x00443340 dwCursor_TableInit         0x00443350 dwCursor_TableInit
0x00443910 dwDisplay_StaticInit       0x00443960 dwDisplay_FreeDirtyList
```

These were **not** forced into existence. Per the working agreement, indiscriminate function
creation is avoided; they need per-site evidence (disassembly reachability) before being added.

---

## 2. A real analysis defect: false strings over code

### 2.1 Symptom

Ghidra listed a 5-character string `"Vh@bk"` at two addresses inside `.text`:

```
@ 00415130 (5 chars): "Vh@bk"
@ 00415350 (5 chars): "Vh@bk"
```

Both are named functions in `symbols_dw.syms` (`dwGob_Open`, `dwGob_Close`), yet neither had a
function boundary — exactly the "no function boundary / no name match" pattern flagged as *possible
analysis defect* in §8 of the symbol ledger.

### 2.2 Diagnosis

Hexdump of `0x00415130`:

```
415130  56 68 40 62 6b 00 ff 15  8c 84 6b 00 8b 74 24 08
415140  56 e8 5a fd ff ff 83 c4  04 84 c0 74 1f 8b 44 24
```

`56` = `push esi`, `68 40626b00` = `push 0x6B6240`. Those bytes spell `Vh@bk`, so the string
auto-detector claimed the region and **prevented the code from ever being disassembled**.

### 2.3 Correction

`create_function` accepts `clear_existing`, which clears the *listing* (not the file bytes) and then
runs flow analysis:

```
create_function(address:"0x415130", name:"dwGob_Open", clear_existing:true)
  -> Cleared existing code/data units: 00415130 - 00415135
```

**Limitation found:** flow analysis only consumes the cleared unit, producing a 2-instruction
function. The fix is to *also* disassemble the following bytes:

```
disassemble_bytes(address:"0x415136", length:90, clear_existing:false)
```

Ghidra's auto-analysis then propagated and created the neighbouring functions on its own.
`create_function` refuses to *extend* an existing function ("Function already exists"), so
**order matters**: disassemble the range first, then create the function.

### 2.4 Independent corroboration

The disassembled body of `dwGob_Open` contains:

```
00415141: CALL 0x00414ea0        ; dwGob_IsGobPath  (verified earlier)
```

A GOB-open routine calling the verified GOB-path predicate. Together with `symbols_dw.syms` and the
`dwGob_Startup` dispatch table (§3.2), this identifies the function from three independent
directions — **VERIFIED**.

### 2.5 Result

| Metric | Before | After |
|---|---|---|
| `"Vh@bk"` false strings | 2 | **0** |
| Strings inside `.text` | ≥2 | **0** |
| GOB functions recovered | 0 | **9** (`Open`, `Close`, `OpenFromGob`, `OpenOsFile`, `Eof`, `Tell`, `Seek`, `Read`, `Printf`) |
| syms coverage | 1302 | **1311** |

All 9 names read back **VERIFIED** from the database.

---

## 3. GOB subsystem — new findings

### 3.1 `dwGob_Startup` is a dispatch-table installer

```c
undefined4 dwGob_Startup(undefined4 *param_1)
{
  FUN_005026b0(param_1);
  /* zero 0x300 dwords at DAT_0053db10 */
  /* zero 0x0c dwords at DAT_0053e710 */
  /* copy 0x1c dwords param_1 -> DAT_0053e740 */
  DAT_0053da00 = &DAT_0053e740;
  param_1[0xc] = 0x415130;   /* dwGob_Open      (mis-read as the "Vh@bk" string) */
  param_1[0xe] = &LAB_00415490;  /* dwGob_Read  */
  param_1[0xf] = dwGob_Gets;
  param_1[0x10] = dwGob_Write;
  param_1[0x11] = &LAB_004153c0;  /* dwGob_Eof   */
  param_1[0x12] = &LAB_00415400;  /* dwGob_Tell  */
  param_1[0x13] = &LAB_00415430;  /* dwGob_Seek  */
  param_1[0x15] = &LAB_004155a0;  /* dwGob_Printf*/
  param_1[0x16] = FUN_0050dc80;
  return 1;
}
```

`param_1` is a **GOB interface / vtable**. `dwGob_Startup` snapshots the previous handler table into
`DAT_0053E740`, publishes a pointer to that snapshot at `DAT_0053DA00`, then installs the real
handlers. This is the classic **hook-chain / handler-replacement** pattern already seen with the
`dwSith_pfnPrev*` globals.

> Note how the false-string defect poisoned this reading: the decompiler printed
> `param_1[0xc] = "Vh@bk"` because it followed the stored pointer to the bogus string definition.
> Correcting the listing fixed the decompilation too.

### 3.2 GOB global state (not in `symbols_dw.syms`; discovered by analysis)

| Address | Evidence | Inferred role | Confidence |
|---|---|---|---|
| `DAT_0053DA00` | `= &DAT_0053E740` in `dwGob_Startup` | pointer to saved dispatch snapshot | **CORROBORATED** |
| `DAT_0053DB10` | `AllocHandle` scans it in **12-byte** strides looking for a free slot; `Startup` zeroes `0x300` dwords = 3072 B = 256 × 12 B | array of 256 × 12-byte GOB handle records | **CORROBORATED** |
| `DAT_0053E710` | `LoadArchive` interns strings here (bound `0x53E740`); `Shutdown` frees each with `FUN_00502A40`; `Startup` zeroes 12 dwords | array of **12 owned `char*`** archive names | **VERIFIED** |
| `DAT_0053E740` | receives a 28-dword copy of the incoming handler table | saved GOB dispatch table (28 × 4 B) | **CORROBORATED** |
| `dwGob_critSec` | entered/left in `Startup`/`Shutdown` | GOB critical section (already named) | **VERIFIED** |

These are **analysis-derived, not symbol-file-derived**, and are recorded as such. They have not yet
been named or typed in Ghidra — see §6.

### 3.3 `dwGob_LoadArchive` — string interning

`dwGob_LoadArchive(const char*)` walks `DAT_0053E710` doing a byte-pair (case-insensitive-ish)
compare; on a miss it allocates via `FUN_005026F0(name, 0x40, 0)` and stores the pointer. Confirms a
bounded cache of 12 archive paths.

---

## 4. P2 — parameter/signature mutation: VALIDATED

### 4.1 Purpose

Determine whether `set_function_prototype` can safely carry a full corrected signature
(names **and** types) without destroying parameter names, local variables or storage. This gates any
bulk retype work.

### 4.2 Subject

`dwAnim_Ctor` @ `0x401000`. Target signature established from its own body in M1
(`_stricmp`/`strlen` on arg 2, `fopen`, `dwRect` field reads on arg 1, float compare).

### 4.3 Baseline (captured before mutation)

```
prototype : undefined4 * dwAnim_Ctor(void * this, undefined4 * param_1, char * param_2,
                                      undefined4 param_3, undefined1 param_4, undefined4 param_5)
locals    : undefined4 local_c        (Stack[-0xc]:4)
            undefined4 local_4        (Stack[-0x4]:4)
            undefined * pcStack_8     (Stack[-0x8]:4)
            undefined4 * unaff_FS_OFFSET (FS_OFFSET:4)
```

### 4.4 Findings — three tool behaviours that matter

1. **Do not include the calling convention in the prototype string.**
   `undefined4 * __thiscall dwAnim_Ctor(...)` fails with
   `Can't resolve return type: undefined4 * __thiscall` — the parser mis-splits on the CC keyword.
2. **The calling convention is preserved anyway.** After applying a CC-free prototype, the readback
   still reports `calling_convention: "__thiscall"`.
3. **Both `address` and no `function` field are required** by `set_function_prototype`
   (`function:` is rejected as an unknown field here, unlike every other function tool).

### 4.5 Result — gate PASSED

Applied:

```
undefined4* dwAnim_Ctor(void* this, undefined4* pRect, char* pFilename, int msgCode, uchar bLoop, float fps)
```

Read back from the database:

```
parameters : void * this | undefined4 * pRect | char * pFilename | int msgCode | uchar bLoop | float fps
locals     : undefined4 local_c (Stack[-0xc]:4)          <- unchanged
             undefined4 local_4 (Stack[-0x4]:4)          <- unchanged
             undefined * pcStack_8 (Stack[-0x8]:4)       <- unchanged
             undefined4 * unaff_FS_OFFSET (FS_OFFSET:4)  <- unchanged
calling_convention : __thiscall                          <- preserved
```

**All 5 parameters renamed and retyped; all 4 locals byte-identical; calling convention intact.
No regression.** The mutation path is safe for reuse.

> Recorded for honesty: the `float fps` type rests on the decompiler showing a float compare in the
> body. The argument-passing detail was not re-derived from the disassembly in this milestone, so
> treat `fps` as **CORROBORATED**, not VERIFIED.

---

## 5. Data-type availability (affects all type work)

Only **primitives** exist in the Data Type Manager:

```
pointer, int, float, char, byte, uchar, ushort, uint
```

Every engine type is missing and must be created before it can be applied:

`dwString`, `tHashTable`, `flex_t`, `HostServices`, `StdVideoMode`, `tVBuffer`, `dwListNode`,
`dwSound`, `dwSegment`, `dwWidget`, `dwPoint`, `rdColormap`, all `dw*` structs, all `*_t` hook
types, and even `uint32_t`/`uint8_t`/`uint16_t`.

Consequence: until types are authored, data symbols can only be named and given primitive/array
types. See §6.

---

## 6. Phase 1 — data-symbol recovery: COMPLETE (naming + primitive typing)

### 6.1 Results

| Step | Result |
|---|---|
| Non-function symbols in `symbols_dw.syms` | 207 |
| Present in Ghidra as `undefined` with auto labels | 201 |
| Absent from Ghidra | 6 |
| **Renamed successfully** | **207 / 207** |
| Typed successfully | **190 / 190** |
| Deferred — needs a real struct type | 17 |

Read-back verification: **189/190 typed symbols verified**, 0 mismatches, 17 still `undefined`
(the deferred set). One outlier, `dw_aPartSlotColors` @ `0x53D6B8` (`uchar[10]`), does not appear in
the data listing at all despite 4 xrefs and 16 zero bytes — **unresolved, recorded**.

### 6.2 Category split and why 17 were deferred

| Category | Count | Applied |
|---|---|---|
| `ptr_array` (`void*[N]`, e.g. vtables) | 122 | ✔ |
| `primitive` (byte/uchar/int/float) | 37 | ✔ |
| `ptr_scalar` | 28 | ✔ |
| `prim_array` | 3 | ✔ |
| `struct_or_other` | 17 | ✘ deferred |

`set_data_type` accepts `pointer`, `undefined4 *`, `uint *` but **rejects `void*` and `dword *`**, and
has no `array_count`-style struct form. Applying `void*` to a struct symbol would be *less* accurate
than leaving it `undefined`, so those 17 are deferred until their structs exist.

### 6.3 Safety checks performed first

- 0 data symbols overlap any function address.
- 0 data symbols outside `.rdata` / `.data`.
- Spot-validated end-to-end on `dwAnim_vtbl` @ `0x51E000` (`void*[20]`), confirmed by decompiling
  its consumer `dwAnim_Ctor`, which now reads `*(undefined ***)this = dwAnim_vtbl;`.

---

## 7. Outstanding work

| Item | State | Blocker / next action |
|---|---|---|
| 17 `struct_or_other` data symbols | deferred | author the engine structs first (§5) |
| `dw_aPartSlotColors` @ `0x53D6B8` | unresolved | missing from the data listing; re-investigate |
| 8 syms functions without boundaries | deferred | per-site disassembly evidence |
| GOB globals (§3.2) | discovered, not applied | name + type now that roles are established |
| Engine structs (`dwRect`, `dwString`, …) | not created | required before struct typing |
| COG interpreter / opcodes | not started | §8 of the roadmap |
| Ghidra project save | not verified | no explicit save tool exposed by the MCP server |

---

## 8. Tool reference — accumulated gotchas

| Tool | Gotcha |
|---|---|
| `set_function_prototype` | needs `address:` (not `function:`); **omit** the calling-convention keyword |
| `rename_function` / `rename_global_variable` | accept a raw address — use this, not batch, when names duplicate |
| `rename_symbols_batch` | resolves duplicate function names incorrectly |
| `create_function` | `clear_existing:true` clears the listing only (file bytes untouched); will **not** extend an existing function |
| `disassemble_bytes` | returns 0 instructions if the range starts inside an existing function |
| `get_data_type` | rejects an `address` field |
| `set_data_type` | rejects `void*` / `dword *`; accepts `pointer`, `undefined4 *`, `uint *` |
| `get_pseudocode`, `list_function_variables` | **async** — poll `get_task_status` in a separate call; `setTimeout` is unavailable in the codemode sandbox |
| `list_functions`, `list_strings` | paginate; always loop to the end before counting |

Responses are prefixed with `[Context] …` text before any JSON — parse from the first `{`.
---

# Milestone 2 continuation — structural recovery and COG types

**Verified:** 2026-12-12, read back from the Ghidra database after each mutation.

## 9. Type-authoring mechanism (was believed blocked; it is not)

The earlier conclusion that "engine structs cannot be created" was **wrong** — it came from probing
the wrong tools. `set_structure_field` requires a pre-existing struct and `create_typedef` only
aliases an existing base type, which made structure creation look impossible.

The actual toolchain:

| Task | Tool |
|---|---|
| Create a struct from C text | `create_structure({name, c_definition, category})` |
| Create a struct **and** fix an existing one | `replace_structure({structure_name, c_definition})` |
| Named alias for an existing type | `create_typedef({name, base_type, category})` |
| Enumerated values | `create_enum` |
| Audit | `list_data_types({filter, category})` |

`create_structure` is **not discoverable through `api({query:...})`** — semantic search never
returned it. It was found only because `replace_structure`'s error message named it. Recorded as a
tooling discovery, not a capability limit.

Two parser rules found the hard way:

- `set_function_prototype` rejects a return type written `Foo *` (space before `*`) with
  `Can't parse name: *Foo`. Write `Foo*` with no space; Ghidra normalises to `Foo *` on readback.
- The same tool still mis-splits on a calling-convention keyword (§4.4).

## 10. All 17 deferred structure-dependent symbols are now typed

### 10.1 `dwString` — VERIFIED end to end

Recovered from three functions, then confirmed by the decompiler reproducing named field access.

| Function | Evidence |
|---|---|
| `dwString_CtorDefault` | zeroes 3 dwords → size 12 |
| `dwString_Assign` | offset 0 incremented per copied char; final store is `buffer[length] = 0` |
| `dwString_Reserve` | offset 4 compared against `needed+1` → capacity; alloc/realloc via HostServices |
| `dwString_Free` | frees `param_1[2]` via HostServices, then zeroes all three |

```c
struct dwString { int length; unsigned int capacity; char *buffer; };  /* 12 bytes */
```

Applied to `dwPlayer_basePath`, `dwPlayer_name`, `dwPlayer_profileDir`, `dwCore_currentRefFile`,
`dwCore_workspaceName`. Verification decompile now reads:

```c
if (dwCore_workspaceName.length != 0) {
    pcVar5  = dwCore_workspaceName.buffer;
    pcVar11 = dwCore_workspaceName.buffer + dwCore_workspaceName.length + -1;
}
```

**Bonus finding — `HostServices` slot offsets.** `dwString_Reserve`/`dwString_Free` call through a
service table at `+0x20` (alloc), `+0x24` (free), `+0x28` (realloc).

### 10.2 `dwPoint` — VERIFIED

`dwGuiList_UpdateHoverItem(param_1, dwCursor_pos, _DAT_00541bfa)` passes the two halves as separate
arguments, and Y lives at `+2`, so the fields are 2 bytes each:

```c
struct dwPoint { short x; short y; };  /* 4 bytes */
```

Applied to `dwCursor_pos`; decompiler now reads `dwCursor_pos.x` / `dwCursor_pos.y`.
Signedness is **INFERRED** (the decompiler's own `(short)` casts), not proven.

### 10.3 `flex_t` = `float` — VERIFIED by decoding the data

`dwCamera_Reset` copies `aYawOffsets[0]` into `curYaw`. Decoding `0x52D608` as IEEE-754 floats
yields exactly:

```
0, 10, 20, 40, 60, 90, 110, 140, 180
```

Nine camera yaw angles in degrees — matching `flex_t[9]` precisely. `aPitchOffsets` decodes to
`0, -40, -50, -60, …`, consistent with `flex_t[8]`. This is the strongest kind of evidence here:
the element count implied by the symbol file and the decoded values agree independently.

### 10.4 The six `dwSith_pfnPrev*` hooks

These are function-pointer slots, not structs. Hook chaining is confirmed by a save/restore pair:

```c
/* dwSith_Startup */
dwSith_pfnPrevMaterialLoader = FUN_00481b00(0);          /* setter with 0 returns previous */
dwSith_pfnPrevModel3LoadHook = rdModel3_SetLoadEntryHook(0);
...
/* dwGuiInGame_StartMission */
FUN_00481b00(dwSith_pfnPrevMaterialLoader);              /* restore */
rdModel3_SetLoadEntryHook(dwSith_pfnPrevModel3LoadHook);
```

Typedefs created and applied. They are aliased to `pointer` because the **pointed-to signatures are
not yet recovered** — this is deliberately weaker than the surrounding work and is recorded as such
rather than dressed up with invented parameter lists.

### 10.5 `HostServices` — partial by design

Statically all-zero (a runtime-populated table), so only the three offsets proven by call sites are
declared; the leading region is an explicit padding field:

```c
struct HostServices { unsigned int pad_0x00[8]; void *pfnAlloc; void *pfnFree; void *pfnRealloc; };
```

Total size is **not** established. A separate table at `DAT_005428B4` exposes the same `+0x10`
(abort/log) and `+0x20` (alloc) slots, suggesting a shared service-vtable convention.

## 11. GOB subsystem enrichment — applied, not just documented

| Address | Name | Type | Evidence |
|---|---|---|---|
| `0x53DA00` | `dwGob_ppSavedDispatch` | `pointer` | `= &dwGob_savedDispatch` in `dwGob_Startup` |
| `0x53DB10` | `dwGob_aHandles` | `dwGobHandle[256]` | 12-byte scan stride, bound `0x53E710` |
| `0x53E710` | `dwGob_apArchives` | `pointer[12]` | intern loop bound `0x53E740`; freed in `Shutdown` |
| `0x53E740` | `dwGob_savedDispatch` | `undefined4[28]` | 28-dword copy of the incoming handler table |

Naming follows the engine's own `dw<Class>_<field>` convention, confirmed against `dwGob_critSec`
— which sits at `0x6B6240`, precisely the immediate pushed by the `dwGob_Open` thunk
(`push 0x6B6240`) recovered in §2.

`dwGobHandle` is **partial**: only the first dword is proven (a zero test selects a free slot).
Verified decompile after applying:

```c
pdVar1 = dwGob_aHandles;
do {
    if (pdVar1->inUse == 0) return &dwGob_aHandles[iVar2].inUse;
    pdVar1 = pdVar1 + 1;                      /* now a 12-byte struct stride, not +3 dwords */
} while ((int)pdVar1 < 0x53e710);
```

## 12. COG scripting — types and module map

### 12.1 Source modules located via embedded build paths

| Module | Path string | Code referencing it |
|---|---|---|
| `sithCog.c` | `0x52B5F8` | `0x452446`, `0x452484`, `0x452DDC`, `0x452E68` |
| `sithCogParse.c` | `0x52D4F8` | `0x4641B7`, `0x4642CD` |
| `sithCogYacc.c` | `0x52FA04` | `0x47B4A2` |

This independently re-confirms the original build tree `D:\droids\src\sith\Cog\`.

### 12.2 Symbol table layout — recovered and verified

From `sithCogParse_AddSymbol`: capacity test, `count`-scaled indexing by `0x1C`, and a name store at
`entry[6]`.

```c
struct SithCogSymbolTable { SithCogSymbol *symbols; undefined4 field_04; unsigned int count; unsigned int capacity; };
struct SithCogSymbolValue { int type; void *value; undefined4 field_0C; undefined4 field_10; };  /* 16 bytes */
struct SithCogSymbol      { undefined4 field_00; SithCogSymbolValue value; undefined4 field_14; char *name; };  /* 28 = 0x1C */
```

`SetSymbolValue` writes four dwords at `+0x04…+0x10`, which is why the value struct is **16 bytes**;
an initial 8-byte guess was wrong and was corrected with `replace_structure`.

Applied to `DAT_00693210`. The decompiler now reproduces the original arithmetic with named fields,
which is the real proof that the layout is right:

```c
uVar5  = pTable->count;
if (pTable->capacity <= uVar5) { /* "No space for COG symbols" */ }
pSVar1 = pTable->symbols + uVar5;
pTable->count = uVar5 + 1;
pSVar1->name  = (char *)pbVar3;
```

### 12.3 Functions identified and renamed (all read back)

| Address | Name | Basis |
|---|---|---|
| `0x452420` | `sithCog_InitSymbolTable` | allocates `symbols`; abort string `"Could not allocate COG symbol table"`, `sithCog.c:118` |
| `0x4643C0` | `sithCogParse_FindSymbol` | name→symbol lookup; only 2 callers |
| `0x47B480` | `sithCogYacc_ParseError` | prints `"PARSER: %s line %d"`, `sithCogYacc.c:406` |
| `0x465530` | `sithCogParse_ImportSymbol` | finds in global table, re-adds to a target table |

### 12.4 Symbol type codes

`sithCog_RegisterFunction` stores `type = 0` for natives; `sithCogParse_ImportSymbol` stores
`type = 3`. These two are **VERIFIED**; the rest of the enumeration is **UNKNOWN** and deliberately
not invented.

### 12.5 Other COG runtime facts

- `sithCog_InitSymbolTable` allocates `0x200` bytes for the symbol array and a separate `0x100`
  allocation into `DAT_005426F0`.
- `FUN_00452D90` (`sithCog.c:847`, `"Memory alloc failure initializing…"`) allocates
  `n * 0x1DB8` bytes (7608 per instance) into `instance + 0x14C`, then loops over
  `((n * 0x3B7) & 0x1FFFFFFF) << 1`. `0x1DB8 = 951 * 8`, hinting at 951 eight-byte slots per
  instance — **HYPOTHESIS**, not yet confirmed.
- `sithCog_RegisterFunction`'s documented signature existed only as a Ghidra comment from
  Milestone 1; it is now an **applied** prototype.

### 12.6 Not yet found

The **opcode dispatch loop / instruction interpreter** has not been located. Two negative results
worth keeping:

- The symbol lookup (`sithCogParse_FindSymbol`) has only two callers, so native-verb invocation does
  **not** route through it at dispatch time.
- The `sithCog.c` region (`0x451000`–`0x452900`) is composed of small functions, not a large
  switch-heavy dispatcher, which argues against a classic bytecode `switch` interpreter in that range.

This is recorded as unfinished work, not as a limitation.

## 13. Local-variable mutation — independently VALIDATED

§4 validated only that a *prototype* mutation preserves locals. That does not exercise the
local-mutation path, so it was tested separately.

Subject: `dwGob_AllocHandle` (`0x415320`). Both of its locals are **register-stored**, which makes
this the right place to check storage identity:

```
before:  dwGobHandle * pdVar1 (EAX:4)     int iVar2 (ECX:4)
```

| Operation | Result |
|---|---|
| `rename_local_variable(iVar2 → slotIndex)` | applied; storage `(ECX:4)` **preserved** |
| `rename_local_variable(pdVar1 → handle)` | applied; storage `(EAX:4)` **preserved**; type `dwGobHandle *` survived the rename |
| `set_local_variable_type(slotIndex, "unsigned int")` | **silently did nothing** |
| `set_local_variable_type(slotIndex, "uint")` | applied; readback `uint slotIndex (ECX:4)` |

**Gotcha (new):** `set_local_variable_type` needs Ghidra's *canonical* type name (`uint`), not the C
spelling (`unsigned int`). The C spelling is accepted without error and simply has no effect — the
tool returns a task handle that reports success only on the canonical form. Verify by read-back,
never by the absence of an error.

Also applied: `dwGob_AllocHandle` return type corrected from `undefined4 *` to `dwGobHandle *`,
matching what the function actually returns (`&dwGob_aHandles[i].inUse`).

So all three mutation paths are now demonstrated independently:
**parameters** (`set_function_prototype`), **locals** (`rename_local_variable`,
`set_local_variable_type`), and **globals/data** (`rename_global_variable`, `set_data_type`), each
with read-back confirmation and no collateral loss.

## 14. `dw_aPartSlotColors` anomaly — RESOLVED (not a defect)

`0x53D6B8` had been recorded as "absent from the data listing". It is not missing:

```
set_data_type(address:"0x53D6B8", data_type:"uchar", array_count:10)
  -> Set data type at 0x53D6B8 to uchar[10]
```

`list_data_variables` reports **defined** data elements. An all-zero, untyped region has no data
definition, so it never appeared — its four cross-references
(`0x4096C4` WRITE, `0x428238`, `0x40E8D3`, `0x40EA58` DATA) were present all along. Applying a type
creates the definition.

**Generalised lesson:** absence from a "defined data elements" listing is not evidence that an address
is undefined or unreachable. Cross-references are the reliable existence check.

## 15. Correction to §10.4 / local analysis

While validating local mutation, the decompiled `dwAnim_Ctor` (now with its typed prototype) showed
that the earlier reading of `local_4` as the `fps` float was **wrong** — `local_4` is SEH scope
bookkeeping (`0xffffffff` → `0` → `CONCAT31`). The real, newly confirmed fact is:

```c
*(float *)((int)this + 0x1c) = fps;    /* dwAnimBase field 0x1C = frames-per-second */
```

This is direct evidence for a `dwAnimBase` field offset and supports the previously hypothesised
`0x1C` slot. It also demonstrates the value of typing a prototype *before* interpreting locals:
with `float fps` as a named parameter, the store target became obvious and the false local reading
disappeared.

## 16. `dwAnimBase` — partial struct, and a `__thiscall` naming trap

### 16.1 Verified field offsets

From `dwAnimBase_Ctor` and `dwAnim_Ctor`:

```c
dwAnimBase_Ctor(this, pVtbl, msgCode, bLoop):
    dwWidget_Ctor(this, pVtbl);
    *(byte  *)(this + 0x10) = 0;
    *(int   *)(this + 0x14) = msgCode;
    *(byte  *)(this + 0x18) = bLoop;
    *(void ***)this         = dwAnimBase_vtbl;

dwAnim_Ctor(...):
    *(float *)(this + 0x1c) = fps;
    *(void ***)this         = dwAnim_vtbl;
```

`dwAnimBase_Ctor` calls `dwWidget_Ctor`, so **`dwAnimBase` derives from `dwWidget`** and the
`0x00`–`0x0F` region belongs to the base class. Since `dwWidget`'s layout is not yet recovered, the
struct is declared **partial** with explicit padding and base-class placeholders:

```c
struct dwAnimBase {
    void *vtable;          /* 0x00  dwAnim_vtbl / dwAnimBase_vtbl */
    undefined4 widget_04;  /* 0x04  } dwWidget base - layout UNKNOWN */
    undefined4 widget_08;  /* 0x08  } */
    undefined4 widget_0C;  /* 0x0C  } */
    undefined1 flag_10;    /* 0x10  zeroed in ctor; role unknown */
    undefined3 pad_11;
    int     msgCode;       /* 0x14  VERIFIED */
    undefined1 bLoop;      /* 0x18  VERIFIED */
    undefined3 pad_19;
    float   fps;           /* 0x1C  VERIFIED */
};                         /* 0x20 bytes; true object extent UNVERIFIED */
```

Only `msgCode`, `bLoop` and `fps` are evidenced. The size `0x20` is the declared extent, **not** an
established `sizeof`; earlier notes suggesting `0x40` were not re-confirmed this pass.

### 16.2 Regression and its cause (important tool behaviour)

Retyping the first parameter to `dwAnimBase* self` produced a **7-parameter** function:

```
dwAnim_Ctor(void *this, dwAnimBase *self, undefined4 *pRect, ...)
```

Under `__thiscall`, Ghidra auto-materialises the hidden `this` argument and only matches it against
the literal identifier `this`. Supplying any other name (`self`) adds a **second, spurious
parameter** and shifts every subsequent argument by one slot.

Detected by read-back (`param_count` 6 → 7) before any further work depended on it; corrected by
naming the first parameter `this`. Post-fix read-back: `param_count = 6`, no `self` in the
decompilation.

> **Rule:** when setting a prototype on a `__thiscall` function, the hidden-this parameter must be
> named exactly `this`. Always check `parameter_count` after a prototype change, not just the
> rendered string.

## 17. Cumulative mutation ledger (this continuation)

| Category | Created | Applied | Verified by read-back |
|---|---|---|---|
| Structures | 9 (`dwString`, `dwPoint`, `dwGobHandle`, `HostServices`, `SithCogSymbolValue`, `SithCogSymbol`, `SithCogSymbolTable`, `dwAnimBase`) | 13 globals | yes |
| Typedefs | 8 (`flex_t`, `cogSymbolFunc_t`, 6 hooks) | 10 globals | yes |
| Function prototypes | — | 6 | yes |
| Function renames | — | 11 | yes |
| Global renames | — | 4 | yes |
| Local renames/retypes | — | 3 | yes |

### Regressions found and repaired this pass

1. `SithCogSymbolValue` initially 8 bytes → corrected to 16 bytes.
2. `dwAnim_Ctor` spurious 7th parameter from `self` → repaired to 6.

Both were caught by read-back, not by tool success messages.

---

# COG execution recovered

**Status:** the interpreter has been **located and characterised** from binary evidence.
Verified 2026-12-12.

## 18. Correcting the earlier negative finding

§12.6 recorded that no dispatcher had been found and noted the `sithCog.c` region
(`0x451000`–`0x452900`) contained only small functions. **That negative result was about the wrong
region.** The interpreter lives at `0x449FC0`–`0x44AD40`, in a module that is *not* `sithCog.c`.
The instruction was to not assume the VM sits in a particular source module — that is exactly the
error made here. The search only succeeded after abandoning address-region reasoning in favour of
**string-anchored tracing**.

### The method that worked

DroidWorks embeds its own runtime diagnostics. Searching the string table for execution vocabulary
turned up the VM's own trace messages, and their cross-references point straight at the code:

| String | Address | Xref → |
|---|---|---|
| `"Cog %s: execution started.\n"` | `0x52A290` | `0x44A138` → `FUN_0044A0E0` |
| `"Cog %s: Returned from depth %d.\n"` | `0x52A2AC` | `0x44A9E9` → `FUN_0044A9D0` |
| `"--Cog %s: Message %d received and accepted for execution.\n"` | `0x52B640` | `0x452BA7` → `FUN_00452A60` |
| `"…but ignored.  No handler.\n"` | `0x52B6B0` | `0x452B2A` → `FUN_00452A60` |
| `"…received but COG is paused.\n"` | `0x52B67C` | `0x452B47` → `FUN_00452A60` |

A further 71 cog/message/stack-related strings were present, including the console verbs
`cogpause`, `cogstatus`, `coglist`, `cogtrace` (`0x52CFCC`–`0x52D030`) and
`"Cog #%d: Name:%s  Script %s\n"` (`0x52BA00`).

> **Reusable technique:** the binary's own debug strings are a far better search anchor than
> region size or module naming. This should be the default first move for any "find the VM/dispatcher"
> question in this codebase.

## 19. The dispatch loop — `sithCog_RunOpcodeLoop` @ `0x449FC0`

```c
param_1[3] = 1;                      /* state = running */
do {
    opcode = sithCog_FetchOpcode(param_1);
    switch (opcode) {
    case 0:      break;                                  /* terminate loop */
    case 1,2,3:  sithCog_Op_PushTyped(param_1, opcode);  break;
    case 4:      FUN_0044AB80(param_1);                  break;
    case 5:      FUN_0044A970(param_1);                  break;
    case 6:      FUN_0044AC20(param_1);                  break;
    case 7:      FUN_0044AA80(param_1);                  break;
    case 0xD,0xE: FUN_0044ABC0(param_1, opcode);         break;
    case 0x14..0x19: FUN_0044AC90(param_1, opcode);      break;
    case 0x1A:   FUN_0044AB30(param_1);                  break;
    case 0x1B:   FUN_0044AB00(param_1);                  break;
    case 0x1C:   FUN_0044AB60(param_1);                  break;
    case 0x1D:   FUN_0044A9D0(param_1);                  break;  /* "Returned from depth" */
    case 0x1F:   FUN_0044AAD0(param_1);
    default:     sithCog_Op_ArithAndCompare(param_1, opcode);
    }
} while (param_1[3] == 1);
```

It **is** a switch-based interpreter; the earlier "not a classic bytecode switch" note was wrong.

### Execution state

`param_1` is the **cog instance**. Confirmed instance offsets:

| Offset | Role | Evidence |
|---|---|---|
| `0x00` | pointer to the script/program record | `*param_1` dereferenced for `+0x24`, `+0x28` |
| `0x10` | **program counter** (dword index) | read/written by `sithCog_FetchOpcode` |
| `0x0C` | execution state (observed 0, 1, 4) | tested in loop condition and entry function |
| `0x98` | **value stack base** | `sithCog_PushValue` |
| `0x498` | **stack depth counter** | `sithCog_PushValue` |
| `0x49C` | instance name (`char*`) | trace strings print it |

Instance size `0x1DB8` (7608 B) matches the allocation in `FUN_00452D90`
(`"Memory alloc failure initializing COGs."`).

## 20. Instruction encoding — `sithCog_FetchOpcode` @ `0x44A820`

```c
if ((uint)param_1[4] < *(int *)(*param_1 + 0x28) - 1U) {
    iVar2 = param_1[4] + 1;
    value = *(uint32 *)(*(int *)(*param_1 + 0x24) - 4 + iVar2 * 4);
    param_1[4] = iVar2;
    return value;
}
return 0x1D;
```

`base - 4 + (PC+1)*4` simplifies to `base + PC*4`, so:

- The program is an **array of 4-byte dwords**; `script+0x24` is the base, `script+0x28` the count.
- One dword is fetched per step; **the whole dword is the opcode** (no separate operand field is
  consumed by the fetch).
- Operands are fetched by the *handlers* with a further `sithCog_FetchOpcode` call.
- Running past the end yields sentinel `0x1D`, the same opcode the real `Return` uses.

## 21. Value representation and stack

`sithCog_PushValue` @ `0x44A710`:

```c
if (*(int *)(inst + 0x498) == 0x40) {                       /* depth == 64 */
    FUN_00508A50(inst + 0x98, inst + 0xA8, 0x3F0);          /* memmove(base, base+16, 1008) */
    *(int *)(inst + 0x498) -= 1;
}
entry = (uint32 *)(inst + 0x98) + depth * 4;                /* 16-byte slot */
copy 4 dwords from the source value;
*(int *)(inst + 0x498) += 1;
```

- Stack entries are **16 bytes**, the same shape as `SithCogSymbolValue`
  (`{int type; void *value; …}`) — the COG tagged-value layout is used for both symbols and stack.
- Capacity **64 entries** (64 × 16 = 1024 = `0x400`).
- **On overflow the oldest entry is evicted**, not trapped: `memmove` shifts entries 1…63 down and
  decrements depth, so the new value lands in slot 63. This is a deliberate sliding-window behaviour,
  not an error path — worth flagging for any reimplementation.

### Tagged-value types

`sithCog_PopValueAsFloat` @ `0x44A1E0` peeks the top, resolves it, then dispatches on the tag:

```c
if (type == 3) return value;          /* int  — used raw            */
if (type == 2) return (float)value;   /* float — converted          */
return NULL;                          /* other types unsupported here */
```

**VERIFIED:** `2 = float`, `3 = int`. Type `1` is produced by opcode 3 but its meaning is **UNKNOWN**.

## 22. Decoded opcode semantics

From `sithCog_Op_ArithAndCompare` @ `0x44AD40`, which pops two operands
(`fVar1` = first/top popped, `local_c` = second/deeper popped) and pushes the result:

| Opcode | Semantics | Result type |
|---|---|---|
| `0x08` | `fVar1 + local_c` (ADD) | float |
| `0x09` | `local_c - fVar1` (SUB) | float |
| `0x0A` | `fVar1 * local_c` (MUL) | float |
| `0x0B` | `local_c / fVar1` (DIV), yields `0.0` when divisor is `0.0` | float |
| `0x0C` | conversion via `FUN_00508DAA` | float |
| `0x0F`–`0x13` | comparisons | **int** |
| `0x01`–`0x03` | push a typed constant; each consumes one operand dword | maps opcode 1→3, 2→2, 3→1 |
| `0x00` | terminates the dispatch loop | — |
| `0x1D` | return / unwind (prints `"Returned from depth %d."`) | — |

The comparison results are the detail that pins the typing down: they set type `3` and store either
`0.0` or `1.4013e-45`. `1.4013e-45` is the smallest denormal float, i.e. the **bit pattern `0x00000001`**
reinterpreted as float. So comparisons return integer `0`/`1`, typed as int — consistent with type 3
being `int` in the pop path.

**Caution recorded deliberately:** the comparison operand order (`0x0F`–`0x13`) is *not* fully
resolved. Whether a given case means "deeper > top" or "top > deeper" depends on stack order
conventions I have not independently confirmed, and guessing would produce confidently wrong
operator mappings. Arithmetic (`0x08`–`0x0C`) is unambiguous and is reported as such.

Opcodes `0x04`–`0x07`, `0x0D`, `0x0E`, `0x14`–`0x1C`, `0x1F` have identified handlers but
**unrecovered semantics**; they are left unnamed rather than labelled by guesswork.

## 23. Ghidra mutations applied this pass

| Item | Address | Action | Verified |
|---|---|---|---|
| `sithCog_RunOpcodeLoop` | `0x449FC0` | renamed | yes |
| `sithCog_FetchOpcode` | `0x44A820` | renamed | yes |
| `sithCog_PushValue` | `0x44A710` | renamed | yes |
| `sithCog_Op_PushTyped` | `0x44AA20` | renamed | yes |
| `sithCog_PopValueAsFloat` | `0x44A1E0` | renamed | yes |
| `sithCog_Op_ArithAndCompare` | `0x44AD40` | renamed | yes |
| `SithCogOpcode` enum | — | created, 21 values (all observed dispatch cases) | yes |
| `SithCogValueType` enum | — | created (`1` unknown, `2` float, `3` int) | yes |
| `SithCogExecState` enum | — | created (0, 1, 4 observed) | yes |

## 24. Remaining COG work

1. Message delivery path — `FUN_00452A60` (`0x452A60`–`0x452BD4`) holds the
   "received / paused / no handler / delivered" logic and is not yet analysed.
2. Execution entry — `FUN_0044A0E0` selects a handler from a 12-byte record table
   (`*script + 0x34` / `+0x38`) and drives state transitions 0/1/4.
3. Handler semantics for opcodes `0x04`–`0x07`, `0x0D`, `0x0E`, `0x14`–`0x1C`, `0x1F`.
4. Native verb invocation from the VM — how a `type = 0` symbol's function pointer is reached.
5. Suspension/resumption — the "COG is paused" path and the state machine.
6. The script record layout (`script+0x24`, `+0x28`, `+0x34`, `+0x38`).

## 25. Message delivery — `sithCog_DeliverMessage` @ `0x452A60`

```c
if (cog == NULL) return;
script = *cog;                                  /* cog+0x00 */
flags  = cog[1];                                /* cog+0x04 */

if ((flags & 2) == 0) {                         /* not disabled */
    count = *(uint *)(script + 0x30);           /* handler count   */
    base  = (int *)(script + 0x34);             /* handler table   */
    /* linear scan, stride 0xC, match message id at entry+0x00 */
    if (found == count) { if (flags & 1) trace("…ignored.  No handler."); return; }
    else if ((flags & 0x10) == 0) {             /* not paused */
        cog[0xf]=0; cog[9]=p7; cog[10]=p4; cog[11]=p3; cog[0xc]=p6; cog[0xd]=p5;
        cog[0x10]=0; cog[0x11]=0; cog[0x12]=0;
        if (flags & 1) trace("…received and accepted for execution.");
        FUN_0044A0E0(cog, found);               /* run handler `found` */
    }
    else if (flags & 1) trace("…received but COG is paused.");
}
else if (flags & 1) { trace("Disabled, message ignored."); return; }
```

### Instance flags at `cog+0x04` (VERIFIED from which trace string each bit selects)

| Bit | Meaning |
|---|---|
| `0x01` | tracing enabled (gates every `"--Cog …"` message) |
| `0x02` | cog disabled |
| `0x10` | cog paused |

### Message-handler table (12-byte entries)

`script+0x30` = count, `script+0x34` = base, stride `0xC`:

| Offset | Role |
|---|---|
| `+0x00` | message id (linear-scan match target) |
| `+0x04` | handler start PC — tested `-1 < value` in `FUN_0044A0E0`, then loaded into the PC |
| `+0x08` | unexamined |

### PC initialisation

`FUN_0044A0E0` sets `cog[4]` (offset `0x10`, the PC used by `sithCog_FetchOpcode`) **from the handler
record's `+0x04`**, and `cog[0xE]` (offset `0x38`) from `+0x00` (the message id). So a delivered
message does not restart the script at zero — it **jumps to the handler's own entry point**, and the
message id is parked at `cog+0x38` for the script to read.

Message arguments are stashed at `cog+0x24`…`cog+0x34` before execution.

## 26. Symbol references and the two-scope namespace

### `sithCog_ResolveValue` @ `0x44AEF0`

```c
if (value->type == 1) {                                  /* SYMBOL REFERENCE */
    sym = sithCogParse_SymbolByIndex(*(cog + 0x94), value->payload);
    value = sym + 4;                                     /* -> symbol->value */
}
if (value->type == 0) {                                  /* VERB / native   */
    out->type  = 3;                                      /* result is INT   */
    out->value = *(int *)value->value;                   /* the fn pointer, as an int */
}
else { out->type = value->type; out->value = value->value; out->f0C = …; out->f10 = …; }
```

Two important consequences:

- **The cog's symbol table pointer lives at `cog+0x94`** — distinct from the global table.
- **A native verb reached as a value yields its function pointer as an integer** (type 3), not a
  callable. Actual invocation therefore happens elsewhere, after resolution — the call site is still
  unlocated.

### `sithCogParse_SymbolByIndex` @ `0x464410` — the scope split

```c
if (index < 0x100) { /* use the caller-supplied (cog-local) table */ }
else               { index -= 0x100; table = SithCogSymbolTable_00693210.symbols; }
if (table == NULL || table->count <= index) return 0;
return table->symbols + index * 0x1c;
```

**Symbol references encode scope arithmetically:**

| Index range | Namespace |
|---|---|
| `0x000`–`0x0FF` | cog-**local** table (max 256 entries) |
| `>= 0x100` | **global** table (`DAT_00693210`), offset `index - 0x100` |

This explains why `sithCogParse_FindSymbol` had only two callers: runtime resolution goes through the
*indexed* accessor, not the name lookup. The name lookup is a parse-time concern only.

## 27. Mutations applied (this section)

| Item | Address | Action | Verified |
|---|---|---|---|
| `sithCog_DeliverMessage` | `0x452A60` | renamed | yes |
| `sithCog_ResolveValue` | `0x44AEF0` | renamed | yes |
| `sithCogParse_SymbolByIndex` | `0x464410` | renamed | yes |
| `SithCogInstanceFlags` | — | enum (`TRACE`=1, `DISABLED`=2, `PAUSED`=0x10) | yes |
| `SithCogMessageHandler` | — | struct (12 B: messageId, startPc, field_08) | yes |

## 28. Revised COG status

**Recovered:** dispatch loop, instruction encoding, operand fetch, value stack (layout, capacity,
eviction), tagged-value types (2=float, 3=int), opcode semantics for `0x00`, `0x01`–`0x03`,
`0x08`–`0x0C`, `0x0F`–`0x13`, `0x1D`; message delivery and its handler table; the message-entry PC
jump; instance flags; the two-scope symbol namespace; how natives are represented as values.

**Still open:**

1. The **call site** that actually invokes a resolved native — resolution yields an int, so the call
   happens after it and has not been located.
2. Opcode semantics for `0x04`–`0x07`, `0x0D`, `0x0E`, `0x14`–`0x1C`, `0x1F`.
3. Comparison operand order for `0x0F`–`0x13` (deliberately unresolved rather than guessed).
4. Suspension/resumption beyond the paused flag; the state machine values 0/1/4.
5. Script record layout beyond `+0x24`, `+0x28`, `+0x30`, `+0x34`, `+0x38`.
6. Type `1` value semantics beyond "symbol reference".

## 29. Native invocation — the call site (closes §28 item 1)

### `sithCog_Op_CallNative` @ `0x44A970` (opcode `0x05`)

```c
ok = sithCog_PeekValue(cog, &top);                 /* FUN_0044A920 */
if (ok && top.type == 1) {                         /* must be a symbol reference */
    sym = sithCogParse_SymbolByIndex(*(cog + 0x94), top.index);
    if (sym && sym->value.type == 0                /* COG_TYPE_VERB */
             && sym->value.value != NULL) {
        ((void (*)(void *))sym->value.value)(cog);  /* <-- the native call */
    }
}
```

The verb is dispatched by **peeking** the top of the stack (it is not popped here), requiring type 1
(symbol reference), and calling through `symbol->value.value` with **the cog instance as the single
argument**.

This resolves the apparent contradiction left open in §26: `sithCog_ResolveValue` hands a verb back
as an *integer*, but that path is for reading a verb as a value. Actual invocation goes through this
opcode, which calls the pointer directly.

Corroborating check: `dwCog_EnableEscape` (`0x408D40`) decompiles to `void (void)` writing a global.
A callee that ignores its argument is consistent with a cdecl call passing the cog pointer; DW verbs
commonly act on globals rather than on the passed context.

### `sithCog_Op_SetSymbolValue` @ `0x44AC20` (opcode `0x06`)

```c
ok = popValue16(cog, &val);                        /* FUN_0044A180 - pops 16 bytes */
ok = sithCog_PeekValue(cog, &top);                 /* FUN_0044A920 */
if (ok && top.type == 1) {
    sym = sithCogParse_SymbolByIndex(*(cog + 0x94), top.index);
    sym->value.type  = val.type;                   /* +0x04 */
    sym->value.value = val.value;                  /* +0x08 */
    sym->value.f0C   = val.f0C;                    /* +0x0C */
    sym->value.f10   = val.f10;                    /* +0x10 */
}
```

This is **cog variable assignment** — it writes the full 16-byte tagged value into a referenced
symbol. It confirms the `SithCogSymbolValue` layout independently of the parse-time path: the four
dwords land at symbol offsets `0x04`–`0x10`, exactly as `sithCogParse_SetSymbolValue` writes them.

### `sithCog_Op_PushInline12` @ `0x44AA80` (opcode `0x07`)

```c
p = instrs + PC * 4;
local_c = p[0];  local_8 = p[1];  local_4 = p[2];  /* three inline dwords */
PC += 3;                                            /* consumes 3 dwords = 12 bytes */
local_10 = 5;                                       /* value type 5 */
sithCog_PushValue(cog, &local_10);
```

The **only opcode so far observed to advance the PC by more than one dword**. It inlines 12 bytes of
immediate data and pushes them tagged as type **5**. So the instruction stream is not uniformly
one-dword-per-instruction: opcodes may carry inline operand blocks, and the fetch helper alone cannot
determine instruction length.

## 30. Revised value-type table

`SithCogValueType` enum updated in Ghidra. Provenance per member:

| Value | Meaning | Evidence | Confidence |
|---|---|---|---|
| `0` | verb / native | `sithCog_RegisterFunction` stores it; `Op_CallNative` tests it | **VERIFIED** |
| `1` | symbol reference | tested in `Op_CallNative`, `Op_SetSymbolValue`; triggers lookup in `ResolveValue` | **VERIFIED** |
| `2` | float | `PopValueAsFloat` converts it; arithmetic results carry it | **VERIFIED** |
| `3` | int | `PopValueAsFloat` uses it raw; comparisons produce it | **VERIFIED** |
| `4` | unclassified | appears as a tag; meaning not established | **UNKNOWN** |
| `5` | inline 12-byte literal | produced by opcode `0x07` | **CORROBORATED** |

Note the earlier reading of type 1 as merely "unknown" is superseded: it is the symbol-reference tag.

## 31. Opcode table (current)

| Opcode | Handler | Meaning | Confidence |
|---|---|---|---|
| `0x00` | *(break)* | terminate dispatch loop | **VERIFIED** |
| `0x01`–`0x03` | `sithCog_Op_PushTyped` | push typed constant (maps 1→3, 2→2, 3→1) | **VERIFIED** mechanism |
| `0x04` | `FUN_0044AB80` | pops two, combines, pushes type 1 | **HYPOTHESIS** — see §32 |
| `0x05` | `sithCog_Op_CallNative` | call a native verb | **VERIFIED** |
| `0x06` | `sithCog_Op_SetSymbolValue` | assign a cog variable | **VERIFIED** |
| `0x07` | `sithCog_Op_PushInline12` | push 12 inline bytes, PC += 3 | **VERIFIED** |
| `0x08`–`0x0C` | `sithCog_Op_ArithAndCompare` | float add/sub/mul/div/convert | **VERIFIED** |
| `0x0F`–`0x13` | `sithCog_Op_ArithAndCompare` | comparisons → int 0/1 | **VERIFIED** values, order unresolved |
| `0x0D`,`0x0E` | `FUN_0044ABC0` | not analysed | UNKNOWN |
| `0x14`–`0x19` | `FUN_0044AC90` | not analysed | UNKNOWN |
| `0x1A`–`0x1C` | `FUN_0044AB30`/`AB00`/`AB60` | not analysed | UNKNOWN |
| `0x1D` | `FUN_0044A9D0` | return / unwind ("Returned from depth %d") | **CORROBORATED** |
| `0x1F` | `FUN_0044AAD0` | not analysed | UNKNOWN |

## 32. A conflict recorded rather than smoothed over

Opcode `0x04` pushes **type 1**, which §30 establishes as the symbol-reference tag — yet its body is
arithmetic:

```c
fVar1 = FUN_0044A260(cog);      /* pop as float  */
uVar2 = FUN_0044A2E0(cog);      /* pop as uint   */
local_c = uVar2 + (int)fVar1;
local_10 = 1;                   /* pushes type 1 */
```

Either type 1 means something different in this context, or `FUN_0044A260`/`FUN_0044A2E0` are not
plain numeric pops, or the pushed "index" is itself the result of an addressing computation. I have
**not** resolved this and have labelled the opcode HYPOTHESIS rather than inventing a meaning. It is
the clearest open question in the VM and the natural next target.

## 33. Mutations applied (this section)

| Item | Address | Action | Verified |
|---|---|---|---|
| `sithCog_Op_CallNative` | `0x44A970` | renamed | yes |
| `sithCog_Op_SetSymbolValue` | `0x44AC20` | renamed | yes |
| `sithCog_Op_PushInline12` | `0x44AA80` | renamed | yes |
| `SithCogValueType` | — | recreated with 5 values (0–5) | yes |

Cumulative COG functions now named: **17** (3 from §12.3, 6 from §23, 3 from §27, 3 here, plus
`sithCog_RegisterFunction`, `sithCogParse_AddSymbol`, `sithCogParse_SetSymbolValue`,
`sithCogParse_FindSymbol`).

## 34. Stack primitives and the opcode-4 question, sharpened

### `sithCog_PopValue` @ `0x44A920` — the exact counterpart to push

```c
if (*(cog + 0x498) == 0) return 0;         /* empty */
depth -= 1;  *(cog + 0x498) = depth;
entry = (uint32 *)(cog + 0x98) + depth * 4; /* 16-byte slot */
copy 4 dwords to caller;
return 1;
```

Confirms push/pop symmetry on the same base (`0x98`), stride (`0x10`) and depth counter (`0x498`),
with an **underflow guard** that `sithCog_PushValue` does not need. Every "pop" reading in this
document is this function or a typed wrapper over it.

### `sithCog_PopAsNumber` @ `0x44A260`

```c
pop(cog, &slot);
v = sithCog_ResolveValue(&out, cog, &slot);
if (v->type == 2) return (float)(int)ROUND((float)v->value);  /* float → ROUNDED to int */
if (v->type == 3) return (float)v->value;                      /* int   → widened */
return -NAN;
```

Not a plain float read: **type 2 values are rounded to an integer** before being returned as a float.
So this helper is "pop as an integer-valued number", which matters for any reimplementation of the
arithmetic — a COG float fed into a numeric context is truncated, not used at full precision.

### `sithCog_PopAsPayload` @ `0x44A2E0`

```c
pop(cog, &slot);                     /* slot.type, slot.payload */
if (!ok) return 0;
return (slot.type == 1) ? slot.payload : 0;
```

Returns the raw payload **only when the tag is 1**, else zero.

### Opcode `0x04` — conflict narrowed, not closed

```c
num  = sithCog_PopAsNumber(cog);    /* numeric, rounded */
pay  = sithCog_PopAsPayload(cog);   /* payload iff tag == 1, else 0 */
result = pay + (int)num;
push({ type = 1, payload = result });
```

With both operands now characterised, the shape is: *add an integer-valued number to a tag-1 payload
and re-push as tag 1.* That is coherent **if** tag 1 is a general reference/handle type whose payload
is an index that may be offset arithmetically — which would also explain opcode `0x03` pushing tag 1
directly, and tags 1 being accepted as a symbol index by opcodes `0x05`/`0x06`.

It remains a **HYPOTHESIS**. The competing reading (that opcode `0x04` is unrelated to symbol
references and tag 1 is context-dependent) is not excluded. Resolving it needs the unanalysed
opcodes `0x0D`/`0x0E`/`0x14`–`0x1C`/`0x1F`, which are the next targets. Recording it as open rather
than picking the more convenient reading.

## 35. Mutations applied (this section)

| Item | Address | Action | Verified |
|---|---|---|---|
| `sithCog_PopValue` | `0x44A920` | renamed | yes |
| `sithCog_PopAsNumber` | `0x44A260` | renamed | yes |
| `sithCog_PopAsPayload` | `0x44A2E0` | renamed | yes |

Cumulative COG functions named: **20**.

## 36. COG execution — consolidated model

```
script record (cog+0x00)
  +0x24  instruction array base  (dword elements)
  +0x28  instruction count
  +0x30  message-handler count
  +0x34  message-handler table   (12-byte entries: messageId@+0, startPc@+4)

cog instance
  +0x04  flags      bit0 trace, bit1 disabled, bit4 paused
  +0x0C  execution state (observed 0, 1, 4)
  +0x10  program counter (dword index)
  +0x24..+0x34  message arguments
  +0x38  current message id
  +0x94  cog-local symbol table
  +0x98  value stack base (64 x 16 bytes; oldest evicted when full)
  +0x498 stack depth
  +0x49C instance name

flow
  sithCog_DeliverMessage(cog, msg, args…)
      → scan handler table for msg
      → seed PC from handler.startPc, park msg id at +0x38
      → FUN_0044A0E0 → state transitions → sithCog_RunOpcodeLoop

  sithCog_RunOpcodeLoop
      while (state == 1)
          op = sithCog_FetchOpcode()          /* instrs[PC++], 0x1D if out of range */
          switch (op) { … }                   /* 20 named handlers */
```

Value tag dispatch is central: `0` verb, `1` symbol reference, `2` float, `3` int, `4` unknown,
`5` inline-12. Opcodes `0x05`/`0x06` gate on tag 1, `0x08`–`0x0C` on tags 2/3.

## 37. Control flow and logic — the remaining opcodes

### `sithCog_Op_IsZeroAndNegate` @ `0x44ABC0` (opcodes `0x0D`, `0x0E`)

```c
case 0x0D: n = sithCog_PopAsNumber(cog);  push({3, (uint)(n == 0.0)});  /* IS ZERO  → int 1/0 */
case 0x0E: f = sithCog_PopValueAsFloat(cog); push({2, -f});             /* NEGATE   → float  */
```

### `sithCog_Op_LogicalOp` @ `0x44AC90` (opcodes `0x14`–`0x19`)

Two `sithCog_PopAsNumber` operands, result always typed **3 (int)**:

```c
case 0x14:  (a != 0 && b != 0) ? 1 : 0;    /* logical AND */
case 0x15:  (a == 0 && b == 0) ? 0 : 1;    /* logical OR  */
/* 0x16..0x19 not individually read out */
```

### The jump family — target fetched **before** the condition

```c
/* 0x1A  sithCog_Op_JumpIfZero */
target = sithCog_FetchOpcode(cog);
cond   = sithCog_PopAsNumber(cog);
if (cond == 0.0) cog->PC = target;

/* 0x1B  sithCog_Op_JumpIfNonZero */
target = sithCog_FetchOpcode(cog);
cond   = sithCog_PopAsNumber(cog);
if (cond != 0.0) cog->PC = target;

/* 0x1C  sithCog_Op_Jump */
cog->PC = sithCog_FetchOpcode(cog);
```

**Fetch ordering matters and is easy to get wrong:** the branch target is read from the instruction
stream *first*, then the condition is popped from the value stack. Getting this backwards silently
desynchronises the PC on every conditional branch.

### `sithCog_Op_Call` @ `0x44AAD0` (opcode `0x1F`) — subroutine call

```c
if ((uint)cog[0x24] < 4) {                       /* call depth limit = 4 */
    target = sithCog_FetchOpcode(cog);
    if (target < *(uint)(*cog + 0x28)) {         /* bounds-check the target */
        FUN_0044A870(cog);                       /* push return address */
        cog->PC = target;
    }
}
```

A real call/return discipline with:

- a **maximum call depth of 4**,
- a **return-address stack** maintained by `FUN_0044A870`,
- **target bounds validation** against the instruction count (the conditional jumps do *not* validate).

This pairs with opcode `0x1D` (`FUN_0044A9D0`, "Returned from depth %d.") as the return path, and
with `FUN_0044A850`/`FUN_0044A870` seen in the execution-entry state machine.

## 38. Opcode table — current, complete for handled cases

| Opcode | Handler | Meaning | Confidence |
|---|---|---|---|
| `0x00` | *(break)* | terminate dispatch loop | **VERIFIED** |
| `0x01`–`0x03` | `sithCog_Op_PushTyped` | push typed constant | **VERIFIED** mechanism |
| `0x04` | `FUN_0044AB80` | add payload+number, push tag 1 | **HYPOTHESIS** |
| `0x05` | `sithCog_Op_CallNative` | invoke native verb | **VERIFIED** |
| `0x06` | `sithCog_Op_SetSymbolValue` | assign cog variable | **VERIFIED** |
| `0x07` | `sithCog_Op_PushInline12` | push 12 inline bytes, PC += 3 | **VERIFIED** |
| `0x08`–`0x0B` | `sithCog_Op_ArithAndCompare` | float + − × ÷ | **VERIFIED** |
| `0x0C` | `sithCog_Op_ArithAndCompare` | conversion | **CORROBORATED** |
| `0x0D` | `sithCog_Op_IsZeroAndNegate` | is-zero → int 1/0 | **VERIFIED** |
| `0x0E` | `sithCog_Op_IsZeroAndNegate` | negate → float | **VERIFIED** |
| `0x0F`–`0x13` | `sithCog_Op_ArithAndCompare` | comparisons → int 0/1 | **VERIFIED** values; order open |
| `0x14` | `sithCog_Op_LogicalOp` | logical AND | **VERIFIED** |
| `0x15` | `sithCog_Op_LogicalOp` | logical OR | **VERIFIED** |
| `0x16`–`0x19` | `sithCog_Op_LogicalOp` | not individually read | UNKNOWN |
| `0x1A` | `sithCog_Op_JumpIfZero` | conditional jump (false) | **VERIFIED** |
| `0x1B` | `sithCog_Op_JumpIfNonZero` | conditional jump (true) | **VERIFIED** |
| `0x1C` | `sithCog_Op_Jump` | unconditional jump | **VERIFIED** |
| `0x1D` | `FUN_0044A9D0` | return / unwind | **CORROBORATED** |
| `0x1E` | — | not present in the dispatch switch | **ABSENT** |
| `0x1F` | `sithCog_Op_Call` | call, depth limit 4 | **VERIFIED** |

Note `0x1E` does not appear as a case; it falls to `default:` and would be routed to
`sithCog_Op_ArithAndCompare`, where it matches no inner case and pushes an unmodified type-2 zero.
That is an observation about the current disassembly, not a claim about intended behaviour.

## 39. Mutations applied (this section)

| Item | Address | Action | Verified |
|---|---|---|---|
| `sithCog_Op_IsZeroAndNegate` | `0x44ABC0` | renamed | yes |
| `sithCog_Op_LogicalOp` | `0x44AC90` | renamed | yes |
| `sithCog_Op_JumpIfZero` | `0x44AB30` | renamed | yes |
| `sithCog_Op_JumpIfNonZero` | `0x44AB00` | renamed | yes |
| `sithCog_Op_Jump` | `0x44AB60` | renamed | yes |
| `sithCog_Op_Call` | `0x44AAD0` | renamed | yes |

Cumulative COG functions named: **26**. Of the 20 distinct handlers reachable from the dispatch
switch, **16 now carry semantic names**; the remaining four are `FUN_0044AB80` (opcode 4,
HYPOTHESIS), `FUN_0044A850`, `FUN_0044A870` and `FUN_0044A1E0`-adjacent helpers.

## 40. Call/return stack and frame layout

### `sithCog_PushCallFrame` @ `0x44A870`

```c
if (*(cog + 0x90) != 4) {                       /* depth limit 4 */
    d = *(cog + 0x90);
    *(cog + (d + 5) * 0x10) = cog[0x10];        /* = cog + 0x50 + d*16  + 0x00 */
    *(cog + d * 0x10 + 0x54) = cog[0x0C];       /* frame + 0x04 = execution state   */
    *(cog + d * 0x10 + 0x58) = cog[0x14];       /* frame + 0x08 */
    *(cog + d * 0x10 + 0x5c) = cog[0x38];       /* frame + 0x0C = message id        */
    *(cog + 0x90) = d + 1;
}
```

`(d+5)*0x10` normalises to `d*0x10 + 0x50`, so the frame base is `cog + 0x50`:

```c
struct SithCogCallFrame {          /* 16 bytes */
    undefined4 saved_10;           /* +0x00  from cog+0x10 */
    undefined4 savedState_0C;       /* +0x04  from cog+0x0C (execution state) */
    undefined4 saved_14;           /* +0x08  from cog+0x14 */
    undefined4 savedMessageId_38;   /* +0x0C  from cog+0x38 (current message id) */
};
```

**The layout is self-confirming:** 4 frames × 16 bytes = 64 bytes occupies `0x50`–`0x90`, and the
depth counter sits at exactly `0x90`. The call stack and its counter are contiguous, and the array
ends precisely where the counter begins — an internal consistency check that the frame stride, count
and base are all right.

### Revised cog-instance map

| Offset | Role | Source |
|---|---|---|
| `0x00` | script record pointer | dereferenced everywhere |
| `0x04` | flags (trace/disabled/paused) | `sithCog_DeliverMessage` |
| `0x0C` | execution state (0, 1, 4) | dispatch loop; saved in frames |
| `0x10` | program counter | `sithCog_FetchOpcode` |
| `0x14` | (saved across calls) | `sithCog_PushCallFrame` |
| `0x24`…`0x34` | message arguments | `sithCog_DeliverMessage` |
| `0x38` | current message id | `sithCog_DeliverMessage` |
| `0x50` | **call frame array** (4 × 16 B) | `sithCog_PushCallFrame` |
| `0x90` | **call depth counter** (limit 4) | `sithCog_PushCallFrame` |
| `0x94` | cog-local symbol table | `Op_CallNative`, `Op_SetSymbolValue` |
| `0x98` | value stack base (64 × 16 B) | push/pop |
| `0x498` | value stack depth | push/pop |
| `0x49C` | instance name | trace strings |

### `sithCog_ClearValueStack` @ `0x44A850`

```c
if (*(cog + 0x498) != 0) *(cog + 0x498) = 0;
```

Resets the **value** stack only — it does not touch the call depth at `0x90`. Used in the
execution-entry state machine when starting a fresh handler (state 0 path).

### `sithCog_PopResolvedValue` @ `0x44A180`

```c
if (!sithCog_PopValue(cog, slot)) return 0;
resolved = sithCog_ResolveValue(&out, cog, slot);
copy 4 dwords resolved → slot;
return 1;
```

Pop-and-resolve in one step. Used by `sithCog_Op_SetSymbolValue`, which is why that opcode can write
a fully resolved 16-byte value into the target symbol.

## 41. Mutations applied (this section)

| Item | Address | Action | Verified |
|---|---|---|---|
| `sithCog_ClearValueStack` | `0x44A850` | renamed | yes |
| `sithCog_PushCallFrame` | `0x44A870` | renamed | yes |
| `sithCog_PopResolvedValue` | `0x44A180` | renamed | yes |
| `SithCogCallFrame` | — | struct (16 B, 4 fields) | yes |

Cumulative COG functions named: **29**.

## 42. Remaining COG gaps (honest list)

1. Opcode `0x04` semantics — HYPOTHESIS only (§32, §34).
2. Opcodes `0x16`–`0x19` — share a handler with the verified AND/OR but individual cases unread.
3. Comparison operand order for `0x0F`–`0x13` (§31).
4. `FUN_0044A0E0` state machine — what states 0/1/4 mean and how suspension resumes.
5. The **return** path: opcode `0x1D` calls `FUN_0044A9D0` → `FUN_0044A8D0`, which should pop a call
   frame; `FUN_0044A8D0` has not been read.
6. Script record beyond `+0x24`/`+0x28`/`+0x30`/`+0x34`/`+0x38`.
7. Value type `4` meaning.

## 43. Return path and the execution state machine (closes §42 items 4–5)

### `sithCog_PopCallFrame` @ `0x44A8D0` — the return

```c
d = *(cog + 0x90);
if (d == 0) { cog[0x0C] = 0; return; }        /* nothing to return to → state IDLE */
frame = cog + (d - 1) * 0x10 + 0x50;
cog[0x0C] = frame[+0x04];                     /* execution state  */
cog[0x10] = frame[+0x00];                     /* program counter  */
cog[0x14] = frame[+0x08];
cog[0x38] = frame[+0x0C];                     /* message id       */
*(cog + 0x90) = d - 1;
```

The offsets reconcile exactly with `sithCog_PushCallFrame`: reading
`iVar2 + 0x44` where `iVar2 = d*0x10 + cog` is `cog + d*16 + 0x44` = `(d-1)`-frame base `+0x04`.
**Every field pushed is restored to the offset it came from** — push/return are exact inverses, which
independently validates the frame layout derived in §40.

**Halt semantics:** returning with an empty call stack sets execution state to **0 (IDLE)**. That is
how a COG script finishes.

### `sithCog_RunMessageHandler` @ `0x44A0E0` — entry and state machine

```c
rec = script + handlerIdx * 0xC;
if (*(script + 0x38 + handlerIdx*0xC) > -1) {          /* handler.startPc valid */
    if (state == 0) {
        sithCog_ClearValueStack(cog);                   /* cold start */
    } else {
        if (state == 1) state = 4;                      /* RUNNING → NESTED */
        sithCog_PushCallFrame(cog);                     /* save context    */
    }
    cog[0x10] = *(rec + 0x38);                          /* PC     = handler.startPc   */
    cog[0x38] = *(rec + 0x34);                          /* msgId  = handler.messageId */
    /* trace "Cog %s: execution started." if flag bit0 */
    sithCog_RunOpcodeLoop(cog);
    if (state == 4) state = 1;                          /* NESTED → RUNNING */
}
```

### Execution states — VERIFIED

| State | Meaning | Evidence |
|---|---|---|
| `0` | **IDLE / halted** | set on return with an empty call stack; cold-start path clears the value stack |
| `1` | **RUNNING** | the dispatch loop's continuation condition; top-level state |
| `4` | **NESTED** | set when re-entering while already running; reverted to 1 afterwards |

State `4` is a transient marker distinguishing "a message handler invoked another handler" from
"top-level execution" — it suppresses the second `PushCallFrame` state rewrite and is unwound on
exit.

`SithCogExecState` enum recreated with these three names.

## 44. Final COG execution model

```
DeliverMessage(cog, msgId, args…)
  │  scan script+0x34 handler table (stride 0xC) for msgId
  │  honour flags: bit1 disabled, bit4 paused, bit0 tracing
  │  stash args at cog+0x24..0x34
  ▼
RunMessageHandler(cog, handlerIdx)
  │  state 0 → ClearValueStack      (cold start)
  │  state 1 → state=4, PushCallFrame
  │  PC ← handler.startPc ; msgId ← handler.messageId
  ▼
RunOpcodeLoop(cog)                      while (state == RUNNING)
  │   op ← FetchOpcode()               instrs[PC++]; 0x1D if out of range
  │   switch(op) → 20 handlers
  │
  │   data     0x01-0x03 push typed const, 0x07 push inline-12 (PC+=3)
  │   numeric  0x08-0x0C float arith, 0x0E negate
  │   logic    0x0D is-zero, 0x14 AND, 0x15 OR, 0x0F-0x13 comparisons → int
  │   branch   0x1A/0x1B conditional (target fetched BEFORE condition), 0x1C goto
  │   call     0x1F Call (depth limit 4, PushCallFrame, bounds-checked target)
  │   return   0x1D → PopCallFrame  (empty stack ⇒ state IDLE)
  │   native   0x05 CallNative  → symbol(table@cog+0x94, idx) → verb fn(cog)
  │   store    0x06 SetSymbolValue → write 16-byte value into symbol
  │   halt     0x00 breaks the loop
  ▼
value stack: base cog+0x98, 64×16B, depth cog+0x498, oldest evicted on overflow
call stack : base cog+0x50,  4×16B, depth cog+0x90
tags       : 0 verb, 1 symbol-ref, 2 float, 3 int, 4 ?, 5 inline-12
```

## 45. Mutations applied (this section)

| Item | Address | Action | Verified |
|---|---|---|---|
| `sithCog_PopCallFrame` | `0x44A8D0` | renamed | yes |
| `sithCog_RunMessageHandler` | `0x44A0E0` | renamed | yes |
| `SithCogExecState` | — | recreated: IDLE=0, RUNNING=1, NESTED=4 | yes |

**Cumulative: 31 COG functions semantically named**, 13 program-local COG/DW types created.

## 46. Remaining COG gaps (final, honest)

1. Opcode `0x04` — HYPOTHESIS only.
2. Opcodes `0x16`–`0x19` — handler shared with verified AND/OR; individual cases unread.
3. Comparison operand order for `0x0F`–`0x13`.
4. Value type `4` meaning.
5. Script record beyond the five known offsets.
6. Opacity of `FUN_0044A260`'s rounding in numeric contexts for any opcode that consumes it.

Items 1–5 are unfinished work with a clear path (read the remaining handler bodies); none is a tool
limitation.

## 47. Opcodes `0x16`–`0x19` (closes §46 item 2)

From the same handler as the verified AND/OR:

```c
case 0x16: result = (uint)(a != b);        /* NOT EQUAL  → int 1/0 */
case 0x17: result = (uint)a & (uint)b;     /* bitwise AND  */
case 0x18: result = (uint)a | (uint)b;     /* bitwise OR   */
case 0x19: result = (uint)a ^ (uint)b;     /* bitwise XOR  */
```

Note the operand expressions are **symmetric** (`a & b`, `a | b`, `a ^ b`, `a != b`), so unlike the
subtraction/division and comparison cases these carry **no operand-order ambiguity** — a useful
contrast that shows the ordering question in §31 is a real property of those specific opcodes rather
than a general artefact of the decompiler output.

## 48. `SithCogOpcode` enum — final, 31 values

Recreated in Ghidra with semantic names for every decoded opcode. Members whose meaning is not
established keep a positional name (`SITHCOG_OP_CMP_0F`, `SITHCOG_OP_CMP_10`, `SITHCOG_OP_CMP_12`,
`SITHCOG_OP_CMP_13`) rather than a guessed one, and `SITHCOG_OP_PAYLOAD_ADD` marks opcode `0x04` as
the single remaining HYPOTHESIS.

| Range | Names |
|---|---|
| `0x00` | `HALT` |
| `0x01`–`0x03` | `PUSH_T3`, `PUSH_T2`, `PUSH_T1` |
| `0x04`–`0x07` | `PAYLOAD_ADD`, `CALL_NATIVE`, `SET_SYMBOL`, `PUSH_INLINE12` |
| `0x08`–`0x0C` | `ADD`, `SUB`, `MUL`, `DIV`, `CONVERT` |
| `0x0D`–`0x0E` | `IS_ZERO`, `NEGATE` |
| `0x0F`–`0x13` | `CMP_0F`…`CMP_13`, with `EQUAL` at `0x11` |
| `0x14`–`0x19` | `AND`, `OR`, `NOT_EQUAL`, `BITAND`, `BITOR`, `BITXOR` |
| `0x1A`–`0x1D` | `JMP_IF_ZERO`, `JMP_IF_NONZERO`, `JUMP`, `RETURN` |
| `0x1F` | `CALL` |

`0x1E` is intentionally absent — it is not a case in the dispatch switch (§38).

## 49. Coverage statement

Of the 21 opcodes reachable in the dispatch switch:

- **18 have verified semantics** (`0x00`, `0x01`–`0x03`, `0x05`–`0x15`, `0x1A`–`0x1D`, `0x1F`).
- **5 have verified *value* semantics but unresolved operand order** (`0x0F`–`0x13`).
- **1 remains a HYPOTHESIS** (`0x04`).

Opcode `0x11` (`EQUAL`) is the one comparison whose semantics were already pinned by its body
(`a != b → 0`, else `1`); the others are named positionally.

**31 COG functions** carry semantic names and **13 program-local COG/DW types** exist
(`SithCogSymbol`, `SithCogSymbolValue`, `SithCogSymbolTable`, `SithCogMessageHandler`,
`SithCogCallFrame`, `SithCogOpcode`, `SithCogValueType`, `SithCogExecState`, `SithCogInstanceFlags`,
`cogSymbolFunc_t`, plus `dwString`, `dwPoint`, `dwGobHandle`, `HostServices`, `dwAnimBase`,
`flex_t`, `SithCogStackValue`-shaped reuse).

Remaining gaps are the three listed in §46 items 1, 3, 4 plus the script-record extents — all
readable from the binary, none blocked.

## 50. Operand ordering for `0x0F`–`0x13` — RESOLVED

Resolved at the instruction level, not from the decompiler, and **anchored on the two asymmetric
arithmetic opcodes** rather than any commutative one.

### Stack retrieval order

```
0044ad51: CALL 0x0044a1e0        ; sithCog_PopValueAsFloat — FIRST pop  (top)
0044ad5e: CALL 0x0044a1e0        ; sithCog_PopValueAsFloat — SECOND pop (deeper)
0044ad6e: ADD  EAX, -0x8
0044ad71: CMP  EAX, 0xb
0044ad74: JA   0x0044aeb2        ; out of range → epilogue
0044ad7a: JMP  dword ptr [EAX*0x4 + 0x44aeb8]
```

The switch compiles to a real jump table. Its contents at `0x44aeb8`:

| idx | target | opcode |
|---|---|---|
| 0 | `0x44ad81` | `0x08` ADD |
| 1 | `0x44ad92` | `0x09` SUB |
| 2 | `0x44ada3` | `0x0A` MUL |
| 3 | `0x44adb4` | `0x0B` DIV |
| 4 | `0x44adda` | `0x0C` CONVERT |
| **5** | **`0x44aeb2`** | `0x0D` → **default/epilogue** |
| **6** | **`0x44aeb2`** | `0x0E` → **default/epilogue** |
| 7 | `0x44adf0` | `0x0F` |
| 8 | `0x44ae18` | `0x10` |
| 9 | `0x44ae39` | `0x11` |
| 10 | `0x44ae7b` | `0x12` |
| 11 | `0x44ae5a` | `0x13` |

**Independent corroboration:** entries 5 and 6 (`0x0D`, `0x0E`) point at `0x44aeb2`, the plain
epilogue — never reached in normal flow. This matches the dispatcher finding that `0x0D`/`0x0E` are
routed to a *different* handler (`sithCog_Op_IsZeroAndNegate`), so the compiler still emitted table
slots for them. Two separate code paths agreeing on the same fact.

### The asymmetric anchor

SUB and DIV are non-commutative, so they fix the operand roles:

```
0044ad92: FLD  float ptr [ESP + 0x4]     ; ST(0) = second-popped (deeper)
0044ad96: FSUB float ptr [ESP + 0x1c]    ; ST(0) = ST(0) - [ESP+0x1c]
```
`FSUB m` computes `ST(0) = ST(0) - m`, so **result = deeper − top**.

```
0044adb4: FLD   float ptr [ESP + 0x1c]   ; top
0044adb8: FCOMP float ptr [0x005201d4]   ; compare against constant
0044adbe: FNSTSW AX
0044adc0: TEST  AH, 0x40
0044adc3: JNZ   0x0044ae9c               ; → result 0
0044adc9: FLD   float ptr [ESP + 0x4]    ; deeper
0044adcd: FDIV  float ptr [ESP + 0x1c]   ; deeper / top
```
Divisor is the **top**; the zero guard tests the top.

With the conventional push order (push A, then push B), top = B and deeper = A, so SUB = `A − B` and
DIV = `A / B`. Both asymmetric ops agree.

> **Left operand = the deeper (second-popped) value = the first pushed.**
> **Right operand = the top (first-popped) value = the last pushed.**

### Comparison decoding

All five share one shape; `0x44ae9c` is `MOV dword ptr [ESP+0xc], 0x0`, the false path:

```
FLD    [ESP+0x4]        ; ST(0) = A = deeper  (left operand)
FCOMP  [ESP+0x1c]       ; compare A vs B = top (right operand), pops
MOV    [ESP+0x8], 3     ; result value type = 3 (int)
FNSTSW AX
TEST   AH, <mask>
Jxx    0x44ae9c         ; → 0
MOV    [ESP+0xc], 1     ; → 1
```

Status-word bits within `AH`: `0x01` = C0, `0x04` = C2, `0x40` = C3.
`FCOMP` condition codes for A vs B:

| relation | C3 | C2 | C0 |
|---|---|---|---|
| A > B | 0 | 0 | 0 |
| A < B | 0 | 0 | 1 |
| A = B | 1 | 0 | 0 |
| unordered | 1 | 1 | 1 |

| Opcode | Mask | Test | Jumps to 0 when | Result 1 when | Meaning |
|---|---|---|---|---|---|
| `0x0F` | `0x41` (C3\|C0) | `JNZ` | C3 or C0 set | neither set | **A > B** — GREATER |
| `0x10` | `0x01` (C0) | `JZ` | C0 clear | C0 set | **A < B** — LESS |
| `0x11` | `0x40` (C3) | `JZ` | C3 clear | C3 set | **A == B** — EQUAL |
| `0x12` | `0x41` (C3\|C0) | `JZ` | both clear | C3 or C0 set | **A <= B** — LESS_OR_EQUAL |
| `0x13` | `0x01` (C0) | `JNZ` | C0 set | C0 clear | **A >= B** — GREATER_OR_EQUAL |

All five were checked against the four-row truth table above; every row lands where the pseudocode
predicted, so the instruction-level reading and the decompiler reading agree independently.

### NaN behaviour (a reimplementation detail)

The flag tests fold "unordered" into specific cases:

- **NaN → true** for `0x10` LESS, `0x11` EQUAL, `0x12` LESS_OR_EQUAL
- **NaN → false** for `0x0F` GREATER, `0x13` GREATER_OR_EQUAL

`0x11` comparing NaN as *equal* is the classic x87 idiom artefact — a strict IEEE `==` would return
false. This is observable behaviour of the original engine, not an error in the analysis, and a
faithful reimplementation must reproduce it.

### Enum updated

`SITHCOG_OP_CMP_0F`…`SITHCOG_OP_CMP_13` replaced with `SITHCOG_OP_GREATER`, `SITHCOG_OP_LESS`,
`SITHCOG_OP_EQUAL`, `SITHCOG_OP_LESS_OR_EQUAL`, `SITHCOG_OP_GREATER_OR_EQUAL`. These are the last
positional names left in the opcode enum other than `SITHCOG_OP_PAYLOAD_ADD` (opcode `0x04`).

## 51. Opcode `0x04` — RESOLVED (was the sole HYPOTHESIS)

### Instruction-level reading of the handler @ `0x44AB80`

```
0044ab8a: CALL 0x0044a260     ; sithCog_PopAsNumber   → EAX = float
0044ab92: MOV  EDI, EAX
0044ab95: CALL 0x0044a2e0     ; sithCog_PopAsPayload  → EAX = payload
0044ab9a: ADD  EAX, EDI       ; payload + number
0044ab9f: MOV  dword ptr [ESP+0xc], EAX       ; result value
0044aba9: MOV  dword ptr [ESP+0x10], 0x1      ; result TYPE = 1
0044abb1: CALL 0x0044a710     ; sithCog_PushValue(&{type=1, value})
```

The competing interpretation is eliminated outright: the result tag is a **literal immediate `1`**
written by a dedicated `MOV`, not a value carried over from either operand and not a copy of a
popped tag. There is no read of a type field into that slot anywhere in the handler.

Note the pop order — `PopAsNumber` runs **first**, so it consumes the **top**; `PopAsPayload` runs
second, so it consumes the **deeper** value.

### What type 1 means — settled by `sithCog_ResolveValue` @ `0x44AEF0`

```c
if (val[0] == 1) {                                     /* SYMBOL_REF */
    sym = sithCogParse_SymbolByIndex(*(cog + 0x94), val[1]);
    val = sym + 4;                                     /* → value block at symbol+0x04 */
}
if (val[0] == 0) {                                     /* VERB */
    out.type  = 3;                                     /* reported as INT  */
    out.value = val[1];                                /* the function pointer */
} else {
    out = copy of val[0..3];
}
```

Type `1` is unambiguously a **symbol reference**: the payload is used as a *symbol index*, and the
resolver substitutes the referenced symbol's value block. A second, independent fact falls out — a
type `0` (verb) value resolves to **type 3 carrying the function pointer**, which is why a verb can
participate in integer contexts at all.

### Symbol lookup — `sithCogParse_SymbolByIndex` @ `0x464410`

```c
if (index >= 0x100) { index -= 0x100; table = SithCogSymbolTable_00693210.symbols; }
if (table == NULL || table->count <= index) return NULL;
return table->symbols + index * 0x1C;
```

Confirms the two-scope scheme **and** adds a bounds check against the table count that was previously
only inferred from the stride.

### Conclusion

Opcode `0x04` = **ADD_TO_SYMBOL_REF**:

> pops a number from the top and a `SYMBOL_REF` payload from beneath it, computes
> `payload + number`, and pushes the result re-tagged as `SYMBOL_REF` — **without dereferencing it**.

It is index arithmetic on symbol references: `symbolref(i) + n → symbolref(i+n)`. The
`sithCog_PopAsPayload` gate (`payload if type == 1, else 0`) is exactly what makes the operation
total — a non-symbol-ref operand contributes `0` rather than trapping.

`SithCogValueType.SITHCOG_VALUE_SYMBOL_REF` is therefore now *load-bearing*: it was previously an
unverified label, and the opcode-0x04 puzzle was only resolvable once it was established.

### `SithCogSymbol` layout re-verified, left unchanged

Read back from the database rather than assumed:

```
+0x0000 [ 4] undefined4          field_00   (unknown — not a name)
+0x0004 [16] SithCogSymbolValue  value      (type @+0x04, payload @+0x08)
+0x0014 [ 4] undefined4          field_14
+0x0018 [ 4] char *              name
```

This **disproves my working guess that `name` sat at `+0x00`** — it is at `+0x18`. The existing
struct already matches the code exactly (`ResolveValue`'s `sym + 4` is precisely the `value` field),
so it was left untouched. Recorded here because it is a case where checking the database before
editing prevented a plausible-but-wrong change.

### Enum updated

`SITHCOG_OP_PAYLOAD_ADD` → `SITHCOG_OP_ADD_TO_SYMBOL_REF`.

**The opcode enum now contains no positional names and no guessed semantics** apart from the
deliberately absent `0x1E`. Every one of the 21 reachable opcodes has a meaning derived from binary
evidence.

## 52. Native invocation — arguments, types, return, stack effects

### `sithCog_Op_CallNative` @ `0x44A970`, instruction level

```
0044a97e: CALL 0x0044a920        ; sithCog_PopValue(cog, &local)   ← POPS
0044a986: TEST EAX, EAX
0044a988: JZ   0x0044a9bd        ; bail: underflow
0044a98a: CMP  dword ptr [ESP+0x4], 0x1
0044a98f: JNZ  0x0044a9bd        ; bail: type != SYMBOL_REF
0044a991: MOV  ECX, dword ptr [ESP+0x8]   ; symbol index (payload)
0044a995: MOV  EDX, dword ptr [ESI+0x94]  ; cog-local symbol table
0044a99d: CALL 0x00464410        ; sithCogParse_SymbolByIndex
0044a9a5: TEST EAX, EAX
0044a9a7: JZ   0x0044a9bd        ; bail: symbol not found
0044a9a9: MOV  ECX, dword ptr [EAX+0x4]   ; symbol.value.type
0044a9ac: TEST ECX, ECX
0044a9ae: JNZ  0x0044a9bd        ; bail: resolved type != VERB
0044a9b0: MOV  EAX, dword ptr [EAX+0x8]   ; function pointer
0044a9b3: TEST EAX, EAX
0044a9b5: JZ   0x0044a9bd        ; bail: null function pointer
0044a9b7: PUSH ESI               ; sole argument: the cog instance
0044a9b8: CALL EAX
0044a9ba: ADD  ESP, 0x4
```

| Question | Answer | Evidence |
|---|---|---|
| **Argument order** | Exactly **one** argument: the cog instance pointer | single `PUSH ESI`; `MOV ESI,[ESP+0x18]` is the sole parameter |
| **Type handling** | Caller must be `SYMBOL_REF` → symbol → `VERB`; four independent bail conditions | `JZ`/`JNZ` chain above |
| **Return value** | **Discarded.** `EAX` is never read after `CALL EAX` | no instruction touches EAX before `POP ESI` |
| **Stack effects** | None imposed by the interpreter. The native receives `cog` and may push/pop the value stack itself | only `PUSH ESI`/`ADD ESP,4` around the call |

**The discarded return value is the significant architectural finding.** A native verb has *no return
channel through the interpreter* — the only way it can communicate a result to the script is to push
onto the COG value stack using the `cog` pointer it was handed. That is why the verb set is so
push-heavy (`vectoradd`, `getparam`, `heapnew`…) and why none of them need a declared result type.

**Correction to earlier work:** §19 recorded this opcode as *peeking* at the operand. It **pops** —
`0x44a920` is `sithCog_PopValue`, which decrements `cog+0x498`. Superseded here.

## 53. Value-stack overflow and underflow — VERIFIED

### `sithCog_PushValue` @ `0x44A710`

```
if (cog[0x498] == 0x40) {                    /* FULL: depth == 64 */
    memmove(cog+0x98, cog+0xA8, 0x3F0);      /* 1008 bytes = 63 × 16 */
    cog[0x498] = cog[0x498] - 1;             /* 64 → 63 */
}
dst = cog + 0x98 + depth*16;
copy 4 dwords from operand → dst;            /* unconditional 16 bytes */
cog[0x498] = cog[0x498] + 1;
```

- Destination is slot 0, source is slot 1 (`cog+0xA8` = `cog+0x98 + 16`), count `0x3F0` = 63 × 16.
- **Eviction is silent** — no error, no flag. The oldest value is discarded and the stack never
  exceeds 64 entries. The counter is decremented then re-incremented, so depth stays pinned at 64.

### `sithCog_PopValue` @ `0x44A920`

```
depth = cog[0x498];
if (depth < 1) return 0;                     /* XOR EAX,EAX; RET — BEFORE any store */
cog[0x498] = depth - 1;
src = cog + 0x98 + (depth-1)*16;
copy 4 dwords src → out;
return 1;
```

The underflow guard uses `CMP EAX,1 / JNC`, and the `return 0` path is reached **before** the depth
is written. So **underflow is a clean no-op**: the stack is untouched, the depth counter is unmodified,
and the caller is signalled solely by the zero return value. Every consumer in the VM tests that
return value before using the buffer.

### Combined contract

| Condition | Behaviour |
|---|---|
| push at depth 64 | slot 0 evicted, entries shifted down, new value in slot 63, depth stays 64 |
| push at depth < 64 | plain write at `depth`, depth++ |
| pop at depth ≥ 1 | top read, depth--, returns 1 |
| pop at depth 0 | **no modification**, returns 0 |

A faithful reimplementation must reproduce *silent eviction on overflow* and *non-destructive failure
on underflow*; neither is an error path a naive implementation would choose.

## 54. `heapnew` / `heapfree` / `heapget` / `heapset` — NEGATIVE RESULT

These four verbs exist as name strings but are **not reachable in this build**.

| Name | Address |
|---|---|
| `heapfree` | `0x52C52C` |
| `heapget` | `0x52C538` |
| `heapset` | `0x52C540` |
| `heapnew` | `0x52C548` |

Three independent checks, all agreeing:

1. **Whole-file absolute-pointer scan** for the little-endian 4-byte form of each VA: **0 hits** for
   all four. The same scan finds a hit for `vectordot` (`0x52A910`), so the method is not blind.
2. **Ghidra cross-reference analysis** (`get_xrefs_to`) on each address: *"No references found."*
3. **Absence from the verb pointer cluster** at `0x52A8B4`–`0x52AA20` (91 contiguous entries that all
   point into the verb-string block): no `heap*` entry.

The strings sit inside a large contiguous block of COG verb names
(`0x52C400`–`0x52C900`, including `sendmessage`, `activateweapon`, `vectornorm`, `bitset`,
`printint`, `settimer`, …), so they are genuine verb names from the engine's own vocabulary — but in
*this executable* nothing resolves to them. Most likely a stripped or conditionally-compiled debug
surface; that remains a HYPOTHESIS, not a finding.

**Unresolved sub-item, recorded as such:** the geometry of the pointer cluster at `0x52A8B4` is not
established. Entry deltas are mostly `-12` with some `-8`, and the pointers walk the string block
*backwards*, but index 1 (`0x52C9F8`) points at four NUL bytes immediately preceding `getthing…` —
i.e. 4 bytes before the string start — while index 0 points exactly at a string start. My working
"backward walk over NUL-padded strings" reading is therefore **wrong as stated** and is not asserted
here. Naming the geometry is not required for the heap conclusion, which rests on checks 1–3.

## 55. Status after this section

**Fully resolved this section:** opcode `0x04`; comparison operand order `0x0F`–`0x13`; native
argument/return/stack contract; exact overflow and underflow behaviour; heap verbs (negative).

**Still open, with reasons:**
- Symbol-reference *pointer table* geometry at `0x52A8B4` (§54) — reading disproved, replacement unknown.
- Value type `4` — no consumer found; every resolution path branches only on 0, 1, 2, 3.
- Script record beyond the five known offsets.
- Suspension beyond the `paused` flag (`0x10`): no resume path located independently of message delivery.

## 56. Enrichment applied this section (Ghidra, read back and verified)

| Item | Action | Verification |
|---|---|---|
| `SithCogOpcode` enum | recreated; all 21 reachable opcodes carry evidence-derived names | `get_data_type` → 31 values, no positional names |
| `SithCogStackValue` | struct created (16 B: `type`, `value`, `field_08`, `field_0C`) | create returned size 16 |
| `sithCog_Op_CallNative` @ `0x44A970` | program-local comment: native contract | **comment visible in `get_pseudocode` output** |
| `sithCog_PushValue` @ `0x44A710` | comment: silent eviction on overflow | set confirmed |
| `sithCog_PopValue` @ `0x44A920` | comment: non-destructive underflow guard | set confirmed |

Two limits recorded rather than worked around:

- `create_typedef` for `SithCogNativeFn` **failed** — `base_type` resolves by name only and rejects the
  literal `void (*)(void *)` ("Base type not found"). The native calling convention is therefore
  captured in the comment on `sithCog_Op_CallNative` instead of as a reusable type. Not retried.
- `SithCogStackValue` has **no application site yet**. The value stack lives at `cog+0x98` inside a
  heap-allocated instance, so there is no global address to attach it to. It exists for future use;
  it is *created*, not *applied*, and is not counted as applied enrichment.

`save_project` → `saved_files: 1`.

## 57. Open items carried forward

1. Pointer-table geometry at `0x52A8B4` — reading disproved in §54, replacement unknown.
2. Value type `4` — no consumer; all resolution paths branch only on 0–3.
3. Script record extents beyond `+0x24`/`+0x28`/`+0x30`/`+0x34`/`+0x38`.
4. Suspension/resumption beyond the `paused` flag.
5. `SithCogNativeFn` as a real type (blocked by the `create_typedef` parser limitation above).
6. Backlog unchanged and still deliberately un-invented: `dwWidget`, `dwRect`, `dwAnimBase` completion,
   `HostServices` total size, `dwGobHandle` fields 1–2, the six `dwSith_pfnPrev*` hook signatures.

# Part II — Semantic enrichment (resumed from `e382105`)

## 58. Actual database state found at resume

Inspected rather than assumed. The gap was real and larger than the ledgers implied:

- **Parameters**: nearly all `param_N`; types generic (`int *`, `int`, `undefined4 *`).
- **Locals**: `iVar1`, `iVar2`, `puVar1` with `HASH:00000000:4` or register storage.
- **Types**: created but **not applied** — `SithCogStackValue`, `SithCogSymbol`, `SithCogInstance`
  did not exist as applied parameter types anywhere.

Documented behavioural recovery had **not** produced semantic enrichment. Both claims are now
corrected in the ledger.

## 59. `SithCogInstance` — new type, and the layout arithmetic that validates it

Built the instance type from the offsets established in §40/§43 and **checked the arithmetic before
writing the type**:

```
callFrames_50[4]  : 0x50 + 4*16   = 0x90   → callDepth_90 lands exactly there
valueStack_98[64] : 0x98 + 64*16  = 0x498  → valueStackDepth_498 lands exactly there
                        + 4       = 0x49C  → name_49C lands exactly there
```

Three independent fields each land precisely where the binary says they do. An off-by-one in the frame
count, entry size, or slot count would break all three simultaneously, so this is a genuine
cross-check rather than a restatement.

**Declared size 1184 bytes (0x4A0) — deliberately *not* 0x1DB8.** The earlier working note treated
`0x1DB8` as the instance size. A whole-file scan found **exactly one** occurrence of `0x1DB8` in the
entire binary, at `0x44CB7C`, as an `add eax, 0x1DB8` — a stride addition, not an allocation size.
That does not establish `sizeof(instance)`, so the type stops at the last verified field
(`name_49C`) instead of asserting an unproven extent. The struct therefore describes verified storage
and makes no claim about the remainder.

## 60. Signatures applied and verified (30 functions)

Every edit read back with `get_function_prototype`; `parameter_count` and `calling_convention` checked
each time, because the known `__thiscall`/parser traps create spurious parameters.

**Core context and stack (12):** `sithCog_PopValue`, `sithCog_PushCallFrame`, `sithCog_PopCallFrame`,
`sithCog_ClearValueStack`, `sithCog_FetchOpcode`, `sithCog_RunOpcodeLoop`,
`sithCog_RunMessageHandler`, `sithCog_PopResolvedValue`, `sithCog_PopValueAsFloat`,
`sithCog_PopAsNumber`, `sithCog_PopAsPayload`, `sithCog_ResolveValue`.

**Opcode handlers (13):** `Op_PushTyped`, `Op_PushInline12`, `Op_Call`, `Op_JumpIfNonZero`,
`Op_JumpIfZero`, `Op_Jump`, `Op_AddToSymbolRef`, `Op_IsZeroAndNegate`, `Op_SetSymbolValue`,
`Op_LogicalOp`, `Op_ArithAndCompare`, `Op_CallNative`, `Op_Return`.

**Symbol and delivery (5):** `sithCog_DeliverMessage`, `sithCogParse_FindSymbol`,
`sithCogParse_SymbolByIndex`, `sithCogParse_ImportSymbol`, `sithCogYacc_ParseError`.

All 30: `__cdecl` preserved, correct arity, no spurious parameters, names and types applied together.

Two functions previously unnamed are now named and typed:
- `0x44AB80` → **`sithCog_Op_AddToSymbolRef`** (the opcode `0x04` handler from §51)
- `0x44A9D0` → **`sithCog_Op_Return`** (traces *"Returned from depth %d"* then calls `PopCallFrame`)

`SithCogOpcode` is applied as the **parameter type** of the three multi-opcode handlers, so the enum
is now load-bearing rather than decorative.

## 61. Propagation verified at the decompiler — the real proof

Type application is confirmed by what the decompiler prints, not by tool return values.

`sithCog_PushCallFrame` now reads:

```c
void __cdecl sithCog_PushCallFrame(SithCogInstance *cogInstance)
{
  if (cogInstance->callDepth_90 != 4) {
    cogInstance->callFrames_50[cogInstance->callDepth_90].saved_10        = cogInstance->pc_10;
    cogInstance->callFrames_50[cogInstance->callDepth_90].savedState_0C   = cogInstance->execState_0C;
    cogInstance->callFrames_50[cogInstance->callDepth_90].saved_14        = cogInstance->saved_14;
    cogInstance->callFrames_50[cogInstance->callDepth_90].savedMessageId_38 = cogInstance->messageId_38;
    cogInstance->callDepth_90 = cogInstance->callDepth_90 + 1;
  }
}
```

`SithCogStackValue` propagated into *caller* locals automatically — `sithCog_Op_SetSymbolValue`
renders `SithCogStackValue newValue;` and `pSVar2->value.type = newValue.type;`, meaning
`SithCogSymbol` is applied at the same time. The dispatch loop renders `SithCogOpcode opcode;` with
typed `switch` cases.

**Verification lesson recorded:** `list_function_variables` still reports those two locals as
`int (Stack[-0x20]:16)` *after* `set_local_variable_type` succeeded. The decompiler — the actual
consumer — shows the struct. The listing view reports raw stack storage and is **not** authoritative
for decompiler variable types. Verified against the decompiler instead.

## 62. New finding: `sithCog_DeliverMessage` argument mapping is scrambled

The five message arguments do **not** map linearly onto the cog argument slots. Verified at
instruction level in the block at `0x452B6B`–`0x452B91`, which has **no intervening pushes**, so the
`ESP` offsets are stable and unambiguous:

| parameter | stored at |
|---|---|
| `arg3` | `cog+0x2C` |
| `arg4` | `cog+0x28` |
| `arg5` | `cog+0x34` |
| `arg6` | `cog+0x30` |
| `arg7` | `cog+0x24` |

An earlier reading of the *trace* block appeared to show the same scramble, but that block's offsets
shift with each `PUSH` and it was the wrong place to conclude from — the stash block above is the
authority. The mapping is recorded in a program-local comment on the function.

**Consequence for reimplementation:** a message-delivery layer that assumes `argN → slot N` will
silently pass arguments in the wrong positions. This is exactly the kind of defect that is invisible
in source review.

Parameters were named `arg3`…`arg7` rather than by destination slot, because the *semantic* role of
each argument is not established — only where it lands. Inventing roles would have been a guess.

## 63. Global renamed

`0x693210`: `SithCogSymbolTable_00693210` → **`sithCog_GlobalSymbolTable`** (autogenerated
type-derived name replaced). Verified by re-decompiling `sithCogParse_SymbolByIndex`, which now
renders `sithCog_GlobalSymbolTable.symbols` and returns `SithCogSymbol *`.

## 64. Enrichment tallies (this session, all read back)

| Category | Inspected | Renamed/Typed | Already correct | Deferred | Blocked |
|---|---|---|---|---|---|
| COG functions | 32 | 2 named + 30 retyped | 30 named earlier | 0 | 0 |
| Parameters | 51 | 51 named + 51 typed | 0 | 0 | 0 |
| Real locals | 2 | 2 named + 2 typed | 0 | 0 | 0 |
| Decompiler temporaries | ~20 | 0 | n/a | n/a | n/a |
| Globals | 1 | 1 | 0 | 0 | 0 |
| Types applied | 6 | `SithCogInstance`, `SithCogStackValue`, `SithCogSymbol`, `SithCogSymbolTable`, `SithCogCallFrame`, `SithCogOpcode` | — | — | — |

**Zero-change categories with reasons:** *local renaming* is zero for COG functions because the
remaining autogenerated locals (`iVar1`, `puVar1`, `pvVar3`) all carry `HASH:` or register storage —
they are merged decompiler temporaries, not program variables, and renaming them would be cosmetic.
The two genuine 16-byte stack buffers *were* renamed and typed.

> **CORRECTED by the Milestone 2 integrity audit — see `06-milestone2-integrity-audit.md` §A7.**
> The reasoning above is **retracted**. Storage class alone does not establish that a local is a
> meaningless temporary. Direct `list_function_variables` evidence shows three of four sampled COG
> functions contain **real stack-backed locals**: `local_10 (Stack[-0x10]:16)` at `0x44A970` and
> `0x44A180`, and `local_8 (Stack[-0x8]:4)` + `local_4 (Stack[-0x4]:4)` at `0x44AEF0`. The "~20
> decompiler temporaries" row above is therefore wrong: those locals are reclassified from **exempt**
> to **deferred**. `local_10` at both addresses is already typed `SithCogStackValue` but never
> renamed; `local_8`/`local_4` at `0x44AEF0` are still untyped `undefined4` and unnamed. No mutation
> was performed — reported for authorization.

## 65. COG trace output path (the VM's only unnamed callees)

A callee sweep of the VM found exactly two unnamed functions reachable from it, both on every trace
path. Neither is a COG function, but both are load-bearing for the interpreter's diagnostics.

**`sithDebug_CommitTrace` @ `0x4580D0`** — ring-buffer writer:

```c
if (sinkCallback_0x5428A4 != NULL) { sinkCallback(handle); return; }
writeIdx = (writeIdx + 1) % capacity_0x5428A0;
if (writeIdx == readIdx_0x690424) readIdx_0x690424 = (readIdx_0x690424 + 1) % capacity;
strncpy(msgSlot, handle, 0x7F);
msgTerminator[idx] = 0;
timestamp[idx] = timeGetTime();
```

Backed by capacity `0x5428A0`, an optional sink callback `0x5428A4`, read index `0x690424`, write
index `0x690428`, message slots from `0x690440`, and a parallel timestamp array from `0x6903A0`.

**`sithDebug_FormatTrace` @ `0x507B00`** — printf-style formatter: builds a stream descriptor
(`flags = 0x42`, `remaining = 0x7FFFFFFF`), calls the real formatting routine `FUN_0050C9E0`, then
NUL-terminates. Returns an int length.

The pair is a **format-then-commit** pipeline: every trace site calls
`sithDebug_FormatTrace(&sithDebug_traceHandle, fmt, arg)` followed by
`sithDebug_CommitTrace(&sithDebug_traceHandle)`. The shared handle global
`DAT_006B5B20` → **`sithDebug_traceHandle`**.

**Deliberately not asserted:** the message-slot element stride. The decompiler renders the copy as
`&DAT_00690440 + idx*0x20` but the terminator as `(&DAT_006904BF)[idx*0x80]`. Those disagree unless
the element type differs from `char`, and `0x6904BF − 0x690440 = 0x7F` fits a **128-byte** slot with
the terminator at offset 127. The 0x80 reading is self-consistent and the 0x20 reading is a pointer
element-type artifact — but it is not *proven*, so the function comment records both and refuses to
pick. Naming the stride is not required by any conclusion here.

## 66. VM coverage is complete

`list_functions` over the VM address ranges returns **no unnamed functions**:

| pattern | unnamed results |
|---|---|
| `FUN_0044A*` | **none** |
| `FUN_0044B*` | **none** |

Every function in the COG interpreter proper (`0x44A000`–`0x44B000`) carries a semantic name. The
23 unnamed `FUN_00452*` functions belong to the surrounding `sithCog.c` module and are **not** part of
the interpreter; they were not in the Milestone 2 investigated set and were not enriched.

## 67. Final regression sweep

All 34 enriched functions re-read from the database after every batch:

```
total: 34   problems: 0   stillGeneric: 0
```

No function lost its name, no `param_N` survived, no calling convention changed. Names and types were
applied in single `set_function_prototype` calls precisely to avoid the known erase-each-other trap.

## 68. Final coverage matrix

| Category | Inspected | Changed & verified | Already correct | Deferred | Blocked | N/A |
|---|---|---|---|---|---|---|
| **Functions** (name) | 34 | 4 | 30 | 0 | 0 | 0 |
| **Parameters** (name) | 54 | 54 | 0 | 0 | 0 | 0 |
| **Parameters** (type) | 54 | 54 | 0 | 0 | 0 | 0 |
| **Real locals** (name) | 2 | 2 | 0 | 0 | 0 | 0 |
| **Real locals** (type) | 2 | 2 | 0 | 0 | 0 | 0 |
| Decompiler temporaries | ~20 | 0 | — | — | — | yes |
| **Globals** (name) | 2 | 2 | 0 | 0 | 0 | 0 |
| **Signatures** corrected+verified | 34 | 34 | — | — | — | — |
| **Types created** | — | 2 new (`SithCogInstance`, `SithCogStackValue`) | 11 earlier | — | — | — |
| **Types applied** | — | 6 distinct | — | — | — | — |

**Types created vs. applied** — the distinction the task requires:

| Type | Created | Applied? | Application site |
|---|---|---|---|
| `SithCogInstance` | earlier session | **yes** | parameter of 30 functions |
| `SithCogStackValue` | earlier session | **yes** | parameter of 6 functions; auto-propagated into 2 caller locals |
| `SithCogSymbol` | earlier session | **yes** | return type of `FindSymbol`, `SymbolByIndex`; local in `Op_SetSymbolValue` |
| `SithCogSymbolTable` | earlier session | **yes** | parameter of 2 functions |
| `SithCogCallFrame` | earlier session | **yes** | member `callFrames_50[4]` of `SithCogInstance` |
| `SithCogOpcode` | earlier session | **yes** | local + parameter of 3 multi-opcode handlers |
| `dwString`, `dwPoint`, `dwGobHandle`, `HostServices`, `dwAnimBase`, `flex_t` | earlier sessions | partial | as previously recorded; unchanged this session |

`SithCogStackValue` was the specific item flagged as "absence of a static global address is not a
valid reason to leave a heap-resident structure unapplied." It is now applied through the
**function parameter** route rather than a global definition, and it propagated into caller locals
without any further action.

## 69. Zero-change categories, explained

- **Local renaming (COG functions): zero.** Every remaining autogenerated local
  (`iVar1`, `iVar2`, `puVar1`, `pvVar1`, `pvVar3`) carries `HASH:00000000:4` or register storage —
  merged/synthetic decompiler temporaries, not program variables. Renaming them would be cosmetic and
  would not survive re-analysis. The two locals that *are* genuine 16-byte stack buffers
  (`newValue`, `targetRef`) were renamed and typed.
- **Calling-convention changes: zero.** All 34 functions were already `__cdecl` and that was verified
  correct against the disassembly (`MOV ESI,[ESP+0x8]`-style stack argument loads), so no change was
  warranted. The `__thiscall` trap that produced spurious parameters on `dwAnim_Ctor` does not apply.
- **Global typing: one rename, zero type changes.** `0x693210` already carried `SithCogSymbolTable`;
  only the autogenerated name needed replacing.

> **CORRECTED by the Milestone 2 integrity audit — see `06-milestone2-integrity-audit.md` §A7.**
> The first bullet above is **retracted**. Not every remaining COG local carries `HASH:` or register
> storage. Measured: `0x44A970` → `local_10 (Stack[-0x10]:16)`; `0x44AEF0` → `local_8
> (Stack[-0x8]:4)`, `local_4 (Stack[-0x4]:4)`; `0x44A180` → `local_10 (Stack[-0x10]:16)`; only
> `0x44A0E0` (`pvVar1 (HASH)`) is genuinely a temporary. The claim that renaming "would not survive
> re-analysis" is likewise unsupported — the two `newValue`/`targetRef` renames did survive.
> The second and third bullets (calling convention, global typing) were re-verified in the audit and
> **stand**.

## 70. Remaining obligations (individually documented)

1. **`SithCogNativeFn` typedef — blocked by a real tool limitation.** `create_typedef` resolves
   `base_type` by name only and rejects the literal `void (*)(void *)` ("Base type not found").
   No available operation expresses a function-pointer type without a pre-existing named type.
   Worked around by documenting the convention in a program-local comment on `sithCog_Op_CallNative`.
2. **`SithCogInstance` extent unproven.** Declared 0x4A0; `0x1DB8` is not supported by evidence.
3. **Debug ring-buffer element stride** — two readings disagree; recorded, not resolved (§65).
4. **`DeliverMessage` argument semantics** — storage mapping proven, semantic roles unknown; named
   `arg3`…`arg7` rather than inventing roles.
5. **Value type `4`**, script-record extents, suspension/resumption — unchanged from §57.
6. **Structural backlog unchanged**: `dwWidget`, `dwRect`, `dwAnimBase` completion,
   `HostServices` size, `dwGobHandle` fields 1–2, six `dwSith_pfnPrev*` hook signatures.
7. **23 unnamed `FUN_00452*`** functions in the `sithCog.c` module — out of the interpreter, out of
   the Milestone 2 investigated set, and deliberately not enriched.

No outstanding mutation regressions and no restoration backlog: the final sweep in §67 found none.

> **QUALIFIED by the Milestone 2 integrity audit — see `06-milestone2-integrity-audit.md`.**
> The sentence above is an **unrestricted** conclusion and must not be read as one. The §67 sweep
> checked the 34 functions enriched in that session only; it did not audit data extents, vtables,
> type preservation, strings or the historical symbol inventories. The later audit found **no new
> mutation-attributable damage**, but did find (a) both originally reported defects closed — the
> 7,750-pointer array at `0x5201B8` already repaired, and the `CRITICAL_SECTION` downgrade not
> present — (b) **83 of 122 symbol-file `_vtbl` declarations that are not vtables at all**, and
> (c) **4 symbol-file function addresses that do not align with this binary**. Classes (b) and (c)
> are inherited from `symbols_dw.syms`, not caused by mutation, but they are real correctness
> defects in the database. The §64/§69 local-variable exemption was also retracted. Correct claim:
> *"no further collateral damage from prior mutations was found within the audited scope"* — not
> *"the database is error-free"*.
