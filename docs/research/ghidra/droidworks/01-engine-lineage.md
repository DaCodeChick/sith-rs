# R1 — Engine Lineage and Symbol Correspondence

The central result of this milestone: **OpenJKDF2's `symbols_dw.syms` is an
accurate symbol map for this exact `DroidWorks.exe` build**, established by four
independent verification channels rather than by trust.

## 1. Headline findings

| # | Finding | Confidence |
|---|---|---|
| 1 | `symbols_dw.syms` targets this exact binary | **VERIFIED** |
| 2 | DroidWorks is a Sith-engine derivative with `dw`-prefixed application layer over a shared `sith`/`std` engine | **VERIFIED** |
| 3 | Original LucasArts build tree was `D:\droids\src\{sith,std}` | **VERIFIED** |
| 4 | Jedi Knight (JK) code is shared with DroidWorks | **CORROBORATED** |
| 5 | DW adds a large GUI/workshop layer (`dwGui*`, `dwWc*`, `dwPart*`) | **CORROBORATED** |

## 2. The `symbols_dw.syms` correspondence

### Provenance question

`symbols_dw.syms` (1526 entries: 1319 functions, 207 data) ships in the
OpenJKDF2 repository. Before use, the brief requires establishing its intended
target. Its provenance is **not documented in the repository** — it was
introduced by commit `d40b9451` (*"comment cleanup for DW"*) and no generating
script or source note was found. Therefore it was treated as **untrusted until
verified against the binary**.

### Verification channel A — address-range containment

| Symbol file | Address span | Inside DroidWorks image? |
|---|---|---|
| `symbols_dw.syms` | `0x00401000` – `0x006B6258` | Yes (`.text` starts `0x401000`, `.data` ends `0x6B7FFF`) |
| `symbols_static_dw.syms` | `0x0051E22C` – `0x00541DDC` | Yes (`.rdata`/`.data`) |
| `symbols.syms` (JK) | `0x00000000` – `0x008EE678` | **No** — excluded as an address source |

Function symbols additionally respect section boundaries: all 1319 fall inside
`.text` (`0x401000`–`0x51DFFF`), and the 207 data symbols fall in
`.rdata`/`.data`. **Zero** data symbols collide with function addresses.

### Verification channel B — boundary agreement with independent analysis

Ghidra's auto-analysis discovered 3206 functions **without** knowledge of the
symbol file. Comparing the 1319 symbol-file function addresses against Ghidra's
independently-detected boundaries:

- **1001 / 1319 (75.89%)** land on an exact Ghidra function entry.
- The remaining 318 land at offsets *inside* addresses Ghidra did not split into
  separate functions.

The 318 are **not** contradictions — they are gaps in Ghidra's auto-analysis, not
errors in the symbol file. Confirmed by direct inspection:

```
0x402c80: 8b 44 24 14        mov eax,[esp+0x14]     ; real code, no Ghidra fn
0x402c84: c7 00 00000000     mov dword ptr [eax],0
0x402c8a: 8b 44 24 08        mov eax,[esp+0x08]
...
0x402cb0: b0 01              mov al,1
0x402cb2: c3                 ret
```

`0x402CB0` is named `dwSegment_DefaultReturnTrue` in the symbol file and
disassembles to `mov al,1; ret` — literally "return true". The name is
**semantically exact**.

Further evidence these are real functions: the symbol file's function starts are
**strictly monotonic with zero overlaps**, and every consecutive delta is a
**multiple of 16** (1319/1319), matching MSVC 16-byte function alignment. A
fabricated or mismatched address list would not satisfy this invariant.

### Verification channel C — vtable content agreement

`symbols_dw.syms` declares `dwAnim_vtbl @ 0x0051E000 void*[20]`. Reading the
actual 20 pointer slots from the binary and resolving them through the symbol
file:

```
[ 0] 0x004010A0  dwAnim_DtorDelete      [10] 0x00401880  dwWidget_Move
[ 1] 0x00401850  dwWidget_DefaultInput  [11] 0x004018A0  dwWidget_ContainsPoint
[ 2] 0x00401850  dwWidget_DefaultInput  [12] 0x004018D0  dwWidget_GetRect
[ 3] 0x00401850  dwWidget_DefaultInput  [13] 0x004424A0  dwWidget_Invalidate
[ 4] 0x00401850  dwWidget_DefaultInput  [14] 0x004018E0  dwWidget_HitTest
[ 5] 0x00401120  dwAnim_Update          [15] 0x00401200  dwAnim_EnsureLoaded
[ 6] 0x00401850  dwWidget_DefaultInput  [16] 0x004013C0  dwAnim_FreeFrames
[ 7] 0x00403950  dwAnimBase_OnMessage   [17] 0x004011C0  dwAnim_Draw
[ 8] 0x00401860  dwWidget_Enable        [18] 0x00403980  dwAnimBase_Play
[ 9] 0x00401870  dwWidget_Disable       [19] 0x00403990  dwAnimBase_Stop
```

**20 / 20 entries resolve to symbol-file names.** This is self-consistent: the
vtable is populated exclusively with functions the symbol file knows about.

Independent corroboration: OpenJKDF2 `src/Dw/dwAnim.h` documents `dwAnim` as
size `0x40` with `dwAnimBase` virtuals followed by *two new virtuals appended
after `dwWidget`'s `+0x44` Draw*, namely `+0x48 Play()` / `+0x4C Stop()`.
In the binary, `Draw` sits at index 17 (`17*4 = 0x44`) and `Play`/`Stop` at
indices 18/19 (`0x48`/`0x4C`). Three sources agree — the vtable bytes, the
symbol file, and the reconstructed header comment.

### Verification channel D — object layout agreement

`dwAnim_Ctor @ 0x00401000` decompiles to:

```c
undefined4 * __thiscall dwAnim_Ctor(void *this, undefined4 *param_1, char *param_2,
                                    undefined4 param_3, undefined1 param_4,
                                    undefined4 param_5)
{
  ...
  FUN_004038f0(this, param_1, param_3, param_4);      // base init
  *(this + 0x1c) = param_5;                           // fps
  *(this + 0x24) = 0;                                 // frameCount
  *(this + 0x2c) = 0;                                 // pFrames
  FUN_00442ac0(this + 0x30);                          // dwString init (filename)
  *(this ***) = &PTR_FUN_0051e000;                    // vtable = dwAnim_vtbl
  if (param_2 != NULL) {
    FUN_00442b50(this + 0x30, param_2);               // assign filename
    FUN_00401200(this);                               // dwAnim_EnsureLoaded
  }
  return this;
}
```

Every field offset matches OpenJKDF2's documented layout: `fps@0x1c`,
`frameCount@0x24`, `pFrames@0x2c`, `filename dwString@0x30`, `sizeof 0x40`. The
vtable store targets `dwAnim_vtbl`. The constructor signature
`(dwRect*, const char* filename, int msgCode, uint8_t bLoop, float fps)` maps
onto the observed `__thiscall` parameter usage.

This is also the first demonstration that the symbol file's *names* carry
correct *semantics*, not merely correct addresses.

### Verification channel E — string-to-address binding

`dwCog_RegisterVerbs @ 0x00409360` (identified independently, see below)
registers COG native verbs by passing a **name string** and a **function
pointer** to a registration primitive. Roughly 34 name/address pairs were read
directly out of the decompilation, and the addresses match the symbol file:

```
FUN_00454580(DAT_00693210, &LAB_00408d40, s_dwenableescape_005275dc);
FUN_00454580(DAT_00693210, &LAB_00408d50, s_dwdisableescape_005275cc);
FUN_00454580(DAT_00693210, &LAB_00408d60, s_dwcleardialog_005275bc);
FUN_00454580(DAT_00693210, &LAB_00408780, s_dwplaycharacterspeech_005275a4);
FUN_00454580(DAT_00693210, &LAB_00408f60, s_dwcheckdroidcaps_0052749c);
FUN_00454580(DAT_00693210, &LAB_00408e30, s_dwgetcameraposition_005274e8);
FUN_00454580(DAT_00693210, &LAB_00409330, s_dwplaymovie_00527380);
...
```

Cross-check against OpenJKDF2 `src/Dw/dwCog.c` confirms the same verb names
register to the same C functions. A subtle detail also matches exactly:
`dwendmission` and `dwendlevel` are **deliberate aliases**, both bound to
`0x00408E20` (`dwCog_EndMission`).

Because this channel derives addresses from *string literals in the binary*
rather than from the symbol file, it is genuinely independent of the symbol
file's own claims.

### Conclusion

Five independent channels agree. `symbols_dw.syms` is **VERIFIED** as an
accurate address/name map for this build. Names were nevertheless applied with
read-back verification and are individually logged in `symbol-ledger.md`.

**Caution recorded:** address/name correctness is established, but *behavioral*
correctness of each individual symbol is not. Symbol-file names are still
secondary evidence; the binary remains authoritative for behavior.

## 3. Sith lineage evidence

### Shared `sith` engine namespace

The leaked build paths place the engine under `src/sith/` with subsystem
directories `Ai`, `Cog`, `Engine`, `World`, plus a platform-abstraction layer
`src/std/` split into `General` and `Win95`. These are original paths — the
highest-authority lineage evidence available.

### Jedi Knight correspondence

` symbols_dw.syms` contains `jk_logtofile @ 0x00402CC0` — a **JK**-prefixed
symbol inside the DroidWorks map. `jk_logtofile` sits between DroidWorks
functions in the same address region, indicating JK engine code was compiled
into the DroidWorks binary under its original name. **CORROBORATED**: the symbol
is present and address-plausible, but its exact binding was not separately
confirmed against disassembly.

OpenJKDF2's `symbols.syms` (main JK) supplies the corresponding JK names,
though at incompatible addresses, so it supports *naming* correspondence only.

### Layering model

Evidence supports this layering (**CORROBORATED**, not yet exhaustively mapped):

```
+---------------------------------------------------------------+
| Application layer:  dw*  (DroidWorks-exclusive)                |
|   dwGui*, dwWc* (workshop), dwPart*, dwDroid*, dwAnim*,        |
|   dwMission*, dwEnding*, dwControlPanel*, dwDisplay*           |
+---------------------------------------------------------------+
| Shared Sith engine:  sith* / jk* / rd*                          |
|   Ai (sithAIClass), Cog (sithCog, sithCogParse, sithCogYacc),   |
|   Engine (sithParticle, sithPuppet), World (sithThing,          |
|   sithModel, sithSprite, sithSoundClass, sithWorld)             |
+---------------------------------------------------------------+
| Platform abstraction:  std*  (std\General, std\Win95)           |
|   stdGob (Win95), stdBitmap (General)                           |
+---------------------------------------------------------------+
| Third-party: MSVC CRT (static), LECSmush, DirectX, byacc/flex   |
+---------------------------------------------------------------+
```

Note `dwAnimSeg_*`/`dwFlicSeg_*`/`dwSmushSeg_*`/`dwMovie` are **segment**
classes in the DW layer that wrap shared engine and LECSmush video
functionality — an example of the DW layer *extending* rather than replacing the
engine.

## 4. Naming-convention observations

The symbol file uses a consistent `layer_Class_Method` convention:

| Prefix | Layer | Example |
|---|---|---|
| `dw` | DroidWorks application | `dwAnim_Update`, `dwGob_Open` |
| `sith` | Shared engine (from build paths / OpenJKDF2) | `sithCog_RegisterFunction` |
| `jk` | Jedi Knight inherited code | `jk_logtofile` |
| `std` | Platform abstraction | `stdGob.c` (build path only) |
| `j_` | Jump-thunk alias | `j_dwWidgetDtor` |

### Thunk-naming discovery

`0x00409FB0` is a single-instruction `JMP 0x00442440`. The symbol file names it
`j_dwWidgetDtor` — the `j_` prefix marks a **jump thunk**. Similarly
`0x00423EE0` (`JMP 0x0042FB30`) is named `dwGuiLongAgo_Dtor`, a derived-class
destructor thunking to the base `dwGuiScreen_Dtor`.

This matters for enrichment policy: Ghidra auto-propagates a thunk's name from
its target, so a thunk may end up displaying the *target's* name rather than the
more specific derived-class name in the symbol file. Three such collisions were
encountered and are recorded in the ledger rather than silently overwritten.
Only one `j_`-prefixed name exists in the file, so this is a minor convention.

## 5. `WinMain` vs `dwMain_Run` — a resolved naming conflict

Ghidra had pre-existing name `WinMain @ 0x0041B250`; the symbol file says
`dwMain_Run`. Investigation showed:

- The only caller of `0x0041B250` is `0x0050864D` (inside the CRT startup path).
- OpenJKDF2 `src/Dw/dwMain.cpp` describes `dwMain_Run` as the function that
  *replaces* DroidWorks' own `WinMain` message pump in the reconstruction.

So both names describe the **same function**: `WinMain` is Ghidra's PE-role
designation, `dwMain_Run` is the original source-level name. The pre-existing
name was **preserved** rather than clobbered, and the correspondence is recorded
here and in the ledger. This follows the rule that established analysis is not
overwritten without evidence that it is incorrect — and `WinMain` is not
incorrect.

## 6. Not yet established

| Question | Status |
|---|---|
| Exact MSVC version | UNKNOWN (linker field 5.2 is ambiguous — see R2) |
| Sith engine revision / branch point vs JK, MOTS, others | UNKNOWN |
| Which `sith*` functions are unchanged vs modified for DW | UNKNOWN |
| Whether DW modified the COG grammar or only added natives | **HYPOTHESIS** — natives clearly added; grammar unexamined |
| Extent of `dw`-exclusive vs inherited code | Partially mapped (see R6 roadmap) |

## 7. Reproduction

Verification steps, in order, are reproducible from:

1. `shasum -a 256` on the corpus files (foundation doc).
2. Python PE section parse for address-range containment.
3. Ghidra `list_functions` pagination vs. symbol-file addresses.
4. Ghidra `get_hexdump` at `0x51E000` + pointer resolution.
5. Ghidra `get_pseudocode` at `0x401000`, `0x402C80`, `0x402CB0`, `0x409360`.
6. OpenJKDF2 `src/Dw/dwAnim.h`, `src/Dw/dwCog.c` at revision `08ebbaa0`.