# Research Roadmap — DroidWorks / Sith Engine

Prioritized next steps derived from actual evidence gathered so far. This
document is **revisable**; changes are recorded in §7.

## 1. Where the evidence points

Three facts from this milestone determine priority:

1. **`symbols_dw.syms` is verified accurate** for this build (5 independent
   channels). This unlocks ~1319 named functions immediately — a large, cheap
   gain that has been banked.
2. **The binary carries no debug information** (PE `LINE_NUMS_STRIPPED |
   LOCAL_SYMS_STRIPPED`, no PDB). Everything must come from disassembly and
   reference correspondence.
3. **The COG native-registration table is the highest-yield anchor**: it binds
   observable string literals to function addresses, recovering names *and*
   contracts simultaneously. ~34 DW verbs were recovered this way.

## 2. Priority queue

### P1 — Apply the remaining symbol-file data (low risk, high value)

- Apply the 207 data symbols from `symbols_dw.syms`, starting with the vtables
  (`dwAnim_vtbl`, `dwWidgetGroup_vtbl`, …). The mechanism is proven:
  `dwAnim_vtbl` was independently validated (20/20 slots resolve).
- Apply the 41 symbols from `symbols_static_dw.syms`.
- **Why first:** it is mechanical, already-verified data, and vtable naming
  immediately improves decompiler output for every virtual call site.
- **Risk:** low. Labels/types at data addresses; no instruction changes.

### P2 — Establish the parameter/local mutation gate (unblocks a whole category)

Currently **zero** parameter and local work has been done, and the capability is
untested. Required sequence:

1. Snapshot `dwAnim_Ctor`'s current prototype (6 params, `param_1`…`param_5`).
2. Apply a `set_function_prototype` with the verified named signature
   `(dwRect* pRect, const char* pFilename, int msgCode, uint8 bLoop, float fps)`.
3. **Read back every parameter name, ordinal, type, and storage** — especially
   names *not* targeted.
4. Determine whether names survive; if not, attempt bounded restoration.
5. Only then generalise.

The verified target signature is already documented, so this is a well-defined
experiment rather than open-ended research.

**Why it matters:** without it, every one of the 1000 newly-named functions
still has anonymous, mistyped parameters. Names alone are not completed
enrichment.

### P3 — Recover core structures (unblocks typing)

Order by dependency, tracing field accesses rather than guessing layouts:

1. `dwString` — used at `dwAnim+0x30`; init `FUN_00442ac0`, assign
   `FUN_00442b50`, free `dwString_Free`. Small, well-bounded, high reuse.
2. `dwWidget` — base of the large GUI hierarchy; vtable has 18+ slots.
3. `dwWidgetGroup` (`dwWidgetGroup_vtbl @0x51E0C0 void*[18]`).
4. `dwAnimBase` / `dwAnim` — offsets `0x1c`–`0x3c` already binary-verified.
5. `SithCogSymbolTable` / `SithCogSymbol` / `SithCogSymbolValue` — role known
   from `sithCog_RegisterFunction`; needed for COG work.

**Discipline:** create program-local structures only; verify size/packing against
actual accesses; never force a type onto uncertain storage.

### P4 — COG execution model (largest unknown)

Nothing is yet established about opcodes, bytecode encoding, or the execution
stack. Steps:

1. Locate the COG interpreter loop (candidate: a dispatcher over an opcode
   table; look for the `Cog %s: execution started.` / `Returned from depth %d`
   diagnostics as xref anchors).
2. Recover the opcode table and instruction encoding.
3. Compare against OpenJKDF2 `src/Cog/sithCogExec.c` and `cog.y`/`cog.l` —
   **as a comparison only**, with the binary authoritative.
4. Determine whether DW modified the grammar or only added natives.

### P5 — Resource layer (R3)

Anchors already found: `stdGob_LoadEntry @0x502740`, `stdGob_FileOpen
@0x502AF0`, `dwGob_IsGobPath @0x414EA0`, `dwGob_Startup @0x414EC0`,
`dwGob_Open @0x415130`, `Error: Bad version %d for gob file`, and the GOB name
list at `0x527BA8`.

1. Recover the GOB header format and version constant.
2. Parse `dwMin.gob` (smallest, 12.9 MB) as the reference archive.
3. Establish search precedence across the four GOBs.
4. Document the format independently of any existing parser.

### P6 — Bidirectional call-graph traversal (ongoing)

Not yet performed systematically. Required by protocol and genuinely useful:
it converts the flat 1000-function rename set into an understanding of
subsystem boundaries and initialization order.

- Seed from `dwMain_Run` (`0x41B250`) and `inits_Startup` (`0x411560`).
- Traverse callers *and* callees; maintain a persistent worklist.
- Classify boundaries: CRT/library code is a legitimate stopping point.
- Track seed/discovered/visited/enriched/deferred/blocked per node.

## 3. Explicit non-goals

- **Do not** rename CRT/library functions to inflate coverage. 2160 `FUN_`
  names remain, most being library code; naming them proves nothing.
- **Do not** apply speculative structures, enums, or types to reach a coverage
  target.
- **Do not** treat OpenJKDF2 as authoritative over the binary.
- **Do not** begin implementation. No crate layout, package names, or dependency
  choices.

## 4. Open questions (carried forward)

| Question | Area | Status |
|---|---|---|
| Exact MSVC version | R2 | UNKNOWN — linker field 5.2 is not a version marker |
| SmartHeap present? | R2 | Lead **not supported** by evidence; likely incorrect |
| COG opcode set / encoding | R4 | UNKNOWN — nothing established |
| COG grammar modified for DW? | R4 | UNKNOWN — natives clearly added |
| `DAT_00693210` identity/layout | R4 | PROBABLE (COG symbol table), unverified |
| GOB format & version | R3 | UNKNOWN — anchors located |
| Renderer: 2D DirectDraw vs 3D | R5 | INFERRED 2D (no D3D import); unconfirmed |
| Sith engine revision vs JK/MOTS | R1 | UNKNOWN |
| Which `sith*` fns changed for DW | R1 | UNKNOWN |
| `aiclasses`/`sprites`/`keyframes` parsers = COG? | R4 | HYPOTHESIS: separate table parsers |
| LECSmush version | R2 | UNKNOWN |
| Droid workshop architecture (R6) | R6 | Not started; `dwWc*`/`dwPart*` names known |

## 5. Blockers

| Blocker | Impact | Mitigation |
|---|---|---|
| 318 syms addresses lack Ghidra functions | Those symbols cannot be named or commented | Create functions there (needs authorization for analysis change) or annotate nearest parent |
| No PDB / debug info | No original types or line info | Rely on `symbols_dw.syms` + disassembly |
| Parameter/local mutation untested | Whole enrichment category blocked | P2 experiment above |
| Ghidra `list_imports` truncates at 100 | Incomplete import inventory via MCP | Direct PE parse (done) |

## 6. Subsystem inventory (from verified name prefixes)

Derived from the verified symbol map; a legitimate structural signal because the
names are now binary-confirmed.

| Prefix | Functions | Layer |
|---|---|---|
| `dw` | 1268 | DroidWorks application |
| `std` | 26 | Platform abstraction (`stdBitmapRle*`, `stdDisplay`, `stdGob`, `stdColor`, `stdString`) |
| `sith` | 6 | Shared engine (`sithTime`, `sithControl`, `sithRender`, `sithSoundMixer`, `sithSoundClass`) |
| `rd` | 5 | Renderer (`rdSetRenderOptions`, `rdRaycast`, `rdModel3`) |
| `jk` | 2 | Jedi Knight inherited (`jkSmack_SmackPlay`, `jk_logtofile`) |
| other | 11 | Misc (`loads_bmp`, `inits_Startup`, `StartOpeningCutscenes`, `SmushPlay_Initialize`, `RLE_decompress_type1/2`, `rand`, `__atoi`, `Window_sub`, `FUN_004230a0_Instinct_TouchOfDeath`) |

DW-specific surface visible in names: `dwGui*` (GUI), `dwWc*` (workshop),
`dwPart*` / `dwPartNode*` (droid parts), `dwDroid*` (droid stats/view),
`dwMission*`, `dwEnding*`, `dwControlPanel*`, `dwDisplay*`, `dwAnim*`/
`dwFlicSeg*`/`dwSmushSeg*`/`dwMovie*` (video), `dwGob*` (resources),
`dwCog*` (scripting natives), `dwFont*`, `dwCursor*`, `dwCamera*`,
`dwColormap*`, `dwConfFile*`, `dwConsole*`, `dwLaser*`.

**Caution:** these are *names*, not verified architecture. The prefix histogram
shows DW is ~96% of named functions, but the boundary between "DW application"
and "modified engine" is **not** established by naming alone.

## 7. Roadmap revision log

| Date | Change | Rationale |
|---|---|---|
| Initial | P1–P6 as listed | Derived from milestone-1 evidence: verified symbol map, no debug info, high-yield COG anchor |
| Initial | SmartHeap lead downgraded | Static evidence contradicts it; recorded as a correction rather than dropped |
| Initial | Parameter/local work sequenced *after* data symbols | Capability untested; avoid destructive prototype edits before the name-preservation gate is established |