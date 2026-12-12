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

> **STATUS (Milestone 2 complete).** P1 and P2 below are **DONE** — see
> `05-milestone2-symbols-and-mutation.md`. P1 delivered 207/207 data symbols; P2 passed the
> mutation gate and 34 COG functions were enriched. The COG interpreter has since been fully
> characterised. **The integrity audit in `06-milestone2-integrity-audit.md` supersedes the vtable
> assumption in P1**: only **39 of 122** symbol-file `_vtbl` declarations are real vtables; the
> other 83 point at float/data/GUID tables. The remaining queue is in §2.1 below.

### 2.1 Current priority queue (post-audit)

| # | Action | Risk | Authorization |
|---|---|---|---|
| 1 | Rename/retype `local_8`, `local_4` @ `0x44AEF0` (`sithCogParse_SymbolByIndex`) | low | requested |
| 2 | Rename `local_10` @ `0x44A970`, `0x44A180` (already typed `SithCogStackValue`) | low | requested |
| 3 | Name the 3 remaining symbol-file functions (`0x414E50`, `0x443350`, `0x443910`) | low | requested |
| 4 | Reconcile `symbols_static_dw.syms` (41 records) — **not yet audited** | low | — |
| 5 | Re-derive the 83 mis-declared `_vtbl` entries from consumer evidence | **high** | required |
| 6 | Re-derive the 4 mis-aligned function starts (`0x4082D0`, `0x408420`, `0x422E30`, `0x443960`) | **high** | Milestone 3 |
| 7 | Complete partial structures: `HostServices` (44 B), `dwAnimBase` (40 B), `dwGobHandle` (12 B) | medium | — |

Items 1–3 are discretionary enrichment deliberately **not** performed, to keep this milestone
read-only. Items 5–6 must not proceed without independent consumer-level evidence.

### P1 — Apply the remaining symbol-file data (low risk, high value) — **COMPLETE**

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
| COG opcode set / encoding | R4 | **RESOLVED** — 31 opcodes `0x00`–`0x1F` fully characterised (`0x1E` absent); see `05-milestone2` §40–§53 |
| COG grammar modified for DW? | R4 | INFERRED — natives added; `heapnew`/`heapfree`/`heapget`/`heapset` proven **absent** |
| `DAT_00693210` identity/layout | R4 | **VERIFIED** — `sithCog_GlobalSymbolTable`, typed `SithCogSymbolTable` (16 B) |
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
| 318 syms addresses lack Ghidra functions | Those symbols cannot be named or commented | **REVISED by the integrity audit:** measured directly, only **4** `symbols_dw.syms` *function* addresses have no Ghidra function at that address (`0x4082D0`, `0x408420`, `0x422E30`, `0x443960`), and all four contain genuine x86 code — they are mis-aligned symbol addresses or code absorbed into a neighbour, not missing analysis. The 318 figure was not re-derived and its counting method is unrecorded. |
| No PDB / debug info | No original types or line info | Rely on `symbols_dw.syms` + disassembly |
| Parameter/local mutation untested | Whole enrichment category blocked | **RESOLVED** — P2 gate passed; 34 functions enriched and read back |
| Ghidra `list_imports` truncates at 100 | Incomplete import inventory via MCP | Direct PE parse (done) |
| **`symbols_dw.syms` extent errors** | 83/122 `_vtbl` declarations are not vtables; `stdBitmapRle_vtbl` carried a bogus `void*[7750]` | Treated as an untrustworthy source for extents; validate every extent against raw binary bytes before use |
| **`tools.read` 50 KB truncation** | `symbols_dw.syms` is 64,601 B — a single read silently yields 1,198/1,319 functions | Read in slices; never treat a truncated read as complete |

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
| Milestone 2 | P1 and P2 marked complete; new post-audit queue added as §2.1 | 207/207 data symbols applied; mutation gate passed; 34 COG functions enriched |
| Milestone 2 | COG opcode/encoding and `DAT_00693210` open questions closed as RESOLVED/VERIFIED | Interpreter fully characterised at `0x449FC0`–`0x44AD40`; global symbol table typed |
| **Integrity audit** | ~~only 39/122 `_vtbl` declarations are real vtables~~ **RETRACTED — 99/122 are genuine** | Part II §B1: the audit read the binary at `VA−ImageBase` instead of mapping via the PE section table; for `.text`/`.rdata` the `0xC00` delta still returned plausible in-range bytes. Corrected by validating the mapping against a known string |
| **Recovery session** | Symbol-file extent rule proven: `void*[N]` = **distance to next named symbol**, not a slot count | 119/122 `_vtbl` extents end exactly at the next symbol; `0x5201B8`+31000 = `dwCore_aFileExtNames`; overshoot slots contain the adjacent string data's ASCII |
| **Milestone 4** | **Two Milestone 3 claims proved false and corrected** (critical-section scope; basename uniqueness) | Re-measured against ground truth; both retained in the doc with annotations |
| **Milestone 4** | **Full lifecycle recovered**: entry -> WinMain -> dwMain_RunApp -> 14 gated init steps -> single-call message loop -> reverse-order teardown | `dwMain_bQuitRequested` drives termination; `dwSegment_Tick()==0` requests exit via DestroyWindow |
| **Milestone 4** | **Three-layer host-service hook chain** proven; hooks are **never restored** | `dwGob_savedDispatch` / `stdGob_hostServices` / `dwGob_savedFileOpen`+`FUN_004122D0` wrapper |
| **Milestone 4** | **No cleanup on initialisation failure** -- verified original defect | `StartOpeningCutscenes()` false skips `dwMain_ShutdownSubsystems()` entirely |
| **Milestone 4** | HostServices **type migration not performed** -- extent still unknown beyond the proven slots | Resizing to the 112-byte copy was prohibited; slots `0x00`-`0x1F`/`0x50`/`0x58`/`0x5C`-`0x6F` unattributed |
| **Milestone 3** | **GOB format fully recovered** — 5,616/5,616 directory entries validated across all four original archives | 12-byte header, version 20 only, 136-byte records `{off,size,fname[128]}`; data contiguous to EOF |
| **Milestone 3** | **No cross-archive search exists** — archives are keyed by exact directory string, 12 lazy slots | Supersedes the brief's "precedence across four archives" premise; also unobservable from data (zero duplicate basenames) |
| **Milestone 3** | Resource names are resolved by **basename**, lowercased, against a 1024-bucket hash; first entry wins on duplicates | Directory prefix is stripped at load; proven by the guarded insert and two real `dwCD.gob` duplicates |
| **Milestone 3** | `Gob` = **172 bytes** confirmed by allocation size; OpenJKDF2 struct matches field-for-field | Strong lineage evidence; also `D:\droids_src\std\Win95\stdGob.c` with line numbers off by exactly one vs OpenJKDF2 |
| **Recovery session** | 2 vtable extents corrected, 8 static arrays typed+named, 3 functions named, 6 COG locals renamed | All read back and verified; function coverage 1,311 → 1,314 / 1,319 |
| **Recovery session** | `dwPart_aAnimKeywords`@`0x52BC7C` recorded as an **interior alias**, not applied | Overlaps `dwDroidStats_aAnimNames` by 23/24 entries |
| **Integrity audit** | "318 syms addresses lack functions" revised to a measured **4**, flagged as counting-method unknown | Direct reconciliation of all 1,319 function symbols |
| **Integrity audit** | New blocker recorded: `symbols_dw.syms` extents are untrustworthy | Root cause of the `void*[7750]` defect and of the 83 mis-declared vtables |
| **Integrity audit** | §64/§69 local-variable exemption retracted; ~20 locals reclassified exempt → deferred | `list_function_variables` shows real stack-backed locals; storage class is not exemption evidence |
### Milestone 5 (in progress)

| Item | Status |
|---|---|
| Segment object model, virtual dispatch, idle-only pump, tick clock | **Done — see `09-milestone5-segment-architecture.md`** |
| Application-mode transition graph (identify the 12 `dwSegment_Ctor` call sites) | Pending |
| Vtable slots 6 and 7 attribution | Pending |
| Simulation/presentation coupling | Pending |
| Segment teardown: `Release`, `InterruptWith`, `RequestAdvance`, `PushAndAdvance`, overlay pair | Pending |
| HostServices type migration | **Carried forward — still blocked on extent**; two slots (`0x00`, `0x2C`) newly attributed |
