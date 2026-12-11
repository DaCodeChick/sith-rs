# R0 — Research Foundation

Target identity, corpus inventory, provenance, and Ghidra analysis baseline.

## 1. Active research target

| Property | Value | Evidence |
|---|---|---|
| File | `DroidWorks.exe` | Ghidra open-program list |
| Path | `/Users/schala/Downloads/Star Wars - DroidWorks/extracted/DroidWorks.exe` | Ghidra |
| SHA-256 | `b72a09c41699429118d184303a412897fb5c7f8e95ba61e4c64c4b797617e346` | `shasum -a 256` |
| Size | 1,299,968 bytes | `ls -l` |
| Format | Portable Executable (PE32) | Ghidra + PE header parse |
| Language | `x86:LE:32:default` | Ghidra program info |
| Machine | `0x014C` (i386) | PE COFF header |
| Image base | `0x00400000` | PE optional header + Ghidra |
| Address range | `0x00400000` – `0x006bafff` | Ghidra program info |
| Subsystem | 2 (GUI / Windows) | PE optional header |
| Linker version | 5.2 | PE optional header (see R2 caveat) |
| Timestamp | 1998-07-15 00:40:46 UTC (`0x35AC5F7E`) | PE TimeDateStamp |
| Sections | 5 | PE section headers |

The 1998-07-15 timestamp is consistent with the file mtimes in the corpus
(`DroidWorks.exe` 1998-07-14, `dwCD.gob` 1998-07-15) and predates the
1998 retail release. **CONFIRMED** as a shipped-build artifact.

### Section map

| Section | Virtual address | Size | Flags |
|---|---|---|---|
| Headers | `0x00400000`–`0x004003ff` | 0x400 | R |
| `.text` | `0x00401000`–`0x0051dfff` | 0x11D000 | RX |
| `.rdata` | `0x0051e000`–`0x00526fff` | 0x9000 | R |
| `.data` | `0x00527000`–`0x006b7fff` | 0x191000 | RW |
| `.idata` | `0x006b8000`–`0x006b9fff` | 0x2000 | RW |
| `.rsrc` | `0x006ba000`–`0x006bafff` | 0x1000 | R |

## 2. Ghidra analysis baseline

Discovered via `list_open_programs`, `get_program_info`,
`get_analysis_status`, `get_program_function_statistics`.

- Exactly **one** program open and active: `DroidWorks.exe`.
- Project path: `/DroidWorks.exe`.
- Auto-analysis: **complete** (`Analyzed Flag: true`, `Is Analyzing: false`).
- Functions: **3206**; total code size **1,010,087 bytes**; avg 315.1 bytes.
- Thunks: 20. External functions: 0.
- Average parameters: 1.8.

### Pre-existing analysis at session start

Only **41** functions carried non-`FUN_` names before this session: 40 were
**Ghidra FLIRT/CRT/import recognitions** that must not be clobbered, plus one
semantic name (`WinMain`) discussed in the lineage document:

`__fpmath`, `__global_unwind2`, `__local_unwind2`, `__abnormal_termination`,
`__NLG_Notify1`, `__ftol`, `_strncpy`, `_abort`, `_strrchr`, `entry`,
`__amsg_exit`, `__exit`, `_strncmp`, `_strpbrk`, `_strspn`, `_strncat`,
`__CallSettingFrame@12`, `__setdefaultprecision`, `__allmul`,
`__cintrindisp1/2`, `__ctrandisp1/2`, `__fload`, `__trandisp1/2`,
`__startOneArgErrorHandling`, `__fload_withFB`, `__allshl`, `__aulldiv`,
`__aullrem`, `_strcspn`, `__isindst`, `__exit`, plus DLL import thunks
(`KERNEL32.DLL::RtlUnwind`, `DDRAW.DLL::DirectDrawCreate`,
`DSOUND.DLL::DirectSoundCreate`, `DINPUT.DLL::DirectInputCreateA`,
`WINMM.DLL::timeGetTime`).

These are correct identifications of runtime-library code. They were left
untouched. The presence of `__NLG_Notify1`, `__abnormal_termination`, and
`__CallSettingFrame@12` is itself evidence of **MSVC C++ exception handling**
(see R2).

The single pre-existing *semantic* name of note was `WinMain @ 0x0041b250`,
discussed in the lineage document.

## 3. Research corpus inventory

Root: `/Users/schala/Downloads/Star Wars - DroidWorks/`

### Disc images and archives

| File | Size | SHA-256 |
|---|---|---|
| `DroidWorks.bin` | 746,458,944 | *(not hashed — full-disc image)* |
| `dw01.iso` | 511,107,072 | *(not hashed)* |
| `dw02.cdr` … `dw13.cdr` | 9.7–18.3 MB each | *(not hashed)* |
| `DroidWorks.cue` | 568 | — |

### Extracted game files (`extracted/`)

Game data archives — **primary R3 targets**:

| File | Size | SHA-256 |
|---|---|---|
| `dwCD.gob` | 174,259,022 | `ace5e9430cec2a1e8559d8dfb7a837b725e8ccdbe04686808a823a219ea1c7bc` |
| `dwHD.gob` | 49,836,177 | `f4fce48e74cb5664c5fc5d0563fa61acb86140feee021a40daf05b5d5798aeb1` |
| `dwStream.gob` | 19,328,518 | `a0f2c4be09151990d3760b6785ff8ecb105acb95d9e0138b1e28d4cd6cf8c197` |
| `dwMin.gob` | 12,896,041 | `99870240fe5acc2398e84ae5dd0c92264ec59fc2025ea720664c9f8cbdd04c34` |

Executables and config:

| File | Size | SHA-256 |
|---|---|---|
| `DroidWorks.exe` | 1,299,968 | `b72a09c41699429118d184303a412897fb5c7f8e95ba61e4c64c4b797617e346` |
| `Launch.exe` | 279,552 | `2abfe0395da3258bb9b50caf8025316159fc8d2aa8c127694251dbedc69a8a8d` |
| `lang.dat` | 4,557 | `eb1e8ea9707bc2f6eb4b4cc4d022e6acf0b79e0c66f8406478269eeab05693b8` |
| `os.dat` | 417 | `2f148cb3d32ab70a315b5a853761c2702b6deef6ffaff6aa76d513b945ce7ef7` |

Supporting material present but not yet analyzed: `Readme.txt` (17,688 B),
`Troubleshooting Guide.doc` (1,167,360 B), `DirectX/` (redistributable tree,
90 entries), `Movie/` (29 entries), InstallShield scaffolding
(`_INST32I.EX_`, `SETUP.EXE`, `data1.cab`, `_sys1.cab`, `_user1.cab`,
`setup.ins`, `layout.bin`).

**GOB archive naming is directly confirmed by the binary**: the string at
`0x00527ba8` reads `"\0.dwCD.GOB\0dwHD.GOB\0dwMin.GOB\0dwStream.GOB\0"` and a
second list at `0x00527c40` omits `dwStream.GOB`. The four on-disk GOB files
match these strings exactly — **VERIFIED** correspondence between binary
expectations and corpus contents.

## 4. External reference provenance

### OpenJKDF2

- Location: `/Users/schala/Documents/GitHub/OpenJKDF2`
- **Revision used: `08ebbaa0e5b0c25f57972802c9965fd0e89f379c`**
- Subject: *"Fix crash, experimental lighting stuff"* (2026-12-06)
- Working tree: **clean** (verified with `git status --porcelain`)
- License: see `LICENSE.md`; bundled third-party components are separately
  licensed and are **not** covered by assumption.

Relevant reference assets identified:

| Path | Content | Relevance |
|---|---|---|
| `symbols_dw.syms` | 1526 lines — 1319 functions + 207 data | **DroidWorks symbol map** (see lineage doc) |
| `symbols_static_dw.syms` | 41 lines — static/const data | DroidWorks static data |
| `symbols.syms` | 946 lines | Main Jedi Knight symbols (lineage) |
| `src/Dw/` | 129 files — reconstructed DroidWorks | Comparative reference |
| `src/Cog/` | COG engine | Comparative reference |
| `byacc/`, `flex/` | Parser generator sources | R2/R4 parser lineage |

`src/Dw/` was added to OpenJKDF2 by commit `807efa3f` (*"Droidworks Decomp
(#455)"*, 2026-09-10). It is a **reconstruction**, i.e. secondary evidence, and
was treated as such throughout — never as an authority over the binary.

### Symbol-file applicability

`symbols.syms` (main JK) spans `0x00000000`–`0x008EE678`, which does **not**
match DroidWorks' address range. It was therefore excluded as a direct
address source and used only for lineage/naming-correspondence purposes.

`symbols_dw.syms` and `symbols_static_dw.syms` both fall **entirely inside**
DroidWorks' image (`0x00401000`–`0x006B6258` and `0x0051E22C`–`0x00541DDC`
respectively). Their applicability was then verified independently — see
`01-engine-lineage.md`.

## 5. Initial binary identification anchors

All of the following were extracted directly from `DroidWorks.exe`.

### Original build paths (highest-value anchor)

LucasArts' build tree leaked into the binary through assertion/diagnostic
strings. **VERIFIED** by direct string extraction:

```
D:\droids\src\sith\Ai\sithAIClass.c
D:\droids\src\sith\Cog\sithCog.c
D:\droids\src\sith\Cog\sithCogParse.c
D:\droids\src\sith\Cog\sithCogYacc.c
D:\droids\src\sith\Engine\sithParticle.c
D:\droids\src\sith\Engine\sithPuppet.c
D:\droids\src\sith\World\sithModel.c
D:\droids\src\sith\World\sithSoundClass.c
D:\droids\src\sith\World\sithSprite.c
D:\droids\src\sith\World\sithThing.c
D:\droids\src\sith\World\sithWorld.c
D:\droids\src\std\General\stdBitmap.c
D:\droids\src\std\Win95\stdGob.c
```

These are **original engine source paths**, not reconstruction artifacts. They
establish: (a) the `sith` engine namespace, (b) subsystem directory layout
(`Ai`, `Cog`, `Engine`, `World`), (c) a `std` platform-abstraction layer split
into `General` and `Win95`, and (d) the project root name `droids`.

### Product identity

```
Software\Lucas Learning Ltd\Star Wars DroidWorks\1.0
Copyright.(c).1997. Lucas Learning Limited
```

Registry key version is **1.0**. The copyright year 1997 coexists with the
1998 PE timestamp and 1998 file dates — consistent with a 1997 copyright
notice carried into a 1998 build.

### Other anchors

- `@(#)yaccpar` — Berkeley Yacc parser skeleton identification string
- `Error: Bad version %d for gob file` — GOB format version check exists
- `.GOB` literal at `0x00527ecc`, referenced only from `0x00414ea4`
- LECSmush strings: `LECSmush_Initialize: Attempt to reinitialize LECSmush
  system`, `LECSmush_SysStartup: Attempt to restart Text system`
- COG diagnostics referencing `sithCog.c`, `sithCogYacc.c`

## 6. Stated preliminary leads — status after investigation

The project brief listed five preliminary observations. Their status:

| Lead | Status | Finding |
|---|---|---|
| Sith engine ancestry | **CONFIRMED** | `D:\droids\src\sith\...` paths; `jk_logtofile` in DW symbol map |
| Microsoft Visual C++ | **CONFIRMED** | MSVC EH runtime symbols, MSVC CRT idioms, 16-byte fn alignment |
| SmartHeap memory management | **NOT SUPPORTED** | See below |
| Berkeley Yacc (`byacc`) | **CONFIRMED** | `@(#)yaccpar`, `sithCogYacc.c`, `yacc stack overflow` |
| COG scripting infrastructure | **CONFIRMED** | `sithCog*.c` paths, COG diagnostics, native verb table |

### SmartHeap lead is not supported by current evidence

Exhaustive string search found **no** SmartHeap signature: no `SmartHeap`,
`shmalloc`, `SH*` allocator names, Micro Focus/Memory Resources attribution, or
SmartHeap-specific diagnostics. The binary also has **no `MSVCRT` reference**
and does not import `MSVCRT.dll`, which is consistent with a *statically linked*
CRT rather than a replacement heap DLL.

The strings `heapnew`, `heapfree`, `heapget`, `heapset` initially looked like an
allocator API but are in fact **COG scripting verbs** — they appear in the COG
native-name table and are registered by `dwCog_RegisterVerbs`
(cross-checked against OpenJKDF2 `src/Cog/sithCogFunction.c`).

The engine's own allocation accounting strings (`NumAllocs: %d
TotalMemAlloc: %d bytes MaxMemAlloc: %d bytes`, `Total Memory allocated: ...`)
correspond to OpenJKDF2 `src/Main/sithCommand.c` — an engine-level debug
command, not middleware.

**Classification: UNKNOWN → likely incorrect lead.** Recorded as a correction to
the brief rather than silently dropped. Re-investigation is warranted only if
runtime/heap-internals evidence emerges; static string evidence currently
contradicts it.

## 7. Blockers and limitations

| Item | Impact | Disposition |
|---|---|---|
| No debugging symbols (PDB) in `DroidWorks.exe` | No type/line info from the binary itself | Mitigated by `symbols_dw.syms` correspondence |
| GOB archives not yet parsed | R3 blocked on format recovery | Next milestone |
| Disc images not hashed | Provenance incomplete for `DroidWorks.bin`/ISO/CDR | Low priority; large files |
| `gob_rs` / other implementations not consulted | R3 comparative reference unavailable | Deferred by policy (comparative only) |
| Ghidra `list_imports` truncated at 100 of ~11 DLLs | Import inventory incomplete via MCP | Worked around by direct PE parse |

## 8. Verification notes

- PE parsing was done in Python with explicit section-header handling; an
  initial field-order bug (confusing `VirtualSize`/`VirtualAddress` with
  `SizeOfRawData`/`PointerToRawData`) produced an out-of-range offset and was
  corrected before any conclusion was drawn.
- All quoted strings were extracted from the target file itself, not from
  OpenJKDF2.
- No file outside `sith-rs/docs/` was written. OpenJKDF2 was only read.