# R2 — Compiler, Runtime, and Middleware

Identification of toolchain, runtime, and third-party components, and the
separation of those from original engine functionality.

## 1. Compiler and linker

| Property | Value | Confidence |
|---|---|---|
| Compiler family | Microsoft Visual C++ | **VERIFIED** |
| Exact version | not established | **UNKNOWN** |
| Linker version field | Major 5, Minor 2 | observed, ambiguous |
| CRT linkage | **static** (no `MSVCRT` dependency) | **VERIFIED** |
| C++ exception handling | present (MSVC EH model) | **VERIFIED** |
| Function alignment | 16 bytes | **VERIFIED** |

### MSVC evidence

Directly observed in the binary:

- MSVC CRT runtime-error identifiers: `R6008`, `R6009`, `R6016`–`R6019`,
  `R6024`–`R6028`, plus `abnormal program termination`.
- The string `Microsoft Visual C++ Runtime Library`.
- MSVC C++ EH runtime routines recognised by Ghidra FLIRT:
  `__NLG_Notify1`, `__abnormal_termination`, `__global_unwind2`,
  `__local_unwind2`, `__CallSettingFrame@12`,
  `__startOneArgErrorHandling`.
- MSVC-specific import thunks: `KERNEL32.DLL::RtlUnwind`.
- MSVC CRT helpers: `__allmul`, `__aulldiv`, `__aullrem`, `__allshl`, `__ftol`,
  `__fload`, `__isindst`, `__trandisp1/2`, `__ctrandisp1/2`, `__cintrindisp1/2`,
  `__setdefaultprecision`.
- MSVC string intrinsics: `_strncpy`, `_strrchr`, `_strncmp`, `_strpbrk`,
  `_strspn`, `_strncat`, `_strcspn`.

### The linker-version field is not evidence of version

`MajorLinkerVersion=5`, `MinorLinkerVersion=2` was observed, but this field is
**not** a reliable MSVC version indicator and does not correspond cleanly to any
released Visual C++ product version. It is recorded as an observation only and
is deliberately **not** used to infer a compiler version. Treating it as a
version marker would be exactly the kind of unsupported inference the evidence
hierarchy warns against.

**The exact MSVC version remains UNKNOWN.** Narrowing it would require
corroborating evidence (e.g. CRT internal structure differences, specific
`R60xx` numbering, or `__PCTOOLS`-style markers not present here). Recorded as
an open question rather than guessed.

### Static CRT linkage

No `MSVCRT` / `msvcrt.dll` reference exists anywhere in the image, and the PE
import directory does not list `MSVCRT.dll`. Combined with the presence of
inlined CRT helper *bodies* inside `.text` (the FLIRT-recognised functions
above), this establishes **static CRT linkage**.

Consequence for reconstruction: memory-allocation and string behavior come from
the statically linked CRT, not from a shared DLL, so heap behavior is
deterministic with respect to the executable.

### No embedded debug information

PE `Characteristics = 0x010F`:

| Bit | Meaning |
|---|---|
| `0x0001` | RELOCS_STRIPPED |
| `0x0002` | EXECUTABLE_IMAGE |
| `0x0004` | **LINE_NUMS_STRIPPED** |
| `0x0008` | **LOCAL_SYMS_STRIPPED** |
| `0x0100` | 32BIT_MACHINE |

`SizeOfUninitializedData = 0`, `LoaderFlags = 4096`. With line numbers and local
symbols stripped and no PDB in the corpus, the binary carries **no original type
or line information**. This is the direct reason the `symbols_dw.syms`
correspondence work (see `01-engine-lineage.md`) is load-bearing.

Other observed headers: `AddressOfEntryPoint = 0x108500` (RVA) →
`0x00508500`, matching Ghidra's `entry` function. `Subsystem = 2` (Windows GUI).
`StackReserve = 1 MB`, `StackCommit = 4 KB`. `DllCharacteristics = 0` (no ASLR,
no DEP, no NX) — consistent with a 1998 build.

### 16-byte function alignment

Every consecutive function-start delta in the verified symbol map is a multiple
of 16 (1319/1319), and NOP (`0x90`) padding between functions was observed
directly at `0x402CA4`–`0x402CAF`. This is consistent with MSVC function
alignment/packing behavior and provides an independent structural check that the
address map is genuine.

## 2. Parser generators — byacc and flex

Both generators are **VERIFIED** present by their own internal diagnostic
strings:

### Berkeley Yacc (`byacc`)

```
@(#)yaccpar
yacc stack overflow
syntax error
```

`@(#)yaccpar` is the identification string emitted by the Berkeley Yacc
`yaccpar.c` skeleton. `yacc stack overflow` is a byacc-specific diagnostic.

### Flex

```
fatal flex scanner internal error--no action found
read() in flex scanner failed
fatal error - scanner input buffer overflow
fatal flex scanner internal error--end of buffer missed
flex
```

These are flex's standard internal error strings.

### Association with the COG subsystem

The parser generators serve the COG scripting subsystem and related parsers, per
the leaked build paths and parse diagnostics:

```
D:\droids\src\sith\Cog\sithCogYacc.c      <- yacc-generated parser
D:\droids\src\sith\Cog\sithCogParse.c     <- parser glue
Parse problem in file '%s'.
Parse error while reading aiclasses, line %d.
Parse error while reading sprites, line %d.
Parse error while reading keyframes, line %d.
```

OpenJKDF2 corroborates the generator pair by shipping the actual generator
sources and generated outputs: `byacc/` (Berkeley Yacc) and `flex/` (flex), plus
`src/Cog/cog.l` (flex input), `src/Cog/cog.y` (yacc grammar), and the generated
`src/Cog/lex.yy.c` and `src/Cog/y.tab.c` / `sithCogYACC.h`.

**Classification: CORROBORATED** for the generator pairing with COG. The
binary proves byacc+flex are present and that COG parsing uses them; the exact
grammar file correspondence is reference-derived, not binary-derived.

## 3. Third-party middleware

| Component | Evidence | Confidence |
|---|---|---|
| LECSmush (Smacker-style video/audio) | `LECSmush_Initialize: ...`, `LECSmush_SysStartup: ...`, `SmushPlay_Initialize: ...` | **VERIFIED** present |
| DirectDraw | static import `DDRAW.dll`; `DirectDrawEnumerateA`, `DirectDrawCreate` thunks; `D3DERR_BADMINORVERSION`, `D3DERR_BADMAJORVERSION` | **VERIFIED** |
| DirectSound | static import `DSOUND.dll`; `DirectSoundCreate` thunk; `DSERR_ALLOCATED` | **VERIFIED** |
| DirectInput | static import `DINPUT.dll`; `DirectInputCreateA` thunk; `DIERR_BETADIRECTINPUTVERSION`, `DIERR_OLDDIRECTINPUTVERSION` | **VERIFIED** |
| WinMM | static import `WINMM.dll`; `WINMM.DLL::timeGetTime` thunk | **VERIFIED** |
| WSOCK32 | static import `WSOCK32.dll` | **VERIFIED** |
| GDI32 / COMCTL32 / ole32 / ADVAPI32 | static imports | **VERIFIED** |

### Complete static import set

Parsed directly from the PE import directory (11 DLLs). **Note:** Ghidra's
`list_imports` MCP tool truncated at 100 entries and reported only `KERNEL32`
and `USER32`; the authoritative set required a direct PE parse.

```
KERNEL32.dll  USER32.dll  ADVAPI32.dll  WINMM.dll  WSOCK32.dll
GDI32.dll     ole32.dll   COMCTL32.dll  DDRAW.dll  DSOUND.dll  DINPUT.dll
```

No OpenGL and no Glide are imported. Rendering is therefore **DirectDraw-based
(2D)**, with Direct3D error strings present but no `d3d9`/`d3d8` import — those
strings are almost certainly DirectInput/DirectDraw SDK error-table residue.
**INFERRED**: the DroidWorks renderer is a software/2D blitting renderer over
DirectDraw, not a 3D accelerator renderer. This is consistent with the
sprite/bitmap-centric `dw` GUI layer and should be confirmed against
`dwDisplay_*` during R5.

### LECSmush

Two distinct Smush integrations appear: `LECSmush_*` and `SmushPlay_*`, plus a
`SmushDS` string. The symbol map contains a matching DW wrapper family
(`dwSmushSeg_*`, `dwSmushVid_*`, `dwSmushAud_*`, `dwMovie_*`,
`SmushPlay_Initialize`). OpenJKDF2 has `src/Dw/dwMovie.cpp` referencing
LECSmush.

**Classification: CORROBORATED** that DW uses LECSmush for video playback.
Version is **UNKNOWN**.

## 4. Memory management — correcting the SmartHeap lead

The brief listed SmartHeap as a preliminary observation. **Current evidence does
not support it**, and this is recorded as an explicit correction rather than a
silent omission.

Searched for and **not found**: `SmartHeap`, `shmalloc`, `SH*` allocator
symbols, Micro Focus / Memory Resources attribution, or SmartHeap-specific
diagnostics. There is also no `MSVCRT` dependency that a SmartHeap DLL could
replace.

Two leads that initially looked like SmartHeap and were **disproven**:

1. `heapnew`, `heapfree`, `heapget`, `heapset` — these are **COG scripting
   verbs**, not allocator APIs. They appear in the COG native-name table
   (`0x005273xx`–`0x005274xx`) and are registered by `dwCog_RegisterVerbs`;
   OpenJKDF2 `src/Cog/sithCogFunction.c` registers the same four names.
2. `NumAllocs: %d TotalMemAlloc: %d bytes MaxMemAlloc: %d bytes` and
   `Total Memory allocated: %d bytes # Allocations: %d Max Memory used: %d
   bytes` — these correspond to OpenJKDF2 `src/Main/sithCommand.c`, an
   engine-level debug/console command, not middleware.

The engine therefore appears to use the **statically linked MSVC CRT heap**
directly, with its own accounting wrapper for diagnostics.

**Classification: UNKNOWN (lead likely incorrect).** If heap internals are later
found to differ from plain `HeapAlloc`/`LocalAlloc` behavior, this should be
revisited. The imports `HeapAlloc`, `HeapFree`, `HeapReAlloc`, `HeapSize`,
`HeapCreate`, `HeapDestroy`, `LocalAlloc`, `VirtualAlloc` are all plain Win32
heap APIs with no allocator-interposition layer visible.

## 5. Separation of concerns

For reconstruction planning, the following are **not** original engine
functionality and should not be reverse-engineered in detail where reliable
identification suffices:

| Category | Identified as |
|---|---|
| CRT helpers | `__all*`, `__ftol`, `__fload`, `_str*`, `__trandisp*`, etc. (2160 auto-named Ghidra functions are largely these) |
| EH support | `__NLG_Notify1`, `__abnormal_termination`, `__global_unwind2`, `RtlUnwind` |
| Parser generators | byacc `yaccpar` skeleton, flex scanner skeleton |
| Middleware | LECSmush, DirectX APIs |

Ghidra reports **2160 auto-generated (`FUN_`) names** out of 3206 functions.
A large share of those are CRT/library code. **This is a trap for coverage
metrics**: a high rename count can be achieved by naming library functions,
which would be meaningless. Enrichment priority is therefore placed on
`sith*`/`dw*`/`std*` engine functions, not on library code.

## 6. Open questions

| Question | Status |
|---|---|
| Exact MSVC version | UNKNOWN |
| LECSmush version | UNKNOWN |
| Whether D3D error strings imply any Direct3D usage | INFERRED: no (no import) |
| Whether a custom allocator exists above the CRT heap | UNKNOWN |
| Whether flex is used only by COG or also by other parsers | UNKNOWN — `sithCogParse.c` and sprite/aiclass/keyframe parsers all emit line-numbered errors |
| Renderer architecture (software vs 3D) | INFERRED 2D/DirectDraw; unconfirmed |