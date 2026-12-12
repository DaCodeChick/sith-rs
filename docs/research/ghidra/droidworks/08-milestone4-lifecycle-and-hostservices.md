# Milestone 4 — Engine Lifecycle and HostServices

**Target:** `DroidWorks.exe` sha256 `b72a09c4…e346`, PE32 x86:LE:32, ImageBase `0x400000`.
**Resume point:** `53a24f2`. **Reference:** OpenJKDF2 @ `08ebbaa0` (immutable, corroborating only).
Raw-byte work uses the PE section mapping, re-validated against the anchor string at `0x52A290`.

Confidence: **VERIFIED** (target binary / original data), **CORROBORATED** (independent agreement
with OpenJKDF2), **INFERRED**, **HYPOTHESIS**, **UNKNOWN**.

---

## 0. Milestone 3 reconciliation (completed before extending the research)

Three flagged inconsistencies were re-measured against ground truth. **Two documentation claims
were false**; both are corrected in `07-milestone3-resource-system.md` with the original text
retained for provenance.

1. **§3.1 locking claim — FALSE.** It stated "every file operation passes through this critical
   section". Scanning all eleven `dwGob_*` entry points, `EnterCriticalSection` appears in exactly
   **two**: `dwGob_Open` and `dwGob_Close`. `Eof`, `Tell`, `Seek`, `Read`, `Gets`, `Write`, `Printf`
   take no lock. §4.4 was correct and §3.1 contradicted it.
2. **§3.7 basename-uniqueness claim — FALSE.** The original test compared **full names**, so it
   could not detect duplicates under different directory prefixes. Keyed on the basename actually
   used as the hash key: **5,616 entries, 5,606 distinct basenames, 10 collisions** — 3 within
   `dwCD.gob` (the third, `grate_fl.mat`, appears under both `mission\3do\mat\` and `mission\mat\`)
   and 7 between `dwCD.gob` and `dwHD.gob`. The colliding pairs often differ in size and payload
   (`1psbat01.3do` is 9,657 B vs 9,596 B), so **basename resolution would be genuinely ambiguous if
   it ever crossed archives** — the directory-keyed model is load-bearing, not incidental.
3. **§6 coverage gap — real, and the underlying work was outstanding.** The four prototype
   functions did carry correct parameters, but **19 further subsystem functions still had generic
   `param_N`**. Discharged this milestone (§8).

One §8 obligation was resolved: `dwGob_Write` branches only on `inUse == 1` and **returns 0 for an
archive-backed handle** — writing to a GOB resource is a silent no-op, not an error.

---

## 1. Application entry and startup — VERIFIED

### 1.1 Call chain

```
entry (0x508500)                    CRT startup: GetVersion, heap init, GetCommandLineA,
  |                                 SEH setup, then WinMain(hInstance,hPrev,cmdline,1)
  v
WinMain (0x41B250)
  |  if (dwMain_VerifyInstallation())
  v
dwMain_RunApp (0x506FC0)
  |
  +-- StartOpeningCutscenes (0x41B530)     subsystem initialisation (gated)
  |
  +-- do { Window_sub_507090() } while (!dwMain_bQuitRequested);   MAIN LOOP
  |
  +-- dwMain_ShutdownSubsystems (0x41B6A0)
```

`WinMain` is a 43-byte function: verify the installation, then hand off to `dwMain_RunApp`, and
**always return 0**.

### 1.2 `WinMain` (0x41B250)

```c
int WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nShowCmd) {
    if (dwMain_VerifyInstallation())
        dwMain_RunApp(hInstance, hPrevInstance, lpCmdLine, 1, &DAT_0053E7B8);
    return 0;
}
```

`nShowCmd` is hardcoded to `1` (`SW_SHOWNORMAL`); the caller's value is not used.

### 1.3 `dwMain_VerifyInstallation` (0x41B280)

- Loads string resource `0x6C` into `DAT_0053E7B8` (64 bytes) — the application title used for
  message boxes.
- Opens registry key at `0x528328` (**a different key from the one used later** — see §1.5) with
  `KEY_READ`, and reads `SourcePath` requiring type `REG_SZ` (length must be 1).
- On failure, shows a `MessageBoxA` built from string resources `0x6B` (key missing) or `0x67`
  (wrong type), titled with `DAT_0053E7B8`, style `0x30`.
- On success it re-derives a path from the current directory.

**Return contract:** non-zero means "installation acceptable". Failure is user-visible and blocking.

### 1.4 `dwMain_RunApp` (0x506FC0) — the lifecycle driver

```c
DAT_0065BE14 = 0; DAT_0065BE10 = 0; DAT_0065BE0C = 0; DAT_0065BE24 = 0;   // clear state
dwMain_hInstance = hInstance;  dwMain_nShowCmd = nShowCmd;
FUN_00507260(hInstance, nShowCmd, appName);   // window-class registration
FUN_00502F80(DAT_0065BD70);
FUN_00502FA0(dwMain_hInstance);
InitCommonControls();
dwMain_frameWidthPx  = GetSystemMetrics(SM_CXFRAME) * 2;
dwMain_frameInsetPx  = GetSystemMetrics(SM_CYMENU) + GetSystemMetrics(SM_CXFRAME) * 2;

if (StartOpeningCutscenes()) {              // <-- HARD GATE
    dwMain_bLoopRunning = 1;
    do { rc = Window_sub_507090(); } while (dwMain_bQuitRequested == 0);
    dwMain_bLoopRunning = 0;
    dwMain_ShutdownSubsystems();
}
return rc;
```

**Critical failure contract:** if `StartOpeningCutscenes()` returns false, the loop is never entered
**and `dwMain_ShutdownSubsystems()` is never called**. Partial-initialisation failure therefore
performs **no cleanup at all** — every subsystem already brought up is left running until the process
exits. This is a **VERIFIED asymmetry**, recorded as an original defect, not a proposed fix.

### 1.5 `StartOpeningCutscenes` (0x41B530) — cascading initialisation

Each step gates the next; any failure aborts the remainder and returns false:

| # | Call | Role |
|---|---|---|
| 1 | `FUN_004FCEE0(&dw_hostServices)` | host-service bring-up |
| 2 | `dwImage_InitNullVtable(&dw_hostServices)` | install null image vtable |
| 3 | `FUN_005071D0(FUN_0041B6F0)` | register a callback |
| 4 | `FUN_004FCE60(&dw_hostServices)` | engine init |
| 5 | `FUN_0047EA20(&dw_hostServices)` | engine init |
| 6 | `inits_Startup(&dw_hostServices)` | **paths, config, resource hooks** |
| 7 | `dwMain_InstallErrorHandlers(&dw_hostServices)` | error handling |
| 8 | `dwDisplay_Open("opening_cmp")` | display |
| 9 | `dwAnim_SmushStartup(&dw_hostServices)` | animation codec |
| 10 | `dwSegment_SignalQuit()` | segment system |
| 11 | `dwColormap_SetDisplayPalette(dw_settingBrightness)` | (ungated) |
| 12 | `DAT_00647928 = 1` | (ungated flag) |
| 13 | `FUN_005004D0()` | (ungated) |
| 14 | allocate 20 B → `dwSegment_Ctor` → `*p = dwApp_vtbl` | app object construction |

Steps 11–14 are **not** gated. Note step 6 runs *after* the engine initialisation in steps 4–5, so
resource hooks are installed over an already-running host-service table.

### 1.6 `inits_Startup` (0x411560) — configuration and the second hook layer

```c
dwGob_Startup(pHS);                          // layer 2 installed (see §2)
dwGob_savedFileOpen  = pHS[0x0C];            // save byte 0x30 (fileOpen)
dwGob_savedFileClose = pHS[0x0D];            // save byte 0x34 (fileClose)
pHS[0x0C] = FUN_004122D0;                    // layer 3 installed over it

// working directory
n = GetCurrentDirectoryA(0, NULL);
buf = dwHS->pfnAlloc(n); GetCurrentDirectoryA(n, buf);
while (buf[n-1] == '\\' && n) n--;           // strip trailing separators
dwString_Assign(&dwCore_workingDirectory, buf, n);
dwHS->pfnFree(buf);

// registry: HKLM "Software\Lucas Learning Ltd\Star Wars DroidWorks\1.0", KEY_ALL_ACCESS (0xF003F)
RegQueryValueExA(..., "SourcePath",  ...) -> dwCore_sourcePath
RegQueryValueExA(..., "InstallPath", ...) -> dwCore_installPath  (only if != working dir)
RegCloseKey(...);

// ensure each path ends with a backslash
for each of sourcePath, installPath, workingDirectory:
    if (len && buf[len-1] != '\\') dwString_Append(s, "\\", 1);

jk_logtofile("Working Directory: %s\n", dwCore_workingDirectory.buffer);
jk_logtofile("Install Path: %s\n",      dwCore_installPath.buffer);
jk_logtofile("Source Path: %s",         dwCore_sourcePath.buffer);
return 1;
```

**Path-establishment rules (VERIFIED):** three independent path strings, each normalised to end with
exactly one trailing `\`. `InstallPath` is stored only when it differs from the working directory.
Registry access is `HKLM`-scoped with full access.

**Two distinct registry keys are used:** `0x527CC0` = `Software\Lucas Learning Ltd\Star Wars
DroidWorks\1.0` (here, in `inits_Startup`) and `0x528328` (in `dwMain_VerifyInstallation`). The
relationship between them was **not** established — recorded as unresolved.

---

## 2. HostServices interface — partial recovery, migration NOT performed

### 2.1 Provenance and extent

`dw_hostServices` @ `0x53D988` is the single global instance (symbol-file entry
`dw_hostServices 0x0053D988 HostServices`), passed **by reference** throughout
`StartOpeningCutscenes`. The existing `HostServices` type is **44 bytes**, a partial definition
ending at `pfnRealloc` (+0x28). The subsystem demonstrably uses **112 bytes** (28 dwords copied by
both `stdGob_Startup` and `dwGob_Startup`).

**The 44-byte type is definitively too small; the 112-byte copy length is a floor, not a
definition.** Neither figure is the interface's complete extent, and the instruction not to resize
merely to match the 112-byte copy was honoured.

### 2.2 Confirmed slot map (byte offsets, from consumer-side invocation)

| Offset | Role | Evidence |
|---|---|---|
| `0x00`–`0x1F` | `pad_0x00` (uint[8]) | existing type; contents unresolved |
| `0x20` | `pfnAlloc` | `(*dwHS->pfnAlloc)(n)` at many sites |
| `0x24` | `pfnFree` | `(*dwHS->pfnFree)(p)` |
| `0x28` | `pfnRealloc` | existing type |
| `0x2C`–`0x2F` | **unknown** | not covered by the 44-byte type |
| `0x30` | fileOpen | `dwGob_Startup` installs; `stdGob_LoadEntry` calls it; `dwGob_OpenOsFile` calls `+0x30` |
| `0x34` | fileClose | `dwGob_Close`, `dwGob_OpenOsFile` |
| `0x38` | fileRead | `dwGob_Read`, `stdGob_LoadEntry` |
| `0x3C` | fileGets | `dwGob_Gets` |
| `0x40` | fileWrite | `dwGob_Write` |
| `0x44` | fileEOF | `dwGob_Eof` |
| `0x48` | fileTell | `dwGob_Tell` |
| `0x4C` | fileSeek | `dwGob_Seek`, `stdGob_LoadEntry` |
| `0x50` | **unresolved, not hooked** | gap between fileSeek and the printf slot |
| `0x54` | printf-style output | `dwGob_Printf` |
| `0x58` | **unresolved**; hooked to `FUN_0050DC80` | not identified |
| `0x5C`–`0x6F` | **copied but not yet attributed** | inside the 112-byte copy, beyond `0x58` |

Every slot from `0x30` to `0x58` was cross-confirmed **from the consumer side**, not merely from the
installer, so the map is behavioural rather than nominal.

### 2.3 Copies, aliases and hook chain — three layers, VERIFIED

| Layer | Storage | Installed by | Effect |
|---|---|---|---|
| 1 (original) | `dwGob_savedDispatch` @ `0x53E740` (`undefined4[28]`) | `dwGob_Startup` | snapshot of the incoming table; `dwGob_ppSavedDispatch` @ `0x53DA00` points at it |
| 2 | `stdGob_hostServices` @ `0x647948` (`undefined4[28]`), `stdGob_pHS` @ `0x6479B8`, `stdGob_bInit` @ `0x6479BC` | `stdGob_Startup` | the resource layer's private copy; `stdGob_*` calls through `stdGob_pHS` |
| 3 | `dwGob_savedFileOpen` @ `0x53D8EC`, `dwGob_savedFileClose` @ `0x53D90C` | `inits_Startup` | saves slots `0x30`/`0x34` **after** layer 2, then installs `FUN_004122D0` over `0x30` |

The layer-3 wrapper `FUN_004122D0` is a **path-rewriting fileOpen**:

```c
int FUN_004122D0(char *path, char *mode) {
    dwString_FindFilename(&path);
    if (path == originalPath)                     // unchanged
        return FUN_00411820(path, mode, &tempString);
    return (*dwGob_savedFileOpen)(path, mode);    // -> dwGob_Open
}
```

So the live open path is
`FUN_004122D0 → { FUN_00411820 | dwGob_Open } → dwGob_OpenFromGob | dwGob_OpenOsFile → stdGob_*`.
`dwGob_savedFileClose` is read at `0x4122BA`, indicating a matching close wrapper.

**Restoration:** no code path was found that restores the saved dispatch or the layer-3 slots. The
hooks are effectively permanent for the process lifetime. Recorded as **VERIFIED non-restoration**,
not as a hypothesis.

### 2.4 Type migration — deliberately NOT executed

The milestone authorises evidence-supported, **non-destructive** program-local type recovery, and
requires authorisation if a change would be destructive or its impact cannot be fully established.

Actions taken: **none to the shared `HostServices` type.** Reasons, stated plainly:

- The type is **shared** — `dw_hostServices`, `dw_hostServices.pad_0x00` appear as operands in
  `StartOpeningCutscenes` and `inits_Startup`, so its extent participates in existing application
  sites.
- The full extent is **not established**. Slots `0x00`–`0x1F` are unresolved, `0x2C`–`0x2F` unknown,
  `0x50` unidentified, `0x58` unidentified, and `0x5C`–`0x6F` copied but unattributed. Extending to
  112 bytes would require inventing fields, which the conventions forbid.
- Resizing to 112 bytes purely to match the copy length is exactly what the instructions prohibit.

**Interim representation** (applied in Milestone 3, still in force): the two large copies are typed
as `undefined4[28]` — `stdGob_hostServices` @ `0x647948` and `dwGob_savedDispatch` @ `0x53E740` —
which records the proven 112-byte extent without asserting an unverified layout.

**Outstanding migration obligations:** attribute slots `0x00`–`0x1F`, `0x2C`–`0x2F`, `0x50`, `0x58`,
`0x5C`–`0x6F`; then either extend `HostServices` or introduce an independently named program-local
interface and migrate verified application sites individually.

---

## 3. Main execution loop — VERIFIED (structure)

The loop is a **single `do/while` over one function**, not a conventional engine frame loop:

```c
do { rc = Window_sub_507090(); } while (dwMain_bQuitRequested == 0);
```

- **Termination** is a global flag, `dwMain_bQuitRequested` @ `0x65BE0C`, cleared before the loop.
- **`Window_sub_507090`** @ `0x507090` is the message pump and the only thing the loop calls. It is
  also the caller of `dwMain_MainLoopTick`.
- **`dwMain_MainLoopTick`** (0x41B6D0):
  ```c
  if (dwSegment_Tick() == 0) {
      HWND h = FUN_00502F90();
      if (h) DestroyWindow(h);
  }
  ```
  Simulation stepping is delegated entirely to `dwSegment_Tick()`; a zero return requests termination
  by destroying the window, which in turn sets the quit flag.

**Not established:** whether simulation and presentation are independently scheduled. `dwSegment_Tick`
is the only per-tick entry point observed at this level, which is *consistent with* a coupled model
but does not prove it. Recording as **UNRESOLVED** rather than assuming a conventional
fixed-timestep/render split, per the instruction not to assume a game-loop architecture.

Lifecycle state flags recovered: `dwMain_bQuitRequested` (`0x65BE0C`), `dwMain_bLoopRunning`
(`0x65BE24`, set only around the loop body), `dwMain_hInstance` (`0x65BD7C`), `dwMain_nShowCmd`
(`0x65BD78`), plus two metric-derived insets (`0x65BE1C`, `0x65BE20`).

---

## 4. Shutdown — VERIFIED

### 4.1 Order

`dwMain_ShutdownSubsystems` (0x41B6A0):

| # | Call | Counterpart in startup |
|---|---|---|
| 1 | `dwSegment_Shutdown()` | 10 `dwSegment_SignalQuit()` |
| 2 | `dwAnim_SmushShutdown()` | 9 `dwAnim_SmushStartup()` |
| 3 | `FUN_00500700()` | 13 `FUN_005004D0()` |
| 4 | `dwDisplay_Shutdown()` | 8 `dwDisplay_Open()` |
| 5 | `dwMain_FreeErrorStrings()` | 7 `dwMain_InstallErrorHandlers()` |
| 6 | `dwCore_ShutdownPaths()` | 6 `inits_Startup()` |
| 7 | `FUN_004FCEC0()` | 1 `FUN_004FCEE0()` |

Teardown is the **reverse** of initialisation for steps 6–10 and 1, which is the expected pairing.

### 4.2 `dwCore_ShutdownPaths` (0x4117E0)

```c
dwString_Free(&dwCore_workingDirectory);
dwString_Free(&dwCore_installPath);
dwString_Free(&dwCore_sourcePath);
dwString_Free(&dwPlayer_basePath);
dwString_Free(&dwPlayer_profileDir);
dwGob_Shutdown();
```

Note this frees **two additional strings** (`dwPlayer_basePath`, `dwPlayer_profileDir`) that
`inits_Startup` does not create — their producers were not traced here (out of scope).

### 4.3 `dwGob_Shutdown` (0x414F50)

```c
EnterCriticalSection(&dwGob_critSec);
for (i = 0; i < 12; i++)
    if (dwGob_apArchives[i]) stdGob_Free(dwGob_apArchives[i]);
stdGob_Shutdown();                      // stdGob_bInit = 0
LeaveCriticalSection(&dwGob_critSec);
```

This is the **only** place the critical section is taken besides open/close, and it correctly bounds
the 12-slot array by `0x53E740`. **It does not restore the host-service hooks** (§2.3) and does not
clear `dwGob_apArchives` to NULL, nor reset the 256-handle table.

### 4.4 Asymmetries and retained state — VERIFIED original defects

1. **No cleanup on initialisation failure.** `StartOpeningCutscenes()` returning false skips
   `dwMain_ShutdownSubsystems()` entirely (§1.4).
2. **Hooks are never restored.** Neither `dwGob_savedDispatch`, `dwGob_savedFileOpen` nor
   `dwGob_savedFileClose` is ever written back.
3. **`dwGob_apArchives` is not NULLed** after freeing, so a later `dwGob_LoadArchive` would use
   dangling pointers. Benign only because shutdown is terminal.
4. **`dwGob_critSec` is never destroyed** (`DeleteCriticalSection` not observed in this path).
5. The 256-entry handle table is not reset at shutdown.

---

## 5. Resource-system integration

- **Resource initialisation** happens inside `inits_Startup` via `dwGob_Startup`, which is itself
  step 6 — after the engine's own host-service initialisation (steps 4–5). The resource layer is
  therefore layered *over* a live engine table, not alongside it.
- **Resource shutdown** happens last-but-one via `dwCore_ShutdownPaths` → `dwGob_Shutdown`, after
  display and animation have already been torn down.
- **Archive-backed writes are a silent no-op** (`dwGob_Write` returns 0 for `inUse == 2`), resolving
  the Milestone 3 open question.
- **`0x53DA70` vs the scratch buffer.** The historical static-symbol claim of a
  `HostServices*` at `0x53DA70` remains **unapplied**. That address lies inside the verified
  260-byte `dwGob_pathScratch` (`0x53DA08…0x53DB0C`), and no definition exists there in the
  database. No overlapping definition was created, per instruction. The conflict stays **unresolved**.
- **Runtime path construction was NOT observed.** The split rule (`strstr(path,".GOB")`, then last
  `\`) is statically recovered; whether callers emit uppercase `.GOB` remains **unverified**. No
  runtime capture is claimed.

---

## 6. Engine lineage against OpenJKDF2 @ `08ebbaa0`

**Confirmed equivalent**
- `stdGob_Startup` ≡ OpenJKDF2's (copy 112 B into a static table, set `pGobHS`, set `bInit = 1`);
  statics contiguous with `pGobHS` at exactly `+0x70`.
- `stdGob_Shutdown` ≡ OpenJKDF2's exactly: a single `stdGob_bInit = 0`.
- `stdGob_Free` ≡ OpenJKDF2's: null-check, `stdGob_FreeEntry`, then free.
- The build path `D:\droids_src\std\Win95\stdGob.c` and its diagnostic line numbers.

**Confirmed divergence (DroidWorks-specific)**
- A **three-layer** host-service arrangement (engine table → `dwGob` snapshot → `inits_Startup`
  path-rewriting wrapper). OpenJKDF2 has no equivalent intermediate layer.
- `dwGob_critSec` serialising open, close and shutdown.
- The 12-slot, directory-keyed archive registry with lazy loading.
- `dwGobHandle` with `bTextMode` CRLF translation.
- Cascading, all-or-nothing initialisation with **no** cleanup on failure; OpenJKDF2's lifecycle is
  hook-driven and does not exhibit this structure.

**Unresolved**
- HostServices slots `0x00`–`0x1F`, `0x2C`–`0x2F`, `0x50`, `0x58`, `0x5C`–`0x6F`.
- Whether the two registry keys (`0x527CC0`, `0x528328`) are related.
- Coupling of simulation and presentation scheduling.

OpenJKDF2 was used only to corroborate; every equivalence above was first established from the
target binary, and no slot was identified by name correspondence alone.

---

## 7. Semantic database enrichment

All edits were read back; the project was saved.

### 7.1 Functions — 5 renamed (previously `FUN_*`), plus 21 prototype applications

New names: `stdGob_Free` `0x502A40`, `stdGob_Shutdown` `0x5026E0`, `stdGob_FreeEntry` `0x502A60`,
`dwCore_ShutdownPaths` `0x4117E0`, `dwMain_RunApp` `0x506FC0`.

**Parameters — 21 functions changed and verified** (Milestone 3 reconciliation): 14 `dwGob_*` and
7 `stdGob_*`. Re-read afterwards; **zero generic `param_N` remain** in the resource subsystem.
Already correct before this session: `stdGob_LoadEntry`, `stdGob_FileOpen`, `stdGob_Load`.

**Meaningful locals — 2 changed and verified** in `stdGob_FileOpen`: `nameBuffer` (`Stack[-0x80]:127`)
and `nameBufferNul` (`Stack[-0x1]:1`), from the `_strncpy(dest, aName, 0x7F)` + explicit-terminator
pattern. **Blocked (1):** `char[127]` will not persist on that decompiler variable; four spellings
were tried and all left it reported `unknown`. Recorded as blocked, not complete.

**Non-applicable:** `dwGob_AllocHandle` (no parameters, no meaningful locals). Remaining variables in
the subsystem are decompiler temporaries and `extraout_*` values, classified individually rather than
by storage class.

### 7.2 Globals — 9 renamed (all previously autogenerated labels)

| Address | Before | After |
|---|---|---|
| `0x53D910` | `dwString_0053d910` | `dwCore_sourcePath` |
| `0x53D920` | `dwString_0053d920` | `dwCore_installPath` |
| `0x53D940` | `dwString_0053d940` | `dwCore_workingDirectory` |
| `0x53D8EC` | `DAT_0053d8ec` | `dwGob_savedFileOpen` |
| `0x53D90C` | `DAT_0053d90c` | `dwGob_savedFileClose` |
| `0x65BE0C` | *(generated)* | `dwMain_bQuitRequested` |
| `0x65BE24` | *(generated)* | `dwMain_bLoopRunning` |
| `0x65BD7C` | *(generated)* | `dwMain_hInstance` |
| `0x65BD78` | *(generated)* | `dwMain_nShowCmd` |

The three path names are independently corroborated: `dwCore_ShutdownPaths` frees exactly those
three strings, and each is logged with a matching format string ("Source Path: %s",
"Install Path: %s", "Working Directory: %s").

### 7.3 Types

**Created this milestone:** none. **Created previously and still in force:** `stdGobHeader` (12),
`stdGobDiskEntry` (136), `GobFileHandle` (16), `Gob` (172), `dwGobHandleKind`, `dwGobHandle`
(with `bTextMode`/`pHandle`). **Not migrated:** `HostServices` (§2.4).

---

## 8. Outstanding obligations and revisit conditions

1. **HostServices full extent** — slots `0x00`–`0x1F`, `0x2C`–`0x2F`, `0x50`, `0x58`, `0x5C`–`0x6F`
   unattributed. Revisit by tracing producers of the incoming table before `dwGob_Startup`.
2. **Type migration** — blocked on (1); would need either extension of the shared type or a new
   program-local interface with per-site migration.
3. **`dwMain_bQuitRequested` producers** — who sets it besides the `DestroyWindow` path.
4. **Simulation/presentation coupling** — requires tracing `dwSegment_Tick`.
5. **The two registry keys** — `0x527CC0` vs `0x528328`.
6. **`0x53DA70`** static-symbol conflict — unresolved; no definition created.
7. **Uppercase `.GOB` path emission** — unverified; needs a caller trace.
8. **`dwPlayer_basePath` / `dwPlayer_profileDir`** producers — freed at shutdown but not created in
   `inits_Startup`.
9. **Milestone 3 carry-forwards** — unchanged and still open: the exact runtime path format,
   `FUN_0050DC80` at slot `0x58`, and malformed-archive behaviour.
10. **`nameBuffer` array type** — blocked by a tool limitation.