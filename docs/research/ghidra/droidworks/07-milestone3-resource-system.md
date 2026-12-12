# Milestone 3 — Resource System and GOB Archives

**Target:** `DroidWorks.exe` sha256 `b72a09c4…e346`, PE32 x86:LE:32, ImageBase `0x400000`.
**Resume point:** `2ca057d`. **Reference:** OpenJKDF2 @ `08ebbaa0` (immutable, corroborating only).
**Reference archives:** `dwMin.gob` (12,896,041 B), `dwCD.gob` (174,259,022 B),
`dwHD.gob` (49,836,177 B), `dwStream.gob` (19,328,518 B) — all four from the original installer.

Every raw-byte conclusion below uses the **PE section mapping**, not `VA − ImageBase`. The mapping
was re-validated this session against the anchor string `"Cog %s: execution started."` @ `0x52A290`
(exact match at raw `0x128690`). This matters: the preceding audit's retracted conclusions all
trace to the naive mapping.

Confidence: **VERIFIED** = proven from target binary or original data files;
**CORROBORATED** = agreement with OpenJKDF2 that is independently consistent with the target;
**INFERRED**/**HYPOTHESIS** as marked.

---

## 1. GOB archive format — VERIFIED

Recovered independently from the executable (`stdGob_LoadEntry` @ `0x502740`) and validated against
**5,616 directory entries across all four original archives** (268 + 3,986 + 1,354 + 8), **100 %
conforming** with zero exceptions.

### 1.1 File header — 12 bytes

| Offset | Size | Type | Value | Meaning |
|---|---|---|---|---|
| `0x00` | 4 | char[4] | `"GOB "` (`0x20424F47` LE) | magic |
| `0x04` | 4 | uint32 | `20` | version |
| `0x08` | 4 | uint32 | `12` | `entryTableOffs` — file offset of `numFiles` |

Both fields `0x04` and `0x08` are identical in all four archives. Validation in `stdGob_LoadEntry`:

```c
_strncpy(headerBuf, hdr, 0xC);              // read the 12-byte header
if (_strncmp(headerBuf, "GOB ", 4) != 0) {
    errorPrint("D:\droids_src\std\Win95\stdGob.c", 271,
               "Error: Bad signature in header of gob file.\n");  return 0;
}
if (version != 0x14) {                       // 0x14 == 20
    errorPrint("D:\droids_src\std\Win95\stdGob.c", 278,
               "Error: Bad version %d for gob file\n", version);  return 0;
}
fseek(hGobFile, entryTableOffs, SEEK_SET);   // seek to 12
fileRead(hGobFile, &numFiles, 4);            // numFiles @ file offset 0x0C
```

**Version `20` is the only accepted value** — a hard equality test, not a range. The engine cannot
read any other version.

Note the embedded build path **`D:\droids_src\std\Win95\stdGob.c`** with line numbers `271` and
`278`. OpenJKDF2's reconstruction emits the same file with lines `270` and `277` — **exactly one
less**, consistent with a single added line near the top of that file. This is strong evidence that
OpenJKDF2's `src/Win95/stdGob.c` is a close reconstruction of the same original source (see §7).

### 1.2 Directory — `numFiles` records of 136 bytes at offset `0x10`

```
entryTableOffs (=12)  ->  uint32 numFiles
0x10 + i*136          ->  struct stdGobDiskEntry:
                             +0x00  uint32 fileOffset
                             +0x04  int32  fileSize
                             +0x08  char   fname[128]
```

**Record stride is 136 (`0x88`)**, confirmed by the allocation `pfnAlloc(numFiles * 0x88)` and by the
per-entry read `fileRead(hGobFile, entry, 0x88)`.

> **Correction to an earlier working assumption.** The name is *not* at offset 0. An initial parse
> that assumed `{fname[128], offset, size}` produced a perfectly plausible but wrong layout and left
> an unexplained 8-byte discrepancy at the end of every directory. The real layout puts
> `fileOffset`/`fileSize` **before** the name, which makes the data region begin exactly
> immediately after the last record with no overlap.

### 1.3 Resource data region

Begins at `0x10 + numFiles*136`. Verified properties, identical in all four archives:

- The **first** entry's `fileOffset` **equals** the data-region start exactly.
- Offsets are **strictly increasing**, **non-overlapping**, and **perfectly contiguous**
  (`entry[i].offset + entry[i].size == entry[i+1].offset` throughout).
- The **last** entry ends **exactly at EOF**.
- No padding, alignment gaps, compression or encryption is present: payloads are raw
  `RIFF…WAVE`, plain text, and `.rec` data.

| Archive | entries | data start | last end | filesize | contiguous |
|---|---|---|---|---|---|
| `dwStream.gob` | 8 | `0x450` | `0x126EE06` | `0x126EE06` | ✔ |
| `dwMin.gob` | 268 | `0x8E70` | `0xC4C729` | `0xC4C729` | ✔ |
| `dwHD.gob` | 1,354 | `0x2CF60` | `0x2F87091` | `0x2F87091` | ✔ |
| `dwCD.gob` | 3,986 | `0x845A0` | `0xA62FB4E` | `0xA62FB4E` | ✔ |

These are properties **observed in the available samples**; the executable enforces only the
signature, version and directory walk. Contiguity and EOF-exactness are not validated by the reader.

### 1.4 Filename representation

- 128-byte fixed field, NUL-terminated, ASCII.
- **Backslash `\` separators only**; no `/`, no drive letters, no leading separators observed.
- **All lowercase** across all 5,616 entries (zero exceptions).
- Maximum observed length 40 characters (`dwCD.gob`); the field allows 127 + NUL.
- Names **may contain subdirectories** (e.g. `mission\sound\00taccomplish.wav`).

---

## 2. In-memory object model — VERIFIED, and it matches OpenJKDF2 byte-for-byte

`stdGob_Load` @ `0x5026F0` allocates **`0xAC` = 172 bytes** and calls
`stdGob_LoadEntry(pGob, filename, numFileHandles, bMMapFile)`.

`Gob` (172 bytes) — every offset below was confirmed from a distinct access in the binary:

| Offset | Size | Field | Evidence |
|---|---|---|---|
| `0x00` | 128 | `fpath` | `_strncpy(pGob, pFilename, 0x7F)`; NUL at `[0x7F]` |
| `0x80` | 4 | `hGobFile` | result of `pGobHS->fileOpen(fpath,"rb")` |
| `0x84` | 4 | `numFiles` | read from file offset `0x0C` |
| `0x88` | 4 | `entries` | `pfnAlloc(numFiles*0x88)` |
| `0x8C` | 4 | `pDirHash` | `FUN_00501BE0(0x400)` — **1024 buckets** |
| `0x90` | 4 | `numHandles` | = `param_3` |
| `0x94` | 4 | `aHandles` | `pfnAlloc(numHandles << 4)` |
| `0x98` | 4 | `pCurHandle` | zeroed at load |
| `0x9C` | 4 | `bFileMap` | set only on the mmap path |
| `0xA0` | 4 | `pBase` | `MapViewOfFile` result |
| `0xA4` | 4 | `hFile` | `CreateFileA` handle |
| `0xA8` | 4 | `hMapFile` | `CreateFileMappingA` handle |

**172 bytes is exactly OpenJKDF2's `Gob`**, field for field — CORROBORATED and mutually consistent.

`GobFileHandle` (16 bytes), from `stdGob_FileOpen`: allocation `numHandles << 4` (16 B each) and
the four-word initialisation `bUsed=1; parent=pGob; entry=entryPtr; offset=0`.

Two storage back-ends exist. With `bMMapFile != 0` the engine uses
`CreateFileA` → `CreateFileMappingA` → `MapViewOfFile` and `LocalAlloc(0x40, numHandles<<4)`;
otherwise a plain `fileOpen` and `dwHS->pfnAlloc`. In DroidWorks the mmap branch is reachable from
the API but `dwGob_LoadArchive` always passes `bMMapFile = 0` (**VERIFIED**).

### 2.1 `dwGobHandle` — DroidWorks' own file-handle wrapper (12 bytes)

| Offset | Field | Values | Evidence |
|---|---|---|---|
| `0x00` | `inUse` | `0`=free, `1`=OS file, `2`=GOB resource | `dwGob_AllocHandle` tests `==0`; every op branches on `1` vs `2` |
| `0x04` | `bTextMode` | `1` = translate newlines | set to 1 iff mode string lacks `'b'` |
| `0x08` | `pHandle` | OS handle or `GobFileHandle*` | passed to the close/seek/read ops |

`bTextMode` is **VERIFIED** by `dwGob_Gets` @ `0x4154E0`: when set, a trailing `"\r\n"` is rewritten
to `"\n\0"`. This is a DroidWorks-specific addition with no counterpart in OpenJKDF2.

An enum `dwGobHandleKind {0,1,2}` was created in `/dw` to document the tag values.

---

## 3. Resource resolution — VERIFIED

### 3.1 Dispatch (`dwGob_Open` @ `0x415130`, a 6-byte thunk target)

```c
EnterCriticalSection(&dwGob_critSec);
r = dwGob_IsGobPath(path) ? dwGob_OpenFromGob(path, mode)
                          : dwGob_OpenOsFile(path, mode);
LeaveCriticalSection(&dwGob_critSec);
```

~~**Every** file operation in the engine passes through this critical section.~~

> **CORRECTED (Milestone 4).** The sentence above is **false** and is retained only for provenance.
> A scan of all eleven `dwGob_*` entry points found `EnterCriticalSection` in exactly **two** —
> `dwGob_Open` and `dwGob_Close`. `dwGob_Eof`, `dwGob_Tell`, `dwGob_Seek`, `dwGob_Read`,
> `dwGob_Gets`, `dwGob_Write` and `dwGob_Printf` take **no** lock. Only the *open* path is
> serialised, not "every file operation". §4.4 was right and §3.1 contradicted it; §4.4 is the
> authoritative statement.

### 3.2 Archive-vs-loose decision (`dwGob_IsGobPath` @ `0x414EA0`)

```c
return FUN_005082A0(path, ".GOB") != NULL;      // literal @ 0x527ECC
```

`FUN_005082A0` is a **substring search**, not a comparison: it has an explicit single-character fast
path and returns a pointer into the haystack. So the test is **"the path contains `.GOB` anywhere"**,
and it is **case-sensitive** — the literal is uppercase `".GOB"`.

> **Correction to an existing database comment.** `dwGob_IsGobPath` carries a comment claiming a
> "string compare against the literal". The mechanism is a substring search. The conclusion (the
> name is right) stands; the stated mechanism did not.

### 3.3 Splitting the path (`dwGob_OpenFromGob` @ `0x415190`)

1. Computes the path length with an inline `repne scasb`, then copies the path into a **260-byte
   static scratch buffer at `0x53DA08`** (`rep movsd` + byte tail). The 260-byte extent is proven by
   `dwGob_Printf`'s `FUN_00508420(scratch, 0x104, …)`; `0x53DA08 + 0x104 = 0x53DB0C`, immediately
   before the handle array at `0x53DB10`. **No bounds check** is performed on the copy — a path
   longer than 259 characters overflows into adjacent `.data`.
2. `_strrchr(scratch, '\\')` — verified genuinely *last* occurrence: the function finds the
   terminator, then sets **`STD`** and scans backwards.
3. No separator → **return NULL** (a bare name is never an archive resource).
4. NUL-terminate at the separator; `dwGob_LoadArchive(dir)`.
5. `stdGob_FileOpen(archive, basename)`.
6. `dwGob_AllocHandle()`, then set `bTextMode` from the mode string, `inUse = 2`, `pHandle = …`.

### 3.4 Archive selection (`dwGob_LoadArchive` @ `0x415290`)

```c
for (i = 0; i < 12; i++) {                       // dwGob_apArchives @ 0x53E710
    if (apArchives[i] == NULL) {
        apArchives[i] = stdGob_Load(dir, 0x40, 0);   // 64 handles, no mmap
        return apArchives[i];
    }
    if (strcmp(dir, apArchives[i]->fpath) == 0) return apArchives[i];
}
return NULL;                                     // 12 slots exhausted
```

**There is no cross-archive search.** An archive is keyed by the **exact directory string** taken
from the requested path. The first time a given directory is seen, that string is itself opened as a
GOB file; afterwards it is matched by exact string equality against each already-open archive's
`fpath`. Capacity is **12 archives**, loaded lazily, 64 handles each.

> **Correction to the milestone brief.** The brief describes "search precedence across the four
> known GOB archives". The four files are simply the set the installer ships; the engine's model is
> *directory-keyed*, with room for 12. There is no ordered search and no fallback between archives.

### 3.5 Name lookup inside an archive (`stdGob_FileOpen` @ `0x502AF0`)

```c
_strncpy(local, aName, 0x7F); local[0x7F] = 0;
stdString_sub_506770(local);                    // lowercases in place  <-- VERIFIED
entry = hashFind(gob->pDirHash, local);         // 1024 buckets
if (!entry) return NULL;
for (h = gob->aHandles, i = 0; i < gob->numHandles; i++, h += 16)
    if (h->bUsed == 0) { h->bUsed=1; h->parent=gob; h->entry=entry; h->offset=0; return h; }
return NULL;
```

`FUN_005088C0` is **`tolower`** (ASCII fast path `'A'..'Z' → +0x20`, with a locale-aware
fallback and a re-entrancy guard). So **lookups are case-insensitive** via lowercasing.

### 3.6 The hash key is the BASENAME — this resolves the directory question

In `stdGob_LoadEntry`, when each directory record is inserted:

```c
pb = entry + 8;                       // fname
last = pb;
while (*pb) { if (*pb == '\\') last = pb; pb++; }     // track LAST backslash
if (*last == '\\') last++;                            // skip past it
if (hashFind(pDirHash, last) == 0) hashInsert(pDirHash, last, entry);
```

The stored key is the name with **everything through the last backslash removed**. So
`mission\sound\00taccomplish.wav` is reachable as `00taccomplish.wav`.

This closes the apparent contradiction between a last-separator path split and subdirectory-bearing
entry names: the on-disk subdirectory structure is used **only** to reduce the entry to a basename
for hashing.

### 3.7 Duplicate handling — VERIFIED, with a real case

Insertion is guarded by `if (hashFind(key) == 0)`, i.e. **first entry wins**; later duplicates are
silently discarded. This is observable in the shipped data: `dwCD.gob` contains two duplicate
basenames —

| name | first index | second index | payloads |
|---|---|---|---|
| `images\d_inclines.rle` | 121 (`0x0C0ACB4`) | 548 (`0x1B5AFE2`) | byte-identical, same size |
| `images\d_lever.rle` | 122 (`0x0C10A5C`) | 549 (`0x1B60D8A`) | byte-identical, same size |

Index 121/122 are retained. (The payloads being identical means the choice is not externally
observable, but the rule itself is proven by the guard.)

> **CORRECTED (Milestone 4).** The claim below is **false** on two counts and is retained only for
> provenance. The original test compared **full names**, not basenames, so it could not detect
> duplicates whose directory prefixes differ.

~~**Across archives there are ZERO duplicate names** — all 5,616 basenames are globally unique.
Consequently *archive* precedence is not merely absent by design; it is also **unobservable** from
the shipped data, and no inventory-based corroboration is possible.~~

**Corrected measurement, keyed on the basename actually used as the hash key:**

| Archive | entries | duplicate full names | duplicate **basenames** |
|---|---|---|---|
| `dwMin.gob` | 268 | 0 | 0 |
| `dwCD.gob` | 3,986 | 2 | **3** |
| `dwHD.gob` | 1,354 | 0 | 0 |
| `dwStream.gob` | 8 | 0 | 0 |

- **Within `dwCD.gob` there are 3 basename collisions, not 2.** The third, `grate_fl.mat`, was
  invisible to the full-name test because the two copies live under *different* directories —
  `mission\3do\mat\grate_fl.mat` (index 1341) and `mission\mat\grate_fl.mat` (index 2135),
  both 16,524 bytes. Since the hash key is the basename, **these two collide in the live lookup**,
  and index 1341 wins.
- **Across archives there are 7 basename collisions**, all between `dwCD.gob` and `dwHD.gob`
  (`1psbat01.3do`, `2psbat01.3do`, `3psbat01.3do`, `gray.mat`, `psbatbd.mat`, `psbatbk.mat`,
  `red.mat`). No name appears in more than two archives, and none in all four.
- Totals: **5,616 entries, 5,606 distinct basenames, 10 collisions.**

This *strengthens* rather than weakens the resolution conclusion: the colliding pairs frequently
differ in **size and payload** (`1psbat01.3do` is 9,657 B in `dwCD.gob` but 9,596 B in `dwHD.gob`),
so basename resolution would be genuinely ambiguous if it ever crossed archives. The directory-keyed
model with no cross-archive search is therefore **load-bearing**, not incidental.

### 3.8 Handle allocation (`dwGob_AllocHandle` @ `0x415320`)

Linear scan of `dwGob_aHandles` @ `0x53DB10` for the first `inUse == 0`, bounded by `0x53E710`.
`0x53E710 − 0x53DB10 = 0xC00 = 3072` bytes = **256 × 12**, independently confirming
`sizeof(dwGobHandle) == 12` and a **256-handle** global limit. This corroborates `dwGob_Startup`'s
initialisation loop, which zeroes the same region as **768 dwords** (`0x300 × 4 = 3072`).

Exhaustion returns NULL; there is no eviction or reuse-by-age. Handles are freed by `dwGob_Close`.

---

## 4. HostServices integration and hook chain — VERIFIED

### 4.1 File-operation slot map

`dwGob_Startup` installs DroidWorks' wrappers into the caller's `HostServices` at these **byte
offsets**, having first saved the original 28-dword (112-byte) block:

| Offset | Dword | Installed | Role |
|---|---|---|---|
| `0x30` | `0x0C` | `dwGob_Open` | fileOpen |
| `0x34` | `0x0D` | `dwGob_Close` | fileClose |
| `0x38` | `0x0E` | `dwGob_Read` | fileRead |
| `0x3C` | `0x0F` | `dwGob_Gets` | fileGets |
| `0x40` | `0x10` | `dwGob_Write` | fileWrite |
| `0x44` | `0x11` | `dwGob_Eof` | fileEOF |
| `0x48` | `0x12` | `dwGob_Tell` | fileTell |
| `0x4C` | `0x13` | `dwGob_Seek` | fileSeek |
| `0x54` | `0x15` | `dwGob_Printf` | printf |
| `0x58` | `0x16` | `FUN_0050DC80` | (unresolved) |

Slot `0x50` (`0x14`) is **not** hooked — a gap between `dwGob_Printf` and the `0x58` entry.
Every slot was cross-confirmed from the consumer side: `dwGob_Close` calls `savedDispatch+0x34`,
`dwGob_Read` uses `+0x38`, `dwGob_Gets` `+0x3C`, `dwGob_Tell` `+0x48`, `dwGob_Seek` `+0x4C`,
`dwGob_Eof` `+0x44`. The map is therefore proven by *use*, not merely by the installer.

### 4.2 `dwGob_Startup` sequence (`0x414EC0`)

1. `stdGob_Startup(pHS)` — the lower layer snapshots the same 112-byte block.
2. Zero 768 dwords of `dwGob_aHandles` (256 handles).
3. Zero 12 entries of `dwGob_apArchives`.
4. Copy 28 dwords of `pHS` into `dwGob_savedDispatch`; `dwGob_ppSavedDispatch = &dwGob_savedDispatch`.
5. Install the ten hooks (order above: `0x0E` before `0x0F`, i.e. Read before Gets, is deliberate
   in the source and visible in the emitted order).

Two independent snapshots of the HostServices therefore exist — one in the `stdGob` layer
(`0x647948`) and one in the DroidWorks layer (`dwGob_savedDispatch`). The lower layer is reached
through `pGobHS` (`0x6479B8`); the upper layer through `dwGob_ppSavedDispatch`.

### 4.3 `stdGob` layer statics — VERIFIED by exact adjacency

`stdGob_Startup` @ `0x5026B0` copies 28 dwords to `0x647948`, then sets `0x6479B8 = 0x647948` and
`0x6479BC = 1`. `0x647948 + 0x70 = 0x6479B8` exactly, so the three statics are
`{ HostServices gobHS[112]; HostServices* pGobHS; int bInit; }` — contiguous, in that order. This
matches OpenJKDF2's `gobHS` / `pGobHS` / `stdGob_bInit` triple exactly (**CORROBORATED**).

### 4.4 Synchronization

A single `CRITICAL_SECTION` (`dwGob_critSec` @ `0x6B6240`) guards open and close. The read/seek/tell/
eof operations do **not** take it — they rely on per-handle state. `dwGob_Printf` additionally uses
the same shared 260-byte scratch buffer as `dwGob_OpenFromGob` **without** holding the lock, so two
concurrent printf/open pairs can corrupt the buffer. Recorded as a **VERIFIED** thread-safety
hazard in the original.

---

## 5. Corrections to previously recorded premises

Recorded per the instruction to preserve history while not presenting superseded claims as fact.

| Prior claim | Status | Finding |
|---|---|---|
| `0x527BA8` is the "GOB name list" | **Incorrect** | It is a string `". dwCD.GOB dwHD.GOB dwMin.GOB dwStream.GOB"` inside an **InstallShield file-type table** (extension → containing archives: MAT, MIS, PLS, PUP, REC, RLE, SND, SPR, SUB, TXT, WAV, MOVIE …). It is installer metadata, not a runtime archive registry. |
| `0x53E710` is "owned-name storage" | **Incorrect** | `0x53E710` is `dwGob_apArchives`, 12 pointers ending at `0x53E740`. Proven by `dwGob_LoadArchive`'s bounds check `if (0x53E73F < ppuVar7) return NULL`. |
| "Search precedence across the four GOB archives" | **Incorrect** | No search exists; archives are keyed by exact directory string, 12 slots, lazy. |
| `0x53DA70` = `dwGob_pBaseServices` (`HostServices`) | **Suspect** | `0x53DA70` lies **inside** the 260-byte scratch buffer at `0x53DA08` (`0x53DA08…0x53DB0C`). The static-symbol entry conflicts with buffer usage. Not applied; deferred. |
| `dwGobHandle` fields unnamed | **Corrected** | `field_04` → `bTextMode`, `field_08` → `pHandle`, from data-flow evidence. |

Carried forward unchanged from the recovery session: 99/122 vtable candidates are genuine
(superseding the retracted 39/122); historical array extents are *region markers* (distance to the
next named symbol) rather than element counts; `stdBitmapRle_vtbl` @ `0x5201B8` is a verified
three-slot vtable; the oversized-array and `CRITICAL_SECTION` defects were repaired by the project
owner before the audit and verified repaired thereafter.

---

## 6. Database enrichment applied this session

All changes were read back; `Gob` propagation was confirmed in `dwGob_LoadArchive`'s recompiled
decompilation (`stdGob_Load(…, 0x40, 0)` replacing `FUN_005026f0`). Project saved (`saved_files: 1`).

**Types created** (program-local category `/dw`; no externally managed archive touched):

| Type | Size | Basis |
|---|---|---|
| `stdGobHeader` | 12 | header parse |
| `stdGobDiskEntry` | 136 | `numFiles * 0x88` + per-entry read |
| `GobFileHandle` | 16 | `numHandles << 4` + 4-word init |
| `Gob` | **172** | allocation size `0xAC`; 12 fields individually verified |
| `dwGobHandleKind` (enum) | 4 | handle tag values 0/1/2 |

**Functions renamed** (8), each from call-site evidence, none previously named:
`stdGob_Startup` `0x5026B0`, `stdGob_Load` `0x5026F0`, `stdGob_FileClose` `0x502BA0`,
`stdGob_FileSeek` `0x502BC0`, `stdGob_FileTell` `0x502C20`, `stdGob_FileEOF` `0x502C30`,
`stdGob_FileRead` `0x502C50`, `stdGob_FileGets` `0x502CD0`.

**Prototypes applied** (4), read back from the database:
`stdGob_LoadEntry(Gob*, char*, int, int)`, `stdGob_FileOpen(Gob*, char*)`,
`stdGob_Load(char*, int, int)`, `dwGob_AllocHandle(void)`.

**Structure fields renamed** (2): `dwGobHandle.field_04 → bTextMode`, `field_08 → pHandle`.

### 6.1 Parameter and meaningful-local enrichment (added Milestone 4)

> **Reconciliation note.** §6 above recorded prototypes but not the parameter/local obligations,
> which made it look as though nothing had been enriched. Inspection of the database showed the
> four prototype functions *did* carry correctly named and typed parameters, while **19 further
> functions in this subsystem still had generic `param_N`**. Those have now been completed. This is
> a documentation-coverage gap in §6, not evidence that mutations were skipped — but the underlying
> enrichment obligation was genuinely outstanding and is now discharged.

**Parameters — 21 functions changed and verified** (each prototype names *and* types its parameters):
14 in the `dwGob_*` layer (`dwGob_Open`, `OpenFromGob`, `OpenOsFile`, `LoadArchive`, `Close`, `Eof`,
`Tell`, `Seek`, `Read`, `Gets`, `Write`, `Printf`, `IsGobPath`, `Startup`) and 7 in the `stdGob_*`
layer (`stdGob_Startup`, `FileClose`, `FileSeek`, `FileTell`, `FileEOF`, `FileRead`, `FileGets`).
All were re-read after the edit; **zero generic `param_N` remain** in the subsystem.

Already correct before this session (3): `stdGob_LoadEntry`, `stdGob_FileOpen`, `stdGob_Load` —
their parameters were supplied by the Milestone 3 prototypes.

**Meaningful locals — 2 changed and verified** in `stdGob_FileOpen` @ `0x502AF0`:
`local_80 → nameBuffer` (`Stack[-0x80]:127`) and `local_1 → nameBufferNul` (`Stack[-0x1]:1`),
identified from the `_strncpy(dest, aName, 0x7F)` + explicit terminator pattern that precedes the
lowercase-and-hash sequence.

**Blocked (1):** giving `nameBuffer` the array type `char[127]`. `set_local_variable_type` accepts
the call but does not persist an array type on this decompiler variable; four spellings
(`char[127]`, `byte[127]`, `char [127]`, `uchar[127]`) all left it reported as `unknown`. The name
is applied and verified, and the 127-byte extent is visible in the storage listing, but the **type
could not be applied**. Recorded as blocked, not complete.

**Non-applicable:** `dwGob_AllocHandle` has no parameters and no meaningful locals. Across the
subsystem the remaining variables are decompiler temporaries and `extraout_*` values, classified
individually rather than by storage class.

**Globals corrected** (4 autogenerated labels replaced; types applied *before* naming so the
regenerated label could be overwritten, then read back):

| Address | Before | After | Type |
|---|---|---|---|
| `0x53DA08` | `DAT_0053da08` | `dwGob_pathScratch` | `undefined4[65]` = **260 B** |
| `0x647948` | `DAT_00647948` | `stdGob_hostServices` | `undefined4[28]` = **112 B** |
| `0x6479B8` | `PTR_006479b8` | `stdGob_pHS` | `pointer` |
| `0x6479BC` | `DAT_006479bc` | `stdGob_bInit` | (existing) |

Extent evidence for both array types: `dwGob_Printf` bounds the scratch at `0x104`, and
`stdGob_Startup`/`dwGob_Startup` each copy exactly 28 dwords. Pre-flight confirmed the ranges were
free (only three small units between `0x53DA08` and `0x53DB10`, and nothing named at `0x53DA70`),
and readback confirmed the immediate neighbours survived: `0x53DA00 dwGob_ppSavedDispatch`,
`0x53DB10 dwGob_aHandles`, `0x647940`/`0x6479C0` untouched.

**Deferred, with reason:** the `HostServices` type is currently **44 bytes** — a partial definition
ending at `pfnRealloc`. The block used by this subsystem is proven to be **112 bytes** with the
file-op slots at `0x30…0x58`. Extending a shared type would reshape every existing application site,
so it was deliberately **not** done here; the globals above are typed as plain dword arrays rather
than downgraded to the incomplete `HostServices`. Revisit as a dedicated shared-type change.

---

## 7. Engine lineage comparison against OpenJKDF2 @ `08ebbaa0`

Treated strictly as corroborating evidence; every equivalence below was first established from the
target binary.

**Confirmed equivalent**
- GOB magic, version constant 20, and both diagnostic strings (identical wording).
- The source file path `std\Win95\stdGob.c`, with line numbers differing by exactly one.
- `Gob` = 172 bytes, field-for-field; `GobFileHandle` = 16 bytes; 1024-bucket directory hash;
  136-byte on-disk record.
- `stdGob_Startup`'s three-static layout and the `pGobHS` adjacency.
- `stdGob_Load`/`stdGob_LoadEntry` split and their argument lists.

**Confirmed divergence (DroidWorks-specific)**
- A **second** HostServices layer: `dwGob_Startup` installs ten `dwGob_*` wrappers over the engine's
  file operations and snapshots the originals. OpenJKDF2 hooks the same functions but has no
  intermediate `dwGob_*` dispatch layer.
- `dwGob_critSec` serialising open/close — absent from OpenJKDF2.
- `dwGobHandle` with `bTextMode` CRLF translation — absent from OpenJKDF2.
- Directory-keyed archive registry with 12 slots — OpenJKDF2 has no equivalent indirection.
- OpenJKDF2's `STDGOB_COMPACT_ENTRIES` (128-byte name stripped from resident entries) is a modern
  addition; the **original keeps the full 136-byte record resident**, as proven by
  `pfnAlloc(numFiles * 0x88)`.
- OpenJKDF2's embedded-resource path and memory-mapped QOL extensions have no counterpart here.

**Unresolved**
- The slot at HostServices `0x58` (`FUN_0050DC80`) is hooked but not yet identified.

---

## 8. Open questions and revisit conditions

1. **Exact runtime path format.** The mechanism is proven (contains `.GOB`; split at last `\`;
   directory keys the archive; basename keys the resource), but no captured sample of an actual
   runtime path string was obtained. Revisit by tracing a caller of the hooked `fileOpen`.
2. **Case sensitivity of the `.GOB` test.** `strstr(path, ".GOB")` is case-sensitive and uppercase;
   whether callers reliably emit uppercase extensions is unverified. Revisit with a caller trace.
3. **`FUN_0050DC80`** at HostServices slot `0x58`.
4. **`0x53DA70`** static-symbol conflict with the scratch buffer (§5).
5. **Malformed-archive behaviour beyond signature/version.** The reader does not validate offsets,
   ordering or EOF; a corrupt directory yields out-of-range reads with no check. Documented as
   observed, not as an enforced constraint.
6. ~~**`dwGob_Write` / `dwGob_Printf`** on a GOB resource handle~~ — **RESOLVED (Milestone 4).**
   `dwGob_Write` @ `0x415570` branches only on `inUse == 1` and **returns 0 for an archive-backed
   handle** (`inUse == 2`); it never touches the archive. Writes to a GOB resource are therefore a
   silent no-op returning success, not an error. `dwGob_Printf` formats into the shared 260-byte
   `dwGob_pathScratch` and forwards to `dwGob_Write`, so it inherits the same no-op behaviour.
7. **`HostServices` overall extent** — the file-op block `0x30…0x58` is proven; the full struct
   remains partially characterised and must not be assumed complete.

## 9. Not done / out of scope

No renderer, workshop or unrelated COG research was performed. No Milestone 2 obligation was closed;
the carried-forward items remain open except where they directly affected this subsystem.