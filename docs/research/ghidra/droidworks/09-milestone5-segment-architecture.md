# Milestone 5 — Segment architecture, application modes and scheduling

**Status:** IN PROGRESS — first increment. Segment object model, virtual dispatch, the message
pump and the timing model are established from disassembly; the full application-mode transition
graph, presentation boundaries and segment cleanup paths are **not yet complete**.
**Resumed from:** `642b351`. **Target:** unmodified. **OpenJKDF2:** untouched at `08ebbaa0`.
**Date:** 2026-08-08.

---

## 0. Bounded reconciliation of Milestone 4 (task item 1)

| # | Item | Result |
|---|---|---|
| 1 | Were the M3 locking / basename corrections actually committed? | **YES.** They are in commit **`169b756`**, not in the final M4 commit `642b351` — which is why that document was absent from `642b351`'s file list. Verified present in `HEAD`: the two `**CORRECTED (Milestone 4).**` markers survive at lines 167 and 272 of `07-milestone3-resource-system.md`, and the corrected figures (`5,606 distinct basenames`, the `dwCD.gob` table) are intact. |
| 2 | Parameter *functions* vs *parameters* | **Corrected below.** M4's "21 functions enriched" counted functions. The individual-parameter count is **39** (26 across the 14 `dwGob_*`, 13 across the 7 `stdGob_*`). Only **16** of the 21 functions were *measured* to have generic `param_N` beforehand; the other 5 were already named and I restated them with added types, so they are not "renames". |
| 3 | Non-restoration: local or program-wide? | **Upgraded, with a stated limit.** Xref enumeration shows each of the four saved-dispatch slots (`0x53E740`, `0x53DA00`, `0x53D8EC`, `0x53D90C`) has **exactly one writer**, and every one is an installation/snapshot site. Non-restoration therefore holds program-wide *for direct references*; writes through computed pointers cannot be excluded. |
| 4 | Partial structures | **Clarified.** A verified partial structure may contain explicit unknown regions. `HostServices` remains 44 bytes with slots `0x08`–`0x1C`, `0x20`, `0x24` and `0x30`–`0x4C` unattributed; that does **not** establish its total size, and no fields have been invented to fill it. |

Carried forward: the **HostServices type migration** remains outstanding and unstarted. It is not
repeated here, but §4 below adds genuinely new evidence about two of its unattributed slots.

---

## 1. The segment object — 20 bytes, layout VERIFIED

`dwSegment_Ctor` (`0x4341E0`, `__fastcall`) is small enough to be exhaustive:

```c
undefined4 * dwSegment_Ctor(undefined4 *p) {
    *(byte *)(p + 1) = 0;      // +0x04
    p[3] = 0;                  // +0x0C
    p[4] = 0;                  // +0x10
    *p  = dwSegment_vtbl;      // +0x00
    dwSegment_ResetClock(p);
    return p;
}
```

| Offset | Size | Role | Evidence |
|---|---|---|---|
| `+0x00` | 4 | **vptr** | set by `Ctor`; read as `*vptr` at every virtual call site |
| `+0x04` | 1 | **suspended flag** | set to 1 by `Suspend`, cleared by `Resume`, tested by `GetElapsed` |
| `+0x08` | float | clock **start** time (seconds) | written by `ResetClock` |
| `+0x0C` | float | clock **suspend** time (seconds) | written by `ResetClock` and `Suspend` |
| `+0x10` | float | **accumulated** offset (seconds) | zeroed by `ResetClock`; added to by `Resume`; subtracted by `GetElapsed` |

Offsets `0x00`–`0x13` inclusive = **20 bytes**, exactly the `FUN_00507AA0(0x14)` allocation in
`StartOpeningCutscenes`. **The application object is therefore base-sized**: the 20-byte allocation
is a complete segment object, and `*piVar4 = dwApp_vtbl` afterwards replaces only the vptr.

Offset `+0x04` is a single byte but the following 3 bytes to `+0x08` are uninitialised by `Ctor`
(padding, or a field written elsewhere — unresolved).

## 2. Virtual dispatch — slot contracts and a corrected extent

`dwSegment_vtbl` @ `0x51E120`, `dwApp_vtbl` @ `0x51EE40`. Slot-by-slot, validated by reading the
raw PE bytes through the section table (anchor-verified), not from the database:

| Slot | `dwSegment_vtbl` | `dwApp_vtbl` | Contract |
|---|---|---|---|
| 0 | `0x402CB0` `dwSegment_DefaultReturnTrue` | **`0x419BD0` `dw_Startup`** | initialisation, returns bool |
| 1 | `0x402CC0` | `0x402CC0` | no-op stub (varargs, returns nothing) |
| 2 | `0x434280` `dwSegment_Suspend` | `0x434280` | mark suspended, stamp `+0x0C` |
| 3 | `0x4342C0` `dwSegment_Resume` | `0x4342C0` | clear flag, accumulate elapsed |
| 4 | `0x402CC0` | `0x402CC0` | no-op stub |
| 5 | `0x402CD0` `dwSegment_DtorDelete` | **`0x41A7D0`** (calls `dw_Shutdown`) | **destructor** |
| 6 | `0x403780` | **`0x41AAB0`** | unresolved |
| 7 | `0x444450` | **`0x41ACE0`** | unresolved |

**`dwApp_vtbl` overrides slots 0, 5, 6 and 7** and shares slots 1–4 with the base.

Two consequences worth stating precisely:

- **Both vtables are declared `pointer[6]` in the database, but slot 7 is populated with valid code
  pointers in both.** This is direct, independent confirmation of the Milestone 2 finding that a
  symbol-file extent is a region marker and not a slot count — and here it applies to the *current*
  database, not only to the symbol file. The true extents are **not** established; only ≥8 is.
- **`dwApp_vtbl` adds no slots.** It only replaces implementations, so a derived application object
  needs no more than the base 20 bytes. This is what makes the 20-byte allocation self-consistent
  rather than merely plausible.

`dwSegment_DtorDelete` (`0x402CD0`) and the app's slot-5 implementation (`0x41A7D0`) are both
`__thiscall(void*, byte)` and both do `if (param_1 & 1) FUN_00505000(this)` — the signature of a
**scalar deleting destructor**, where the byte selects whether storage is freed. `0x41A7D0` calls
`dw_Shutdown(this)` first.

**Caution on slot 0:** `dwSegment_DefaultReturnTrue` returning a constant 1 is consistent with a
"did initialisation succeed" virtual, and the application overrides it with `dw_Startup`, which
returns `bool`. That is a coherent reading but rests on two data points; treat the *meaning* as
PROBABLE, not verified.

## 3. `dwSegment_SignalQuit` — name NOT corroborated (task item 2)

The task's suspicion is well founded. The entire function is:

```c
void dwSegment_SignalQuit(void) { DAT_0053E8AC = 1; }
```

`0x53E8AC` is `dwSegment_bQuit`. It takes no `this`, touches no segment, and calls nothing — so it
cannot be a method on a segment and cannot "signal" anything across an interface.

Its behaviour in the gated initialisation sequence does not match that contract either:
`StartOpeningCutscenes` uses the result as a gate (`if (dwSegment_SignalQuit())`) although the
function returns `void`, so the gate reads an unspecified register. Meanwhile `dwSegment_Tick`
*clears* the same flag (`DAT_0053e8AC = 0`) on the quit path.

**Classification: the historical name is not supported by behaviour.** Two readings remain open and
neither is asserted: (a) the name is a transcription artefact and the function actually
*initialises* the quit flag as part of segment startup; (b) it is genuinely a request, and the
gate is an original defect reading an unset return. Distinguishing them requires the callers of
`0x53E8AC`, which is future work.

## 4. Two genuinely new HostServices fields (task item 8)

`dwSegment_ResetClock` is short enough that its instructions are unambiguous, and they **contradict
the decompiler**:

```asm
MOV EAX, [0x006B6258]        ; dwHS
CALL dword ptr [EAX + 0x2C]  ; <-- HostServices slot 0x2C : tick source, no arguments
MOV dword [ESP+0x4], EAX
MOV ECX, [0x006B6258]
FILD qword ptr [ESP+0x4]     ; raw tick count
FDIV float ptr [ECX]         ; <-- HostServices slot 0x00 : float ticks-per-second
FST  float ptr [ESI+0x8]
```

Ghidra renders this as `dwHS[1].pad_0x00[0]` and `dwHS->pad_0x00[0]`, which reads as though slot
`0x04` held a pointer to a function pointer. **It does not.** The real access is `call [dwHS+0x2C]`
divided by a float at `[dwHS+0x00]`.

Two slots that Milestone 4 recorded as unattributed are now resolved:

| Slot | Role | Confidence |
|---|---|---|
| `0x00` | **float ticks-per-second** (clock resolution / scale factor) | VERIFIED |
| `0x2C` | **tick-source callback** — returns a raw integer tick count, no arguments | VERIFIED |

**Timing model:** `seconds = tickSource() / ticksPerSecond`, computed identically in `ResetClock`,
`Suspend`, `Resume`, `GetElapsed`, `dwSegment_Tick` and `dwSegment_Play`. This is a
**host-supplied clock abstraction**, not a direct `GetTickCount`/`timeGetTime` call.

This is recorded as new evidence only. It does **not** resolve the HostServices extent or authorise
the deferred migration — two newly attributed slots out of a 112-byte block with many still unknown.

## 5. The message pump — the tick is IDLE-ONLY (task item 5)

`Window_sub_507090` (`0x507090`), previously unnamed, is the pump:

```c
WPARAM Window_sub_507090(void) {
    if (!PeekMessageA(&msg, NULL, 0, 0, 0)) {
        dwMain_MainLoopTick();      // <-- tick ONLY when the queue is empty
        return 0;
    }
    do {
        m = GetMessageA(&msg, NULL, 0, 0);
        if (m == 0) { dwMain_bQuitRequested = 1; return msg.wParam; }   // WM_QUIT
        // modal-dialog pre-dispatch
        for (i = 0; i < DAT_0065BE10; i++)
            if (IsDialogMessageA(*(HWND*)&DAT_0065BD30[i], &msg)) break;
        if (i == DAT_0065BE10) { TranslateMessage(&msg); DispatchMessageA(&msg); }
    } while (PeekMessageA(&msg, NULL, 0, 0, 0));
    return 0;
}
```

- **`dwMain_MainLoopTick()` is invoked only when `PeekMessageA` reports an empty queue.**
  Simulation therefore runs in *idle* time, not on a fixed step. A continuously busy message queue
  starves the tick entirely. This is **not** a conventional game loop and confirms the instruction
  not to assume one.
- **`dwMain_bQuitRequested` has a second writer: `GetMessageA` returning 0 (`WM_QUIT`).** This
  resolves an explicit Milestone 4 open question, which recorded `StartOpeningCutscenes` as its only
  observed writer.
- **Modal-dialog interception:** dialogs registered in the array at `0x65BD30` with a count at
  `0x65BE10` receive messages first via `IsDialogMessageA`; if one consumes a message,
  `TranslateMessage`/`DispatchMessageA` are skipped for it.
- When the queue empties *mid-drain* the pump returns **without** ticking.

`dwMain_bQuitRequested` producers: **two** (WM_QUIT here, and `StartOpeningCutscenes`).
`dwMain_bLoopRunning` writers remain unestablished.

## 6. `dwSegment_Play` is a cue-playlist sequencer, not a mode switcher

`dwSegment_Play` (`0x433FD0`) takes a **filename**, logs `"Attempting playback of %s"`, and:

1. Unlinks and deletes **every** node of a doubly-linked list headed at `0x53E858`
   (`dwSegment_pCueList`) — head-removal loop calling `FUN_00505000` (`operator delete`).
2. `dwConfFile_Open(file)` then parses a text configuration line by line:
   `ParseFloat` → a time, `NextToken` → a name, then `ParseULong` twice.
3. Each line allocates a **24-byte** record (`FUN_00507AA0(0x18)`) with
   `+0x08` float time, `+0x0C` char\* name, `+0x10`/`+0x14` ulongs, and splices it into the list
   (`+0x04` back-link, `+0x00` next-link).
4. Resets playback globals, saves `dwCursor_pos`, calls `dwWidget_DisableInput()`, and re-stamps the
   clock from the host tick source.

So this subsystem is a **data-driven timed-cue sequencer** driving a stack of segments — the cue
list (`0x53E858`) and the segment stack (`0x53E860` base, `0x53E88C` depth) are **two distinct
structures**, not one. `dwSegment_Tick` walks the cue list and fires cues whose time has elapsed.

The 24-byte cue record is described only by its verified fields; `+0x00`/`+0x04` are the link
fields and slots `+0x10`/`+0x14` are confirmed as written but their meaning is **unknown**.

## 7. Segment stack operations

| Function | Behaviour |
|---|---|
| `dwSegment_Push` (`0x434740`) | `stack[depth++] = seg;` then calls **slot 2** of the new segment |
| `dwSegment_Pop` (`0x434760`) | if depth 0: logs `"Warning: Popped off the segm…"` and calls **slot 3** on a null-derived pointer, returning NULL; else decrements, nulls the slot, calls **slot 3** |

Push calls slot 2 (`Suspend`) and Pop calls slot 3 (`Resume`) — consistent with suspending the
outgoing and resuming the returning segment, though the receiver in `Push` is the *new* segment,
which does not obviously fit. **Unresolved.**

The `Pop` empty-stack path calling slot 3 through a null/garbage vptr is a candidate original defect
(recorded, not fixed).

---

## 8. Not yet complete

1. **Application-mode transition graph** (task item 4) — not produced. The 12 `dwSegment_Ctor`
   call sites (`0x41B636`, `0x402B6D`, `0x42F962`, `0x41A0B0`, `0x41A0EE`, `0x42192E`, `0x423C7B`,
   `0x423D13`, `0x43150A`, `0x431551`, `0x43160F`, `0x4255C3`) are enumerated but their containing
   functions are not yet identified, so no derived segment classes are confirmed.
2. **Slots 6 and 7** — populated, unattributed.
3. **Simulation/presentation coupling** (item 6) — the idle-only tick is strong evidence about
   *when* simulation runs, but coupling to rendering is not established.
4. **Segment teardown paths**, `dwSegment_Release`, `InterruptWith`, `RequestAdvance`,
   `PushAndAdvance`, `BeginOverlay`/`EndOverlay` — not yet examined.
5. **`dwMain_bLoopRunning`** writers and readers.
6. **HostServices migration** — carried forward, still blocked on extent.

## 9. Enrichment status for this increment

This increment is **investigative**: it produced the findings above but **no Ghidra mutations have
yet been applied or verified**. Enrichment is therefore **not** claimed. Planned on the next pass,
each to be read back: names for the message-pump globals `0x65BD30` / `0x65BE10`; the segment
stack/depth globals `0x53E860` / `0x53E88C`; the cue-list head `0x53E858` and `0x53E8AC`; the
24-byte cue record and 20-byte segment types (creation *and* application); and the slot-2/slot-3
virtual signatures.

Names recovered so far and **already correct in the database** (verified against behaviour):
`dwSegment_Ctor`, `dwSegment_Suspend`, `dwSegment_Resume`, `dwSegment_ResetClock`,
`dwSegment_GetElapsed`, `dwSegment_Push`, `dwSegment_Pop`, `dwSegment_vtbl`, `dwApp_vtbl`.
One historical name is **contradicted**: `dwSegment_SignalQuit` (§3).
---

# Increment 2 — enrichment, the flag contract, and a self-inflicted near-miss

## 10. Reconciliation corrections to increment 1 (task item 1)

| Increment 1 statement | Correction |
|---|---|
| "`dwApp_vtbl` **adds no slots**" | **Overstated.** Correspondence across the first eight entries is consistent with that, but does not *prove* it — either table may continue past entry 7. Correct claim: **both tables have at least eight observed entries; complete extents are unknown.** |
| "`pointer[6]` understates the real vtable" | **Narrowed.** It establishes a **database extent defect** (declared 6 < observed ≥8). It does **not** by itself explain the historical symbol-file extent mechanism, which Milestone 2 established separately as distance-to-next-symbol. The two are different phenomena and are no longer conflated. |
| "Idle-only tick … not a fixed-step loop" | **Narrowed.** Idle-only *top-level invocation* says nothing about how the tick internally advances simulation. Whether it uses fixed steps, variable steps or an accumulator is **unresolved**. |
| "`SignalQuit` … cannot be a method / cannot signal anything" | **Withdrawn.** A global flag assignment is a perfectly legitimate way to signal termination, and the absence of `this` does not contradict a global signalling function. The inference was invalid. |
| HostServices inventory | **Verified against M4.** File-operation slots `0x30`–`0x58` and the hooked slot `0x50` remain attributed exactly as Milestone 4 recorded. Nothing was reclassified as unknown. The two slots added here (`0x00`, `0x2C`) are **additions**, not reinterpretations. |

## 11. `dwSegment_SignalQuit` — RESOLVED at instruction level

The decompiler's `void` prototype was **wrong**. The complete function is three instructions:

```asm
00433F00: MOV AL, 0x1
00433F02: MOV byte ptr [0x0053E8AC], AL
00433F07: RET
```

It **returns `AL = 1`**. The caller at `0x41B5EE` is `CALL 0x433F00; TEST AL,AL; JZ fail` — so the
gate always succeeds and the branch is never taken.

This resolves the discrepancy as an **incorrect prototype in the database**, not an original defect,
not a control-flow misreading, and not a naming error. The historical name is **corroborated**: the
function genuinely signals via a global and reports success.

**Prototype corrected and read back:** `bool dwSegment_SignalQuit(void)`.

**The flag at `0x53E8AC` remains semantically unresolved.** Its full reference set:

| Address | Access | Context |
|---|---|---|
| `0x433F02` | WRITE 1 | `dwSegment_SignalQuit` (init sequence) |
| `0x433F18` | WRITE 0 | `dwSegment_Shutdown` |
| `0x4343FF` | WRITE 0 | `dwSegment_Tick`, on the `dwMain_bQuitRequested` path |
| `0x4346C3`, `0x434727` | READ | `dwSegment_Tick` |
| `0x41C1B1` | READ | outside the segment subsystem |
| `0x42505D` | WRITE | outside the segment subsystem |

The behaviour is genuinely odd for a "quit" flag: it is **set to 1 during initialisation** and
cleared on shutdown and on quit, and `dwSegment_Tick` returns it when the active segment becomes
null. **No name has been applied** — the task's table correctly records the semantics as
unresolved, and forcing `dwSegment_bQuit` would enshrine a contradiction.

## 12. The cue record is a timed macro command, not an animation cue

`dwSegment_Tick` decodes `*(char*)(cue + 0x0C)` and dispatches on it:

- **`'D'`** — set cursor position from `+0x10`/`+0x14`, then call widget vtable slots `+4` and `+8`
- **`'U'`** — same position update, then slots `+4` and `+0xC`
- **`'K'`** — call widget vtable slot `+0x10` with `(char)+0x10, +0x14`

So the "two unresolved values" at `+0x10`/`+0x14` are **cursor X and Y coordinates**, and `+0x0C` is a
one-character **command code**. Cues are consumed and unlinked as they fire. `dwSegment_Play` logs
`"Attempting playback of %s"` — this is a **timed macro/scripted-input playback** facility, which is
what the opening cutscenes use. It is *not* an animation cue system.

The record is typed as `dwSegmentCue` (24 bytes) with `pNext`/`pPrev`/`fTime`/`cCommand`/`uX`/`uY`.
The `uX`/`uY` field names reflect observed use as two shorts forming a position; the declared width
is not independently established and may be `unsigned short` pairs.

## 13. Segment global model — verified from `dwSegment_Shutdown`

`0x433F10` disassembles unambiguously:

```asm
MOV EAX, [0x53E894]          ; overlay
MOV byte ptr [0x53E8AC], 0   ; clear flag
... CALL 0x434390            ; EndOverlay if overlay non-null
MOV ECX, [0x53E888]          ; ACTIVE segment
CALL [EAX+4]                 ; vtable slot 1
CALL 0x434800                ; dwSegment_Release
MOV dword [0x53E888], 0
MOV EAX, [0x53E88C]          ; stack depth
JBE done / loop: CALL 0x434760 (Pop) -> slot 1 -> Release, while depth > 0
```

This confirms three distinct globals — **active segment**, **overlay segment**, **stack depth** — and
that teardown releases the active segment, then drains and releases the entire stack.

## 14. Self-inflicted near-miss — recorded per the mutation protocol

While applying a pointer type to `0x53E888`, `set_data_type` rejected every pointer spelling
(`"dwSegment *"`, `"dwSegment*"`, `"struct dwSegment *"`) with *"Data type not found"*, but
**accepted the bare struct name `"dwSegment"`**. That applied a **20-byte** definition to a 4-byte
field, spanning `0x53E888`–`0x53E89B` and overlapping `dwSegment_stackDepth` (`0x53E88C`) and
`dwSegment_pOverlay` (`0x53E894`).

Diagnosed immediately; restored with `set_data_type({0x53E888,"pointer"})` and re-created the
definitions at `0x53E88C` (`undefined4`) and `0x53E894` (`pointer`).

**Outcome: no semantic loss.** Both primary labels survived the overlap and were recovered on
re-creation (`0x53E88C` from `DAT_0053e88c`, `0x53E894` from `dwSegment_pOverlay` — the latter was
never actually destroyed). Full range read back and verified.

Two lessons recorded: (a) `set_data_type` **silently accepts a bare struct name where it rejects the
pointer form** — a size-expanding failure mode, so pointer application to an existing 4-byte field
must be treated as blocked rather than approximated; (b) my first verification regex `0053e8[568a]`
could not match `0053e894`, which briefly appeared to be further data loss. The apparent absence was
a **parser bug in my own check**, not database damage — a repeat of the established lesson that a
low count must be validated before it is believed.

**Blocked:** applying `dwSegment *` to `0x53E888`/`0x53E894`. Attempted four spellings; all rejected.
Both globals correctly remain plain `pointer`.

## 15. Enrichment applied and read back (increment 2)

**Types created (2):** `dwSegment` (20 B, 6 components), `dwSegmentCue` (24 B, 6 components) — both
at category `/dw`, both matching verified allocation sizes.

**Types applied:** **0 successfully, 2 blocked.** The segment-pointer application described in §14 is
blocked by the tool limitation. `dwSegmentCue` is created but **not yet applied** to any variable —
so per the rules, type creation alone is **not** counted as enrichment.

**Prototypes corrected (1):** `dwSegment_SignalQuit` → `bool(void)`.

**Functions renamed (1):** `0x507090` `Window_sub_507090` → `dwMain_PumpMessages`.

**Globals renamed (5):** `dwSegment_pCueList` (`0x53E858`), `dwSegment_aStack` (`0x53E860`),
`dwSegment_stackDepth` (`0x53E88C`), `dwMain_apDialogs` (`0x65BD30`), `dwMain_nDialogs` (`0x65BE10`).

**Already correct, verified, zero change (9):** `dwSegment_Ctor`, `dwSegment_Suspend`,
`dwSegment_Resume`, `dwSegment_ResetClock`, `dwSegment_GetElapsed`, `dwSegment_Push`,
`dwSegment_Pop`, `dwSegment_pActive`, `dwSegment_pOverlay`.

**Deliberately not renamed (1):** `0x53E8AC` — semantics unresolved (§11).

**Parameters/locals:** not yet audited for these functions; **not claimed**.

---

# Increment 3 — restoration verified, parameter enrichment discharged

## 16. Correction to increment 2's completion claim

Increment 2 asserted that increment 1's enrichment obligations were **discharged**. That was
**contradicted by its own results** — zero successful type applications, and parameters/locals never
audited. The correct status was *partially discharged*. Increment 2's §15 already recorded
"Parameters/locals: not yet audited … not claimed", so the document was accurate while its
**headline** was not.

## 17. Incident at `0x53E888` — restoration FULLY verified (§1)

Increment 2 verified only the two globals it happened to report. The task required the whole range
`0x53E888`–`0x53E89B`. Verification found a gap in my own evidence: **both** earlier readback regexes
(`0053e8(5|6|8)[0-9a-f]` and `0053e8(58|5c|60|88|8c|94|a4|a6|a8|ac)\b`) were incapable of matching
`0053e890` or `0053e898`, because the character after `0053e8` is `9` in neither pattern. So there
was **no pre-incident baseline** for those two addresses at all.

Resolved from direct evidence instead of an unknowable baseline. `dwSegment_Tick` disassembly shows:

```asm
0043457a: FLD  float ptr [0x0053E898]
00434580: FCOMP float ptr [0x0053E890]
004345f2: FSUB float ptr [0x0053E890]
```

Both are **float** operands. `float` applied to each and read back. The symbol file contains no
entries anywhere in `0x53E888`–`0x53E89F`, so neither was a symbol-file symbol.

**Final state of the affected range — fully defined, no gaps:**

| Address | Type | Label |
|---|---|---|
| `0x53E888` | `pointer` | `dwSegment_pActive` |
| `0x53E88C` | `undefined4` | `dwSegment_stackDepth` |
| `0x53E890` | `float` | *(unrenamed — semantics uncertain)* |
| `0x53E894` | `pointer` | `dwSegment_pOverlay` |
| `0x53E898` | `float` | *(unrenamed — semantics uncertain)* |

All consumer instructions verified intact with correct widths (265-instruction `dwSegment_Tick`
decompiles normally). **Incident closed: no residual collateral damage.**

Per §1's rule, the rejected pointer type was **never** substituted with the struct type, and the
failed spellings were not repeated.

## 18. Pointer typing IS available — via function signatures, not `set_data_type`

Increment 2 recorded pointer application as blocked because `set_data_type` rejected `dwSegment *` in
four spellings. **That conclusion was too broad.** The task's caution — "do not assume an operation
unavailable merely because one string parser rejects a type expression" — was correct.

`set_function_prototype` accepts pointer types without difficulty. Applied and read back:

| Function | Verified signature |
|---|---|
| `0x4341E0` | `dwSegment * __fastcall dwSegment_Ctor(dwSegment *pSegment)` |
| `0x434200` | `void __fastcall dwSegment_ResetClock(dwSegment *pSegment)` |
| `0x434280` | `void __fastcall dwSegment_Suspend(dwSegment *pSegment)` |
| `0x4342C0` | `void __fastcall dwSegment_Resume(dwSegment *pSegment)` |
| `0x434240` | `float __fastcall dwSegment_GetElapsed(dwSegment *pSegment)` |
| `0x434740` | `void __fastcall dwSegment_Push(dwSegment *pSegment)` |
| `0x433FD0` | `void __cdecl dwSegment_Play(char *pszFilePath)` |

**Propagation verified through the decompiler**, which is the authoritative consumer:

```c
void __fastcall dwSegment_Suspend(dwSegment *pSegment) {
    ...
    pSegment->bSuspended  = 1;
    pSegment->fSuspendTime = (float)uVar2 / fVar1;
}
```

Named field access (`bSuspended`, `fSuspendTime`, `fAccumulated`, `pVtable`) proves the 20-byte type
is **applied**, not merely created. Generic `param_N` count across all seven functions after editing:
**0**.

**Still genuinely blocked:** applying `dwSegment *` to the *globals* `0x53E888`/`0x53E894`, which go
through `set_data_type`. Recorded as a concrete tool limitation with the correct `pointer` type
retained.

## 19. Meaningful locals named and typed

| Function | Variable | Change | Verified |
|---|---|---|---|
| `0x507090` | `local_1c` | → `msg` (`WPARAM`, 28 B) | yes |
| `0x433FD0` | `local_41c` | → `confBuffer` (1036 B) | yes |
| `0x433FD0` | `local_434` | → `cueTime`, **retyped `int`→`float`** | yes |
| `0x433FD0` | `local_430` | → `cueCommand`, **retyped `int`→`char`** | yes |

Retypes justified from data flow: `dwConfFile_ParseFloat` writes `cueTime`; `cueCommand` is produced
by `CONCAT31(local_430._1_3_, *pcVar4)` from a single token character.

Remaining unnamed in `dwSegment_Play`: `local_42c`, `local_428` (the two ulongs copied to the cue
record), `local_10`, `local_4`. **Outstanding, not claimed.**

## 20. Further corrections (task item 2)

- **HostServices slot `0x50`** — increment 2's §10 implied the file-op block was uniformly attributed.
  Corrected: slot `0x50` is **unhooked**, as Milestones 3 and 4 established. It is attributed as
  known-unhooked, not as unknown.
- **The §11 flag table lists seven instruction addresses, not six** (`0x433F02`, `0x433F18`,
  `0x4343FF`, `0x4346C3`, `0x434727`, `0x41C1B1`, `0x42505D`). The "six references" phrasing was
  wrong.
- **`dwSegmentCue` `+0x10`/`+0x14`** — increment 2 named these `uX`/`uY`. **Over-claimed.** Coordinates
  are one observed interpretation; `'K'` passes them as a `(char, int)` pair rather than as
  coordinates. Per §3's instruction to use neutral names, the field names should be revised to
  command-neutral ones. **Recorded as an outstanding correction** rather than silently left.
- **`dwSegmentCue+0x0C` as an inline `char`** — unverified as a storage question. The decompiler's
  `*(char*)piVar7[3]` is consistent with an inline byte, but a command-**string** pointer would also
  yield a usable first character, and `CONCAT31(local_430._1_3_, *pcVar4)` in `dwSegment_Play`
  suggests a character produced from a token. **Unresolved**; the inline-char field type is provisional.
- `dwSegment_SignalQuit`'s **`bool(void)`** contract stands, unchanged.

## 21. Enrichment ledger (increment 3) — counted independently

**Types created:** 0 new (both pre-existing from increment 2).
**Types successfully APPLIED and verified:** 7 signatures (parameters + returns), 2 globals
(`0x53E890`, `0x53E898` → `float`), 2 locals retyped. **Total 11 verified applications.**
**Types blocked:** 2 (`dwSegment *` on the two segment globals via `set_data_type`).
**Functions renamed:** 0. **Parameters renamed+typed:** 7. **Meaningful locals named:** 4, of which
2 also retyped. **Globals renamed:** 0. **Globals typed:** 2.
**Already correct / zero change:** `dwSegment_pActive`, `dwSegment_pOverlay`, `dwSegment_Pop`,
`dwSegment_Shutdown`, `dwMain_MainLoopTick` (no parameters to audit).
**Outstanding:** 4 unnamed locals in `dwSegment_Play`; `dwSegmentCue` field-name correction;
`+0x0C` storage question; vtable extents; slots 6/7; the twelve constructor call sites; parameter and
local audits for `dwSegment_Tick`, `dwSegment_Pop`, `dwSegment_Shutdown`, `dwMain_MainLoopTick`
(which report no parameters, so may be non-applicable).

---

# Increment 4 — cue representation corrected; first derived class proven

## 22. `dwSegmentCue` storage resolved from producer instructions (§1)

The cue record is built at `0x4340BB`–`0x4340F3`:

```asm
PUSH 0x18                        ; 24 bytes
CALL 0x00507AA0                  ; operator new
LEA  ECX, [EAX + 0x8]            ; field base = object + 8
MOV  EDX,[ESP+0x10]; MOV [ECX  ],EDX    ; +0x08 <- cueTime
MOV  EDX,[ESP+0x14]; MOV [ECX+4],EDX    ; +0x0C <- cueCommand
MOV  EDX,[ESP+0x18]; MOV [ECX+8],EDX    ; +0x10 <- local_42c
MOV  EDX,[ESP+0x1C]; MOV [ECX+0xC],EDX  ; +0x14 <- local_428
...
MOV  ECX,[ESI]; MOV [EAX+4],ESI; MOV [EAX],ECX; MOV [ESI],EAX   ; list links +0x04/+0x00
```

**All four field stores are dword stores.** So `+0x0C` is a **4-byte field**, not an inline byte.
Its low byte carries the command character (`MOV dword ptr [ECX+0xc], EDX` with `EDX` built by
`CONCAT31(local_430._1_3_, *pcVar4)`, which **preserves the upper three bytes** from an
indeterminate prior value), and the consumer reads only `(char)piVar7[3]`. The upper bytes are never
read anywhere.

The `+0x0C` question is therefore **resolved as a dword field with an indeterminate upper half**, not
a `char` and not a command-string pointer. A command-string pointer is excluded: the value originates
from dereferencing a single token character, not from copying a pointer.

`replace_structure` applied and read back: **24 bytes, 6 components**, with
`nCommand` documented as "low byte = command char; upper 3 bytes indeterminate" and
`nArg1`/`nArg2` renamed **command-neutral** (previously over-claimed as `uX`/`uY`).

## 23. `msg` local — BLOCKED, and the definition is inconsistent

The local at `0x507090` is currently `WPARAM msg (Stack[-0x1c]:28)`. That is **internally
inconsistent**: `WPARAM` is 4 bytes on this 32-bit target, yet the extent is 28 — the extent is
correct for a Windows message structure while the type is not.

Retype attempted with four materially different identifiers — `tagMSG`, `MSG`, `_MSG`, `tagPOINT`
(the last as a parser control). **All returned "Data type not found".** The platform message
structure is not resolvable by name in this database, even though the decompiler renders the local as
`tagMSG`.

**Not worked around.** Per the rule against substituting a semantically different type merely because
the tool accepts it, no approximate size type was applied. The correct representation is known
(28-byte message structure) but the named platform type is unavailable. **Recorded as blocked.**

## 24. All twelve constructor call sites mapped (§3)

| Call site | Containing function | Nature |
|---|---|---|
| `0x41B636` | `StartOpeningCutscenes` | creates the **application object** |
| `0x402B6D` | `dwAnimSeg_Ctor` | **class-defining** — the base-ctor call |
| `0x42F962` | `dwGuiScreen_Ctor` | **class-defining** — the base-ctor call |
| `0x41A0B0`, `0x41A0EE` | `dw_Startup` | creates instances |
| `0x42192E` | `dwGuiInGame_OnMessage` | creates an instance from a message handler |
| `0x423C7B`, `0x423D13` | `dwGuiIntroSeg_Update` | creates instances |
| `0x43150A`, `0x431551`, `0x43160F` | `dwGuiScreen_OnMessage` | creates instances from a message handler |
| `0x4255C3` | `dwGuiOptions_OnMessage` | creates an instance from a message handler |

**Twelve sites, eight functions, and only two class-defining constructors.** The task's caution was
well placed: the other ten are **instance-creating callers**, and because four of them sit inside
`OnMessage` handlers, segment construction here is a **transition mechanism**, not class definition.
Counting call sites as classes would have been wrong.

## 25. `dwAnimSeg` — inheritance PROVEN, not inferred

```c
undefined4 * __thiscall dwAnimSeg_Ctor(void *this, char *pszName, undefined4 param_2) {
    dwSegment_Ctor(this);                       // <-- base ctor on the SAME object
    *(int *)(this + 0x14) = param_2;
    *(byte *)(this + 0x18) = 0;
    *(byte *)(this + 0x19) = 0;
    dwString_Ctor((void *)(this + 0x1c), pszName, 0);   // embedded dwString
    *(int ***)this = dwAnimSeg_vtbl;            // vptr assigned LAST
}
```

The base-constructor call on the same object is **direct evidence of the base relationship** — no
inference from names, offsets or shared virtual targets was needed. Consequences:

- **Derived fields:** `+0x14` (int), `+0x18` and `+0x19` (bytes), `+0x1C` (embedded `dwString`).
- **The object extends well beyond the 20-byte base.** This confirms the base size finding is
  base-specific: derived classes are larger, so the 20-byte app allocation is complete *for that
  object* only.
- **vptr assigned last**, after base construction and field init — the standard ordering.
- Method set: `Ctor`, `DtorDelete`, `Dtor`, **`OnActivate`**, **`OnDeactivate`**, `Update`,
  `KeyMsgHandler`. `OnActivate`/`OnDeactivate` are strong candidates for the base's shared no-op
  slots 1 and 4 (`0x402CC0`), which would give those slots their first semantic names — **but this
  is not yet verified against the vtable and remains a hypothesis.**

`dwGuiScreen` is a larger class (`Ctor`, `DtorDelete`, `Dtor`, `LoadControls`, `LocalizeString`,
`FlushTooltipDirty`, `CreateControl`, `CreateControl2`, `Draw`, `OnMessage`, `OnMouseMove`,
`OnMouseDown`, `OnHover`). `dwGuiIntroSeg` exposes **only** `dwGuiIntroSeg_Update` — no constructor
or destructor under that prefix, so its class relationship is **not established** and must not be
assumed from the name.

## 26. Enrichment ledger (increment 4)

**Types:** `dwSegmentCue` **replaced/corrected** and read back (24 B, 6 components). Fields
`nCommand`, `nArg1`, `nArg2` renamed to command-neutral semantics. **Types created: 0. Types applied
to new sites: 0** — the corrected fields are not yet applied to any variable, because no variable
currently holds a `dwSegmentCue`.
**Locals named:** `cueArg1`, `cueArg2`, `bEof` (all read back). **`local_4` unresolved.**
**Blocked:** the `msg` platform type (§23).
**Outstanding:** `dwSegment_Tick`/`Pop`/`Shutdown`/`MainLoopTick` local audits; global type audit for
the renamed stack/cue/dialog globals; `dwAnimSeg`/`dwGuiScreen` representations; vtable extents and
slots 6/7; the ten instance-creating call sites' allocation sizes and consumers; the flag's external
references at `0x41C1B1`/`0x42505D`.

**Decompiler propagation vs semantic correctness:** the `dwSegment` field accesses proven in §18 are
decompiler propagation of a type I created from the same constructor's stores — internally
consistent, but not independently corroborated by a second source. The `+0x0C` dword finding in §22
*is* independently established, from instruction widths.
