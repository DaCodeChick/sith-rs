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