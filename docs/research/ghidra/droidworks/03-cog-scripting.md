# R4 — COG Scripting Subsystem

Anchors and verified findings for the COG scripting language subsystem.
This milestone established the **identification anchors**; the grammar, opcode
semantics, and execution model remain **unexamined** and are the largest open
area of the research.

## 1. Verified components

| Component | Evidence | Confidence |
|---|---|---|
| COG parser is yacc-generated | `D:\droids\src\sith\Cog\sithCogYacc.c`, `@(#)yaccpar` | **VERIFIED** |
| COG lexer is flex-generated | flex scanner error strings in image | **VERIFIED** |
| COG core + parse units exist | `sithCog.c`, `sithCogParse.c` build paths | **VERIFIED** |
| DW registers its own COG natives | `dwCog_RegisterVerbs @ 0x00409360` | **VERIFIED** |
| COG symbol table global | `DAT_00693210`, 43 xrefs | **VERIFIED** (identity PROBABLE) |
| DW adds many COG verbs | 34 `dw*`-prefixed native names | **VERIFIED** |

## 2. Native function registration — the primary anchor

### The registration primitive

`sithCog_RegisterFunction @ 0x00454580` (named this session) has the shape:

```c
void sithCog_RegisterFunction(int *pTable, undefined4 pFunction, char *pName)
{
  piVar1 = sithCogParse_AddSymbol(pTable, pName);   // FUN_004642a0
  if (piVar1 != NULL) {
    local_10 = 0;            // symbol type = 0  (COG_TYPE_VERB)
    local_c  = pFunction;    // dataAsFunc
    sithCogParse_SetSymbolValue(piVar1, &local_10);  // FUN_00464390
  }
}
```

This is **structurally identical** to OpenJKDF2's reconstructed
`sithCog_RegisterFunction(SithCogSymbolTable*, cogSymbolFunc_t, const char*)`
in `src/Cog/sithCog.c`:

```c
void sithCog_RegisterFunction(SithCogSymbolTable *pTable, cogSymbolFunc_t pFunction, const char *pName)
{
    SithCogSymbolValue a2a;
    SithCogSymbol* symbol = sithCogParse_AddSymbol(pTable, pName);
    if (symbol) {
        a2a.type = COG_TYPE_VERB;
        a2a.dataAsFunc = pFunction;
        sithCogParse_SetSymbolValue(symbol, &a2a);
    }
}
```

The binary's `local_10 = 0` corresponds to `a2a.type = COG_TYPE_VERB`, giving
**`COG_TYPE_VERB == 0`** — **CORROBORATED** (value inferred from a structural
match, not read from an enum).

Three functions were named and read back this session:

| Address | Name | Basis |
|---|---|---|
| `0x00454580` | `sithCog_RegisterFunction` | structural match to reconstruction |
| `0x004642a0` | `sithCogParse_AddSymbol` | call-site role |
| `0x00464390` | `sithCogParse_SetSymbolValue` | call-site role |

### The DW registration table

`dwCog_RegisterVerbs @ 0x00409360` (body `0x409360`–`0x4096BF`) calls the
primitive ~34 times, each with a literal COG verb name. The name→address binding
was read directly from the binary:

| COG verb (string addr) | Target function | syms name |
|---|---|---|
| `dwenableescape` (`0x5275DC`) | `0x408D40` | `dwCog_EnableEscape` |
| `dwdisableescape` (`0x5275CC`) | `0x408D50` | `dwCog_DisableEscape` |
| `dwcleardialog` (`0x5275BC`) | `0x408D60` | `dwCog_ClearDialog` |
| `dwplaycharacterspeech` (`0x5275A4`) | `0x408780` | `dwCog_PlayCharacterSpeech` |
| `dwplayplayerspeech` (`0x527590`) | `0x408CA0` | `dwCog_PlayPlayerSpeech` |
| `dwaddresponse` (`0x527580`) | `0x408880` | `dwCog_AddResponse` |
| `dwgetplayerresponse` (`0x52756C`) | `0x408C10` | `dwCog_GetPlayerResponse` |
| `dwplayplayerresponse` (`0x527554`) | `0x408C50` | `dwCog_PlayPlayerResponse` |
| `dwplaycammyspeech` (`0x527540`) | `0x408D90` | `dwCog_PlayCammySpeech` |
| `dwsetmissiontext` (`0x52752C`) | `0x408DE0` | `dwCog_SetMissionText` |
| `dwgetmissiontext` (`0x527518`) | `0x408E00` | `dwCog_GetMissionText` |
| `dwendmission` (`0x527508`) | `0x408E20` | `dwCog_EndMission` |
| `dwendlevel` (`0x5274FC`) | `0x408E20` | *(alias → `dwCog_EndMission`)* |
| `dwgetcameraposition` (`0x5274E8`) | `0x408E30` | `dwCog_GetCameraPosition` |
| `dwgetcamerasector` (`0x5274D4`) | `0x408E80` | `dwCog_GetCameraSector` |
| `dwgetplayerheadtype` (`0x5274C0`) | `0x408EB0` | `dwCog_GetPlayerHeadType` |
| `dwcheckforpart` (`0x5274B0`) | `0x408EE0` | `dwCog_CheckForPart` |
| `dwcheckdroidcaps` (`0x52749C`) | `0x408F60` | `dwCog_CheckDroidCaps` |
| `dwgetarmstrength` (`0x527488`) | `0x408F90` | `dwCog_GetArmStrength` |
| `dwfreezeplayer` (`0x527478`) | `0x408FD0` | `dwCog_FreezePlayerVerb` |
| `dwunfreezeplayer` (`0x527464`) | `0x408FE0` | `dwCog_UnfreezePlayerVerb` |
| `dwdisablejump` (`0x527454`) | `0x408FF0` | `dwCog_DisableJump` |
| `dwenablejump` (`0x527444`) | `0x409010` | `dwCog_EnableJump` |
| `dwenablepart` (`0x527434`) | `0x409030` | `dwCog_EnablePart` |
| `dwdisablepart` (`0x527424`) | `0x409060` | `dwCog_DisablePart` |
| `dwenablemission` (`0x527414`) | `0x409090` | `dwCog_EnableMission` |
| `dwdisablemission` (`0x527400`) | `0x4090F0` | *(unnamed in syms)* |
| `dwgetactivatebin` (`0x5273EC`) | `0x44CB90` | *(unnamed in syms)* |
| `setinv` (`0x5273E4`) | `0x409150` | `dwCog_SetInv` |
| `changeinv` (`0x5273D8`) | `0x409190` | `dwCog_ChangeInv` |
| `setinvavailable` (`0x5273C8`) | `0x4091D0` | `dwCog_SetInvAvailable` |
| `dwsetupcrystalinventory` (`0x5273B0`) | `0x409210` | `dwCog_SetupCrystalInventory` |
| `dwflashinventory` (`0x52739C`) | `0x409300` | *(unnamed in syms)* |
| `dwsetreftopic` (`0x52738C`) | `0x409310` | *(unnamed in syms)* |
| `dwplaymovie` (`0x527380`) | `0x409330` | `dwCog_PlayMovie` |

**`dwendmission` and `dwendlevel` are deliberate aliases** — both bind to
`0x00408E20`. OpenJKDF2's `src/Dw/dwCog.c` documents the same aliasing, so this
is **CORROBORATED** as intentional compatibility behavior rather than a bug.

### Inherited (non-`dw`) COG verbs also present

```
setthingcapturecog   getthingcapturecog
setthingclasscog     getthingclasscog
getinvcog
heapnew  heapset  heapget  heapfree
sleep  rand  pow  vectorequal
fireprojectiledata  fireprojectilelocal
```

The presence of the shared-engine verbs alongside the DW verbs indicates DW
**extends** the engine's COG interface rather than replacing it.
`heapnew`/`heapset`/`heapget`/`heapfree` are COG verbs — **not** allocator APIs
(see the R2 correction).

### Why this anchor matters

Native registration tables are the most productive R4 anchor because they bind
**string literals** (which are directly observable and unambiguous) to
**function addresses** (which would otherwise be `FUN_xxxxxxxx`). Each binding
yields a named function *and* its COG-visible contract in one step. Roughly 34
naming opportunities were recovered this way, plus the three primitive names.

## 3. COG symbol table global

`DAT_00693210` (in `.data`) is passed as the first argument to every
registration call and has **43 cross-references**. It is **PROBABLE** that this
is the DW COG symbol table (`sithCog_g_pSymbolTable` in the reconstruction).

**Not yet verified**: its exact type/layout, and whether it is the DW-specific
table or the shared engine table. Corresponds to OpenJKDF2's
`sithCog_g_pSymbolTable` by role. Left **unnamed** in Ghidra pending layout
recovery — naming it now would assert unverified semantics.

> **RESOLVED (Milestone 2).** This is now **VERIFIED**, not PROBABLE. The global has been named
> `sithCog_GlobalSymbolTable` and typed `SithCogSymbolTable` (16 bytes), and the layout was recovered
> independently through the interpreter: symbol scope is *index < 0x100 → cog-local table at
> `cog+0x94`; index ≥ 0x100 → this global table minus `0x100`*, with element stride `0x1C`
> (`SithCogSymbol`, 28 bytes) and bounds checked against the table count. Resolution is performed by
> `sithCogParse_SymbolByIndex` @ `0x44AEF0`. Whether it is DW-specific or shared-engine remains
> **UNKNOWN**; the naming above asserts role only, not provenance.

The interpreter that consumes this table is documented in
[05-milestone2-symbols-and-mutation.md](05-milestone2-symbols-and-mutation.md) §40–§53.

## 4. COG diagnostics — behavioral evidence

Extracted verbatim from the binary. These describe the **message dispatch**
model and are the best available window into runtime semantics.

### Lifecycle

```
Memory alloc failure initializing COG scripts.
Memory alloc failure initializing COGs.
Could not allocate COG hashtable.
Could not allocate COG symboltable
Cog %s: execution started.
Cog %s: Returned from depth %d.
Cog %s: Waking up due to timer elapse.
Cog %s: Waiting for stop on object %d.
```

### Message dispatch (`Message`)

```
--Cog %s: Message %d received and accepted for execution.
--Cog %s: Message %d received but COG is paused.
--Cog %s: Message %d received but ignored.  No handler.
Cog %s: Disabled, message ignored.
Cog %s: Message %d delivered, senderType=%d, senderIndex=%d,
                sourceType=%d, sourceIndex=%d, linkId=%d.
```

### Extended message dispatch (`MessageEx`)

```
--Cog %s: MessageEx %d received and accepted for execution.
--Cog %s: MessageEx %d received but COG is paused.
--Cog %s: MessageEx %d received but ignored.  No handler.
Cog %s: Disabled, MessageEx ignored.
Cog %s: MessageEx %d delivered, senderType=%d, senderIndex=%d,
                sourceType=%d, sourceIndex=%d, linkId=%d,
                param0=%g, param1=%g, param2=%g, param3=%g.
```

Key observations (**VERIFIED** from the format strings):

- Two distinct message entry points exist: `Message` and `MessageEx`.
- A message carries `senderType`, `senderIndex`, `sourceType`, `sourceIndex`,
  `linkId` — a 5-part routing identity.
- `MessageEx` additionally carries **four floating-point parameters**
  (`%g`), while `Message` carries none. This is a real interface difference, not
  a formatting artifact.
- Dispatch is gated by per-COG state: *paused* and *disabled* are distinct
  states with distinct messages.
- "No handler" is an explicit outcome, i.e. messages may be legitimately
  unhandled.

### Other scripting-adjacent diagnostics

```
Parse problem in file '%s'.
Parse error while reading aiclasses, line %d.
Parse error while reading sprites, line %d.
Parse error while reading keyframes, line %d.
Mission: unrecognized keyword %s
Part Blueprint: unrecognized keyword %s
00_CHEAT.cog
cogs
cogscripts
```

The `cogs` and `cogscripts` strings indicate COG scripts are loaded from
distinct locations/directories. `00_CHEAT.cog` is a literal script name.

Note that `aiclasses`, `sprites`, and `keyframes` parsers emit line-numbered
errors but are **not** necessarily COG — `sithAIClass.c` appears in the build
paths as a separate unit. **HYPOTHESIS**: these are separate table-driven
parsers, not COG scripts. Unresolved.

## 5. Relationship to other Sith implementations

OpenJKDF2 supplies `src/Cog/cog.l` (flex grammar input) and `src/Cog/cog.y`
(yacc grammar), with generated `lex.yy.c`, `y.tab.c`, and `sithCogYACC.h`.

**These grammar files were NOT compared against the DroidWorks binary in this
milestone.** Whether DroidWorks modified the COG grammar, or only added native
verbs on top of an unchanged grammar, is **UNKNOWN**. The added-native evidence
is strong; the grammar question is untouched.

The execution model (`sithCogExec.c` in the reference) has not been examined in
the binary at all.

## 6. Open questions for R4

| Question | Priority | Notes |
|---|---|---|
| COG opcode set and encoding | ~~High~~ **RESOLVED** | 31 opcodes `0x00`–`0x1F` characterised at instruction level; jump table at `0x44AEB8`; `0x1E` is absent (not a switch case). Comparison operand order anchored on asymmetric SUB/DIV. |
| Grammar comparison vs other Sith titles | **High** | Still open. DW adds natives; `heapnew`/`heapfree`/`heapget`/`heapset` strings exist but have **no** pointer/xref/verb-cluster presence — proven absent. |
| `DAT_00693210` layout and identity | ~~High~~ **RESOLVED** | `sithCog_GlobalSymbolTable`, `SithCogSymbolTable` (16 B); stride `0x1C`; see §3 above. |
| COG bytecode execution model / stack | ~~High~~ **RESOLVED** | Interpreter at `0x449FC0`–`0x44AD40`. Value stack 64×16 B at `cog+0x98`, depth at `+0x498`; overflow evicts slot 0, underflow is a non-destructive no-op. Call frames 4×16 B at `+0x50`, depth limit 4 at `+0x90`. |
| Script loading path (`cogs` vs `cogscripts`) | Medium | Unchanged — ties into R3 resource layer. |
| Whether `aiclasses`/`sprites`/`keyframes` are COG | Medium | Unchanged — separate parsers likely. |
| Full native verb inventory (engine + DW) | Medium | ~34 DW verbs found; engine verbs partially enumerated. Native invocation contract established: exactly one argument (the cog instance), return value **discarded** — natives must push results onto the value stack. |
| `COG_TYPE_VERB == 0` confirmation | Low | Structural inference only |