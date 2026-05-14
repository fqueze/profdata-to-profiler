# profdata-to-profiler

Converts an LLVM IR-instrumented PGO `.profdata` file into a profile that
[profiler.firefox.com](https://profiler.firefox.com/) can display, so you
can browse PGO counts in the call tree, flame graph, and source view.

This was built to inspect the PGO profile that Firefox CI uses to build
`firefox-nightly`, but it works for any IR-PGO `.profdata` produced by
`clang -fprofile-generate` if you also have the instrumented binary and a
Breakpad symbol file for it.

## What you get

- **Per-function execution counts** as samples weighted by the actual
  basic-block counter values from `.profdata`.
- **Real directory tree** in the call tree / flame graph — each function
  is placed under its source path (e.g. `gfx → thebes → gfxSkipChars.cpp
  → gfxSkipCharsIterator::IsOriginalCharSkipped`).
- **Per-block source lines** so the profiler's double-click source view
  shows per-line counts, with inline frames reconstructed (e.g.
  `NS_CycleCollectorSuspect3` line 4127 → `SuspectUsingNurseryPurpleBuffer`
  line 225 → `ClearNurseryPurpleBuffer` line 4160).
- **Language categories** colouring each frame:
  - <span style="color:blue">**C++**</span>
  - <span style="color:orange">**Rust**</span>
  - <span style="color:green">**C**</span>
  - <span style="color:lightblue">**Header**</span> (any `.h`/`.hpp` —
    inline-defined methods and templates)
  - <span style="color:grey">**Other**</span>

## The problem this solves

An LLVM IR-PGO `.profdata` only holds per-function basic-block execution
counts — no timestamps, no call stacks, no source mapping. By itself it's
useless to a UI like the Firefox Profiler, which expects sampled stacks
with file/line info.

This tool adds the missing context by reading two extra inputs:

1. **The matching instrumented `libxul.so`** — to map each basic-block
   counter to the instruction that increments it. The `__llvm_prf_data`
   section identifies each function (MD5 of name, counter base address,
   number of blocks) but not per-block instruction addresses, so we
   disassemble `.text` to find every counter-increment opcode and bucket
   them by counter target.
2. **The matching Breakpad `.sym` file** — to resolve those instruction
   addresses to source file and line, and to reconstruct inline call
   chains via the `INLINE` and `INLINE_ORIGIN` records.

The result is a JSON profile that loads natively in profiler.firefox.com.

## Usage

```sh
node --max-old-space-size=8192 convert-with-lines.js \
  merged.profdata \
  firefox/libxul.so \
  libxul.sym \
  pgo-profile.json
```

Then drag-drop `pgo-profile.json` onto <https://profiler.firefox.com>.

There's also a simpler `convert.js` that only needs the `.profdata` — it
gives a coarser profile without source paths or line numbers (useful when
you don't have the matching binary handy).

```sh
node convert.js merged.profdata pgo-profile-coarse.json
```

## Where to get the inputs

For Firefox PGO profiles produced by CI, the artefacts come from two
Taskcluster tasks:

| Task | Provides |
|---|---|
| `generate-profile-linux64-shippable/opt` | `public/build/profdata.tar.xz` containing `merged.profdata` |
| `instrumented-build-linux64-shippable/opt` | `public/build/target.tar.xz` (gives `firefox/libxul.so`) and `public/build/target.crashreporter-symbols.zip` (gives `libxul.sym`) |

The instrumented build is one of the dependencies of the profile-generate
task — you can find it in the task definition's `dependencies` field.

Example (replace `OQLNA29LQZ241pOCNUEbTw` with your profile-run task ID
and `Un1Jx8rGT6KRGWNf0mm1XA` with its instrumented-build dependency):

```sh
curl -L -o profdata.tar.xz \
  "https://firefoxci.taskcluster-artifacts.net/OQLNA29LQZ241pOCNUEbTw/0/public/build/profdata.tar.xz"
tar xf profdata.tar.xz   # → merged.profdata

curl -L -o target.tar.xz \
  "https://firefoxci.taskcluster-artifacts.net/Un1Jx8rGT6KRGWNf0mm1XA/0/public/build/target.tar.xz"
tar xf target.tar.xz     # → firefox/libxul.so

curl -L -o crashreporter-symbols.zip \
  "https://firefoxci.taskcluster-artifacts.net/Un1Jx8rGT6KRGWNf0mm1XA/0/public/build/target.crashreporter-symbols.zip"
unzip -p crashreporter-symbols.zip \
  'libxul.so/*/libxul.so.sym' > libxul.sym
```

## Requirements

- Node.js (≥ 18; tested on 22).
- The clang toolchain shipped with the Mozilla build environment, used for
  three sub-tools:
  - `~/.mozbuild/clang/bin/llvm-profdata` — reads `.profdata` counts.
  - `~/.mozbuild/clang/bin/llvm-cxxfilt` — demangles C++ / partial Rust.
  - `~/.mozbuild/clang/bin/llvm-readelf` — reads the ELF section layout.

  If your `clang` lives somewhere else, adjust the paths near the top of
  `convert-with-lines.js`.

- The matching libxul (Linux x86_64 in the current implementation —
  porting to other archs is a small instruction-pattern change in the
  `.text` scanner).

## How it works

`convert-with-lines.js` in order:

1. **Reads `__llvm_prf_data`** from libxul (511,690 fixed-size records in
   the example). Each record gives a function's name hash, counter base
   address, number of blocks, and (sometimes) entry address. Names are
   resolved by MD5 from the zlib-compressed `__llvm_prf_names` section.
2. **Scans `.text` byte-by-byte** for instructions that touch a counter
   slot. The default case is `48 ff 05 <disp32>` (`incq [rip+disp32]`);
   a second pass finds the register-form pattern (`mov` + `inc reg` +
   `mov`) and the `addq $imm, [mem]` form, which clang emits inside
   optimised loops.
3. **Backfills entry addresses** for comdat / linkonce functions whose
   `FunctionPointer` field is zero (about 38k of 530k for Firefox), by
   looking up any of their resolved block addresses in the Breakpad FUNC
   table.
4. **Streams the Breakpad `.sym`** (≈ 1.2 GB for libxul) once, building
   sorted address-indexed tables of: `FILE` records, `FUNC` records,
   plain `<addr> <size> <line> <file>` line records, `INLINE` ranges,
   and `INLINE_ORIGIN` names.
5. **Reads block counts** via `llvm-profdata show --all-functions
   --counts`, streamed to avoid the multi-million-line text dump
   landing in memory all at once.
6. **For each non-zero block**, looks up the resolved instruction
   address in the inline + line tables and emits one sample per block.
   The leaf-most frame's `inlineDepth` chain represents the full
   inline stack — each frame carrying the source file + line of its
   call site (or, for the innermost frame, the actual executing line).

## Limitations

- **Linux x86_64 only.** The `.text` scanner recognises x86 instruction
  encodings. A few hundred lines of changes would port it to other archs.
- **libxul only.** Other libraries the profile may reference (the
  `firefox` binary itself, `libnss3.so`, etc.) are ignored; their
  functions still appear but without source info. Extending to multiple
  libraries is mostly bookkeeping.
- **Inline-only functions sometimes attribute to the caller's source.**
  When the compiler inlines a function everywhere and never emits a
  standalone FUNC, the function's "own" source file becomes whichever
  caller contains its first basic-block. The per-block lines inside
  inline-chain frames are still correct.
- **About 15% of blocks remain unresolved.** Their increment instruction
  doesn't fall in any line record in the Breakpad `.sym` — usually
  compiler-inserted prologues, landing pads, or exception cleanup that
  have no source location.

## Output format

The JSON conforms to the Firefox Profiler's "processed profile" v61
([type definitions](https://github.com/firefox-devtools/profiler/blob/main/src/types/profile.ts)).
One thread, weight type `samples`. Stacks are pseudo-stacks built from
the directory path of each function — there's no real call-stack data in
a PGO `.profdata`, so this is a synthetic structuring for navigation,
not an actual dynamic call graph.

## License

MPL-2.0.
