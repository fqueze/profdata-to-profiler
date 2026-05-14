#!/usr/bin/env node
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/* Convert an LLVM IR-PGO .profdata + matching instrumented libxul.so + the
 * Breakpad .sym file for that libxul into a Firefox Profiler JSON profile
 * with real source files and per-block line numbers.
 *
 * Usage:
 *   node convert-with-lines.js \
 *     merged.profdata firefox/libxul.so /tmp/libxul.sym out.json
 *
 * Pipeline:
 *   1. Parse __llvm_prf_data from libxul to get, per function:
 *        name (via MD5 → __llvm_prf_names lookup),
 *        entry address (FunctionPointer),
 *        counter base address + NumCounters.
 *   2. Scan libxul's .text for `48 ff 05 disp32` (incq RIP+disp32). Each hit
 *      whose target lands inside __llvm_prf_cnts gives us the address of one
 *      counter-increment. Pair (counter_address → block_index) and the
 *      enclosing function (by FunctionPointer bucket).
 *   3. Parse the .profdata text dump for per-function block counts.
 *   4. Parse the Breakpad .sym file:
 *        - FILE id git:...:path:... → store path
 *        - FUNC addr size … → mark function start
 *        - `<addr> <size> <line> <file_id>` records → line table.
 *      Build a sorted line table per address so we can binary-search.
 *   5. For each (function, block_index, count):
 *        - look up the increment's instruction address,
 *        - resolve to (file, line) via the line table,
 *        - emit one sample with weight=count whose stack is
 *          <dir>/<file> → function → (line N).
 *      The "(line N)" leaf carries the file:line so the profiler's source
 *      view aggregates self-time by source line.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');
const { spawnSync, spawn } = require('child_process');

const HOME = process.env.HOME;
const PROFDATA_BIN = `${HOME}/.mozbuild/clang/bin/llvm-profdata`;
const CXXFILT_BIN = `${HOME}/.mozbuild/clang/bin/llvm-cxxfilt`;
const READELF_BIN = `${HOME}/.mozbuild/clang/bin/llvm-readelf`;

const [, , profdataPath, libxulPath, symPath, outPath] = process.argv;
if (!profdataPath || !libxulPath || !symPath || !outPath) {
  console.error(
    'usage: node convert-with-lines.js <profdata> <libxul.so> <libxul.sym> <out.json>'
  );
  process.exit(1);
}

// Decode a Rust legacy-mangled symbol that llvm-cxxfilt only partially
// undecorated. The legacy scheme escapes any character outside [A-Za-z0-9_]
// using either a named token ($LT$, $GT$, $C$, $RF$, $BP$, $LP$, $RP$, $u20$)
// or `$u<hex>$` for arbitrary Unicode. `..` represents `::` (since `:` is not
// a valid C identifier character). The symbol ends with `::h<16 hex>`, a
// content hash that is noise for display.
const LEGACY_TOKENS = {
  $LT$: '<', $GT$: '>', $LP$: '(', $RP$: ')', $C$: ',',
  $RF$: '&', $BP$: '*', $SP$: '@', $u20$: ' ', $u27$: "'",
  $u7b$: '{', $u7d$: '}', $u5b$: '[', $u5d$: ']', $u7e$: '~',
  $u3b$: ';', $u2b$: '+', $u21$: '!', $u22$: '"', $u23$: '#',
};
function decodeRustLegacy(name) {
  if (!name.includes('$') && !name.includes('..')) return name;
  let out = name;
  // Strip the trailing ::h<hex> hash, if present.
  out = out.replace(/::h[0-9a-f]{16}$/, '');
  // Strip a leading underscore added by some toolchains.
  if (out.startsWith('_$')) out = out.slice(1);
  // Replace the named tokens. Apply repeatedly because some forms nest.
  out = out.replace(/\$[A-Za-z][A-Za-z0-9]*\$/g, (m) => LEGACY_TOKENS[m] ?? m);
  // Generic `$uHHHH$` Unicode escape.
  out = out.replace(/\$u([0-9a-f]+)\$/g, (_, h) =>
    String.fromCodePoint(parseInt(h, 16))
  );
  // `..` → `::`. Be careful: real `..` (range) doesn't appear in mangled
  // names because rustc would also escape it; replacing all is safe.
  out = out.replace(/\.\./g, '::');
  return out;
}

// Decode a wasm2c-encoded symbol. wasm2c translates WebAssembly to C, and
// since wasm export names can contain any byte but C identifiers can't,
// every byte outside [A-Za-z0-9_] is encoded as the literal text "0x<HH>".
// Examples:
//   w2c_rlbox_AffixMgr0x3A0x3Acompound_check0x28...0x29
//     → w2c_rlbox_AffixMgr::compound_check(...)
//   w2c_env_0x5F_indirect_function_table
//     → w2c_env__indirect_function_table
// We detect these symbols by the leading "w2c_" and the presence of the
// 0x<HH> escape.
function decodeWasm2c(name) {
  if (!name.startsWith('w2c_') || !/0x[0-9A-Fa-f]{2}/.test(name)) return name;
  return name.replace(/0x([0-9A-Fa-f]{2})/g, (_, h) =>
    String.fromCharCode(parseInt(h, 16))
  );
}

// Category indices into profile.meta.categories — must match the array there.
const CAT_OTHER = 0;
const CAT_CPP = 1;
const CAT_RUST = 2;
const CAT_C = 3;
const CAT_HEADER = 4;

// Classify a function by its mangled name, the IRPGO file prefix that
// precedes a `;` in the .profdata entry, and (when available) the source
// filename recovered from the Breakpad sym file.
//
// Order of evidence (strongest first):
//   - Rust legacy mangling: _ZN…17h<16 hex>E
//   - Rust v0 mangling:     _R…
//   - Rust codegen unit prefix: "<crate>.<hash>-cgu.<n>"
//   - Source file extension:
//       .rs                → Rust
//       .h/.hpp/.hxx/.hh   → Header (regardless of underlying language)
//       .cpp/.cc/.cxx/.mm  → C++
//       .c                 → C
//   - Itanium C++ mangling: starts with _Z
//   - Otherwise: Other (asm exports, wasm2c-generated symbols, etc.)
// Falling back to filename catches extern-"C" exports of C++ functions
// (e.g. XPCOM's `NS_CycleCollectorSuspect3`), which keep their bare name.
function classify(mangled, prefix, srcPath) {
  if (mangled.startsWith('_R')) return CAT_RUST;
  if (/^_ZN.+17h[0-9a-f]{16}E$/.test(mangled)) return CAT_RUST;
  if (prefix && /\.[0-9a-f]+-cgu\.\d+$/.test(prefix)) return CAT_RUST;
  if (srcPath) {
    if (/\.rs(?::|$)/.test(srcPath)) return CAT_RUST;
    if (/\.(h|hpp|hxx|hh)(?::|$)/i.test(srcPath)) return CAT_HEADER;
    if (/\.(cpp|cc|cxx|mm)(?::|$)/i.test(srcPath)) return CAT_CPP;
    if (/\.c(?::|$)/i.test(srcPath)) return CAT_C;
  }
  if (mangled.startsWith('_Z')) return CAT_CPP;
  return CAT_OTHER;
}

// Extract a human-readable path from a Breakpad FILE record.
// Inputs look like:
//   git:github.com/mozilla-firefox/firefox:third_party/foo/bar.c:<sha>
//   s3:gecko-generated-sources:<hash>/path/to/file.c:
//   hg:hg.mozilla.org/mozilla-central:path/to/file:<rev>
//   /absolute/path/to/file              (rare, plain)
function humanPath(p) {
  const gitM = /^git:[^:]+:(.+):[0-9a-f]+$/.exec(p);
  if (gitM) return gitM[1];
  const s3M = /^s3:[^:]+:[0-9a-f]+\/(.+):$/.exec(p);
  if (s3M) return s3M[1];
  const hgM = /^hg:[^:]+:(.+):[0-9a-f]+$/.exec(p);
  if (hgM) return hgM[1];
  return p;
}

// ---------- ELF section discovery ----------
// We need .text, __llvm_prf_names, __llvm_prf_cnts, __llvm_prf_data: each
// section's VA, file offset, and size. Shell out to llvm-readelf rather than
// writing an ELF parser; this is robust to layout changes.

function readSections(elfPath) {
  const out = spawnSync(READELF_BIN, ['--section-headers', '--wide', elfPath], {
    encoding: 'utf8',
    maxBuffer: 1 << 26,
  });
  if (out.status !== 0) throw new Error(`readelf failed: ${out.stderr}`);
  const sections = {};
  for (const line of out.stdout.split('\n')) {
    // Example: "  [19] .text             PROGBITS  04781fc0 4780fc0 d2363f5 00  AX  0   0 64"
    const m = line.match(
      /^\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+/i
    );
    if (!m) continue;
    sections[m[1]] = {
      va: parseInt(m[2], 16),
      off: parseInt(m[3], 16),
      size: parseInt(m[4], 16),
    };
  }
  for (const required of ['.text', '__llvm_prf_names', '__llvm_prf_cnts', '__llvm_prf_data']) {
    if (!sections[required]) {
      throw new Error(`section ${required} not found in ${elfPath}`);
    }
  }
  return sections;
}

// Convert the first 16 bytes of a GNU build-id (lowercase hex) into the
// Breakpad-style ID: first 4-byte block byte-swapped to BE, next two 2-byte
// blocks byte-swapped, remaining 8 bytes kept as-is, all uppercase, plus a
// '0' age byte at the end. This matches what dump_syms emits for ELF.
function gnuBuildIdToBreakpadId(hex) {
  const swap = (s) => s.match(/../g).reverse().join('');
  const a = swap(hex.slice(0, 8));
  const b = swap(hex.slice(8, 12));
  const c = swap(hex.slice(12, 16));
  const rest = hex.slice(16, 32);
  return (a + b + c + rest).toUpperCase() + '0';
}

function readGnuBuildId(elfPath) {
  const out = spawnSync(READELF_BIN, ['--notes', '--wide', elfPath], {
    encoding: 'utf8',
  });
  if (out.status !== 0) throw new Error(out.stderr);
  const m = /Build ID:\s+([0-9a-f]+)/i.exec(out.stdout);
  return m ? m[1] : null;
}

console.error('Reading ELF section layout...');
const sections = readSections(libxulPath);
const libxulBuildId = readGnuBuildId(libxulPath);
const libxulBreakpadId = libxulBuildId
  ? gnuBuildIdToBreakpadId(libxulBuildId)
  : 'unknown';
console.error(`  libxul build-id: ${libxulBuildId} → breakpadId ${libxulBreakpadId}`);
for (const [n, s] of Object.entries(sections)) {
  console.error(`  ${n.padEnd(20)} va=0x${s.va.toString(16)} off=0x${s.off.toString(16)} size=0x${s.size.toString(16)}`);
}

const elfBytes = fs.readFileSync(libxulPath);
function readVA(va, length) {
  // Find the containing section; we only need .text and the prf sections,
  // which are all listed in `sections`.
  for (const s of Object.values(sections)) {
    if (va >= s.va && va + length <= s.va + s.size) {
      const fileOff = s.off + (va - s.va);
      return elfBytes.slice(fileOff, fileOff + length);
    }
  }
  throw new Error(`VA 0x${va.toString(16)} not in any known section`);
}

// ---------- __llvm_prf_names: decompress and MD5-index ----------
console.error('Parsing __llvm_prf_names...');
const namesSec = sections['__llvm_prf_names'];
const namesBuf = elfBytes.slice(namesSec.off, namesSec.off + namesSec.size);
const nameByMd5 = new Map();
{
  let off = 0;
  while (off < namesBuf.length) {
    // Two uleb128 lengths, then a zlib stream of length compressed_size.
    function uleb() {
      let v = 0n, shift = 0n;
      while (true) {
        const b = namesBuf[off++];
        v |= BigInt(b & 0x7f) << shift;
        if (!(b & 0x80)) return Number(v);
        shift += 7n;
      }
    }
    const uncompressed = uleb();
    const compressed = uleb();
    let raw;
    if (compressed === 0) {
      // Uncompressed encoding (compressed length 0 means inline).
      raw = namesBuf.slice(off, off + uncompressed);
      off += uncompressed;
    } else {
      raw = zlib.inflateSync(namesBuf.slice(off, off + compressed));
      off += compressed;
    }
    for (const name of raw.toString('utf8').split('\x01')) {
      if (!name) continue;
      const h = crypto.createHash('md5').update(name).digest();
      const md5 = h.readBigUInt64LE(0);
      nameByMd5.set(md5, name);
    }
  }
}
console.error(`  ${nameByMd5.size} names indexed.`);

// ---------- __llvm_prf_data: walk records ----------
console.error('Parsing __llvm_prf_data...');
const dataSec = sections['__llvm_prf_data'];
const dataBuf = elfBytes.slice(dataSec.off, dataSec.off + dataSec.size);
const RECORD_SIZE = 64;
const numRecords = dataBuf.length / RECORD_SIZE;
if (numRecords !== Math.floor(numRecords)) {
  throw new Error('__llvm_prf_data size not a multiple of 64');
}
// For each function: { name, funcVA, counterBaseVA, numCounters }, keyed
// by (name, hash) the same way llvm-profdata's text dump prints it.
const funcs = []; // index = record index
const funcByCounterBase = new Map(); // counterBaseVA → func index
let missingNames = 0;
for (let i = 0; i < numRecords; i++) {
  const base = i * RECORD_SIZE;
  const recordVA = dataSec.va + base;
  const nameRef = dataBuf.readBigUInt64LE(base);
  const funcHash = dataBuf.readBigUInt64LE(base + 8);
  const counterPtrRel = dataBuf.readBigInt64LE(base + 16);
  const funcVA = Number(dataBuf.readBigUInt64LE(base + 32));
  const numCounters = dataBuf.readUInt32LE(base + 48);
  const counterBaseVA = Number(BigInt(recordVA) + counterPtrRel);

  const name = nameByMd5.get(nameRef);
  if (!name) missingNames++;
  funcs.push({
    name: name || `<unknown md5 ${nameRef.toString(16)}>`,
    funcHash,
    funcVA,
    counterBaseVA,
    numCounters,
    blockAddrs: null, // filled in by .text scan; array of length numCounters
  });
  funcByCounterBase.set(counterBaseVA, i);
}
console.error(
  `  ${numRecords} records; ${missingNames} with no matching name in __llvm_prf_names.`
);

// ---------- Scan .text for counter increments ----------
// Pattern: `48 ff 05 disp32` (incq RIP+disp32) and `f0 48 ff 05 disp32`
// (lock incq, with --atomic-counter-update; included for safety even though
// Firefox PGO defaults to non-atomic).
//
// For each match, compute target = next_pc + sign_extend(disp32). If target
// falls inside __llvm_prf_cnts, derive block_index = (target - func.counterBaseVA)/8.
//
// We need to know which function each match belongs to. The FunctionPointer
// field in __llvm_prf_data gives function entry VAs; sort them ascending and
// binary-search to find the enclosing function for any text address. We don't
// know exact function end addresses, so we assume "up to the next entry"; that
// can include trailing padding bytes between functions, which is harmless
// (those bytes won't match our pattern, or if they did the counter wouldn't
// belong to anyone's range).

console.error('Scanning .text for counter-increment instructions...');
const textSec = sections['.text'];
const cntsSec = sections['__llvm_prf_cnts'];
const cntsStart = cntsSec.va;
const cntsEnd = cntsSec.va + cntsSec.size;

// Index of all counter-base VAs, sorted. Used to find the owning function
// for an instruction by looking up the counter address it targets — much
// more reliable than going via the instruction's enclosing FUNC (which can
// fail for comdat/linkonce functions whose FunctionPointer is 0).
const sortedCounterBases = [...funcByCounterBase.keys()].sort((a, b) => a - b);
function funcByCounterTarget(target) {
  let lo = 0, hi = sortedCounterBases.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (sortedCounterBases[mid] <= target) lo = mid + 1;
    else hi = mid;
  }
  if (lo === 0) return -1;
  const base = sortedCounterBases[lo - 1];
  const fIdx = funcByCounterBase.get(base);
  const f = funcs[fIdx];
  if (target >= base + f.numCounters * 8) return -1;
  return fIdx;
}

const textStart = textSec.va;
const textFileOff = textSec.off;
const textSize = textSec.size;
const textBuf = elfBytes; // we'll index by absolute file offset

let increments = 0;
let lockIncrements = 0;
let regFormHits = 0;
// For deduplication per (function, block_idx): record one address only.
const seenInsn = new Set();

// Allocate block address arrays.
for (const f of funcs) {
  f.blockAddrs = new Array(f.numCounters).fill(-1);
}

// We need to find at least one instruction address per (function, basic block)
// in `.text` so we can resolve it to a source file/line later. The increment
// site is the obvious choice, but clang doesn't always emit a single
// `incq [rip+disp]` instruction:
//
//  1. Default IR-PGO: `48 ff 05 disp32`   (incq RIP+disp32)
//  2. -fprofile-update=atomic: `f0 48 ff 05 disp32`   (lock incq …)
//  3. Optimised loops: the counter is loaded into a register, incremented
//     and stored back as separate instructions. The store form is
//     `<REX> 89 <ModRM> disp32`   (mov reg, [rip+disp]) and the load form
//     is `<REX> 8b <ModRM> disp32`   (mov [rip+disp], reg). ModRM for
//     RIP-relative with any register is `00 RRR 101` = 0x05,0x0d,…,0x3d.
//  4. Vector stores via movdqu/movdqa across two adjacent counters.
//
// Strategy: scan once for the simple increment forms (1)+(2). On a second
// pass, for any function still without addresses, scan for any RIP-relative
// load/store whose target falls in that function's counter range. We
// dedup so the same instruction is recorded only once per (func, block).
const end = textFileOff + textSize;
for (let off = textFileOff; off < end - 6; off++) {
  // The default-encoded non-atomic case: 48 ff 05 disp32 (7 bytes).
  let opcodeLen, prefixLen;
  if (textBuf[off] === 0x48 && textBuf[off + 1] === 0xff && textBuf[off + 2] === 0x05) {
    prefixLen = 0;
    opcodeLen = 3;
  } else if (
    off < end - 7 &&
    textBuf[off] === 0xf0 &&
    textBuf[off + 1] === 0x48 &&
    textBuf[off + 2] === 0xff &&
    textBuf[off + 3] === 0x05
  ) {
    prefixLen = 1;
    opcodeLen = 4;
  } else {
    continue;
  }
  const disp32 = textBuf.readInt32LE(off + prefixLen + opcodeLen);
  const insnLen = opcodeLen + 4 + prefixLen;
  const insnVA = textStart + (off - textFileOff);
  const nextPC = insnVA + insnLen;
  const target = nextPC + disp32;
  if (target < cntsStart || target >= cntsEnd) continue;
  if (seenInsn.has(insnVA)) continue;
  seenInsn.add(insnVA);

  if (prefixLen) lockIncrements++; else increments++;

  // Find the owning function from the counter target (not from the
  // instruction's enclosing FUNC, which would miss comdat/linkonce
  // functions with FunctionPointer == 0).
  const fIdx = funcByCounterTarget(target);
  if (fIdx === -1) continue;
  const f = funcs[fIdx];
  const blockIdx = (target - f.counterBaseVA) / 8;
  if (!Number.isInteger(blockIdx) || blockIdx >= f.numCounters) continue;

  // Record the increment address. If a function appears to have multiple
  // increments for the same block (shouldn't normally happen but can under
  // optimisation), keep the first.
  if (f.blockAddrs[blockIdx] === -1) {
    f.blockAddrs[blockIdx] = insnVA;
  }
}
console.error(
  `  Found ${increments} non-atomic + ${lockIncrements} atomic counter increments.`
);

// Second pass: for functions still missing some block addresses, scan for
// any RIP-relative load or store (mov reg, [rip+disp32] / mov [rip+disp32],
// reg) that lands in the function's counter range. This catches the
// register-form increment that clang emits inside vectorised loops.
//
// The instruction patterns we recognise:
//
//   mov form, byte sequence:
//      [REX (0x40..0x4f)]  opcode (0x89 / 0x8b)  ModRM  disp32
//   ModRM = 00 RRR 101  →  0x05, 0x0d, 0x15, 0x1d, 0x25, 0x2d, 0x35, 0x3d
//
// We accept any byte before the opcode that could plausibly be a prefix
// (REX, the 0x66 operand-size prefix, the F2/F3 SSE prefixes used for
// movsd/movss/movdqu, and the 0x0F escape that introduces movdqu/movdqa).
// Net: scan for `(REX|0x66|0xf2|0xf3|0x0f)? <opcode> <ModRM> <disp32>`
// where the disp32 lands in __llvm_prf_cnts.
{
  const isRipRelativeModRM = (b) => (b & 0xc7) === 0x05;
  // Set of "this could be the opcode of a mov-like memory op" bytes. Keep
  // it permissive — we filter heavily on the disp32 target landing in the
  // counter section.
  const okOpcode = new Set([
    0x89, // mov [mem], reg
    0x8b, // mov reg, [mem]
    0x7f, // movdqu/movdqa store (after 0x66/0xf3 prefix and 0x0f escape)
    0x6f, // movdqu/movdqa load
    0x81, // arith $imm32, [mem]  (the /0 sub-op encoded in ModRM.reg is addq)
    0x83, // arith $imm8, [mem]
    0xff, // inc/dec/call/jmp [mem]  (we still want this for non-default forms)
  ]);
  for (let off = textFileOff; off < end - 6; off++) {
    const op = textBuf[off];
    const mr = textBuf[off + 1];
    let opcodeAt = off, modrmAt = off + 1;
    if (!okOpcode.has(op) || !isRipRelativeModRM(mr)) {
      // Try with a leading byte (REX / size prefix / SSE prefix / 0x0f).
      if (off + 1 >= end) continue;
      const op2 = textBuf[off + 1];
      const mr2 = textBuf[off + 2];
      if (okOpcode.has(op2) && isRipRelativeModRM(mr2)) {
        opcodeAt = off + 1; modrmAt = off + 2;
      } else if (off + 2 < end) {
        // Two leading bytes (e.g. 0xf3 0x0f for movdqu, or 0x66 0x0f).
        const op3 = textBuf[off + 2];
        const mr3 = textBuf[off + 3];
        if (okOpcode.has(op3) && isRipRelativeModRM(mr3)) {
          opcodeAt = off + 2; modrmAt = off + 3;
        } else {
          continue;
        }
      } else {
        continue;
      }
    }
    if (modrmAt + 5 > end) continue;
    const disp32 = textBuf.readInt32LE(modrmAt + 1);
    // The opcode determines whether there's an immediate after disp32:
    //  0x83 (arith $imm8, [mem])  → +1 byte immediate
    //  0x81 (arith $imm32, [mem]) → +4 byte immediate
    //  others (mov, inc, etc.)    → no immediate
    const op2 = textBuf[opcodeAt];
    const immBytes = op2 === 0x83 ? 1 : op2 === 0x81 ? 4 : 0;
    if (modrmAt + 5 + immBytes > end) continue;
    const insnEndOff = modrmAt + 5 + immBytes;
    const nextPC = textStart + (insnEndOff - textFileOff);
    const target = nextPC + disp32;
    if (target < cntsStart || target >= cntsEnd) continue;

    const fIdx = funcByCounterTarget(target);
    if (fIdx === -1) continue;
    const f = funcs[fIdx];
    const blockIdx = (target - f.counterBaseVA) / 8;
    if (!Number.isInteger(blockIdx) || blockIdx >= f.numCounters) continue;
    // Only fill if we haven't already found a direct incq for this block.
    if (f.blockAddrs[blockIdx] !== -1) continue;
    const insnStart = textStart + (off - textFileOff); // include leading prefix(es)
    f.blockAddrs[blockIdx] = insnStart;
    regFormHits++;
  }
}
console.error(`  Plus ${regFormHits} register-form counter accesses recovered.`);

// Diagnostics: how many functions got all their blocks resolved?
let fullyResolved = 0;
let totallyUnresolved = 0;
for (const f of funcs) {
  const got = f.blockAddrs.filter((a) => a !== -1).length;
  if (got === f.numCounters) fullyResolved++;
  else if (got === 0) totallyUnresolved++;
}
console.error(
  `  Fully resolved: ${fullyResolved} / ${funcs.length}; ` +
    `with 0 blocks resolved: ${totallyUnresolved}.`
);

// ---------- Parse the Breakpad .sym file ----------
//
// We need: file_id → "<path>" (from FILE records) and a sorted line table
// over libxul addresses (from per-FUNC line records). The line records inside
// each FUNC are not sorted in the .sym file, but we can collect all of them
// across the whole file and sort once at the end.

console.error('Parsing Breakpad .sym (this is the slow step)...');
const files = new Map(); // id → path
// We'll keep line records as flat parallel typed arrays for memory.
// Each entry: lineAddrs[i] is the start of an instruction range of size lineSizes[i],
// at file id lineFiles[i], line lineNumbers[i].
const lineAddrsArr = []; // dynamic, will sort by addr at the end
const lineSizesArr = [];
const lineFileIdArr = [];
const lineLineNoArr = [];

// Map of FUNC start address → demangled name (so we can identify funcs the
// .sym file knows about and double-check name matching if we want).
const symFuncs = new Map(); // addr → { size, name }

// INLINE_ORIGIN <id> <name>: name of an inlined function.
const inlineOrigins = new Map(); // id → name

// INLINE records: parallel arrays of one entry per (range, INLINE record).
// One INLINE record can list multiple non-contiguous ranges; we explode them
// into one entry per range to make address lookup uniform.
const inlAddrs = [];
const inlSizes = [];
const inlDepths = [];
const inlCallLines = [];
const inlCallFiles = [];
const inlOriginIds = [];

{
  const stream = fs.createReadStream(symPath, { encoding: 'utf8' });
  let buf = '';
  let inFunc = false;

  function handleLine(line) {
    if (line.startsWith('FILE ')) {
      // FILE <id> <path...>
      const sp1 = line.indexOf(' ', 5);
      const id = +line.slice(5, sp1);
      // Keep the full Breakpad path verbatim — the Firefox Profiler's source
      // view recognises forms like `git:github.com/…:path:sha`,
      // `hg:hg.mozilla.org/…:path:rev`, and `s3:gecko-generated-sources:…`,
      // and uses them to fetch source from the right repo.
      files.set(id, line.slice(sp1 + 1));
      inFunc = false;
    } else if (line.startsWith('INLINE_ORIGIN ')) {
      // INLINE_ORIGIN <id> <name...>
      const sp1 = line.indexOf(' ', 14);
      const id = +line.slice(14, sp1);
      inlineOrigins.set(id, line.slice(sp1 + 1));
      // INLINE_ORIGIN records appear between FUNCs, not inside one.
      inFunc = false;
    } else if (line.startsWith('INLINE ')) {
      // INLINE <depth> <call_line> <call_file> <origin_id> <a1> <s1> [<a2> <s2> ...]
      const parts = line.split(' ');
      const depth = +parts[1];
      const callLine = +parts[2];
      const callFile = +parts[3];
      const originId = +parts[4];
      // The address+size pairs continue from index 5 to the end.
      for (let i = 5; i < parts.length; i += 2) {
        const a = parseInt(parts[i], 16);
        const sz = parseInt(parts[i + 1], 16);
        if (!Number.isFinite(a) || !Number.isFinite(sz)) continue;
        inlAddrs.push(a);
        inlSizes.push(sz);
        inlDepths.push(depth);
        inlCallLines.push(callLine);
        inlCallFiles.push(callFile);
        inlOriginIds.push(originId);
      }
    } else if (line.startsWith('FUNC ')) {
      // FUNC <addr> <size> <param_size> <name>
      const parts = line.split(' ');
      const addr = parseInt(parts[1], 16);
      const size = parseInt(parts[2], 16);
      const name = parts.slice(4).join(' ');
      symFuncs.set(addr, { size, name });
      inFunc = true;
    } else if (line.startsWith('PUBLIC ') || line.startsWith('STACK ') ||
               line.startsWith('MODULE ') || line.startsWith('INFO ')) {
      inFunc = false;
    } else if (inFunc && line.length > 0) {
      // Line record: "<addr> <size> <line> <file_id>"
      // Hex first two, decimal last two.
      const parts = line.split(' ');
      if (parts.length !== 4) return;
      const addr = parseInt(parts[0], 16);
      if (Number.isNaN(addr)) return;
      const size = parseInt(parts[1], 16);
      const lineNo = +parts[2];
      const fileId = +parts[3];
      lineAddrsArr.push(addr);
      lineSizesArr.push(size);
      lineLineNoArr.push(lineNo);
      lineFileIdArr.push(fileId);
    }
  }

  // Stream line-by-line.
  return new Promise((resolve, reject) => {
    stream.on('data', (chunk) => {
      buf += chunk;
      let nl;
      while ((nl = buf.indexOf('\n')) !== -1) {
        handleLine(buf.slice(0, nl));
        buf = buf.slice(nl + 1);
      }
    });
    stream.on('end', () => {
      if (buf.length) handleLine(buf);
      resolve();
    });
    stream.on('error', reject);
  }).then(() => {
    console.error(`  ${files.size} files, ${symFuncs.size} funcs, ${lineAddrsArr.length} line records, ${inlAddrs.length} inline ranges, ${inlineOrigins.size} inline origins.`);

    // Build a sorted (addr, addr+size) index over symFuncs so we can find
    // the enclosing FUNC for any address. We use this to recover a sensible
    // entry address for PGO functions whose __llvm_prf_data FunctionPointer
    // field is zero (typical for linkonce/comdat functions): once we've
    // scanned .text and found counter-increment addresses inside the
    // function, looking up any one of them here yields the real FUNC start.
    const symFuncStartArr = new Float64Array(symFuncs.size);
    const symFuncEndArr = new Float64Array(symFuncs.size);
    {
      const entries = [...symFuncs.entries()].sort((a, b) => a[0] - b[0]);
      for (let i = 0; i < entries.length; i++) {
        symFuncStartArr[i] = entries[i][0];
        symFuncEndArr[i] = entries[i][0] + entries[i][1].size;
      }
    }
    function symFuncStartForAddr(va) {
      let lo = 0, hi = symFuncStartArr.length;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (symFuncStartArr[mid] <= va) lo = mid + 1;
        else hi = mid;
      }
      if (lo === 0) return -1;
      const i = lo - 1;
      return va < symFuncEndArr[i] ? symFuncStartArr[i] : -1;
    }

    // Backfill funcVA for any function whose __llvm_prf_data FunctionPointer
    // was 0 but where we have at least one recovered block address. Without
    // this, ~38k functions (mostly comdat/linkonce) would fall into the
    // "[no source info]" bucket.
    let backfilled = 0;
    for (const f of funcs) {
      if (f.funcVA !== 0) continue;
      for (const a of f.blockAddrs) {
        if (a === -1) continue;
        const start = symFuncStartForAddr(a);
        if (start !== -1) {
          f.funcVA = start;
          backfilled++;
          break;
        }
      }
    }
    console.error(`  Backfilled funcVA for ${backfilled} comdat/linkonce functions from block addresses.`);

    // Sort the line table by address and pack into typed arrays.
    console.error('  Sorting line and inline tables...');
    function sortByAddr(addrs, ...others) {
      const N = addrs.length;
      const idx = new Array(N);
      for (let i = 0; i < N; i++) idx[i] = i;
      idx.sort((i, j) => addrs[i] - addrs[j]);
      const sortedAddr = new Float64Array(N);
      const sortedOthers = others.map(() => new Int32Array(N));
      for (let k = 0; k < N; k++) {
        const i = idx[k];
        sortedAddr[k] = addrs[i];
        for (let o = 0; o < others.length; o++) sortedOthers[o][k] = others[o][i];
      }
      return [sortedAddr, ...sortedOthers];
    }
    const [sortedAddr, sortedSize, sortedFile, sortedLine] = sortByAddr(
      lineAddrsArr, lineSizesArr, lineFileIdArr, lineLineNoArr
    );

    // For inlines we also need to bucket by depth so we can scan only the
    // depths relevant to a given address. Build a flat sorted array
    // (by start addr) and store depth alongside; lookup will linear-scan a
    // small window thanks to addr-sorted order.
    const [iAddr, iSize, iDepth, iCallLine, iCallFile, iOriginId] =
      sortByAddr(inlAddrs, inlSizes, inlDepths, inlCallLines, inlCallFiles, inlOriginIds);

    return buildProfile(sortedAddr, sortedSize, sortedFile, sortedLine,
                        iAddr, iSize, iDepth, iCallLine, iCallFile, iOriginId);
  });
}

function buildProfile(sortedAddr, sortedSize, sortedFile, sortedLine,
                      iAddr, iSize, iDepth, iCallLine, iCallFile, iOriginId) {
  // Binary-search lookup: given an address, find the line record whose
  // [addr, addr+size) contains it. Returns the innermost (post-inlining) line.
  function lookup(va) {
    let lo = 0, hi = sortedAddr.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (sortedAddr[mid] <= va) lo = mid + 1;
      else hi = mid;
    }
    if (lo === 0) return null;
    const i = lo - 1;
    if (va < sortedAddr[i] + sortedSize[i]) {
      return { fileId: sortedFile[i], line: sortedLine[i] };
    }
    return null;
  }

  // Find every INLINE record whose range contains `va`. Returns an array
  // indexed by depth: result[d] = { callFile, callLine, originId }, dense
  // from depth 0 up to the deepest enclosing inline.
  //
  // Strategy: binary-search for the last record with addr <= va, then walk
  // backwards collecting any record whose range still covers va. The walk
  // stops when we've gone past the longest possible covering range.
  // Empirically this checks well under 100 entries per lookup.
  const MAX_INLINE_RANGE = 0x10000; // 64 KB; libxul's are all far smaller
  function lookupInlines(va) {
    let lo = 0, hi = iAddr.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (iAddr[mid] <= va) lo = mid + 1;
      else hi = mid;
    }
    const byDepth = [];
    let maxDepth = -1;
    for (let k = lo - 1; k >= 0; k--) {
      const a = iAddr[k];
      if (va - a > MAX_INLINE_RANGE) break;
      if (a + iSize[k] <= va) continue;
      const d = iDepth[k];
      if (byDepth[d] !== undefined) continue;
      byDepth[d] = {
        callFile: iCallFile[k],
        callLine: iCallLine[k],
        originId: iOriginId[k],
      };
      if (d > maxDepth) maxDepth = d;
    }
    byDepth.length = maxDepth + 1;
    return byDepth;
  }

  // ---------- Parse the .profdata text dump ----------
  // We use llvm-profdata to authoritatively read the counter values; we don't
  // re-read __llvm_prf_cnts from libxul (that file holds zero counters, since
  // the actual counts are in merged.profdata after a profile run).
  console.error('Reading .profdata counts via llvm-profdata...');
  const blockCountsByName = new Map(); // mangled funcName → number[]
  // The text dump uses the IRPGO name which is "<filename>;<mangled>" for
  // local-linkage functions (matching the __llvm_prf_names entries), or just
  // the mangled name for externally-visible ones.
  return new Promise((resolve, reject) => {
    const child = spawn(PROFDATA_BIN, [
      'show', '--all-functions', '--counts', profdataPath,
    ]);
    let buf2 = '';
    let curName = null;
    function flush(line) {
      if (line.startsWith('  ') && !line.startsWith('    ') && line.endsWith(':')) {
        curName = line.slice(2, -1);
      } else if (line.startsWith('    Block counts: ')) {
        const inside = line.slice('    Block counts: '.length + 1, -1);
        const blocks = inside.length === 0 ? [] : inside.split(', ').map(Number);
        blockCountsByName.set(curName, blocks);
      }
    }
    child.stdout.on('data', (c) => {
      buf2 += c.toString('utf8');
      let nl;
      while ((nl = buf2.indexOf('\n')) !== -1) {
        flush(buf2.slice(0, nl));
        buf2 = buf2.slice(nl + 1);
      }
    });
    child.stderr.pipe(process.stderr);
    child.on('error', reject);
    child.on('exit', (code) => {
      if (code !== 0) reject(new Error(`llvm-profdata exited ${code}`));
      else resolve();
    });
  }).then(() => {
    console.error(`  Parsed ${blockCountsByName.size} functions from .profdata.`);
    return assemble();
  });

  function assemble() {
    // ---------- Demangle all unique function names in one batch ----------
    // We have two sources of mangled names: (1) the PGO record names from
    // __llvm_prf_names, and (2) Breakpad INLINE_ORIGIN names. dump_syms
    // demangles FUNC names but leaves INLINE_ORIGIN names alone, so any C++
    // template instantiation that the compiler decided to inline shows up
    // raw — including some very long names that have to go through cxxfilt
    // to become readable.
    console.error('Demangling symbols...');
    const uniqueMangled = new Set();
    for (const f of funcs) {
      const semi = f.name.indexOf(';');
      const mangled = semi !== -1 ? f.name.slice(semi + 1) : f.name;
      uniqueMangled.add(mangled);
    }
    // Pull in mangled INLINE_ORIGIN names too. Most are already demangled
    // (start with a letter), so we skip those; only the ones starting with
    // _Z (Itanium) or _R (Rust v0) need help.
    for (const name of inlineOrigins.values()) {
      if (name.startsWith('_Z') || name.startsWith('_R')) {
        uniqueMangled.add(name);
      }
    }
    const mangledList = [...uniqueMangled];
    const cxxRes = spawnSync(CXXFILT_BIN, ['-n'], {
      input: mangledList.join('\n') + '\n',
      maxBuffer: 1 << 30,
      encoding: 'utf8',
    });
    if (cxxRes.status !== 0) throw new Error(cxxRes.stderr);
    const demangled = new Map();
    const out = cxxRes.stdout.split('\n');
    for (let i = 0; i < mangledList.length; i++) {
      demangled.set(mangledList[i], out[i] || mangledList[i]);
    }

    // ---------- Build the Firefox Profiler profile ----------
    console.error('Building profile tables...');

    // String table.
    const stringArr = [];
    const stringIdx = new Map();
    function S(s) {
      let i = stringIdx.get(s);
      if (i === undefined) {
        i = stringArr.length;
        stringArr.push(s);
        stringIdx.set(s, i);
      }
      return i;
    }

    // sources table: filenames referenced by funcs.
    // Important: filename and sourceMapURL are *string-table indices*, not raw
    // strings. The id column carries the lookup key (we use the Breakpad path
    // verbatim — searchfox / source fetching uses that to find the file).
    const sources = {
      id: [], filename: [], startLine: [], startColumn: [],
      sourceMapURL: [], length: 0,
    };
    const sourceByPath = new Map();
    function sourceForPath(p) {
      let i = sourceByPath.get(p);
      if (i !== undefined) return i;
      i = sources.length++;
      sources.id.push(p);
      sources.filename.push(S(p));
      sources.startLine.push(1);
      sources.startColumn.push(1);
      sources.sourceMapURL.push(null);
      sourceByPath.set(p, i);
      return i;
    }

    const funcTable = {
      name: [], isJS: [], relevantForJS: [], resource: [],
      source: [], lineNumber: [], columnNumber: [], length: 0,
    };
    const frameTable = {
      address: [], inlineDepth: [], category: [], subcategory: [],
      func: [], nativeSymbol: [], innerWindowID: [], line: [], column: [],
      length: 0,
    };
    const stackTable = { frame: [], prefix: [], length: 0 };

    // Func dedup key: name + sourceIdx (so two C++ functions with the same
    // demangled name but different source files stay distinct). If a func
    // is first seen without a lineNumber and then seen later with one,
    // backfill it — the call tree's source-annotation column falls back to
    // `funcTable.lineNumber` when the frame has no line of its own, and
    // inline frames also benefit from having a representative line.
    const funcKey = new Map();
    function getFunc(displayName, sourceIdx, lineNum) {
      const k = `${displayName}\0${sourceIdx ?? -1}`;
      let i = funcKey.get(k);
      if (i !== undefined) {
        if (lineNum != null && funcTable.lineNumber[i] == null) {
          funcTable.lineNumber[i] = lineNum;
        }
        return i;
      }
      i = funcTable.length++;
      funcTable.name.push(S(displayName));
      funcTable.isJS.push(false);
      funcTable.relevantForJS.push(false);
      funcTable.resource.push(-1);
      funcTable.source.push(sourceIdx ?? null);
      funcTable.lineNumber.push(lineNum ?? null);
      funcTable.columnNumber.push(null);
      funcKey.set(k, i);
      return i;
    }

    // nativeSymbols table: one entry per PGO function. All frames generated
    // from a given function (including the inline-frame chain inside it)
    // reference the same nativeSymbol, which gives the profiler enough info
    // to render the "(inlined)" badge on inline-depth-> 0 frames.
    const nativeSymbols = {
      libIndex: [], address: [], name: [], functionSize: [], length: 0,
    };
    const LIBXUL_LIB_INDEX = 0;
    function addNativeSymbol(funcVA, demangledName, size) {
      const i = nativeSymbols.length++;
      nativeSymbols.libIndex.push(LIBXUL_LIB_INDEX);
      nativeSymbols.address.push(funcVA);
      nativeSymbols.name.push(S(demangledName));
      nativeSymbols.functionSize.push(size ?? null);
      return i;
    }

    // Frame dedup: same func + same address+line+category+inlineDepth+nativeSymbol collapses.
    const frameKey = new Map();
    function getFrame(funcIdx, addr, line, category, inlineDepth = 0, nativeSymbol = null) {
      const cat = category ?? CAT_OTHER;
      const k = `${funcIdx}|${addr}|${line ?? -1}|${cat}|${inlineDepth}|${nativeSymbol ?? -1}`;
      let i = frameKey.get(k);
      if (i !== undefined) return i;
      i = frameTable.length++;
      frameTable.address.push(addr ?? -1);
      frameTable.inlineDepth.push(inlineDepth);
      frameTable.category.push(cat);
      frameTable.subcategory.push(0);
      frameTable.func.push(funcIdx);
      frameTable.nativeSymbol.push(nativeSymbol);
      frameTable.innerWindowID.push(null);
      frameTable.line.push(line ?? null);
      frameTable.column.push(null);
      frameKey.set(k, i);
      return i;
    }

    const stackKey = new Map();
    function getStack(prefix, frame) {
      const k = `${prefix}|${frame}`;
      let i = stackKey.get(k);
      if (i !== undefined) return i;
      i = stackTable.length++;
      stackTable.frame.push(frame);
      stackTable.prefix.push(prefix);
      stackKey.set(k, i);
      return i;
    }

    // Build the directory-path stack chain. Each segment is a frame with
    // a func that has no source attached. We cache per path.
    const dirStackCache = new Map();
    // Build the chain of pseudo-frames for a source-path. All but the last
    // segment (directories) get the grey "Other" category; the last segment
    // (the file itself) inherits the language category of its functions, so
    // the flame graph stays uniformly coloured from file frame down to leaf.
    function dirStack(segments, leafCategory) {
      const key = `${segments.join('/')}\0${leafCategory}`;
      let cached = dirStackCache.get(key);
      if (cached !== undefined) return cached;
      let stack = null;
      const last = segments.length - 1;
      for (let i = 0; i < segments.length; i++) {
        const seg = segments[i];
        const fn = getFunc(seg, null, null);
        const cat = i === last ? leafCategory : CAT_OTHER;
        const fr = getFrame(fn, -1, null, cat);
        stack = getStack(stack, fr);
      }
      dirStackCache.set(key, stack);
      return stack;
    }

    const samplesStack = [];
    const samplesWeight = [];
    const samplesTime = [];

    let blocksResolved = 0;
    let blocksUnresolved = 0;
    let funcsWithSource = 0;
    let inlinedBlocks = 0;

    // Cache demangled inline-origin names so we don't redo work for the
    // common case where the same inlinee shows up in many places.
    const inlineOriginDisplay = new Map(); // originId → display name

    function inlineOriginName(originId) {
      let n = inlineOriginDisplay.get(originId);
      if (n !== undefined) return n;
      const raw = inlineOrigins.get(originId);
      if (raw === undefined) {
        n = `<inline origin ${originId}>`;
      } else {
        // INLINE_ORIGIN strings are usually pre-demangled by dump_syms, but
        // some long C++ template instantiations slip through still mangled.
        // Run through cxxfilt's batch result if it's an _Z/_R name; then
        // also undo the Rust legacy and wasm2c escapes for anything else.
        const cxx = demangled.get(raw);
        n = cxx ?? raw;
        n = decodeWasm2c(decodeRustLegacy(n));
      }
      inlineOriginDisplay.set(originId, n);
      return n;
    }

    for (const f of funcs) {
      // Look up the per-block counts that llvm-profdata read out.
      const counts = blockCountsByName.get(f.name);
      if (!counts) continue;

      // Find function's own source file: use the line record for the entry
      // address as a stand-in; if the entry address is missing from the .sym
      // line table, try the first block address we managed to resolve.
      // `funcFilePath` is the Breakpad path string (kept verbatim so the
      // profiler can resolve source URLs); `funcDisplayPath` is the
      // human-readable subset we use to build the directory-tree stack.
      let funcFilePath = null;
      let funcDisplayPath = null;
      let funcFirstLine = null;
      // For the function's source file we want the file of the *outermost*
      // (depth-0) frame at the entry address — that's the FUNC's own file.
      // If an INLINE covers the entry, use that record's call_file; otherwise
      // use the plain line record's file.
      const entryInlines = f.funcVA !== 0 ? lookupInlines(f.funcVA) : [];
      const entryPlain = f.funcVA !== 0 ? lookup(f.funcVA) : null;
      if (entryInlines.length > 0 && entryInlines[0]) {
        funcFilePath = files.get(entryInlines[0].callFile) || null;
        funcFirstLine = entryInlines[0].callLine;
      } else if (entryPlain) {
        funcFilePath = files.get(entryPlain.fileId) || null;
        funcFirstLine = entryPlain.line;
      }
      funcDisplayPath = funcFilePath ? humanPath(funcFilePath) : null;

      // Demangle for display, and decide which language category this
      // function belongs to.
      const semi = f.name.indexOf(';');
      const mangled = semi !== -1 ? f.name.slice(semi + 1) : f.name;
      const irPrefix = semi !== -1 ? f.name.slice(0, semi) : null;
      let displayName = demangled.get(mangled) || mangled;
      displayName = decodeWasm2c(displayName);
      displayName = decodeRustLegacy(displayName);
      const category = classify(mangled, irPrefix, funcFilePath);

      // Build the directory-path stack.
      let pathSegments;
      if (funcDisplayPath) {
        pathSegments = funcDisplayPath.split('/').filter(Boolean);
        funcsWithSource++;
      } else {
        pathSegments = ['[no source info]'];
      }
      const funcSourceIdx = funcFilePath ? sourceForPath(funcFilePath) : null;
      const parentStack = dirStack(pathSegments, category);
      const funcFuncIdx = getFunc(displayName, funcSourceIdx, funcFirstLine);

      // One nativeSymbol per PGO function — every frame at any inline depth
      // inside this function points at it. Without this, the profiler won't
      // render the "(inlined)" badge on depth>0 frames.
      const funcNativeSymIdx = f.funcVA !== 0
        ? addNativeSymbol(f.funcVA, displayName, null)
        : null;

      // For each non-zero block, build the inline call stack at the block's
      // address and emit one frame per stack entry (chained, all sharing the
      // same address but with increasing inlineDepth).
      for (let b = 0; b < counts.length; b++) {
        const w = counts[b];
        if (w === 0) continue;
        const addr = b < f.blockAddrs.length ? f.blockAddrs[b] : -1;

        if (addr === -1) {
          // No address recovered — emit a single frame for the function
          // with no line info.
          blocksUnresolved++;
          const leafFrame = getFrame(funcFuncIdx, -1, null, category, 0, funcNativeSymIdx);
          samplesStack.push(getStack(parentStack, leafFrame));
          samplesWeight.push(w);
          samplesTime.push(samplesStack.length);
          continue;
        }

        const plain = lookup(addr);
        const inlines = lookupInlines(addr);

        if (!plain && inlines.length === 0) {
          // Address recovered but not covered by any line/inline record.
          blocksUnresolved++;
          const leafFrame = getFrame(funcFuncIdx, addr, null, category, 0, funcNativeSymIdx);
          samplesStack.push(getStack(parentStack, leafFrame));
          samplesWeight.push(w);
          samplesTime.push(samplesStack.length);
          continue;
        }

        blocksResolved++;

        // Build the (outer → inner) chain of (name, sourceIdx, line) tuples.
        // depth 0: outer FUNC, line = inlines[0].callLine (or plain.line if
        //          no inline at all).
        // depth d (1..D): name = origin name of inlines[d-1], line =
        //          inlines[d].callLine.
        // innermost: name = origin name of inlines[D], line = plain.line
        //          (or null if no plain record).
        //
        // `chain[i] = { name, sourceIdx, line }` from outer (i=0) inward.
        const chain = [];
        if (inlines.length === 0) {
          // No inlining: a single frame with the plain line.
          chain.push({
            name: displayName,
            sourceIdx: funcSourceIdx,
            line: plain ? plain.line : null,
          });
        } else {
          inlinedBlocks++;
          // Depth 0 outer frame.
          chain.push({
            name: displayName,
            sourceIdx: funcSourceIdx,
            line: inlines[0].callLine,
          });
          // Middle frames: depth 1..D-1.
          for (let d = 1; d < inlines.length; d++) {
            const prev = inlines[d - 1];
            const cur = inlines[d];
            const filePath = files.get(cur.callFile);
            chain.push({
              name: inlineOriginName(prev.originId),
              sourceIdx: filePath ? sourceForPath(filePath) : null,
              line: cur.callLine,
            });
          }
          // Innermost frame.
          const innermostInline = inlines[inlines.length - 1];
          const innerFile = plain ? files.get(plain.fileId) : null;
          chain.push({
            name: inlineOriginName(innermostInline.originId),
            sourceIdx: innerFile ? sourceForPath(innerFile) : null,
            line: plain ? plain.line : null,
          });
        }

        // Materialise the chain as frames + a stack chain. Every frame
        // shares the same nativeSymbol (the enclosing FUNC), which is what
        // the profiler needs to render the (inlined) badge on depth>0 frames.
        let stack = parentStack;
        for (let d = 0; d < chain.length; d++) {
          const entry = chain[d];
          const fnIdx = (d === 0)
            ? funcFuncIdx
            : getFunc(entry.name, entry.sourceIdx, entry.line);
          const frameIdx = getFrame(
            fnIdx, addr, entry.line, category, d, funcNativeSymIdx
          );
          stack = getStack(stack, frameIdx);
        }
        samplesStack.push(stack);
        samplesWeight.push(w);
        samplesTime.push(samplesStack.length);
      }
    }

    console.error(
      `  Funcs with source: ${funcsWithSource}; ` +
        `blocks resolved: ${blocksResolved} (of those, ${inlinedBlocks} had inline frames); ` +
        `unresolved: ${blocksUnresolved}.`
    );
    console.error(
      `  Stacks: ${stackTable.length}, frames: ${frameTable.length}, ` +
        `funcs: ${funcTable.length}, samples: ${samplesStack.length}, strings: ${stringArr.length}`
    );

    const profile = {
      meta: {
        interval: 1,
        startTime: 0,
        abi: '',
        misc: '',
        oscpu: '',
        platform: '',
        processType: 0,
        extensions: { id: [], name: [], baseURL: [], length: 0 },
        categories: [
          // Index 0 must be "Other" by Firefox Profiler convention.
          { name: 'Other', color: 'grey', subcategories: ['Other'] },
          { name: 'C++', color: 'blue', subcategories: ['Other'] },
          { name: 'Rust', color: 'orange', subcategories: ['Other'] },
          { name: 'C', color: 'green', subcategories: ['Other'] },
          { name: 'Header', color: 'lightblue', subcategories: ['Other'] },
        ],
        product: 'Firefox PGO profile (with source lines)',
        stackwalk: 0,
        toolkit: '',
        version: 34,
        preprocessedProfileVersion: 61,
        appBuildID: '',
        sourceURL: '',
        physicalCPUs: 0,
        logicalCPUs: 0,
        CPUName: '',
        symbolicated: true,
        markerSchema: [],
        importedFrom: 'llvm-profdata (IR PGO) + libxul + Breakpad sym',
      },
      // One lib entry per shared library. We only have functions from
      // libxul.so here. The breakpadId is derived from libxul's ELF
      // build-id (already computed when we located the matching .sym file).
      libs: [
        {
          arch: 'x86_64',
          name: 'libxul.so',
          path: '/Applications/Firefox.app/Contents/MacOS/libxul.so',
          debugName: 'libxul.so',
          debugPath: '/Applications/Firefox.app/Contents/MacOS/libxul.so',
          breakpadId: libxulBreakpadId,
          codeId: null,
        },
      ],
      pages: [],
      shared: {
        stackTable,
        frameTable,
        funcTable,
        resourceTable: { lib: [], name: [], host: [], type: [], length: 0 },
        nativeSymbols,
        sources,
        stringArray: stringArr,
      },
      threads: [
        {
          processType: 'default',
          processStartupTime: 0,
          processShutdownTime: null,
          registerTime: 0,
          unregisterTime: null,
          pausedRanges: [],
          name: 'PGO counters',
          isMainThread: true,
          pid: '1',
          tid: 1,
          samples: {
            weightType: 'samples',
            weight: samplesWeight,
            stack: samplesStack,
            time: samplesTime,
            length: samplesStack.length,
          },
          markers: {
            data: [], name: [], startTime: [], endTime: [],
            phase: [], category: [], length: 0,
          },
        },
      ],
    };

    console.error(`Writing ${outPath}...`);
    fs.writeFileSync(outPath, JSON.stringify(profile));
    console.error('Done.');
  }
}
