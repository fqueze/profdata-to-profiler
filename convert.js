#!/usr/bin/env node
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/* Convert an LLVM IR-instrumented .profdata to a Firefox Profiler JSON profile.
 *
 * Usage:
 *   node convert.js merged.profdata out.json
 *
 * The .profdata is a per-function PGO profile: each function has a list of
 * basic-block execution counts. There is no call-stack or time information.
 *
 * We synthesise a samples-style profile in which:
 *   - each basic block becomes one "sample", weighted by its count;
 *   - the stack is built from the symbol's source-path prefix, so the call
 *     tree and flame graph show hotness aggregated by directory / file.
 *
 *   stack = [/, builds, worker, ..., file.cpp, func name, "block N"]
 *
 * Translation-unit (`Unified_cpp_…`) and Rust codegen-unit prefixes are
 * decoded into pseudo-directories so the tree groups them sensibly.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { spawnSync, spawn } = require('child_process');

const HOME = process.env.HOME;
const PROFDATA_BIN = `${HOME}/.mozbuild/clang/bin/llvm-profdata`;
const CXXFILT_BIN = `${HOME}/.mozbuild/clang/bin/llvm-cxxfilt`;

const [, , inputPath, outputPath] = process.argv;
if (!inputPath || !outputPath) {
  console.error('usage: node convert.js <input.profdata> <output.json>');
  process.exit(1);
}

// ---------- demangling helpers ----------
// We collect every unique symbol up front, then run llvm-cxxfilt once on the
// whole batch. cxxfilt accepts one symbol per line and emits the demangled
// form on the same line. Rust names that look like Itanium-mangled C++ are
// also demangled correctly by llvm-cxxfilt.

function demangleBatch(names) {
  if (names.length === 0) return new Map();
  const input = names.join('\n') + '\n';
  const res = spawnSync(CXXFILT_BIN, ['-n'], {
    input,
    maxBuffer: 1 << 30,
    encoding: 'utf8',
  });
  if (res.status !== 0) {
    throw new Error(`llvm-cxxfilt failed: ${res.stderr}`);
  }
  const out = res.stdout.split('\n');
  const map = new Map();
  for (let i = 0; i < names.length; i++) {
    map.set(names[i], out[i] ?? names[i]);
  }
  return map;
}

// ---------- profile builders ----------
//
// We deduplicate strings, funcs, frames, and stacks as we go, following the
// same approach used by the existing importers in
// src/profile-logic/import/.

class StringTable {
  constructor() {
    this.arr = [];
    this.map = new Map();
  }
  indexFor(s) {
    let i = this.map.get(s);
    if (i === undefined) {
      i = this.arr.length;
      this.arr.push(s);
      this.map.set(s, i);
    }
    return i;
  }
}

// Parse a symbol entry into a "path" of segments used to build the stack.
// The leaf is always the function name; everything before it forms the
// containing directories / file. Returns { segments, leafName }.
function pathForSymbol(prefix, funcName) {
  // 1. Real source paths: "/builds/worker/checkouts/gecko/a/b/file.cpp"
  if (prefix && prefix.startsWith('/')) {
    const parts = prefix.split('/').filter(Boolean);
    return { segments: parts, leafName: funcName };
  }
  // 2. Unified TU: "Unified_cpp_dom_quota3.cpp"
  // The chunk after "Unified_cpp_" mirrors the directory path with `_` as
  // separator, e.g. dom_quota3.cpp -> dom/quota. The trailing digit is the
  // unified-build index.
  const uni = /^Unified_(cpp|c)_([^.]+)\.(cpp|c)$/.exec(prefix || '');
  if (uni) {
    const stem = uni[2].replace(/\d+$/, ''); // strip trailing index
    const dirs = stem.split('_').filter(Boolean);
    return {
      segments: ['[unified TU]', ...dirs, prefix],
      leafName: funcName,
    };
  }
  // 3. Rust codegen unit: "crate.HASH-cgu.N"
  const cgu = /^([A-Za-z0-9_]+)\.[0-9a-f]+-cgu\.\d+$/.exec(prefix || '');
  if (cgu) {
    return {
      segments: ['[rust crate]', cgu[1], prefix],
      leafName: funcName,
    };
  }
  // 4. Anything else with a prefix: keep as-is under [other].
  if (prefix) {
    return { segments: ['[other]', prefix], leafName: funcName };
  }
  // 5. No prefix at all.
  return { segments: ['[no source info]'], leafName: funcName };
}

// ---------- main ----------

async function main() {
  // Step 1: ask llvm-profdata for a text dump with counts, streamed.
  console.error('Running llvm-profdata show...');
  const child = spawn(PROFDATA_BIN, [
    'show',
    '--all-functions',
    '--counts',
    inputPath,
  ]);
  child.stderr.pipe(process.stderr);

  // Parse the text dump streamingly. The format is repeating 4-line blocks:
  //   "  <symbol>:"
  //   "    Hash: 0x..."
  //   "    Counters: <N>"
  //   "    Block counts: [c0, c1, ...]"
  // plus a leading header line ("Counters:") and trailing summary lines that
  // we ignore.

  const records = []; // { prefix, funcName, blocks }
  const uniqueSymbols = new Set();

  let buf = '';
  let currentSymbol = null;
  let blocksLine = null;

  function flush(line) {
    if (line.startsWith('  ') && !line.startsWith('    ') && line.endsWith(':')) {
      // New symbol line.
      currentSymbol = line.slice(2, -1);
    } else if (line.startsWith('    Block counts: ')) {
      blocksLine = line.slice('    Block counts: '.length);
      // blocksLine looks like "[0, 12, 7]"
      const inside = blocksLine.slice(1, -1);
      const blocks = inside.length === 0
        ? []
        : inside.split(', ').map(Number);
      // Split symbol into prefix;funcName if present.
      const semi = currentSymbol.indexOf(';');
      let prefix = null;
      let funcName = currentSymbol;
      if (semi !== -1) {
        prefix = currentSymbol.slice(0, semi);
        funcName = currentSymbol.slice(semi + 1);
      }
      records.push({ prefix, funcName, blocks });
      uniqueSymbols.add(funcName);
    }
  }

  await new Promise((resolve, reject) => {
    child.stdout.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      let nl;
      while ((nl = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        flush(line);
      }
    });
    child.stdout.on('end', () => {
      if (buf.length > 0) flush(buf);
      resolve();
    });
    child.on('error', reject);
    child.on('exit', (code) => {
      if (code !== 0) reject(new Error(`llvm-profdata exited ${code}`));
    });
  });

  console.error(`Parsed ${records.length} functions.`);

  // Step 2: demangle all unique func names in one shot.
  console.error(`Demangling ${uniqueSymbols.size} unique symbols...`);
  const symbolList = [...uniqueSymbols];
  const demangled = demangleBatch(symbolList);

  // Step 3: build profile tables.
  console.error('Building profile tables...');
  const stringTable = new StringTable();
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

  const funcByName = new Map();
  const frameByFunc = new Map();
  // Cache stacks keyed by `${prefix}|${frameIdx}` so we collapse identical
  // (parent, frame) pairs to one stack node.
  const stackByKey = new Map();

  function getFunc(displayName) {
    let i = funcByName.get(displayName);
    if (i !== undefined) return i;
    i = funcTable.length++;
    funcTable.name.push(stringTable.indexFor(displayName));
    funcTable.isJS.push(false);
    funcTable.relevantForJS.push(false);
    funcTable.resource.push(-1);
    funcTable.source.push(null);
    funcTable.lineNumber.push(null);
    funcTable.columnNumber.push(null);
    funcByName.set(displayName, i);
    return i;
  }

  function getFrame(funcIdx) {
    let i = frameByFunc.get(funcIdx);
    if (i !== undefined) return i;
    i = frameTable.length++;
    frameTable.address.push(-1);
    frameTable.inlineDepth.push(0);
    frameTable.category.push(0);
    frameTable.subcategory.push(0);
    frameTable.func.push(funcIdx);
    frameTable.nativeSymbol.push(null);
    frameTable.innerWindowID.push(null);
    frameTable.line.push(null);
    frameTable.column.push(null);
    frameByFunc.set(funcIdx, i);
    return i;
  }

  function getStack(prefixStackIdx, frameIdx) {
    const key = `${prefixStackIdx}|${frameIdx}`;
    let i = stackByKey.get(key);
    if (i !== undefined) return i;
    i = stackTable.length++;
    stackTable.frame.push(frameIdx);
    stackTable.prefix.push(prefixStackIdx);
    stackByKey.set(key, i);
    return i;
  }

  // Build the synthetic ancestor chain for a path of segment names. Each
  // segment is its own pseudo-function so the call tree shows nesting.
  function stackForSegments(segments) {
    let stackIdx = null;
    for (const seg of segments) {
      const funcIdx = getFunc(seg);
      const frameIdx = getFrame(funcIdx);
      stackIdx = getStack(stackIdx, frameIdx);
    }
    return stackIdx;
  }

  const samplesStack = [];
  const samplesWeight = [];
  const samplesTime = [];

  for (const rec of records) {
    const { prefix, funcName, blocks } = rec;
    // Skip functions that never executed at all (every block count is 0).
    let total = 0;
    for (const c of blocks) total += c;
    if (total === 0) continue;

    const { segments } = pathForSymbol(prefix, funcName);
    const parentStack = stackForSegments(segments);

    // Add the function-name frame on top of the path.
    const displayName = demangled.get(funcName) || funcName;
    const funcFrame = getFrame(getFunc(displayName));
    const funcStack = getStack(parentStack, funcFrame);

    // Emit one sample per non-zero basic block. Each block is its own frame
    // beneath the function so the flame graph splits hot blocks within a
    // function visually.
    for (let b = 0; b < blocks.length; b++) {
      const w = blocks[b];
      if (w === 0) continue;
      const blockLabel = blocks.length === 1
        ? '(entry)'
        : `block ${b}`;
      const blockFrame = getFrame(getFunc(blockLabel));
      const blockStack = getStack(funcStack, blockFrame);
      samplesStack.push(blockStack);
      samplesWeight.push(w);
      samplesTime.push(samplesStack.length); // synthetic monotonic time
    }
  }

  console.error(
    `Stacks: ${stackTable.length}, frames: ${frameTable.length}, ` +
      `funcs: ${funcTable.length}, samples: ${samplesStack.length}`
  );

  // Step 4: assemble the Profile object and write JSON.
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
        { name: 'Other', color: 'grey', subcategories: ['Other'] },
      ],
      product: 'Firefox PGO profile',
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
      importedFrom: 'llvm-profdata (IR PGO)',
      // Sample weights are basic-block execution counts.
      sampleUnits: {
        time: 'ms',
        eventDelay: 'ms',
        threadCPUDelta: 'µs',
      },
    },
    libs: [],
    pages: [],
    shared: {
      stackTable,
      frameTable,
      funcTable,
      resourceTable: { lib: [], name: [], host: [], type: [], length: 0 },
      nativeSymbols: {
        libIndex: [], address: [], name: [], functionSize: [], length: 0,
      },
      sources: {
        id: [], filename: [], startLine: [], startColumn: [],
        sourceMapURL: [], length: 0,
      },
      stringArray: stringTable.arr,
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

  console.error(`Writing ${outputPath}...`);
  fs.writeFileSync(outputPath, JSON.stringify(profile));
  console.error('Done.');
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
