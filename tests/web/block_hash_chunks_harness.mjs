// Drive shared.js's `proveMarkBlock` WITH its optional remember bridge, under Node (#808): what is
// handed to `glue.remember_block_hashes`, and when the event loop runs between two hand-overs.
//
// shared.js is loaded VERBATIM in a `vm` context, as `block_proof_harness.mjs` does (that one covers
// the loop without the bridge). Both bridges are the REAL glue, in ONE Python process — the
// test that started this one: what `remember_block_hashes` stored has to be there when
// `verify_mark_block` runs, which one subprocess per call (glue_subprocess_bridge.mjs) cannot give.
// Each call is a JSON line on stdout, answered by one on stdin; the read blocks, so a bridge call is
// synchronous here, as a Pyodide proxy call is in the page.
//
// WHAT COUNTS AS A YIELD. A `setImmediate` chain stands for the browser's own work (drawing, a
// click). It runs only when the event loop turns: an awaited resolved promise does not let it in, a
// timer does. Every run of it since the last bridge call is one "turn" in `events`.
//
// THE CLOCK IS THE CASE'S, not the machine's: the page reads the time to decide when to yield, and here
// only two things move it. Each remember call takes `ms_per_call`; each run of the browser's chain takes
// BROWSER_MS, more than the page's whole budget, so a page that counted the browser's time as its own
// would yield too often. `clock` says which one the page finds: `performance`, or `Date` alone.
//
// Contract:
//   node block_hash_chunks_harness.mjs case.json
//   case:   {"txid", "raw_hex", "anchor", "proof": {…},     — as block_proof_harness.mjs
//            "remember": bool,                              — pass the remember bridge or not
//            "ms_per_call": n, "clock": "performance" | "date",
//            "remember_throws"?: bool,                      — the bridge raises instead of answering
//            "supersede_after"?: n}                         — the reader moves on, in the first turn
//                                                             after the n-th remember call
//   stdout: {"call": {"fn", "args"}} per bridge call — reply with the result, as one JSON line — then
//           {"done": {"answer": {...} | null, "events": [...]}}
//   events: ["verify" | "turn" | ["remember", hex] | ["request", method, params], …]

import { readFileSync, readSync, writeSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { answerProof } from "./proof_server.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const SHARED_JS = resolve(HERE, "../../docs/inspect_static/inspect/shared.js");

const BROWSER_MS = 1000;

const events = [];

function writeLine(value) {
  const line = Buffer.from(JSON.stringify(value) + "\n");
  for (let sent = 0; sent < line.length;) sent += writeSync(1, line, sent);
}

function callGlue(fn, args) {
  writeLine({ call: { fn, args } });
  const chunks = [];
  const buf = Buffer.alloc(65536);
  for (;;) {
    const n = readSync(0, buf);
    if (n === 0) throw new Error("the glue process closed its end");
    chunks.push(Buffer.from(buf.subarray(0, n)));
    if (buf[n - 1] === 10) return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  }
}

class ProofWebSocket {
  constructor() {
    this.listeners = {};
    setTimeout(() => this.dispatch("open", {}), 0);
  }
  addEventListener(type, cb) {
    (this.listeners[type] ||= []).push(cb);
  }
  dispatch(type, ev) {
    for (const cb of this.listeners[type] || []) cb(ev);
  }
  send(text) {
    const req = JSON.parse(text);
    events.push(["request", req.method, req.params]);
    const answer = answerProof(ProofWebSocket.proof, req.method, req.params);
    if (!answer) throw new Error(`the stub answers only proof requests, not ${req.method}`);
    const frame = answer.error ? { id: req.id, error: answer.error } : { id: req.id, result: answer.result };
    setTimeout(() => this.dispatch("message", { data: JSON.stringify(frame) }), 0);
  }
  close() {}
}

async function main() {
  const spec = JSON.parse(readFileSync(process.argv[2], "utf8"));
  ProofWebSocket.proof = spec.proof;
  const sandbox = {
    console: { log() {}, warn() {}, error() {} },
    setTimeout,
    clearTimeout,
    WebSocket: ProofWebSocket,
  };
  sandbox.globalThis = sandbox;
  let clock = 5000;
  const wrongClock = () => {
    throw new Error(`harness: this case's clock is ${spec.clock}`);
  };
  if (spec.clock === "performance") sandbox.performance = { now: () => clock };
  vm.createContext(sandbox);
  vm.runInContext("Date", sandbox).now = spec.clock === "date" ? () => clock : wrongClock;
  vm.runInContext(readFileSync(SHARED_JS, "utf8"), sandbox, { filename: SHARED_JS });

  let remembered = 0;
  let movedOn = false;
  let running = true;
  const turn = () => {
    if (!running) return;
    clock += BROWSER_MS;
    if (events[events.length - 1] !== "turn") events.push("turn");
    if (spec.supersede_after && remembered >= spec.supersede_after) movedOn = true;
    setImmediate(turn);
  };
  setImmediate(turn);

  const verify = (...args) => {
    events.push("verify");
    return callGlue("verify_mark_block", args);
  };
  const remember = (...args) => {
    events.push(["remember", ...args]);
    remembered += 1;
    clock += spec.ms_per_call;
    if (spec.remember_throws) throw new Error("harness: the remember bridge raised");
    return callGlue("remember_block_hashes", args);
  };
  const args = [verify, spec.txid, spec.raw_hex, spec.anchor, () => movedOn];
  if (spec.remember) args.push(remember);
  const answer = await sandbox.proveMarkBlock(...args);
  running = false;
  writeLine({ done: { answer, events } });
}

main().catch((err) => {
  process.stderr.write(String((err && err.stack) || err) + "\n");
  process.exit(1);
});
