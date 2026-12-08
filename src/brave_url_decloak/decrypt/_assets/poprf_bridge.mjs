// JSON-on-stdin bridge to Brave's RFC 9497 POPRF (ristretto255-SHA512) WASM.
// All byte values crossing the boundary are base64 strings.
import fs from "node:fs";
import { initSync, blindBatch, finalizeBatch } from "./poprf_ristretto_wasm.js";

const wasmPath = new URL("./poprf_ristretto_wasm_bg.wasm", import.meta.url);
let initError = null;
try {
  initSync({ module: fs.readFileSync(wasmPath) });
} catch (exc) {
  initError = exc && exc.message ? exc.message : String(exc);
}

const bytes = (b64) => new Uint8Array(Buffer.from(b64, "base64"));

function reply(payload) {
  process.stdout.write(JSON.stringify(payload) + "\n");
}

function handleLine(line) {
  if (initError) {
    reply({ ok: false, error: `WASM init failed: ${initError}` });
    return;
  }
  try {
    const req = JSON.parse(line);
    let result;
    if (req.op === "blind") {
      const out = blindBatch(
        req.publicKeyB64,
        req.inputsB64.map(bytes),
        bytes(req.infoB64),
      );
      result = { states: out.states, blindedMessages: out.blindedMessages };
    } else if (req.op === "finalize") {
      const outputs = finalizeBatch(
        req.publicKeyB64,
        req.inputsB64.map(bytes),
        req.statesB64,
        req.blindedsB64,
        req.evaluatedsB64,
        req.proofB64,
        bytes(req.infoB64),
      );
      result = { outputs };
    } else {
      throw new Error(`unknown op: ${req.op}`);
    }
    reply({ ok: true, ...result });
  } catch (exc) {
    reply({ ok: false, error: exc && exc.message ? exc.message : String(exc) });
  }
}

let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  input += chunk;
  const lines = input.split("\n");
  input = lines.pop();
  for (const line of lines) {
    handleLine(line);
  }
});
process.stdin.on("end", () => {
  if (input.trim()) {
    handleLine(input.trim());
  }
});
