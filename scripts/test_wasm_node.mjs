import assert from "node:assert/strict";
import fs from "node:fs";

const wasmPath = process.argv[2] || "web/blood-yara.wasm";
const samplePath = process.argv[3] || "";
const bytes = fs.readFileSync(wasmPath);

const mod = await WebAssembly.compile(bytes);
const imports = WebAssembly.Module.imports(mod);
assert.equal(imports.length, 0, `expected 0 imports, got ${JSON.stringify(imports)}`);
console.log(`PASS [1/4]: 0 host imports (${bytes.length} bytes)`);

async function runCall(inputBytes, filename, fmt) {
  const inst = await WebAssembly.instantiate(mod, {});
  const w = inst.exports;
  if (typeof w.__wasm_call_ctors === "function") w.__wasm_call_ctors();
  const enc = new TextEncoder(), dec = new TextDecoder();
  const fn = enc.encode(filename), fm = enc.encode(fmt);
  const inLen = Math.max(1, inputBytes.length), fnLen = Math.max(1, fn.length), fmLen = Math.max(1, fm.length);
  const inP = w.blood_alloc(inLen, 16) >>> 0, fnP = w.blood_alloc(fnLen, 16) >>> 0, fmP = w.blood_alloc(fmLen, 16) >>> 0;
  let outCap = Math.max(131072, inputBytes.length * 4), outP = w.blood_alloc(outCap, 16) >>> 0, trapped = false;
  try {
    new Uint8Array(w.memory.buffer, inP, inputBytes.length).set(inputBytes);
    new Uint8Array(w.memory.buffer, fnP, fn.length).set(fn);
    new Uint8Array(w.memory.buffer, fmP, fm.length).set(fm);
    let n = w.byara_scan(inP, inputBytes.length, fnP, fn.length, fmP, fm.length, outP, outCap);
    if (n < 0) {
      w.blood_free(outP, outCap);
      outCap = (-n) + 64;
      outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.byara_scan(inP, inputBytes.length, fnP, fn.length, fmP, fm.length, outP, outCap);
    }
    assert.ok(n >= 0, `byara_scan returned ${n}`);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (e) { trapped = true; throw e; }
  finally {
    if (!trapped) { w.blood_free(inP, inLen); w.blood_free(fnP, fnLen); w.blood_free(fmP, fmLen); w.blood_free(outP, outCap); }
  }
}

async function runDiffCall(baseStr, headStr, fmt) {
  const inst = await WebAssembly.instantiate(mod, {});
  const w = inst.exports;
  if (typeof w.__wasm_call_ctors === "function") w.__wasm_call_ctors();
  const enc = new TextEncoder(), dec = new TextDecoder();
  const bb = enc.encode(baseStr), hb = enc.encode(headStr), fm = enc.encode(fmt);
  const bl = Math.max(1, bb.length), hl = Math.max(1, hb.length), fl = Math.max(1, fm.length);
  const bP = w.blood_alloc(bl, 16) >>> 0, hP = w.blood_alloc(hl, 16) >>> 0, fP = w.blood_alloc(fl, 16) >>> 0;
  let outCap = Math.max(131072, (bb.length + hb.length) * 4), outP = w.blood_alloc(outCap, 16) >>> 0, trapped = false;
  try {
    new Uint8Array(w.memory.buffer, bP, bb.length).set(bb);
    new Uint8Array(w.memory.buffer, hP, hb.length).set(hb);
    new Uint8Array(w.memory.buffer, fP, fm.length).set(fm);
    let n = w.byara_diff(bP, bb.length, hP, hb.length, fP, fm.length, outP, outCap);
    if (n < 0) {
      w.blood_free(outP, outCap);
      outCap = (-n) + 64;
      outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.byara_diff(bP, bb.length, hP, hb.length, fP, fm.length, outP, outCap);
    }
    assert.ok(n >= 0, `byara_diff returned ${n}`);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (e) { trapped = true; throw e; }
  finally {
    if (!trapped) { w.blood_free(bP, bl); w.blood_free(hP, hl); w.blood_free(fP, fl); w.blood_free(outP, outCap); }
  }
}

const rulesOut = JSON.parse(await runCall(new Uint8Array(0), "rules", "rules"));
assert.equal(rulesOut.rules.length, 56);
const tagsOut = JSON.parse(await runCall(new Uint8Array(0), "tags", "tags"));
assert.ok(tagsOut.tags.length >= 5);
console.log(`PASS [2/6]: rules JSON (56 BYARA rules, ${tagsOut.tags.length} tags)`);

const benign = new TextEncoder().encode("hello clean world");
const benignOut = JSON.parse(await runCall(benign, "clean.txt", "json"));
assert.equal(benignOut.schema, "blood-yara-report/v1");
assert.equal(benignOut.matches.length, 0);
console.log("PASS [3/6]: clean input yields 0 false positives");

if (samplePath && fs.existsSync(samplePath)) {
  const sample = new Uint8Array(fs.readFileSync(samplePath));
  const rep = JSON.parse(await runCall(sample, samplePath, "json"));
  assert.ok(rep.matches.length >= 1, "expected at least 1 match on sample");
  const sarif = JSON.parse(await runCall(sample, samplePath, "sarif"));
  assert.equal(sarif.version, "2.1.0");
  const junit = await runCall(sample, samplePath, "junit");
  assert.ok(junit.includes("<testsuites name=\"blood-yara\">") && junit.includes("</testsuites>"));
  const html = await runCall(sample, samplePath, "html");
  assert.ok(html.includes("default-src 'none'; style-src 'unsafe-inline';") && html.includes("<svg") && !html.includes("<script"));
  console.log(`PASS [4/6]: sample scanned in 0-import wasm32 (matches=${rep.matches.length}, format=${rep.meta.format}, sarif_res=${sarif.runs[0].results.length}, html=${html.length}B)`);
} else {
  const syn = new TextEncoder().encode("powershell -enc SQBFAFgA vssadmin delete shadows /all");
  const rep = JSON.parse(await runCall(syn, "drop.ps1", "json"));
  assert.ok(rep.matches.length >= 1, "expected synthetic match");
  const junit = await runCall(syn, "drop.ps1", "junit");
  assert.ok(junit.includes("<testsuites name=\"blood-yara\">"));
  const html = await runCall(syn, "drop.ps1", "html");
  assert.ok(html.includes("default-src 'none'; style-src 'unsafe-inline';") && html.includes("<svg") && !html.includes("<script"));
  console.log(`PASS [4/6]: synthetic payload + html dossier in 0-import wasm32 (matches=${rep.matches.length}, html=${html.length}B)`);
}

const bDiff = JSON.stringify({ schema: "blood-yara-report/v1", source: "v1<1>.bin", meta: { rwx_sections: 0, high_entropy_sections: 0 }, matches: [] });
const hDiff = JSON.stringify({ schema: "blood-yara-report/v1", source: "v2<2>.bin", meta: { rwx_sections: 1, high_entropy_sections: 1 }, matches: [{ rule_id: "BYARA-056", rule_name: "Ldr<script>", severity: "critical" }] });
const dJson = JSON.parse(await runDiffCall(bDiff, hDiff, "json"));
assert.equal(dJson.schema, "blood-yara-diff/v1");
assert.equal(dJson.verdict, "regressed");
assert.equal(dJson.introduced_count, 3);
assert.deepEqual(dJson.rwx_delta, [0, 1]);
assert.deepEqual(dJson.high_entropy_delta, [0, 1]);
const dSvg = await runDiffCall(bDiff, hDiff, "svg");
assert.ok(dSvg.includes("<svg") && dSvg.includes('data-verdict="regressed"') && !dSvg.includes("<script") && dSvg.includes("&lt;script&gt;"));
const dSarif = JSON.parse(await runDiffCall(bDiff, hDiff, "sarif"));
assert.equal(dSarif.version, "2.1.0");
assert.equal(dSarif.runs[0].results.length, 3);
assert.match(dSarif.runs[0].results[0].partialFingerprints.primaryLocationLineHash, /^[0-9a-f]{64}$/);
const dJunit = await runDiffCall(bDiff, hDiff, "junit");
assert.ok(dJunit.includes('<testsuites name="blood-yara-diff" tests="3" failures="3"') && !dJunit.includes("<script>"));
const dIntoto = JSON.parse(await runDiffCall(bDiff, hDiff, "intoto"));
assert.equal(dIntoto._type, "https://in-toto.io/Statement/v1");
assert.equal(dIntoto.predicateType, "https://h4-labs.github.io/blood-yara/predicates/yara-diff/v1");
assert.match(dIntoto.subject[0].digest.sha256, /^[0-9a-f]{64}$/);
const rIntoto = JSON.parse(await runCall(benign, "clean.txt", "intoto"));
assert.equal(rIntoto._type, "https://in-toto.io/Statement/v1");
assert.equal(rIntoto.predicateType, "https://h4-labs.github.io/blood-yara/predicates/yara-report/v1");
assert.match(rIntoto.subject[0].digest.sha256, /^[0-9a-f]{64}$/);
console.log(`PASS [5/6]: byara_diff JSON + SVG + SARIF 2.1.0 + JUnit XML + in-toto v1 (verdict=${dJson.verdict}, intro=${dJson.introduced_count}, svg=${dSvg.length}B)`);
const dErr = JSON.parse(await runDiffCall("{bad", hDiff, "json"));
assert.ok(typeof dErr.error === "string" && dErr.error.length > 0);
console.log(`PASS [6/6]: byara_diff rejects malformed JSON safely (${dErr.error})`);
console.log("ALL WASM32 NODE RUNTIME TESTS PASSED");
