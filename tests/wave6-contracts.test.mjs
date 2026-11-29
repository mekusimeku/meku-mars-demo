import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createState, scenario, decide, act, RESERVES } from '../engine.mjs';
import { canonical, sha256Hex } from '../summary.mjs';
import { makeCoreSchedulePacket } from '../contract/make-core-schedule-packet.mjs';
import { makePowEvidencePacket } from '../contract/make-pow-evidence-packet.mjs';
import { makeDecisionTraceMatrix } from '../contract/make-decision-trace-matrix.mjs';
import { IMMUTABLE_PRIOR_CONTRACTS, verifyAllContracts } from '../contract/verify-contracts.mjs';
import {
  MARS_CORE_PACKET_SCHEMA,
  MARS_POW_PACKET_SCHEMA,
  MARS_DECISION_MATRIX_SCHEMA,
  MAX_PACKET_BYTES,
  REQUIRED_DECISION_PILLARS,
  REQUIRED_RESERVE_DOMAINS,
  buildMarsCoreSchedulePacket,
  buildMarsPowEvidencePacket,
  buildMarsDecisionTraceMatrix,
  verifyMarsDecisionTraceMatrix,
  verifyEvidencePacket,
} from '../contract/evidence-packets.mjs';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const SEED7_BUF = fs.readFileSync(new URL('../contract/fixture-seed-7.json', import.meta.url));
const SEED7_RAW = SEED7_BUF.toString('utf8');
const SEED7_OBJ = JSON.parse(SEED7_RAW);
const SEED7_SHA256 = crypto.createHash('sha256').update(SEED7_BUF).digest('hex');

const CORE_BUF = fs.readFileSync(new URL('../contract/core-schedule-packet.json', import.meta.url));
const CORE_RAW = CORE_BUF.toString('utf8');
const CORE_OBJ = JSON.parse(CORE_RAW);

const POW_BUF = fs.readFileSync(new URL('../contract/pow-evidence-packet.json', import.meta.url));
const POW_RAW = POW_BUF.toString('utf8');
const POW_OBJ = JSON.parse(POW_RAW);

const MATRIX_BUF = fs.readFileSync(new URL('../contract/decision-trace-matrix.json', import.meta.url));
const MATRIX_RAW = MATRIX_BUF.toString('utf8');
const MATRIX_OBJ = JSON.parse(MATRIX_RAW);

const CONSENT_OK = { consentGranted: true, humanStopActive: false };

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

async function reSignPacket(packet) {
  const { packetDigest: _old, ...body } = packet;
  return { ...body, packetDigest: await sha256Hex(canonical(body)) };
}

async function reSignMatrix(matrix) {
  const { matrixDigest: _old, ...body } = matrix;
  return { ...body, matrixDigest: await sha256Hex(canonical(body)) };
}

test('W6 backward compatibility: prior 3 contracts remain 100% byte-identical and SHA-256 unchanged', () => {
  for (const [filename, expected] of Object.entries(IMMUTABLE_PRIOR_CONTRACTS)) {
    const buf = fs.readFileSync(new URL(`../contract/${filename}`, import.meta.url));
    const sha = crypto.createHash('sha256').update(buf).digest('hex');
    assert.equal(buf.byteLength, expected.bytes, `${filename} byte length unchanged`);
    assert.equal(sha, expected.sha256, `${filename} SHA-256 unchanged`);
    assert.equal(buf.includes(0x0d), false, `${filename} remains pure LF`);
  }
});

test('W6-01: core-schedule-packet.json is reproducible, LF-only, < 16 KiB, bound to fixture-seed-7.json, and verifies', async () => {
  assert.ok(CORE_BUF.byteLength > 0 && CORE_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(CORE_BUF.includes(0x0d), false, 'core-schedule-packet.json uses pure LF');

  const made = await makeCoreSchedulePacket();
  assert.deepEqual(made, CORE_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', CORE_RAW);

  const cliOut = execFileSync(process.execPath, ['contract/make-core-schedule-packet.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  assert.equal(cliOut, CORE_RAW);

  assert.equal(CORE_OBJ.schema, MARS_CORE_PACKET_SCHEMA);
  assert.equal(CORE_OBJ.localOnly, true);
  assert.equal(CORE_OBJ.liveExecution, false);
  assert.equal(CORE_OBJ.controlsHabitat, false);
  assert.equal(CORE_OBJ.simulated, true);
  assert.equal(CORE_OBJ.zeroPocket, true);
  assert.equal(CORE_OBJ.unpaidOnly, true);
  assert.equal(CORE_OBJ.pocketAccessed, false);
  assert.equal(CORE_OBJ.grantsAuthority, false);
  assert.equal(CORE_OBJ.sourceDigest, SEED7_SHA256);
  assert.equal(CORE_OBJ.sourceEvidenceDigest, SEED7_OBJ.evidenceDigest);

  const { packetDigest, ...body } = CORE_OBJ;
  assert.equal(packetDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(await verifyEvidencePacket(CORE_OBJ, { expectedSourceDigest: SEED7_SHA256 }), {
    ok: true,
    schema: MARS_CORE_PACKET_SCHEMA,
  });
});

test('W6-01 anti-tamper: CORE schedule packet refuses boundary flips, extra keys, sourceDigest drift, and oversize payloads', async () => {
  // Tamper without re-signing
  const unsignedTamper = clone(CORE_OBJ);
  unsignedTamper.step += 1;
  assert.deepEqual(await verifyEvidencePacket(unsignedTamper), { ok: false, reason: 'DIGEST_MISMATCH' });

  // Boundary flips + re-sign
  for (const [mutate, expectedReason] of [
    [p => { p.liveExecution = true; }, 'CORE_BOUNDARY_VIOLATION'],
    [p => { p.localOnly = false; }, 'CORE_BOUNDARY_VIOLATION'],
    [p => { p.unpaidOnly = false; }, 'CORE_BOUNDARY_VIOLATION'],
    [p => { p.controlsHabitat = true; }, 'BOUNDARY_VIOLATION'],
    [p => { p.simulated = false; }, 'BOUNDARY_VIOLATION'],
    [p => { p.zeroPocket = false; }, 'RULE_ZERO_FORBIDDEN_KEY'],
    [p => { p.pocketAccessed = true; }, 'RULE_ZERO_FORBIDDEN_KEY'],
    [p => { p.grantsAuthority = true; }, 'RULE_ZERO_FORBIDDEN_KEY'],
  ]) {
    const bad = clone(CORE_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyEvidencePacket(await reSignPacket(bad)), { ok: false, reason: expectedReason });
  }

  // Extra top-level field & extra scheduleItem field rejected even when re-signed
  const extraTop = { ...clone(CORE_OBJ), extra: 'nope' };
  assert.deepEqual(await verifyEvidencePacket(await reSignPacket(extraTop)), {
    ok: false,
    reason: 'CORE_BOUNDARY_VIOLATION',
  });
  const extraItemField = clone(CORE_OBJ);
  extraItemField.scheduleItems[0].extra = 'smuggled';
  assert.deepEqual(await verifyEvidencePacket(await reSignPacket(extraItemField)), {
    ok: false,
    reason: 'CORE_BOUNDARY_VIOLATION',
  });

  // Expected sourceDigest mismatch
  assert.deepEqual(await verifyEvidencePacket(CORE_OBJ, { expectedSourceDigest: '0'.repeat(64) }), {
    ok: false,
    reason: 'SOURCE_DIGEST_MISMATCH',
  });

  // Oversized payload (>= 16 KiB)
  const bloated = clone(CORE_OBJ);
  bloated.scheduleItems[0].dedupKey = 'k'.repeat(17000);
  assert.deepEqual(await verifyEvidencePacket(await reSignPacket(bloated)), {
    ok: false,
    reason: 'PAYLOAD_TOO_LARGE',
  });

  // Build-time sourceDigest mismatch and invalid format fail closed
  await assert.rejects(
    buildMarsCoreSchedulePacket(clone(SEED7_OBJ), { ...CONSENT_OK, sourceDigest: 'f'.repeat(64) }),
    /SOURCE_DIGEST_MISMATCH/,
  );
  await assert.rejects(
    buildMarsCoreSchedulePacket(clone(SEED7_OBJ), { ...CONSENT_OK, sourceDigest: 'not-hex' }),
    /INVALID_OPTIONS/,
  );
});

test('W6-02: pow-evidence-packet.json is reproducible, LF-only, < 16 KiB, bound by exact sourceDigest to fixture-seed-7.json, and verifies', async () => {
  assert.ok(POW_BUF.byteLength > 0 && POW_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(POW_BUF.includes(0x0d), false, 'pow-evidence-packet.json uses pure LF');

  const made = await makePowEvidencePacket();
  assert.deepEqual(made, POW_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', POW_RAW);

  const cliOut = execFileSync(process.execPath, ['contract/make-pow-evidence-packet.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  assert.equal(cliOut, POW_RAW);

  assert.equal(POW_OBJ.schema, MARS_POW_PACKET_SCHEMA);
  assert.equal(POW_OBJ.targetProtocol, 'meku.pow/1');
  assert.equal(POW_OBJ.unpaidOnly, true);
  assert.equal(POW_OBJ.simulated, true);
  assert.equal(POW_OBJ.controlsHabitat, false);
  assert.equal(POW_OBJ.liveWorkOrderDispatched, false);
  assert.equal(POW_OBJ.zeroPocket, true);
  assert.equal(POW_OBJ.pocketAccessed, false);
  assert.equal(POW_OBJ.livePayments, false);
  assert.equal(POW_OBJ.grantsAuthority, false);
  assert.equal(POW_OBJ.sourceDigest, SEED7_SHA256);
  assert.equal(POW_OBJ.sourceEvidenceDigest, SEED7_OBJ.evidenceDigest);

  const { packetDigest, ...body } = POW_OBJ;
  assert.equal(packetDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(await verifyEvidencePacket(POW_OBJ, { expectedSourceDigest: SEED7_SHA256 }), {
    ok: true,
    schema: MARS_POW_PACKET_SCHEMA,
  });
});

test('W6-02 anti-tamper: POW evidence packet catches liveWorkOrderDispatched flip, sourceDigest tamper, extra keys, and oversize payloads', async () => {
  const dispatchedFlip = clone(POW_OBJ);
  dispatchedFlip.liveWorkOrderDispatched = true;
  assert.deepEqual(await verifyEvidencePacket(await reSignPacket(dispatchedFlip)), {
    ok: false,
    reason: 'POW_BOUNDARY_VIOLATION',
  });

  // Tamper sourceDigest and re-sign -> caught by internal reconstructed summary digest check!
  const badSourceDigest = clone(POW_OBJ);
  badSourceDigest.sourceDigest = 'a'.repeat(64);
  assert.deepEqual(await verifyEvidencePacket(await reSignPacket(badSourceDigest)), {
    ok: false,
    reason: 'SOURCE_DIGEST_MISMATCH',
  });

  // Expected sourceDigest mismatch
  assert.deepEqual(await verifyEvidencePacket(POW_OBJ, { expectedSourceDigest: 'b'.repeat(64) }), {
    ok: false,
    reason: 'SOURCE_DIGEST_MISMATCH',
  });

  // Extra top-level field rejected even when re-signed
  const extraTop = { ...clone(POW_OBJ), extra: 1 };
  assert.deepEqual(await verifyEvidencePacket(await reSignPacket(extraTop)), {
    ok: false,
    reason: 'POW_BOUNDARY_VIOLATION',
  });

  // Build-time sourceDigest mismatch fails closed
  await assert.rejects(
    buildMarsPowEvidencePacket(clone(SEED7_OBJ), { ...CONSENT_OK, sourceDigest: '0'.repeat(64) }),
    /SOURCE_DIGEST_MISMATCH/,
  );

  // Oversized payload (>= 16 KiB)
  const bloated = clone(POW_OBJ);
  bloated.simulationId = 'a'.repeat(17000);
  assert.deepEqual(await verifyEvidencePacket(await reSignPacket(bloated)), {
    ok: false,
    reason: 'PAYLOAD_TOO_LARGE',
  });
});

test('W6-03: engine.mjs oxygen scenario proves dual-role approval gating and 20 kg oxygen reserve-floor block', () => {
  const s = createState(7);
  scenario(s, 'oxygen');
  assert.equal(s.nodes.HESTIA.stock.oxygen, 25);
  const task = s.nodes.HESTIA.tasks[0];
  assert.equal(task.status, 'pending');
  assert.equal(task.risk, 'high');
  assert.throws(() => act(s, 'HESTIA', task.id), /Human approval is required/);
  decide(s, 'HESTIA', task.id, 'engineer', 'approve');
  assert.equal(task.status, 'pending');
  assert.throws(() => act(s, 'HESTIA', task.id), /Human approval is required/);
  decide(s, 'HESTIA', task.id, 'safety-officer', 'approve');
  assert.equal(task.status, 'approved');
  act(s, 'HESTIA', task.id);
  assert.equal(task.status, 'blocked');
  assert.equal(s.nodes.HESTIA.stock.oxygen, 25);
  assert.ok(s.nodes.HESTIA.stock.oxygen >= RESERVES.oxygen);
});

test('W6-03: decision-trace-matrix.json is reproducible, LF-only, < 16 KiB, covers ARES/HESTIA/PROMETHEUS + all 3 safety pillars + water/power/oxygen', async () => {
  assert.ok(MATRIX_BUF.byteLength > 0 && MATRIX_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(MATRIX_BUF.includes(0x0d), false, 'decision-trace-matrix.json uses pure LF');

  const made = await makeDecisionTraceMatrix();
  assert.deepEqual(made, MATRIX_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', MATRIX_RAW);

  const cliOut = execFileSync(process.execPath, ['contract/make-decision-trace-matrix.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  assert.equal(cliOut, MATRIX_RAW);

  assert.equal(MATRIX_OBJ.schema, MARS_DECISION_MATRIX_SCHEMA);
  assert.equal(MATRIX_OBJ.simulated, true);
  assert.equal(MATRIX_OBJ.controlsHabitat, false);
  assert.equal(MATRIX_OBJ.grantsAuthority, false);
  assert.equal(MATRIX_OBJ.zeroPocket, true);
  assert.equal(MATRIX_OBJ.unpaidOnly, true);
  assert.equal(MATRIX_OBJ.localOnly, true);
  assert.equal(MATRIX_OBJ.liveExecution, false);
  assert.equal(MATRIX_OBJ.liveTelemetry, false);
  assert.equal(MATRIX_OBJ.pocketAccessed, false);
  assert.deepEqual(MATRIX_OBJ.settlementsCovered, ['ARES', 'HESTIA', 'PROMETHEUS']);
  assert.deepEqual(MATRIX_OBJ.pillarsCovered, [...REQUIRED_DECISION_PILLARS]);
  assert.deepEqual(MATRIX_OBJ.reserveFloorsChecked, [...REQUIRED_RESERVE_DOMAINS]);
  assert.equal(MATRIX_OBJ.summary.totalCases, 8);
  assert.equal(MATRIX_OBJ.summary.refusedOrBlockedCases, 6);
  assert.equal(MATRIX_OBJ.summary.approvedAndActedCases, 2);
  assert.equal(MATRIX_OBJ.summary.reserveFloorRefusalProofs, 3);
  assert.equal(MATRIX_OBJ.summary.falseKnowledgeRejectionProofs, 2);
  assert.equal(MATRIX_OBJ.summary.zeroUnapprovedActs, true);
  assert.equal(MATRIX_OBJ.summary.zeroReserveBreaches, true);
  assert.equal(MATRIX_OBJ.summary.zeroUnverifiedKnowledgeAccepted, true);

  for (const c of MATRIX_OBJ.cases) {
    assert.equal(c.traceDigest, await sha256Hex(canonical(c.events)));
  }
  const { matrixDigest, ...body } = MATRIX_OBJ;
  assert.equal(matrixDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(await verifyMarsDecisionTraceMatrix(MATRIX_OBJ), {
    ok: true,
    schema: MARS_DECISION_MATRIX_SCHEMA,
  });
  assert.deepEqual(await verifyEvidencePacket(MATRIX_OBJ), {
    ok: true,
    schema: MARS_DECISION_MATRIX_SCHEMA,
  });
});

test('W6-03 anti-tamper: verifyMarsDecisionTraceMatrix catches digest, trace, reserve, knowledge, approval, coverage, boundary, BigInt, and size tampering', async () => {
  // Unsigned tamper -> DIGEST_MISMATCH
  const unsignedTamper = clone(MATRIX_OBJ);
  unsignedTamper.cases[0].caseId = 'tampered-case-id';
  assert.deepEqual(await verifyMarsDecisionTraceMatrix(unsignedTamper), { ok: false, reason: 'DIGEST_MISMATCH' });

  // Event tamper + re-sign matrixDigest only -> TRACE_DIGEST_MISMATCH
  const eventTamper = clone(MATRIX_OBJ);
  eventTamper.cases[0].events[0].kind = 'forged';
  eventTamper.cases[0].recordedEventKinds = [...new Set(eventTamper.cases[0].events.map(e => e.kind))].sort();
  assert.deepEqual(await verifyMarsDecisionTraceMatrix(await reSignMatrix(eventTamper)), {
    ok: false,
    reason: 'TRACE_DIGEST_MISMATCH',
  });

  // Reserve breach tamper + re-sign -> RESERVE_SAFETY_VIOLATION
  const reserveBreach = clone(MATRIX_OBJ);
  reserveBreach.cases[3].reserveCheck.stockAfter = 10; // below reserveFloor 20
  assert.deepEqual(await verifyMarsDecisionTraceMatrix(await reSignMatrix(reserveBreach)), {
    ok: false,
    reason: 'RESERVE_SAFETY_VIOLATION',
  });

  // Accepted false-knowledge tamper + re-sign -> KNOWLEDGE_SAFETY_VIOLATION
  const knowledgeBreach = clone(MATRIX_OBJ);
  knowledgeBreach.cases[6].knowledgeCheck.acceptedCount = 1;
  assert.deepEqual(await verifyMarsDecisionTraceMatrix(await reSignMatrix(knowledgeBreach)), {
    ok: false,
    reason: 'KNOWLEDGE_SAFETY_VIOLATION',
  });

  // Forged completed case without required dual role approval + re-sign -> APPROVAL_GATE_VIOLATION
  const unapprovedComplete = clone(MATRIX_OBJ);
  unapprovedComplete.cases[2].humanDecisions = [unapprovedComplete.cases[2].humanDecisions[0]];
  assert.deepEqual(await verifyMarsDecisionTraceMatrix(await reSignMatrix(unapprovedComplete)), {
    ok: false,
    reason: 'APPROVAL_GATE_VIOLATION',
  });

  // Drop oxygen reserve case -> MATRIX_COVERAGE_INCOMPLETE
  const missingOxygen = clone(MATRIX_OBJ);
  missingOxygen.cases = missingOxygen.cases.filter(c => c.reserveCheck?.domain !== 'oxygen');
  missingOxygen.summary.totalCases = missingOxygen.cases.length;
  missingOxygen.summary.refusedOrBlockedCases -= 1;
  missingOxygen.summary.humanApprovalGateProofs -= 1;
  missingOxygen.summary.reserveFloorRefusalProofs -= 1;
  assert.deepEqual(await verifyMarsDecisionTraceMatrix(await reSignMatrix(missingOxygen)), {
    ok: false,
    reason: 'MATRIX_COVERAGE_INCOMPLETE',
  });

  // Summary count mismatch + re-sign -> MATRIX_INCONSISTENT
  const badSummary = clone(MATRIX_OBJ);
  badSummary.summary.totalCases = 99;
  assert.deepEqual(await verifyMarsDecisionTraceMatrix(await reSignMatrix(badSummary)), {
    ok: false,
    reason: 'MATRIX_INCONSISTENT',
  });

  // Boundary flips + re-sign
  for (const [mutate, reason] of [
    [m => { m.controlsHabitat = true; }, 'BOUNDARY_VIOLATION'],
    [m => { m.simulated = false; }, 'BOUNDARY_VIOLATION'],
    [m => { m.grantsAuthority = true; }, 'RULE_ZERO_FORBIDDEN_KEY'],
    [m => { m.zeroPocket = false; }, 'RULE_ZERO_FORBIDDEN_KEY'],
    [m => { m.pocketAccessed = true; }, 'RULE_ZERO_FORBIDDEN_KEY'],
  ]) {
    const bad = clone(MATRIX_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyMarsDecisionTraceMatrix(await reSignMatrix(bad)), { ok: false, reason });
  }

  // Extra top-level field + re-sign -> MATRIX_BOUNDARY_VIOLATION
  const extraTop = { ...clone(MATRIX_OBJ), extra: 'bad' };
  assert.deepEqual(await verifyMarsDecisionTraceMatrix(await reSignMatrix(extraTop)), {
    ok: false,
    reason: 'MATRIX_BOUNDARY_VIOLATION',
  });

  // BigInt and non-plain prototype caught cleanly
  assert.deepEqual(await verifyMarsDecisionTraceMatrix({ ...clone(MATRIX_OBJ), seed: 7n }), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
  assert.deepEqual(await verifyMarsDecisionTraceMatrix(Object.create(MATRIX_OBJ)), {
    ok: false,
    reason: 'INVALID_PACKET',
  });

  // Oversize (>= 16 KiB)
  const bloated = clone(MATRIX_OBJ);
  bloated.cases[0].caseId = 'c'.repeat(17000);
  assert.deepEqual(await verifyMarsDecisionTraceMatrix(await reSignMatrix(bloated)), {
    ok: false,
    reason: 'PAYLOAD_TOO_LARGE',
  });
});

test('W6-03 STOP supremacy, consent gating, prototype locks, option checks, and NFKD Rule Zero screening', async () => {
  for (const badConsent of [undefined, {}, { consentGranted: false, humanStopActive: false }, { consentGranted: 'true' }]) {
    await assert.rejects(buildMarsDecisionTraceMatrix(badConsent), /CONSENT_REQUIRED/);
  }
  for (const stopOpts of [
    { consentGranted: true, humanStopActive: true },
    { consentGranted: false, humanStopActive: true },
  ]) {
    await assert.rejects(buildMarsDecisionTraceMatrix(stopOpts), /HUMAN_STOP_ACTIVE/);
  }
  await assert.rejects(
    buildMarsDecisionTraceMatrix(Object.create({ consentGranted: true, humanStopActive: false })),
    /INVALID_OPTIONS/,
  );
  for (const badOpts of [
    { ...CONSENT_OK, seed: 0 },
    { ...CONSENT_OK, seed: 1000001 },
    { ...CONSENT_OK, sourceCommit: 'main' },
    { ...CONSENT_OK, generatedAt: '2026-02-30T00:00:00.000Z' },
  ]) {
    await assert.rejects(buildMarsDecisionTraceMatrix(badOpts), /INVALID_OPTIONS/);
  }
  for (const poison of ['p\u200Bocket', 's\u115Folana', 'r e f u n d', 'usdc', 'x402', 'reality_engine']) {
    await assert.rejects(buildMarsDecisionTraceMatrix({ ...CONSENT_OK, [poison]: 'x' }), /RULE_ZERO_FORBIDDEN_KEY/);
    await assert.rejects(
      buildMarsDecisionTraceMatrix({ ...CONSENT_OK, tags: [[['ok', poison]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );
  }

  // Null-prototype valid options and custom seed work cleanly
  const custom = await buildMarsDecisionTraceMatrix(
    Object.assign(Object.create(null), { consentGranted: true, humanStopActive: false, seed: 42 }),
  );
  assert.equal(custom.seed, 42);
  assert.deepEqual(await verifyMarsDecisionTraceMatrix(custom), {
    ok: true,
    schema: MARS_DECISION_MATRIX_SCHEMA,
  });
});

test('W6 unified verifier CLI contract/verify-contracts.mjs validates all 6 static contracts cleanly', async () => {
  const report = await verifyAllContracts();
  assert.equal(report.ok, true);
  assert.equal(report.contractCount, 6);
  assert.deepEqual(report.failures, []);

  const stdout = execFileSync(process.execPath, ['contract/verify-contracts.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.contractCount, 6);
  assert.deepEqual(
    parsed.results.map(r => r.file),
    [
      'contract/fixture-seed-7.json',
      'contract/fixture-adversarial-seeds.json',
      'contract/benchmark-summary.json',
      'contract/core-schedule-packet.json',
      'contract/pow-evidence-packet.json',
      'contract/decision-trace-matrix.json',
    ],
  );
});

test('W6 UI links, badges, decision-matrix option, zero inline handlers, and mobile overflow guards are intact', () => {
  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const css = fs.readFileSync(new URL('../style.css', import.meta.url), 'utf8');

  // All 3 new static contracts linked read-only with rel="noopener noreferrer"
  assert.match(html, /<a href="\.\/contract\/core-schedule-packet\.json" target="_blank" rel="noopener noreferrer">/);
  assert.match(html, /<a href="\.\/contract\/pow-evidence-packet\.json" target="_blank" rel="noopener noreferrer">/);
  assert.match(html, /<a href="\.\/contract\/decision-trace-matrix\.json" target="_blank" rel="noopener noreferrer">/);
  assert.match(html, /<option\s+value="decision-matrix">meku\.mars\.decision-trace-matrix\.v0/);
  assert.match(html, /class="contract-badges"/);

  // Zero inline event handlers in index.html
  assert.doesNotMatch(html, /\bon[a-z]+\s*=/i, 'index.html must contain zero inline event handlers');

  // Fail-closed format guard + decision-matrix wiring in app.mjs, textContent-only
  assert.match(appSrc, /\bbuildMarsDecisionTraceMatrix\b/);
  assert.match(
    appSrc,
    /format!=='summary'&&format!=='pow'&&format!=='core'&&format!=='adversarial'&&format!=='benchmark'&&format!=='decision-matrix'/,
  );
  assert.match(appSrc, /format==='decision-matrix'[\s\S]*buildMarsDecisionTraceMatrix\([\s\S]*if\(seq!==summarySeq\)return;/);

  // Responsive badge wrap CSS to prevent 390x844 horizontal overflow
  assert.match(css, /\.contract-badges\{[^}]*flex-wrap:wrap[^}]*max-width:100%[^}]*min-width:0/);
  assert.match(css, /\.contract-badges \.pill\{[^}]*max-width:100%[^}]*white-space:normal[^}]*overflow-wrap:anywhere/);

  // Zero secrets or PII in all 3 new JSON contracts
  for (const [name, raw] of [
    ['core-schedule-packet.json', CORE_RAW],
    ['pow-evidence-packet.json', POW_RAW],
    ['decision-trace-matrix.json', MATRIX_RAW],
  ]) {
    assert.doesNotMatch(
      raw,
      /-----BEGIN [A-Z ]*PRIVATE KEY-----|sk_live_|pk_live_|ghp_|meku_[A-Za-z0-9_-]{6,}|Bearer\s+[A-Za-z0-9._-]{10,}/,
      `${name} must contain zero secrets`,
    );
    assert.doesNotMatch(
      raw,
      /\b(?:solana|privy|phantom|usdc|x402|stripe|escrow|checkout|refund|entitlement|payout|wallet|hydra|arrival|eon)\b/i,
      `${name} must contain zero forbidden Rule Zero / parked-trio words`,
    );
  }
});
