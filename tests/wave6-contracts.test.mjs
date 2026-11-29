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
  assertNoRuleZeroKeys,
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

test('W6-01: core-schedule-packet.json is reproducible, LF-only, < 16 KiB, bound to fixture-seed-7.json, and verifies with zero Rule Zero exemptions', async () => {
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
  assert.equal(CORE_OBJ.unpaidOnly, true);
  assert.equal(CORE_OBJ.nonCommercial, true);
  assert.equal(CORE_OBJ.grantsAuthority, false);
  assert.equal(CORE_OBJ.sourceDigest, SEED7_SHA256);
  assert.equal(CORE_OBJ.sourceEvidenceDigest, SEED7_OBJ.evidenceDigest);

  assert.doesNotThrow(() => assertNoRuleZeroKeys(CORE_OBJ, { allowSafeBoundaryBools: false }));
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
    [p => { p.nonCommercial = false; }, 'BOUNDARY_VIOLATION'],
    [p => { p.grantsAuthority = true; }, 'BOUNDARY_VIOLATION'],
  ]) {
    const bad = clone(CORE_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyEvidencePacket(await reSignPacket(bad)), { ok: false, reason: expectedReason });
  }

  // Injecting legacy pocket/payment keys into Wave 6 CORE packet MUST fail closed with RULE_ZERO_FORBIDDEN_KEY
  for (const forbiddenKey of ['pocketAccessed', 'zeroPocket', 'livePayments']) {
    const injected = { ...clone(CORE_OBJ), [forbiddenKey]: false };
    assert.deepEqual(await verifyEvidencePacket(await reSignPacket(injected)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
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

  // Oversized payload (>= 16 KiB pretty-printed)
  const bloated = clone(CORE_OBJ);
  bloated.scheduleItems[0].dedupKey = 'k'.repeat(13000);
  assert.ok(Buffer.byteLength(JSON.stringify(bloated, null, 2) + '\n', 'utf8') >= MAX_PACKET_BYTES);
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

test('W6-02: pow-evidence-packet.json is reproducible, LF-only, < 16 KiB, bound by exact sourceDigest to fixture-seed-7.json, and verifies with zero Rule Zero exemptions', async () => {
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
  assert.equal(POW_OBJ.nonCommercial, true);
  assert.equal(POW_OBJ.simulated, true);
  assert.equal(POW_OBJ.controlsHabitat, false);
  assert.equal(POW_OBJ.liveWorkOrderDispatched, false);
  assert.equal(POW_OBJ.grantsAuthority, false);
  assert.equal(POW_OBJ.sourceDigest, SEED7_SHA256);
  assert.equal(POW_OBJ.sourceEvidenceDigest, SEED7_OBJ.evidenceDigest);

  assert.doesNotThrow(() => assertNoRuleZeroKeys(POW_OBJ, { allowSafeBoundaryBools: false }));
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

  // Tamper sourceDigest and re-sign -> caught by internal reconstructed summary digest check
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

  // Legacy pocket/payment keys refused with zero exemptions
  for (const forbiddenKey of ['pocketAccessed', 'zeroPocket', 'livePayments']) {
    const injected = { ...clone(POW_OBJ), [forbiddenKey]: false };
    assert.deepEqual(await verifyEvidencePacket(await reSignPacket(injected)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
  }

  // Build-time sourceDigest mismatch fails closed
  await assert.rejects(
    buildMarsPowEvidencePacket(clone(SEED7_OBJ), { ...CONSENT_OK, sourceDigest: '0'.repeat(64) }),
    /SOURCE_DIGEST_MISMATCH/,
  );

  // Oversized payload (>= 16 KiB pretty-printed)
  const bloated = clone(POW_OBJ);
  bloated.simulationId = 'a'.repeat(14500);
  assert.ok(Buffer.byteLength(JSON.stringify(bloated, null, 2) + '\n', 'utf8') >= MAX_PACKET_BYTES);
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
  assert.equal(MATRIX_OBJ.unpaidOnly, true);
  assert.equal(MATRIX_OBJ.nonCommercial, true);
  assert.equal(MATRIX_OBJ.localOnly, true);
  assert.equal(MATRIX_OBJ.liveExecution, false);
  assert.equal(MATRIX_OBJ.liveTelemetry, false);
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

  assert.doesNotThrow(() => assertNoRuleZeroKeys(MATRIX_OBJ, { allowSafeBoundaryBools: false }));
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

test('W6-03 anti-tamper: verifyMarsDecisionTraceMatrix catches digest, trace, reserve, knowledge, approval, coverage, boundary, BigInt, and pretty-size tampering', async () => {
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

  // V-W6-MARS LOW-3: tight messageStatus / packageStatusInitial enum & pairing enforcement
  const badMsgStatus = clone(MATRIX_OBJ);
  badMsgStatus.cases[6].knowledgeCheck.messageStatus = 'queued';
  assert.deepEqual(await verifyMarsDecisionTraceMatrix(await reSignMatrix(badMsgStatus)), {
    ok: false,
    reason: 'MATRIX_BOUNDARY_VIOLATION',
  });
  const mismatchedVerifiedStatus = clone(MATRIX_OBJ);
  mismatchedVerifiedStatus.cases[7].knowledgeCheck.messageStatus = 'rejected';
  assert.deepEqual(await verifyMarsDecisionTraceMatrix(await reSignMatrix(mismatchedVerifiedStatus)), {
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

  // V-W6-MARS LOW-1: comma-spoofed array equality MUST fail closed
  const commaSpoof = clone(MATRIX_OBJ);
  commaSpoof.settlementsCovered = ['ARES,HESTIA', 'PROMETHEUS'];
  assert.deepEqual(await verifyMarsDecisionTraceMatrix(await reSignMatrix(commaSpoof)), {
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
    [m => { m.grantsAuthority = true; }, 'BOUNDARY_VIOLATION'],
    [m => { m.nonCommercial = false; }, 'BOUNDARY_VIOLATION'],
  ]) {
    const bad = clone(MATRIX_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyMarsDecisionTraceMatrix(await reSignMatrix(bad)), { ok: false, reason });
  }

  // Legacy pocket/payment keys refused with zero exemptions
  for (const forbiddenKey of ['pocketAccessed', 'zeroPocket', 'livePayments']) {
    const injected = { ...clone(MATRIX_OBJ), [forbiddenKey]: false };
    assert.deepEqual(await verifyMarsDecisionTraceMatrix(await reSignMatrix(injected)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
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

  // V-W6-MARS LOW-3: pretty-printed size >= 16384 refused even when compact JSON < 16384
  const prettyBloat = clone(MATRIX_OBJ);
  prettyBloat.cases[0].caseId = 'c'.repeat(2500);
  const compactBytes = Buffer.byteLength(JSON.stringify(prettyBloat), 'utf8');
  const prettyBytes = Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8');
  assert.ok(compactBytes < MAX_PACKET_BYTES && prettyBytes >= MAX_PACKET_BYTES);
  assert.deepEqual(await verifyMarsDecisionTraceMatrix(await reSignMatrix(prettyBloat)), {
    ok: false,
    reason: 'PAYLOAD_TOO_LARGE',
  });
});

test('V-W6-MARS MEDIUM-1: parked-trio tokens (hydra, arrival, word-bounded eon) fail closed across options, packet inputs, and verifiers without benign false positives', async () => {
  const parkedVectors = ['hYdra', 'h\u200Bydra', 'a r r i v a l', 'e\u0301on', 'EONCore', 'hydraBridge', 'arrivalGate'];
  for (const vec of parkedVectors) {
    // Options key & value across all 3 builders
    await assert.rejects(buildMarsCoreSchedulePacket(clone(SEED7_OBJ), { ...CONSENT_OK, [vec]: 'x' }), /RULE_ZERO_FORBIDDEN_KEY/);
    await assert.rejects(buildMarsPowEvidencePacket(clone(SEED7_OBJ), { ...CONSENT_OK, [vec]: 'x' }), /RULE_ZERO_FORBIDDEN_KEY/);
    await assert.rejects(buildMarsDecisionTraceMatrix({ ...CONSENT_OK, [vec]: 'x' }), /RULE_ZERO_FORBIDDEN_KEY/);

    await assert.rejects(
      buildMarsCoreSchedulePacket(clone(SEED7_OBJ), { ...CONSENT_OK, tags: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );
    await assert.rejects(
      buildMarsPowEvidencePacket(clone(SEED7_OBJ), { ...CONSENT_OK, tags: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );
    await assert.rejects(
      buildMarsDecisionTraceMatrix({ ...CONSENT_OK, tags: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );

    // Packet input event.kind with valid recomputed evidenceDigest -> rejected by POW & CORE builders
    const poisonedSummary = clone(SEED7_OBJ);
    poisonedSummary.events[0].kind = vec;
    poisonedSummary.evidenceDigest = await sha256Hex(canonical(poisonedSummary.events));
    await assert.rejects(buildMarsCoreSchedulePacket(poisonedSummary, CONSENT_OK), /RULE_ZERO_FORBIDDEN_VALUE/);
    await assert.rejects(buildMarsPowEvidencePacket(poisonedSummary, CONSENT_OK), /RULE_ZERO_FORBIDDEN_VALUE/);

    // Re-signed verifier rejection across CORE, POW, and Decision Matrix
    const coreBad = clone(CORE_OBJ);
    coreBad.scheduleItems[2].eventKind = vec;
    assert.deepEqual(await verifyEvidencePacket(await reSignPacket(coreBad)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_VALUE',
    });

    const powBad = clone(POW_OBJ);
    powBad.events[0].kind = vec;
    assert.deepEqual(await verifyEvidencePacket(await reSignPacket(powBad)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_VALUE',
    });

    const matBad = clone(MATRIX_OBJ);
    matBad.cases[0].events[0].kind = vec;
    assert.deepEqual(await verifyMarsDecisionTraceMatrix(await reSignMatrix(matBad)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_VALUE',
    });
  }

  // Benign substrings containing 'eon' MUST NOT false-positive (word-bounded)
  const benignOpts = { ...CONSENT_OK, surgeon: 'ok', dungeonNote: 'surgeon and dungeon and neon are benign' };
  assert.equal((await verifyEvidencePacket(await buildMarsCoreSchedulePacket(clone(SEED7_OBJ), benignOpts))).ok, true);
  assert.equal((await verifyEvidencePacket(await buildMarsPowEvidencePacket(clone(SEED7_OBJ), benignOpts))).ok, true);
  assert.equal((await verifyMarsDecisionTraceMatrix(await buildMarsDecisionTraceMatrix(benignOpts))).ok, true);
});

test('V-W6-MARS MEDIUM-2: all 3 new Wave 6 JSON contracts contain ZERO pocket/payment tokens and pass strict assertNoRuleZeroKeys with zero exemptions', () => {
  for (const [name, raw, obj] of [
    ['core-schedule-packet.json', CORE_RAW, CORE_OBJ],
    ['pow-evidence-packet.json', POW_RAW, POW_OBJ],
    ['decision-trace-matrix.json', MATRIX_RAW, MATRIX_OBJ],
  ]) {
    assert.doesNotMatch(raw, /pocket|payment/i, `${name} must contain zero pocket/payment substrings`);
    assert.doesNotThrow(
      () => assertNoRuleZeroKeys(obj, { allowSafeBoundaryBools: false }),
      `${name} must pass assertNoRuleZeroKeys with allowSafeBoundaryBools: false`,
    );
  }
});

test('V-W6-MARS LOW-2: snake_case STOP & escalation option flags fail closed across all builders', async () => {
  // snake_case STOP supremacy (with consent true AND false)
  for (const stopOpts of [
    { consentGranted: true, human_stop_active: true },
    { consentGranted: false, human_stop_active: true },
  ]) {
    await assert.rejects(buildMarsCoreSchedulePacket(clone(SEED7_OBJ), stopOpts), /HUMAN_STOP_ACTIVE/);
    await assert.rejects(buildMarsPowEvidencePacket(clone(SEED7_OBJ), stopOpts), /HUMAN_STOP_ACTIVE/);
    await assert.rejects(buildMarsDecisionTraceMatrix(stopOpts), /HUMAN_STOP_ACTIVE/);
  }
  await assert.rejects(
    buildMarsDecisionTraceMatrix({ consentGranted: true, human_stop_active: 'yes' }),
    /INVALID_STOP_FLAG/,
  );

  // snake_case and camelCase escalation flags refused
  for (const badEscalation of [
    { ...CONSENT_OK, grants_authority: true },
    { ...CONSENT_OK, grantsAuthority: true },
    { ...CONSENT_OK, live_execution: true },
    { ...CONSENT_OK, liveExecution: true },
    { ...CONSENT_OK, controls_habitat: true },
    { ...CONSENT_OK, controlsHabitat: true },
    { ...CONSENT_OK, live_telemetry: true },
    { ...CONSENT_OK, liveTelemetry: true },
    { ...CONSENT_OK, unpaid_only: false },
    { ...CONSENT_OK, unpaidOnly: false },
    { ...CONSENT_OK, live_work_order_dispatched: true },
    { ...CONSENT_OK, liveWorkOrderDispatched: true },
    { ...CONSENT_OK, non_commercial: false },
  ]) {
    await assert.rejects(buildMarsCoreSchedulePacket(clone(SEED7_OBJ), badEscalation), /BOUNDARY_ESCALATION_REFUSED/);
    await assert.rejects(buildMarsPowEvidencePacket(clone(SEED7_OBJ), badEscalation), /BOUNDARY_ESCALATION_REFUSED/);
    await assert.rejects(buildMarsDecisionTraceMatrix(badEscalation), /BOUNDARY_ESCALATION_REFUSED/);
  }
});

test('V-W6-MARS LOW-3: fixed-width acronym lookbehind catches JWTHeader/IBANNumber/CVVCode cleanly with O(N) < 25 ms ReDoS bound', async () => {
  for (const acronymVec of ['JWTHeader', 'IBANNumber', 'CVVCode', 'myJWTHeader']) {
    assert.throws(() => assertNoRuleZeroKeys({ [acronymVec]: 'ok' }, { allowSafeBoundaryBools: false }), /RULE_ZERO_FORBIDDEN_KEY/);
    assert.throws(() => assertNoRuleZeroKeys({ note: acronymVec }, { allowSafeBoundaryBools: false }), /RULE_ZERO_FORBIDDEN_VALUE/);
  }

  // Warm up JIT once, then verify strictly < 25 ms on "A".repeat(32000) + "!"
  assertNoRuleZeroKeys({ note: 'A'.repeat(1000) + '!' }, { allowSafeBoundaryBools: false });
  const redosPayload = 'A'.repeat(32000) + '!';
  const t0 = performance.now();
  assertNoRuleZeroKeys({ note: redosPayload }, { allowSafeBoundaryBools: false });
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 25, `expected O(N) screening < 25ms on 32k uppercase run, took ${elapsedMs.toFixed(2)}ms`);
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

test('W6 unified verifier CLI contract/verify-contracts.mjs validates all 6 Wave 1-6 static contracts cleanly', async () => {
  const report = await verifyAllContracts();
  assert.equal(report.ok, true);
  assert.ok(report.contractCount >= 6);
  assert.deepEqual(report.failures, []);

  const stdout = execFileSync(process.execPath, ['contract/verify-contracts.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, true);
  assert.ok(parsed.contractCount >= 6);
  assert.deepEqual(
    parsed.results.slice(0, 6).map(r => r.file),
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

  // Zero secrets, PII, or forbidden tokens in all 3 new JSON contracts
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
      /\b(?:pocket|payment|solana|privy|phantom|usdc|x402|stripe|escrow|checkout|refund|entitlement|payout|wallet|hydra|arrival|eon)\b/i,
      `${name} must contain zero forbidden Rule Zero / parked-trio words`,
    );
  }
});
