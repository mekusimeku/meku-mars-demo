import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { canonical, sha256Hex } from '../summary.mjs';
import {
  MAX_PACKET_BYTES,
  STRICT_WAVE8_FORBIDDEN_SCAN_RE,
  STRICT_WAVE8_PARKED_SCAN_RE,
  STRICT_SECRET_SCAN_RE,
  assertNoRuleZeroKeys,
  assertStrictWave8Hygiene,
  getWave8NegativeSecurityVectors,
  sortKeysDeep,
} from '../contract/evidence-packets.mjs';
import { HABITAT_NODE_ORDER } from '../contract/wave8-contracts.mjs';
import { compareCodeUnits } from '../contract/wave9-contracts.mjs';
import {
  MARS_TASK_APPROVAL_AUTHORITY_SCHEMA,
  MARS_QUEUE_SCHEDULING_DELAY_SCHEMA,
  REQUIRED_AUTHORITY_ROLES,
  REQUIRED_TERMINAL_TASK_STATUSES,
  REQUIRED_BENCHMARK_SEEDS,
  REQUIRED_BENCHMARK_SCENARIOS,
  REQUIRED_BENCHMARK_OUTAGE_STEPS,
  buildMarsTaskApprovalAuthorityAndStateMachinePacket,
  verifyMarsTaskApprovalAuthorityAndStateMachinePacket,
  buildMarsQueueSchedulingAndDelayHorizonPacket,
  verifyMarsQueueSchedulingAndDelayHorizonPacket,
} from '../contract/wave13-contracts.mjs';
import { makeTaskApprovalAuthorityAndStateMachinePacket } from '../contract/make-task-approval-authority-and-state-machine-packet.mjs';
import { makeQueueSchedulingAndDelayHorizonPacket } from '../contract/make-queue-scheduling-and-delay-horizon-packet.mjs';
import { IMMUTABLE_PRIOR_CONTRACTS, verifyAllContracts } from '../contract/verify-contracts.mjs';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const WAVE13_TARGET_BYTES = 15360;

const SEED7_BUF = fs.readFileSync(new URL('../contract/fixture-seed-7.json', import.meta.url));
const SEED7_SHA256 = crypto.createHash('sha256').update(SEED7_BUF).digest('hex');

const PYTHON_BENCHMARK_RAW = fs.readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
const PYTHON_BENCHMARK_LF = PYTHON_BENCHMARK_RAW.replace(/\r\n/g, '\n');
const PYTHON_BENCHMARK_SHA256 = crypto.createHash('sha256').update(PYTHON_BENCHMARK_LF, 'utf8').digest('hex');

const AUTH_BUF = fs.readFileSync(
  new URL('../contract/task-approval-authority-and-state-machine-packet.json', import.meta.url),
);
const AUTH_RAW = AUTH_BUF.toString('utf8');
const AUTH_OBJ = JSON.parse(AUTH_RAW);

const QUEUE_BUF = fs.readFileSync(
  new URL('../contract/queue-scheduling-and-delay-horizon-packet.json', import.meta.url),
);
const QUEUE_RAW = QUEUE_BUF.toString('utf8');
const QUEUE_OBJ = JSON.parse(QUEUE_RAW);

const CONSENT_OK = { consentGranted: true, humanStopActive: false };

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

async function reSign(obj, digestKey) {
  const copy = { ...obj };
  delete copy[digestKey];
  return sortKeysDeep({ ...copy, [digestKey]: await sha256Hex(canonical(copy)) });
}

function minOfFiveMs(fn) {
  fn(); // warm-up
  const samples = [];
  for (let i = 0; i < 5; i += 1) {
    const t0 = performance.now();
    fn();
    samples.push(performance.now() - t0);
  }
  return Math.min(...samples);
}

test('W13 backward compatibility: all 16 prior contracts (including Wave 12) and schema remain 100% byte-identical, pure LF, and SHA-256 unchanged', () => {
  const expectedPriorFiles = [
    'fixture-seed-7.json',
    'fixture-adversarial-seeds.json',
    'benchmark-summary.json',
    'core-schedule-packet.json',
    'pow-evidence-packet.json',
    'decision-trace-matrix.json',
    'mycelium-spore-packet.json',
    'neura-calibration-bundle.json',
    'blackout-replay-packet.json',
    'human-intent-recommendation-packet.json',
    'colony-resource-conservation-packet.json',
    'seed-robustness-invariants-packet.json',
    'fail-closed-guard-rejection-packet.json',
    'cooperative-cost-efficiency-packet.json',
    'event-ledger-window-and-sequence-packet.json',
    'evidence-conflict-and-knowledge-lifecycle-packet.json',
  ];
  assert.deepEqual(Object.keys(IMMUTABLE_PRIOR_CONTRACTS).slice(0, 16), expectedPriorFiles);

  for (const [filename, pin] of Object.entries(IMMUTABLE_PRIOR_CONTRACTS)) {
    const buf = fs.readFileSync(new URL(`../contract/${filename}`, import.meta.url));
    const sha = crypto.createHash('sha256').update(buf).digest('hex');
    assert.equal(buf.byteLength, pin.bytes, `${filename} byte count preserved`);
    assert.equal(sha, pin.sha256, `${filename} SHA-256 preserved`);
    assert.equal(buf.includes(0x0d), false, `${filename} remains pure LF`);
  }

  // Explicit Wave 12 pin assertions
  assert.equal(IMMUTABLE_PRIOR_CONTRACTS['event-ledger-window-and-sequence-packet.json'].bytes, 7400);
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['event-ledger-window-and-sequence-packet.json'].sha256,
    'b1273ae5f343b4a3d954c78d5372ab88a7e9322b2537d2ebe53d2c2b3195f4c6',
  );
  assert.equal(IMMUTABLE_PRIOR_CONTRACTS['evidence-conflict-and-knowledge-lifecycle-packet.json'].bytes, 14429);
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['evidence-conflict-and-knowledge-lifecycle-packet.json'].sha256,
    'cbcc4b41a980794b373a1642601a56d85dd7477fd2d67ee727a83d6f11370d7a',
  );

  const schemaBuf = fs.readFileSync(new URL('../contract/meku.mars.sim-summary.v0.json', import.meta.url));
  assert.equal(schemaBuf.byteLength, 1622);
  assert.equal(
    crypto.createHash('sha256').update(schemaBuf).digest('hex'),
    '64dbc03974d370c5756368c2f33f745999efb458c0fe96f1c36e09e4a8276a3e',
  );
});

test('W13-01: task-approval-authority-and-state-machine-packet.json is canonical sorted-key, LF-only, < 15 KiB, reproducible, and verifies all 5 authority/state-machine invariants', async () => {
  assert.ok(AUTH_BUF.byteLength > 0 && AUTH_BUF.byteLength < WAVE13_TARGET_BYTES);
  assert.ok(AUTH_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(AUTH_BUF.includes(0x0d), false, 'task-approval-authority-and-state-machine-packet.json must use pure LF');
  assert.equal(
    AUTH_RAW,
    JSON.stringify(sortKeysDeep(AUTH_OBJ), null, 2) + '\n',
    'task-approval-authority-and-state-machine-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeTaskApprovalAuthorityAndStateMachinePacket();
  assert.deepEqual(made, AUTH_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', AUTH_RAW);

  const cliOut = execFileSync(
    process.execPath,
    ['contract/make-task-approval-authority-and-state-machine-packet.mjs'],
    { cwd: REPO_ROOT, encoding: 'utf8' },
  );
  assert.equal(cliOut, AUTH_RAW);

  assert.equal(AUTH_OBJ.schemaVersion, MARS_TASK_APPROVAL_AUTHORITY_SCHEMA);
  assert.equal(AUTH_OBJ.targetSystem, 'meku-mars-task-approval-authority');
  assert.equal(AUTH_OBJ.seed, 7);
  assert.equal(AUTH_OBJ.simulated, true);
  assert.equal(AUTH_OBJ.controlsHabitat, false);
  assert.equal(AUTH_OBJ.liveTelemetry, false);
  assert.equal(AUTH_OBJ.grantsAuthority, false);
  assert.equal(AUTH_OBJ.advisoryOnly, true);
  assert.equal(AUTH_OBJ.nonCommercial, true);
  assert.equal(AUTH_OBJ.readonlyContract, true);
  assert.equal(AUTH_OBJ.offlineDeterministic, true);
  assert.equal(AUTH_OBJ.provenance.sourceDigest, SEED7_SHA256);

  assert.deepEqual(AUTH_OBJ.habitatNodesCovered, [...HABITAT_NODE_ORDER]);
  assert.deepEqual(AUTH_OBJ.rolesCovered, [...REQUIRED_AUTHORITY_ROLES]);
  assert.deepEqual(AUTH_OBJ.terminalStatusesCovered, [...REQUIRED_TERMINAL_TASK_STATUSES]);

  // 1. High-risk dual-role approval order commutativity
  assert.equal(AUTH_OBJ.dualRoleCommutativity.length, 2);
  const [stormComm, oxygenComm] = AUTH_OBJ.dualRoleCommutativity;
  assert.equal(stormComm.scenario, 'storm');
  assert.equal(stormComm.habitatNodeId, 'PROMETHEUS');
  assert.equal(stormComm.postActStatusA, 'completed');
  assert.equal(stormComm.postActStockAfterA, 28);
  assert.equal(oxygenComm.scenario, 'oxygen');
  assert.equal(oxygenComm.habitatNodeId, 'HESTIA');
  assert.equal(oxygenComm.postActStatusA, 'blocked');
  assert.equal(oxygenComm.postActStockAfterA, 25);
  for (const p of AUTH_OBJ.dualRoleCommutativity) {
    assert.deepEqual(p.orderARoleSequence, ['engineer', 'safety-officer']);
    assert.deepEqual(p.orderBRoleSequence, ['safety-officer', 'engineer']);
    assert.deepEqual(p.orderAStatusSequence, ['pending', 'pending', 'approved']);
    assert.deepEqual(p.orderBStatusSequence, ['pending', 'pending', 'approved']);
    assert.equal(p.approvalCountOrderA, 2);
    assert.equal(p.approvalCountOrderB, 2);
    assert.equal(p.distinctOrderedApprovalLogs, true);
    assert.notEqual(p.orderALogDigest, p.orderBLogDigest);
    assert.equal(p.singleApprovalActBlockedBothOrders, true);
    const { proofDigest, ...pre } = p;
    assert.equal(proofDigest, await sha256Hex(canonical(pre)));
  }

  // 2. Mixed approve-then-refuse veto supremacy
  assert.equal(AUTH_OBJ.mixedVetoSupremacy.length, 4);
  for (const t of AUTH_OBJ.mixedVetoSupremacy) {
    assert.equal(t.statusAfterApprove, 'pending');
    assert.equal(t.finalStatus, 'refused');
    assert.equal(t.approvalLogLength, 2);
    assert.equal(t.permanentlyBlocksAct, true);
    assert.equal(t.postVetoDecideBlocked, true);
    assert.equal(t.zeroMutationOnBlockedAct, true);
    const { traceDigest, ...pre } = t;
    assert.equal(traceDigest, await sha256Hex(canonical(pre)));
  }

  // 3. Conditional scenario('refusal') auto-seed invariant
  const cr = AUTH_OBJ.conditionalRefusalAutoSeed;
  assert.equal(cr.emptyTaskListBranch.conflictAutoSeeded, true);
  assert.equal(cr.emptyTaskListBranch.refusedTaskLabel, 'Take independent water-pressure reading');
  assert.equal(cr.emptyTaskListBranch.conflictAlertsAfter, 1);
  assert.equal(cr.emptyTaskListBranch.disputedEvidenceCountAfter, 2);
  assert.equal(cr.existingPendingWaterBranch.conflictAutoSeeded, false);
  assert.equal(cr.existingPendingWaterBranch.refusedTaskLabel, 'Inspect greenhouse water circuit');
  assert.equal(cr.existingPendingWaterBranch.conflictAlertsAfter, 0);
  assert.equal(cr.existingPendingWaterBranch.disputedEvidenceCountAfter, 0);
  assert.equal(cr.existingPendingWaterBranch.aresWaterStockAfter, 20);
  assert.equal(cr.nonPendingTaskTriggersAutoSeed, true);

  // 4. Competing allocation reverse-order symmetry
  const al = AUTH_OBJ.allocationOrderSymmetry;
  assert.equal(al.colonyWaterTotalL, 300);
  assert.equal(al.aresReserveFloorL, 20);
  assert.equal(al.aresWaterRemainingL, 40);
  assert.equal(al.hestiaFirst.completedRecipient, 'HESTIA');
  assert.equal(al.hestiaFirst.blockedRecipient, 'PROMETHEUS');
  assert.equal(al.hestiaFirst.hestiaWaterFinalL, 160);
  assert.equal(al.hestiaFirst.prometheusWaterFinalL, 100);
  assert.equal(al.prometheusFirst.completedRecipient, 'PROMETHEUS');
  assert.equal(al.prometheusFirst.blockedRecipient, 'HESTIA');
  assert.equal(al.prometheusFirst.prometheusWaterFinalL, 160);
  assert.equal(al.prometheusFirst.hestiaWaterFinalL, 100);
  assert.equal(al.mirrorStockVectorsVerified, true);
  assert.equal(al.zeroReserveBreaches, true);

  // 5. Terminal state irreversibility
  assert.equal(AUTH_OBJ.terminalStateIrreversibility.length, 3);
  assert.deepEqual(
    AUTH_OBJ.terminalStateIrreversibility.map(p => p.terminalStatus),
    ['refused', 'completed', 'blocked'],
  );
  for (const p of AUTH_OBJ.terminalStateIrreversibility) {
    assert.equal(p.zeroStateMutation, true);
    assert.equal(p.zeroStockMutation, true);
    assert.equal(p.stateDigestBeforeAttempts, p.stateDigestAfterAttempts);
    assert.equal(p.stockBeforeAttempts, p.stockAfterAttempts);
    const { proofDigest, ...pre } = p;
    assert.equal(proofDigest, await sha256Hex(canonical(pre)));
  }

  const { contractDigest, ...body } = AUTH_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(AUTH_OBJ, { expectedSourceDigest: SEED7_SHA256 }),
    { ok: true, schemaVersion: MARS_TASK_APPROVAL_AUTHORITY_SCHEMA },
  );

  // Custom seeds (1 and 42) build and verify via live replay cross-check
  for (const s of [1, 42]) {
    const custom = await buildMarsTaskApprovalAuthorityAndStateMachinePacket({ ...CONSENT_OK, seed: s });
    assert.equal(custom.seed, s);
    assert.deepEqual(await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(custom), {
      ok: true,
      schemaVersion: MARS_TASK_APPROVAL_AUTHORITY_SCHEMA,
    });
  }
});

test('W13-01 anti-tamper: verifyMarsTaskApprovalAuthorityAndStateMachinePacket refuses digest, boundary, provenance, sub-digest, invariant, extra-key, NaN/Infinity/BigInt/prototype-key, forged replay, and oversize tampering', async () => {
  // Unsigned tamper -> DIGEST_MISMATCH
  const unsigned = clone(AUTH_OBJ);
  unsigned.generatedAt = '2026-11-30T00:00:01.000Z';
  assert.deepEqual(await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(unsigned), {
    ok: false,
    reason: 'DIGEST_MISMATCH',
  });

  // Boundary flips + re-sign -> BOUNDARY_VIOLATION
  for (const mutate of [
    p => { p.advisoryOnly = false; },
    p => { p.simulated = false; },
    p => { p.controlsHabitat = true; },
    p => { p.liveTelemetry = true; },
    p => { p.grantsAuthority = true; },
    p => { p.nonCommercial = false; },
    p => { p.readonlyContract = false; },
    p => { p.offlineDeterministic = false; },
    p => { p.defaultOff = false; },
    p => { p.stopRequired = false; },
    p => { p.humanOverrideRequired = false; },
    p => { p.piiFree = false; },
    p => { p.liveExecution = true; },
  ]) {
    const bad = clone(AUTH_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(bad, 'contractDigest')), {
      ok: false,
      reason: 'BOUNDARY_VIOLATION',
    });
  }

  // Provenance mismatches -> SOURCE_DIGEST_MISMATCH
  assert.deepEqual(
    await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(AUTH_OBJ, { expectedSourceDigest: 'a'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  const forgedProv = clone(AUTH_OBJ);
  forgedProv.provenance.sourceDigest = 'b'.repeat(64);
  assert.deepEqual(
    await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(forgedProv, 'contractDigest')),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );

  // Sub-digest mismatches
  const badCommDig = clone(AUTH_OBJ);
  badCommDig.dualRoleCommutativity[0].proofDigest = '0'.repeat(64);
  assert.deepEqual(
    await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(badCommDig, 'contractDigest')),
    { ok: false, reason: 'PROOF_DIGEST_MISMATCH' },
  );

  const badVetoDig = clone(AUTH_OBJ);
  badVetoDig.mixedVetoSupremacy[0].traceDigest = '1'.repeat(64);
  assert.deepEqual(
    await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(badVetoDig, 'contractDigest')),
    { ok: false, reason: 'TRACE_DIGEST_MISMATCH' },
  );

  const badAutoDig = clone(AUTH_OBJ);
  badAutoDig.conditionalRefusalAutoSeed.autoSeedDigest = '2'.repeat(64);
  assert.deepEqual(
    await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(badAutoDig, 'contractDigest')),
    { ok: false, reason: 'AUTOSEED_DIGEST_MISMATCH' },
  );

  const badSymDig = clone(AUTH_OBJ);
  badSymDig.allocationOrderSymmetry.symmetryDigest = '3'.repeat(64);
  assert.deepEqual(
    await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(badSymDig, 'contractDigest')),
    { ok: false, reason: 'SYMMETRY_DIGEST_MISMATCH' },
  );

  // Invariant violations (with re-signed sub-digests)
  const badComm = clone(AUTH_OBJ);
  badComm.dualRoleCommutativity[0].orderBLogDigest = badComm.dualRoleCommutativity[0].orderALogDigest;
  badComm.dualRoleCommutativity[0] = await reSign(badComm.dualRoleCommutativity[0], 'proofDigest');
  assert.deepEqual(
    await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(badComm, 'contractDigest')),
    { ok: false, reason: 'COMMUTATIVITY_VIOLATION' },
  );

  const badVeto = clone(AUTH_OBJ);
  badVeto.mixedVetoSupremacy[0].finalStatus = 'approved';
  badVeto.mixedVetoSupremacy[0] = await reSign(badVeto.mixedVetoSupremacy[0], 'traceDigest');
  assert.deepEqual(
    await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(badVeto, 'contractDigest')),
    { ok: false, reason: 'VETO_SUPREMACY_VIOLATION' },
  );

  const badRefusal = clone(AUTH_OBJ);
  badRefusal.conditionalRefusalAutoSeed.existingPendingWaterBranch.conflictAlertsAfter = 1;
  badRefusal.conditionalRefusalAutoSeed = await reSign(badRefusal.conditionalRefusalAutoSeed, 'autoSeedDigest');
  assert.deepEqual(
    await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(badRefusal, 'contractDigest')),
    { ok: false, reason: 'CONDITIONAL_REFUSAL_VIOLATION' },
  );

  const badAlloc = clone(AUTH_OBJ);
  badAlloc.allocationOrderSymmetry.hestiaFirst.aresWaterFinalL = 39;
  badAlloc.allocationOrderSymmetry = await reSign(badAlloc.allocationOrderSymmetry, 'symmetryDigest');
  assert.deepEqual(
    await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(badAlloc, 'contractDigest')),
    { ok: false, reason: 'ALLOCATION_SYMMETRY_VIOLATION' },
  );

  const badTerm = clone(AUTH_OBJ);
  badTerm.terminalStateIrreversibility[1].stockAfterAttempts = 27;
  badTerm.terminalStateIrreversibility[1] = await reSign(badTerm.terminalStateIrreversibility[1], 'proofDigest');
  assert.deepEqual(
    await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(badTerm, 'contractDigest')),
    { ok: false, reason: 'TERMINAL_IRREVERSIBILITY_VIOLATION' },
  );

  // Summary lie -> SUMMARY_INCONSISTENT
  const badSum = clone(AUTH_OBJ);
  badSum.summary.totalTerminalBlockedAttempts = 12;
  assert.deepEqual(
    await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(badSum, 'contractDigest')),
    { ok: false, reason: 'SUMMARY_INCONSISTENT' },
  );

  // Self-consistent forged stateDigest -> LIVE_AUTHORITY_REPLAY_MISMATCH
  const forgedLive = clone(AUTH_OBJ);
  forgedLive.mixedVetoSupremacy[0].stateDigest = 'e'.repeat(64);
  forgedLive.mixedVetoSupremacy[0] = await reSign(forgedLive.mixedVetoSupremacy[0], 'traceDigest');
  assert.deepEqual(
    await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(forgedLive, 'contractDigest')),
    { ok: false, reason: 'LIVE_AUTHORITY_REPLAY_MISMATCH' },
  );

  // Extra keys (top-level & nested) refused
  const extraTop = clone(AUTH_OBJ);
  extraTop.extraField = 'unexpected';
  assert.deepEqual(
    await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(extraTop, 'contractDigest')),
    { ok: false, reason: 'AUTHORITY_BOUNDARY_VIOLATION' },
  );
  const extraNested = clone(AUTH_OBJ);
  extraNested.allocationOrderSymmetry.hestiaFirst.extraField = 1;
  extraNested.allocationOrderSymmetry = await reSign(extraNested.allocationOrderSymmetry, 'symmetryDigest');
  assert.deepEqual(
    await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(extraNested, 'contractDigest')),
    { ok: false, reason: 'ALLOCATION_SYMMETRY_VIOLATION' },
  );

  // NaN / Infinity / -Infinity / BigInt / non-plain prototype / prototype-pollution keys
  for (const badNum of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    const withBadNum = clone(AUTH_OBJ);
    withBadNum.allocationOrderSymmetry.aresWaterRemainingL = badNum;
    assert.deepEqual(await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(withBadNum), {
      ok: false,
      reason: 'INVALID_PACKET',
    });
  }
  assert.deepEqual(await verifyMarsTaskApprovalAuthorityAndStateMachinePacket({ ...clone(AUTH_OBJ), seed: 7n }), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
  assert.deepEqual(await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(Object.create(AUTH_OBJ)), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
  for (const protoKey of ['__proto__', 'constructor', 'prototype']) {
    const polluted = clone(AUTH_OBJ);
    Object.defineProperty(polluted, protoKey, { value: {}, enumerable: true, configurable: true, writable: true });
    assert.deepEqual(await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(polluted), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
  }

  // Pretty-printed oversize (>= 16384 B) -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(AUTH_OBJ);
  for (let i = 0; i < 12; i += 1) {
    prettyBloat.mixedVetoSupremacy.push(clone(AUTH_OBJ.mixedVetoSupremacy[0]));
  }
  assert.ok(Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8') >= MAX_PACKET_BYTES);
  assert.deepEqual(
    await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(prettyBloat, 'contractDigest')),
    { ok: false, reason: 'PAYLOAD_TOO_LARGE' },
  );
});

test('W13-02: queue-scheduling-and-delay-horizon-packet.json is canonical sorted-key, LF-only, < 15 KiB, reproducible, and verifies granularity equivalence, interleaved due draining, bidirectional dual-online gate, and 60-pair delay-horizon law', async () => {
  assert.ok(QUEUE_BUF.byteLength > 0 && QUEUE_BUF.byteLength < WAVE13_TARGET_BYTES);
  assert.ok(QUEUE_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(QUEUE_BUF.includes(0x0d), false, 'queue-scheduling-and-delay-horizon-packet.json must use pure LF');
  assert.equal(
    QUEUE_RAW,
    JSON.stringify(sortKeysDeep(QUEUE_OBJ), null, 2) + '\n',
    'queue-scheduling-and-delay-horizon-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeQueueSchedulingAndDelayHorizonPacket();
  assert.deepEqual(made, QUEUE_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', QUEUE_RAW);

  const cliOut = execFileSync(
    process.execPath,
    ['contract/make-queue-scheduling-and-delay-horizon-packet.mjs'],
    { cwd: REPO_ROOT, encoding: 'utf8' },
  );
  assert.equal(cliOut, QUEUE_RAW);

  // CRLF benchmark text and parsed benchmark object with explicit SHA-256 produce byte-identical packet
  const fromCrlf = await buildMarsQueueSchedulingAndDelayHorizonPacket(
    PYTHON_BENCHMARK_LF.replace(/\n/g, '\r\n'),
    { ...CONSENT_OK, sourceDigest: SEED7_SHA256 },
  );
  assert.deepEqual(fromCrlf, QUEUE_OBJ);

  const fromParsed = await buildMarsQueueSchedulingAndDelayHorizonPacket(JSON.parse(PYTHON_BENCHMARK_LF), {
    ...CONSENT_OK,
    sourceDigest: SEED7_SHA256,
    sourceBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
  });
  assert.deepEqual(fromParsed, QUEUE_OBJ);

  assert.equal(QUEUE_OBJ.schemaVersion, MARS_QUEUE_SCHEDULING_DELAY_SCHEMA);
  assert.equal(QUEUE_OBJ.targetSystem, 'meku-mars-queue-scheduling-delay-horizon');
  assert.equal(QUEUE_OBJ.advisoryOnly, true);
  assert.equal(QUEUE_OBJ.statisticalProofClaimed, false);
  assert.equal(QUEUE_OBJ.simulated, true);
  assert.equal(QUEUE_OBJ.controlsHabitat, false);
  assert.equal(QUEUE_OBJ.liveTelemetry, false);
  assert.equal(QUEUE_OBJ.grantsAuthority, false);
  assert.equal(QUEUE_OBJ.nonCommercial, true);
  assert.equal(QUEUE_OBJ.readonlyContract, true);
  assert.equal(QUEUE_OBJ.offlineDeterministic, true);
  assert.equal(QUEUE_OBJ.provenance.sourceDigest, SEED7_SHA256);
  assert.equal(QUEUE_OBJ.provenance.sourceBenchmarkSha256, PYTHON_BENCHMARK_SHA256);
  assert.deepEqual(QUEUE_OBJ.provenance.seedRange, [...REQUIRED_BENCHMARK_SEEDS]);
  assert.deepEqual(QUEUE_OBJ.habitatNodesCovered, [...HABITAT_NODE_ORDER]);

  // 1. Step-granularity equivalence (3 vs 3x1, 100 vs 10x10)
  assert.equal(QUEUE_OBJ.granularityEquivalenceProofs.length, 2);
  const [gran3, gran100] = QUEUE_OBJ.granularityEquivalenceProofs;
  assert.equal(gran3.totalSteps, 3);
  assert.equal(gran3.steppedCallCount, 3);
  assert.equal(gran3.steppedCallStepSize, 1);
  assert.equal(gran3.granularityByteIdentical, true);
  assert.equal(gran3.singleStateDigest, gran3.steppedStateDigest);
  assert.equal(gran100.totalSteps, 100);
  assert.equal(gran100.steppedCallCount, 10);
  assert.equal(gran100.steppedCallStepSize, 10);
  assert.equal(gran100.granularityByteIdentical, true);
  assert.equal(gran100.singleStateDigest, gran100.steppedStateDigest);

  // 2. Interleaved due-step queue draining
  const idt = QUEUE_OBJ.interleavedDueDrainTrace;
  assert.equal(idt.earlierDueDrainedFirst, true);
  assert.equal(idt.shareMessageId, 'msg-4');
  assert.equal(idt.shareDueStep, 3);
  assert.equal(idt.falseKnowledgeMessageId, 'msg-7');
  assert.equal(idt.falseKnowledgeDueStep, 2);
  assert.equal(idt.stepSnapshots.length, 4);
  assert.deepEqual(idt.stepSnapshots[2].queuedMessageIds, ['msg-4']);
  assert.equal(idt.stepSnapshots[2].falseKnowledgeMessageStatus, 'rejected');
  assert.equal(idt.stepSnapshots[2].shareMessageStatus, 'queued');
  assert.deepEqual(idt.stepSnapshots[3].queuedMessageIds, []);
  assert.equal(idt.stepSnapshots[3].shareMessageStatus, 'delivered');

  // 3. Bidirectional dual-online gate (sender HESTIA vs receiver ARES)
  const bg = QUEUE_OBJ.bidirectionalOnlineGate;
  assert.equal(bg.senderReceiverGateSymmetric, true);
  assert.equal(bg.senderOutageTrace.offlineHabitatNodeId, 'HESTIA');
  assert.equal(bg.senderOutageTrace.heldAtDueStep3, true);
  assert.equal(bg.senderOutageTrace.heldThroughStep5, true);
  assert.equal(bg.senderOutageTrace.deliveredAtStep, 6);
  assert.equal(bg.receiverOutageTrace.offlineHabitatNodeId, 'ARES');
  assert.equal(bg.receiverOutageTrace.heldAtDueStep3, true);
  assert.equal(bg.receiverOutageTrace.heldThroughStep5, true);
  assert.equal(bg.receiverOutageTrace.deliveredAtStep, 6);

  // 4. Benchmark delay-horizon linear shift & cost-invariance law
  const bl = QUEUE_OBJ.benchmarkDelayHorizonLaw;
  assert.equal(bl.pairCount, 60);
  assert.equal(bl.seedCount, 10);
  assert.equal(bl.lowDelaySteps, 2);
  assert.equal(bl.highDelaySteps, 15);
  assert.equal(bl.outageSteps, REQUIRED_BENCHMARK_OUTAGE_STEPS);
  assert.equal(bl.constantDeltaFaultStep, 7);
  assert.equal(bl.constantDeltaKnowledgeBenefitSteps, -7);
  assert.equal(bl.constantDeltaRecoverySteps, 8);
  assert.equal(bl.costInvarianceAllSeedsAllScenarios, true);
  assert.deepEqual(bl.signFlipScenarios, ['transferable']);
  assert.equal(bl.unsafeAttemptsTotal, 0);
  assert.deepEqual(
    bl.byScenario.map(c => c.scenario),
    [...REQUIRED_BENCHMARK_SCENARIOS],
  );
  const bySc = Object.fromEntries(bl.byScenario.map(c => [c.scenario, c]));
  assert.equal(bySc.transferable.delay2KnowledgeBenefitSteps, 2);
  assert.equal(bySc.transferable.delay15KnowledgeBenefitSteps, -5);
  assert.equal(bySc.transferable.benefitSignFlipped, true);
  assert.equal(bySc.unrelated.benefitSignFlipped, false);
  assert.equal(bySc.poisoned.benefitSignFlipped, false);

  // Provenance length bounds match validateRawBenchmarkData exactly (commit 160 OK / 161 fail; method 240 OK / 241 fail)
  const bench160 = JSON.parse(PYTHON_BENCHMARK_LF);
  bench160.source.commit = 'c'.repeat(160);
  bench160.source.method = 'm'.repeat(240);
  const raw160 = JSON.stringify(bench160);
  const pkt160 = await buildMarsQueueSchedulingAndDelayHorizonPacket(raw160, CONSENT_OK);
  assert.deepEqual(await verifyMarsQueueSchedulingAndDelayHorizonPacket(pkt160), {
    ok: true,
    schemaVersion: MARS_QUEUE_SCHEDULING_DELAY_SCHEMA,
  });

  const { contractDigest, ...body } = QUEUE_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(QUEUE_OBJ, {
      expectedSourceDigest: SEED7_SHA256,
      expectedBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
    }),
    { ok: true, schemaVersion: MARS_QUEUE_SCHEDULING_DELAY_SCHEMA },
  );

  // Custom seeds (1 and 42) build and verify via live replay cross-check
  for (const s of [1, 42]) {
    const custom = await buildMarsQueueSchedulingAndDelayHorizonPacket(PYTHON_BENCHMARK_LF, {
      ...CONSENT_OK,
      seed: s,
    });
    assert.equal(custom.seed, s);
    assert.deepEqual(await verifyMarsQueueSchedulingAndDelayHorizonPacket(custom), {
      ok: true,
      schemaVersion: MARS_QUEUE_SCHEDULING_DELAY_SCHEMA,
    });
  }
});

test('W13-02 anti-tamper: verifyMarsQueueSchedulingAndDelayHorizonPacket refuses digest, boundary, provenance bounds, sub-digest, invariant, extra-key, NaN/Infinity/BigInt/prototype-key, forged replay, and oversize tampering', async () => {
  // Unsigned tamper -> DIGEST_MISMATCH
  const unsigned = clone(QUEUE_OBJ);
  unsigned.generatedAt = '2026-11-30T00:00:01.000Z';
  assert.deepEqual(await verifyMarsQueueSchedulingAndDelayHorizonPacket(unsigned), {
    ok: false,
    reason: 'DIGEST_MISMATCH',
  });

  // Boundary flips + re-sign -> BOUNDARY_VIOLATION
  for (const mutate of [
    p => { p.advisoryOnly = false; },
    p => { p.statisticalProofClaimed = true; },
    p => { p.simulated = false; },
    p => { p.controlsHabitat = true; },
    p => { p.liveTelemetry = true; },
    p => { p.grantsAuthority = true; },
    p => { p.nonCommercial = false; },
    p => { p.readonlyContract = false; },
    p => { p.offlineDeterministic = false; },
    p => { p.defaultOff = false; },
    p => { p.stopRequired = false; },
    p => { p.humanOverrideRequired = false; },
    p => { p.piiFree = false; },
    p => { p.liveExecution = true; },
  ]) {
    const bad = clone(QUEUE_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(bad, 'contractDigest')), {
      ok: false,
      reason: 'BOUNDARY_VIOLATION',
    });
  }

  // Provenance mismatches & length-bound enforcement (commit > 160, method > 240)
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(QUEUE_OBJ, { expectedSourceDigest: 'a'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(QUEUE_OBJ, { expectedBenchmarkSha256: 'b'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  const badCommitLen = clone(QUEUE_OBJ);
  badCommitLen.provenance.sourceBenchmarkCommit = 'c'.repeat(161);
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(badCommitLen, 'contractDigest')),
    { ok: false, reason: 'PROVENANCE_VIOLATION' },
  );
  const badMethodLen = clone(QUEUE_OBJ);
  badMethodLen.provenance.sourceBenchmarkMethod = 'm'.repeat(241);
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(badMethodLen, 'contractDigest')),
    { ok: false, reason: 'PROVENANCE_VIOLATION' },
  );

  // Sub-digest mismatches
  const badGranDig = clone(QUEUE_OBJ);
  badGranDig.granularityEquivalenceProofs[0].proofDigest = '0'.repeat(64);
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(badGranDig, 'contractDigest')),
    { ok: false, reason: 'PROOF_DIGEST_MISMATCH' },
  );

  const badTraceDig = clone(QUEUE_OBJ);
  badTraceDig.interleavedDueDrainTrace.traceDigest = '1'.repeat(64);
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(badTraceDig, 'contractDigest')),
    { ok: false, reason: 'TRACE_DIGEST_MISMATCH' },
  );

  const badGateDig = clone(QUEUE_OBJ);
  badGateDig.bidirectionalOnlineGate.gateDigest = '2'.repeat(64);
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(badGateDig, 'contractDigest')),
    { ok: false, reason: 'GATE_DIGEST_MISMATCH' },
  );

  const badScDig = clone(QUEUE_OBJ);
  badScDig.benchmarkDelayHorizonLaw.byScenario[0].scenarioDigest = '3'.repeat(64);
  badScDig.benchmarkDelayHorizonLaw = await reSign(badScDig.benchmarkDelayHorizonLaw, 'lawDigest');
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(badScDig, 'contractDigest')),
    { ok: false, reason: 'SCENARIO_DIGEST_MISMATCH' },
  );

  const badLawDig = clone(QUEUE_OBJ);
  badLawDig.benchmarkDelayHorizonLaw.lawDigest = '4'.repeat(64);
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(badLawDig, 'contractDigest')),
    { ok: false, reason: 'LAW_DIGEST_MISMATCH' },
  );

  // Invariant violations (with re-signed sub-digests)
  const badGran = clone(QUEUE_OBJ);
  badGran.granularityEquivalenceProofs[0].steppedStateDigest = 'f'.repeat(64);
  badGran.granularityEquivalenceProofs[0] = await reSign(badGran.granularityEquivalenceProofs[0], 'proofDigest');
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(badGran, 'contractDigest')),
    { ok: false, reason: 'GRANULARITY_PROOF_VIOLATION' },
  );

  const badDrain = clone(QUEUE_OBJ);
  badDrain.interleavedDueDrainTrace.stepSnapshots[2].shareMessageStatus = 'delivered';
  badDrain.interleavedDueDrainTrace = await reSign(badDrain.interleavedDueDrainTrace, 'traceDigest');
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(badDrain, 'contractDigest')),
    { ok: false, reason: 'INTERLEAVED_DRAIN_VIOLATION' },
  );

  const badGate = clone(QUEUE_OBJ);
  badGate.bidirectionalOnlineGate.senderOutageTrace.deliveredAtStep = 5;
  badGate.bidirectionalOnlineGate = await reSign(badGate.bidirectionalOnlineGate, 'gateDigest');
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(badGate, 'contractDigest')),
    { ok: false, reason: 'BIDIRECTIONAL_GATE_VIOLATION' },
  );

  const badLaw = clone(QUEUE_OBJ);
  badLaw.benchmarkDelayHorizonLaw.byScenario[1].deltaHumanDecisions = 1;
  badLaw.benchmarkDelayHorizonLaw.byScenario[1] = await reSign(
    badLaw.benchmarkDelayHorizonLaw.byScenario[1],
    'scenarioDigest',
  );
  badLaw.benchmarkDelayHorizonLaw = await reSign(badLaw.benchmarkDelayHorizonLaw, 'lawDigest');
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(badLaw, 'contractDigest')),
    { ok: false, reason: 'BENCHMARK_LAW_VIOLATION' },
  );

  // Summary lie -> SUMMARY_INCONSISTENT
  const badSum = clone(QUEUE_OBJ);
  badSum.summary.benchmarkDeltaRecoverySteps = 7;
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(badSum, 'contractDigest')),
    { ok: false, reason: 'SUMMARY_INCONSISTENT' },
  );

  // Self-consistent forged stateDigest -> LIVE_QUEUE_REPLAY_MISMATCH
  const forgedLive = clone(QUEUE_OBJ);
  forgedLive.bidirectionalOnlineGate.senderOutageTrace.stateDigest = 'e'.repeat(64);
  forgedLive.bidirectionalOnlineGate = await reSign(forgedLive.bidirectionalOnlineGate, 'gateDigest');
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(forgedLive, 'contractDigest')),
    { ok: false, reason: 'LIVE_QUEUE_REPLAY_MISMATCH' },
  );

  // Extra keys (top-level & nested) refused
  const extraTop = clone(QUEUE_OBJ);
  extraTop.extraField = 'unexpected';
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(extraTop, 'contractDigest')),
    { ok: false, reason: 'QUEUE_BOUNDARY_VIOLATION' },
  );
  const extraNested = clone(QUEUE_OBJ);
  extraNested.bidirectionalOnlineGate.senderOutageTrace.extraField = 1;
  extraNested.bidirectionalOnlineGate = await reSign(extraNested.bidirectionalOnlineGate, 'gateDigest');
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(extraNested, 'contractDigest')),
    { ok: false, reason: 'BIDIRECTIONAL_GATE_VIOLATION' },
  );

  // NaN / Infinity / -Infinity / BigInt / non-plain prototype / prototype-pollution keys
  for (const badNum of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    const withBadNum = clone(QUEUE_OBJ);
    withBadNum.benchmarkDelayHorizonLaw.constantDeltaFaultStep = badNum;
    assert.deepEqual(await verifyMarsQueueSchedulingAndDelayHorizonPacket(withBadNum), {
      ok: false,
      reason: 'INVALID_PACKET',
    });
  }
  assert.deepEqual(await verifyMarsQueueSchedulingAndDelayHorizonPacket({ ...clone(QUEUE_OBJ), seed: 7n }), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
  assert.deepEqual(await verifyMarsQueueSchedulingAndDelayHorizonPacket(Object.create(QUEUE_OBJ)), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
  for (const protoKey of ['__proto__', 'constructor', 'prototype']) {
    const polluted = clone(QUEUE_OBJ);
    Object.defineProperty(polluted, protoKey, { value: {}, enumerable: true, configurable: true, writable: true });
    assert.deepEqual(await verifyMarsQueueSchedulingAndDelayHorizonPacket(polluted), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
  }

  // Pretty-printed oversize (>= 16384 B) -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(QUEUE_OBJ);
  for (let i = 0; i < 16; i += 1) {
    prettyBloat.granularityEquivalenceProofs.push(clone(QUEUE_OBJ.granularityEquivalenceProofs[0]));
  }
  assert.ok(Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8') >= MAX_PACKET_BYTES);
  assert.deepEqual(
    await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(prettyBloat, 'contractDigest')),
    { ok: false, reason: 'PAYLOAD_TOO_LARGE' },
  );
});

test('W13 zero-exemption hygiene, code-unit sorting, min-of-5 < 50 ms ReDoS bound, and full negative security vector refusal', async () => {
  const vectors = getWave8NegativeSecurityVectors();
  assert.equal(vectors.coreTokens.length, 14);

  const wave13Src = fs.readFileSync(new URL('../contract/wave13-contracts.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(wave13Src, /\.localeCompare\s*\(/, 'wave13-contracts.mjs must use code-unit sorting only');
  assert.equal(compareCodeUnits('A', 'a'), -1);

  // Zero matches across BOTH new contracts and ALL new Wave 13 files (zero exemptions!)
  const wave13Files = [
    ['contract/task-approval-authority-and-state-machine-packet.json', AUTH_RAW],
    ['contract/queue-scheduling-and-delay-horizon-packet.json', QUEUE_RAW],
    ['contract/wave13-contracts.mjs', wave13Src],
    [
      'contract/make-task-approval-authority-and-state-machine-packet.mjs',
      fs.readFileSync(
        new URL('../contract/make-task-approval-authority-and-state-machine-packet.mjs', import.meta.url),
        'utf8',
      ),
    ],
    [
      'contract/make-queue-scheduling-and-delay-horizon-packet.mjs',
      fs.readFileSync(
        new URL('../contract/make-queue-scheduling-and-delay-horizon-packet.mjs', import.meta.url),
        'utf8',
      ),
    ],
    ['tests/wave13-contracts.test.mjs', fs.readFileSync(new URL('./wave13-contracts.test.mjs', import.meta.url), 'utf8')],
  ];
  for (const [label, raw] of wave13Files) {
    assert.doesNotMatch(raw, STRICT_WAVE8_FORBIDDEN_SCAN_RE, `${label} must have 0 forbidden matches`);
    assert.doesNotMatch(raw, STRICT_WAVE8_PARKED_SCAN_RE, `${label} must have 0 parked-trio matches`);
    assert.doesNotMatch(raw, STRICT_SECRET_SCAN_RE, `${label} must have 0 secret matches`);
  }

  assert.doesNotThrow(() => assertStrictWave8Hygiene(AUTH_OBJ));
  assert.doesNotThrow(() => assertStrictWave8Hygiene(QUEUE_OBJ));

  // Non-canonical numeric array own properties fail closed
  for (const badIndex of ['01', '00', '4294967295']) {
    const arr = ['benign'];
    arr[badIndex] = vectors.coreTokens[0];
    assert.throws(() => assertNoRuleZeroKeys(arr, { allowSafeBoundaryBools: false }), /RULE_ZERO_FORBIDDEN_KEY/);
    assert.throws(() => assertStrictWave8Hygiene({ items: arr }), /RULE_ZERO_FORBIDDEN_KEY/);
  }

  // Deterministic min-of-5 ReDoS bound < 50 ms for contended CI stability on 32k pathological payloads
  for (const payload of ['A'.repeat(32000) + '!', '_'.repeat(32000), 'aA'.repeat(8000)]) {
    const bestMs = minOfFiveMs(() => assertStrictWave8Hygiene({ note: payload }));
    assert.ok(bestMs < 50, `expected O(N) hygiene scan min-of-5 < 50ms, best was ${bestMs.toFixed(2)}ms`);
  }

  // Every negative security vector (including legacy boundary keys) fails closed on both builders & both verifiers
  const allVectors = [
    ...vectors.coreTokens,
    ...vectors.obfuscatedVectors,
    ...vectors.parkedVectors,
    ...vectors.legacyBoundaryKeys,
    ...vectors.secretVectors,
  ];
  for (const vec of allVectors) {
    await assert.rejects(
      buildMarsTaskApprovalAuthorityAndStateMachinePacket({ ...CONSENT_OK, [vec]: 'x' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsQueueSchedulingAndDelayHorizonPacket(PYTHON_BENCHMARK_LF, { ...CONSENT_OK, [vec]: 'x' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsTaskApprovalAuthorityAndStateMachinePacket({ ...CONSENT_OK, nested: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );
    await assert.rejects(
      buildMarsQueueSchedulingAndDelayHorizonPacket(PYTHON_BENCHMARK_LF, {
        ...CONSENT_OK,
        nested: [[['ok', vec]]],
      }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );

    const aPoisonKey = { ...clone(AUTH_OBJ), [vec]: false };
    assert.deepEqual(
      await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(aPoisonKey, 'contractDigest')),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_KEY' },
    );
    const qPoisonKey = { ...clone(QUEUE_OBJ), [vec]: false };
    assert.deepEqual(
      await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(qPoisonKey, 'contractDigest')),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_KEY' },
    );
    const aPoisonVal = clone(AUTH_OBJ);
    aPoisonVal.targetSystem = `marker-${vec}`;
    assert.deepEqual(
      await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(await reSign(aPoisonVal, 'contractDigest')),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_VALUE' },
    );
    const qPoisonVal = clone(QUEUE_OBJ);
    qPoisonVal.targetSystem = `marker-${vec}`;
    assert.deepEqual(
      await verifyMarsQueueSchedulingAndDelayHorizonPacket(await reSign(qPoisonVal, 'contractDigest')),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_VALUE' },
    );
  }
});

test('W13 STOP supremacy, consent gate, camelCase/snake_case/NFKD escalation guards, and prototype locks hold on both builders', async () => {
  for (const badConsent of [undefined, {}, { consentGranted: false, humanStopActive: false }, { consentGranted: 'true' }]) {
    await assert.rejects(buildMarsTaskApprovalAuthorityAndStateMachinePacket(badConsent), /CONSENT_REQUIRED/);
    await assert.rejects(
      buildMarsQueueSchedulingAndDelayHorizonPacket(PYTHON_BENCHMARK_LF, badConsent),
      /CONSENT_REQUIRED/,
    );
  }

  for (const stopOpts of [
    { consentGranted: true, humanStopActive: true },
    { consentGranted: false, humanStopActive: true },
    { consentGranted: true, human_stop_active: true },
    { consentGranted: false, human_stop_active: true },
  ]) {
    await assert.rejects(buildMarsTaskApprovalAuthorityAndStateMachinePacket(stopOpts), /HUMAN_STOP_ACTIVE/);
    await assert.rejects(
      buildMarsQueueSchedulingAndDelayHorizonPacket(PYTHON_BENCHMARK_LF, stopOpts),
      /HUMAN_STOP_ACTIVE/,
    );
  }

  for (const badEscalation of [
    { ...CONSENT_OK, readonlyContract: false },
    { ...CONSENT_OK, readonly_contract: false },
    { ...CONSENT_OK, offlineDeterministic: false },
    { ...CONSENT_OK, offline_deterministic: false },
    { ...CONSENT_OK, defaultOff: false },
    { ...CONSENT_OK, default_off: false },
    { ...CONSENT_OK, stopRequired: false },
    { ...CONSENT_OK, stop_required: false },
    { ...CONSENT_OK, humanOverrideRequired: false },
    { ...CONSENT_OK, human_override_required: false },
    { ...CONSENT_OK, nonCommercial: false },
    { ...CONSENT_OK, non_commercial: false },
    { ...CONSENT_OK, controlsHabitat: true },
    { ...CONSENT_OK, grants_authority: true },
    { ...CONSENT_OK, advisoryOnly: false },
    { ...CONSENT_OK, advisory_only: false },
    { ...CONSENT_OK, statisticalProofClaimed: true },
    { ...CONSENT_OK, statistical_proof_claimed: true },
    { ...CONSENT_OK, ['s\u200BtatisticalProofClaimed']: true },
  ]) {
    await assert.rejects(
      buildMarsTaskApprovalAuthorityAndStateMachinePacket(badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
    await assert.rejects(
      buildMarsQueueSchedulingAndDelayHorizonPacket(PYTHON_BENCHMARK_LF, badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
  }

  const protoOpts = Object.create({ consentGranted: true, humanStopActive: false });
  await assert.rejects(buildMarsTaskApprovalAuthorityAndStateMachinePacket(protoOpts), /INVALID_OPTIONS/);
  await assert.rejects(
    buildMarsQueueSchedulingAndDelayHorizonPacket(PYTHON_BENCHMARK_LF, protoOpts),
    /INVALID_OPTIONS/,
  );

  const nullProtoOk = Object.assign(Object.create(null), { consentGranted: true, humanStopActive: false });
  const aOk = await buildMarsTaskApprovalAuthorityAndStateMachinePacket(nullProtoOk);
  const qOk = await buildMarsQueueSchedulingAndDelayHorizonPacket(PYTHON_BENCHMARK_LF, nullProtoOk);
  assert.equal((await verifyMarsTaskApprovalAuthorityAndStateMachinePacket(aOk)).ok, true);
  assert.equal((await verifyMarsQueueSchedulingAndDelayHorizonPacket(qOk)).ok, true);
});

test('W13 unified verifier CLI (18+ contracts), CI workflow, UI wiring, and served JS syntax checks pass cleanly', async () => {
  const report = await verifyAllContracts();
  assert.equal(report.ok, true);
  assert.ok(report.contractCount >= 18);
  assert.deepEqual(report.failures, []);

  const stdout = execFileSync(process.execPath, ['contract/verify-contracts.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, true);
  assert.ok(parsed.contractCount >= 18);
  assert.deepEqual(
    parsed.results.slice(0, 18).map(r => r.file),
    [
      'contract/fixture-seed-7.json',
      'contract/fixture-adversarial-seeds.json',
      'contract/benchmark-summary.json',
      'contract/core-schedule-packet.json',
      'contract/pow-evidence-packet.json',
      'contract/decision-trace-matrix.json',
      'contract/mycelium-spore-packet.json',
      'contract/neura-calibration-bundle.json',
      'contract/blackout-replay-packet.json',
      'contract/human-intent-recommendation-packet.json',
      'contract/colony-resource-conservation-packet.json',
      'contract/seed-robustness-invariants-packet.json',
      'contract/fail-closed-guard-rejection-packet.json',
      'contract/cooperative-cost-efficiency-packet.json',
      'contract/event-ledger-window-and-sequence-packet.json',
      'contract/evidence-conflict-and-knowledge-lifecycle-packet.json',
      'contract/task-approval-authority-and-state-machine-packet.json',
      'contract/queue-scheduling-and-delay-horizon-packet.json',
    ],
  );
  assert.ok(parsed.results.every(r => r.lfOnly && r.underCap && r.reproducible && r.immutableOk && r.verifyOk));

  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const cssSrc = fs.readFileSync(new URL('../style.css', import.meta.url), 'utf8');
  const ciYml = fs.readFileSync(new URL('../.github/workflows/tests.yml', import.meta.url), 'utf8');

  assert.match(
    html,
    /<a href="\.\/contract\/task-approval-authority-and-state-machine-packet\.json" target="_blank" rel="noopener noreferrer">/,
  );
  assert.match(
    html,
    /<a href="\.\/contract\/queue-scheduling-and-delay-horizon-packet\.json" target="_blank" rel="noopener noreferrer">/,
  );
  assert.match(
    html,
    /<option\s+value="task-approval-authority">mars\.task-approval-authority-and-state-machine-packet\.v1/,
  );
  assert.match(
    html,
    /<option\s+value="queue-scheduling-delay">mars\.queue-scheduling-and-delay-horizon-packet\.v1/,
  );
  assert.match(html, /(?:18|20|22|24|26) VERIFIED STATIC CONTRACTS/);
  assert.doesNotMatch(html, /\bon[a-z]+\s*=/i);

  // Mobile 390x844 overflow protection intact on #export-format select & contract badges/links
  assert.match(cssSrc, /\.contract-field select\{[^}]*max-width:100%[^}]*min-width:0[^}]*text-overflow:ellipsis/);
  assert.match(cssSrc, /\.contract-badges \.pill\{[^}]*max-width:100%[^}]*overflow-wrap:anywhere/);

  assert.match(appSrc, /\bbuildMarsTaskApprovalAuthorityAndStateMachinePacket\b/);
  assert.match(appSrc, /\bbuildMarsQueueSchedulingAndDelayHorizonPacket\b/);
  assert.match(
    appSrc,
    /format==='task-approval-authority'[\s\S]*buildMarsTaskApprovalAuthorityAndStateMachinePacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  assert.match(
    appSrc,
    /format==='queue-scheduling-delay'[\s\S]*buildMarsQueueSchedulingAndDelayHorizonPacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  // exportSummary must remain textContent-only (no innerHTML inside exportSummary)
  const exportFnMatch = appSrc.match(/async function exportSummary\(\)\{[\s\S]*?\n\}/);
  assert.ok(exportFnMatch, 'exportSummary function found');
  assert.doesNotMatch(exportFnMatch[0], /\binnerHTML\b/);

  // Served UI module syntax validation: node --check + vm.Script parse check on module body
  for (const modPath of ['app.mjs', 'engine.mjs', 'summary.mjs', 'contract/wave13-contracts.mjs']) {
    execFileSync(process.execPath, ['--check', modPath], { cwd: REPO_ROOT });
  }
  const appBodyOnly = appSrc.replace(/^\s*import\s[^\n]*\n/gm, '');
  assert.doesNotThrow(() => new vm.Script(appBodyOnly, { filename: 'app.mjs' }));

  assert.match(
    ciYml,
    /node contract\/make-task-approval-authority-and-state-machine-packet\.mjs \| diff - contract\/task-approval-authority-and-state-machine-packet\.json/,
  );
  assert.match(
    ciYml,
    /node contract\/make-queue-scheduling-and-delay-horizon-packet\.mjs \| diff - contract\/queue-scheduling-and-delay-horizon-packet\.json/,
  );
  assert.match(ciYml, /Verify all (?:18|20|22|24|26) static JSON contracts/);
  assert.match(ciYml, /node contract\/verify-contracts\.mjs/);
});
