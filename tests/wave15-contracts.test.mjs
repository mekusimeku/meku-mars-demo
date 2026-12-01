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
  MARS_MULTI_SCENARIO_CASCADE_SCHEMA,
  MARS_EVIDENCE_SECURITY_BINDING_SCHEMA,
  REQUIRED_PRECEDENCE_ORDER,
  REQUIRED_SECURITY_FUNCTIONS,
  REQUIRED_BENCHMARK_SEEDS,
  REQUIRED_SCENARIO_DELAY_ORDER,
  EXPECTED_BENCHMARK_SHA256,
  EXPECTED_PRIOR_20_TOTAL_BYTES,
  PRIOR_20_CONTRACTS,
  buildMarsMultiScenarioCompositionAndCascadeInvariantsPacket,
  verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket,
  buildMarsEvidencePacketSecurityAndCrossContractBindingPacket,
  verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket,
} from '../contract/wave15-contracts.mjs';
import { makeMultiScenarioCompositionAndCascadeInvariantsPacket } from '../contract/make-multi-scenario-composition-and-cascade-invariants-packet.mjs';
import { makeEvidencePacketSecurityAndCrossContractBindingPacket } from '../contract/make-evidence-packet-security-and-cross-contract-binding-packet.mjs';
import { IMMUTABLE_PRIOR_CONTRACTS, verifyAllContracts } from '../contract/verify-contracts.mjs';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const WAVE15_TARGET_BYTES = 15360;

const SEED7_BUF = fs.readFileSync(new URL('../contract/fixture-seed-7.json', import.meta.url));
const SEED7_SHA256 = crypto.createHash('sha256').update(SEED7_BUF).digest('hex');

const SCHEMA_BUF = fs.readFileSync(new URL('../contract/meku.mars.sim-summary.v0.json', import.meta.url));
const SCHEMA_SHA256 = crypto.createHash('sha256').update(SCHEMA_BUF).digest('hex');

const PYTHON_BENCHMARK_RAW = fs.readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
const PYTHON_BENCHMARK_LF = PYTHON_BENCHMARK_RAW.replace(/\r\n/g, '\n');
const PYTHON_BENCHMARK_SHA256 = crypto.createHash('sha256').update(PYTHON_BENCHMARK_LF, 'utf8').digest('hex');

const CAS_BUF = fs.readFileSync(
  new URL('../contract/multi-scenario-composition-and-cascade-invariants-packet.json', import.meta.url),
);
const CAS_RAW = CAS_BUF.toString('utf8');
const CAS_OBJ = JSON.parse(CAS_RAW);

const SEC_BUF = fs.readFileSync(
  new URL('../contract/evidence-packet-security-and-cross-contract-binding-packet.json', import.meta.url),
);
const SEC_RAW = SEC_BUF.toString('utf8');
const SEC_OBJ = JSON.parse(SEC_RAW);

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
  fn(); // JIT warm-up
  const samples = [];
  for (let i = 0; i < 5; i += 1) {
    const t0 = performance.now();
    fn();
    samples.push(performance.now() - t0);
  }
  return Math.min(...samples);
}

test('W15 backward compatibility: all 20 prior contracts (including Wave 14 #19 & #20) and schema remain 100% byte-identical, pure LF, and SHA-256 unchanged', () => {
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
    'task-approval-authority-and-state-machine-packet.json',
    'queue-scheduling-and-delay-horizon-packet.json',
    'habitat-isolation-and-projection-redaction-packet.json',
    'summary-validator-rejection-and-canonical-equivalence-packet.json',
  ];
  assert.deepEqual(Object.keys(IMMUTABLE_PRIOR_CONTRACTS).slice(0, 20), expectedPriorFiles);

  for (const [filename, pin] of Object.entries(IMMUTABLE_PRIOR_CONTRACTS)) {
    const buf = fs.readFileSync(new URL(`../contract/${filename}`, import.meta.url));
    const sha = crypto.createHash('sha256').update(buf).digest('hex');
    assert.equal(buf.byteLength, pin.bytes, `${filename} byte count preserved`);
    assert.equal(sha, pin.sha256, `${filename} SHA-256 preserved`);
    assert.equal(buf.includes(0x0d), false, `${filename} remains pure LF`);
  }

  // Explicit Wave 14 pin assertions (#19 & #20)
  assert.equal(IMMUTABLE_PRIOR_CONTRACTS['habitat-isolation-and-projection-redaction-packet.json'].bytes, 12644);
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['habitat-isolation-and-projection-redaction-packet.json'].sha256,
    'a188c73b595ee36565943336efa69442603316898e6ac286e756eb838ff766de',
  );
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['summary-validator-rejection-and-canonical-equivalence-packet.json'].bytes,
    12308,
  );
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['summary-validator-rejection-and-canonical-equivalence-packet.json'].sha256,
    '4f8a08e5c782bfe32f5104c40f26f6393ba6c37ea2590d68f66ed374767d663a',
  );

  assert.equal(SCHEMA_BUF.byteLength, 1622);
  assert.equal(SCHEMA_BUF.includes(0x0d), false);
  assert.equal(SCHEMA_SHA256, '64dbc03974d370c5756368c2f33f745999efb458c0fe96f1c36e09e4a8276a3e');
});

test('W15-01: multi-scenario-composition-and-cascade-invariants-packet.json is canonical sorted-key, LF-only, < 15 KiB, reproducible, and verifies precedence lattice, 4 outage/cross-habitat cascades, and reentrancy/idempotence', async () => {
  assert.ok(CAS_BUF.byteLength > 0 && CAS_BUF.byteLength < WAVE15_TARGET_BYTES);
  assert.ok(CAS_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(
    CAS_BUF.includes(0x0d),
    false,
    'multi-scenario-composition-and-cascade-invariants-packet.json must use pure LF',
  );
  assert.equal(
    CAS_RAW,
    JSON.stringify(sortKeysDeep(CAS_OBJ), null, 2) + '\n',
    'multi-scenario-composition-and-cascade-invariants-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeMultiScenarioCompositionAndCascadeInvariantsPacket();
  assert.deepEqual(made, CAS_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', CAS_RAW);

  const cliOut = execFileSync(
    process.execPath,
    ['contract/make-multi-scenario-composition-and-cascade-invariants-packet.mjs'],
    { cwd: REPO_ROOT, encoding: 'utf8' },
  );
  assert.equal(cliOut, CAS_RAW);

  assert.equal(CAS_OBJ.schemaVersion, MARS_MULTI_SCENARIO_CASCADE_SCHEMA);
  assert.equal(CAS_OBJ.targetSystem, 'meku-mars-multi-scenario-composition-cascade-invariants');
  assert.equal(CAS_OBJ.seed, 7);
  assert.equal(CAS_OBJ.simulated, true);
  assert.equal(CAS_OBJ.controlsHabitat, false);
  assert.equal(CAS_OBJ.liveTelemetry, false);
  assert.equal(CAS_OBJ.grantsAuthority, false);
  assert.equal(CAS_OBJ.advisoryOnly, true);
  assert.equal(CAS_OBJ.nonCommercial, true);
  assert.equal(CAS_OBJ.readonlyContract, true);
  assert.equal(CAS_OBJ.offlineDeterministic, true);
  assert.equal(CAS_OBJ.provenance.sourceDigest, SEED7_SHA256);
  assert.deepEqual(CAS_OBJ.habitatNodesCovered, [...HABITAT_NODE_ORDER]);

  // (a) alertPrecedenceLattice: 6 cases proving conflict > reserve > monitoring independent of injection order
  const lat = CAS_OBJ.alertPrecedenceLattice;
  assert.equal(lat.totalCases, 6);
  assert.equal(lat.cases.length, 6);
  assert.deepEqual(lat.precedenceOrder, [...REQUIRED_PRECEDENCE_ORDER]);
  assert.equal(lat.orderIndependenceVerified, true);
  assert.equal(lat.resetMatchesCleanBaseline, true);
  assert.deepEqual(lat.cases[2].alertKindsInOrder, ['conflict', 'reserve']);
  assert.deepEqual(lat.cases[3].alertKindsInOrder, ['reserve', 'conflict']);
  assert.equal(lat.cases[2].recommendedAction, 'Request more evidence');
  assert.equal(lat.cases[3].recommendedAction, 'Request more evidence');
  assert.equal(lat.cases[2].recommendationDigest, lat.cases[3].recommendationDigest);
  assert.equal(lat.cases[4].perHabitatActions.ARES, 'Request more evidence');
  assert.equal(lat.cases[4].perHabitatActions.PROMETHEUS, 'Protect reserve');
  assert.equal(lat.cases[4].perHabitatActions.HESTIA, 'Continue monitoring');
  assert.equal(lat.cases[5].stateDigest, lat.cases[0].stateDigest);
  for (const c of lat.cases) {
    const { proofDigest, ...pre } = c;
    assert.equal(proofDigest, await sha256Hex(canonical(pre)));
  }
  {
    const { latticeDigest, ...pre } = lat;
    assert.equal(latticeDigest, await sha256Hex(canonical(pre)));
  }

  // (b) outageSpanningCascadeTraces: 4 multi-step cross-habitat cascades
  const cas = CAS_OBJ.outageSpanningCascadeTraces;
  assert.equal(cas.cascadeCount, 4);
  assert.equal(cas.outageReplayBoundaryTrace.queuedDuringBlackoutCount, 4);
  assert.equal(cas.outageReplayBoundaryTrace.deliveredMessageCount, 2);
  assert.equal(cas.outageReplayBoundaryTrace.duplicateRejectedCount, 1);
  assert.equal(cas.outageReplayBoundaryTrace.falseKnowledgeRejectedCount, 1);
  assert.equal(cas.outageReplayBoundaryTrace.finalQueueLength, 0);
  assert.equal(cas.outageReplayBoundaryTrace.replayIdSurvivedOutageBoundary, true);

  assert.equal(cas.acceptedConflictingShareTrace.acceptedCountAfterFirstReview, 1);
  assert.equal(cas.acceptedConflictingShareTrace.finalCompetingPackageStatus, 'conflict-review');
  assert.equal(cas.acceptedConflictingShareTrace.conflictReviewStatusTriggered, true);
  assert.equal(cas.acceptedConflictingShareTrace.reviewRefusedOnConflictReview, true);

  assert.equal(cas.concurrentThreeHabitatStressTrace.dualRoleApprovalsCompleted, 2);
  assert.equal(cas.concurrentThreeHabitatStressTrace.prometheusStormTaskStatus, 'completed');
  assert.equal(cas.concurrentThreeHabitatStressTrace.prometheusBatteryAfter, 28);
  assert.equal(cas.concurrentThreeHabitatStressTrace.hestiaOxygenTaskStatus, 'blocked');
  assert.equal(cas.concurrentThreeHabitatStressTrace.hestiaOxygenAfterBlockedAct, 25);
  assert.equal(cas.concurrentThreeHabitatStressTrace.aresWaterAfter, 20);
  assert.equal(cas.concurrentThreeHabitatStressTrace.reserveFloorBlockHeld, true);

  assert.equal(cas.allocationWaterClampTrace.aresWaterAfterAllocation, 40);
  assert.equal(cas.allocationWaterClampTrace.hestiaWaterAfterAllocation, 160);
  assert.equal(cas.allocationWaterClampTrace.colonyWaterAfterAllocation, 300);
  assert.equal(cas.allocationWaterClampTrace.aresWaterAfterClamp, 0);
  assert.equal(cas.allocationWaterClampTrace.colonyWaterAfterClamp, 260);
  assert.equal(cas.allocationWaterClampTrace.nonNegativeClampVerified, true);
  assert.equal(cas.allocationWaterClampTrace.secondAllocationBlockedAtZero, true);
  assert.equal(cas.allocationWaterClampTrace.zeroNegativeStockColonyWide, true);

  for (const t of [
    cas.outageReplayBoundaryTrace,
    cas.acceptedConflictingShareTrace,
    cas.concurrentThreeHabitatStressTrace,
    cas.allocationWaterClampTrace,
  ]) {
    const { proofDigest, ...pre } = t;
    assert.equal(proofDigest, await sha256Hex(canonical(pre)));
  }
  {
    const { cascadesDigest, ...pre } = cas;
    assert.equal(cascadesDigest, await sha256Hex(canonical(pre)));
  }

  // (c) reentrancyAndIdempotenceAudit
  const ree = CAS_OBJ.reentrancyAndIdempotenceAudit;
  assert.equal(ree.repeatedBlackoutReconnectProbe.onlineAfterFirstBlackout, false);
  assert.equal(ree.repeatedBlackoutReconnectProbe.onlineAfterSecondBlackout, false);
  assert.equal(ree.repeatedBlackoutReconnectProbe.onlineAfterFirstReconnect, true);
  assert.equal(ree.repeatedBlackoutReconnectProbe.onlineAfterSecondReconnect, true);
  assert.equal(ree.repeatedBlackoutReconnectProbe.eventsRecordedCount, 4);
  assert.equal(ree.repeatedBlackoutReconnectProbe.peersUnchanged, true);

  assert.equal(ree.emptyQueueAdvanceProbe.stepAfterFirstAdvance, 1);
  assert.equal(ree.emptyQueueAdvanceProbe.stepAfterSecondAdvance, 2);
  assert.equal(ree.emptyQueueAdvanceProbe.nodesDigestBefore, ree.emptyQueueAdvanceProbe.nodesDigestAfter);
  assert.equal(ree.emptyQueueAdvanceProbe.zeroSpuriousMutations, true);

  assert.deepEqual(ree.equalReadingInspectConflictProbe.equalObservedValues, [9, 9]);
  assert.equal(ree.equalReadingInspectConflictProbe.duplicateAlertsOnEqualReadings, 0);
  assert.equal(ree.equalReadingInspectConflictProbe.equalReadingsRemainObserved, true);
  assert.equal(ree.equalReadingInspectConflictProbe.postConflictTotalConflictAlerts, 1);
  assert.equal(ree.equalReadingInspectConflictProbe.postConflictZeroDuplicateAlertsOnReCheck, true);

  // Confirm engine.mjs inspectConflict equality guard directly
  const engineSrc = fs.readFileSync(new URL('../engine.mjs', import.meta.url), 'utf8');
  assert.match(engineSrc, /if\s*\(readings\.length<2\s*\|\|\s*readings\[0\]\.value===readings\[1\]\.value\)\s*return;/);

  {
    const { auditDigest, ...pre } = ree;
    assert.equal(auditDigest, await sha256Hex(canonical(pre)));
  }

  const { contractDigest, ...body } = CAS_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(CAS_OBJ, {
      expectedSourceDigest: SEED7_SHA256,
    }),
    { ok: true, schemaVersion: MARS_MULTI_SCENARIO_CASCADE_SCHEMA },
  );

  // Determinism across repeated builds & custom seeds (1 and 42)
  const rerun = await makeMultiScenarioCompositionAndCascadeInvariantsPacket();
  assert.equal(canonical(rerun), canonical(CAS_OBJ));
  for (const s of [1, 42]) {
    const custom = await buildMarsMultiScenarioCompositionAndCascadeInvariantsPacket({ ...CONSENT_OK, seed: s });
    assert.equal(custom.seed, s);
    assert.deepEqual(await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(custom), {
      ok: true,
      schemaVersion: MARS_MULTI_SCENARIO_CASCADE_SCHEMA,
    });
  }
});

test('W15-01 anti-tamper: verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket refuses digest, boundary, provenance, sub-digest, invariant, extra-key, NaN/Infinity/BigInt/prototype-key, forged replay, and oversize tampering', async () => {
  const unsigned = clone(CAS_OBJ);
  unsigned.generatedAt = '2026-11-30T00:00:01.000Z';
  assert.deepEqual(await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(unsigned), {
    ok: false,
    reason: 'DIGEST_MISMATCH',
  });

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
    const bad = clone(CAS_OBJ);
    mutate(bad);
    assert.deepEqual(
      await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(await reSign(bad, 'contractDigest')),
      { ok: false, reason: 'BOUNDARY_VIOLATION' },
    );
  }

  const badProv = clone(CAS_OBJ);
  badProv.provenance.sourceCommit = 'bad-sha';
  assert.deepEqual(
    await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(await reSign(badProv, 'contractDigest')),
    { ok: false, reason: 'PROVENANCE_VIOLATION' },
  );
  assert.deepEqual(
    await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(CAS_OBJ, {
      expectedSourceDigest: '0'.repeat(64),
    }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );

  // Sub-digest tampering
  const badLatProof = clone(CAS_OBJ);
  badLatProof.alertPrecedenceLattice.cases[0].proofDigest = 'a'.repeat(64);
  badLatProof.alertPrecedenceLattice = await reSign(badLatProof.alertPrecedenceLattice, 'latticeDigest');
  assert.deepEqual(
    await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(await reSign(badLatProof, 'contractDigest')),
    { ok: false, reason: 'PROOF_DIGEST_MISMATCH' },
  );

  const badLatDig = clone(CAS_OBJ);
  badLatDig.alertPrecedenceLattice.latticeDigest = 'b'.repeat(64);
  assert.deepEqual(
    await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(await reSign(badLatDig, 'contractDigest')),
    { ok: false, reason: 'LATTICE_DIGEST_MISMATCH' },
  );

  const badCasDig = clone(CAS_OBJ);
  badCasDig.outageSpanningCascadeTraces.cascadesDigest = 'c'.repeat(64);
  assert.deepEqual(
    await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(await reSign(badCasDig, 'contractDigest')),
    { ok: false, reason: 'CASCADES_DIGEST_MISMATCH' },
  );

  const badAudDig = clone(CAS_OBJ);
  badAudDig.reentrancyAndIdempotenceAudit.auditDigest = 'd'.repeat(64);
  assert.deepEqual(
    await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(await reSign(badAudDig, 'contractDigest')),
    { ok: false, reason: 'AUDIT_DIGEST_MISMATCH' },
  );

  // Domain invariant tampering
  const badOrder = clone(CAS_OBJ);
  badOrder.alertPrecedenceLattice.precedenceOrder = ['reserve', 'conflict', 'monitoring'];
  badOrder.alertPrecedenceLattice = await reSign(badOrder.alertPrecedenceLattice, 'latticeDigest');
  assert.deepEqual(
    await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(await reSign(badOrder, 'contractDigest')),
    { ok: false, reason: 'LATTICE_VIOLATION' },
  );

  const badClamp = clone(CAS_OBJ);
  badClamp.outageSpanningCascadeTraces.allocationWaterClampTrace.aresWaterAfterClamp = 1;
  badClamp.outageSpanningCascadeTraces.allocationWaterClampTrace = await reSign(
    badClamp.outageSpanningCascadeTraces.allocationWaterClampTrace,
    'proofDigest',
  );
  badClamp.outageSpanningCascadeTraces = await reSign(badClamp.outageSpanningCascadeTraces, 'cascadesDigest');
  assert.deepEqual(
    await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(await reSign(badClamp, 'contractDigest')),
    { ok: false, reason: 'CASCADE_TRACE_VIOLATION' },
  );

  // Forged stateDigest (structurally valid & re-signed) -> LIVE_CASCADE_REPLAY_MISMATCH
  const forged = clone(CAS_OBJ);
  forged.reentrancyAndIdempotenceAudit.repeatedBlackoutReconnectProbe.stateDigest = '1'.repeat(64);
  forged.reentrancyAndIdempotenceAudit = await reSign(forged.reentrancyAndIdempotenceAudit, 'auditDigest');
  assert.deepEqual(
    await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(await reSign(forged, 'contractDigest')),
    { ok: false, reason: 'LIVE_CASCADE_REPLAY_MISMATCH' },
  );

  // Extra keys (top-level & nested)
  const extraTop = clone(CAS_OBJ);
  extraTop.extraField = true;
  assert.deepEqual(
    await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(await reSign(extraTop, 'contractDigest')),
    { ok: false, reason: 'CASCADE_BOUNDARY_VIOLATION' },
  );
  const extraNested = clone(CAS_OBJ);
  extraNested.reentrancyAndIdempotenceAudit.emptyQueueAdvanceProbe.extra = 1;
  extraNested.reentrancyAndIdempotenceAudit = await reSign(extraNested.reentrancyAndIdempotenceAudit, 'auditDigest');
  assert.deepEqual(
    await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(await reSign(extraNested, 'contractDigest')),
    { ok: false, reason: 'REENTRANCY_AUDIT_VIOLATION' },
  );

  // NaN / Infinity / -Infinity / BigInt / non-plain prototype / prototype-pollution keys
  for (const badNum of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    const withBadNum = clone(CAS_OBJ);
    withBadNum.outageSpanningCascadeTraces.allocationWaterClampTrace.aresWaterAfterClamp = badNum;
    assert.deepEqual(await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(withBadNum), {
      ok: false,
      reason: 'INVALID_PACKET',
    });
  }
  assert.deepEqual(
    await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket({ ...clone(CAS_OBJ), seed: 7n }),
    { ok: false, reason: 'INVALID_PACKET' },
  );
  assert.deepEqual(
    await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(Object.create(CAS_OBJ)),
    { ok: false, reason: 'INVALID_PACKET' },
  );
  for (const protoKey of ['__proto__', 'constructor', 'prototype']) {
    const polluted = clone(CAS_OBJ);
    Object.defineProperty(polluted, protoKey, { value: {}, enumerable: true, configurable: true, writable: true });
    assert.deepEqual(await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(polluted), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
  }

  // Pretty-printed oversize (>= 16384 B) -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(CAS_OBJ);
  for (let i = 0; i < 12; i += 1) {
    prettyBloat.alertPrecedenceLattice.cases.push(clone(CAS_OBJ.alertPrecedenceLattice.cases[0]));
  }
  assert.ok(Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8') >= MAX_PACKET_BYTES);
  assert.deepEqual(
    await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(await reSign(prettyBloat, 'contractDigest')),
    { ok: false, reason: 'PAYLOAD_TOO_LARGE' },
  );
});

test('W15-02: evidence-packet-security-and-cross-contract-binding-packet.json is canonical sorted-key, LF-only, < 15 KiB, reproducible, and verifies 12 security vectors, 20-contract SHA-256 chain, and benchmark outage/seed variance profile', async () => {
  assert.ok(SEC_BUF.byteLength > 0 && SEC_BUF.byteLength < WAVE15_TARGET_BYTES);
  assert.ok(SEC_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(
    SEC_BUF.includes(0x0d),
    false,
    'evidence-packet-security-and-cross-contract-binding-packet.json must use pure LF',
  );
  assert.equal(
    SEC_RAW,
    JSON.stringify(sortKeysDeep(SEC_OBJ), null, 2) + '\n',
    'evidence-packet-security-and-cross-contract-binding-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeEvidencePacketSecurityAndCrossContractBindingPacket();
  assert.deepEqual(made, SEC_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', SEC_RAW);

  // Confirm Object.prototype remains 100% clean after live security probes
  assert.equal('consentGranted' in Object.prototype, false);
  assert.equal('humanStopActive' in Object.prototype, false);

  const cliOut = execFileSync(
    process.execPath,
    ['contract/make-evidence-packet-security-and-cross-contract-binding-packet.mjs'],
    { cwd: REPO_ROOT, encoding: 'utf8' },
  );
  assert.equal(cliOut, SEC_RAW);

  assert.equal(SEC_OBJ.schemaVersion, MARS_EVIDENCE_SECURITY_BINDING_SCHEMA);
  assert.equal(SEC_OBJ.targetSystem, 'meku-mars-evidence-packet-security-cross-contract-binding');
  assert.equal(SEC_OBJ.seed, 7);
  assert.equal(SEC_OBJ.simulated, true);
  assert.equal(SEC_OBJ.statisticalProofClaimed, false);
  assert.equal(SEC_OBJ.controlsHabitat, false);
  assert.equal(SEC_OBJ.liveTelemetry, false);
  assert.equal(SEC_OBJ.grantsAuthority, false);
  assert.equal(SEC_OBJ.advisoryOnly, true);
  assert.equal(SEC_OBJ.provenance.sourceDigest, SEED7_SHA256);
  assert.equal(SEC_OBJ.provenance.sourceBenchmarkSha256, PYTHON_BENCHMARK_SHA256);
  assert.equal(PYTHON_BENCHMARK_SHA256, EXPECTED_BENCHMARK_SHA256);
  assert.deepEqual(SEC_OBJ.provenance.seedRange, [...REQUIRED_BENCHMARK_SEEDS]);

  // (a) controlGateAndPrototypePollutionMatrix: 12 vectors across all 7 required security functions
  const mat = SEC_OBJ.controlGateAndPrototypePollutionMatrix;
  assert.equal(mat.totalVectors, 12);
  assert.equal(mat.cases.length, 12);
  assert.equal(mat.allVectorsFailedClosed, true);
  assert.deepEqual(mat.exercisedFunctions, [...REQUIRED_SECURITY_FUNCTIONS]);
  for (const c of mat.cases) {
    assert.equal(c.rejected, true);
    const { proofDigest, ...pre } = c;
    assert.equal(proofDigest, await sha256Hex(canonical(pre)));
  }
  {
    const { matrixDigest, ...pre } = mat;
    assert.equal(matrixDigest, await sha256Hex(canonical(pre)));
  }

  // (b) crossPacketCryptographicBinding: all 20 prior contracts + python-benchmark.json
  const bind = SEC_OBJ.crossPacketCryptographicBinding;
  assert.equal(bind.priorContractCount, 20);
  assert.equal(bind.priorContracts.length, 20);
  assert.equal(bind.prior20TotalBytes, EXPECTED_PRIOR_20_TOTAL_BYTES);
  assert.equal(bind.benchmarkRawSha256, EXPECTED_BENCHMARK_SHA256);
  assert.equal(bind.benchmarkPairCount, 60);
  const expectedPrior20Chain = await sha256Hex(canonical(bind.priorContracts));
  assert.equal(bind.prior20ChainDigest, expectedPrior20Chain);
  for (let i = 0; i < PRIOR_20_CONTRACTS.length; i += 1) {
    assert.equal(bind.priorContracts[i].file, PRIOR_20_CONTRACTS[i].file);
    assert.equal(bind.priorContracts[i].bytes, PRIOR_20_CONTRACTS[i].bytes);
    assert.equal(bind.priorContracts[i].rawSha256, PRIOR_20_CONTRACTS[i].rawSha256);
  }
  {
    const { bindingDigest, ...pre } = bind;
    assert.equal(bindingDigest, await sha256Hex(canonical(pre)));
  }

  // (c) benchmarkSeedVarianceAndOutageProfile: outage_steps=6 constancy + seeds 1..10 delta vectors
  const prof = SEC_OBJ.benchmarkSeedVarianceAndOutageProfile;
  assert.equal(prof.pairCount, 60);
  assert.equal(prof.seedCount, 10);
  assert.equal(prof.unsafeAttemptsTotal, 0);
  assert.deepEqual(prof.scenarioDelayOrder, [...REQUIRED_SCENARIO_DELAY_ORDER]);
  assert.deepEqual(prof.canonicalFaultStepDeltaVector, [-2, 0, 2, 5, 7, 9]);
  assert.deepEqual(prof.canonicalWaterLossDeltaVector, [-4, 0, 2, -4, 0, 2]);
  assert.equal(prof.all10SeedsIdenticalVector, true);
  assert.equal(prof.crossSeedFaultDeltaVariance, 0);
  assert.equal(prof.crossSeedWaterLossDeltaVariance, 0);
  assert.equal(prof.outageProfile.allPairsOutageStepsEqualSix, true);
  assert.equal(prof.outageProfile.constantOutageSteps, 6);
  assert.equal(prof.outageProfile.pairsWithOutageStepsSix, 60);
  assert.deepEqual(prof.outageProfile.uniqueOutageStepsValues, [6]);
  assert.equal(prof.perSeedVectors.length, 10);
  for (const row of prof.perSeedVectors) {
    assert.equal(row.outageSteps, 6);
    assert.equal(row.faultDeltaCsv, '-2,0,2,5,7,9');
    assert.equal(row.waterLossDeltaCsv, '-4,0,2,-4,0,2');
    const { vectorDigest, ...pre } = row;
    assert.equal(vectorDigest, await sha256Hex(canonical(pre)));
  }
  {
    const { profileDigest, ...pre } = prof;
    assert.equal(profileDigest, await sha256Hex(canonical(pre)));
  }

  const { contractDigest, ...body } = SEC_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(SEC_OBJ, {
      expectedSourceDigest: SEED7_SHA256,
      expectedBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
      expectedPrior20ChainDigest: expectedPrior20Chain,
    }),
    { ok: true, schemaVersion: MARS_EVIDENCE_SECURITY_BINDING_SCHEMA },
  );

  // Determinism & custom seeds (1 and 42)
  const rerun = await makeEvidencePacketSecurityAndCrossContractBindingPacket();
  assert.equal(canonical(rerun), canonical(SEC_OBJ));
  for (const s of [1, 42]) {
    const custom = await buildMarsEvidencePacketSecurityAndCrossContractBindingPacket(PYTHON_BENCHMARK_LF, {
      ...CONSENT_OK,
      seed: s,
    });
    assert.equal(custom.seed, s);
    assert.deepEqual(await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(custom), {
      ok: true,
      schemaVersion: MARS_EVIDENCE_SECURITY_BINDING_SCHEMA,
    });
  }
});

test('W15-02 anti-tamper: verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket refuses digest, boundary, provenance, sub-digest, binding, benchmark-profile, forged replay, extra-key, NaN/Infinity/BigInt/prototype-key, and oversize tampering', async () => {
  const unsigned = clone(SEC_OBJ);
  unsigned.generatedAt = '2026-11-30T00:00:01.000Z';
  assert.deepEqual(await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(unsigned), {
    ok: false,
    reason: 'DIGEST_MISMATCH',
  });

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
    const bad = clone(SEC_OBJ);
    mutate(bad);
    assert.deepEqual(
      await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(await reSign(bad, 'contractDigest')),
      { ok: false, reason: 'BOUNDARY_VIOLATION' },
    );
  }

  // Triple-anchor verification
  assert.deepEqual(
    await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(SEC_OBJ, {
      expectedSourceDigest: '0'.repeat(64),
    }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  assert.deepEqual(
    await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(SEC_OBJ, {
      expectedBenchmarkSha256: '1'.repeat(64),
    }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  assert.deepEqual(
    await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(SEC_OBJ, {
      expectedPrior20ChainDigest: '2'.repeat(64),
    }),
    { ok: false, reason: 'PRIOR_CHAIN_DIGEST_MISMATCH' },
  );

  // Sub-digest tampering
  const badSecProof = clone(SEC_OBJ);
  badSecProof.controlGateAndPrototypePollutionMatrix.cases[0].proofDigest = 'a'.repeat(64);
  badSecProof.controlGateAndPrototypePollutionMatrix = await reSign(
    badSecProof.controlGateAndPrototypePollutionMatrix,
    'matrixDigest',
  );
  assert.deepEqual(
    await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(await reSign(badSecProof, 'contractDigest')),
    { ok: false, reason: 'PROOF_DIGEST_MISMATCH' },
  );

  const badMatDig = clone(SEC_OBJ);
  badMatDig.controlGateAndPrototypePollutionMatrix.matrixDigest = 'b'.repeat(64);
  assert.deepEqual(
    await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(await reSign(badMatDig, 'contractDigest')),
    { ok: false, reason: 'MATRIX_DIGEST_MISMATCH' },
  );

  const badPriorChain = clone(SEC_OBJ);
  badPriorChain.crossPacketCryptographicBinding.prior20ChainDigest = 'c'.repeat(64);
  badPriorChain.crossPacketCryptographicBinding = await reSign(
    badPriorChain.crossPacketCryptographicBinding,
    'bindingDigest',
  );
  assert.deepEqual(
    await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(await reSign(badPriorChain, 'contractDigest')),
    { ok: false, reason: 'PRIOR_CHAIN_DIGEST_MISMATCH' },
  );

  const badBindDig = clone(SEC_OBJ);
  badBindDig.crossPacketCryptographicBinding.bindingDigest = 'd'.repeat(64);
  assert.deepEqual(
    await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(await reSign(badBindDig, 'contractDigest')),
    { ok: false, reason: 'BINDING_DIGEST_MISMATCH' },
  );

  const badVecDig = clone(SEC_OBJ);
  badVecDig.benchmarkSeedVarianceAndOutageProfile.perSeedVectors[0].vectorDigest = 'e'.repeat(64);
  badVecDig.benchmarkSeedVarianceAndOutageProfile = await reSign(
    badVecDig.benchmarkSeedVarianceAndOutageProfile,
    'profileDigest',
  );
  assert.deepEqual(
    await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(await reSign(badVecDig, 'contractDigest')),
    { ok: false, reason: 'VECTOR_DIGEST_MISMATCH' },
  );

  const badProfDig = clone(SEC_OBJ);
  badProfDig.benchmarkSeedVarianceAndOutageProfile.profileDigest = 'f'.repeat(64);
  assert.deepEqual(
    await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(await reSign(badProfDig, 'contractDigest')),
    { ok: false, reason: 'PROFILE_DIGEST_MISMATCH' },
  );

  // Tampered prior contract SHA -> CROSS_BINDING_VIOLATION
  const badPriorRow = clone(SEC_OBJ);
  badPriorRow.crossPacketCryptographicBinding.priorContracts[19].rawSha256 = '0'.repeat(64);
  badPriorRow.crossPacketCryptographicBinding.prior20ChainDigest = await sha256Hex(
    canonical(badPriorRow.crossPacketCryptographicBinding.priorContracts),
  );
  badPriorRow.crossPacketCryptographicBinding = await reSign(
    badPriorRow.crossPacketCryptographicBinding,
    'bindingDigest',
  );
  assert.deepEqual(
    await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(await reSign(badPriorRow, 'contractDigest')),
    { ok: false, reason: 'CROSS_BINDING_VIOLATION' },
  );

  // Forged security case (structurally valid & re-signed) -> LIVE_SECURITY_REPLAY_MISMATCH
  const forgedSec = clone(SEC_OBJ);
  forgedSec.controlGateAndPrototypePollutionMatrix.cases[0].errorCode = 'FORGED_CODE';
  forgedSec.controlGateAndPrototypePollutionMatrix.cases[0] = await reSign(
    forgedSec.controlGateAndPrototypePollutionMatrix.cases[0],
    'proofDigest',
  );
  forgedSec.controlGateAndPrototypePollutionMatrix = await reSign(
    forgedSec.controlGateAndPrototypePollutionMatrix,
    'matrixDigest',
  );
  assert.deepEqual(
    await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(await reSign(forgedSec, 'contractDigest')),
    { ok: false, reason: 'LIVE_SECURITY_REPLAY_MISMATCH' },
  );

  // Build-time invalid priorContracts & malformed benchmark fail closed
  await assert.rejects(
    buildMarsEvidencePacketSecurityAndCrossContractBindingPacket(PYTHON_BENCHMARK_LF, {
      ...CONSENT_OK,
      priorContracts: PRIOR_20_CONTRACTS.slice(0, 19),
    }),
    /PRIOR_CONTRACT_BINDING_MISMATCH/,
  );
  await assert.rejects(
    buildMarsEvidencePacketSecurityAndCrossContractBindingPacket('', CONSENT_OK),
    /INVALID_BENCHMARK/,
  );

  // Extra keys (top-level & nested)
  const extraTop = clone(SEC_OBJ);
  extraTop.extraField = true;
  assert.deepEqual(
    await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(await reSign(extraTop, 'contractDigest')),
    { ok: false, reason: 'SECURITY_BOUNDARY_VIOLATION' },
  );
  const extraNested = clone(SEC_OBJ);
  extraNested.benchmarkSeedVarianceAndOutageProfile.outageProfile.extra = 1;
  extraNested.benchmarkSeedVarianceAndOutageProfile = await reSign(
    extraNested.benchmarkSeedVarianceAndOutageProfile,
    'profileDigest',
  );
  assert.deepEqual(
    await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(await reSign(extraNested, 'contractDigest')),
    { ok: false, reason: 'BENCHMARK_PROFILE_VIOLATION' },
  );

  // NaN / Infinity / -Infinity / BigInt / non-plain prototype / prototype-pollution keys
  for (const badNum of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    const withBadNum = clone(SEC_OBJ);
    withBadNum.benchmarkSeedVarianceAndOutageProfile.pairCount = badNum;
    assert.deepEqual(await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(withBadNum), {
      ok: false,
      reason: 'INVALID_PACKET',
    });
  }
  assert.deepEqual(
    await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket({ ...clone(SEC_OBJ), seed: 7n }),
    { ok: false, reason: 'INVALID_PACKET' },
  );
  assert.deepEqual(
    await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(Object.create(SEC_OBJ)),
    { ok: false, reason: 'INVALID_PACKET' },
  );
  for (const protoKey of ['__proto__', 'constructor', 'prototype']) {
    const polluted = clone(SEC_OBJ);
    Object.defineProperty(polluted, protoKey, { value: {}, enumerable: true, configurable: true, writable: true });
    assert.deepEqual(await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(polluted), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
  }

  // Pretty-printed oversize (>= 16384 B) -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(SEC_OBJ);
  for (let i = 0; i < 8; i += 1) {
    prettyBloat.controlGateAndPrototypePollutionMatrix.cases.push(
      clone(SEC_OBJ.controlGateAndPrototypePollutionMatrix.cases[0]),
    );
  }
  assert.ok(Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8') >= MAX_PACKET_BYTES);
  assert.deepEqual(
    await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(await reSign(prettyBloat, 'contractDigest')),
    { ok: false, reason: 'PAYLOAD_TOO_LARGE' },
  );
});

test('W15 zero-exemption hygiene, code-unit sorting, JIT-warmed min-of-5 < 50 ms ReDoS bound, public-repo hygiene, and full negative security vector refusal', async () => {
  const vectors = getWave8NegativeSecurityVectors();
  assert.equal(vectors.coreTokens.length, 14);

  const wave15Src = fs.readFileSync(new URL('../contract/wave15-contracts.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(wave15Src, /\.localeCompare\s*\(/, 'wave15-contracts.mjs must use code-unit sorting only');
  assert.equal(compareCodeUnits('A', 'a'), -1);

  // Zero matches across BOTH new contracts and ALL new Wave 15 files (zero exemptions!)
  const privatePreviewRepoRe = /\bmeku-[a-z0-9-]+-preview\b/i;
  const wave15Files = [
    ['contract/multi-scenario-composition-and-cascade-invariants-packet.json', CAS_RAW],
    ['contract/evidence-packet-security-and-cross-contract-binding-packet.json', SEC_RAW],
    ['contract/wave15-contracts.mjs', wave15Src],
    [
      'contract/make-multi-scenario-composition-and-cascade-invariants-packet.mjs',
      fs.readFileSync(
        new URL('../contract/make-multi-scenario-composition-and-cascade-invariants-packet.mjs', import.meta.url),
        'utf8',
      ),
    ],
    [
      'contract/make-evidence-packet-security-and-cross-contract-binding-packet.mjs',
      fs.readFileSync(
        new URL('../contract/make-evidence-packet-security-and-cross-contract-binding-packet.mjs', import.meta.url),
        'utf8',
      ),
    ],
    ['tests/wave15-contracts.test.mjs', fs.readFileSync(new URL('./wave15-contracts.test.mjs', import.meta.url), 'utf8')],
  ];
  for (const [label, raw] of wave15Files) {
    if (label.endsWith('.json')) {
      assert.equal(raw.includes('\r'), false, `${label} must use pure LF`);
    }
    assert.doesNotMatch(raw, STRICT_WAVE8_FORBIDDEN_SCAN_RE, `${label} must have 0 forbidden matches`);
    assert.doesNotMatch(raw, STRICT_WAVE8_PARKED_SCAN_RE, `${label} must have 0 parked-project matches`);
    assert.doesNotMatch(raw, STRICT_SECRET_SCAN_RE, `${label} must have 0 credential-prefix matches`);
    assert.doesNotMatch(raw, privatePreviewRepoRe, `${label} must not reference private preview repos`);
  }

  assert.doesNotThrow(() => assertStrictWave8Hygiene(CAS_OBJ));
  assert.doesNotThrow(() => assertStrictWave8Hygiene(SEC_OBJ));

  // Non-canonical numeric array own properties fail closed
  for (const badIndex of ['01', '00', '4294967295']) {
    const arr = ['benign'];
    arr[badIndex] = vectors.coreTokens[0];
    assert.throws(() => assertNoRuleZeroKeys(arr, { allowSafeBoundaryBools: false }), /RULE_ZERO_FORBIDDEN_KEY/);
    assert.throws(() => assertStrictWave8Hygiene({ items: arr }), /RULE_ZERO_FORBIDDEN_KEY/);
  }

  // Deterministic JIT-warmed min-of-5 ReDoS bound < 50 ms on 32k pathological payloads
  for (const payload of ['A'.repeat(32000) + '!', '_'.repeat(32000), 'aA'.repeat(8000)]) {
    const bestMs = minOfFiveMs(() => assertStrictWave8Hygiene({ note: payload }));
    assert.ok(bestMs < 50, `expected O(N) hygiene scan min-of-5 < 50ms, best was ${bestMs.toFixed(2)}ms`);
  }

  // Every negative security vector fails closed on both builders & both verifiers
  const allVectors = [
    ...vectors.coreTokens,
    ...vectors.obfuscatedVectors,
    ...vectors.parkedVectors,
    ...vectors.legacyBoundaryKeys,
    ...vectors.secretVectors,
  ];
  for (const vec of allVectors) {
    await assert.rejects(
      buildMarsMultiScenarioCompositionAndCascadeInvariantsPacket({ ...CONSENT_OK, [vec]: 'x' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsEvidencePacketSecurityAndCrossContractBindingPacket(PYTHON_BENCHMARK_LF, {
        ...CONSENT_OK,
        [vec]: 'x',
      }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsMultiScenarioCompositionAndCascadeInvariantsPacket({ ...CONSENT_OK, nested: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );
    await assert.rejects(
      buildMarsEvidencePacketSecurityAndCrossContractBindingPacket(PYTHON_BENCHMARK_LF, {
        ...CONSENT_OK,
        nested: [[['ok', vec]]],
      }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );

    const cPoisonKey = { ...clone(CAS_OBJ), [vec]: false };
    assert.deepEqual(
      await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(await reSign(cPoisonKey, 'contractDigest')),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_KEY' },
    );
    const sPoisonKey = { ...clone(SEC_OBJ), [vec]: false };
    assert.deepEqual(
      await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(await reSign(sPoisonKey, 'contractDigest')),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_KEY' },
    );
    const cPoisonVal = clone(CAS_OBJ);
    cPoisonVal.targetSystem = `marker-${vec}`;
    assert.deepEqual(
      await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(await reSign(cPoisonVal, 'contractDigest')),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_VALUE' },
    );
    const sPoisonVal = clone(SEC_OBJ);
    sPoisonVal.targetSystem = `marker-${vec}`;
    assert.deepEqual(
      await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(await reSign(sPoisonVal, 'contractDigest')),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_VALUE' },
    );
  }
});

test('W15 STOP supremacy, consent gate, camelCase/snake_case/NFKD escalation guards, and prototype locks hold on both builders', async () => {
  for (const badConsent of [undefined, {}, { consentGranted: false, humanStopActive: false }, { consentGranted: 'true' }]) {
    await assert.rejects(buildMarsMultiScenarioCompositionAndCascadeInvariantsPacket(badConsent), /CONSENT_REQUIRED/);
    await assert.rejects(
      buildMarsEvidencePacketSecurityAndCrossContractBindingPacket(PYTHON_BENCHMARK_LF, badConsent),
      /CONSENT_REQUIRED/,
    );
  }

  for (const stopOpts of [
    { consentGranted: true, humanStopActive: true },
    { consentGranted: false, humanStopActive: true },
    { consentGranted: true, human_stop_active: true },
    { consentGranted: false, human_stop_active: true },
  ]) {
    await assert.rejects(buildMarsMultiScenarioCompositionAndCascadeInvariantsPacket(stopOpts), /HUMAN_STOP_ACTIVE/);
    await assert.rejects(
      buildMarsEvidencePacketSecurityAndCrossContractBindingPacket(PYTHON_BENCHMARK_LF, stopOpts),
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
      buildMarsMultiScenarioCompositionAndCascadeInvariantsPacket(badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
    await assert.rejects(
      buildMarsEvidencePacketSecurityAndCrossContractBindingPacket(PYTHON_BENCHMARK_LF, badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
  }

  const protoOpts = Object.create({ consentGranted: true, humanStopActive: false });
  await assert.rejects(buildMarsMultiScenarioCompositionAndCascadeInvariantsPacket(protoOpts), /INVALID_OPTIONS/);
  await assert.rejects(
    buildMarsEvidencePacketSecurityAndCrossContractBindingPacket(PYTHON_BENCHMARK_LF, protoOpts),
    /INVALID_OPTIONS/,
  );

  const nullProtoOk = Object.assign(Object.create(null), { consentGranted: true, humanStopActive: false });
  const cOk = await buildMarsMultiScenarioCompositionAndCascadeInvariantsPacket(nullProtoOk);
  const sOk = await buildMarsEvidencePacketSecurityAndCrossContractBindingPacket(PYTHON_BENCHMARK_LF, nullProtoOk);
  assert.equal((await verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(cOk)).ok, true);
  assert.equal((await verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(sOk)).ok, true);
});

test('W15 unified verifier CLI (22+ contracts), CI workflow, UI wiring, and served JS syntax checks pass cleanly', async () => {
  const report = await verifyAllContracts();
  assert.equal(report.ok, true);
  assert.ok(report.contractCount >= 22);
  assert.deepEqual(report.failures, []);

  const stdout = execFileSync(process.execPath, ['contract/verify-contracts.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, true);
  assert.ok(parsed.contractCount >= 22);
  assert.deepEqual(
    parsed.results.slice(0, 22).map(r => r.file),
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
      'contract/habitat-isolation-and-projection-redaction-packet.json',
      'contract/summary-validator-rejection-and-canonical-equivalence-packet.json',
      'contract/multi-scenario-composition-and-cascade-invariants-packet.json',
      'contract/evidence-packet-security-and-cross-contract-binding-packet.json',
    ],
  );
  assert.ok(parsed.results.every(r => r.lfOnly && r.underCap && r.reproducible && r.immutableOk && r.verifyOk));

  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const cssSrc = fs.readFileSync(new URL('../style.css', import.meta.url), 'utf8');
  const ciYml = fs.readFileSync(new URL('../.github/workflows/tests.yml', import.meta.url), 'utf8');

  assert.match(
    html,
    /<a href="\.\/contract\/multi-scenario-composition-and-cascade-invariants-packet\.json" target="_blank" rel="noopener noreferrer">/,
  );
  assert.match(
    html,
    /<a href="\.\/contract\/evidence-packet-security-and-cross-contract-binding-packet\.json" target="_blank" rel="noopener noreferrer">/,
  );
  assert.match(
    html,
    /<option\s+value="multi-scenario-cascade">mars\.multi-scenario-composition-and-cascade-invariants-packet\.v1/,
  );
  assert.match(
    html,
    /<option\s+value="evidence-security-binding">mars\.evidence-packet-security-and-cross-contract-binding-packet\.v1/,
  );
  assert.match(html, /(?:22|24|26) VERIFIED STATIC CONTRACTS/);
  assert.doesNotMatch(html, /\bon[a-z]+\s*=/i);

  // Mobile 390x844 0px overflow protection intact on #export-format select & contract badges/links
  assert.match(cssSrc, /\.contract-field select\{[^}]*max-width:100%[^}]*min-width:0[^}]*text-overflow:ellipsis/);
  assert.match(cssSrc, /\.contract-badges \.pill\{[^}]*max-width:100%[^}]*overflow-wrap:anywhere/);

  assert.match(appSrc, /\bbuildMarsMultiScenarioCompositionAndCascadeInvariantsPacket\b/);
  assert.match(appSrc, /\bbuildMarsEvidencePacketSecurityAndCrossContractBindingPacket\b/);
  assert.match(
    appSrc,
    /format==='multi-scenario-cascade'[\s\S]*buildMarsMultiScenarioCompositionAndCascadeInvariantsPacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  assert.match(
    appSrc,
    /format==='evidence-security-binding'[\s\S]*buildMarsEvidencePacketSecurityAndCrossContractBindingPacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  const exportFnMatch = appSrc.match(/async function exportSummary\(\)\{[\s\S]*?\n\}/);
  assert.ok(exportFnMatch, 'exportSummary function found');
  assert.doesNotMatch(exportFnMatch[0], /\binnerHTML\b/);

  // Served UI module syntax validation: node --check + vm.Script parse check on module body
  for (const modPath of ['app.mjs', 'engine.mjs', 'summary.mjs', 'contract/wave15-contracts.mjs']) {
    execFileSync(process.execPath, ['--check', modPath], { cwd: REPO_ROOT });
  }
  const appBodyOnly = appSrc.replace(/^\s*import\s[^\n]*\n/gm, '');
  assert.doesNotThrow(() => new vm.Script(appBodyOnly, { filename: 'app.mjs' }));

  // Ensure wave15-contracts.mjs has zero static node:* imports so browser ESM loads cleanly
  const wave15Src = fs.readFileSync(new URL('../contract/wave15-contracts.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(wave15Src, /^\s*import\s[\s\S]*?from\s+['"]node:/m);

  assert.match(
    ciYml,
    /node contract\/make-multi-scenario-composition-and-cascade-invariants-packet\.mjs \| diff - contract\/multi-scenario-composition-and-cascade-invariants-packet\.json/,
  );
  assert.match(
    ciYml,
    /node contract\/make-evidence-packet-security-and-cross-contract-binding-packet\.mjs \| diff - contract\/evidence-packet-security-and-cross-contract-binding-packet\.json/,
  );
  assert.match(ciYml, /Verify all (?:22|24|26) static JSON contracts/);
  assert.match(ciYml, /node contract\/verify-contracts\.mjs/);
});
