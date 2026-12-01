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
  REQUIRED_BENCHMARK_SEEDS,
  EXPECTED_BENCHMARK_SHA256,
} from '../contract/wave15-contracts.mjs';
import {
  MARS_STEP_ASSOCIATIVITY_OXYGEN_SCHEMA,
  MARS_MESSAGE_REPLAY_PRIOR24_CHAIN_SCHEMA,
  ALL_12_SCENARIOS,
  REQUIRED_ASSOCIATIVITY_CASE_IDS,
  REQUIRED_INVALID_STEP_CASE_IDS,
  REQUIRED_REJECTION_CASE_IDS,
  REQUIRED_SHADOWING_CASE_IDS,
  PRIOR_24_CONTRACTS,
  EXPECTED_PRIOR_24_TOTAL_BYTES,
  normalizeWave17OptionKey,
  buildMarsStepAssociativityAndOxygenReserveMatrixPacket,
  verifyMarsStepAssociativityAndOxygenReserveMatrixPacket,
  buildMarsMessageSeenReplayAndPrior24ChainAuditPacket,
  verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket,
} from '../contract/wave17-contracts.mjs';
import { makeStepAssociativityAndOxygenReserveMatrixPacket } from '../contract/make-step-associativity-and-oxygen-reserve-matrix-packet.mjs';
import { makeMessageSeenReplayAndPrior24ChainAuditPacket } from '../contract/make-message-seen-replay-and-prior24-chain-audit-packet.mjs';
import { IMMUTABLE_PRIOR_CONTRACTS, verifyAllContracts } from '../contract/verify-contracts.mjs';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const WAVE17_TARGET_BYTES = 15360;

const SEED7_BUF = fs.readFileSync(new URL('../contract/fixture-seed-7.json', import.meta.url));
const SEED7_SHA256 = crypto.createHash('sha256').update(SEED7_BUF).digest('hex');

const SCHEMA_BUF = fs.readFileSync(new URL('../contract/meku.mars.sim-summary.v0.json', import.meta.url));
const SCHEMA_SHA256 = crypto.createHash('sha256').update(SCHEMA_BUF).digest('hex');

const PYTHON_BENCHMARK_RAW = fs.readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
const PYTHON_BENCHMARK_LF = PYTHON_BENCHMARK_RAW.replace(/\r\n/g, '\n');
const PYTHON_BENCHMARK_SHA256 = crypto.createHash('sha256').update(PYTHON_BENCHMARK_LF, 'utf8').digest('hex');

const STEP_OXY_BUF = fs.readFileSync(
  new URL('../contract/step-associativity-and-oxygen-reserve-matrix-packet.json', import.meta.url),
);
const STEP_OXY_RAW = STEP_OXY_BUF.toString('utf8');
const STEP_OXY_OBJ = JSON.parse(STEP_OXY_RAW);

const REPLAY_CHAIN_BUF = fs.readFileSync(
  new URL('../contract/message-seen-replay-and-prior24-chain-audit-packet.json', import.meta.url),
);
const REPLAY_CHAIN_RAW = REPLAY_CHAIN_BUF.toString('utf8');
const REPLAY_CHAIN_OBJ = JSON.parse(REPLAY_CHAIN_RAW);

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

test('W17 backward compatibility: all 24 prior contracts (including Wave 16 #23 & #24) and schema remain 100% byte-identical, pure LF, and SHA-256 unchanged', () => {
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
    'multi-scenario-composition-and-cascade-invariants-packet.json',
    'evidence-packet-security-and-cross-contract-binding-packet.json',
    'copy-honesty-and-simulation-disclosure-invariants-packet.json',
    'export-summary-boundary-and-prior22-chain-audit-packet.json',
  ];
  assert.deepEqual(Object.keys(IMMUTABLE_PRIOR_CONTRACTS), expectedPriorFiles);

  for (const [filename, pin] of Object.entries(IMMUTABLE_PRIOR_CONTRACTS)) {
    const buf = fs.readFileSync(new URL(`../contract/${filename}`, import.meta.url));
    const sha = crypto.createHash('sha256').update(buf).digest('hex');
    assert.equal(buf.byteLength, pin.bytes, `${filename} byte count preserved`);
    assert.equal(sha, pin.sha256, `${filename} SHA-256 preserved`);
    assert.equal(buf.includes(0x0d), false, `${filename} remains pure LF`);
  }

  // Explicit Wave 16 pin assertions (#23 & #24)
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['copy-honesty-and-simulation-disclosure-invariants-packet.json'].bytes,
    15117,
  );
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['copy-honesty-and-simulation-disclosure-invariants-packet.json'].sha256,
    'd94107461568b446b543dc180e79971e15ece52cca0bf13fbc9977c71242ae0a',
  );
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['export-summary-boundary-and-prior22-chain-audit-packet.json'].bytes,
    14895,
  );
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['export-summary-boundary-and-prior22-chain-audit-packet.json'].sha256,
    '81157b4215ccae224b5511204a63b107296a903aee8aae1fba5fada7a9ba5b0a',
  );

  assert.equal(SCHEMA_BUF.byteLength, 1622);
  assert.equal(SCHEMA_BUF.includes(0x0d), false);
  assert.equal(SCHEMA_SHA256, '64dbc03974d370c5756368c2f33f745999efb458c0fe96f1c36e09e4a8276a3e');
});

test('W17-01: step-associativity-and-oxygen-reserve-matrix-packet.json is canonical sorted-key, LF-only, < 15 KiB, reproducible, and verifies 6 step-associativity proofs, 5 invalid-step rejections, full oxygen lifecycle, and all-12 scenario deltas', async () => {
  assert.ok(STEP_OXY_BUF.byteLength > 0 && STEP_OXY_BUF.byteLength < WAVE17_TARGET_BYTES);
  assert.ok(STEP_OXY_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(
    STEP_OXY_BUF.includes(0x0d),
    false,
    'step-associativity-and-oxygen-reserve-matrix-packet.json must use pure LF',
  );
  assert.equal(
    STEP_OXY_RAW,
    JSON.stringify(sortKeysDeep(STEP_OXY_OBJ), null, 2) + '\n',
    'step-associativity-and-oxygen-reserve-matrix-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeStepAssociativityAndOxygenReserveMatrixPacket();
  assert.deepEqual(made, STEP_OXY_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', STEP_OXY_RAW);

  const cliOut = execFileSync(
    process.execPath,
    ['contract/make-step-associativity-and-oxygen-reserve-matrix-packet.mjs'],
    { cwd: REPO_ROOT, encoding: 'utf8' },
  );
  assert.equal(cliOut, STEP_OXY_RAW);

  assert.equal(STEP_OXY_OBJ.schemaVersion, MARS_STEP_ASSOCIATIVITY_OXYGEN_SCHEMA);
  assert.equal(STEP_OXY_OBJ.targetSystem, 'meku-mars-step-associativity-oxygen-reserve-matrix');
  assert.equal(STEP_OXY_OBJ.seed, 7);
  assert.equal(STEP_OXY_OBJ.simulated, true);
  assert.equal(STEP_OXY_OBJ.controlsHabitat, false);
  assert.equal(STEP_OXY_OBJ.liveTelemetry, false);
  assert.equal(STEP_OXY_OBJ.grantsAuthority, false);
  assert.equal(STEP_OXY_OBJ.advisoryOnly, true);
  assert.equal(STEP_OXY_OBJ.nonCommercial, true);
  assert.equal(STEP_OXY_OBJ.readonlyContract, true);
  assert.equal(STEP_OXY_OBJ.offlineDeterministic, true);
  assert.equal(STEP_OXY_OBJ.provenance.sourceDigest, SEED7_SHA256);
  assert.deepEqual(STEP_OXY_OBJ.habitatNodesCovered, [...HABITAT_NODE_ORDER]);

  // Zero mutable file references inside #25
  for (const mutableName of ['index.html', 'app.mjs', 'README.md', 'verify-contracts.mjs', 'wave17-contracts.mjs']) {
    assert.equal(STEP_OXY_RAW.includes(mutableName), false, `#25 must not hash mutable file ${mutableName}`);
  }

  // (a) stepAssociativityMatrix
  const assoc = STEP_OXY_OBJ.stepAssociativityMatrix;
  assert.equal(assoc.caseCount, 6);
  assert.equal(assoc.invalidStepCount, 5);
  assert.equal(assoc.allCasesBitIdentical, true);
  assert.equal(assoc.allInvalidStepsRejected, true);
  assert.equal(assoc.expectedInvalidStepError, 'Invalid step count.');
  assert.deepEqual(
    assoc.cases.map(c => c.caseId),
    [...REQUIRED_ASSOCIATIVITY_CASE_IDS],
  );
  assert.deepEqual(
    assoc.cases.map(c => [c.splitPlan, c.monolithicSteps]),
    [
      ['1+1+1', 3],
      ['2+3', 5],
      ['1+4+5', 10],
      ['50+50', 100],
      ['1+2', 3],
      ['1+1|reconnect|1+1', 4],
    ],
  );
  assert.equal(assoc.cases[4].includesOutageTransition, true);
  assert.equal(assoc.cases[4].queueLengthAfter, 1);
  assert.equal(assoc.cases[4].deliveredCountAfter, 0);
  assert.equal(assoc.cases[5].includesOutageTransition, true);
  assert.equal(assoc.cases[5].outageReconnectAtStep, 2);
  assert.equal(assoc.cases[5].queueLengthAfter, 0);
  assert.equal(assoc.cases[5].deliveredCountAfter, 1);

  for (const c of assoc.cases) {
    assert.equal(c.stateBitIdentical, true);
    assert.equal(c.summaryBitIdentical, true);
    const { proofDigest, ...pre } = c;
    assert.equal(proofDigest, await sha256Hex(canonical(pre)));
  }

  assert.deepEqual(
    assoc.invalidStepRejections.map(r => r.caseId),
    [...REQUIRED_INVALID_STEP_CASE_IDS],
  );
  assert.deepEqual(
    assoc.invalidStepRejections.map(r => r.inputLabel),
    ['0', '-1', '101', '1.5', 'NaN'],
  );
  for (const r of assoc.invalidStepRejections) {
    assert.equal(r.observedError, 'Invalid step count.');
    assert.equal(r.threwExpectedError, true);
    assert.equal(r.stateUnchanged, true);
    const { proofDigest, ...pre } = r;
    assert.equal(proofDigest, await sha256Hex(canonical(pre)));
  }
  {
    const { matrixDigest, ...pre } = assoc;
    assert.equal(matrixDigest, await sha256Hex(canonical(pre)));
  }

  // (b) oxygenScenarioLifecycle
  const oxy = STEP_OXY_OBJ.oxygenScenarioLifecycle;
  assert.equal(oxy.habitatNode, 'HESTIA');
  assert.equal(oxy.scenarioName, 'oxygen');
  assert.equal(oxy.resourceKind, 'oxygen');
  assert.equal(oxy.unit, 'kg');
  assert.equal(oxy.initialStockKg, 80);
  assert.equal(oxy.lossAmountKg, 55);
  assert.equal(oxy.postScenarioStockKg, 25);
  assert.equal(oxy.reserveFloorKg, 20);
  assert.equal(oxy.taskCostKg, 10);
  assert.equal(oxy.taskRisk, 'high');
  assert.deepEqual(oxy.requiredRoles, ['engineer', 'safety-officer']);
  assert.equal(oxy.statusAfterScenario, 'pending');
  assert.equal(oxy.statusAfterSingleRoleEngineer, 'pending');
  assert.equal(oxy.statusAfterSingleRoleSafetyOfficer, 'pending');
  assert.equal(oxy.singleRoleActRefused, true);
  assert.equal(oxy.statusAfterDualRoleApproval, 'approved');
  assert.equal(oxy.statusAfterAct, 'blocked');
  assert.equal(oxy.blockEventKind, 'safety gate blocked');
  assert.equal(oxy.postActStockKg, 25);
  assert.equal(oxy.reserveBreached, false);
  assert.equal(oxy.recommendationAt25Kg, 'Continue monitoring');
  assert.equal(oxy.summaryFlagsOxygenAt25Kg, false);
  assert.equal(oxy.thresholdAt20KgStockKg, 20);
  assert.equal(oxy.thresholdAt20KgAlertKind, 'reserve');
  assert.equal(oxy.recommendationAt20Kg, 'Protect reserve');
  assert.equal(oxy.summaryFlagsOxygenAt20Kg, true);
  assert.equal(oxy.thresholdAt20KgActBlocked, true);
  assert.equal(oxy.thresholdAt20KgReserveBreached, false);
  {
    const { lifecycleDigest, ...pre } = oxy;
    assert.equal(lifecycleDigest, await sha256Hex(canonical(pre)));
  }

  // (c) all12ScenarioTransitionMatrix
  const mat12 = STEP_OXY_OBJ.all12ScenarioTransitionMatrix;
  assert.equal(mat12.scenarioCount, 12);
  assert.equal(mat12.all12DistinctDeltaDigests, true);
  assert.deepEqual(
    mat12.scenarios.map(s => s.scenario),
    [...ALL_12_SCENARIOS],
  );
  assert.equal(new Set(mat12.scenarios.map(s => s.deltaDigest)).size, 12);
  const byScenario = Object.fromEntries(mat12.scenarios.map(s => [s.scenario, s]));
  assert.equal(byScenario.water.affectedHabitats, 'ARES');
  assert.equal(byScenario.storm.affectedHabitats, 'PROMETHEUS');
  assert.equal(byScenario.oxygen.affectedHabitats, 'HESTIA');
  assert.equal(byScenario.oxygen.alertDelta, 0);
  assert.equal(byScenario.oxygen.taskDelta, 1);
  assert.equal(byScenario.duplicate.affectedHabitats, 'ARES+HESTIA');
  assert.equal(byScenario.duplicate.stepDelta, 4);
  {
    const { matrixDigest, ...pre } = mat12;
    assert.equal(matrixDigest, await sha256Hex(canonical(pre)));
  }

  const { contractDigest, ...body } = STEP_OXY_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(STEP_OXY_OBJ, {
      expectedSourceDigest: SEED7_SHA256,
    }),
    { ok: true, schemaVersion: MARS_STEP_ASSOCIATIVITY_OXYGEN_SCHEMA },
  );

  // Determinism across repeated builds and custom seeds (1 and 42)
  const rerun = await makeStepAssociativityAndOxygenReserveMatrixPacket();
  assert.equal(canonical(rerun), canonical(STEP_OXY_OBJ));
  for (const s of [1, 42]) {
    const custom = await buildMarsStepAssociativityAndOxygenReserveMatrixPacket({ ...CONSENT_OK, seed: s });
    assert.equal(custom.seed, s);
    assert.deepEqual(await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(custom), {
      ok: true,
      schemaVersion: MARS_STEP_ASSOCIATIVITY_OXYGEN_SCHEMA,
    });
  }
});

test('W17-01 anti-tamper: verifyMarsStepAssociativityAndOxygenReserveMatrixPacket refuses digest, boundary, provenance, associativity, invalid-step, oxygen, scenario-matrix, live-replay forgery, summary, extra-key, NaN/Infinity/BigInt/prototype-key, and oversize tampering', async () => {
  const unsigned = clone(STEP_OXY_OBJ);
  unsigned.generatedAt = '2026-12-01T00:00:01.000Z';
  assert.deepEqual(await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(unsigned), {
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
    const bad = clone(STEP_OXY_OBJ);
    mutate(bad);
    assert.deepEqual(
      await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(await reSign(bad, 'contractDigest')),
      { ok: false, reason: 'BOUNDARY_VIOLATION' },
    );
  }

  const badProv = clone(STEP_OXY_OBJ);
  badProv.provenance.sourceCommit = 'bad-sha';
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(await reSign(badProv, 'contractDigest')),
    { ok: false, reason: 'PROVENANCE_VIOLATION' },
  );
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(STEP_OXY_OBJ, {
      expectedSourceDigest: '0'.repeat(64),
    }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );

  // Associativity tampering
  const badAssocFlag = clone(STEP_OXY_OBJ);
  badAssocFlag.stepAssociativityMatrix.cases[0].stateBitIdentical = false;
  badAssocFlag.stepAssociativityMatrix.cases[0] = await reSign(
    badAssocFlag.stepAssociativityMatrix.cases[0],
    'proofDigest',
  );
  badAssocFlag.stepAssociativityMatrix = await reSign(badAssocFlag.stepAssociativityMatrix, 'matrixDigest');
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(await reSign(badAssocFlag, 'contractDigest')),
    { ok: false, reason: 'STEP_ASSOCIATIVITY_VIOLATION' },
  );

  const badAssocProof = clone(STEP_OXY_OBJ);
  badAssocProof.stepAssociativityMatrix.cases[0].proofDigest = 'a'.repeat(64);
  badAssocProof.stepAssociativityMatrix = await reSign(badAssocProof.stepAssociativityMatrix, 'matrixDigest');
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(await reSign(badAssocProof, 'contractDigest')),
    { ok: false, reason: 'PROOF_DIGEST_MISMATCH' },
  );

  const badInvalidStep = clone(STEP_OXY_OBJ);
  badInvalidStep.stepAssociativityMatrix.invalidStepRejections[0].stateUnchanged = false;
  badInvalidStep.stepAssociativityMatrix.invalidStepRejections[0] = await reSign(
    badInvalidStep.stepAssociativityMatrix.invalidStepRejections[0],
    'proofDigest',
  );
  badInvalidStep.stepAssociativityMatrix = await reSign(badInvalidStep.stepAssociativityMatrix, 'matrixDigest');
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(await reSign(badInvalidStep, 'contractDigest')),
    { ok: false, reason: 'INVALID_STEP_VIOLATION' },
  );

  const badAssocMat = clone(STEP_OXY_OBJ);
  badAssocMat.stepAssociativityMatrix.matrixDigest = 'b'.repeat(64);
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(await reSign(badAssocMat, 'contractDigest')),
    { ok: false, reason: 'MATRIX_DIGEST_MISMATCH' },
  );

  // Structurally valid forged canonicalStateDigest (re-signed at every layer) -> LIVE_ASSOCIATIVITY_REPLAY_MISMATCH
  const forgedAssoc = clone(STEP_OXY_OBJ);
  forgedAssoc.stepAssociativityMatrix.cases[0].canonicalStateDigest = '1'.repeat(64);
  forgedAssoc.stepAssociativityMatrix.cases[0] = await reSign(
    forgedAssoc.stepAssociativityMatrix.cases[0],
    'proofDigest',
  );
  forgedAssoc.stepAssociativityMatrix = await reSign(forgedAssoc.stepAssociativityMatrix, 'matrixDigest');
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(await reSign(forgedAssoc, 'contractDigest')),
    { ok: false, reason: 'LIVE_ASSOCIATIVITY_REPLAY_MISMATCH' },
  );

  // Oxygen lifecycle tampering
  const badOxy = clone(STEP_OXY_OBJ);
  badOxy.oxygenScenarioLifecycle.recommendationAt20Kg = 'Continue monitoring';
  badOxy.oxygenScenarioLifecycle = await reSign(badOxy.oxygenScenarioLifecycle, 'lifecycleDigest');
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(await reSign(badOxy, 'contractDigest')),
    { ok: false, reason: 'OXYGEN_LIFECYCLE_VIOLATION' },
  );

  const badOxyDig = clone(STEP_OXY_OBJ);
  badOxyDig.oxygenScenarioLifecycle.lifecycleDigest = 'c'.repeat(64);
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(await reSign(badOxyDig, 'contractDigest')),
    { ok: false, reason: 'LIFECYCLE_DIGEST_MISMATCH' },
  );

  // Structurally valid forged oxygen stateAt25KgDigest -> LIVE_OXYGEN_REPLAY_MISMATCH
  const forgedOxy = clone(STEP_OXY_OBJ);
  forgedOxy.oxygenScenarioLifecycle.stateAt25KgDigest = '2'.repeat(64);
  forgedOxy.oxygenScenarioLifecycle = await reSign(forgedOxy.oxygenScenarioLifecycle, 'lifecycleDigest');
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(await reSign(forgedOxy, 'contractDigest')),
    { ok: false, reason: 'LIVE_OXYGEN_REPLAY_MISMATCH' },
  );

  // All-12 scenario matrix tampering
  const dupDelta = clone(STEP_OXY_OBJ);
  dupDelta.all12ScenarioTransitionMatrix.scenarios[1].deltaDigest =
    dupDelta.all12ScenarioTransitionMatrix.scenarios[0].deltaDigest;
  dupDelta.all12ScenarioTransitionMatrix = await reSign(dupDelta.all12ScenarioTransitionMatrix, 'matrixDigest');
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(await reSign(dupDelta, 'contractDigest')),
    { ok: false, reason: 'SCENARIO_MATRIX_VIOLATION' },
  );

  const badScenMatDig = clone(STEP_OXY_OBJ);
  badScenMatDig.all12ScenarioTransitionMatrix.matrixDigest = 'd'.repeat(64);
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(await reSign(badScenMatDig, 'contractDigest')),
    { ok: false, reason: 'MATRIX_DIGEST_MISMATCH' },
  );

  // Structurally valid forged scenario deltaDigest -> LIVE_SCENARIO_MATRIX_REPLAY_MISMATCH
  const forgedScen = clone(STEP_OXY_OBJ);
  forgedScen.all12ScenarioTransitionMatrix.scenarios[0].deltaDigest = '3'.repeat(64);
  forgedScen.all12ScenarioTransitionMatrix = await reSign(forgedScen.all12ScenarioTransitionMatrix, 'matrixDigest');
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(await reSign(forgedScen, 'contractDigest')),
    { ok: false, reason: 'LIVE_SCENARIO_MATRIX_REPLAY_MISMATCH' },
  );

  // Summary lie -> SUMMARY_INCONSISTENT
  const badSum = clone(STEP_OXY_OBJ);
  badSum.summary.scenarioCount = 11;
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(await reSign(badSum, 'contractDigest')),
    { ok: false, reason: 'SUMMARY_INCONSISTENT' },
  );

  // Extra top-level key refused
  const extraTop = clone(STEP_OXY_OBJ);
  extraTop.extraField = 'unexpected';
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(await reSign(extraTop, 'contractDigest')),
    { ok: false, reason: 'STEP_OXYGEN_BOUNDARY_VIOLATION' },
  );

  // NaN / Infinity / -Infinity / BigInt / non-plain prototype / prototype-pollution keys
  for (const badNum of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    const withBadNum = clone(STEP_OXY_OBJ);
    withBadNum.oxygenScenarioLifecycle.postActStockKg = badNum;
    assert.deepEqual(await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(withBadNum), {
      ok: false,
      reason: 'INVALID_PACKET',
    });
  }
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket({ ...clone(STEP_OXY_OBJ), seed: 7n }),
    { ok: false, reason: 'INVALID_PACKET' },
  );
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(Object.create(STEP_OXY_OBJ)),
    { ok: false, reason: 'INVALID_PACKET' },
  );
  for (const protoKey of ['__proto__', 'constructor', 'prototype']) {
    const polluted = clone(STEP_OXY_OBJ);
    Object.defineProperty(polluted, protoKey, { value: {}, enumerable: true, configurable: true, writable: true });
    assert.deepEqual(await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(polluted), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
  }

  // Oversize pretty-printed payload (>= 16384 B) -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(STEP_OXY_OBJ);
  for (let i = 0; i < 10; i += 1) {
    prettyBloat.all12ScenarioTransitionMatrix.scenarios.push(
      clone(STEP_OXY_OBJ.all12ScenarioTransitionMatrix.scenarios[0]),
    );
  }
  assert.ok(Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8') >= MAX_PACKET_BYTES);
  assert.deepEqual(
    await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(await reSign(prettyBloat, 'contractDigest')),
    { ok: false, reason: 'PAYLOAD_TOO_LARGE' },
  );
});

test('W17-02: message-seen-replay-and-prior24-chain-audit-packet.json is canonical sorted-key, LF-only, < 15 KiB, reproducible, and verifies 5 replay/rejection cases, 3 shadowing cases, and prior-24 SHA-256 chain', async () => {
  assert.ok(REPLAY_CHAIN_BUF.byteLength > 0 && REPLAY_CHAIN_BUF.byteLength < WAVE17_TARGET_BYTES);
  assert.ok(REPLAY_CHAIN_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(
    REPLAY_CHAIN_BUF.includes(0x0d),
    false,
    'message-seen-replay-and-prior24-chain-audit-packet.json must use pure LF',
  );
  assert.equal(
    REPLAY_CHAIN_RAW,
    JSON.stringify(sortKeysDeep(REPLAY_CHAIN_OBJ), null, 2) + '\n',
    'message-seen-replay-and-prior24-chain-audit-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeMessageSeenReplayAndPrior24ChainAuditPacket();
  assert.deepEqual(made, REPLAY_CHAIN_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', REPLAY_CHAIN_RAW);

  const cliOut = execFileSync(
    process.execPath,
    ['contract/make-message-seen-replay-and-prior24-chain-audit-packet.mjs'],
    { cwd: REPO_ROOT, encoding: 'utf8' },
  );
  assert.equal(cliOut, REPLAY_CHAIN_RAW);

  assert.equal(REPLAY_CHAIN_OBJ.schemaVersion, MARS_MESSAGE_REPLAY_PRIOR24_CHAIN_SCHEMA);
  assert.equal(REPLAY_CHAIN_OBJ.targetSystem, 'meku-mars-message-seen-replay-prior24-chain-audit');
  assert.equal(REPLAY_CHAIN_OBJ.seed, 7);
  assert.equal(REPLAY_CHAIN_OBJ.advisoryOnly, true);
  assert.equal(REPLAY_CHAIN_OBJ.statisticalProofClaimed, false);
  assert.equal(REPLAY_CHAIN_OBJ.simulated, true);
  assert.equal(REPLAY_CHAIN_OBJ.controlsHabitat, false);
  assert.equal(REPLAY_CHAIN_OBJ.liveTelemetry, false);
  assert.equal(REPLAY_CHAIN_OBJ.grantsAuthority, false);
  assert.equal(REPLAY_CHAIN_OBJ.provenance.sourceDigest, SEED7_SHA256);
  assert.equal(REPLAY_CHAIN_OBJ.provenance.sourceBenchmarkSha256, PYTHON_BENCHMARK_SHA256);
  assert.equal(PYTHON_BENCHMARK_SHA256, EXPECTED_BENCHMARK_SHA256);
  assert.deepEqual(REPLAY_CHAIN_OBJ.provenance.seedRange, [...REQUIRED_BENCHMARK_SEEDS]);

  // Zero mutable file references inside #26
  for (const mutableName of ['index.html', 'app.mjs', 'README.md', 'verify-contracts.mjs', 'wave17-contracts.mjs']) {
    assert.equal(REPLAY_CHAIN_RAW.includes(mutableName), false, `#26 must not hash mutable file ${mutableName}`);
  }

  // (a) messageSeenReplayAndRejectionMatrix
  const mat = REPLAY_CHAIN_OBJ.messageSeenReplayAndRejectionMatrix;
  assert.equal(mat.rejectionCaseCount, 5);
  assert.equal(mat.shadowingCaseCount, 3);
  assert.equal(mat.allRejectionsVerified, true);
  assert.equal(mat.allShadowingCasesVerified, true);
  assert.equal(mat.zeroDuplicateSeenEntries, true);
  assert.equal(mat.zeroUnintendedMemoryMutations, true);
  assert.deepEqual(
    mat.rejectionCases.map(r => r.caseId),
    [...REQUIRED_REJECTION_CASE_IDS],
  );
  assert.deepEqual(
    mat.conflictReviewShadowingCases.map(s => s.caseId),
    [...REQUIRED_SHADOWING_CASE_IDS],
  );

  const byRej = Object.fromEntries(mat.rejectionCases.map(r => [r.caseId, r]));
  assert.equal(byRej['rej-01-duplicate-msg-id'].reason, 'Duplicate/replayed message ID');
  assert.equal(byRej['rej-01-duplicate-msg-id'].memoryMutated, false);
  assert.equal(byRej['rej-01-duplicate-msg-id'].seenCountBefore, 1);
  assert.equal(byRej['rej-01-duplicate-msg-id'].seenCountAfter, 1);
  assert.equal(byRej['rej-01-duplicate-msg-id'].seenDuplicated, false);

  assert.equal(byRej['rej-02-mismatched-sender-origin'].reason, 'Unknown or mismatched sender label');
  assert.equal(byRej['rej-02-mismatched-sender-origin'].seenContainsMsgId, true);
  assert.equal(byRej['rej-02-mismatched-sender-origin'].seenCountBefore, 0);
  assert.equal(byRej['rej-02-mismatched-sender-origin'].seenCountAfter, 1);
  assert.equal(byRej['rej-02-mismatched-sender-origin'].memoryMutated, false);
  assert.equal(byRej['rej-02-mismatched-sender-origin'].subsequentReplayBlocked, true);

  for (const id of [
    'rej-03-incompatible-compatibility',
    'rej-04-unverified-prediction',
    'rej-05-off-topic-knowledge',
  ]) {
    assert.equal(byRej[id].messageStatus, 'rejected');
    assert.equal(byRej[id].memoryEntryStatus, 'rejected');
    assert.equal(byRej[id].rejectedEntryUnreviewable, true);
    assert.equal(byRej[id].seenContainsMsgId, true);
  }
  for (const r of mat.rejectionCases) {
    const { proofDigest, ...pre } = r;
    assert.equal(proofDigest, await sha256Hex(canonical(pre)));
  }

  const byShadow = Object.fromEntries(mat.conflictReviewShadowingCases.map(s => [s.caseId, s]));
  assert.equal(byShadow['shadow-01-accepted-diff-method-conflict-review'].incomingMemoryStatus, 'conflict-review');
  assert.equal(byShadow['shadow-01-accepted-diff-method-conflict-review'].reviewAcceptAllowed, false);
  assert.equal(byShadow['shadow-01-accepted-diff-method-conflict-review'].reviewRejectAllowed, false);
  assert.equal(byShadow['shadow-02-accepted-same-method-quarantined'].incomingMemoryStatus, 'quarantined');
  assert.equal(byShadow['shadow-02-accepted-same-method-quarantined'].reviewAcceptAllowed, true);
  assert.equal(byShadow['shadow-02-accepted-same-method-quarantined'].reviewRejectAllowed, true);
  assert.equal(byShadow['shadow-03-quarantined-diff-method-stays-quarantined'].incomingMemoryStatus, 'quarantined');
  assert.equal(byShadow['shadow-03-quarantined-diff-method-stays-quarantined'].reviewAcceptAllowed, true);
  for (const s of mat.conflictReviewShadowingCases) {
    const { proofDigest, ...pre } = s;
    assert.equal(proofDigest, await sha256Hex(canonical(pre)));
  }
  {
    const { matrixDigest, ...pre } = mat;
    assert.equal(matrixDigest, await sha256Hex(canonical(pre)));
  }

  // (b) prior24ContractChain: all 24 frozen contracts (#1-#24)
  const chain = REPLAY_CHAIN_OBJ.prior24ContractChain;
  assert.equal(chain.priorContractCount, 24);
  assert.equal(chain.prior24TotalBytes, EXPECTED_PRIOR_24_TOTAL_BYTES);
  assert.equal(chain.prior24TotalBytes, 256412);
  assert.equal(chain.benchmarkPairCount, 60);
  assert.equal(chain.benchmarkRawSha256, EXPECTED_BENCHMARK_SHA256);
  assert.equal(chain.priorContracts.length, 24);
  for (let i = 0; i < PRIOR_24_CONTRACTS.length; i += 1) {
    assert.deepEqual(chain.priorContracts[i], PRIOR_24_CONTRACTS[i]);
  }
  const expectedPrior24Chain = await sha256Hex(canonical(chain.priorContracts));
  assert.equal(chain.prior24ChainDigest, expectedPrior24Chain);
  const expectedCombined = await sha256Hex(
    canonical({
      benchmarkPairCount: 60,
      benchmarkRawSha256: EXPECTED_BENCHMARK_SHA256,
      prior24ChainDigest: expectedPrior24Chain,
      priorContractCount: 24,
    }),
  );
  assert.equal(chain.combinedArtifactChainDigest, expectedCombined);
  {
    const { bindingDigest, ...pre } = chain;
    assert.equal(bindingDigest, await sha256Hex(canonical(pre)));
  }

  const { contractDigest, ...body } = REPLAY_CHAIN_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(REPLAY_CHAIN_OBJ, {
      expectedSourceDigest: SEED7_SHA256,
      expectedBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
      expectedPrior24ChainDigest: expectedPrior24Chain,
    }),
    { ok: true, schemaVersion: MARS_MESSAGE_REPLAY_PRIOR24_CHAIN_SCHEMA },
  );

  // Determinism across repeated builds, parsed benchmark object input, and custom seeds
  const rerun = await makeMessageSeenReplayAndPrior24ChainAuditPacket();
  assert.equal(canonical(rerun), canonical(REPLAY_CHAIN_OBJ));

  const parsedBench = JSON.parse(PYTHON_BENCHMARK_LF);
  const fromParsed = await buildMarsMessageSeenReplayAndPrior24ChainAuditPacket(parsedBench, {
    ...CONSENT_OK,
    sourceBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
  });
  assert.equal(canonical(fromParsed), canonical(REPLAY_CHAIN_OBJ));
  await assert.rejects(
    buildMarsMessageSeenReplayAndPrior24ChainAuditPacket(parsedBench, CONSENT_OK),
    /INVALID_BENCHMARK_DIGEST/,
  );

  for (const s of [1, 42]) {
    const custom = await buildMarsMessageSeenReplayAndPrior24ChainAuditPacket(PYTHON_BENCHMARK_LF, {
      ...CONSENT_OK,
      seed: s,
    });
    assert.equal(custom.seed, s);
    assert.deepEqual(await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(custom), {
      ok: true,
      schemaVersion: MARS_MESSAGE_REPLAY_PRIOR24_CHAIN_SCHEMA,
    });
  }
});

test('W17-02 anti-tamper: verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket refuses digest, boundary, provenance, replay-matrix, shadowing-matrix, prior24-chain, summary, extra-key, NaN/Infinity/BigInt/prototype-key, and oversize tampering', async () => {
  const unsigned = clone(REPLAY_CHAIN_OBJ);
  unsigned.generatedAt = '2026-12-01T00:00:01.000Z';
  assert.deepEqual(await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(unsigned), {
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
    const bad = clone(REPLAY_CHAIN_OBJ);
    mutate(bad);
    assert.deepEqual(
      await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(await reSign(bad, 'contractDigest')),
      { ok: false, reason: 'BOUNDARY_VIOLATION' },
    );
  }

  const badProv = clone(REPLAY_CHAIN_OBJ);
  badProv.provenance.sourceCommit = 'bad-sha';
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(await reSign(badProv, 'contractDigest')),
    { ok: false, reason: 'PROVENANCE_VIOLATION' },
  );
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(REPLAY_CHAIN_OBJ, {
      expectedSourceDigest: '0'.repeat(64),
    }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(REPLAY_CHAIN_OBJ, {
      expectedBenchmarkSha256: '0'.repeat(64),
    }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(REPLAY_CHAIN_OBJ, {
      expectedPrior24ChainDigest: '0'.repeat(64),
    }),
    { ok: false, reason: 'PRIOR_CHAIN_DIGEST_MISMATCH' },
  );

  // Replay matrix tampering
  const badRej = clone(REPLAY_CHAIN_OBJ);
  badRej.messageSeenReplayAndRejectionMatrix.rejectionCases[1].seenCountAfter = 0;
  badRej.messageSeenReplayAndRejectionMatrix.rejectionCases[1] = await reSign(
    badRej.messageSeenReplayAndRejectionMatrix.rejectionCases[1],
    'proofDigest',
  );
  badRej.messageSeenReplayAndRejectionMatrix = await reSign(
    badRej.messageSeenReplayAndRejectionMatrix,
    'matrixDigest',
  );
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(await reSign(badRej, 'contractDigest')),
    { ok: false, reason: 'REPLAY_MATRIX_VIOLATION' },
  );

  const badRejProof = clone(REPLAY_CHAIN_OBJ);
  badRejProof.messageSeenReplayAndRejectionMatrix.rejectionCases[0].proofDigest = 'a'.repeat(64);
  badRejProof.messageSeenReplayAndRejectionMatrix = await reSign(
    badRejProof.messageSeenReplayAndRejectionMatrix,
    'matrixDigest',
  );
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(await reSign(badRejProof, 'contractDigest')),
    { ok: false, reason: 'PROOF_DIGEST_MISMATCH' },
  );

  // Shadowing matrix tampering
  const badShadow = clone(REPLAY_CHAIN_OBJ);
  badShadow.messageSeenReplayAndRejectionMatrix.conflictReviewShadowingCases[0].reviewAcceptAllowed = true;
  badShadow.messageSeenReplayAndRejectionMatrix.conflictReviewShadowingCases[0] = await reSign(
    badShadow.messageSeenReplayAndRejectionMatrix.conflictReviewShadowingCases[0],
    'proofDigest',
  );
  badShadow.messageSeenReplayAndRejectionMatrix = await reSign(
    badShadow.messageSeenReplayAndRejectionMatrix,
    'matrixDigest',
  );
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(await reSign(badShadow, 'contractDigest')),
    { ok: false, reason: 'SHADOWING_MATRIX_VIOLATION' },
  );

  const badShadowProof = clone(REPLAY_CHAIN_OBJ);
  badShadowProof.messageSeenReplayAndRejectionMatrix.conflictReviewShadowingCases[0].proofDigest = 'b'.repeat(64);
  badShadowProof.messageSeenReplayAndRejectionMatrix = await reSign(
    badShadowProof.messageSeenReplayAndRejectionMatrix,
    'matrixDigest',
  );
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(await reSign(badShadowProof, 'contractDigest')),
    { ok: false, reason: 'PROOF_DIGEST_MISMATCH' },
  );

  const badMatDig = clone(REPLAY_CHAIN_OBJ);
  badMatDig.messageSeenReplayAndRejectionMatrix.matrixDigest = 'c'.repeat(64);
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(await reSign(badMatDig, 'contractDigest')),
    { ok: false, reason: 'MATRIX_DIGEST_MISMATCH' },
  );

  // Structurally valid forged postStateDigest (re-signed at every layer) -> LIVE_REPLAY_MATRIX_MISMATCH
  const forgedReplay = clone(REPLAY_CHAIN_OBJ);
  forgedReplay.messageSeenReplayAndRejectionMatrix.rejectionCases[0].postStateDigest = '4'.repeat(64);
  forgedReplay.messageSeenReplayAndRejectionMatrix.rejectionCases[0] = await reSign(
    forgedReplay.messageSeenReplayAndRejectionMatrix.rejectionCases[0],
    'proofDigest',
  );
  forgedReplay.messageSeenReplayAndRejectionMatrix = await reSign(
    forgedReplay.messageSeenReplayAndRejectionMatrix,
    'matrixDigest',
  );
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(await reSign(forgedReplay, 'contractDigest')),
    { ok: false, reason: 'LIVE_REPLAY_MATRIX_MISMATCH' },
  );

  // Prior-24 chain tampering
  const badPin = clone(REPLAY_CHAIN_OBJ);
  badPin.prior24ContractChain.priorContracts[23].bytes = 14896;
  badPin.prior24ContractChain.prior24ChainDigest = await sha256Hex(
    canonical(badPin.prior24ContractChain.priorContracts),
  );
  badPin.prior24ContractChain = await reSign(badPin.prior24ContractChain, 'bindingDigest');
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(await reSign(badPin, 'contractDigest')),
    { ok: false, reason: 'PRIOR24_CHAIN_VIOLATION' },
  );

  const badChainDig = clone(REPLAY_CHAIN_OBJ);
  badChainDig.prior24ContractChain.prior24ChainDigest = 'd'.repeat(64);
  badChainDig.prior24ContractChain = await reSign(badChainDig.prior24ContractChain, 'bindingDigest');
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(await reSign(badChainDig, 'contractDigest')),
    { ok: false, reason: 'PRIOR_CHAIN_DIGEST_MISMATCH' },
  );

  const badBindDig = clone(REPLAY_CHAIN_OBJ);
  badBindDig.prior24ContractChain.bindingDigest = 'e'.repeat(64);
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(await reSign(badBindDig, 'contractDigest')),
    { ok: false, reason: 'BINDING_DIGEST_MISMATCH' },
  );

  // Drifted priorContracts passed into builder fails closed
  const driftedPrior = clone(REPLAY_CHAIN_OBJ.prior24ContractChain.priorContracts);
  driftedPrior[22].bytes = 15118;
  await assert.rejects(
    buildMarsMessageSeenReplayAndPrior24ChainAuditPacket(PYTHON_BENCHMARK_LF, {
      ...CONSENT_OK,
      priorContracts: driftedPrior,
    }),
    /PRIOR_CONTRACT_BINDING_MISMATCH/,
  );

  // Summary lie -> SUMMARY_INCONSISTENT
  const badSum = clone(REPLAY_CHAIN_OBJ);
  badSum.summary.priorContractCount = 23;
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(await reSign(badSum, 'contractDigest')),
    { ok: false, reason: 'SUMMARY_INCONSISTENT' },
  );

  // Extra top-level key refused
  const extraTop = clone(REPLAY_CHAIN_OBJ);
  extraTop.extraField = 'unexpected';
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(await reSign(extraTop, 'contractDigest')),
    { ok: false, reason: 'REPLAY_CHAIN_BOUNDARY_VIOLATION' },
  );

  // NaN / Infinity / -Infinity / BigInt / non-plain prototype / prototype-pollution keys
  for (const badNum of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    const withBadNum = clone(REPLAY_CHAIN_OBJ);
    withBadNum.prior24ContractChain.prior24TotalBytes = badNum;
    assert.deepEqual(await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(withBadNum), {
      ok: false,
      reason: 'INVALID_PACKET',
    });
  }
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket({ ...clone(REPLAY_CHAIN_OBJ), seed: 7n }),
    { ok: false, reason: 'INVALID_PACKET' },
  );
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(Object.create(REPLAY_CHAIN_OBJ)),
    { ok: false, reason: 'INVALID_PACKET' },
  );
  for (const protoKey of ['__proto__', 'constructor', 'prototype']) {
    const polluted = clone(REPLAY_CHAIN_OBJ);
    Object.defineProperty(polluted, protoKey, { value: {}, enumerable: true, configurable: true, writable: true });
    assert.deepEqual(await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(polluted), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
  }

  // Oversize pretty-printed payload (>= 16384 B) -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(REPLAY_CHAIN_OBJ);
  for (let i = 0; i < 24; i += 1) {
    prettyBloat.prior24ContractChain.priorContracts.push(clone(REPLAY_CHAIN_OBJ.prior24ContractChain.priorContracts[0]));
  }
  assert.ok(Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8') >= MAX_PACKET_BYTES);
  assert.deepEqual(
    await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(await reSign(prettyBloat, 'contractDigest')),
    { ok: false, reason: 'PAYLOAD_TOO_LARGE' },
  );
});

test('W17 zero-exemption hygiene, code-unit sorting, JIT-warmed min-of-5 < 50 ms O(N) linear scan bound, public-repo hygiene, and full negative security vector refusal', async () => {
  const vectors = getWave8NegativeSecurityVectors();
  assert.equal(vectors.coreTokens.length, 14);

  const wave17Src = fs.readFileSync(new URL('../contract/wave17-contracts.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(wave17Src, /\.localeCompare\s*\(/, 'wave17-contracts.mjs must use code-unit sorting only');
  assert.equal(compareCodeUnits('A', 'a'), -1);

  const privatePreviewRepoRe = /\bmeku-[a-z0-9-]+-preview\b/i;
  const extraBannedSubstringsRe = new RegExp(
    [
      'set' + 'tlement',
      'div' + 'ine',
      'lam' + 'ports',
      'live' + 'money',
      'live' + 'pay' + 'ments',
      'spend' + 'usd',
      'cost' + 'usd',
      'reality_' + 'engine',
      'reality' + 'engine',
    ].join('|'),
    'i',
  );
  const wave17Files = [
    ['contract/step-associativity-and-oxygen-reserve-matrix-packet.json', STEP_OXY_RAW],
    ['contract/message-seen-replay-and-prior24-chain-audit-packet.json', REPLAY_CHAIN_RAW],
    ['contract/wave17-contracts.mjs', wave17Src],
    [
      'contract/make-step-associativity-and-oxygen-reserve-matrix-packet.mjs',
      fs.readFileSync(
        new URL('../contract/make-step-associativity-and-oxygen-reserve-matrix-packet.mjs', import.meta.url),
        'utf8',
      ),
    ],
    [
      'contract/make-message-seen-replay-and-prior24-chain-audit-packet.mjs',
      fs.readFileSync(
        new URL('../contract/make-message-seen-replay-and-prior24-chain-audit-packet.mjs', import.meta.url),
        'utf8',
      ),
    ],
    ['tests/wave17-contracts.test.mjs', fs.readFileSync(new URL('./wave17-contracts.test.mjs', import.meta.url), 'utf8')],
  ];
  for (const [label, raw] of wave17Files) {
    if (label.endsWith('.json')) {
      assert.equal(raw.includes('\r'), false, `${label} must use pure LF`);
    }
    assert.doesNotMatch(raw, STRICT_WAVE8_FORBIDDEN_SCAN_RE, `${label} must have 0 forbidden matches`);
    assert.doesNotMatch(raw, STRICT_WAVE8_PARKED_SCAN_RE, `${label} must have 0 parked-project matches`);
    assert.doesNotMatch(raw, STRICT_SECRET_SCAN_RE, `${label} must have 0 credential-prefix matches`);
    assert.doesNotMatch(raw, extraBannedSubstringsRe, `${label} must have 0 banned extra substrings`);
    assert.doesNotMatch(raw, privatePreviewRepoRe, `${label} must not reference private repos`);
  }

  assert.doesNotThrow(() => assertStrictWave8Hygiene(STEP_OXY_OBJ));
  assert.doesNotThrow(() => assertStrictWave8Hygiene(REPLAY_CHAIN_OBJ));

  // Non-canonical numeric array own properties fail closed
  for (const badIndex of ['01', '00', '4294967295']) {
    const arr = ['benign'];
    arr[badIndex] = vectors.coreTokens[0];
    assert.throws(() => assertNoRuleZeroKeys(arr, { allowSafeBoundaryBools: false }), /RULE_ZERO_FORBIDDEN_KEY/);
    assert.throws(() => assertStrictWave8Hygiene({ items: arr }), /RULE_ZERO_FORBIDDEN_KEY/);
  }

  // Deterministic JIT-warmed min-of-5 < 50 ms on 32 KiB+ adversarial payloads (hygiene + O(N) option-key normalizer)
  for (const [label, payload] of [
    ['A x 32768 + !', 'A'.repeat(32768) + '!'],
    ['_ x 32768', '_'.repeat(32768)],
    ['aA x 16384 (32 KiB)', 'aA'.repeat(16384)],
    ['A1_ x 10923 (32 KiB)', 'A1_'.repeat(10923)],
    ['invisible mark x 16384', ('s\u200B').repeat(16384)],
  ]) {
    const bestHygieneMs = minOfFiveMs(() => assertStrictWave8Hygiene({ note: payload }));
    assert.ok(bestHygieneMs < 50, `expected O(N) hygiene ${label} min-of-5 < 50ms, best was ${bestHygieneMs.toFixed(2)}ms`);

    const bestNormMs = minOfFiveMs(() => normalizeWave17OptionKey(payload));
    assert.ok(bestNormMs < 50, `expected O(N) option-key normalizer ${label} min-of-5 < 50ms, best was ${bestNormMs.toFixed(2)}ms`);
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
      buildMarsStepAssociativityAndOxygenReserveMatrixPacket({ ...CONSENT_OK, [vec]: 'x' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsMessageSeenReplayAndPrior24ChainAuditPacket(PYTHON_BENCHMARK_LF, {
        ...CONSENT_OK,
        [vec]: 'x',
      }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsStepAssociativityAndOxygenReserveMatrixPacket({ ...CONSENT_OK, nested: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );
    await assert.rejects(
      buildMarsMessageSeenReplayAndPrior24ChainAuditPacket(PYTHON_BENCHMARK_LF, {
        ...CONSENT_OK,
        nested: [[['ok', vec]]],
      }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );

    const stepPoisonKey = { ...clone(STEP_OXY_OBJ), [vec]: false };
    assert.deepEqual(
      await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(
        await reSign(stepPoisonKey, 'contractDigest'),
      ),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_KEY' },
    );
    const chainPoisonKey = { ...clone(REPLAY_CHAIN_OBJ), [vec]: false };
    assert.deepEqual(
      await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(
        await reSign(chainPoisonKey, 'contractDigest'),
      ),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_KEY' },
    );
    const stepPoisonVal = clone(STEP_OXY_OBJ);
    stepPoisonVal.targetSystem = `marker-${vec}`;
    assert.deepEqual(
      await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(
        await reSign(stepPoisonVal, 'contractDigest'),
      ),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_VALUE' },
    );
    const chainPoisonVal = clone(REPLAY_CHAIN_OBJ);
    chainPoisonVal.targetSystem = `marker-${vec}`;
    assert.deepEqual(
      await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(
        await reSign(chainPoisonVal, 'contractDigest'),
      ),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_VALUE' },
    );
  }
});

test('W17 STOP supremacy, consent gate, camelCase/snake_case/NFKD escalation guards, and prototype locks hold on both builders', async () => {
  for (const badConsent of [undefined, {}, { consentGranted: false, humanStopActive: false }, { consentGranted: 'true' }]) {
    await assert.rejects(buildMarsStepAssociativityAndOxygenReserveMatrixPacket(badConsent), /CONSENT_REQUIRED/);
    await assert.rejects(
      buildMarsMessageSeenReplayAndPrior24ChainAuditPacket(PYTHON_BENCHMARK_LF, badConsent),
      /CONSENT_REQUIRED/,
    );
  }

  for (const stopOpts of [
    { consentGranted: true, humanStopActive: true },
    { consentGranted: false, humanStopActive: true },
    { consentGranted: true, human_stop_active: true },
    { consentGranted: false, human_stop_active: true },
  ]) {
    await assert.rejects(buildMarsStepAssociativityAndOxygenReserveMatrixPacket(stopOpts), /HUMAN_STOP_ACTIVE/);
    await assert.rejects(
      buildMarsMessageSeenReplayAndPrior24ChainAuditPacket(PYTHON_BENCHMARK_LF, stopOpts),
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
      buildMarsStepAssociativityAndOxygenReserveMatrixPacket(badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
    await assert.rejects(
      buildMarsMessageSeenReplayAndPrior24ChainAuditPacket(PYTHON_BENCHMARK_LF, badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
  }

  const protoOpts = Object.create({ consentGranted: true, humanStopActive: false });
  await assert.rejects(buildMarsStepAssociativityAndOxygenReserveMatrixPacket(protoOpts), /INVALID_OPTIONS/);
  await assert.rejects(
    buildMarsMessageSeenReplayAndPrior24ChainAuditPacket(PYTHON_BENCHMARK_LF, protoOpts),
    /INVALID_OPTIONS/,
  );

  const nullProtoOk = Object.assign(Object.create(null), { consentGranted: true, humanStopActive: false });
  const aOk = await buildMarsStepAssociativityAndOxygenReserveMatrixPacket(nullProtoOk);
  const bOk = await buildMarsMessageSeenReplayAndPrior24ChainAuditPacket(PYTHON_BENCHMARK_LF, nullProtoOk);
  assert.equal((await verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(aOk)).ok, true);
  assert.equal((await verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(bOk)).ok, true);
});

test('W17 unified verifier CLI (26/26), CI workflow, UI wiring, and served JS syntax checks pass cleanly', async () => {
  const report = await verifyAllContracts();
  assert.equal(report.ok, true);
  assert.equal(report.contractCount, 26);
  assert.deepEqual(report.failures, []);

  const stdout = execFileSync(process.execPath, ['contract/verify-contracts.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.contractCount, 26);
  assert.deepEqual(
    parsed.results.map(r => r.file),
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
      'contract/copy-honesty-and-simulation-disclosure-invariants-packet.json',
      'contract/export-summary-boundary-and-prior22-chain-audit-packet.json',
      'contract/step-associativity-and-oxygen-reserve-matrix-packet.json',
      'contract/message-seen-replay-and-prior24-chain-audit-packet.json',
    ],
  );
  assert.ok(parsed.results.every(r => r.lfOnly && r.underCap && r.reproducible && r.immutableOk && r.verifyOk));

  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const cssSrc = fs.readFileSync(new URL('../style.css', import.meta.url), 'utf8');
  const ciYml = fs.readFileSync(new URL('../.github/workflows/tests.yml', import.meta.url), 'utf8');

  assert.match(
    html,
    /<a href="\.\/contract\/step-associativity-and-oxygen-reserve-matrix-packet\.json" target="_blank" rel="noopener noreferrer">/,
  );
  assert.match(
    html,
    /<a href="\.\/contract\/message-seen-replay-and-prior24-chain-audit-packet\.json" target="_blank" rel="noopener noreferrer">/,
  );
  assert.match(
    html,
    /<option\s+value="step-associativity-oxygen">mars\.step-associativity-and-oxygen-reserve-matrix-packet\.v1/,
  );
  assert.match(
    html,
    /<option\s+value="message-replay-prior24-chain">mars\.message-seen-replay-and-prior24-chain-audit-packet\.v1/,
  );
  assert.match(html, /26 VERIFIED STATIC CONTRACTS/);
  assert.doesNotMatch(html, /\bon[a-z]+\s*=/i);

  // Mobile 390x844 0px overflow protection intact on #export-format select & contract badges/links
  assert.match(cssSrc, /\.contract-field select\{[^}]*max-width:100%[^}]*min-width:0[^}]*text-overflow:ellipsis/);
  assert.match(cssSrc, /\.contract-badges \.pill\{[^}]*max-width:100%[^}]*overflow-wrap:anywhere/);

  assert.match(appSrc, /\bbuildMarsStepAssociativityAndOxygenReserveMatrixPacket\b/);
  assert.match(appSrc, /\bbuildMarsMessageSeenReplayAndPrior24ChainAuditPacket\b/);
  assert.match(
    appSrc,
    /format==='step-associativity-oxygen'[\s\S]*buildMarsStepAssociativityAndOxygenReserveMatrixPacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  assert.match(
    appSrc,
    /format==='message-replay-prior24-chain'[\s\S]*buildMarsMessageSeenReplayAndPrior24ChainAuditPacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  const exportFnMatch = appSrc.match(/async function exportSummary\(\)\{[\s\S]*?\n\}/);
  assert.ok(exportFnMatch, 'exportSummary function found');
  assert.doesNotMatch(exportFnMatch[0], /\binnerHTML\b/);

  // Served UI module syntax validation: node --check + vm.Script parse check on module body
  for (const modPath of ['app.mjs', 'engine.mjs', 'summary.mjs', 'contract/wave17-contracts.mjs']) {
    execFileSync(process.execPath, ['--check', modPath], { cwd: REPO_ROOT });
  }
  const appBodyOnly = appSrc.replace(/^\s*import\s[^\n]*\n/gm, '');
  assert.doesNotThrow(() => new vm.Script(appBodyOnly, { filename: 'app.mjs' }));

  // Ensure wave17-contracts.mjs has zero static node:* imports so browser ESM loads cleanly
  const wave17Src = fs.readFileSync(new URL('../contract/wave17-contracts.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(wave17Src, /^\s*import\s[\s\S]*?from\s+['"]node:/m);

  assert.match(
    ciYml,
    /node contract\/make-step-associativity-and-oxygen-reserve-matrix-packet\.mjs \| diff - contract\/step-associativity-and-oxygen-reserve-matrix-packet\.json/,
  );
  assert.match(
    ciYml,
    /node contract\/make-message-seen-replay-and-prior24-chain-audit-packet\.mjs \| diff - contract\/message-seen-replay-and-prior24-chain-audit-packet\.json/,
  );
  assert.match(ciYml, /Verify all 26 static JSON contracts/);
  assert.match(ciYml, /node contract\/verify-contracts\.mjs/);
});
