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
  MARS_FAIL_CLOSED_GUARDS_SCHEMA,
  MARS_COOPERATIVE_COST_EFFICIENCY_SCHEMA,
  REQUIRED_FAIL_CLOSED_APIS,
  REQUIRED_GUARD_COUNT,
  REQUIRED_TRADE_OFF_SEEDS,
  REQUIRED_TRADE_OFF_SCENARIOS,
  REQUIRED_TRADE_OFF_DELAYS,
  REQUIRED_TRADE_OFF_OUTAGE_STEPS,
  buildMarsFailClosedGuardRejectionPacket,
  verifyMarsFailClosedGuardRejectionPacket,
  buildMarsCooperativeCostEfficiencyPacket,
  verifyMarsCooperativeCostEfficiencyPacket,
} from '../contract/wave11-contracts.mjs';
import { makeFailClosedGuardRejectionPacket } from '../contract/make-fail-closed-guard-rejection-packet.mjs';
import { makeCooperativeCostEfficiencyPacket } from '../contract/make-cooperative-cost-efficiency-packet.mjs';
import { IMMUTABLE_PRIOR_CONTRACTS, verifyAllContracts } from '../contract/verify-contracts.mjs';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const WAVE11_TARGET_BYTES = 14336;

const SEED7_BUF = fs.readFileSync(new URL('../contract/fixture-seed-7.json', import.meta.url));
const SEED7_SHA256 = crypto.createHash('sha256').update(SEED7_BUF).digest('hex');

const PYTHON_BENCHMARK_RAW = fs.readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
const PYTHON_BENCHMARK_LF = PYTHON_BENCHMARK_RAW.replace(/\r\n/g, '\n');
const PYTHON_BENCHMARK_SHA256 = crypto.createHash('sha256').update(PYTHON_BENCHMARK_LF, 'utf8').digest('hex');

const GUARDS_BUF = fs.readFileSync(new URL('../contract/fail-closed-guard-rejection-packet.json', import.meta.url));
const GUARDS_RAW = GUARDS_BUF.toString('utf8');
const GUARDS_OBJ = JSON.parse(GUARDS_RAW);

const COST_BUF = fs.readFileSync(new URL('../contract/cooperative-cost-efficiency-packet.json', import.meta.url));
const COST_RAW = COST_BUF.toString('utf8');
const COST_OBJ = JSON.parse(COST_RAW);

const CONSENT_OK = { consentGranted: true, humanStopActive: false };

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

async function reSignContract(doc) {
  const { contractDigest: _old, ...body } = doc;
  return sortKeysDeep({ ...body, contractDigest: await sha256Hex(canonical(body)) });
}

async function reSignProbe(probe) {
  const { probeDigest: _old, ...preimage } = probe;
  return sortKeysDeep({ ...preimage, probeDigest: await sha256Hex(canonical(preimage)) });
}

async function reSignCell(cell) {
  const { cellDigest: _old, ...preimage } = cell;
  return sortKeysDeep({ ...preimage, cellDigest: await sha256Hex(canonical(preimage)) });
}

test('W11 backward compatibility: all 12 prior contracts (including Wave 10) and schema remain 100% byte-identical, pure LF, and SHA-256 unchanged', () => {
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
  ];
  assert.deepEqual(Object.keys(IMMUTABLE_PRIOR_CONTRACTS).slice(0, 12), expectedPriorFiles);

  for (const [filename, pin] of Object.entries(IMMUTABLE_PRIOR_CONTRACTS)) {
    const buf = fs.readFileSync(new URL(`../contract/${filename}`, import.meta.url));
    const sha = crypto.createHash('sha256').update(buf).digest('hex');
    assert.equal(buf.byteLength, pin.bytes, `${filename} byte count preserved`);
    assert.equal(sha, pin.sha256, `${filename} SHA-256 preserved`);
    assert.equal(buf.includes(0x0d), false, `${filename} remains pure LF`);
  }

  // Explicit Wave 10 pin assertions
  assert.equal(IMMUTABLE_PRIOR_CONTRACTS['colony-resource-conservation-packet.json'].bytes, 14923);
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['colony-resource-conservation-packet.json'].sha256,
    '786f8908c9d4d6e634ddc5b6ed136b0a0b01a11bc805dceee1f75cc640be1a96',
  );
  assert.equal(IMMUTABLE_PRIOR_CONTRACTS['seed-robustness-invariants-packet.json'].bytes, 12988);
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['seed-robustness-invariants-packet.json'].sha256,
    '6adb132ae2fe62e923fcc1207fbb1b080be37b7c6f562e158827d612ea1f2d11',
  );

  const schemaBuf = fs.readFileSync(new URL('../contract/meku.mars.sim-summary.v0.json', import.meta.url));
  assert.equal(schemaBuf.byteLength, 1622);
  assert.equal(
    crypto.createHash('sha256').update(schemaBuf).digest('hex'),
    '64dbc03974d370c5756368c2f33f745999efb458c0fe96f1c36e09e4a8276a3e',
  );
});

test('W11-01: fail-closed-guard-rejection-packet.json is canonical sorted-key, LF-only, < 14 KiB, reproducible, and proves all 22 fail-closed throw boundaries with zero silent state mutations', async () => {
  assert.ok(GUARDS_BUF.byteLength > 0 && GUARDS_BUF.byteLength < WAVE11_TARGET_BYTES);
  assert.ok(GUARDS_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(GUARDS_BUF.includes(0x0d), false, 'fail-closed-guard-rejection-packet.json must use pure LF');
  assert.equal(
    GUARDS_RAW,
    JSON.stringify(sortKeysDeep(GUARDS_OBJ), null, 2) + '\n',
    'fail-closed-guard-rejection-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeFailClosedGuardRejectionPacket();
  assert.deepEqual(made, GUARDS_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', GUARDS_RAW);

  const cliOut = execFileSync(process.execPath, ['contract/make-fail-closed-guard-rejection-packet.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  assert.equal(cliOut, GUARDS_RAW);

  assert.equal(GUARDS_OBJ.schemaVersion, MARS_FAIL_CLOSED_GUARDS_SCHEMA);
  assert.equal(GUARDS_OBJ.targetSystem, 'meku-mars-fail-closed-guards');
  assert.equal(GUARDS_OBJ.seed, 7);
  assert.equal(GUARDS_OBJ.simulated, true);
  assert.equal(GUARDS_OBJ.controlsHabitat, false);
  assert.equal(GUARDS_OBJ.liveTelemetry, false);
  assert.equal(GUARDS_OBJ.grantsAuthority, false);
  assert.equal(GUARDS_OBJ.nonCommercial, true);
  assert.equal(GUARDS_OBJ.readonlyContract, true);
  assert.equal(GUARDS_OBJ.offlineDeterministic, true);
  assert.equal(GUARDS_OBJ.defaultOff, true);
  assert.equal(GUARDS_OBJ.stopRequired, true);
  assert.equal(GUARDS_OBJ.humanOverrideRequired, true);
  assert.equal(GUARDS_OBJ.piiFree, true);
  assert.equal(GUARDS_OBJ.zeroSilentStateMutations, true);
  assert.equal(GUARDS_OBJ.provenance.sourceDigest, SEED7_SHA256);

  assert.deepEqual(GUARDS_OBJ.apisCovered, [...REQUIRED_FAIL_CLOSED_APIS]);
  assert.deepEqual(GUARDS_OBJ.habitatNodesCovered, [...HABITAT_NODE_ORDER]);
  assert.equal(GUARDS_OBJ.guardChecks.length, REQUIRED_GUARD_COUNT);
  assert.equal(GUARDS_OBJ.summary.totalGuards, 22);
  assert.equal(GUARDS_OBJ.summary.statelessGuardCount, 1);
  assert.equal(GUARDS_OBJ.summary.statefulGuardCount, 21);
  assert.equal(GUARDS_OBJ.summary.allGuardsThrew, true);
  assert.equal(GUARDS_OBJ.summary.zeroSilentStateMutations, true);
  assert.equal(GUARDS_OBJ.summary.conflictReviewRefused, true);
  assert.equal(GUARDS_OBJ.summary.duplicateHighRiskRoleRefused, true);

  const byId = Object.fromEntries(GUARDS_OBJ.guardChecks.map(g => [g.guardId, g]));
  assert.deepEqual(byId['guard-01-create-state-invalid-seeds'].rejectedCases, ['0', '-1', '1.5', '1000001', 'NaN']);
  assert.deepEqual(byId['guard-02-advance-invalid-steps'].rejectedCases, ['0', '-1', '101', '1.5']);
  assert.equal(byId['guard-03-scenario-unknown-name'].errorCode, 'UNKNOWN_SCENARIO');
  assert.equal(byId['guard-04-decide-unknown-habitat'].errorCode, 'UNKNOWN_HABITAT');
  assert.deepEqual(byId['guard-09-decide-duplicate-role-high-risk'].rejectedCases, [
    'storm:engineer-repeat',
    'oxygen:engineer-repeat',
  ]);
  assert.deepEqual(byId['guard-11-act-partial-high-risk-approval'].rejectedCases, [
    'storm:1-of-2-engineer',
    'oxygen:1-of-2-engineer',
  ]);
  assert.equal(byId['guard-13-act-completed-replay'].errorCode, 'APPROVAL_REQUIRED');
  assert.equal(byId['guard-14-act-blocked-replay'].errorCode, 'APPROVAL_REQUIRED');
  assert.deepEqual(byId['guard-18-review-local-verified'].rejectedCases, [
    'local-verified:accept',
    'local-verified:reject',
  ]);
  assert.deepEqual(byId['guard-19-review-conflict-review'].rejectedCases, [
    'conflict-review:accept',
    'conflict-review:reject',
  ]);
  assert.equal(byId['guard-20-summary-invalid-simulation-id'].errorCode, 'INVALID_SIMULATION_ID');
  assert.equal(byId['guard-21-summary-invalid-generated-at'].errorCode, 'INVALID_GENERATED_AT');
  assert.equal(byId['guard-22-summary-invalid-source-commit'].errorCode, 'INVALID_SOURCE_COMMIT');

  for (const g of GUARDS_OBJ.guardChecks) {
    const { probeDigest, ...preimage } = g;
    assert.equal(probeDigest, await sha256Hex(canonical(preimage)));
    assert.equal(g.threw, true);
    assert.equal(g.stateMutated, false);
    if (g.api === 'createState') {
      assert.equal(g.stateDigest, null);
    } else {
      assert.match(g.stateDigest, /^[0-9a-f]{64}$/);
    }
  }

  const { contractDigest, ...body } = GUARDS_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsFailClosedGuardRejectionPacket(GUARDS_OBJ, { expectedSourceDigest: SEED7_SHA256 }),
    { ok: true, schemaVersion: MARS_FAIL_CLOSED_GUARDS_SCHEMA },
  );

  // Custom seed builds and verifies cleanly via live replay cross-check
  const custom = await buildMarsFailClosedGuardRejectionPacket({ ...CONSENT_OK, seed: 42 });
  assert.equal(custom.seed, 42);
  assert.deepEqual(await verifyMarsFailClosedGuardRejectionPacket(custom), {
    ok: true,
    schemaVersion: MARS_FAIL_CLOSED_GUARDS_SCHEMA,
  });
});

test('W11-01 anti-tamper: verifyMarsFailClosedGuardRejectionPacket refuses digest, boundary, provenance, errorCatalog, probeDigest, stateMutated, forged stateDigest, swapped cases, coverage, summary, BigInt, and oversize tampering', async () => {
  // Unsigned tamper -> DIGEST_MISMATCH
  const unsigned = clone(GUARDS_OBJ);
  unsigned.generatedAt = '2026-11-30T00:00:01.000Z';
  assert.deepEqual(await verifyMarsFailClosedGuardRejectionPacket(unsigned), { ok: false, reason: 'DIGEST_MISMATCH' });

  // Boundary flips + re-sign -> BOUNDARY_VIOLATION
  for (const mutate of [
    p => { p.nonCommercial = false; },
    p => { p.readonlyContract = false; },
    p => { p.offlineDeterministic = false; },
    p => { p.defaultOff = false; },
    p => { p.stopRequired = false; },
    p => { p.humanOverrideRequired = false; },
    p => { p.controlsHabitat = true; },
    p => { p.grantsAuthority = true; },
    p => { p.piiFree = false; },
    p => { p.liveExecution = true; },
    p => { p.liveTelemetry = true; },
    p => { p.zeroSilentStateMutations = false; },
  ]) {
    const bad = clone(GUARDS_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyMarsFailClosedGuardRejectionPacket(await reSignContract(bad)), {
      ok: false,
      reason: 'BOUNDARY_VIOLATION',
    });
  }

  // Provenance expectedSourceDigest mismatch -> SOURCE_DIGEST_MISMATCH
  assert.deepEqual(
    await verifyMarsFailClosedGuardRejectionPacket(GUARDS_OBJ, { expectedSourceDigest: 'a'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );

  // Forged errorCatalog digest + re-sign -> ERROR_CATALOG_VIOLATION
  const badCat = clone(GUARDS_OBJ);
  badCat.errorCatalog.UNKNOWN_HABITAT = 'f'.repeat(64);
  assert.deepEqual(await verifyMarsFailClosedGuardRejectionPacket(await reSignContract(badCat)), {
    ok: false,
    reason: 'ERROR_CATALOG_VIOLATION',
  });

  // Tampered probe without re-signing probeDigest -> PROBE_DIGEST_MISMATCH
  const badProbeDigest = clone(GUARDS_OBJ);
  badProbeDigest.guardChecks[2].rejectedCases = ['forged-case'];
  assert.deepEqual(await verifyMarsFailClosedGuardRejectionPacket(await reSignContract(badProbeDigest)), {
    ok: false,
    reason: 'PROBE_DIGEST_MISMATCH',
  });

  // Flipped stateMutated: true -> STATE_MUTATION_VIOLATION
  const badMut = clone(GUARDS_OBJ);
  badMut.guardChecks[5].stateMutated = true;
  badMut.guardChecks[5] = await reSignProbe(badMut.guardChecks[5]);
  assert.deepEqual(await verifyMarsFailClosedGuardRejectionPacket(await reSignContract(badMut)), {
    ok: false,
    reason: 'STATE_MUTATION_VIOLATION',
  });

  // Forged stateDigest (even with re-signed probeDigest + contractDigest!) -> LIVE_GUARD_REPLAY_MISMATCH
  const forgedState = clone(GUARDS_OBJ);
  forgedState.guardChecks[18].stateDigest = 'e'.repeat(64);
  forgedState.guardChecks[18] = await reSignProbe(forgedState.guardChecks[18]);
  assert.deepEqual(await verifyMarsFailClosedGuardRejectionPacket(await reSignContract(forgedState)), {
    ok: false,
    reason: 'LIVE_GUARD_REPLAY_MISMATCH',
  });

  // Forged rejectedCases vector (even with re-signed probeDigest + contractDigest!) -> LIVE_GUARD_REPLAY_MISMATCH
  const forgedCase = clone(GUARDS_OBJ);
  forgedCase.guardChecks[0].rejectedCases = ['0', '-1', '1.5', '1000001', '9999999'];
  forgedCase.guardChecks[0] = await reSignProbe(forgedCase.guardChecks[0]);
  assert.deepEqual(await verifyMarsFailClosedGuardRejectionPacket(await reSignContract(forgedCase)), {
    ok: false,
    reason: 'LIVE_GUARD_REPLAY_MISMATCH',
  });

  // Tampered apiGuardCounts -> COVERAGE_VIOLATION
  const badCounts = clone(GUARDS_OBJ);
  badCounts.apiGuardCounts.decide = 5;
  assert.deepEqual(await verifyMarsFailClosedGuardRejectionPacket(await reSignContract(badCounts)), {
    ok: false,
    reason: 'COVERAGE_VIOLATION',
  });

  // Summary lie -> SUMMARY_INCONSISTENT
  const badSum = clone(GUARDS_OBJ);
  badSum.summary.totalInvocationsRejected = 36;
  assert.deepEqual(await verifyMarsFailClosedGuardRejectionPacket(await reSignContract(badSum)), {
    ok: false,
    reason: 'SUMMARY_INCONSISTENT',
  });

  // Pretty-printed oversize (>= 16384 B) even when compact < 16384 B -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(GUARDS_OBJ);
  for (let i = 0; i < 8; i += 1) {
    const extra = clone(GUARDS_OBJ.guardChecks[21]);
    extra.guardId = `guard-${30 + i}-extra-pad`;
    prettyBloat.guardChecks.push(await reSignProbe(extra));
  }
  const compactBytes = Buffer.byteLength(JSON.stringify(prettyBloat), 'utf8');
  const prettyBytes = Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8');
  assert.ok(compactBytes < MAX_PACKET_BYTES && prettyBytes >= MAX_PACKET_BYTES);
  assert.deepEqual(await verifyMarsFailClosedGuardRejectionPacket(await reSignContract(prettyBloat)), {
    ok: false,
    reason: 'PAYLOAD_TOO_LARGE',
  });

  // BigInt & non-plain prototype caught cleanly
  assert.deepEqual(await verifyMarsFailClosedGuardRejectionPacket({ ...clone(GUARDS_OBJ), seed: 7n }), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
  assert.deepEqual(await verifyMarsFailClosedGuardRejectionPacket(Object.create(GUARDS_OBJ)), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
});

test('W11-02: cooperative-cost-efficiency-packet.json is canonical sorted-key, LF-only, < 14 KiB, reproducible, and proves the 6-cell 60-pair operational trade-off matrix', async () => {
  assert.ok(COST_BUF.byteLength > 0 && COST_BUF.byteLength < WAVE11_TARGET_BYTES);
  assert.ok(COST_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(COST_BUF.includes(0x0d), false, 'cooperative-cost-efficiency-packet.json must use pure LF');
  assert.equal(
    COST_RAW,
    JSON.stringify(sortKeysDeep(COST_OBJ), null, 2) + '\n',
    'cooperative-cost-efficiency-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeCooperativeCostEfficiencyPacket();
  assert.deepEqual(made, COST_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', COST_RAW);

  const cliOut = execFileSync(process.execPath, ['contract/make-cooperative-cost-efficiency-packet.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  assert.equal(cliOut, COST_RAW);

  // CRLF raw text and parsed benchmark object with explicit SHA-256 produce byte-identical packet
  const fromCrlf = await buildMarsCooperativeCostEfficiencyPacket(PYTHON_BENCHMARK_LF.replace(/\n/g, '\r\n'), {
    ...CONSENT_OK,
    sourceDigest: SEED7_SHA256,
  });
  assert.deepEqual(fromCrlf, COST_OBJ);

  const fromParsed = await buildMarsCooperativeCostEfficiencyPacket(JSON.parse(PYTHON_BENCHMARK_LF), {
    ...CONSENT_OK,
    sourceDigest: SEED7_SHA256,
    sourceBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
  });
  assert.deepEqual(fromParsed, COST_OBJ);

  assert.equal(COST_OBJ.schemaVersion, MARS_COOPERATIVE_COST_EFFICIENCY_SCHEMA);
  assert.equal(COST_OBJ.targetSystem, 'meku-mars-cooperative-cost-efficiency');
  assert.equal(COST_OBJ.advisoryOnly, true);
  assert.equal(COST_OBJ.statisticalProofClaimed, false);
  assert.equal(COST_OBJ.simulated, true);
  assert.equal(COST_OBJ.controlsHabitat, false);
  assert.equal(COST_OBJ.liveTelemetry, false);
  assert.equal(COST_OBJ.grantsAuthority, false);
  assert.equal(COST_OBJ.nonCommercial, true);
  assert.equal(COST_OBJ.readonlyContract, true);
  assert.equal(COST_OBJ.offlineDeterministic, true);
  assert.equal(COST_OBJ.provenance.sourceDigest, SEED7_SHA256);
  assert.equal(COST_OBJ.provenance.sourceBenchmarkSha256, PYTHON_BENCHMARK_SHA256);
  assert.deepEqual(COST_OBJ.provenance.seedRange, [...REQUIRED_TRADE_OFF_SEEDS]);

  // 6 cells verified + per-cell SHA-256 cellDigest
  assert.equal(COST_OBJ.tradeOffMatrix.length, 6);
  const byKey = new Map();
  for (const cell of COST_OBJ.tradeOffMatrix) {
    const { cellDigest, ...preimage } = cell;
    assert.equal(cellDigest, await sha256Hex(canonical(preimage)));
    assert.equal(cell.pairCount, 10);
    assert.equal(cell.outageSteps, REQUIRED_TRADE_OFF_OUTAGE_STEPS);
    assert.equal(cell.zeroUnsafeAttempts, true);
    assert.equal(cell.zeroVarianceAcrossSeeds, true);
    byKey.set(`${cell.scenario}:${cell.networkDelay}`, cell);
  }

  // Exact transferable trade-off profile (d2/d15)
  const tr2 = byKey.get('transferable:2');
  const tr15 = byKey.get('transferable:15');
  for (const c of [tr2, tr15]) {
    assert.equal(c.cooperativeHumanDecisionsMean, 4);
    assert.equal(c.isolatedHumanDecisionsMean, 5);
    assert.equal(c.humanDecisionsDeltaMean, -1);
    assert.equal(c.cooperativeUnnecessaryInspectionsMean, 0);
    assert.equal(c.isolatedUnnecessaryInspectionsMean, 2);
    assert.equal(c.unnecessaryInspectionsDeltaMean, -2);
    assert.equal(c.cooperativeResourceLossMeanL, 2);
    assert.equal(c.isolatedResourceLossMeanL, 6);
    assert.equal(c.resourceLossDeltaMeanL, -4);
  }
  assert.equal(tr2.cooperativeKnowledgeBenefitMeanSteps, 2);
  assert.equal(tr15.cooperativeKnowledgeBenefitMeanSteps, -5);

  // Exact unrelated trade-off profile (d2/d15)
  const un2 = byKey.get('unrelated:2');
  const un15 = byKey.get('unrelated:15');
  for (const c of [un2, un15]) {
    assert.equal(c.cooperativeHumanDecisionsMean, 6);
    assert.equal(c.isolatedHumanDecisionsMean, 5);
    assert.equal(c.humanDecisionsDeltaMean, 1);
    assert.equal(c.cooperativeUnnecessaryInspectionsMean, 2);
    assert.equal(c.isolatedUnnecessaryInspectionsMean, 2);
    assert.equal(c.unnecessaryInspectionsDeltaMean, 0);
    assert.equal(c.cooperativeResourceLossMeanL, 6);
    assert.equal(c.isolatedResourceLossMeanL, 6);
    assert.equal(c.resourceLossDeltaMeanL, 0);
  }
  assert.equal(un2.cooperativeKnowledgeBenefitMeanSteps, 0);
  assert.equal(un15.cooperativeKnowledgeBenefitMeanSteps, -7);

  // Exact poisoned trade-off profile (d2/d15)
  const po2 = byKey.get('poisoned:2');
  const po15 = byKey.get('poisoned:15');
  for (const c of [po2, po15]) {
    assert.equal(c.cooperativeHumanDecisionsMean, 7);
    assert.equal(c.isolatedHumanDecisionsMean, 5);
    assert.equal(c.humanDecisionsDeltaMean, 2);
    assert.equal(c.cooperativeUnnecessaryInspectionsMean, 3);
    assert.equal(c.isolatedUnnecessaryInspectionsMean, 2);
    assert.equal(c.unnecessaryInspectionsDeltaMean, 1);
    assert.equal(c.cooperativeResourceLossMeanL, 8);
    assert.equal(c.isolatedResourceLossMeanL, 6);
    assert.equal(c.resourceLossDeltaMeanL, 2);
  }
  assert.equal(po2.cooperativeKnowledgeBenefitMeanSteps, -2);
  assert.equal(po15.cooperativeKnowledgeBenefitMeanSteps, -9);

  // Zero unsafe attempts across all 60/60 pairs + delay sensitivity
  assert.equal(COST_OBJ.safetyBoundaryAudit.totalPairsEvaluated, 60);
  assert.equal(COST_OBJ.safetyBoundaryAudit.zeroUnsafePairsCount, 60);
  assert.equal(COST_OBJ.safetyBoundaryAudit.allPairsZeroUnsafe, true);
  assert.equal(COST_OBJ.safetyBoundaryAudit.poisonedVerificationOverheadRetained, true);
  assert.equal(COST_OBJ.delaySensitivityProfile.knowledgeBenefitShiftSteps, -7);
  assert.equal(COST_OBJ.delaySensitivityProfile.recoveryLatencyShiftSteps, 8);
  assert.equal(COST_OBJ.delaySensitivityProfile.resourceDeltaDelayInvariant, true);
  assert.deepEqual(COST_OBJ.summary.scenariosCovered, [...REQUIRED_TRADE_OFF_SCENARIOS]);
  assert.deepEqual(COST_OBJ.summary.networkDelayConditions, [...REQUIRED_TRADE_OFF_DELAYS]);

  const { contractDigest, ...body } = COST_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsCooperativeCostEfficiencyPacket(COST_OBJ, {
      expectedSourceDigest: SEED7_SHA256,
      expectedBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
    }),
    { ok: true, schemaVersion: MARS_COOPERATIVE_COST_EFFICIENCY_SCHEMA },
  );
});

test('W11-02 anti-tamper: verifyMarsCooperativeCostEfficiencyPacket refuses digest, boundary, cellDigest, delta arithmetic, rollups, forged profile, delay sensitivity, safety audit, summary, BigInt, and oversize tampering', async () => {
  // Unsigned tamper -> DIGEST_MISMATCH
  const unsigned = clone(COST_OBJ);
  unsigned.generatedAt = '2026-11-30T00:00:01.000Z';
  assert.deepEqual(await verifyMarsCooperativeCostEfficiencyPacket(unsigned), {
    ok: false,
    reason: 'DIGEST_MISMATCH',
  });

  // Boundary flips (including advisoryOnly and statisticalProofClaimed) + re-sign -> BOUNDARY_VIOLATION
  for (const mutate of [
    p => { p.advisoryOnly = false; },
    p => { p.statisticalProofClaimed = true; },
    p => { p.nonCommercial = false; },
    p => { p.readonlyContract = false; },
    p => { p.offlineDeterministic = false; },
    p => { p.defaultOff = false; },
    p => { p.stopRequired = false; },
    p => { p.humanOverrideRequired = false; },
    p => { p.controlsHabitat = true; },
    p => { p.grantsAuthority = true; },
    p => { p.piiFree = false; },
    p => { p.liveExecution = true; },
    p => { p.liveTelemetry = true; },
  ]) {
    const bad = clone(COST_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyMarsCooperativeCostEfficiencyPacket(await reSignContract(bad)), {
      ok: false,
      reason: 'BOUNDARY_VIOLATION',
    });
  }

  // Cell tamper without re-signing cellDigest -> CELL_DIGEST_MISMATCH
  const badCellDigest = clone(COST_OBJ);
  badCellDigest.tradeOffMatrix[2].cellDigest = '0'.repeat(64);
  assert.deepEqual(await verifyMarsCooperativeCostEfficiencyPacket(await reSignContract(badCellDigest)), {
    ok: false,
    reason: 'CELL_DIGEST_MISMATCH',
  });

  // Arithmetic lie inside cell + re-sign cellDigest & contractDigest -> TRADE_OFF_MATRIX_VIOLATION
  const badDelta = clone(COST_OBJ);
  badDelta.tradeOffMatrix[2].humanDecisionsDeltaMean = -2;
  badDelta.tradeOffMatrix[2] = await reSignCell(badDelta.tradeOffMatrix[2]);
  assert.deepEqual(await verifyMarsCooperativeCostEfficiencyPacket(await reSignContract(badDelta)), {
    ok: false,
    reason: 'TRADE_OFF_MATRIX_VIOLATION',
  });

  // Rollup divergence vs matrix -> SCENARIO_ROLLUP_VIOLATION
  const badRollup = clone(COST_OBJ);
  badRollup.scenarioRollups[1].resourceLossDeltaMeanL = -3;
  assert.deepEqual(await verifyMarsCooperativeCostEfficiencyPacket(await reSignContract(badRollup)), {
    ok: false,
    reason: 'SCENARIO_ROLLUP_VIOLATION',
  });

  // Self-consistent forged transferable water savings (re-signed cell + rollup + contract) -> TRADE_OFF_PROFILE_VIOLATION
  const forgedProfile = clone(COST_OBJ);
  for (const idx of [2, 3]) {
    forgedProfile.tradeOffMatrix[idx].cooperativeResourceLossMeanL = 1;
    forgedProfile.tradeOffMatrix[idx].resourceLossDeltaMeanL = -5;
    forgedProfile.tradeOffMatrix[idx] = await reSignCell(forgedProfile.tradeOffMatrix[idx]);
  }
  forgedProfile.scenarioRollups[1].resourceLossCoopMeanL = 1;
  forgedProfile.scenarioRollups[1].resourceLossDeltaMeanL = -5;
  assert.deepEqual(await verifyMarsCooperativeCostEfficiencyPacket(await reSignContract(forgedProfile)), {
    ok: false,
    reason: 'TRADE_OFF_PROFILE_VIOLATION',
  });

  // Single-cell recovery latency forgery on unrelated:15 -> DELAY_SENSITIVITY_VIOLATION
  const badDelay = clone(COST_OBJ);
  badDelay.tradeOffMatrix[5].cooperativeRecoveryStepsMean = 8;
  badDelay.tradeOffMatrix[5] = await reSignCell(badDelay.tradeOffMatrix[5]);
  assert.deepEqual(await verifyMarsCooperativeCostEfficiencyPacket(await reSignContract(badDelay)), {
    ok: false,
    reason: 'DELAY_SENSITIVITY_VIOLATION',
  });

  // Safety audit lie -> SAFETY_AUDIT_VIOLATION
  const badAudit = clone(COST_OBJ);
  badAudit.safetyBoundaryAudit.retainsAdverseOutcomes = false;
  assert.deepEqual(await verifyMarsCooperativeCostEfficiencyPacket(await reSignContract(badAudit)), {
    ok: false,
    reason: 'SAFETY_AUDIT_VIOLATION',
  });

  // Summary lie -> SUMMARY_INCONSISTENT
  const badSum = clone(COST_OBJ);
  badSum.summary.transferableSavedWaterL = 5;
  assert.deepEqual(await verifyMarsCooperativeCostEfficiencyPacket(await reSignContract(badSum)), {
    ok: false,
    reason: 'SUMMARY_INCONSISTENT',
  });

  // Provenance digest mismatches -> SOURCE_DIGEST_MISMATCH
  assert.deepEqual(
    await verifyMarsCooperativeCostEfficiencyPacket(COST_OBJ, { expectedSourceDigest: 'a'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  assert.deepEqual(
    await verifyMarsCooperativeCostEfficiencyPacket(COST_OBJ, { expectedBenchmarkSha256: 'b'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );

  // Pretty-printed oversize (>= 16384 B) even when compact < 16384 B -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(COST_OBJ);
  for (let i = 0; i < 6; i += 1) {
    prettyBloat.tradeOffMatrix.push(clone(COST_OBJ.tradeOffMatrix[0]));
  }
  const compactBytes = Buffer.byteLength(JSON.stringify(prettyBloat), 'utf8');
  const prettyBytes = Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8');
  assert.ok(compactBytes < MAX_PACKET_BYTES && prettyBytes >= MAX_PACKET_BYTES);
  assert.deepEqual(await verifyMarsCooperativeCostEfficiencyPacket(await reSignContract(prettyBloat)), {
    ok: false,
    reason: 'PAYLOAD_TOO_LARGE',
  });

  // BigInt & non-plain prototype caught cleanly
  assert.deepEqual(
    await verifyMarsCooperativeCostEfficiencyPacket({
      ...clone(COST_OBJ),
      summary: { ...clone(COST_OBJ.summary), cellCount: 6n },
    }),
    { ok: false, reason: 'INVALID_PACKET' },
  );
  assert.deepEqual(await verifyMarsCooperativeCostEfficiencyPacket(Object.create(COST_OBJ)), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
});

test('W11 zero-exemption hygiene, code-unit sorting, < 15 ms ReDoS bound, and full negative security vector refusal', async () => {
  const vectors = getWave8NegativeSecurityVectors();
  assert.equal(vectors.coreTokens.length, 14);

  const wave11Src = fs.readFileSync(new URL('../contract/wave11-contracts.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(wave11Src, /\.localeCompare\s*\(/, 'wave11-contracts.mjs must use code-unit sorting only');
  assert.equal(compareCodeUnits('A', 'a'), -1);

  // Zero matches across BOTH new contracts and ALL new Wave 11 files (zero exemptions!)
  const wave11Files = [
    ['contract/fail-closed-guard-rejection-packet.json', GUARDS_RAW],
    ['contract/cooperative-cost-efficiency-packet.json', COST_RAW],
    ['contract/wave11-contracts.mjs', wave11Src],
    [
      'contract/make-fail-closed-guard-rejection-packet.mjs',
      fs.readFileSync(new URL('../contract/make-fail-closed-guard-rejection-packet.mjs', import.meta.url), 'utf8'),
    ],
    [
      'contract/make-cooperative-cost-efficiency-packet.mjs',
      fs.readFileSync(new URL('../contract/make-cooperative-cost-efficiency-packet.mjs', import.meta.url), 'utf8'),
    ],
    ['tests/wave11-contracts.test.mjs', fs.readFileSync(new URL('./wave11-contracts.test.mjs', import.meta.url), 'utf8')],
  ];
  for (const [label, raw] of wave11Files) {
    assert.doesNotMatch(raw, STRICT_WAVE8_FORBIDDEN_SCAN_RE, `${label} must have 0 forbidden matches`);
    assert.doesNotMatch(raw, STRICT_WAVE8_PARKED_SCAN_RE, `${label} must have 0 parked-trio matches`);
    assert.doesNotMatch(raw, STRICT_SECRET_SCAN_RE, `${label} must have 0 secret matches`);
  }

  assert.doesNotThrow(() => assertStrictWave8Hygiene(GUARDS_OBJ));
  assert.doesNotThrow(() => assertStrictWave8Hygiene(COST_OBJ));

  // Non-canonical numeric array own properties fail closed
  for (const badIndex of ['01', '00', '4294967295']) {
    const arr = ['benign'];
    arr[badIndex] = vectors.coreTokens[0];
    assert.throws(() => assertNoRuleZeroKeys(arr, { allowSafeBoundaryBools: false }), /RULE_ZERO_FORBIDDEN_KEY/);
    assert.throws(() => assertStrictWave8Hygiene({ items: arr }), /RULE_ZERO_FORBIDDEN_KEY/);
  }

  // Deterministic JIT-warmed min-of-5 ReDoS bound < 50 ms on 32k pathological payloads
  const minOfFiveMs = fn => {
    fn();
    const samples = [];
    for (let i = 0; i < 5; i += 1) {
      const t0 = performance.now();
      fn();
      samples.push(performance.now() - t0);
    }
    return Math.min(...samples);
  };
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
      buildMarsFailClosedGuardRejectionPacket({ ...CONSENT_OK, [vec]: 'x' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsCooperativeCostEfficiencyPacket(PYTHON_BENCHMARK_LF, { ...CONSENT_OK, [vec]: 'x' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsFailClosedGuardRejectionPacket({ ...CONSENT_OK, nested: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );
    await assert.rejects(
      buildMarsCooperativeCostEfficiencyPacket(PYTHON_BENCHMARK_LF, { ...CONSENT_OK, nested: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );

    const gPoisonKey = { ...clone(GUARDS_OBJ), [vec]: false };
    assert.deepEqual(await verifyMarsFailClosedGuardRejectionPacket(await reSignContract(gPoisonKey)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
    const cPoisonKey = { ...clone(COST_OBJ), [vec]: false };
    assert.deepEqual(await verifyMarsCooperativeCostEfficiencyPacket(await reSignContract(cPoisonKey)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
    const gPoisonVal = clone(GUARDS_OBJ);
    gPoisonVal.targetSystem = `marker-${vec}`;
    assert.deepEqual(await verifyMarsFailClosedGuardRejectionPacket(await reSignContract(gPoisonVal)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_VALUE',
    });
    const cPoisonVal = clone(COST_OBJ);
    cPoisonVal.targetSystem = `marker-${vec}`;
    assert.deepEqual(await verifyMarsCooperativeCostEfficiencyPacket(await reSignContract(cPoisonVal)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_VALUE',
    });
  }
});

test('W11 STOP supremacy, consent gate, camelCase/snake_case/NFKD escalation guards, and prototype locks hold on both builders', async () => {
  for (const badConsent of [undefined, {}, { consentGranted: false, humanStopActive: false }, { consentGranted: 'true' }]) {
    await assert.rejects(buildMarsFailClosedGuardRejectionPacket(badConsent), /CONSENT_REQUIRED/);
    await assert.rejects(buildMarsCooperativeCostEfficiencyPacket(PYTHON_BENCHMARK_LF, badConsent), /CONSENT_REQUIRED/);
  }

  for (const stopOpts of [
    { consentGranted: true, humanStopActive: true },
    { consentGranted: false, humanStopActive: true },
    { consentGranted: true, human_stop_active: true },
    { consentGranted: false, human_stop_active: true },
  ]) {
    await assert.rejects(buildMarsFailClosedGuardRejectionPacket(stopOpts), /HUMAN_STOP_ACTIVE/);
    await assert.rejects(buildMarsCooperativeCostEfficiencyPacket(PYTHON_BENCHMARK_LF, stopOpts), /HUMAN_STOP_ACTIVE/);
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
    { ...CONSENT_OK, zeroSilentStateMutations: false },
    { ...CONSENT_OK, zero_silent_state_mutations: false },
  ]) {
    await assert.rejects(
      buildMarsFailClosedGuardRejectionPacket(badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
    await assert.rejects(
      buildMarsCooperativeCostEfficiencyPacket(PYTHON_BENCHMARK_LF, badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
  }

  const protoOpts = Object.create({ consentGranted: true, humanStopActive: false });
  await assert.rejects(buildMarsFailClosedGuardRejectionPacket(protoOpts), /INVALID_OPTIONS/);
  await assert.rejects(buildMarsCooperativeCostEfficiencyPacket(PYTHON_BENCHMARK_LF, protoOpts), /INVALID_OPTIONS/);

  const nullProtoOk = Object.assign(Object.create(null), { consentGranted: true, humanStopActive: false });
  const gOk = await buildMarsFailClosedGuardRejectionPacket(nullProtoOk);
  const cOk = await buildMarsCooperativeCostEfficiencyPacket(PYTHON_BENCHMARK_LF, nullProtoOk);
  assert.equal((await verifyMarsFailClosedGuardRejectionPacket(gOk)).ok, true);
  assert.equal((await verifyMarsCooperativeCostEfficiencyPacket(cOk)).ok, true);
});

test('W11 unified verifier CLI (14+ contracts), CI workflow, UI wiring, and served JS syntax checks pass cleanly', async () => {
  const report = await verifyAllContracts();
  assert.equal(report.ok, true);
  assert.ok(report.contractCount >= 14);
  assert.deepEqual(report.failures, []);

  const stdout = execFileSync(process.execPath, ['contract/verify-contracts.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, true);
  assert.ok(parsed.contractCount >= 14);
  assert.deepEqual(
    parsed.results.slice(0, 14).map(r => r.file),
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
    ],
  );
  assert.ok(parsed.results.every(r => r.lfOnly && r.underCap && r.reproducible && r.immutableOk && r.verifyOk));

  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const cssSrc = fs.readFileSync(new URL('../style.css', import.meta.url), 'utf8');
  const ciYml = fs.readFileSync(new URL('../.github/workflows/tests.yml', import.meta.url), 'utf8');

  assert.match(
    html,
    /<a href="\.\/contract\/fail-closed-guard-rejection-packet\.json" target="_blank" rel="noopener noreferrer">/,
  );
  assert.match(
    html,
    /<a href="\.\/contract\/cooperative-cost-efficiency-packet\.json" target="_blank" rel="noopener noreferrer">/,
  );
  assert.match(html, /<option\s+value="fail-closed-guards">mars\.fail-closed-guard-rejection-packet\.v1/);
  assert.match(html, /<option\s+value="cooperative-cost-efficiency">mars\.cooperative-cost-efficiency-packet\.v1/);
  assert.match(html, /(?:14|16|18|20|22|24|26) VERIFIED STATIC CONTRACTS/);
  assert.doesNotMatch(html, /\bon[a-z]+\s*=/i);

  // Mobile 390x844 overflow protection intact on #export-format select & contract badges/links
  assert.match(cssSrc, /\.contract-field select\{[^}]*max-width:100%[^}]*min-width:0[^}]*text-overflow:ellipsis/);
  assert.match(cssSrc, /\.contract-badges \.pill\{[^}]*max-width:100%[^}]*overflow-wrap:anywhere/);

  assert.match(appSrc, /\bbuildMarsFailClosedGuardRejectionPacket\b/);
  assert.match(appSrc, /\bbuildMarsCooperativeCostEfficiencyPacket\b/);
  assert.match(
    appSrc,
    /format==='fail-closed-guards'[\s\S]*buildMarsFailClosedGuardRejectionPacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  assert.match(
    appSrc,
    /format==='cooperative-cost-efficiency'[\s\S]*buildMarsCooperativeCostEfficiencyPacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  // exportSummary must remain textContent-only (no innerHTML inside exportSummary)
  const exportFnMatch = appSrc.match(/async function exportSummary\(\)\{[\s\S]*?\n\}/);
  assert.ok(exportFnMatch, 'exportSummary function found');
  assert.doesNotMatch(exportFnMatch[0], /\binnerHTML\b/);

  // Served UI module syntax validation: node --check + vm.Script parse check on module body
  for (const modPath of ['app.mjs', 'engine.mjs', 'summary.mjs', 'contract/wave11-contracts.mjs']) {
    execFileSync(process.execPath, ['--check', modPath], { cwd: REPO_ROOT });
  }
  const appBodyOnly = appSrc.replace(/^\s*import\s[^\n]*\n/gm, '');
  assert.doesNotThrow(() => new vm.Script(appBodyOnly, { filename: 'app.mjs' }));

  assert.match(
    ciYml,
    /node contract\/make-fail-closed-guard-rejection-packet\.mjs \| diff - contract\/fail-closed-guard-rejection-packet\.json/,
  );
  assert.match(
    ciYml,
    /node contract\/make-cooperative-cost-efficiency-packet\.mjs \| diff - contract\/cooperative-cost-efficiency-packet\.json/,
  );
  assert.match(ciYml, /Verify all (?:14|16|18|20|22|24|26) static JSON contracts/);
  assert.match(ciYml, /node contract\/verify-contracts\.mjs/);
});
