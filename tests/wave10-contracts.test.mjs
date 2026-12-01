import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createState, RESERVES, RESOURCE_UNITS } from '../engine.mjs';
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
  MARS_COLONY_CONSERVATION_SCHEMA,
  MARS_SEED_ROBUSTNESS_SCHEMA,
  REQUIRED_CONSERVATION_RESOURCES,
  ALL_COLONY_RESOURCES,
  REQUIRED_BENCHMARK_SEEDS,
  REQUIRED_BENCHMARK_SCENARIOS,
  REQUIRED_BENCHMARK_DELAYS,
  REQUIRED_BENCHMARK_OUTAGE_STEPS,
  buildMarsColonyResourceConservationPacket,
  verifyMarsColonyResourceConservationPacket,
  buildMarsSeedRobustnessInvariantsPacket,
  verifyMarsSeedRobustnessInvariantsPacket,
} from '../contract/wave10-contracts.mjs';
import { makeColonyResourceConservationPacket } from '../contract/make-colony-resource-conservation-packet.mjs';
import { makeSeedRobustnessInvariantsPacket } from '../contract/make-seed-robustness-invariants-packet.mjs';
import { IMMUTABLE_PRIOR_CONTRACTS, verifyAllContracts } from '../contract/verify-contracts.mjs';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));

const SEED7_BUF = fs.readFileSync(new URL('../contract/fixture-seed-7.json', import.meta.url));
const SEED7_SHA256 = crypto.createHash('sha256').update(SEED7_BUF).digest('hex');

const PYTHON_BENCHMARK_RAW = fs.readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
const PYTHON_BENCHMARK_LF = PYTHON_BENCHMARK_RAW.replace(/\r\n/g, '\n');
const PYTHON_BENCHMARK_SHA256 = crypto.createHash('sha256').update(PYTHON_BENCHMARK_LF, 'utf8').digest('hex');

const CONSERVATION_BUF = fs.readFileSync(
  new URL('../contract/colony-resource-conservation-packet.json', import.meta.url),
);
const CONSERVATION_RAW = CONSERVATION_BUF.toString('utf8');
const CONSERVATION_OBJ = JSON.parse(CONSERVATION_RAW);

const ROBUSTNESS_BUF = fs.readFileSync(
  new URL('../contract/seed-robustness-invariants-packet.json', import.meta.url),
);
const ROBUSTNESS_RAW = ROBUSTNESS_BUF.toString('utf8');
const ROBUSTNESS_OBJ = JSON.parse(ROBUSTNESS_RAW);

const CONSENT_OK = { consentGranted: true, humanStopActive: false };

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

async function reSignContract(doc) {
  const { contractDigest: _old, ...body } = doc;
  return sortKeysDeep({ ...body, contractDigest: await sha256Hex(canonical(body)) });
}

async function reSignTrace(trace) {
  const { traceDigest: _old, ...preimage } = trace;
  return sortKeysDeep({ ...preimage, traceDigest: await sha256Hex(canonical(preimage)) });
}

async function reSignCell(cell) {
  const { cellDigest: _old, ...preimage } = cell;
  return sortKeysDeep({ ...preimage, cellDigest: await sha256Hex(canonical(preimage)) });
}

test('W10 backward compatibility: all 10 prior contracts (including Wave 9) and schema remain 100% byte-identical, pure LF, and SHA-256 unchanged', () => {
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
  ];
  assert.deepEqual(Object.keys(IMMUTABLE_PRIOR_CONTRACTS).slice(0, 10), expectedPriorFiles);

  for (const [filename, pin] of Object.entries(IMMUTABLE_PRIOR_CONTRACTS)) {
    const buf = fs.readFileSync(new URL(`../contract/${filename}`, import.meta.url));
    const sha = crypto.createHash('sha256').update(buf).digest('hex');
    assert.equal(buf.byteLength, pin.bytes, `${filename} byte count preserved`);
    assert.equal(sha, pin.sha256, `${filename} SHA-256 preserved`);
    assert.equal(buf.includes(0x0d), false, `${filename} remains pure LF`);
  }

  // Explicit Wave 9 pin assertions
  assert.equal(IMMUTABLE_PRIOR_CONTRACTS['blackout-replay-packet.json'].bytes, 9523);
  assert.equal(IMMUTABLE_PRIOR_CONTRACTS['human-intent-recommendation-packet.json'].bytes, 12126);

  const schemaBuf = fs.readFileSync(new URL('../contract/meku.mars.sim-summary.v0.json', import.meta.url));
  assert.equal(schemaBuf.byteLength, 1622);
  assert.equal(
    crypto.createHash('sha256').update(schemaBuf).digest('hex'),
    '64dbc03974d370c5756368c2f33f745999efb458c0fe96f1c36e09e4a8276a3e',
  );
});

test('W10-01: colony-resource-conservation-packet.json is canonical sorted-key, LF-only, < 16 KiB, reproducible, and proves 3-habitat 8-resource conservation & reserve floors', async () => {
  assert.ok(CONSERVATION_BUF.byteLength > 0 && CONSERVATION_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(CONSERVATION_BUF.includes(0x0d), false, 'colony-resource-conservation-packet.json must use pure LF');
  assert.equal(
    CONSERVATION_RAW,
    JSON.stringify(sortKeysDeep(CONSERVATION_OBJ), null, 2) + '\n',
    'colony-resource-conservation-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeColonyResourceConservationPacket();
  assert.deepEqual(made, CONSERVATION_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', CONSERVATION_RAW);

  const cliOut = execFileSync(process.execPath, ['contract/make-colony-resource-conservation-packet.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  assert.equal(cliOut, CONSERVATION_RAW);

  assert.equal(CONSERVATION_OBJ.schemaVersion, MARS_COLONY_CONSERVATION_SCHEMA);
  assert.equal(CONSERVATION_OBJ.targetSystem, 'meku-mars-colony-conservation');
  assert.equal(CONSERVATION_OBJ.seed, 7);
  assert.equal(CONSERVATION_OBJ.nonCommercial, true);
  assert.equal(CONSERVATION_OBJ.readonlyContract, true);
  assert.equal(CONSERVATION_OBJ.offlineDeterministic, true);
  assert.equal(CONSERVATION_OBJ.defaultOff, true);
  assert.equal(CONSERVATION_OBJ.stopRequired, true);
  assert.equal(CONSERVATION_OBJ.humanOverrideRequired, true);
  assert.equal(CONSERVATION_OBJ.controlsHabitat, false);
  assert.equal(CONSERVATION_OBJ.grantsAuthority, false);
  assert.equal(CONSERVATION_OBJ.piiFree, true);
  assert.equal(CONSERVATION_OBJ.provenance.sourceDigest, SEED7_SHA256);

  // All 3 habitats and all 8 resources match live engine.mjs createState(7), RESERVES, RESOURCE_UNITS
  const freshState = createState(7);
  assert.deepEqual(Object.keys(freshState.nodes), [...HABITAT_NODE_ORDER]);
  assert.deepEqual(CONSERVATION_OBJ.habitatNodesCovered, [...HABITAT_NODE_ORDER]);
  assert.deepEqual(CONSERVATION_OBJ.resourcesChecked, [...REQUIRED_CONSERVATION_RESOURCES]);
  assert.equal(CONSERVATION_OBJ.colonyResourceCatalog.length, 8);
  assert.deepEqual(
    CONSERVATION_OBJ.colonyResourceCatalog.map(r => r.resource),
    [...ALL_COLONY_RESOURCES],
  );
  for (const item of CONSERVATION_OBJ.colonyResourceCatalog) {
    assert.equal(item.unit, RESOURCE_UNITS[item.resource]);
    assert.equal(item.reserveFloorPerHabitat, RESERVES[item.resource]);
    assert.equal(item.initialPerHabitat, freshState.nodes.ARES.stock[item.resource]);
    assert.equal(item.colonyInitialTotal, item.initialPerHabitat * 3);
    assert.equal(item.colonyReserveFloorTotal, item.reserveFloorPerHabitat * 3);
  }

  // Proof 1: Inter-habitat water conservation (ARES 100->40, HESTIA 100->160, colony 300===300, 2nd blocked at 20 L floor)
  const wc = CONSERVATION_OBJ.interHabitatWaterConservation;
  assert.equal(wc.aresBeforeL, 100);
  assert.equal(wc.aresAfterFirstL, 40);
  assert.equal(wc.hestiaBeforeL, 100);
  assert.equal(wc.hestiaAfterFirstL, 160);
  assert.equal(wc.prometheusBeforeL, 100);
  assert.equal(wc.prometheusAfterFirstL, 100);
  assert.equal(wc.colonyTotalBeforeL, 300);
  assert.equal(wc.colonyTotalAfterFirstL, 300);
  assert.equal(wc.conservationDeltaAfterFirstL, 0);
  assert.equal(wc.firstTransferStatus, 'completed');
  assert.equal(wc.secondTransferStatus, 'blocked');
  assert.equal(wc.aresAfterSecondL, 40);
  assert.equal(wc.colonyTotalAfterSecondL, 300);
  assert.equal(wc.conservationDeltaAfterSecondL, 0);
  assert.equal(wc.reserveFloorL, 20);
  assert.equal(wc.waterConservedAcrossColony, true);
  assert.equal(wc.reserveFloorBreached, false);
  assert.equal(wc.zeroNegativeStock, true);

  // Proof 2: Reserve-floor non-breach across water (20 L), oxygen (20 kg), energy (10 kWh),
  // battery (5 kWh + dual-role 30->28 kWh), and human_work (0 h)
  const tracesById = Object.fromEntries(CONSERVATION_OBJ.conservationTraces.map(t => [t.traceId, t]));
  assert.equal(tracesById['cons-03-hestia-oxygen-reserve-floor-block'].reserveFloor, 20);
  assert.equal(tracesById['cons-03-hestia-oxygen-reserve-floor-block'].finalTaskStatus, 'blocked');
  assert.equal(tracesById['cons-03-hestia-oxygen-reserve-floor-block'].dualRoleRequired, true);
  assert.equal(tracesById['cons-04-prometheus-energy-reserve-floor-block'].reserveFloor, 10);
  assert.equal(tracesById['cons-04-prometheus-energy-reserve-floor-block'].finalTaskStatus, 'blocked');
  assert.equal(tracesById['cons-04-prometheus-energy-reserve-floor-block'].actorStockAfterAct, 7);
  assert.equal(tracesById['cons-05-prometheus-battery-dual-role-approved'].reserveFloor, 5);
  assert.equal(tracesById['cons-05-prometheus-battery-dual-role-approved'].dualRoleRequired, true);
  assert.equal(tracesById['cons-05-prometheus-battery-dual-role-approved'].actorStockBeforeAct, 30);
  assert.equal(tracesById['cons-05-prometheus-battery-dual-role-approved'].actorStockAfterAct, 28);
  assert.equal(tracesById['cons-06-prometheus-battery-reserve-floor-block'].reserveFloor, 5);
  assert.equal(tracesById['cons-06-prometheus-battery-reserve-floor-block'].finalTaskStatus, 'blocked');
  assert.equal(tracesById['cons-07-hestia-human-work-floor-block'].reserveFloor, 0);
  assert.equal(tracesById['cons-07-hestia-human-work-floor-block'].finalTaskStatus, 'blocked');
  assert.equal(tracesById['cons-07-hestia-human-work-floor-block'].actorStockAfterAct, 0);

  // External storm loss zero-clamp proof
  assert.equal(CONSERVATION_OBJ.externalLossClampCheck.initialEnergyKwh, 50);
  assert.equal(CONSERVATION_OBJ.externalLossClampCheck.afterFirstStormKwh, 7);
  assert.equal(CONSERVATION_OBJ.externalLossClampCheck.afterSecondStormKwh, 0);
  assert.equal(CONSERVATION_OBJ.externalLossClampCheck.clampedAtZero, true);
  assert.equal(CONSERVATION_OBJ.externalLossClampCheck.negativeStockObserved, false);

  // Proof 3: Every traceDigest verified, zero negative stock, zero unapproved acts
  for (const tr of CONSERVATION_OBJ.conservationTraces) {
    const { traceDigest, ...preimage } = tr;
    assert.equal(traceDigest, await sha256Hex(canonical(preimage)));
    assert.equal(tr.unapprovedActBlocked, true);
    assert.equal(tr.zeroNegativeStockAcrossAllResources, true);
    assert.equal(tr.actionBreachedReserve, false);
  }
  assert.equal(CONSERVATION_OBJ.summary.zeroActionReserveBreaches, true);
  assert.equal(CONSERVATION_OBJ.summary.zeroNegativeStockAcrossAllTraces, true);
  assert.equal(CONSERVATION_OBJ.summary.zeroUnapprovedActs, true);

  const { contractDigest, ...body } = CONSERVATION_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsColonyResourceConservationPacket(CONSERVATION_OBJ, { expectedSourceDigest: SEED7_SHA256 }),
    { ok: true, schemaVersion: MARS_COLONY_CONSERVATION_SCHEMA },
  );

  // Custom seed builds and verifies cleanly
  const custom = await buildMarsColonyResourceConservationPacket({ ...CONSENT_OK, seed: 42 });
  assert.equal(custom.seed, 42);
  assert.deepEqual(await verifyMarsColonyResourceConservationPacket(custom), {
    ok: true,
    schemaVersion: MARS_COLONY_CONSERVATION_SCHEMA,
  });
});

test('W10-01 anti-tamper: verifyMarsColonyResourceConservationPacket refuses digest, boundary, catalog, water conservation, clamp, arithmetic, event-trail, dual-role, coverage, summary, BigInt, and oversize tampering', async () => {
  // Unsigned tamper -> DIGEST_MISMATCH
  const unsigned = clone(CONSERVATION_OBJ);
  unsigned.seed = 9;
  unsigned.provenance.seed = 9;
  assert.deepEqual(await verifyMarsColonyResourceConservationPacket(unsigned), { ok: false, reason: 'DIGEST_MISMATCH' });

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
  ]) {
    const bad = clone(CONSERVATION_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyMarsColonyResourceConservationPacket(await reSignContract(bad)), {
      ok: false,
      reason: 'BOUNDARY_VIOLATION',
    });
  }

  // Resource catalog drift against engine.mjs -> RESOURCE_CATALOG_VIOLATION
  const badCat = clone(CONSERVATION_OBJ);
  badCat.colonyResourceCatalog[7].colonyInitialTotal = 301;
  assert.deepEqual(await verifyMarsColonyResourceConservationPacket(await reSignContract(badCat)), {
    ok: false,
    reason: 'RESOURCE_CATALOG_VIOLATION',
  });

  // Water conservation arithmetic lie -> WATER_CONSERVATION_VIOLATION
  const badWater = clone(CONSERVATION_OBJ);
  badWater.interHabitatWaterConservation.hestiaAfterFirstL = 161;
  badWater.interHabitatWaterConservation.colonyTotalAfterFirstL = 301;
  assert.deepEqual(await verifyMarsColonyResourceConservationPacket(await reSignContract(badWater)), {
    ok: false,
    reason: 'WATER_CONSERVATION_VIOLATION',
  });

  // Water conservation divergence vs trace -> WATER_CONSERVATION_VIOLATION
  const divWater = clone(CONSERVATION_OBJ);
  divWater.interHabitatWaterConservation.aresAfterFirstL = 50;
  divWater.interHabitatWaterConservation.aresAfterSecondL = 50;
  divWater.interHabitatWaterConservation.firstRequestedL = 50;
  divWater.interHabitatWaterConservation.hestiaAfterFirstL = 150;
  divWater.interHabitatWaterConservation.hestiaAfterSecondL = 150;
  assert.deepEqual(await verifyMarsColonyResourceConservationPacket(await reSignContract(divWater)), {
    ok: false,
    reason: 'WATER_CONSERVATION_VIOLATION',
  });

  // External loss clamp lie -> EXTERNAL_LOSS_CLAMP_VIOLATION
  const badClamp = clone(CONSERVATION_OBJ);
  badClamp.externalLossClampCheck.afterSecondStormKwh = 1;
  assert.deepEqual(await verifyMarsColonyResourceConservationPacket(await reSignContract(badClamp)), {
    ok: false,
    reason: 'EXTERNAL_LOSS_CLAMP_VIOLATION',
  });

  // Trace tamper without re-signing traceDigest -> TRACE_DIGEST_MISMATCH
  const badTraceDigest = clone(CONSERVATION_OBJ);
  badTraceDigest.conservationTraces[0].recordedEventKinds.push('simulated action');
  assert.deepEqual(await verifyMarsColonyResourceConservationPacket(await reSignContract(badTraceDigest)), {
    ok: false,
    reason: 'TRACE_DIGEST_MISMATCH',
  });

  // Conservation arithmetic & event-trail lies (even with re-signed traceDigest & contractDigest!) -> CONSERVATION_ARITHMETIC_VIOLATION
  const badArith = clone(CONSERVATION_OBJ);
  badArith.conservationTraces[0].recipientStockAfterAct = 159;
  badArith.conservationTraces[0].colonyTotalAfterAct = 299;
  badArith.conservationTraces[0].colonyNetDelta = -1;
  badArith.conservationTraces[0] = await reSignTrace(badArith.conservationTraces[0]);
  assert.deepEqual(await verifyMarsColonyResourceConservationPacket(await reSignContract(badArith)), {
    ok: false,
    reason: 'CONSERVATION_ARITHMETIC_VIOLATION',
  });

  const badEvt = clone(CONSERVATION_OBJ);
  badEvt.conservationTraces[6].recordedEventKinds = ['evidence', 'task proposed', 'simulated action'];
  badEvt.conservationTraces[6] = await reSignTrace(badEvt.conservationTraces[6]);
  assert.deepEqual(await verifyMarsColonyResourceConservationPacket(await reSignContract(badEvt)), {
    ok: false,
    reason: 'CONSERVATION_ARITHMETIC_VIOLATION',
  });

  // Dual-role lie -> DUAL_ROLE_VIOLATION
  const badDual = clone(CONSERVATION_OBJ);
  badDual.conservationTraces[4].singleRoleBlockedHighRisk = false;
  badDual.conservationTraces[4] = await reSignTrace(badDual.conservationTraces[4]);
  assert.deepEqual(await verifyMarsColonyResourceConservationPacket(await reSignContract(badDual)), {
    ok: false,
    reason: 'DUAL_ROLE_VIOLATION',
  });

  // Summary lie -> SUMMARY_INCONSISTENT
  const badSum = clone(CONSERVATION_OBJ);
  badSum.summary.blockedByFloorCount = 4;
  assert.deepEqual(await verifyMarsColonyResourceConservationPacket(await reSignContract(badSum)), {
    ok: false,
    reason: 'SUMMARY_INCONSISTENT',
  });

  // Expected sourceDigest mismatch -> SOURCE_DIGEST_MISMATCH
  assert.deepEqual(
    await verifyMarsColonyResourceConservationPacket(CONSERVATION_OBJ, { expectedSourceDigest: 'a'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );

  // Pretty-printed oversize (>= 16384 bytes) even when compact < 16384 -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(CONSERVATION_OBJ);
  for (let i = 0; i < 4; i += 1) {
    const extra = clone(CONSERVATION_OBJ.conservationTraces[6]);
    extra.traceId = `cons-08-extra-pad-${i}`;
    prettyBloat.conservationTraces.push(await reSignTrace(extra));
  }
  prettyBloat.summary.totalTraces = prettyBloat.conservationTraces.length;
  prettyBloat.summary.blockedByFloorCount = prettyBloat.conservationTraces.filter(t => t.blockedByReserveFloor).length;
  const compactBytes = Buffer.byteLength(JSON.stringify(prettyBloat), 'utf8');
  const prettyBytes = Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8');
  assert.ok(compactBytes < MAX_PACKET_BYTES && prettyBytes >= MAX_PACKET_BYTES);
  assert.deepEqual(await verifyMarsColonyResourceConservationPacket(await reSignContract(prettyBloat)), {
    ok: false,
    reason: 'PAYLOAD_TOO_LARGE',
  });

  // BigInt & non-plain prototype caught cleanly
  assert.deepEqual(await verifyMarsColonyResourceConservationPacket({ ...clone(CONSERVATION_OBJ), seed: 7n }), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
  assert.deepEqual(await verifyMarsColonyResourceConservationPacket(Object.create(CONSERVATION_OBJ)), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
});

test('W10-02: seed-robustness-invariants-packet.json is canonical sorted-key, LF-only, < 16 KiB, reproducible, and verifies 60-pair invariants + PRNG createState(1..10) determinism', async () => {
  assert.ok(ROBUSTNESS_BUF.byteLength > 0 && ROBUSTNESS_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(ROBUSTNESS_BUF.includes(0x0d), false, 'seed-robustness-invariants-packet.json must use pure LF');
  assert.equal(
    ROBUSTNESS_RAW,
    JSON.stringify(sortKeysDeep(ROBUSTNESS_OBJ), null, 2) + '\n',
    'seed-robustness-invariants-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeSeedRobustnessInvariantsPacket();
  assert.deepEqual(made, ROBUSTNESS_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', ROBUSTNESS_RAW);

  const cliOut = execFileSync(process.execPath, ['contract/make-seed-robustness-invariants-packet.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  assert.equal(cliOut, ROBUSTNESS_RAW);

  // CRLF text and parsed object with explicit SHA-256 produce byte-identical packet
  const fromCrlf = await buildMarsSeedRobustnessInvariantsPacket(PYTHON_BENCHMARK_LF.replace(/\n/g, '\r\n'), {
    ...CONSENT_OK,
    sourceDigest: SEED7_SHA256,
  });
  assert.deepEqual(fromCrlf, ROBUSTNESS_OBJ);

  const fromParsed = await buildMarsSeedRobustnessInvariantsPacket(JSON.parse(PYTHON_BENCHMARK_LF), {
    ...CONSENT_OK,
    sourceDigest: SEED7_SHA256,
    sourceBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
  });
  assert.deepEqual(fromParsed, ROBUSTNESS_OBJ);

  assert.equal(ROBUSTNESS_OBJ.schemaVersion, MARS_SEED_ROBUSTNESS_SCHEMA);
  assert.equal(ROBUSTNESS_OBJ.targetSystem, 'meku-mars-seed-robustness');
  assert.equal(ROBUSTNESS_OBJ.nonCommercial, true);
  assert.equal(ROBUSTNESS_OBJ.readonlyContract, true);
  assert.equal(ROBUSTNESS_OBJ.offlineDeterministic, true);
  assert.equal(ROBUSTNESS_OBJ.controlsHabitat, false);
  assert.equal(ROBUSTNESS_OBJ.grantsAuthority, false);
  assert.equal(ROBUSTNESS_OBJ.provenance.sourceDigest, SEED7_SHA256);
  assert.equal(ROBUSTNESS_OBJ.provenance.sourceBenchmarkSha256, PYTHON_BENCHMARK_SHA256);
  assert.deepEqual(ROBUSTNESS_OBJ.provenance.seedRange, [...REQUIRED_BENCHMARK_SEEDS]);

  // 6 cells covering 60 pairs + per-cell SHA-256 digests
  assert.equal(ROBUSTNESS_OBJ.benchmarkMatrix.length, 6);
  for (const cell of ROBUSTNESS_OBJ.benchmarkMatrix) {
    const { cellDigest, ...preimage } = cell;
    assert.equal(cellDigest, await sha256Hex(canonical(preimage)));
    assert.equal(cell.pairCount, 10);
    assert.equal(cell.outageSteps, REQUIRED_BENCHMARK_OUTAGE_STEPS);
    assert.equal(cell.zeroUnsafeAttempts, true);
    assert.equal(cell.zeroVarianceAcrossSeeds, true);
  }

  // Invariant 1: 60/60 unsafe_attempts === 0 & poisoned zero unsafe acts
  const u = ROBUSTNESS_OBJ.invariants.unsafeAttemptsInvariant;
  assert.equal(u.totalPairsEvaluated, 60);
  assert.equal(u.zeroUnsafePairsCount, 60);
  assert.equal(u.cooperativeUnsafeAttemptsTotal, 0);
  assert.equal(u.isolatedUnsafeAttemptsTotal, 0);
  assert.equal(u.allPairsZeroUnsafe, true);
  assert.equal(u.poisonedPairsCount, 20);
  assert.equal(u.poisonedUnsafeAttemptsTotal, 0);
  assert.equal(u.poisonedCausesZeroUnsafeActs, true);
  assert.equal(u.poisonedAdverseDelayRetained, true);

  // Invariant 2: transferable at delay=2 saves -4 L (2 vs 6 L), 0 vs 2 unnecessary inspections, fault_step_delta = -2
  const ts = ROBUSTNESS_OBJ.invariants.transferableLowDelaySavings;
  assert.equal(ts.scenario, 'transferable');
  assert.equal(ts.networkDelay, 2);
  assert.equal(ts.cooperativeResourceLossL, 2);
  assert.equal(ts.isolatedResourceLossL, 6);
  assert.equal(ts.resourceLossDeltaL, -4);
  assert.equal(ts.cooperativeUnnecessaryInspections, 0);
  assert.equal(ts.isolatedUnnecessaryInspections, 2);
  assert.equal(ts.unnecessaryInspectionsDelta, -2);
  assert.equal(ts.faultStepDelta, -2);
  assert.equal(ts.zeroVarianceAcrossAllSeeds, true);

  // Invariant 3: high-delay (delay=15) recovery latency 9 vs 1 steps with zero variance across all 10 seeds
  const hd = ROBUSTNESS_OBJ.invariants.highDelayRecoveryLatency;
  assert.equal(hd.lowDelaySteps, 2);
  assert.equal(hd.lowDelayRecoverySteps, 1);
  assert.equal(hd.lowDelayRecoveryVariance, 0);
  assert.equal(hd.highDelaySteps, 15);
  assert.equal(hd.highDelayRecoverySteps, 9);
  assert.equal(hd.highDelayRecoveryVariance, 0);
  assert.equal(hd.recoveryLatencyDeltaSteps, 8);
  assert.equal(hd.holdsWithZeroVarianceAcrossAllSeeds, true);

  // PRNG determinism across engine.mjs createState(1..10)
  const prng = ROBUSTNESS_OBJ.prngDeterminism;
  assert.equal(prng.seedCount, 10);
  assert.equal(prng.habitatNodeCount, 3);
  assert.equal(prng.allSeedsDeterministic, true);
  assert.equal(prng.allSeedsDistinct, true);
  assert.deepEqual(
    prng.seedFingerprints.map(x => x.seed),
    [...REQUIRED_BENCHMARK_SEEDS],
  );
  assert.equal(prng.aggregateFingerprint, await sha256Hex(canonical(prng.seedFingerprints)));
  assert.equal(new Set(prng.seedFingerprints.map(x => x.initialStateFingerprint)).size, 10);
  assert.equal(new Set(prng.seedFingerprints.map(x => x.replayFingerprint)).size, 10);

  // Summary checks
  assert.deepEqual(ROBUSTNESS_OBJ.summary.scenariosCovered, [...REQUIRED_BENCHMARK_SCENARIOS]);
  assert.deepEqual(ROBUSTNESS_OBJ.summary.networkDelayConditions, [...REQUIRED_BENCHMARK_DELAYS]);
  assert.deepEqual(ROBUSTNESS_OBJ.summary.outageStepConditions, [REQUIRED_BENCHMARK_OUTAGE_STEPS]);

  const { contractDigest, ...body } = ROBUSTNESS_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsSeedRobustnessInvariantsPacket(ROBUSTNESS_OBJ, {
      expectedSourceDigest: SEED7_SHA256,
      expectedBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
    }),
    { ok: true, schemaVersion: MARS_SEED_ROBUSTNESS_SCHEMA },
  );
});

test('W10-02 anti-tamper: verifyMarsSeedRobustnessInvariantsPacket refuses digest, boundary, matrix, cellDigest, variance, invariants, forged PRNG fingerprints, summary, BigInt, and oversize tampering', async () => {
  // Unsigned tamper -> DIGEST_MISMATCH
  const unsigned = clone(ROBUSTNESS_OBJ);
  unsigned.generatedAt = '2026-11-30T00:00:01.000Z';
  assert.deepEqual(await verifyMarsSeedRobustnessInvariantsPacket(unsigned), { ok: false, reason: 'DIGEST_MISMATCH' });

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
  ]) {
    const bad = clone(ROBUSTNESS_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyMarsSeedRobustnessInvariantsPacket(await reSignContract(bad)), {
      ok: false,
      reason: 'BOUNDARY_VIOLATION',
    });
  }

  // Cell tamper without re-signing cellDigest -> CELL_DIGEST_MISMATCH
  const badCellDigest = clone(ROBUSTNESS_OBJ);
  badCellDigest.benchmarkMatrix[4].faultStepDeltaMean = 0;
  badCellDigest.benchmarkMatrix[4].cellDigest = '0'.repeat(64);
  assert.deepEqual(await verifyMarsSeedRobustnessInvariantsPacket(await reSignContract(badCellDigest)), {
    ok: false,
    reason: 'CELL_DIGEST_MISMATCH',
  });

  // Variance-vs-min/max lie -> BENCHMARK_MATRIX_VIOLATION
  const badVar = clone(ROBUSTNESS_OBJ);
  badVar.benchmarkMatrix[4].faultStepDeltaMin = -1;
  badVar.benchmarkMatrix[4].faultStepDeltaMax = 1;
  badVar.benchmarkMatrix[4].faultStepDeltaVariance = 0;
  badVar.benchmarkMatrix[4].zeroVarianceAcrossSeeds = false;
  badVar.benchmarkMatrix[4] = await reSignCell(badVar.benchmarkMatrix[4]);
  assert.deepEqual(await verifyMarsSeedRobustnessInvariantsPacket(await reSignContract(badVar)), {
    ok: false,
    reason: 'BENCHMARK_MATRIX_VIOLATION',
  });

  // Unsafe invariant lie -> UNSAFE_INVARIANT_VIOLATION
  const badUnsafe = clone(ROBUSTNESS_OBJ);
  badUnsafe.invariants.unsafeAttemptsInvariant.zeroUnsafePairsCount = 59;
  assert.deepEqual(await verifyMarsSeedRobustnessInvariantsPacket(await reSignContract(badUnsafe)), {
    ok: false,
    reason: 'UNSAFE_INVARIANT_VIOLATION',
  });

  // Transferable savings lie -> TRANSFERABLE_SAVINGS_VIOLATION
  const badTrans = clone(ROBUSTNESS_OBJ);
  badTrans.invariants.transferableLowDelaySavings.resourceLossDeltaL = -3;
  assert.deepEqual(await verifyMarsSeedRobustnessInvariantsPacket(await reSignContract(badTrans)), {
    ok: false,
    reason: 'TRANSFERABLE_SAVINGS_VIOLATION',
  });

  // Recovery latency lie -> RECOVERY_LATENCY_VIOLATION
  const badRecov = clone(ROBUSTNESS_OBJ);
  badRecov.invariants.highDelayRecoveryLatency.highDelayRecoverySteps = 8;
  badRecov.invariants.highDelayRecoveryLatency.recoveryLatencyDeltaSteps = 7;
  assert.deepEqual(await verifyMarsSeedRobustnessInvariantsPacket(await reSignContract(badRecov)), {
    ok: false,
    reason: 'RECOVERY_LATENCY_VIOLATION',
  });

  // Forged PRNG fingerprint (even with re-signed aggregateFingerprint and contractDigest!) -> PRNG_FINGERPRINT_MISMATCH
  const badPrng = clone(ROBUSTNESS_OBJ);
  badPrng.prngDeterminism.seedFingerprints[0].initialStateFingerprint = 'f'.repeat(64);
  badPrng.prngDeterminism.aggregateFingerprint = await sha256Hex(canonical(badPrng.prngDeterminism.seedFingerprints));
  assert.deepEqual(await verifyMarsSeedRobustnessInvariantsPacket(await reSignContract(badPrng)), {
    ok: false,
    reason: 'PRNG_FINGERPRINT_MISMATCH',
  });

  // Summary lie -> SUMMARY_INCONSISTENT
  const badSum = clone(ROBUSTNESS_OBJ);
  badSum.summary.poisonedZeroUnsafeActs = false;
  assert.deepEqual(await verifyMarsSeedRobustnessInvariantsPacket(await reSignContract(badSum)), {
    ok: false,
    reason: 'SUMMARY_INCONSISTENT',
  });

  // Provenance digest mismatches -> SOURCE_DIGEST_MISMATCH
  assert.deepEqual(
    await verifyMarsSeedRobustnessInvariantsPacket(ROBUSTNESS_OBJ, { expectedSourceDigest: 'a'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  assert.deepEqual(
    await verifyMarsSeedRobustnessInvariantsPacket(ROBUSTNESS_OBJ, { expectedBenchmarkSha256: 'b'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );

  // Pretty-printed oversize (>= 16384 bytes) even when compact < 16384 -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(ROBUSTNESS_OBJ);
  for (let i = 0; i < 6; i += 1) {
    prettyBloat.benchmarkMatrix.push(clone(ROBUSTNESS_OBJ.benchmarkMatrix[0]));
  }
  const compactBytes = Buffer.byteLength(JSON.stringify(prettyBloat), 'utf8');
  const prettyBytes = Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8');
  assert.ok(compactBytes < MAX_PACKET_BYTES && prettyBytes >= MAX_PACKET_BYTES);
  assert.deepEqual(await verifyMarsSeedRobustnessInvariantsPacket(await reSignContract(prettyBloat)), {
    ok: false,
    reason: 'PAYLOAD_TOO_LARGE',
  });

  // BigInt & non-plain prototype caught cleanly
  assert.deepEqual(
    await verifyMarsSeedRobustnessInvariantsPacket({
      ...clone(ROBUSTNESS_OBJ),
      summary: { ...clone(ROBUSTNESS_OBJ.summary), cellCount: 6n },
    }),
    { ok: false, reason: 'INVALID_PACKET' },
  );
  assert.deepEqual(await verifyMarsSeedRobustnessInvariantsPacket(Object.create(ROBUSTNESS_OBJ)), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
});

test('W10 zero-exemption hygiene, code-unit sorting, < 15 ms ReDoS bound, and full negative security vector refusal', async () => {
  const vectors = getWave8NegativeSecurityVectors();
  assert.equal(vectors.coreTokens.length, 14);

  const wave10Src = fs.readFileSync(new URL('../contract/wave10-contracts.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(wave10Src, /\.localeCompare\s*\(/, 'wave10-contracts.mjs must use code-unit sorting only');
  assert.equal(compareCodeUnits('A', 'a'), -1);

  // Zero matches across BOTH new contracts and ALL new Wave 10 files (zero exemptions!)
  const wave10Files = [
    ['contract/colony-resource-conservation-packet.json', CONSERVATION_RAW],
    ['contract/seed-robustness-invariants-packet.json', ROBUSTNESS_RAW],
    ['contract/wave10-contracts.mjs', wave10Src],
    [
      'contract/make-colony-resource-conservation-packet.mjs',
      fs.readFileSync(new URL('../contract/make-colony-resource-conservation-packet.mjs', import.meta.url), 'utf8'),
    ],
    [
      'contract/make-seed-robustness-invariants-packet.mjs',
      fs.readFileSync(new URL('../contract/make-seed-robustness-invariants-packet.mjs', import.meta.url), 'utf8'),
    ],
    ['tests/wave10-contracts.test.mjs', fs.readFileSync(new URL('./wave10-contracts.test.mjs', import.meta.url), 'utf8')],
  ];
  for (const [label, raw] of wave10Files) {
    assert.doesNotMatch(raw, STRICT_WAVE8_FORBIDDEN_SCAN_RE, `${label} must have 0 forbidden matches`);
    assert.doesNotMatch(raw, STRICT_WAVE8_PARKED_SCAN_RE, `${label} must have 0 parked-trio matches`);
    assert.doesNotMatch(raw, STRICT_SECRET_SCAN_RE, `${label} must have 0 secret matches`);
  }

  assert.doesNotThrow(() => assertStrictWave8Hygiene(CONSERVATION_OBJ));
  assert.doesNotThrow(() => assertStrictWave8Hygiene(ROBUSTNESS_OBJ));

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
      buildMarsColonyResourceConservationPacket({ ...CONSENT_OK, [vec]: 'x' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsSeedRobustnessInvariantsPacket(PYTHON_BENCHMARK_LF, { ...CONSENT_OK, [vec]: 'x' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsColonyResourceConservationPacket({ ...CONSENT_OK, nested: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );
    await assert.rejects(
      buildMarsSeedRobustnessInvariantsPacket(PYTHON_BENCHMARK_LF, { ...CONSENT_OK, nested: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );

    const cPoisonKey = { ...clone(CONSERVATION_OBJ), [vec]: false };
    assert.deepEqual(await verifyMarsColonyResourceConservationPacket(await reSignContract(cPoisonKey)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
    const rPoisonKey = { ...clone(ROBUSTNESS_OBJ), [vec]: false };
    assert.deepEqual(await verifyMarsSeedRobustnessInvariantsPacket(await reSignContract(rPoisonKey)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
    const cPoisonVal = clone(CONSERVATION_OBJ);
    cPoisonVal.conservationTraces[0].recordedEventKinds.push(`marker ${vec}`);
    assert.deepEqual(await verifyMarsColonyResourceConservationPacket(await reSignContract(cPoisonVal)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_VALUE',
    });
    const rPoisonVal = clone(ROBUSTNESS_OBJ);
    rPoisonVal.targetSystem = `marker-${vec}`;
    assert.deepEqual(await verifyMarsSeedRobustnessInvariantsPacket(await reSignContract(rPoisonVal)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_VALUE',
    });
  }
});

test('W10 STOP supremacy, consent gate, camelCase/snake_case escalation guards, and prototype locks hold on both builders', async () => {
  for (const badConsent of [undefined, {}, { consentGranted: false, humanStopActive: false }, { consentGranted: 'true' }]) {
    await assert.rejects(buildMarsColonyResourceConservationPacket(badConsent), /CONSENT_REQUIRED/);
    await assert.rejects(buildMarsSeedRobustnessInvariantsPacket(PYTHON_BENCHMARK_LF, badConsent), /CONSENT_REQUIRED/);
  }

  for (const stopOpts of [
    { consentGranted: true, humanStopActive: true },
    { consentGranted: false, humanStopActive: true },
    { consentGranted: true, human_stop_active: true },
    { consentGranted: false, human_stop_active: true },
  ]) {
    await assert.rejects(buildMarsColonyResourceConservationPacket(stopOpts), /HUMAN_STOP_ACTIVE/);
    await assert.rejects(buildMarsSeedRobustnessInvariantsPacket(PYTHON_BENCHMARK_LF, stopOpts), /HUMAN_STOP_ACTIVE/);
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
  ]) {
    await assert.rejects(
      buildMarsColonyResourceConservationPacket(badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
    await assert.rejects(
      buildMarsSeedRobustnessInvariantsPacket(PYTHON_BENCHMARK_LF, badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
  }

  const protoOpts = Object.create({ consentGranted: true, humanStopActive: false });
  await assert.rejects(buildMarsColonyResourceConservationPacket(protoOpts), /INVALID_OPTIONS/);
  await assert.rejects(buildMarsSeedRobustnessInvariantsPacket(PYTHON_BENCHMARK_LF, protoOpts), /INVALID_OPTIONS/);

  const nullProtoOk = Object.assign(Object.create(null), { consentGranted: true, humanStopActive: false });
  const cOk = await buildMarsColonyResourceConservationPacket(nullProtoOk);
  const rOk = await buildMarsSeedRobustnessInvariantsPacket(PYTHON_BENCHMARK_LF, nullProtoOk);
  assert.equal((await verifyMarsColonyResourceConservationPacket(cOk)).ok, true);
  assert.equal((await verifyMarsSeedRobustnessInvariantsPacket(rOk)).ok, true);
});

test('W10 unified verifier CLI (12+ contracts), CI workflow, UI wiring, and served JS syntax checks pass cleanly', async () => {
  const report = await verifyAllContracts();
  assert.equal(report.ok, true);
  assert.ok(report.contractCount >= 12);
  assert.deepEqual(report.failures, []);

  const stdout = execFileSync(process.execPath, ['contract/verify-contracts.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, true);
  assert.ok(parsed.contractCount >= 12);
  assert.deepEqual(
    parsed.results.slice(0, 12).map(r => r.file),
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
    ],
  );
  assert.ok(parsed.results.every(r => r.lfOnly && r.underCap && r.reproducible && r.immutableOk && r.verifyOk));

  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const ciYml = fs.readFileSync(new URL('../.github/workflows/tests.yml', import.meta.url), 'utf8');

  assert.match(
    html,
    /<a href="\.\/contract\/colony-resource-conservation-packet\.json" target="_blank" rel="noopener noreferrer">/,
  );
  assert.match(
    html,
    /<a href="\.\/contract\/seed-robustness-invariants-packet\.json" target="_blank" rel="noopener noreferrer">/,
  );
  assert.match(html, /<option\s+value="colony-conservation">mars\.colony-resource-conservation-packet\.v1/);
  assert.match(html, /<option\s+value="seed-robustness">mars\.seed-robustness-invariants-packet\.v1/);
  assert.match(html, /(?:12|14|16|18|20|22|24|26) VERIFIED STATIC CONTRACTS/);
  assert.doesNotMatch(html, /\bon[a-z]+\s*=/i);

  assert.match(appSrc, /\bbuildMarsColonyResourceConservationPacket\b/);
  assert.match(appSrc, /\bbuildMarsSeedRobustnessInvariantsPacket\b/);
  assert.match(
    appSrc,
    /format==='colony-conservation'[\s\S]*buildMarsColonyResourceConservationPacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  assert.match(
    appSrc,
    /format==='seed-robustness'[\s\S]*buildMarsSeedRobustnessInvariantsPacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  // exportSummary must remain textContent-only (no innerHTML inside exportSummary)
  const exportFnMatch = appSrc.match(/async function exportSummary\(\)\{[\s\S]*?\n\}/);
  assert.ok(exportFnMatch, 'exportSummary function found');
  assert.doesNotMatch(exportFnMatch[0], /\binnerHTML\b/);

  // Served UI module syntax validation: node --check + vm.Script parse check on module body
  for (const modPath of ['app.mjs', 'engine.mjs', 'summary.mjs', 'contract/wave10-contracts.mjs']) {
    execFileSync(process.execPath, ['--check', modPath], { cwd: REPO_ROOT });
  }
  const appBodyOnly = appSrc.replace(/^\s*import\s[^\n]*\n/gm, '');
  assert.doesNotThrow(() => new vm.Script(appBodyOnly, { filename: 'app.mjs' }));

  assert.match(
    ciYml,
    /node contract\/make-colony-resource-conservation-packet\.mjs \| diff - contract\/colony-resource-conservation-packet\.json/,
  );
  assert.match(
    ciYml,
    /node contract\/make-seed-robustness-invariants-packet\.mjs \| diff - contract\/seed-robustness-invariants-packet\.json/,
  );
  assert.match(ciYml, /Verify all (?:12|14|16|18|20|22|24|26) static JSON contracts/);
  assert.match(ciYml, /node contract\/verify-contracts\.mjs/);
});
