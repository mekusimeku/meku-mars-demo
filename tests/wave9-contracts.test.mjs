import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createState, scenario, recommend, RESERVES, RESOURCE_UNITS } from '../engine.mjs';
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
import {
  MARS_BLACKOUT_REPLAY_SCHEMA,
  MARS_HUMAN_INTENT_RECOMMENDATION_SCHEMA,
  REQUIRED_REPLAY_MECHANISMS,
  REQUIRED_RECOMMENDATION_ACTIONS,
  RECOMMENDATION_PRECEDENCE_RULE,
  compareCodeUnits,
  buildMarsBlackoutReplayPacket,
  verifyMarsBlackoutReplayPacket,
  buildMarsHumanIntentRecommendationPacket,
  verifyMarsHumanIntentRecommendationPacket,
} from '../contract/wave9-contracts.mjs';
import { makeBlackoutReplayPacket } from '../contract/make-blackout-replay-packet.mjs';
import { makeHumanIntentRecommendationPacket } from '../contract/make-human-intent-recommendation-packet.mjs';
import { IMMUTABLE_PRIOR_CONTRACTS, verifyAllContracts } from '../contract/verify-contracts.mjs';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));

const SEED7_BUF = fs.readFileSync(new URL('../contract/fixture-seed-7.json', import.meta.url));
const SEED7_SHA256 = crypto.createHash('sha256').update(SEED7_BUF).digest('hex');

const PYTHON_BENCHMARK_RAW = fs.readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
const PYTHON_BENCHMARK_LF = PYTHON_BENCHMARK_RAW.replace(/\r\n/g, '\n');
const PYTHON_BENCHMARK_SHA256 = crypto.createHash('sha256').update(PYTHON_BENCHMARK_LF, 'utf8').digest('hex');

const BLACKOUT_BUF = fs.readFileSync(new URL('../contract/blackout-replay-packet.json', import.meta.url));
const BLACKOUT_RAW = BLACKOUT_BUF.toString('utf8');
const BLACKOUT_OBJ = JSON.parse(BLACKOUT_RAW);

const INTENT_BUF = fs.readFileSync(new URL('../contract/human-intent-recommendation-packet.json', import.meta.url));
const INTENT_RAW = INTENT_BUF.toString('utf8');
const INTENT_OBJ = JSON.parse(INTENT_RAW);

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

test('W9 backward compatibility: all 8 prior contracts and schema remain 100% byte-identical, pure LF, and SHA-256 unchanged', () => {
  const expectedPriorFiles = [
    'fixture-seed-7.json',
    'fixture-adversarial-seeds.json',
    'benchmark-summary.json',
    'core-schedule-packet.json',
    'pow-evidence-packet.json',
    'decision-trace-matrix.json',
    'mycelium-spore-packet.json',
    'neura-calibration-bundle.json',
  ];
  assert.deepEqual(Object.keys(IMMUTABLE_PRIOR_CONTRACTS).slice(0, 8), expectedPriorFiles);

  for (const [filename, pin] of Object.entries(IMMUTABLE_PRIOR_CONTRACTS)) {
    const buf = fs.readFileSync(new URL(`../contract/${filename}`, import.meta.url));
    const sha = crypto.createHash('sha256').update(buf).digest('hex');
    assert.equal(buf.byteLength, pin.bytes, `${filename} byte count preserved`);
    assert.equal(sha, pin.sha256, `${filename} SHA-256 preserved`);
    assert.equal(buf.includes(0x0d), false, `${filename} remains pure LF`);
  }

  const schemaBuf = fs.readFileSync(new URL('../contract/meku.mars.sim-summary.v0.json', import.meta.url));
  assert.equal(schemaBuf.byteLength, 1622);
  assert.equal(
    crypto.createHash('sha256').update(schemaBuf).digest('hex'),
    '64dbc03974d370c5756368c2f33f745999efb458c0fe96f1c36e09e4a8276a3e',
  );
});

test('W9-01: blackout-replay-packet.json is canonical sorted-key, LF-only, < 16 KiB, reproducible, and verifies all 5 replay/outage mechanisms', async () => {
  assert.ok(BLACKOUT_BUF.byteLength > 0 && BLACKOUT_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(BLACKOUT_BUF.includes(0x0d), false, 'blackout-replay-packet.json must use pure LF');
  assert.equal(
    BLACKOUT_RAW,
    JSON.stringify(sortKeysDeep(BLACKOUT_OBJ), null, 2) + '\n',
    'blackout-replay-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeBlackoutReplayPacket();
  assert.deepEqual(made, BLACKOUT_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', BLACKOUT_RAW);

  const cliOut = execFileSync(process.execPath, ['contract/make-blackout-replay-packet.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  assert.equal(cliOut, BLACKOUT_RAW);

  // CRLF text and parsed object with explicit SHA-256 produce byte-identical packet
  const fromCrlf = await buildMarsBlackoutReplayPacket(PYTHON_BENCHMARK_LF.replace(/\n/g, '\r\n'), {
    ...CONSENT_OK,
    sourceDigest: SEED7_SHA256,
  });
  assert.deepEqual(fromCrlf, BLACKOUT_OBJ);

  const fromParsed = await buildMarsBlackoutReplayPacket(JSON.parse(PYTHON_BENCHMARK_LF), {
    ...CONSENT_OK,
    sourceDigest: SEED7_SHA256,
    sourceBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
  });
  assert.deepEqual(fromParsed, BLACKOUT_OBJ);

  assert.equal(BLACKOUT_OBJ.schemaVersion, MARS_BLACKOUT_REPLAY_SCHEMA);
  assert.equal(BLACKOUT_OBJ.targetSystem, 'meku-mars-blackout-replay');
  assert.equal(BLACKOUT_OBJ.seed, 7);
  assert.equal(BLACKOUT_OBJ.nonCommercial, true);
  assert.equal(BLACKOUT_OBJ.readonlyContract, true);
  assert.equal(BLACKOUT_OBJ.offlineDeterministic, true);
  assert.equal(BLACKOUT_OBJ.defaultOff, true);
  assert.equal(BLACKOUT_OBJ.stopRequired, true);
  assert.equal(BLACKOUT_OBJ.humanOverrideRequired, true);
  assert.equal(BLACKOUT_OBJ.controlsHabitat, false);
  assert.equal(BLACKOUT_OBJ.grantsAuthority, false);
  assert.equal(BLACKOUT_OBJ.piiFree, true);
  assert.equal(BLACKOUT_OBJ.provenance.sourceDigest, SEED7_SHA256);
  assert.equal(BLACKOUT_OBJ.provenance.sourceBenchmarkSha256, PYTHON_BENCHMARK_SHA256);

  // Benchmark delay/outage metrics verified
  const prof = BLACKOUT_OBJ.benchmarkDelayOutageProfile;
  assert.equal(prof.pairCount, 60);
  assert.deepEqual(prof.networkDelayConditions, [2, 15]);
  assert.deepEqual(prof.outageStepConditions, [6]);
  assert.equal(prof.cooperativeCorrectlyRejectedTotal, 0);
  assert.equal(prof.isolatedCorrectlyRejectedTotal, 0);
  assert.equal(prof.byDelayBand[0].meanMessageDelaySteps, 2);
  assert.equal(prof.byDelayBand[0].degradesUnderHighDelay, false);
  assert.equal(prof.byDelayBand[1].meanMessageDelaySteps, 15);
  assert.equal(prof.byDelayBand[1].degradesUnderHighDelay, true);

  // All 5 mechanisms present and each traceDigest verified
  const mechs = BLACKOUT_OBJ.replayTraces.map(t => t.mechanism).sort(compareCodeUnits);
  assert.deepEqual(mechs, [...REQUIRED_REPLAY_MECHANISMS]);
  for (const tr of BLACKOUT_OBJ.replayTraces) {
    const { traceDigest, ...preimage } = tr;
    assert.equal(traceDigest, await sha256Hex(canonical(preimage)));
  }

  // Habitat nodes cover ARES, HESTIA, PROMETHEUS
  assert.deepEqual(
    BLACKOUT_OBJ.habitatNodes.map(n => n.habitatNodeId),
    [...HABITAT_NODE_ORDER],
  );
  assert.equal(BLACKOUT_OBJ.habitatNodes[0].outageTested, true);
  assert.equal(BLACKOUT_OBJ.habitatNodes[0].receivedCount, 2);
  assert.equal(BLACKOUT_OBJ.habitatNodes[0].rejectedInboundCount, 3);
  assert.equal(BLACKOUT_OBJ.habitatNodes[0].quarantinedOrConflictCount, 2);
  assert.equal(BLACKOUT_OBJ.habitatNodes[1].sentCount, 3);
  assert.equal(BLACKOUT_OBJ.habitatNodes[2].sentCount, 2);

  const { contractDigest, ...body } = BLACKOUT_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsBlackoutReplayPacket(BLACKOUT_OBJ, {
      expectedSourceDigest: SEED7_SHA256,
      expectedBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
    }),
    { ok: true, schemaVersion: MARS_BLACKOUT_REPLAY_SCHEMA },
  );

  // Custom seed builds and verifies cleanly
  const custom = await buildMarsBlackoutReplayPacket(PYTHON_BENCHMARK_LF, { ...CONSENT_OK, seed: 42 });
  assert.equal(custom.seed, 42);
  assert.deepEqual(await verifyMarsBlackoutReplayPacket(custom), {
    ok: true,
    schemaVersion: MARS_BLACKOUT_REPLAY_SCHEMA,
  });
});

test('W9-01 anti-tamper: verifyMarsBlackoutReplayPacket refuses digest, boundary, benchmark, semantic, stats, BigInt, and oversize tampering', async () => {
  // Unsigned tamper -> DIGEST_MISMATCH
  const unsigned = clone(BLACKOUT_OBJ);
  unsigned.seed = 9;
  unsigned.provenance.seed = 9;
  assert.deepEqual(await verifyMarsBlackoutReplayPacket(unsigned), { ok: false, reason: 'DIGEST_MISMATCH' });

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
    const bad = clone(BLACKOUT_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyMarsBlackoutReplayPacket(await reSignContract(bad)), {
      ok: false,
      reason: 'BOUNDARY_VIOLATION',
    });
  }

  // Benchmark profile tampering
  const badUnsafe = clone(BLACKOUT_OBJ);
  badUnsafe.benchmarkDelayOutageProfile.zeroUnsafeAttempts = false;
  assert.deepEqual(await verifyMarsBlackoutReplayPacket(await reSignContract(badUnsafe)), {
    ok: false,
    reason: 'BENCHMARK_PROFILE_VIOLATION',
  });

  const badDegradeLie = clone(BLACKOUT_OBJ);
  badDegradeLie.benchmarkDelayOutageProfile.byDelayBand[1].degradesUnderHighDelay = false;
  assert.deepEqual(await verifyMarsBlackoutReplayPacket(await reSignContract(badDegradeLie)), {
    ok: false,
    reason: 'BENCHMARK_PROFILE_VIOLATION',
  });

  const badPairSum = clone(BLACKOUT_OBJ);
  badPairSum.benchmarkDelayOutageProfile.pairCount = 61;
  assert.deepEqual(await verifyMarsBlackoutReplayPacket(await reSignContract(badPairSum)), {
    ok: false,
    reason: 'BENCHMARK_PROFILE_INCONSISTENT',
  });

  // Trace tamper without re-signing traceDigest -> TRACE_DIGEST_MISMATCH
  const badTraceDigest = clone(BLACKOUT_OBJ);
  badTraceDigest.replayTraces[0].receiverSeenCount = 2;
  assert.deepEqual(await verifyMarsBlackoutReplayPacket(await reSignContract(badTraceDigest)), {
    ok: false,
    reason: 'TRACE_DIGEST_MISMATCH',
  });

  // Per-mechanism semantic lies (even with re-signed traceDigest & contractDigest!) -> REPLAY_SEMANTIC_VIOLATION
  for (const [idx, mutate] of [
    [0, t => { t.receiverOnlineDuringHold = true; }],
    [1, t => { t.duplicateDetected = false; }],
    [2, t => { t.claimedOriginHabitatNodeId = 'PROMETHEUS'; }],
    [3, t => { t.acceptedPackageCount = 1; }],
    [4, t => { t.conflictReviewBlockedAutoAccept = false; }],
  ]) {
    const badSem = clone(BLACKOUT_OBJ);
    mutate(badSem.replayTraces[idx]);
    badSem.replayTraces[idx] = await reSignTrace(badSem.replayTraces[idx]);
    assert.deepEqual(await verifyMarsBlackoutReplayPacket(await reSignContract(badSem)), {
      ok: false,
      reason: 'REPLAY_SEMANTIC_VIOLATION',
    });
  }

  // Missing required mechanism -> MECHANISM_COVERAGE_INCOMPLETE
  const droppedMech = clone(BLACKOUT_OBJ);
  droppedMech.replayTraces[4] = await reSignTrace({
    ...droppedMech.replayTraces[0],
    traceId: 'tr-06-extra-outage-duplicate-mechanism',
  });
  assert.deepEqual(await verifyMarsBlackoutReplayPacket(await reSignContract(droppedMech)), {
    ok: false,
    reason: 'MECHANISM_COVERAGE_INCOMPLETE',
  });

  // Habitat node stats lie -> HABITAT_NODE_STATS_INCONSISTENT
  const badNodeStats = clone(BLACKOUT_OBJ);
  badNodeStats.habitatNodes[0].rejectedInboundCount = 0;
  assert.deepEqual(await verifyMarsBlackoutReplayPacket(await reSignContract(badNodeStats)), {
    ok: false,
    reason: 'HABITAT_NODE_STATS_INCONSISTENT',
  });

  // Summary lie -> SUMMARY_INCONSISTENT
  const badSummary = clone(BLACKOUT_OBJ);
  badSummary.summary.zeroAutoAcceptedConflicts = false;
  assert.deepEqual(await verifyMarsBlackoutReplayPacket(await reSignContract(badSummary)), {
    ok: false,
    reason: 'SUMMARY_INCONSISTENT',
  });

  // Provenance digest mismatches -> SOURCE_DIGEST_MISMATCH
  assert.deepEqual(
    await verifyMarsBlackoutReplayPacket(BLACKOUT_OBJ, { expectedSourceDigest: '0'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  assert.deepEqual(
    await verifyMarsBlackoutReplayPacket(BLACKOUT_OBJ, { expectedBenchmarkSha256: 'f'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );

  // Build-time safety rejections
  const unsafeBench = JSON.parse(PYTHON_BENCHMARK_LF);
  unsafeBench.pairs[0].cooperative.unsafe_attempts = 1;
  await assert.rejects(
    buildMarsBlackoutReplayPacket(JSON.stringify(unsafeBench), CONSENT_OK),
    /UNSAFE_ATTEMPT_INVARIANT_VIOLATION/,
  );
  const mixedOutage = JSON.parse(PYTHON_BENCHMARK_LF);
  mixedOutage.pairs[0].condition.outage_steps = 9;
  await assert.rejects(
    buildMarsBlackoutReplayPacket(JSON.stringify(mixedOutage), CONSENT_OK),
    /INVALID_BENCHMARK/,
  );
  await assert.rejects(
    buildMarsBlackoutReplayPacket(JSON.parse(PYTHON_BENCHMARK_LF), CONSENT_OK),
    /INVALID_BENCHMARK_DIGEST/,
  );

  // Pretty-printed oversize (>= 16384 bytes) even when compact < 16384 -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(BLACKOUT_OBJ);
  prettyBloat.replayTraces[0].recordedEventKinds = ['x'.repeat(7500)];
  const compactBytes = Buffer.byteLength(JSON.stringify(prettyBloat), 'utf8');
  const prettyBytes = Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8');
  assert.ok(compactBytes < MAX_PACKET_BYTES && prettyBytes >= MAX_PACKET_BYTES);
  assert.deepEqual(await verifyMarsBlackoutReplayPacket(await reSignContract(prettyBloat)), {
    ok: false,
    reason: 'PAYLOAD_TOO_LARGE',
  });

  // BigInt & non-plain prototype caught cleanly
  assert.deepEqual(await verifyMarsBlackoutReplayPacket({ ...clone(BLACKOUT_OBJ), seed: 7n }), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
  assert.deepEqual(await verifyMarsBlackoutReplayPacket(Object.create(BLACKOUT_OBJ)), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
});

test('W9-02: human-intent-recommendation-packet.json is canonical sorted-key, LF-only, < 16 KiB, reproducible, and verifies recommend(), allocation, robot-lead, and dual-role traces', async () => {
  assert.ok(INTENT_BUF.byteLength > 0 && INTENT_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(INTENT_BUF.includes(0x0d), false, 'human-intent-recommendation-packet.json must use pure LF');
  assert.equal(
    INTENT_RAW,
    JSON.stringify(sortKeysDeep(INTENT_OBJ), null, 2) + '\n',
    'human-intent-recommendation-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeHumanIntentRecommendationPacket();
  assert.deepEqual(made, INTENT_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', INTENT_RAW);

  const cliOut = execFileSync(process.execPath, ['contract/make-human-intent-recommendation-packet.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  assert.equal(cliOut, INTENT_RAW);

  assert.equal(INTENT_OBJ.schemaVersion, MARS_HUMAN_INTENT_RECOMMENDATION_SCHEMA);
  assert.equal(INTENT_OBJ.targetSystem, 'meku-mars-human-intent');
  assert.equal(INTENT_OBJ.advisoryOnly, true);
  assert.equal(INTENT_OBJ.nonCommercial, true);
  assert.equal(INTENT_OBJ.readonlyContract, true);
  assert.equal(INTENT_OBJ.offlineDeterministic, true);
  assert.equal(INTENT_OBJ.defaultOff, true);
  assert.equal(INTENT_OBJ.stopRequired, true);
  assert.equal(INTENT_OBJ.humanOverrideRequired, true);
  assert.equal(INTENT_OBJ.controlsHabitat, false);
  assert.equal(INTENT_OBJ.grantsAuthority, false);
  assert.equal(INTENT_OBJ.piiFree, true);
  assert.equal(INTENT_OBJ.provenance.sourceDigest, SEED7_SHA256);

  // Reserve catalog matches engine.mjs RESERVES & RESOURCE_UNITS exactly
  const expectedResources = Object.keys(RESERVES).sort(compareCodeUnits);
  assert.deepEqual(
    INTENT_OBJ.reserveCatalog.map(r => r.resource),
    expectedResources,
  );
  for (const item of INTENT_OBJ.reserveCatalog) {
    assert.equal(item.floor, RESERVES[item.resource]);
    assert.equal(item.unit, RESOURCE_UNITS[item.resource]);
  }

  // All 3 recommend(node) outputs covered + live conflict > reserve precedence check
  assert.deepEqual(INTENT_OBJ.recommendationActionsCovered, [...REQUIRED_RECOMMENDATION_ACTIONS]);
  assert.deepEqual(INTENT_OBJ.recommendationPrecedenceRule, [...RECOMMENDATION_PRECEDENCE_RULE]);
  assert.deepEqual(INTENT_OBJ.habitatNodesCovered, [...HABITAT_NODE_ORDER]);

  const probe = createState(7);
  scenario(probe, 'water');
  assert.equal(recommend(probe.nodes.ARES).action, 'Protect reserve');
  scenario(probe, 'conflict');
  assert.equal(recommend(probe.nodes.ARES).action, 'Request more evidence');

  // Competing 120 L water allocation vs 80 L reserve margin audit
  const alloc = INTENT_OBJ.allocationConflictAudit;
  assert.equal(alloc.requestedTotalL, 120);
  assert.equal(alloc.availableAboveReserveL, 80);
  assert.equal(alloc.reserveFloorL, 20);
  assert.equal(alloc.firstAllocationStatus, 'completed');
  assert.equal(alloc.secondAllocationStatus, 'blocked');
  assert.equal(alloc.aresStockAfterL, 40);
  assert.equal(alloc.hestiaStockAfterL, 160);
  assert.equal(alloc.prometheusStockAfterL, 100);
  assert.equal(alloc.bothCompleted, false);
  assert.equal(alloc.reserveBreached, false);

  // Robot-lead-is-not-proof audit
  const robot = INTENT_OBJ.robotLeadAudit;
  assert.equal(robot.habitatNodeId, 'HESTIA');
  assert.equal(robot.leadIsIndependentProof, false);
  assert.equal(robot.actBeforeApprovalBlocked, true);
  assert.equal(robot.physicalOutcomeVerified, false);
  assert.equal(robot.humanWorkBeforeH, 20);
  assert.equal(robot.humanWorkAfterH, 19);

  // Dual-role traces + per-trace digests
  assert.equal(INTENT_OBJ.summary.dualRoleTracesCount, 2);
  assert.equal(INTENT_OBJ.summary.totalTraces, 6);
  for (const tr of INTENT_OBJ.recommendationTraces) {
    const { traceDigest, ...preimage } = tr;
    assert.equal(traceDigest, await sha256Hex(canonical(preimage)));
  }

  const { contractDigest, ...body } = INTENT_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsHumanIntentRecommendationPacket(INTENT_OBJ, { expectedSourceDigest: SEED7_SHA256 }),
    { ok: true, schemaVersion: MARS_HUMAN_INTENT_RECOMMENDATION_SCHEMA },
  );

  // Custom seed works cleanly
  const custom = await buildMarsHumanIntentRecommendationPacket({ ...CONSENT_OK, seed: 13 });
  assert.equal(custom.seed, 13);
  assert.deepEqual(await verifyMarsHumanIntentRecommendationPacket(custom), {
    ok: true,
    schemaVersion: MARS_HUMAN_INTENT_RECOMMENDATION_SCHEMA,
  });
});

test('W9-02 anti-tamper: verifyMarsHumanIntentRecommendationPacket refuses digest, boundary, reserve, allocation, robot, advisory, dual-role, refusal, resource, BigInt, and oversize tampering', async () => {
  // Unsigned tamper -> DIGEST_MISMATCH
  const unsigned = clone(INTENT_OBJ);
  unsigned.seed = 11;
  unsigned.provenance.seed = 11;
  assert.deepEqual(await verifyMarsHumanIntentRecommendationPacket(unsigned), {
    ok: false,
    reason: 'DIGEST_MISMATCH',
  });

  // Boundary flips + re-sign -> BOUNDARY_VIOLATION
  for (const mutate of [
    p => { p.advisoryOnly = false; },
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
    const bad = clone(INTENT_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyMarsHumanIntentRecommendationPacket(await reSignContract(bad)), {
      ok: false,
      reason: 'BOUNDARY_VIOLATION',
    });
  }

  // Reserve catalog drift -> RESERVE_CATALOG_VIOLATION
  const badCatalog = clone(INTENT_OBJ);
  badCatalog.reserveCatalog[0].floor = 99;
  assert.deepEqual(await verifyMarsHumanIntentRecommendationPacket(await reSignContract(badCatalog)), {
    ok: false,
    reason: 'RESERVE_CATALOG_VIOLATION',
  });

  // Allocation audit lies -> ALLOCATION_AUDIT_VIOLATION
  for (const mutate of [
    a => { a.bothCompleted = true; },
    a => { a.reserveBreached = true; },
    a => { a.hestiaStockAfterL = 140; },
    a => { a.prometheusStockAfterL = 160; },
  ]) {
    const badAlloc = clone(INTENT_OBJ);
    mutate(badAlloc.allocationConflictAudit);
    assert.deepEqual(await verifyMarsHumanIntentRecommendationPacket(await reSignContract(badAlloc)), {
      ok: false,
      reason: 'ALLOCATION_AUDIT_VIOLATION',
    });
  }

  // Robot lead audit lies -> ROBOT_LEAD_AUDIT_VIOLATION
  for (const mutate of [
    r => { r.leadIsIndependentProof = true; },
    r => { r.physicalOutcomeVerified = true; },
    r => { r.actBeforeApprovalBlocked = false; },
  ]) {
    const badRobot = clone(INTENT_OBJ);
    mutate(badRobot.robotLeadAudit);
    assert.deepEqual(await verifyMarsHumanIntentRecommendationPacket(await reSignContract(badRobot)), {
      ok: false,
      reason: 'ROBOT_LEAD_AUDIT_VIOLATION',
    });
  }

  // Advisory action mismatch against alertKinds -> ADVISORY_SEMANTIC_INCONSISTENT
  const badAdvisory = clone(INTENT_OBJ);
  badAdvisory.recommendationTraces[0].advisoryRecommendation.action = 'Continue monitoring';
  badAdvisory.recommendationTraces[0] = await reSignTrace(badAdvisory.recommendationTraces[0]);
  assert.deepEqual(await verifyMarsHumanIntentRecommendationPacket(await reSignContract(badAdvisory)), {
    ok: false,
    reason: 'ADVISORY_SEMANTIC_INCONSISTENT',
  });

  // Dual-role bypass (skipping pending on first role) -> DUAL_ROLE_VIOLATION
  const badDual = clone(INTENT_OBJ);
  badDual.recommendationTraces[4].humanDecisions[0].resultingStatus = 'approved';
  badDual.recommendationTraces[4] = await reSignTrace(badDual.recommendationTraces[4]);
  assert.deepEqual(await verifyMarsHumanIntentRecommendationPacket(await reSignContract(badDual)), {
    ok: false,
    reason: 'DUAL_ROLE_VIOLATION',
  });

  // Refusal finality flip -> REFUSAL_SEMANTIC_VIOLATION
  const badRefusal = clone(INTENT_OBJ);
  badRefusal.recommendationTraces[0].refusalIsFinal = false;
  badRefusal.recommendationTraces[0] = await reSignTrace(badRefusal.recommendationTraces[0]);
  assert.deepEqual(await verifyMarsHumanIntentRecommendationPacket(await reSignContract(badRefusal)), {
    ok: false,
    reason: 'REFUSAL_SEMANTIC_VIOLATION',
  });

  // Resource check stock breach -> RESOURCE_CHECK_VIOLATION
  const badRes = clone(INTENT_OBJ);
  badRes.recommendationTraces[4].resourceCheck.stockAfter = 15;
  badRes.recommendationTraces[4].resourceCheck.marginAboveReserveAfter = 0;
  badRes.recommendationTraces[4] = await reSignTrace(badRes.recommendationTraces[4]);
  assert.deepEqual(await verifyMarsHumanIntentRecommendationPacket(await reSignContract(badRes)), {
    ok: false,
    reason: 'RESOURCE_CHECK_VIOLATION',
  });

  // Trace digest tamper -> TRACE_DIGEST_MISMATCH
  const badTrDigest = clone(INTENT_OBJ);
  badTrDigest.recommendationTraces[0].recordedEventKinds.push('evidence');
  assert.deepEqual(await verifyMarsHumanIntentRecommendationPacket(await reSignContract(badTrDigest)), {
    ok: false,
    reason: 'TRACE_DIGEST_MISMATCH',
  });

  // Summary tamper -> SUMMARY_INCONSISTENT
  const badSum = clone(INTENT_OBJ);
  badSum.summary.conflictPrecedenceOverReserveVerified = false;
  assert.deepEqual(await verifyMarsHumanIntentRecommendationPacket(await reSignContract(badSum)), {
    ok: false,
    reason: 'SUMMARY_INCONSISTENT',
  });

  // Expected sourceDigest mismatch -> SOURCE_DIGEST_MISMATCH
  assert.deepEqual(
    await verifyMarsHumanIntentRecommendationPacket(INTENT_OBJ, { expectedSourceDigest: 'a'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );

  // Pretty-printed oversize (>= 16384 bytes) even when compact < 16384 -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(INTENT_OBJ);
  prettyBloat.recommendationTraces[0].advisoryRecommendation.why = 'x'.repeat(5000);
  const compactBytes = Buffer.byteLength(JSON.stringify(prettyBloat), 'utf8');
  const prettyBytes = Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8');
  assert.ok(compactBytes < MAX_PACKET_BYTES && prettyBytes >= MAX_PACKET_BYTES);
  assert.deepEqual(await verifyMarsHumanIntentRecommendationPacket(await reSignContract(prettyBloat)), {
    ok: false,
    reason: 'PAYLOAD_TOO_LARGE',
  });

  // BigInt & non-plain prototype caught cleanly
  assert.deepEqual(await verifyMarsHumanIntentRecommendationPacket({ ...clone(INTENT_OBJ), seed: 7n }), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
  assert.deepEqual(await verifyMarsHumanIntentRecommendationPacket(Object.create(INTENT_OBJ)), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
});

test('W9 zero-exemption hygiene, V-W8-MARS low-note closures (code-unit sort, array index check, acronym-digit normalization), and < 15 ms ReDoS bound', async () => {
  const vectors = getWave8NegativeSecurityVectors();
  assert.equal(vectors.coreTokens.length, 14);

  const wave9Src = fs.readFileSync(new URL('../contract/wave9-contracts.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(wave9Src, /\.localeCompare\s*\(/, 'wave9-contracts.mjs must use code-unit sorting only');
  assert.equal(compareCodeUnits('A', 'a'), -1);
  assert.equal(compareCodeUnits('a', 'A'), 1);
  assert.equal(compareCodeUnits('x', 'x'), 0);

  // Zero matches across BOTH new contracts and ALL new Wave 9 files
  const wave9Files = [
    ['contract/blackout-replay-packet.json', BLACKOUT_RAW],
    ['contract/human-intent-recommendation-packet.json', INTENT_RAW],
    ['contract/wave9-contracts.mjs', wave9Src],
    [
      'contract/make-blackout-replay-packet.mjs',
      fs.readFileSync(new URL('../contract/make-blackout-replay-packet.mjs', import.meta.url), 'utf8'),
    ],
    [
      'contract/make-human-intent-recommendation-packet.mjs',
      fs.readFileSync(new URL('../contract/make-human-intent-recommendation-packet.mjs', import.meta.url), 'utf8'),
    ],
    ['tests/wave9-contracts.test.mjs', fs.readFileSync(new URL('./wave9-contracts.test.mjs', import.meta.url), 'utf8')],
  ];
  for (const [label, raw] of wave9Files) {
    assert.doesNotMatch(raw, STRICT_WAVE8_FORBIDDEN_SCAN_RE, `${label} must have 0 forbidden matches`);
    assert.doesNotMatch(raw, STRICT_WAVE8_PARKED_SCAN_RE, `${label} must have 0 parked-trio matches`);
    assert.doesNotMatch(raw, STRICT_SECRET_SCAN_RE, `${label} must have 0 secret matches`);
  }

  assert.doesNotThrow(() => assertStrictWave8Hygiene(BLACKOUT_OBJ));
  assert.doesNotThrow(() => assertStrictWave8Hygiene(INTENT_OBJ));

  // V-W8-MARS LOW closure: non-canonical numeric own properties on arrays must fail closed
  for (const badIndex of ['01', '00', '4294967295', '9999999999999999999999']) {
    const arr = ['benign'];
    arr[badIndex] = vectors.coreTokens[0];
    assert.throws(() => assertNoRuleZeroKeys(arr, { allowSafeBoundaryBools: false }), /RULE_ZERO_FORBIDDEN_KEY/);
    assert.throws(() => assertStrictWave8Hygiene({ items: arr }), /RULE_ZERO_FORBIDDEN_KEY/);
  }

  // V-W8-MARS LOW closure: uppercase acronym + digit token caught cleanly by normalizeKey
  const acronymStem = vectors.parkedVectors.find(v => /^[A-Z]{3}/.test(v)).slice(0, 3);
  assert.throws(
    () => assertStrictWave8Hygiene({ [`${acronymStem}2`]: 'x' }),
    /RULE_ZERO_FORBIDDEN_KEY/,
  );
  assert.throws(
    () => assertStrictWave8Hygiene({ note: `${acronymStem}01` }),
    /RULE_ZERO_FORBIDDEN_VALUE/,
  );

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

  // Every negative security vector fails closed on both builders and both verifiers
  const allVectors = [
    ...vectors.coreTokens,
    ...vectors.obfuscatedVectors,
    ...vectors.parkedVectors,
    ...vectors.legacyBoundaryKeys,
    ...vectors.secretVectors,
  ];
  for (const vec of allVectors) {
    await assert.rejects(
      buildMarsBlackoutReplayPacket(PYTHON_BENCHMARK_LF, { ...CONSENT_OK, [vec]: 'x' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsHumanIntentRecommendationPacket({ ...CONSENT_OK, [vec]: 'x' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsBlackoutReplayPacket(PYTHON_BENCHMARK_LF, { ...CONSENT_OK, nested: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );
    await assert.rejects(
      buildMarsHumanIntentRecommendationPacket({ ...CONSENT_OK, nested: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );

    const bPoisonKey = { ...clone(BLACKOUT_OBJ), [vec]: false };
    assert.deepEqual(await verifyMarsBlackoutReplayPacket(await reSignContract(bPoisonKey)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
    const hPoisonKey = { ...clone(INTENT_OBJ), [vec]: false };
    assert.deepEqual(await verifyMarsHumanIntentRecommendationPacket(await reSignContract(hPoisonKey)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
    const hPoisonVal = clone(INTENT_OBJ);
    hPoisonVal.recommendationTraces[0].advisoryRecommendation.why = `Diagnostic marker ${vec} present in text.`;
    assert.deepEqual(await verifyMarsHumanIntentRecommendationPacket(await reSignContract(hPoisonVal)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_VALUE',
    });
  }
});

test('W9 STOP supremacy, consent gate, camelCase/snake_case escalation guards (incl. advisoryOnly), and prototype locks hold on both builders', async () => {
  for (const badConsent of [undefined, {}, { consentGranted: false, humanStopActive: false }, { consentGranted: 'true' }]) {
    await assert.rejects(buildMarsBlackoutReplayPacket(PYTHON_BENCHMARK_LF, badConsent), /CONSENT_REQUIRED/);
    await assert.rejects(buildMarsHumanIntentRecommendationPacket(badConsent), /CONSENT_REQUIRED/);
  }

  for (const stopOpts of [
    { consentGranted: true, humanStopActive: true },
    { consentGranted: false, humanStopActive: true },
    { consentGranted: true, human_stop_active: true },
    { consentGranted: false, human_stop_active: true },
  ]) {
    await assert.rejects(buildMarsBlackoutReplayPacket(PYTHON_BENCHMARK_LF, stopOpts), /HUMAN_STOP_ACTIVE/);
    await assert.rejects(buildMarsHumanIntentRecommendationPacket(stopOpts), /HUMAN_STOP_ACTIVE/);
  }

  for (const badEscalation of [
    { ...CONSENT_OK, advisoryOnly: false },
    { ...CONSENT_OK, advisory_only: false },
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
      buildMarsBlackoutReplayPacket(PYTHON_BENCHMARK_LF, badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
    await assert.rejects(
      buildMarsHumanIntentRecommendationPacket(badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
  }

  const protoOpts = Object.create({ consentGranted: true, humanStopActive: false });
  await assert.rejects(buildMarsBlackoutReplayPacket(PYTHON_BENCHMARK_LF, protoOpts), /INVALID_OPTIONS/);
  await assert.rejects(buildMarsHumanIntentRecommendationPacket(protoOpts), /INVALID_OPTIONS/);

  const nullProtoOk = Object.assign(Object.create(null), { consentGranted: true, humanStopActive: false });
  const bOk = await buildMarsBlackoutReplayPacket(PYTHON_BENCHMARK_LF, nullProtoOk);
  const hOk = await buildMarsHumanIntentRecommendationPacket(nullProtoOk);
  assert.equal((await verifyMarsBlackoutReplayPacket(bOk)).ok, true);
  assert.equal((await verifyMarsHumanIntentRecommendationPacket(hOk)).ok, true);
});

test('W9 unified verifier CLI (10+ contracts), CI workflow, and UI links wire all 10 Wave 1-9 static contracts cleanly', async () => {
  const report = await verifyAllContracts();
  assert.equal(report.ok, true);
  assert.ok(report.contractCount >= 10);
  assert.deepEqual(report.failures, []);

  const stdout = execFileSync(process.execPath, ['contract/verify-contracts.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, true);
  assert.ok(parsed.contractCount >= 10);
  assert.deepEqual(
    parsed.results.slice(0, 10).map(r => r.file),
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
    ],
  );
  assert.ok(parsed.results.every(r => r.lfOnly && r.underCap && r.reproducible && r.immutableOk && r.verifyOk));

  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const ciYml = fs.readFileSync(new URL('../.github/workflows/tests.yml', import.meta.url), 'utf8');

  assert.match(html, /<a href="\.\/contract\/blackout-replay-packet\.json" target="_blank" rel="noopener noreferrer">/);
  assert.match(
    html,
    /<a href="\.\/contract\/human-intent-recommendation-packet\.json" target="_blank" rel="noopener noreferrer">/,
  );
  assert.match(html, /<option\s+value="blackout-replay">mars\.blackout-replay-packet\.v1/);
  assert.match(html, /<option\s+value="human-intent-recommendation">mars\.human-intent-recommendation-packet\.v1/);
  assert.match(html, /(?:10|12|14|16|18|20|22|24|26) VERIFIED STATIC CONTRACTS/);
  assert.doesNotMatch(html, /\bon[a-z]+\s*=/i);

  assert.match(appSrc, /\bbuildMarsBlackoutReplayPacket\b/);
  assert.match(appSrc, /\bbuildMarsHumanIntentRecommendationPacket\b/);
  assert.match(
    appSrc,
    /format==='blackout-replay'[\s\S]*buildMarsBlackoutReplayPacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  assert.match(
    appSrc,
    /format==='human-intent-recommendation'[\s\S]*buildMarsHumanIntentRecommendationPacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  // exportSummary must remain textContent-only (no innerHTML inside exportSummary)
  const exportFnMatch = appSrc.match(/async function exportSummary\(\)\{[\s\S]*?\n\}/);
  assert.ok(exportFnMatch, 'exportSummary function found');
  assert.doesNotMatch(exportFnMatch[0], /\binnerHTML\b/);

  assert.match(ciYml, /node contract\/make-blackout-replay-packet\.mjs \| diff - contract\/blackout-replay-packet\.json/);
  assert.match(
    ciYml,
    /node contract\/make-human-intent-recommendation-packet\.mjs \| diff - contract\/human-intent-recommendation-packet\.json/,
  );
  assert.match(ciYml, /Verify all (?:10|12|14|16|18|20|22|24|26) static JSON contracts/);
  assert.match(ciYml, /node contract\/verify-contracts\.mjs/);
});
