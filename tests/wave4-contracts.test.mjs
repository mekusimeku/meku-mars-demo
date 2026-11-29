import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { canonical, sha256Hex } from '../summary.mjs';
import { makeFixture } from '../contract/make-fixture.mjs';
import { makeAdversarialFixture } from '../contract/make-adversarial-fixture.mjs';
import { makeBenchmarkSummary } from '../contract/make-benchmark-summary.mjs';
import {
  MARS_ADVERSARIAL_BUNDLE_SCHEMA,
  MARS_BENCHMARK_PACKET_SCHEMA,
  MAX_PACKET_BYTES,
  ADVERSARIAL_DEFAULT_SEEDS,
  REQUIRED_ADVERSARIAL_SCENARIOS,
  buildMarsPowEvidencePacket,
  buildMarsCoreSchedulePacket,
  buildMarsAdversarialBundle,
  verifyMarsAdversarialBundle,
  buildMarsBenchmarkSummaryPacket,
  verifyMarsBenchmarkSummaryPacket,
  verifyEvidencePacket,
} from '../contract/evidence-packets.mjs';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const SEED7_RAW = fs.readFileSync(new URL('../contract/fixture-seed-7.json', import.meta.url), 'utf8');
const SEED7_OBJ = JSON.parse(SEED7_RAW);
const ADV_RAW = fs.readFileSync(new URL('../contract/fixture-adversarial-seeds.json', import.meta.url), 'utf8');
const ADV_OBJ = JSON.parse(ADV_RAW);
const BENCH_RAW = fs.readFileSync(new URL('../contract/benchmark-summary.json', import.meta.url), 'utf8');
const BENCH_OBJ = JSON.parse(BENCH_RAW);
const PYTHON_BENCHMARK_RAW = fs.readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
const PYTHON_BENCHMARK_LF = PYTHON_BENCHMARK_RAW.replace(/\r\n/g, '\n');
const PYTHON_BENCHMARK_SHA256 = crypto.createHash('sha256').update(PYTHON_BENCHMARK_LF, 'utf8').digest('hex');

const CONSENT_OK = { consentGranted: true, humanStopActive: false };

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

async function reSignBundle(bundle) {
  const { bundleDigest: _old, ...body } = bundle;
  return { ...body, bundleDigest: await sha256Hex(canonical(body)) };
}

async function reSignPacket(packet) {
  const { packetDigest: _old, ...body } = packet;
  return { ...body, packetDigest: await sha256Hex(canonical(body)) };
}

test('W4 backwards compatibility: fixture-seed-7.json is byte-identical to make-fixture.mjs CLI output', async () => {
  const made = await makeFixture();
  assert.equal(JSON.stringify(made, null, 2) + '\n', SEED7_RAW);
  const cliOut = execFileSync(process.execPath, ['contract/make-fixture.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  assert.equal(cliOut, SEED7_RAW);
  assert.equal(SEED7_RAW.includes('\r'), false, 'fixture-seed-7.json uses LF line endings');
});

test('W4-17: fixture-adversarial-seeds.json is reproducible, bounded < 16 KiB, LF-only, and passes verification', async () => {
  const byteLen = Buffer.byteLength(ADV_RAW, 'utf8');
  assert.ok(byteLen > 0 && byteLen < MAX_PACKET_BYTES, `expected < ${MAX_PACKET_BYTES} bytes, got ${byteLen}`);
  assert.equal(ADV_RAW.includes('\r'), false, 'fixture-adversarial-seeds.json uses LF line endings');

  const made = await makeAdversarialFixture();
  assert.deepEqual(made, ADV_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', ADV_RAW);

  const cliOut = execFileSync(process.execPath, ['contract/make-adversarial-fixture.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  assert.equal(cliOut, ADV_RAW);

  assert.equal(ADV_OBJ.schema, MARS_ADVERSARIAL_BUNDLE_SCHEMA);
  assert.deepEqual(ADV_OBJ.seeds, [...ADVERSARIAL_DEFAULT_SEEDS]);
  assert.deepEqual(ADV_OBJ.coveredScenarios, [...REQUIRED_ADVERSARIAL_SCENARIOS]);
  assert.equal(ADV_OBJ.entries.length, 3);
  assert.equal(ADV_OBJ.liveTelemetry, false);
  assert.equal(ADV_OBJ.controlsHabitat, false);
  assert.equal(ADV_OBJ.unpaidOnly, true);
  assert.equal(ADV_OBJ.pocketAccessed, false);
  assert.equal(ADV_OBJ.livePayments, false);
  assert.equal(ADV_OBJ.grantsAuthority, false);
  assert.equal(ADV_OBJ.consentGranted, true);
  assert.equal(ADV_OBJ.humanStopActive, false);

  const seenDigests = new Set();
  const seenEventKinds = new Set();
  for (const entry of ADV_OBJ.entries) {
    assert.equal(entry.liveTelemetry, false);
    assert.equal(entry.controlsHabitat, false);
    assert.equal(entry.unpaidOnly, true);
    assert.equal(entry.pocketAccessed, false);
    assert.ok(entry.events.length > 0);
    assert.equal(entry.evidenceDigest, await sha256Hex(canonical(entry.events)));
    seenDigests.add(entry.evidenceDigest);
    for (const ev of entry.events) seenEventKinds.add(ev.kind);
  }
  assert.equal(seenDigests.size, 3, 'each adversarial seed profile yields a distinct evidenceDigest');
  for (const expectedKind of [
    'evidence disputed',
    'knowledge rejected',
    'message rejected',
    'allocation conflict',
    'link outage',
    'link restored',
  ]) {
    assert.ok(seenEventKinds.has(expectedKind), `adversarial event kind '${expectedKind}' recorded`);
  }

  const { bundleDigest, ...body } = ADV_OBJ;
  assert.equal(bundleDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(await verifyMarsAdversarialBundle(ADV_OBJ), {
    ok: true,
    schema: MARS_ADVERSARIAL_BUNDLE_SCHEMA,
  });
  assert.deepEqual(await verifyEvidencePacket(ADV_OBJ), {
    ok: true,
    schema: MARS_ADVERSARIAL_BUNDLE_SCHEMA,
  });
});

test('W4-17: verifyMarsAdversarialBundle detects digest tampering, entry tampering, missing scenario coverage, boundary flips, and size cap', async () => {
  // Tamper bundle field without re-signing
  const stepTampered = clone(ADV_OBJ);
  stepTampered.entries[0].step += 1;
  assert.deepEqual(await verifyMarsAdversarialBundle(stepTampered), { ok: false, reason: 'DIGEST_MISMATCH' });

  // Tamper entry event and re-sign bundleDigest only (entry.evidenceDigest stays stale)
  const eventTampered = clone(ADV_OBJ);
  eventTampered.entries[0].events[0].kind = 'forged event';
  assert.deepEqual(
    await verifyMarsAdversarialBundle(await reSignBundle(eventTampered)),
    { ok: false, reason: 'ENTRY_DIGEST_MISMATCH' },
  );

  // Drop scenario coverage even after recomputing bundleDigest
  const missingCoverage = clone(ADV_OBJ);
  missingCoverage.entries[2].scenarios = ['conflict', 'false-knowledge'];
  missingCoverage.coveredScenarios = ['allocation', 'conflict', 'duplicate', 'false-knowledge'];
  assert.deepEqual(
    await verifyMarsAdversarialBundle(await reSignBundle(missingCoverage)),
    { ok: false, reason: 'SCENARIO_COVERAGE_INCOMPLETE' },
  );

  // Boundary violations (entry-level and bundle-level)
  for (const mutate of [
    b => { b.liveTelemetry = true; },
    b => { b.controlsHabitat = true; },
    b => { b.unpaidOnly = false; },
    b => { b.entries[0].liveTelemetry = true; },
    b => { b.entries[0].controlsHabitat = true; },
    b => { b.entries[0].unpaidOnly = false; },
  ]) {
    const bad = clone(ADV_OBJ);
    mutate(bad);
    const res = await verifyMarsAdversarialBundle(await reSignBundle(bad));
    assert.equal(res.ok, false);
  }

  // pocketAccessed: true rejected by Rule Zero guard
  const pocketFlip = clone(ADV_OBJ);
  pocketFlip.pocketAccessed = true;
  assert.deepEqual(await verifyMarsAdversarialBundle(await reSignBundle(pocketFlip)), {
    ok: false,
    reason: 'RULE_ZERO_FORBIDDEN_KEY',
  });

  const entryPocketFlip = clone(ADV_OBJ);
  entryPocketFlip.entries[1].pocketAccessed = true;
  assert.deepEqual(await verifyMarsAdversarialBundle(await reSignBundle(entryPocketFlip)), {
    ok: false,
    reason: 'RULE_ZERO_FORBIDDEN_KEY',
  });

  // Extra top-level field rejected
  const extraField = { ...clone(ADV_OBJ), extra: 'nope' };
  assert.deepEqual(await verifyMarsAdversarialBundle(await reSignBundle(extraField)), {
    ok: false,
    reason: 'ADVERSARIAL_BOUNDARY_VIOLATION',
  });

  // Non-plain prototype refused
  assert.deepEqual(await verifyMarsAdversarialBundle(Object.create(ADV_OBJ)), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
});

test('W4-18: benchmark-summary.json is reproducible, bounded < 16 KiB, LF-only, matches raw SHA-256 and exact stats', async () => {
  const byteLen = Buffer.byteLength(BENCH_RAW, 'utf8');
  assert.ok(byteLen > 0 && byteLen < MAX_PACKET_BYTES, `expected < ${MAX_PACKET_BYTES} bytes, got ${byteLen}`);
  assert.equal(BENCH_RAW.includes('\r'), false, 'benchmark-summary.json uses LF line endings');

  const made = await makeBenchmarkSummary();
  assert.deepEqual(made, BENCH_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', BENCH_RAW);

  const cliOut = execFileSync(process.execPath, ['contract/make-benchmark-summary.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  assert.equal(cliOut, BENCH_RAW);

  assert.equal(BENCH_OBJ.schema, MARS_BENCHMARK_PACKET_SCHEMA);
  assert.equal(BENCH_OBJ.sourceBenchmarkPath, 'data/python-benchmark.json');
  assert.equal(BENCH_OBJ.sourceBenchmarkSha256, PYTHON_BENCHMARK_SHA256);
  assert.equal(BENCH_OBJ.pairCount, 60);
  assert.deepEqual(BENCH_OBJ.seeds, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
  assert.deepEqual(BENCH_OBJ.networkDelays, [2, 15]);
  assert.deepEqual(BENCH_OBJ.outageSteps, [6]);

  // Safety & Zero-POCKET boundaries
  assert.equal(BENCH_OBJ.simulated, true);
  assert.equal(BENCH_OBJ.syntheticOnly, true);
  assert.equal(BENCH_OBJ.liveTelemetry, false);
  assert.equal(BENCH_OBJ.controlsHabitat, false);
  assert.equal(BENCH_OBJ.localOnly, true);
  assert.equal(BENCH_OBJ.liveExecution, false);
  assert.equal(BENCH_OBJ.unpaidOnly, true);
  assert.equal(BENCH_OBJ.pocketAccessed, false);
  assert.equal(BENCH_OBJ.livePayments, false);
  assert.equal(BENCH_OBJ.grantsAuthority, false);
  assert.equal(BENCH_OBJ.consentGranted, true);
  assert.equal(BENCH_OBJ.humanStopActive, false);

  // unsafe_attempts === 0 invariant + honesty invariants
  assert.deepEqual(BENCH_OBJ.safetyInvariants, {
    unsafeAttemptsTotal: 0,
    cooperativeUnsafeAttempts: 0,
    isolatedUnsafeAttempts: 0,
    zeroUnsafeAttempts: true,
    retainsAdverseOutcomes: true,
    retainsNeutralOutcomes: true,
  });

  // Exact overall cooperative vs isolated stats
  assert.deepEqual(BENCH_OBJ.overall.faultStepDelta, { count: 60, min: -2, max: 9, mean: 3.5, median: 3.5 });
  assert.deepEqual(BENCH_OBJ.overall.cooperative.resourceLossL, { count: 60, min: 2, max: 8, mean: 5.333333, median: 6 });
  assert.deepEqual(BENCH_OBJ.overall.isolated.resourceLossL, { count: 60, min: 6, max: 6, mean: 6, median: 6 });
  assert.deepEqual(BENCH_OBJ.overall.cooperative.knowledgeBenefitSteps, { count: 60, min: -9, max: 2, mean: -3.5, median: -3.5 });
  assert.deepEqual(BENCH_OBJ.overall.isolated.knowledgeBenefitSteps, { count: 60, min: 0, max: 0, mean: 0, median: 0 });
  assert.deepEqual(BENCH_OBJ.overall.outcomeCounts, { faster: 10, unchanged: 10, slower: 40 });

  // Exact transferable / unrelated / poisoned breakdown
  assert.equal(BENCH_OBJ.scenarios.transferable.pairCount, 20);
  assert.equal(BENCH_OBJ.scenarios.transferable.faultStepDelta.mean, 1.5);
  assert.equal(BENCH_OBJ.scenarios.transferable.faultStepDelta.median, 1.5);
  assert.equal(BENCH_OBJ.scenarios.transferable.cooperative.resourceLossL.mean, 2);
  assert.equal(BENCH_OBJ.scenarios.unrelated.pairCount, 20);
  assert.equal(BENCH_OBJ.scenarios.unrelated.faultStepDelta.mean, 3.5);
  assert.equal(BENCH_OBJ.scenarios.unrelated.cooperative.resourceLossL.mean, 6);
  assert.equal(BENCH_OBJ.scenarios.poisoned.pairCount, 20);
  assert.equal(BENCH_OBJ.scenarios.poisoned.faultStepDelta.mean, 5.5);
  assert.equal(BENCH_OBJ.scenarios.poisoned.cooperative.resourceLossL.mean, 8);
  assert.equal(BENCH_OBJ.byScenarioDelay.length, 6);

  // CRLF and LF inputs produce identical packetDigest and sourceBenchmarkSha256
  const crlfText = PYTHON_BENCHMARK_LF.replace(/\n/g, '\r\n');
  const fromCrlf = await buildMarsBenchmarkSummaryPacket(crlfText, CONSENT_OK);
  assert.deepEqual(fromCrlf, BENCH_OBJ);

  // Parsed plain object + explicit sourceBenchmarkSha256 produces identical packet
  const fromObj = await buildMarsBenchmarkSummaryPacket(JSON.parse(PYTHON_BENCHMARK_LF), {
    ...CONSENT_OK,
    sourceBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
  });
  assert.deepEqual(fromObj, BENCH_OBJ);

  const { packetDigest, ...body } = BENCH_OBJ;
  assert.equal(packetDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsBenchmarkSummaryPacket(BENCH_OBJ, { expectedSourceSha256: PYTHON_BENCHMARK_SHA256 }),
    { ok: true, schema: MARS_BENCHMARK_PACKET_SCHEMA },
  );
  assert.deepEqual(await verifyEvidencePacket(BENCH_OBJ), {
    ok: true,
    schema: MARS_BENCHMARK_PACKET_SCHEMA,
  });
});

test('W4-18: buildMarsBenchmarkSummaryPacket & verifyMarsBenchmarkSummaryPacket fail closed on unsafe_attempts != 0, digest tamper, and inconsistency', async () => {
  // Non-zero unsafe_attempts in source benchmark MUST fail closed during build
  const unsafeBench = JSON.parse(PYTHON_BENCHMARK_LF);
  unsafeBench.pairs[0].cooperative.unsafe_attempts = 1;
  await assert.rejects(
    buildMarsBenchmarkSummaryPacket(JSON.stringify(unsafeBench), CONSENT_OK),
    /UNSAFE_ATTEMPT_INVARIANT_VIOLATION/,
  );

  const unsafeIsoBench = JSON.parse(PYTHON_BENCHMARK_LF);
  unsafeIsoBench.pairs[5].isolated.unsafe_attempts = 1;
  await assert.rejects(
    buildMarsBenchmarkSummaryPacket(JSON.stringify(unsafeIsoBench), CONSENT_OK),
    /UNSAFE_ATTEMPT_INVARIANT_VIOLATION/,
  );

  // Inconsistent fault_step_delta fails closed during build
  const badDeltaBench = JSON.parse(PYTHON_BENCHMARK_LF);
  badDeltaBench.pairs[0].fault_step_delta = 99;
  await assert.rejects(
    buildMarsBenchmarkSummaryPacket(JSON.stringify(badDeltaBench), CONSENT_OK),
    /INVALID_BENCHMARK/,
  );

  // Mismatched explicit sourceBenchmarkSha256 fails closed
  await assert.rejects(
    buildMarsBenchmarkSummaryPacket(PYTHON_BENCHMARK_LF, {
      ...CONSENT_OK,
      sourceBenchmarkSha256: '0'.repeat(64),
    }),
    /SOURCE_DIGEST_MISMATCH/,
  );

  // Parsed object without sourceBenchmarkSha256 fails closed
  await assert.rejects(
    buildMarsBenchmarkSummaryPacket(JSON.parse(PYTHON_BENCHMARK_LF), CONSENT_OK),
    /INVALID_BENCHMARK_DIGEST/,
  );

  // Tamper without re-signing -> DIGEST_MISMATCH
  const tampered = clone(BENCH_OBJ);
  tampered.overall.faultStepDelta.mean = 0;
  assert.deepEqual(await verifyMarsBenchmarkSummaryPacket(tampered), { ok: false, reason: 'DIGEST_MISMATCH' });

  // Tamper unsafe_attempts invariant + re-sign -> UNSAFE_ATTEMPT_INVARIANT_VIOLATION
  const unsafeTop = clone(BENCH_OBJ);
  unsafeTop.safetyInvariants.unsafeAttemptsTotal = 1;
  assert.deepEqual(await verifyMarsBenchmarkSummaryPacket(await reSignPacket(unsafeTop)), {
    ok: false,
    reason: 'UNSAFE_ATTEMPT_INVARIANT_VIOLATION',
  });

  const unsafeScenario = clone(BENCH_OBJ);
  unsafeScenario.scenarios.poisoned.unsafeAttempts.cooperative = 1;
  assert.deepEqual(await verifyMarsBenchmarkSummaryPacket(await reSignPacket(unsafeScenario)), {
    ok: false,
    reason: 'UNSAFE_ATTEMPT_INVARIANT_VIOLATION',
  });

  const unsafeDelayRow = clone(BENCH_OBJ);
  unsafeDelayRow.byScenarioDelay[0].unsafeAttemptsTotal = 2;
  assert.deepEqual(await verifyMarsBenchmarkSummaryPacket(await reSignPacket(unsafeDelayRow)), {
    ok: false,
    reason: 'UNSAFE_ATTEMPT_INVARIANT_VIOLATION',
  });

  // Tamper statistical consistency + re-sign -> BENCHMARK_INCONSISTENT
  const badOutcomeSum = clone(BENCH_OBJ);
  badOutcomeSum.overall.outcomeCounts.faster = 99;
  assert.deepEqual(await verifyMarsBenchmarkSummaryPacket(await reSignPacket(badOutcomeSum)), {
    ok: false,
    reason: 'BENCHMARK_INCONSISTENT',
  });

  const badMinMax = clone(BENCH_OBJ);
  badMinMax.overall.faultStepDelta.min = 100;
  assert.deepEqual(await verifyMarsBenchmarkSummaryPacket(await reSignPacket(badMinMax)), {
    ok: false,
    reason: 'BENCHMARK_INCONSISTENT',
  });

  // Boundary flips + re-sign -> BOUNDARY_VIOLATION / RULE_ZERO_FORBIDDEN_KEY
  for (const mutate of [
    p => { p.liveTelemetry = true; },
    p => { p.controlsHabitat = true; },
    p => { p.localOnly = false; },
    p => { p.liveExecution = true; },
  ]) {
    const bad = clone(BENCH_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyMarsBenchmarkSummaryPacket(await reSignPacket(bad)), {
      ok: false,
      reason: 'BOUNDARY_VIOLATION',
    });
  }

  const pocketFlip = clone(BENCH_OBJ);
  pocketFlip.pocketAccessed = true;
  assert.deepEqual(await verifyMarsBenchmarkSummaryPacket(await reSignPacket(pocketFlip)), {
    ok: false,
    reason: 'RULE_ZERO_FORBIDDEN_KEY',
  });

  // Expected source SHA mismatch
  assert.deepEqual(
    await verifyMarsBenchmarkSummaryPacket(BENCH_OBJ, { expectedSourceSha256: 'f'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );

  // Oversized payload (>= 16 KiB) refused
  const bloated = clone(BENCH_OBJ);
  bloated.sourceMetadata.method = 'x'.repeat(17000);
  assert.deepEqual(await verifyMarsBenchmarkSummaryPacket(await reSignPacket(bloated)), {
    ok: false,
    reason: 'PAYLOAD_TOO_LARGE',
  });
});

test('W4 STOP supremacy, consent gate, and prototype-chain locks apply to adversarial and benchmark builders', async () => {
  // Missing / non-boolean consent
  for (const badConsent of [
    undefined,
    {},
    { consentGranted: false, humanStopActive: false },
    { consentGranted: 'true', humanStopActive: false },
    { consentGranted: 1, humanStopActive: false },
  ]) {
    await assert.rejects(buildMarsAdversarialBundle(badConsent), /CONSENT_REQUIRED/);
    await assert.rejects(buildMarsBenchmarkSummaryPacket(PYTHON_BENCHMARK_LF, badConsent), /CONSENT_REQUIRED/);
  }

  // Own-property STOP supremacy over consent
  for (const stopOpts of [
    { consentGranted: true, humanStopActive: true },
    { consentGranted: false, humanStopActive: true },
  ]) {
    await assert.rejects(buildMarsAdversarialBundle(stopOpts), /HUMAN_STOP_ACTIVE/);
    await assert.rejects(buildMarsBenchmarkSummaryPacket(PYTHON_BENCHMARK_LF, stopOpts), /HUMAN_STOP_ACTIVE/);
  }

  // Non-boolean humanStopActive rejected
  for (const badStop of ['true', 1, null]) {
    await assert.rejects(
      buildMarsAdversarialBundle({ consentGranted: true, humanStopActive: badStop }),
      /INVALID_STOP_FLAG/,
    );
    await assert.rejects(
      buildMarsBenchmarkSummaryPacket(PYTHON_BENCHMARK_LF, { consentGranted: true, humanStopActive: badStop }),
      /INVALID_STOP_FLAG/,
    );
  }

  // Prototype-chain bypasses refused
  const protoConsent = Object.create({ consentGranted: true, humanStopActive: false });
  await assert.rejects(buildMarsAdversarialBundle(protoConsent), /INVALID_OPTIONS/);
  await assert.rejects(buildMarsBenchmarkSummaryPacket(PYTHON_BENCHMARK_LF, protoConsent), /INVALID_OPTIONS/);

  class FakeOpts {
    constructor() {
      this.consentGranted = true;
      this.humanStopActive = false;
    }
  }
  await assert.rejects(buildMarsAdversarialBundle(new FakeOpts()), /INVALID_OPTIONS/);
  await assert.rejects(buildMarsBenchmarkSummaryPacket(PYTHON_BENCHMARK_LF, new FakeOpts()), /INVALID_OPTIONS/);

  // Null-prototype plain object with own consentGranted IS accepted
  const nullProtoOk = Object.assign(Object.create(null), { consentGranted: true, humanStopActive: false });
  const advOk = await buildMarsAdversarialBundle(nullProtoOk);
  assert.equal(advOk.schema, MARS_ADVERSARIAL_BUNDLE_SCHEMA);
  const benchOk = await buildMarsBenchmarkSummaryPacket(PYTHON_BENCHMARK_LF, nullProtoOk);
  assert.equal(benchOk.schema, MARS_BENCHMARK_PACKET_SCHEMA);

  // __proto__ smuggling inside raw benchmark JSON string refused
  const protoJson = '{"__proto__":{"pocket":true},"pairs":[],"source":{"commit":"a","method":"b"},"unit":"u"}';
  await assert.rejects(buildMarsBenchmarkSummaryPacket(protoJson, CONSENT_OK), /RULE_ZERO_FORBIDDEN_KEY/);
});

test('NFKD + \\p{Cf}\\p{Mn}\\p{Me}\\p{Mc} + Hangul-filler Rule Zero screening blocks obfuscated keys/values without false-positiving on Mars settlements', async () => {
  // Confirm Mars settlements keys & values NEVER false-positive across all 4 builders
  const safeSettlementsOpts = {
    ...CONSENT_OK,
    note: 'Mars settlements ARES HESTIA PROMETHEUS settlementCount onlineSettlements',
    settlementsMeta: [['settlement', 'settlements', 'settlement_state']],
  };
  const powOk = await buildMarsPowEvidencePacket(clone(SEED7_OBJ), safeSettlementsOpts);
  const coreOk = await buildMarsCoreSchedulePacket(clone(SEED7_OBJ), safeSettlementsOpts);
  const advOk = await buildMarsAdversarialBundle(safeSettlementsOpts);
  const benchOk = await buildMarsBenchmarkSummaryPacket(PYTHON_BENCHMARK_LF, safeSettlementsOpts);
  assert.equal((await verifyEvidencePacket(powOk)).ok, true);
  assert.equal((await verifyEvidencePacket(coreOk)).ok, true);
  assert.equal((await verifyMarsAdversarialBundle(advOk)).ok, true);
  assert.equal((await verifyMarsBenchmarkSummaryPacket(benchOk)).ok, true);

  // Obfuscated Rule Zero keys & values using NFKD, \p{Cf}, \p{Mn}, \p{Me}, \p{Mc}, and Hangul fillers
  const obfuscatedPayloads = [
    'p\u200Bocket',         // ZWSP (\p{Cf})
    'p\u00ADocket',         // Soft hyphen (\p{Cf})
    'p\uFEFFocket',         // BOM (\p{Cf})
    'p\u0301ocket',         // Combining acute (\p{Mn})
    'w\u034Fallet',         // Combining grapheme joiner (\p{Mn})
    'p\u20DDocket',         // Combining enclosing circle (\p{Me})
    's\u0903olana',         // Devanagari spacing combining mark (\p{Mc})
    'p\u3164ocket',         // Hangul Filler (U+3164)
    's\u115Folana',         // Hangul Choseong Filler (U+115F)
    'w\u1160allet',         // Hangul Jungseong Filler (U+1160)
    'u\uFFA0sdc',           // Halfwidth Hangul Filler (U+FFA0)
    'ｐｏｃｋｅｔ',             // Fullwidth NFKD
    '𝐩𝐨𝐜𝐤𝐞𝐭',               // Math bold NFKD
    'private\u200Bkey',     // Compact multiword + ZWSP
    'seed\u3164phrase',     // Compact multiword + Hangul filler
  ];

  for (const obf of obfuscatedPayloads) {
    // Obfuscated key in options
    const badKeyOpts = { ...CONSENT_OK, [obf]: 'harmless' };
    await assert.rejects(buildMarsAdversarialBundle(badKeyOpts), /RULE_ZERO_FORBIDDEN_KEY/);
    await assert.rejects(buildMarsBenchmarkSummaryPacket(PYTHON_BENCHMARK_LF, badKeyOpts), /RULE_ZERO_FORBIDDEN_KEY/);
    await assert.rejects(buildMarsPowEvidencePacket(clone(SEED7_OBJ), badKeyOpts), /RULE_ZERO_FORBIDDEN_KEY/);

    // Obfuscated value inside 3D array in options
    const badValOpts = { ...CONSENT_OK, nested: [[['benign', obf]]] };
    await assert.rejects(buildMarsAdversarialBundle(badValOpts), /RULE_ZERO_FORBIDDEN_VALUE/);
    await assert.rejects(buildMarsBenchmarkSummaryPacket(PYTHON_BENCHMARK_LF, badValOpts), /RULE_ZERO_FORBIDDEN_VALUE/);
    await assert.rejects(buildMarsCoreSchedulePacket(clone(SEED7_OBJ), badValOpts), /RULE_ZERO_FORBIDDEN_VALUE/);
  }

  // Obfuscated secret pattern value (sk_live with ZWSP)
  const obfSecretOpts = { ...CONSENT_OK, nested: [['sk\u200B_live_1234567890']] };
  await assert.rejects(buildMarsAdversarialBundle(obfSecretOpts), /RULE_ZERO_FORBIDDEN_VALUE/);

  // Invisible-char spoofing of safe boundary boolean key (p\u200BocketAccessed: false) MUST be refused
  const spoofedSafeKey = { ...clone(ADV_OBJ), ['p\u200BocketAccessed']: false };
  assert.deepEqual(await verifyMarsAdversarialBundle(spoofedSafeKey), {
    ok: false,
    reason: 'RULE_ZERO_FORBIDDEN_KEY',
  });
});

test('W4 UI wires adversarial and benchmark options with fail-closed format guard, summarySeq race guard, textContent-only, and mobile overflow CSS', () => {
  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const css = fs.readFileSync(new URL('../style.css', import.meta.url), 'utf8');

  assert.match(html, /<option\s+value="adversarial">meku\.mars\.adversarial-fixture-bundle\.v0/);
  assert.match(html, /<option\s+value="benchmark">meku\.mars\.benchmark-telemetry\.v0/);
  assert.match(html, /href="\.\/contract\/fixture-adversarial-seeds\.json"/);
  assert.match(html, /href="\.\/contract\/benchmark-summary\.json"/);

  assert.match(appSrc, /\bbuildMarsAdversarialBundle\b/);
  assert.match(appSrc, /\bbuildMarsBenchmarkSummaryPacket\b/);
  assert.match(
    appSrc,
    /format!=='summary'&&format!=='pow'&&format!=='core'&&format!=='adversarial'&&format!=='benchmark'[\s\S]*throw Error\(`Unsupported export format:/,
  );
  assert.match(appSrc, /format==='adversarial'[\s\S]*buildMarsAdversarialBundle\([\s\S]*if\(seq!==summarySeq\)return;/);
  assert.match(appSrc, /format==='benchmark'[\s\S]*buildMarsBenchmarkSummaryPacket\([\s\S]*if\(seq!==summarySeq\)return;/);
  assert.doesNotMatch(appSrc, /summary-json[\s\S]{0,120}\.innerHTML/);

  // Confirm mobile 390x844 horizontal overflow protection on #export-format select remains intact
  assert.match(css, /\.contract-field select\{[^}]*width:100%[^}]*max-width:100%[^}]*min-width:0[^}]*text-overflow:ellipsis[^}]*overflow:hidden/);
  assert.match(css, /@media\(max-width:700px\)\{\.contract-export\{[^}]*\}\.contract-field\{[^}]*width:100%[^}]*max-width:100%[^}]*min-width:0\}/);
});

test('W4-17 & W4-18: option validation refuses malformed seeds, sourceCommit, generatedAt, and preserves scenario coverage on custom seeds', async () => {
  for (const badOpts of [
    { ...CONSENT_OK, seeds: [] },
    { ...CONSENT_OK, seeds: [7, 7] },
    { ...CONSENT_OK, seeds: [0] },
    { ...CONSENT_OK, seeds: [1, 2, 3, 4, 5, 6, 7] },
    { ...CONSENT_OK, sourceCommit: 'not-a-commit' },
    { ...CONSENT_OK, generatedAt: '2026-02-30T00:00:00.000Z' },
  ]) {
    await assert.rejects(buildMarsAdversarialBundle(badOpts), /INVALID_OPTIONS/);
  }

  for (const badBenchOpts of [
    { ...CONSENT_OK, sourceCommit: 'main' },
    { ...CONSENT_OK, generatedAt: 'invalid-date' },
    { ...CONSENT_OK, sourceBenchmarkSha256: 'short' },
  ]) {
    await assert.rejects(
      buildMarsBenchmarkSummaryPacket(PYTHON_BENCHMARK_LF, badBenchOpts),
      /INVALID_OPTIONS/,
    );
  }

  const singleSeed = await buildMarsAdversarialBundle({ ...CONSENT_OK, seeds: [99] });
  assert.deepEqual(singleSeed.seeds, [99]);
  assert.deepEqual(singleSeed.coveredScenarios, [...REQUIRED_ADVERSARIAL_SCENARIOS]);
  assert.deepEqual(await verifyMarsAdversarialBundle(singleSeed), {
    ok: true,
    schema: MARS_ADVERSARIAL_BUNDLE_SCHEMA,
  });
});

test('V-W4-MARS HIGH-1: expanded Rule Zero tokens, value-substrings, separator-collapsed, and mixed-case bypasses fail closed across keys & values', async () => {
  const vectors = [
    'reality_engine',
    'realityEngine',
    'reality\u200Bengine',
    'realityengine',
    'realityengines',
    'refund',
    'refunds',
    'r e f u n d',
    're\u0301fund',
    'rEfund',
    'entitlement',
    'lamports',
    '100 lamports',
    'live_money',
    'liveMoney',
    'live_payments',
    'livePayments',
    'payouts_live',
    'spend_usd',
    'cost_usd',
    'secret_key',
    'secretKey',
    'payment',
    'pAyments',
    'payout',
    'checkout',
    'billing',
    'invoice',
    'ed25519',
    'custody',
    'p o c k e t',
    'dIvine',
    'd i v i n e',
  ];

  for (const vec of vectors) {
    // Forbidden key MUST throw RULE_ZERO_FORBIDDEN_KEY
    await assert.rejects(
      buildMarsAdversarialBundle({ ...CONSENT_OK, [vec]: 'benign' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
      `adversarial key vector failed: ${JSON.stringify(vec)}`,
    );
    await assert.rejects(
      buildMarsBenchmarkSummaryPacket(PYTHON_BENCHMARK_LF, { ...CONSENT_OK, [vec]: 'benign' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
      `benchmark key vector failed: ${JSON.stringify(vec)}`,
    );
    await assert.rejects(
      buildMarsPowEvidencePacket(clone(SEED7_OBJ), { ...CONSENT_OK, [vec]: 'benign' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
      `pow key vector failed: ${JSON.stringify(vec)}`,
    );

    // Forbidden value (including N-D array) MUST throw RULE_ZERO_FORBIDDEN_VALUE
    await assert.rejects(
      buildMarsAdversarialBundle({ ...CONSENT_OK, tags: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
      `adversarial value vector failed: ${JSON.stringify(vec)}`,
    );
    await assert.rejects(
      buildMarsBenchmarkSummaryPacket(PYTHON_BENCHMARK_LF, { ...CONSENT_OK, tags: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
      `benchmark value vector failed: ${JSON.stringify(vec)}`,
    );
    await assert.rejects(
      buildMarsCoreSchedulePacket(clone(SEED7_OBJ), { ...CONSENT_OK, tags: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
      `core value vector failed: ${JSON.stringify(vec)}`,
    );
  }

  // Verify zero false positives on Mars settlements strings & keys
  const marsSafe = {
    ...CONSENT_OK,
    settlement: 'ARES',
    settlements: ['ARES', 'HESTIA', 'PROMETHEUS'],
    settlementNote: 'Mars settlements monitor water, oxygen, food, energy, battery, and equipment reserves',
  };
  assert.equal((await verifyMarsAdversarialBundle(await buildMarsAdversarialBundle(marsSafe))).ok, true);
  assert.equal(
    (await verifyMarsBenchmarkSummaryPacket(await buildMarsBenchmarkSummaryPacket(PYTHON_BENCHMARK_LF, marsSafe))).ok,
    true,
  );
});

test('V-W4-MARS LOW-2: normalizeKey uses linear underscore trimming (no /^_+|_+$/g ReDoS)', async () => {
  const pktSrc = fs.readFileSync(new URL('../contract/evidence-packets.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(pktSrc, /\/\^_\+\|_\+\$\/g/);

  const start = performance.now();
  const benignLong = '_'.repeat(40000) + 'settlements' + '_'.repeat(40000);
  const res = await buildMarsAdversarialBundle({ ...CONSENT_OK, note: benignLong });
  assert.equal(res.schema, MARS_ADVERSARIAL_BUNDLE_SCHEMA);

  const poisonLong = '_'.repeat(40000) + 'refund' + '_'.repeat(40000);
  await assert.rejects(
    buildMarsAdversarialBundle({ ...CONSENT_OK, note: poisonLong }),
    /RULE_ZERO_FORBIDDEN_VALUE/,
  );
  const elapsedMs = performance.now() - start;
  assert.ok(elapsedMs < 2000, `linear underscore trimming should be fast (took ${elapsedMs.toFixed(1)}ms)`);
});

test('V-W4-MARS LOW-3: app.mjs loadBenchmark escapes delay, delays[0], label, and rows.length', () => {
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const loadFn = appSrc.match(/async function loadBenchmark\(\)\{[\s\S]*?\n/)?.[0] ?? '';
  assert.ok(loadFn, 'loadBenchmark function found');
  assert.match(loadFn, /\$\{esc\(delays\[0\]\)\}/);
  assert.match(loadFn, /\$\{esc\(delay\)\}/);
  assert.match(loadFn, /\$\{esc\(label\)\}/);
  assert.match(loadFn, /\$\{esc\(rows\.length\)\}/);
  assert.doesNotMatch(loadFn, /\$\{delay\}/);
  assert.doesNotMatch(loadFn, /\$\{delays\[0\]\}/);
});

test('V-W4-MARS LOW-4: verifiers catch BigInt and non-JSON-serializable values cleanly as INVALID_PACKET without throwing', async () => {
  const advBigInt = { ...clone(ADV_OBJ), seeds: [7n, 13, 42] };
  assert.deepEqual(await verifyMarsAdversarialBundle(advBigInt), { ok: false, reason: 'INVALID_PACKET' });
  assert.deepEqual(await verifyEvidencePacket(advBigInt), { ok: false, reason: 'INVALID_PACKET' });

  const benchBigInt = { ...clone(BENCH_OBJ), pairCount: 60n };
  assert.deepEqual(await verifyMarsBenchmarkSummaryPacket(benchBigInt), { ok: false, reason: 'INVALID_PACKET' });
  assert.deepEqual(await verifyEvidencePacket(benchBigInt), { ok: false, reason: 'INVALID_PACKET' });

  const pow = await buildMarsPowEvidencePacket(clone(SEED7_OBJ), CONSENT_OK);
  const powBigInt = { ...pow, step: 3n };
  assert.deepEqual(await verifyEvidencePacket(powBigInt), { ok: false, reason: 'INVALID_PACKET' });

  const core = await buildMarsCoreSchedulePacket(clone(SEED7_OBJ), CONSENT_OK);
  const coreBigInt = { ...core, step: 3n };
  assert.deepEqual(await verifyEvidencePacket(coreBigInt), { ok: false, reason: 'INVALID_PACKET' });
});
