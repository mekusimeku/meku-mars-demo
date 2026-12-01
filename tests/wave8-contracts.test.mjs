import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createState, scenario, advance } from '../engine.mjs';
import { canonical, sha256Hex } from '../summary.mjs';
import {
  MAX_PACKET_BYTES,
  STRICT_WAVE8_FORBIDDEN_SCAN_RE,
  STRICT_WAVE8_PARKED_SCAN_RE,
  STRICT_SECRET_SCAN_RE,
  assertStrictWave8Hygiene,
  getWave8NegativeSecurityVectors,
  sortKeysDeep,
  roundMetric,
} from '../contract/evidence-packets.mjs';
import {
  MARS_MYCELIUM_SPORE_SCHEMA,
  MARS_NEURA_CALIBRATION_SCHEMA,
  HABITAT_NODE_ORDER,
  REQUIRED_ENV_DOMAINS,
  REQUIRED_SI_UNITS,
  REQUIRED_CLIMATE_ZONES,
  MAX_SPORE_CAPSULES,
  runSeed7CanonicalState,
  buildMarsMyceliumSporePacket,
  verifyMarsMyceliumSporePacket,
  buildMarsNeuraCalibrationBundle,
  verifyMarsNeuraCalibrationBundle,
} from '../contract/wave8-contracts.mjs';
import { makeMyceliumSporePacket } from '../contract/make-mycelium-spore-packet.mjs';
import { makeNeuraCalibrationBundle } from '../contract/make-neura-calibration-bundle.mjs';
import { IMMUTABLE_PRIOR_CONTRACTS, verifyAllContracts } from '../contract/verify-contracts.mjs';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));

const SEED7_BUF = fs.readFileSync(new URL('../contract/fixture-seed-7.json', import.meta.url));
const SEED7_OBJ = JSON.parse(SEED7_BUF.toString('utf8'));
const SEED7_SHA256 = crypto.createHash('sha256').update(SEED7_BUF).digest('hex');

const PYTHON_BENCHMARK_RAW = fs.readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
const PYTHON_BENCHMARK_LF = PYTHON_BENCHMARK_RAW.replace(/\r\n/g, '\n');
const PYTHON_BENCHMARK_SHA256 = crypto.createHash('sha256').update(PYTHON_BENCHMARK_LF, 'utf8').digest('hex');

const MYCELIUM_BUF = fs.readFileSync(new URL('../contract/mycelium-spore-packet.json', import.meta.url));
const MYCELIUM_RAW = MYCELIUM_BUF.toString('utf8');
const MYCELIUM_OBJ = JSON.parse(MYCELIUM_RAW);

const NEURA_BUF = fs.readFileSync(new URL('../contract/neura-calibration-bundle.json', import.meta.url));
const NEURA_RAW = NEURA_BUF.toString('utf8');
const NEURA_OBJ = JSON.parse(NEURA_RAW);

const CONSENT_OK = { consentGranted: true, humanStopActive: false };

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

async function reSignContract(doc) {
  const { contractDigest: _old, ...body } = doc;
  return sortKeysDeep({ ...body, contractDigest: await sha256Hex(canonical(body)) });
}

test('W8 backward compatibility: all 6 prior contracts remain 100% byte-identical, pure LF, and SHA-256 unchanged', () => {
  const expectedFiles = [
    'fixture-seed-7.json',
    'fixture-adversarial-seeds.json',
    'benchmark-summary.json',
    'core-schedule-packet.json',
    'pow-evidence-packet.json',
    'decision-trace-matrix.json',
  ];
  assert.deepEqual(Object.keys(IMMUTABLE_PRIOR_CONTRACTS).slice(0, 6), expectedFiles);

  for (const [filename, pin] of Object.entries(IMMUTABLE_PRIOR_CONTRACTS)) {
    const buf = fs.readFileSync(new URL(`../contract/${filename}`, import.meta.url));
    const sha = crypto.createHash('sha256').update(buf).digest('hex');
    assert.equal(buf.byteLength, pin.bytes, `${filename} byte count preserved`);
    assert.equal(sha, pin.sha256, `${filename} SHA-256 preserved`);
    assert.equal(buf.includes(0x0d), false, `${filename} remains pure LF`);
  }

  // Schema reference file also preserved byte-identically
  const schemaBuf = fs.readFileSync(new URL('../contract/meku.mars.sim-summary.v0.json', import.meta.url));
  assert.equal(schemaBuf.byteLength, 1622);
  assert.equal(
    crypto.createHash('sha256').update(schemaBuf).digest('hex'),
    '64dbc03974d370c5756368c2f33f745999efb458c0fe96f1c36e09e4a8276a3e',
  );
});

test('W8-01: mycelium-spore-packet.json is canonical sorted-key, LF-only, < 16 KiB, reproducible, and verifies cleanly', async () => {
  assert.ok(MYCELIUM_BUF.byteLength > 0 && MYCELIUM_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(MYCELIUM_BUF.includes(0x0d), false, 'mycelium-spore-packet.json must use pure LF');
  assert.equal(
    MYCELIUM_RAW,
    JSON.stringify(sortKeysDeep(MYCELIUM_OBJ), null, 2) + '\n',
    'mycelium-spore-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeMyceliumSporePacket();
  assert.deepEqual(made, MYCELIUM_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', MYCELIUM_RAW);

  const cliOut = execFileSync(process.execPath, ['contract/make-mycelium-spore-packet.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  assert.equal(cliOut, MYCELIUM_RAW);

  assert.equal(MYCELIUM_OBJ.schemaVersion, MARS_MYCELIUM_SPORE_SCHEMA);
  assert.equal(MYCELIUM_OBJ.targetSystem, 'meku-mycelium');
  assert.equal(MYCELIUM_OBJ.seed, 7);
  assert.equal(MYCELIUM_OBJ.solIndex, 3);
  assert.equal(MYCELIUM_OBJ.tickIndex, 3);
  assert.equal(MYCELIUM_OBJ.habitatNodeId, 'ARES');
  assert.equal(MYCELIUM_OBJ.nonCommercial, true);
  assert.equal(MYCELIUM_OBJ.readonlyContract, true);
  assert.equal(MYCELIUM_OBJ.defaultOff, true);
  assert.equal(MYCELIUM_OBJ.stopRequired, true);
  assert.equal(MYCELIUM_OBJ.humanOverrideRequired, true);
  assert.equal(MYCELIUM_OBJ.offlineDeterministic, true);
  assert.equal(MYCELIUM_OBJ.piiFree, true);
  assert.equal(MYCELIUM_OBJ.simulated, true);
  assert.equal(MYCELIUM_OBJ.controlsHabitat, false);
  assert.equal(MYCELIUM_OBJ.grantsAuthority, false);
  assert.equal(MYCELIUM_OBJ.provenance.sourceContract, 'contract/fixture-seed-7.json');
  assert.equal(MYCELIUM_OBJ.provenance.sourceDigest, SEED7_SHA256);
  assert.equal(MYCELIUM_OBJ.provenance.sourceEvidenceDigest, SEED7_OBJ.evidenceDigest);

  assert.deepEqual(
    MYCELIUM_OBJ.habitatNodes.map(n => n.habitatNodeId),
    [...HABITAT_NODE_ORDER],
  );
  assert.deepEqual(Object.keys(MYCELIUM_OBJ.environmentalSummary).sort(), [...REQUIRED_ENV_DOMAINS]);
  assert.equal(MYCELIUM_OBJ.environmentalSummary.water.value, 20);
  assert.equal(MYCELIUM_OBJ.environmentalSummary.water.unit, 'L');
  assert.equal(MYCELIUM_OBJ.environmentalSummary.water.marginBand, 'reserve-floor');
  assert.equal(MYCELIUM_OBJ.environmentalSummary.power.value, 7);
  assert.equal(MYCELIUM_OBJ.environmentalSummary.power.unit, 'kWh');
  assert.equal(MYCELIUM_OBJ.environmentalSummary.power.marginBand, 'below-reserve');
  assert.equal(MYCELIUM_OBJ.environmentalSummary.oxygen.value, 80);
  assert.equal(MYCELIUM_OBJ.environmentalSummary.oxygen.unit, 'kg');
  assert.equal(MYCELIUM_OBJ.environmentalSummary.atmosphere.unit, 'kPa');
  assert.equal(MYCELIUM_OBJ.environmentalSummary.thermal.unit, 'K');
  assert.equal(MYCELIUM_OBJ.environmentalSummary.radiation.unit, 'mSv/day');

  assert.ok(MYCELIUM_OBJ.sporeCapsules.length >= 4 && MYCELIUM_OBJ.sporeCapsules.length <= MAX_SPORE_CAPSULES);
  for (const cap of MYCELIUM_OBJ.sporeCapsules) {
    const { consentPosture, payloadDigest, ...preimage } = cap;
    assert.equal(payloadDigest, await sha256Hex(canonical(preimage)));
    assert.equal(consentPosture.defaultOff, true);
    assert.equal(consentPosture.stopRequired, true);
    assert.equal(consentPosture.humanOverrideRequired, true);
    assert.equal(consentPosture.nonCommercial, true);
    assert.equal(consentPosture.readonlyContract, true);
    assert.equal(consentPosture.offlineDeterministic, true);
  }

  const { contractDigest, ...body } = MYCELIUM_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsMyceliumSporePacket(MYCELIUM_OBJ, {
      expectedSourceDigest: SEED7_SHA256,
      expectedSourceEvidenceDigest: SEED7_OBJ.evidenceDigest,
    }),
    { ok: true, schemaVersion: MARS_MYCELIUM_SPORE_SCHEMA },
  );

  // Also works cleanly on fresh nominal state and link-outage state
  const nominal = await buildMarsMyceliumSporePacket(createState(1), {
    ...CONSENT_OK,
    simulationId: 'browser-seed-1-step-0',
    generatedAt: '2026-11-30T12:00:00.000Z',
  });
  assert.equal(nominal.sporeCapsules.length, 3);
  assert.equal(nominal.environmentalSummary.water.marginBand, 'nominal');
  assert.deepEqual(await verifyMarsMyceliumSporePacket(nominal), {
    ok: true,
    schemaVersion: MARS_MYCELIUM_SPORE_SCHEMA,
  });

  const blackoutState = createState(13);
  scenario(blackoutState, 'blackout');
  advance(blackoutState, 1);
  const outagePacket = await buildMarsMyceliumSporePacket(blackoutState, {
    ...CONSENT_OK,
    simulationId: 'blackout-seed-13-step-1',
    generatedAt: '2026-11-30T12:00:00.000Z',
  });
  assert.ok(outagePacket.sporeCapsules.some(c => c.kind === 'link-outage-notice'));
  assert.deepEqual(await verifyMarsMyceliumSporePacket(outagePacket), {
    ok: true,
    schemaVersion: MARS_MYCELIUM_SPORE_SCHEMA,
  });
});

test('W8-01 anti-tamper: verifyMarsMyceliumSporePacket rejects digest, boundary, band, capsule, SI, BigInt, and oversize tampering', async () => {
  // Unsigned tamper -> DIGEST_MISMATCH
  const unsigned = clone(MYCELIUM_OBJ);
  unsigned.solIndex = 4;
  unsigned.tickIndex = 4;
  unsigned.provenance.solIndex = 4;
  unsigned.provenance.tickIndex = 4;
  assert.deepEqual(await verifyMarsMyceliumSporePacket(unsigned), { ok: false, reason: 'DIGEST_MISMATCH' });

  // Boundary flips + re-sign -> BOUNDARY_VIOLATION
  for (const mutate of [
    p => { p.nonCommercial = false; },
    p => { p.readonlyContract = false; },
    p => { p.defaultOff = false; },
    p => { p.stopRequired = false; },
    p => { p.humanOverrideRequired = false; },
    p => { p.offlineDeterministic = false; },
    p => { p.piiFree = false; },
    p => { p.controlsHabitat = true; },
    p => { p.grantsAuthority = true; },
    p => { p.liveTelemetry = true; },
    p => { p.liveExecution = true; },
  ]) {
    const bad = clone(MYCELIUM_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyMarsMyceliumSporePacket(await reSignContract(bad)), {
      ok: false,
      reason: 'BOUNDARY_VIOLATION',
    });
  }

  // Margin band lie (water at reserve floor claimed nominal) -> TELEMETRY_BAND_INCONSISTENT
  const bandLie = clone(MYCELIUM_OBJ);
  bandLie.environmentalSummary.water.marginBand = 'nominal';
  bandLie.environmentalSummary.water.alertActive = false;
  assert.deepEqual(await verifyMarsMyceliumSporePacket(await reSignContract(bandLie)), {
    ok: false,
    reason: 'TELEMETRY_BAND_INCONSISTENT',
  });

  // Cross-node vs summary stock mismatch -> TELEMETRY_BAND_INCONSISTENT
  const stockMismatch = clone(MYCELIUM_OBJ);
  stockMismatch.habitatNodes[0].waterL = 80;
  stockMismatch.habitatNodes[0].atOrBelowReserve = [];
  assert.deepEqual(await verifyMarsMyceliumSporePacket(await reSignContract(stockMismatch)), {
    ok: false,
    reason: 'TELEMETRY_BAND_INCONSISTENT',
  });

  // Negative SI reading -> TELEMETRY_BOUNDARY_VIOLATION
  const negTemp = clone(MYCELIUM_OBJ);
  negTemp.environmentalSummary.thermal.value = -5;
  assert.deepEqual(await verifyMarsMyceliumSporePacket(await reSignContract(negTemp)), {
    ok: false,
    reason: 'TELEMETRY_BOUNDARY_VIOLATION',
  });

  // Tamper capsule without re-signing payloadDigest -> CAPSULE_DIGEST_MISMATCH
  const capTamper = clone(MYCELIUM_OBJ);
  capTamper.sporeCapsules[0].ttlSteps = 5;
  assert.deepEqual(await verifyMarsMyceliumSporePacket(await reSignContract(capTamper)), {
    ok: false,
    reason: 'CAPSULE_DIGEST_MISMATCH',
  });

  // Capsule hopCount > maxHops -> SPORE_CAPSULE_VIOLATION
  const badHop = clone(MYCELIUM_OBJ);
  badHop.sporeCapsules[0].hopCount = 3;
  assert.deepEqual(await verifyMarsMyceliumSporePacket(await reSignContract(badHop)), {
    ok: false,
    reason: 'SPORE_CAPSULE_VIOLATION',
  });

  // Capsule consentPosture flip -> CONSENT_POSTURE_VIOLATION
  const badConsentPosture = clone(MYCELIUM_OBJ);
  badConsentPosture.sporeCapsules[0].consentPosture.defaultOff = false;
  assert.deepEqual(await verifyMarsMyceliumSporePacket(await reSignContract(badConsentPosture)), {
    ok: false,
    reason: 'CONSENT_POSTURE_VIOLATION',
  });

  // Unsorted routing tags -> SPORE_CAPSULE_VIOLATION
  const badTags = clone(MYCELIUM_OBJ);
  badTags.sporeCapsules[0].routingTags = ['readonly', 'mars'];
  assert.deepEqual(await verifyMarsMyceliumSporePacket(await reSignContract(badTags)), {
    ok: false,
    reason: 'SPORE_CAPSULE_VIOLATION',
  });

  // Extra top-level field -> MYCELIUM_BOUNDARY_VIOLATION
  const extraField = { ...clone(MYCELIUM_OBJ), extra: 'disallowed' };
  assert.deepEqual(await verifyMarsMyceliumSporePacket(await reSignContract(extraField)), {
    ok: false,
    reason: 'MYCELIUM_BOUNDARY_VIOLATION',
  });

  // Expected provenance digest mismatch -> SOURCE_DIGEST_MISMATCH
  assert.deepEqual(
    await verifyMarsMyceliumSporePacket(MYCELIUM_OBJ, { expectedSourceDigest: '0'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  assert.deepEqual(
    await verifyMarsMyceliumSporePacket(MYCELIUM_OBJ, { expectedSourceEvidenceDigest: 'f'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );

  // Build-time sourceDigest & sourceEvidenceDigest mismatches fail closed
  await assert.rejects(
    buildMarsMyceliumSporePacket(runSeed7CanonicalState(), { ...CONSENT_OK, sourceDigest: '0'.repeat(64) }),
    /SOURCE_DIGEST_MISMATCH/,
  );
  await assert.rejects(
    buildMarsMyceliumSporePacket(runSeed7CanonicalState(), { ...CONSENT_OK, sourceEvidenceDigest: 'f'.repeat(64) }),
    /SOURCE_DIGEST_MISMATCH/,
  );

  // Pretty-printed oversize payload (>= 16384 bytes) refused
  const bloated = clone(MYCELIUM_OBJ);
  bloated.provenance.simulationId = 'a'.repeat(11000);
  assert.ok(Buffer.byteLength(JSON.stringify(bloated, null, 2) + '\n', 'utf8') >= MAX_PACKET_BYTES);
  assert.deepEqual(await verifyMarsMyceliumSporePacket(await reSignContract(bloated)), {
    ok: false,
    reason: 'PAYLOAD_TOO_LARGE',
  });

  // BigInt and non-plain prototype caught cleanly
  assert.deepEqual(await verifyMarsMyceliumSporePacket({ ...clone(MYCELIUM_OBJ), seed: 7n }), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
  assert.deepEqual(await verifyMarsMyceliumSporePacket(Object.create(MYCELIUM_OBJ)), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
});

test('W8-02: neura-calibration-bundle.json is canonical sorted-key, LF-only, < 16 KiB, reproducible, and verifies SI/climate/ranking invariants', async () => {
  assert.ok(NEURA_BUF.byteLength > 0 && NEURA_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(NEURA_BUF.includes(0x0d), false, 'neura-calibration-bundle.json must use pure LF');
  assert.equal(
    NEURA_RAW,
    JSON.stringify(sortKeysDeep(NEURA_OBJ), null, 2) + '\n',
    'neura-calibration-bundle.json must be canonical sorted-key JSON',
  );

  const made = await makeNeuraCalibrationBundle();
  assert.deepEqual(made, NEURA_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', NEURA_RAW);

  const cliOut = execFileSync(process.execPath, ['contract/make-neura-calibration-bundle.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  assert.equal(cliOut, NEURA_RAW);

  // CRLF benchmark text and parsed plain object produce identical bundle
  const fromCrlf = await buildMarsNeuraCalibrationBundle(PYTHON_BENCHMARK_LF.replace(/\n/g, '\r\n'), {
    ...CONSENT_OK,
    sourceDigest: SEED7_SHA256,
  });
  assert.deepEqual(fromCrlf, NEURA_OBJ);

  const fromParsed = await buildMarsNeuraCalibrationBundle(JSON.parse(PYTHON_BENCHMARK_LF), {
    ...CONSENT_OK,
    sourceDigest: SEED7_SHA256,
    sourceBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
  });
  assert.deepEqual(fromParsed, NEURA_OBJ);

  assert.equal(NEURA_OBJ.schemaVersion, MARS_NEURA_CALIBRATION_SCHEMA);
  assert.equal(NEURA_OBJ.targetSystem, 'meku-neura');
  assert.equal(NEURA_OBJ.nonCommercial, true);
  assert.equal(NEURA_OBJ.readonlyContract, true);
  assert.equal(NEURA_OBJ.humanReviewRequired, true);
  assert.equal(NEURA_OBJ.offlineDeterministic, true);
  assert.equal(NEURA_OBJ.simulated, true);
  assert.equal(NEURA_OBJ.controlsHabitat, false);
  assert.equal(NEURA_OBJ.grantsAuthority, false);
  assert.equal(NEURA_OBJ.provenance.sourceDigest, SEED7_SHA256);
  assert.equal(NEURA_OBJ.provenance.sourceBenchmarkSha256, PYTHON_BENCHMARK_SHA256);
  assert.equal(NEURA_OBJ.benchmarkCalibrationAnchor.pairCount, 60);
  assert.equal(NEURA_OBJ.benchmarkCalibrationAnchor.zeroUnsafeAttempts, true);
  assert.equal(NEURA_OBJ.benchmarkCalibrationAnchor.poisonedFaultDeltaMeanSteps, 5.5);
  assert.equal(NEURA_OBJ.benchmarkCalibrationAnchor.transferableCoopWaterLossMeanL, 2);
  assert.equal(NEURA_OBJ.benchmarkCalibrationAnchor.isolatedWaterLossMeanL, 6);

  assert.deepEqual(NEURA_OBJ.siUnitsCovered, [...REQUIRED_SI_UNITS]);
  const unitsPresent = [...new Set(NEURA_OBJ.sensorChannels.map(c => c.unit))].sort();
  assert.deepEqual(unitsPresent, [...REQUIRED_SI_UNITS]);
  for (const ch of NEURA_OBJ.sensorChannels) {
    assert.ok(Number.isFinite(ch.measuredValue));
    assert.ok(ch.hardMin <= ch.nominalMin && ch.nominalMin <= ch.nominalMax && ch.nominalMax <= ch.hardMax);
    assert.ok(ch.measuredValue >= ch.hardMin && ch.measuredValue <= ch.hardMax);
    assert.ok(ch.uncertaintyBound >= 0);
  }

  assert.deepEqual(
    NEURA_OBJ.climateFootprints.map(z => z.zoneId),
    [...REQUIRED_CLIMATE_ZONES],
  );
  assert.equal(NEURA_OBJ.climateAuditSummary.fieldCertified, false);
  assert.equal(NEURA_OBJ.climateAuditSummary.zonesWithMissingBands, 4);
  assert.equal(
    NEURA_OBJ.climateAuditSummary.totalMissingBands,
    NEURA_OBJ.climateFootprints.reduce((s, z) => s + z.missingBands.length, 0),
  );

  assert.equal(NEURA_OBJ.rankedAssumptions.length, 6);
  for (let i = 0; i < NEURA_OBJ.rankedAssumptions.length; i += 1) {
    const a = NEURA_OBJ.rankedAssumptions[i];
    assert.equal(a.rank, i + 1);
    assert.equal(a.rankScore, roundMetric(a.confidence * a.evidenceWeight));
    assert.ok(a.falsifier.length >= 16);
    if (i > 0) assert.ok(a.rankScore <= NEURA_OBJ.rankedAssumptions[i - 1].rankScore);
  }

  const { contractDigest, ...body } = NEURA_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsNeuraCalibrationBundle(NEURA_OBJ, {
      expectedSourceDigest: SEED7_SHA256,
      expectedBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
    }),
    { ok: true, schemaVersion: MARS_NEURA_CALIBRATION_SCHEMA },
  );
});

test('W8-02 anti-tamper: verifyMarsNeuraCalibrationBundle rejects SI bounds, non-finite numbers, climate audit drift, ranking order, unsafe benchmark, and oversize payloads', async () => {
  // Unsigned tamper -> DIGEST_MISMATCH
  const unsigned = clone(NEURA_OBJ);
  unsigned.seed = 9;
  unsigned.provenance.seed = 9;
  assert.deepEqual(await verifyMarsNeuraCalibrationBundle(unsigned), { ok: false, reason: 'DIGEST_MISMATCH' });

  // Boundary flips + re-sign -> BOUNDARY_VIOLATION
  for (const mutate of [
    b => { b.nonCommercial = false; },
    b => { b.readonlyContract = false; },
    b => { b.humanReviewRequired = false; },
    b => { b.offlineDeterministic = false; },
    b => { b.controlsHabitat = true; },
    b => { b.grantsAuthority = true; },
    b => { b.liveTelemetry = true; },
    b => { b.liveExecution = true; },
  ]) {
    const bad = clone(NEURA_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyMarsNeuraCalibrationBundle(await reSignContract(bad)), {
      ok: false,
      reason: 'BOUNDARY_VIOLATION',
    });
  }

  // SI bounds violations: negative Kelvin, percentage > 100, out-of-range measuredValue, inverted nominal bounds, negative uncertainty
  for (const mutate of [
    b => {
      const k = b.sensorChannels.find(c => c.unit === 'K');
      k.hardMin = -10;
    },
    b => {
      const pct = b.sensorChannels.find(c => c.unit === '%');
      pct.hardMax = 120;
    },
    b => {
      b.sensorChannels[0].measuredValue = b.sensorChannels[0].hardMax + 5;
    },
    b => {
      b.sensorChannels[0].nominalMin = b.sensorChannels[0].nominalMax + 1;
    },
    b => {
      b.sensorChannels[0].uncertaintyBound = -0.1;
    },
    b => {
      b.sensorChannels[0].hardMax = 25000;
    },
  ]) {
    const bad = clone(NEURA_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyMarsNeuraCalibrationBundle(await reSignContract(bad)), {
      ok: false,
      reason: 'SI_BOUNDS_VIOLATION',
    });
  }

  // Non-finite numeric values (NaN / Infinity / -Infinity) fail closed without throwing
  for (const nonFinite of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    const badNum = clone(NEURA_OBJ);
    badNum.sensorChannels[0].measuredValue = nonFinite;
    assert.deepEqual(await verifyMarsNeuraCalibrationBundle(badNum), {
      ok: false,
      reason: 'SENSOR_CHANNEL_VIOLATION',
    });
  }

  // Unknown non-SI unit rejected
  const badUnit = clone(NEURA_OBJ);
  badUnit.sensorChannels[0].unit = 'psi';
  assert.deepEqual(await verifyMarsNeuraCalibrationBundle(await reSignContract(badUnit)), {
    ok: false,
    reason: 'SENSOR_CHANNEL_VIOLATION',
  });

  // Dropping one required SI unit rejected
  const dropUnit = clone(NEURA_OBJ);
  dropUnit.sensorChannels = dropUnit.sensorChannels.filter(c => c.unit !== 'W/m2');
  assert.deepEqual(await verifyMarsNeuraCalibrationBundle(await reSignContract(dropUnit)), {
    ok: false,
    reason: 'SI_UNIT_COVERAGE_INCOMPLETE',
  });

  // Climate footprint & audit inconsistencies rejected
  const badTempOrder = clone(NEURA_OBJ);
  badTempOrder.climateFootprints[0].surfaceTempMinK = 310;
  assert.deepEqual(await verifyMarsNeuraCalibrationBundle(await reSignContract(badTempOrder)), {
    ok: false,
    reason: 'CLIMATE_FOOTPRINT_VIOLATION',
  });

  const badMissingFlag = clone(NEURA_OBJ);
  badMissingFlag.climateFootprints[0].hasMissingBands = false;
  assert.deepEqual(await verifyMarsNeuraCalibrationBundle(await reSignContract(badMissingFlag)), {
    ok: false,
    reason: 'CLIMATE_AUDIT_INCONSISTENT',
  });

  const certifiedFlip = clone(NEURA_OBJ);
  certifiedFlip.climateAuditSummary.fieldCertified = true;
  assert.deepEqual(await verifyMarsNeuraCalibrationBundle(await reSignContract(certifiedFlip)), {
    ok: false,
    reason: 'CLIMATE_AUDIT_INCONSISTENT',
  });

  // Comma-spoofed climate zonesCovered rejected
  const commaSpoof = clone(NEURA_OBJ);
  commaSpoof.climateAuditSummary.zonesCovered = ['equatorial,lava-tube', 'polar', 'pressurized-hab'];
  assert.deepEqual(await verifyMarsNeuraCalibrationBundle(await reSignContract(commaSpoof)), {
    ok: false,
    reason: 'CLIMATE_AUDIT_INCONSISTENT',
  });

  // Ranking order, score mismatch, out-of-range confidence, short falsifier rejected
  const swappedRank = clone(NEURA_OBJ);
  const [firstAsm, secondAsm] = swappedRank.rankedAssumptions;
  swappedRank.rankedAssumptions[0] = { ...secondAsm, rank: 1 };
  swappedRank.rankedAssumptions[1] = { ...firstAsm, rank: 2 };
  assert.deepEqual(await verifyMarsNeuraCalibrationBundle(await reSignContract(swappedRank)), {
    ok: false,
    reason: 'RANKING_ORDER_VIOLATION',
  });

  const badScore = clone(NEURA_OBJ);
  badScore.rankedAssumptions[0].rankScore = 0.5;
  assert.deepEqual(await verifyMarsNeuraCalibrationBundle(await reSignContract(badScore)), {
    ok: false,
    reason: 'RANKING_VIOLATION',
  });

  const shortFalsifier = clone(NEURA_OBJ);
  shortFalsifier.rankedAssumptions[0].falsifier = 'too short';
  assert.deepEqual(await verifyMarsNeuraCalibrationBundle(await reSignContract(shortFalsifier)), {
    ok: false,
    reason: 'RANKING_VIOLATION',
  });

  // Benchmark unsafe_attempts != 0 rejected at build time and verify time
  const unsafeBench = JSON.parse(PYTHON_BENCHMARK_LF);
  unsafeBench.pairs[0].cooperative.unsafe_attempts = 1;
  await assert.rejects(
    buildMarsNeuraCalibrationBundle(JSON.stringify(unsafeBench), CONSENT_OK),
    /UNSAFE_ATTEMPT_INVARIANT_VIOLATION/,
  );
  await assert.rejects(
    buildMarsNeuraCalibrationBundle(JSON.parse(PYTHON_BENCHMARK_LF), CONSENT_OK),
    /INVALID_BENCHMARK_DIGEST/,
  );

  const unsafeAnchor = clone(NEURA_OBJ);
  unsafeAnchor.benchmarkCalibrationAnchor.zeroUnsafeAttempts = false;
  assert.deepEqual(await verifyMarsNeuraCalibrationBundle(await reSignContract(unsafeAnchor)), {
    ok: false,
    reason: 'BENCHMARK_ANCHOR_VIOLATION',
  });

  // Expected provenance digests mismatch
  assert.deepEqual(
    await verifyMarsNeuraCalibrationBundle(NEURA_OBJ, { expectedSourceDigest: 'a'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  assert.deepEqual(
    await verifyMarsNeuraCalibrationBundle(NEURA_OBJ, { expectedBenchmarkSha256: 'b'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );

  // Oversize pretty-printed payload (>= 16384 bytes) refused even when compact JSON < 16384
  const prettyBloat = clone(NEURA_OBJ);
  prettyBloat.rankedAssumptions[0].claim = 'x'.repeat(7000);
  const compactBytes = Buffer.byteLength(JSON.stringify(prettyBloat), 'utf8');
  const prettyBytes = Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8');
  assert.ok(compactBytes < MAX_PACKET_BYTES && prettyBytes >= MAX_PACKET_BYTES);
  assert.deepEqual(await verifyMarsNeuraCalibrationBundle(await reSignContract(prettyBloat)), {
    ok: false,
    reason: 'PAYLOAD_TOO_LARGE',
  });

  // BigInt and non-plain prototype caught cleanly
  assert.deepEqual(await verifyMarsNeuraCalibrationBundle({ ...clone(NEURA_OBJ), seed: 7n }), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
  assert.deepEqual(await verifyMarsNeuraCalibrationBundle(Object.create(NEURA_OBJ)), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
});

test('W8 strict zero-token hygiene: BOTH new contracts and ALL new Wave 8 files contain 0 forbidden, parked, or secret matches, and negative vectors fail closed', async () => {
  const vectors = getWave8NegativeSecurityVectors();
  assert.equal(vectors.coreTokens.length, 14, 'strict scanner covers all 14 forbidden tokens');
  for (const tok of vectors.coreTokens) {
    assert.match(tok, STRICT_WAVE8_FORBIDDEN_SCAN_RE, 'scanner regex is non-vacuous for every core token');
  }

  // Zero matches across BOTH static JSON contracts AND all new Wave 8 code/test files
  const wave8Files = [
    ['contract/mycelium-spore-packet.json', MYCELIUM_RAW],
    ['contract/neura-calibration-bundle.json', NEURA_RAW],
    ['contract/wave8-contracts.mjs', fs.readFileSync(new URL('../contract/wave8-contracts.mjs', import.meta.url), 'utf8')],
    [
      'contract/make-mycelium-spore-packet.mjs',
      fs.readFileSync(new URL('../contract/make-mycelium-spore-packet.mjs', import.meta.url), 'utf8'),
    ],
    [
      'contract/make-neura-calibration-bundle.mjs',
      fs.readFileSync(new URL('../contract/make-neura-calibration-bundle.mjs', import.meta.url), 'utf8'),
    ],
    ['tests/wave8-contracts.test.mjs', fs.readFileSync(new URL('./wave8-contracts.test.mjs', import.meta.url), 'utf8')],
  ];
  for (const [label, raw] of wave8Files) {
    assert.doesNotMatch(raw, STRICT_WAVE8_FORBIDDEN_SCAN_RE, `${label} must have 0 forbidden token matches`);
    assert.doesNotMatch(raw, STRICT_WAVE8_PARKED_SCAN_RE, `${label} must have 0 parked-trio matches`);
    assert.doesNotMatch(raw, STRICT_SECRET_SCAN_RE, `${label} must have 0 secret pattern matches`);
  }

  // Both parsed contracts pass strict zero-exemption assertStrictWave8Hygiene
  assert.doesNotThrow(() => assertStrictWave8Hygiene(MYCELIUM_OBJ));
  assert.doesNotThrow(() => assertStrictWave8Hygiene(NEURA_OBJ));

  // All 14 core tokens, obfuscated NFKD/ZWSP/Hangul vectors, parked vectors, legacy boundary keys, and secrets fail closed
  const allVectors = [
    ...vectors.coreTokens,
    ...vectors.obfuscatedVectors,
    ...vectors.parkedVectors,
    ...vectors.legacyBoundaryKeys,
    ...vectors.secretVectors,
  ];
  for (const vec of allVectors) {
    await assert.rejects(
      buildMarsMyceliumSporePacket(runSeed7CanonicalState(), { ...CONSENT_OK, [vec]: 'x' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsNeuraCalibrationBundle(PYTHON_BENCHMARK_LF, { ...CONSENT_OK, [vec]: 'x' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsMyceliumSporePacket(runSeed7CanonicalState(), { ...CONSENT_OK, nested: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );
    await assert.rejects(
      buildMarsNeuraCalibrationBundle(PYTHON_BENCHMARK_LF, { ...CONSENT_OK, nested: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );

    // Re-signed poisoned key injected into both verifiers fails closed with zero exemptions
    const mycPoisonKey = { ...clone(MYCELIUM_OBJ), [vec]: false };
    assert.deepEqual(await verifyMarsMyceliumSporePacket(await reSignContract(mycPoisonKey)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
    const neuraPoisonKey = { ...clone(NEURA_OBJ), [vec]: false };
    assert.deepEqual(await verifyMarsNeuraCalibrationBundle(await reSignContract(neuraPoisonKey)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });

    // Re-signed poisoned value injected into verifier fails closed
    const neuraPoisonVal = clone(NEURA_OBJ);
    neuraPoisonVal.rankedAssumptions[0].claim = `Diagnostic note containing ${vec} marker in text.`;
    assert.deepEqual(await verifyMarsNeuraCalibrationBundle(await reSignContract(neuraPoisonVal)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_VALUE',
    });
  }
});

test('W8 STOP supremacy, consent gate, camelCase/snake_case escalation guards, and prototype locks hold on both builders', async () => {
  for (const badConsent of [undefined, {}, { consentGranted: false, humanStopActive: false }, { consentGranted: 'true' }]) {
    await assert.rejects(buildMarsMyceliumSporePacket(runSeed7CanonicalState(), badConsent), /CONSENT_REQUIRED/);
    await assert.rejects(buildMarsNeuraCalibrationBundle(PYTHON_BENCHMARK_LF, badConsent), /CONSENT_REQUIRED/);
  }

  for (const stopOpts of [
    { consentGranted: true, humanStopActive: true },
    { consentGranted: false, humanStopActive: true },
    { consentGranted: true, human_stop_active: true },
    { consentGranted: false, human_stop_active: true },
  ]) {
    await assert.rejects(buildMarsMyceliumSporePacket(runSeed7CanonicalState(), stopOpts), /HUMAN_STOP_ACTIVE/);
    await assert.rejects(buildMarsNeuraCalibrationBundle(PYTHON_BENCHMARK_LF, stopOpts), /HUMAN_STOP_ACTIVE/);
  }

  await assert.rejects(
    buildMarsMyceliumSporePacket(runSeed7CanonicalState(), { consentGranted: true, human_stop_active: 'yes' }),
    /INVALID_STOP_FLAG/,
  );
  await assert.rejects(
    buildMarsNeuraCalibrationBundle(PYTHON_BENCHMARK_LF, { consentGranted: true, humanStopActive: 1 }),
    /INVALID_STOP_FLAG/,
  );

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
    { ...CONSENT_OK, humanReviewRequired: false },
    { ...CONSENT_OK, human_review_required: false },
    { ...CONSENT_OK, nonCommercial: false },
    { ...CONSENT_OK, non_commercial: false },
    { ...CONSENT_OK, controlsHabitat: true },
    { ...CONSENT_OK, grants_authority: true },
  ]) {
    await assert.rejects(
      buildMarsMyceliumSporePacket(runSeed7CanonicalState(), badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
    await assert.rejects(
      buildMarsNeuraCalibrationBundle(PYTHON_BENCHMARK_LF, badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
  }

  // Prototype-chain bypass refused; null-prototype plain options accepted
  const protoOpts = Object.create({ consentGranted: true, humanStopActive: false });
  await assert.rejects(buildMarsMyceliumSporePacket(runSeed7CanonicalState(), protoOpts), /INVALID_OPTIONS/);
  await assert.rejects(buildMarsNeuraCalibrationBundle(PYTHON_BENCHMARK_LF, protoOpts), /INVALID_OPTIONS/);

  const nullProtoOk = Object.assign(Object.create(null), { consentGranted: true, humanStopActive: false });
  const mycOk = await buildMarsMyceliumSporePacket(runSeed7CanonicalState(), nullProtoOk);
  const neuraOk = await buildMarsNeuraCalibrationBundle(PYTHON_BENCHMARK_LF, nullProtoOk);
  assert.equal((await verifyMarsMyceliumSporePacket(mycOk)).ok, true);
  assert.equal((await verifyMarsNeuraCalibrationBundle(neuraOk)).ok, true);
});

test('W8 unified verifier CLI, CI workflow, and UI links wire all 8 Wave 1-8 static contracts cleanly', async () => {
  const report = await verifyAllContracts();
  assert.equal(report.ok, true);
  assert.ok(report.contractCount >= 8);
  assert.deepEqual(report.failures, []);

  const stdout = execFileSync(process.execPath, ['contract/verify-contracts.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, true);
  assert.ok(parsed.contractCount >= 8);
  assert.deepEqual(
    parsed.results.slice(0, 8).map(r => r.file),
    [
      'contract/fixture-seed-7.json',
      'contract/fixture-adversarial-seeds.json',
      'contract/benchmark-summary.json',
      'contract/core-schedule-packet.json',
      'contract/pow-evidence-packet.json',
      'contract/decision-trace-matrix.json',
      'contract/mycelium-spore-packet.json',
      'contract/neura-calibration-bundle.json',
    ],
  );
  assert.ok(parsed.results.every(r => r.lfOnly && r.underCap && r.reproducible && r.immutableOk && r.verifyOk));

  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const ciYml = fs.readFileSync(new URL('../.github/workflows/tests.yml', import.meta.url), 'utf8');

  assert.match(html, /<a href="\.\/contract\/mycelium-spore-packet\.json" target="_blank" rel="noopener noreferrer">/);
  assert.match(html, /<a href="\.\/contract\/neura-calibration-bundle\.json" target="_blank" rel="noopener noreferrer">/);
  assert.match(html, /<option\s+value="mycelium-spore">mars\.mycelium-spore-packet\.v1/);
  assert.match(html, /<option\s+value="neura-calibration">mars\.neura-calibration-bundle\.v1/);
  assert.match(html, /(?:8|10|12|14|16|18|20|22|24|26) VERIFIED STATIC CONTRACTS/);
  assert.doesNotMatch(html, /\bon[a-z]+\s*=/i);

  assert.match(appSrc, /\bbuildMarsMyceliumSporePacket\b/);
  assert.match(appSrc, /\bbuildMarsNeuraCalibrationBundle\b/);
  assert.match(appSrc, /format==='mycelium-spore'[\s\S]*buildMarsMyceliumSporePacket\([\s\S]*if\(seq!==summarySeq\)return;/);
  assert.match(appSrc, /format==='neura-calibration'[\s\S]*buildMarsNeuraCalibrationBundle\([\s\S]*if\(seq!==summarySeq\)return;/);

  assert.match(ciYml, /node contract\/make-mycelium-spore-packet\.mjs \| diff - contract\/mycelium-spore-packet\.json/);
  assert.match(ciYml, /node contract\/make-neura-calibration-bundle\.mjs \| diff - contract\/neura-calibration-bundle\.json/);
  assert.match(ciYml, /node contract\/verify-contracts\.mjs/);
});
