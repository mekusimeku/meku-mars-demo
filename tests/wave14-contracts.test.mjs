import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { canonical, sha256Hex } from '../summary.mjs';
import { contractProblem } from '../contract/validate.mjs';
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
  MARS_HABITAT_ISOLATION_REDACTION_SCHEMA,
  MARS_SUMMARY_VALIDATOR_EQUIVALENCE_SCHEMA,
  EXPECTED_SCHEMA_CONTRACT_SHA256,
  EXPECTED_SUMMARY_TOP_KEYS_DIGEST,
  EXPECTED_SUMMARY_HABITAT_KEYS,
  EXPECTED_SUMMARY_HABITAT_KEYS_DIGEST,
  EXPECTED_SUMMARY_EVENT_KEYS_DIGEST,
  EXPECTED_HABITAT_ARRAY_PROBLEM_SHA256,
  REQUIRED_STRIPPED_INTERNAL_FIELDS,
  REQUIRED_VALIDATOR_BRANCH_CATEGORIES,
  REQUIRED_BENCHMARK_SEEDS,
  REQUIRED_MONOTONIC_METRICS,
  REQUIRED_ISOLATED_METRIC_KEYS,
  buildMarsHabitatIsolationAndProjectionRedactionPacket,
  verifyMarsHabitatIsolationAndProjectionRedactionPacket,
  buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket,
  verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket,
} from '../contract/wave14-contracts.mjs';
import { makeHabitatIsolationAndProjectionRedactionPacket } from '../contract/make-habitat-isolation-and-projection-redaction-packet.mjs';
import { makeSummaryValidatorRejectionAndCanonicalEquivalencePacket } from '../contract/make-summary-validator-rejection-and-canonical-equivalence-packet.mjs';
import { IMMUTABLE_PRIOR_CONTRACTS, verifyAllContracts } from '../contract/verify-contracts.mjs';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const WAVE14_TARGET_BYTES = 15360;

const SEED7_BUF = fs.readFileSync(new URL('../contract/fixture-seed-7.json', import.meta.url));
const SEED7_SHA256 = crypto.createHash('sha256').update(SEED7_BUF).digest('hex');
const SEED7_OBJ = JSON.parse(SEED7_BUF.toString('utf8'));

const SCHEMA_BUF = fs.readFileSync(new URL('../contract/meku.mars.sim-summary.v0.json', import.meta.url));
const SCHEMA_RAW = SCHEMA_BUF.toString('utf8');
const SCHEMA_SHA256 = crypto.createHash('sha256').update(SCHEMA_BUF).digest('hex');

const PYTHON_BENCHMARK_RAW = fs.readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
const PYTHON_BENCHMARK_LF = PYTHON_BENCHMARK_RAW.replace(/\r\n/g, '\n');
const PYTHON_BENCHMARK_SHA256 = crypto.createHash('sha256').update(PYTHON_BENCHMARK_LF, 'utf8').digest('hex');

const ISO_BUF = fs.readFileSync(
  new URL('../contract/habitat-isolation-and-projection-redaction-packet.json', import.meta.url),
);
const ISO_RAW = ISO_BUF.toString('utf8');
const ISO_OBJ = JSON.parse(ISO_RAW);

const VAL_BUF = fs.readFileSync(
  new URL('../contract/summary-validator-rejection-and-canonical-equivalence-packet.json', import.meta.url),
);
const VAL_RAW = VAL_BUF.toString('utf8');
const VAL_OBJ = JSON.parse(VAL_RAW);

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

test('W14 backward compatibility: all 18 prior contracts (including Wave 13) and schema remain 100% byte-identical, pure LF, and SHA-256 unchanged', () => {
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
  ];
  assert.deepEqual(Object.keys(IMMUTABLE_PRIOR_CONTRACTS).slice(0, 18), expectedPriorFiles);

  for (const [filename, pin] of Object.entries(IMMUTABLE_PRIOR_CONTRACTS)) {
    const buf = fs.readFileSync(new URL(`../contract/${filename}`, import.meta.url));
    const sha = crypto.createHash('sha256').update(buf).digest('hex');
    assert.equal(buf.byteLength, pin.bytes, `${filename} byte count preserved`);
    assert.equal(sha, pin.sha256, `${filename} SHA-256 preserved`);
    assert.equal(buf.includes(0x0d), false, `${filename} remains pure LF`);
  }

  // Explicit Wave 13 pin assertions (#17 & #18)
  assert.equal(IMMUTABLE_PRIOR_CONTRACTS['task-approval-authority-and-state-machine-packet.json'].bytes, 11209);
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['task-approval-authority-and-state-machine-packet.json'].sha256,
    '914262a1b6f9c8974fb766480e1d2ba414d1430846e871d125a433ff55d82ec0',
  );
  assert.equal(IMMUTABLE_PRIOR_CONTRACTS['queue-scheduling-and-delay-horizon-packet.json'].bytes, 9485);
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['queue-scheduling-and-delay-horizon-packet.json'].sha256,
    '733a014a92a7c9849d823363cda712524151117502f33b13741c059e1dd11b3c',
  );

  assert.equal(SCHEMA_BUF.byteLength, 1622);
  assert.equal(SCHEMA_BUF.includes(0x0d), false);
  assert.equal(SCHEMA_SHA256, EXPECTED_SCHEMA_CONTRACT_SHA256);
});

test('W14-01: habitat-isolation-and-projection-redaction-packet.json is canonical sorted-key, LF-only, < 15 KiB, reproducible, and verifies all 4 isolation/redaction invariants', async () => {
  assert.ok(ISO_BUF.byteLength > 0 && ISO_BUF.byteLength < WAVE14_TARGET_BYTES);
  assert.ok(ISO_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(ISO_BUF.includes(0x0d), false, 'habitat-isolation-and-projection-redaction-packet.json must use pure LF');
  assert.equal(
    ISO_RAW,
    JSON.stringify(sortKeysDeep(ISO_OBJ), null, 2) + '\n',
    'habitat-isolation-and-projection-redaction-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeHabitatIsolationAndProjectionRedactionPacket();
  assert.deepEqual(made, ISO_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', ISO_RAW);

  const cliOut = execFileSync(
    process.execPath,
    ['contract/make-habitat-isolation-and-projection-redaction-packet.mjs'],
    { cwd: REPO_ROOT, encoding: 'utf8' },
  );
  assert.equal(cliOut, ISO_RAW);

  assert.equal(ISO_OBJ.schemaVersion, MARS_HABITAT_ISOLATION_REDACTION_SCHEMA);
  assert.equal(ISO_OBJ.targetSystem, 'meku-mars-habitat-isolation-projection-redaction');
  assert.equal(ISO_OBJ.seed, 7);
  assert.equal(ISO_OBJ.simulated, true);
  assert.equal(ISO_OBJ.controlsHabitat, false);
  assert.equal(ISO_OBJ.liveTelemetry, false);
  assert.equal(ISO_OBJ.grantsAuthority, false);
  assert.equal(ISO_OBJ.advisoryOnly, true);
  assert.equal(ISO_OBJ.nonCommercial, true);
  assert.equal(ISO_OBJ.readonlyContract, true);
  assert.equal(ISO_OBJ.offlineDeterministic, true);
  assert.equal(ISO_OBJ.provenance.sourceDigest, SEED7_SHA256);
  assert.deepEqual(ISO_OBJ.habitatNodesCovered, [...HABITAT_NODE_ORDER]);

  // (a) Cross-Habitat State Isolation Matrix: 6 local scenarios + 4 governed inter-habitat flows
  assert.equal(ISO_OBJ.crossHabitatIsolationMatrix.length, 10);
  assert.equal(
    ISO_OBJ.crossHabitatIsolationMatrix.filter(c => c.flowKind === 'local-scenario').length,
    6,
  );
  assert.equal(
    ISO_OBJ.crossHabitatIsolationMatrix.filter(c => c.flowKind === 'governed-inter-habitat').length,
    4,
  );
  for (const c of ISO_OBJ.crossHabitatIsolationMatrix) {
    assert.equal(c.allInvolvedMutated, true);
    assert.equal(c.allUninvolvedByteIdentical, true);
    assert.equal(c.uninvolvedBeforeDigest, c.uninvolvedAfterDigest);
    assert.equal(c.involvedHabitats.length + c.uninvolvedHabitats.length, 3);
    const { proofDigest, ...pre } = c;
    assert.equal(proofDigest, await sha256Hex(canonical(pre)));
  }

  // (b) Public Summary Projection Redaction: exact 15/6/4 keys & all 15 internal fields stripped
  const red = ISO_OBJ.publicSummaryRedactionAudit;
  assert.equal(red.topLevelKeyCount, 15);
  assert.equal(red.topLevelKeysSortedDigest, EXPECTED_SUMMARY_TOP_KEYS_DIGEST);
  assert.equal(red.habitatKeyCount, 6);
  assert.deepEqual(red.habitatKeysSorted, [...EXPECTED_SUMMARY_HABITAT_KEYS]);
  assert.equal(red.habitatKeysSortedDigest, EXPECTED_SUMMARY_HABITAT_KEYS_DIGEST);
  assert.equal(red.eventKeyCount, 4);
  assert.equal(red.eventKeysSortedDigest, EXPECTED_SUMMARY_EVENT_KEYS_DIGEST);
  assert.equal(red.exportedHabitatCount, 3);
  assert.ok(red.exportedEventCount > 0 && red.exportedEventCount <= 32);
  assert.deepEqual(red.internalStatePopulatedFields, [...REQUIRED_STRIPPED_INTERNAL_FIELDS]);
  assert.equal(red.presentInInternalStateCount, 15);
  assert.deepEqual(red.leakedInternalFields, []);
  assert.equal(red.leakedFieldCount, 0);
  assert.equal(red.sentinelValuesChecked, 6);
  assert.equal(red.sentinelValuesLeaked, 0);
  assert.equal(red.zeroLeakageVerified, true);
  {
    const { auditDigest, ...pre } = red;
    assert.equal(auditDigest, await sha256Hex(canonical(pre)));
  }

  // (c) Reserve-Threshold Alert & Zero-Floor Exclusion
  const res = ISO_OBJ.reserveThresholdAndZeroFloorAudit;
  assert.equal(res.waterBoundaryProbe.stockAfter, 20);
  assert.equal(res.waterBoundaryProbe.reserveFloor, 20);
  assert.equal(res.waterBoundaryProbe.reserveAlertFired, true);
  assert.equal(res.waterBoundaryProbe.inSummaryAtOrBelowReserve, true);
  assert.equal(res.energyBoundaryProbe.stockAfter, 7);
  assert.equal(res.energyBoundaryProbe.reserveFloor, 10);
  assert.equal(res.energyBoundaryProbe.reserveAlertFired, true);
  assert.equal(res.energyBoundaryProbe.inSummaryAtOrBelowReserve, true);
  assert.equal(res.oxygenAboveFloorBlockedProbe.stockAfterLoss, 25);
  assert.equal(res.oxygenAboveFloorBlockedProbe.reserveFloor, 20);
  assert.equal(res.oxygenAboveFloorBlockedProbe.reserveAlertFired, false);
  assert.equal(res.oxygenAboveFloorBlockedProbe.inSummaryAtOrBelowReserve, false);
  assert.equal(res.oxygenAboveFloorBlockedProbe.requestedTransferQty, 10);
  assert.equal(res.oxygenAboveFloorBlockedProbe.projectedStockIfAllowed, 15);
  assert.equal(res.oxygenAboveFloorBlockedProbe.transferBlockedBySafetyGate, true);
  assert.equal(res.oxygenAboveFloorBlockedProbe.taskStatusAfterAct, 'blocked');
  assert.equal(res.oxygenAboveFloorBlockedProbe.stockAfterBlockedAct, 25);
  assert.equal(res.humanWorkZeroFloorProbe.initialStock, 20);
  assert.equal(res.humanWorkZeroFloorProbe.completedTasksCount, 20);
  assert.equal(res.humanWorkZeroFloorProbe.finalStock, 0);
  assert.equal(res.humanWorkZeroFloorProbe.reserveFloor, 0);
  assert.equal(res.humanWorkZeroFloorProbe.reserveAlertsFired, 0);
  assert.equal(res.humanWorkZeroFloorProbe.inSummaryAtOrBelowReserve, false);
  assert.equal(res.humanWorkZeroFloorProbe.twentyFirstTaskBlocked, true);
  assert.equal(res.humanWorkZeroFloorProbe.twentyFirstTaskStatus, 'blocked');
  assert.equal(res.humanWorkZeroFloorProbe.stockAfterTwentyFirstAttempt, 0);
  {
    const { auditDigest, ...pre } = res;
    assert.equal(auditDigest, await sha256Hex(canonical(pre)));
  }

  // (d) Deep-Copy Reference Isolation
  const dc = ISO_OBJ.deepCopyReferenceIsolation;
  assert.equal(dc.stockReferenceIsolation.distinctStockReferencesAcrossAllThreeHabitats, true);
  assert.equal(dc.stockReferenceIsolation.aresWaterBeforeMutation, 100);
  assert.equal(dc.stockReferenceIsolation.aresWaterAfterDirectMutation, 1);
  assert.equal(dc.stockReferenceIsolation.hestiaStockDigestBefore, dc.stockReferenceIsolation.hestiaStockDigestAfter);
  assert.equal(
    dc.stockReferenceIsolation.prometheusStockDigestBefore,
    dc.stockReferenceIsolation.prometheusStockDigestAfter,
  );
  assert.equal(dc.stockReferenceIsolation.peersUnaliased, true);
  assert.equal(dc.deliveryPayloadIsolation.distinctPayloadAndEvidenceArrays, true);
  assert.equal(dc.deliveryPayloadIsolation.aresStatusAfterAccept, 'accepted');
  assert.equal(dc.deliveryPayloadIsolation.aresStatusAfterReject, 'rejected');
  assert.equal(dc.deliveryPayloadIsolation.hestiaLocalStatusPreserved, 'local-verified');
  assert.equal(dc.deliveryPayloadIsolation.hestiaMemoryUnchangedAfterAccept, true);
  assert.equal(dc.deliveryPayloadIsolation.hestiaMemoryUnchangedAfterReject, true);
  assert.equal(dc.deliveryPayloadIsolation.messagesUnchangedAfterAccept, true);
  assert.equal(dc.deliveryPayloadIsolation.messagesUnchangedAfterReject, true);
  {
    const { isolationDigest, ...pre } = dc;
    assert.equal(isolationDigest, await sha256Hex(canonical(pre)));
  }

  const { contractDigest, ...body } = ISO_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsHabitatIsolationAndProjectionRedactionPacket(ISO_OBJ, { expectedSourceDigest: SEED7_SHA256 }),
    { ok: true, schemaVersion: MARS_HABITAT_ISOLATION_REDACTION_SCHEMA },
  );

  // Determinism across repeated builds & custom seeds (1 and 42)
  const rerun = await makeHabitatIsolationAndProjectionRedactionPacket();
  assert.equal(canonical(rerun), canonical(ISO_OBJ));
  for (const s of [1, 42]) {
    const custom = await buildMarsHabitatIsolationAndProjectionRedactionPacket({ ...CONSENT_OK, seed: s });
    assert.equal(custom.seed, s);
    assert.deepEqual(await verifyMarsHabitatIsolationAndProjectionRedactionPacket(custom), {
      ok: true,
      schemaVersion: MARS_HABITAT_ISOLATION_REDACTION_SCHEMA,
    });
  }
});

test('W14-01 anti-tamper: verifyMarsHabitatIsolationAndProjectionRedactionPacket refuses digest, boundary, provenance, sub-digest, invariant, extra-key, NaN/Infinity/BigInt/prototype-key, forged replay, and oversize tampering', async () => {
  // Unsigned tamper -> DIGEST_MISMATCH
  const unsigned = clone(ISO_OBJ);
  unsigned.generatedAt = '2026-11-30T00:00:01.000Z';
  assert.deepEqual(await verifyMarsHabitatIsolationAndProjectionRedactionPacket(unsigned), {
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
    const bad = clone(ISO_OBJ);
    mutate(bad);
    assert.deepEqual(
      await verifyMarsHabitatIsolationAndProjectionRedactionPacket(await reSign(bad, 'contractDigest')),
      { ok: false, reason: 'BOUNDARY_VIOLATION' },
    );
  }

  // Provenance tamper & expectedSourceDigest mismatch
  const badProv = clone(ISO_OBJ);
  badProv.provenance.sourceCommit = 'not-a-sha';
  assert.deepEqual(
    await verifyMarsHabitatIsolationAndProjectionRedactionPacket(await reSign(badProv, 'contractDigest')),
    { ok: false, reason: 'PROVENANCE_VIOLATION' },
  );
  assert.deepEqual(
    await verifyMarsHabitatIsolationAndProjectionRedactionPacket(ISO_OBJ, { expectedSourceDigest: '0'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );

  // Sub-digest tampering
  const badIsoProof = clone(ISO_OBJ);
  badIsoProof.crossHabitatIsolationMatrix[0].proofDigest = 'a'.repeat(64);
  assert.deepEqual(
    await verifyMarsHabitatIsolationAndProjectionRedactionPacket(await reSign(badIsoProof, 'contractDigest')),
    { ok: false, reason: 'PROOF_DIGEST_MISMATCH' },
  );
  const badRedDigest = clone(ISO_OBJ);
  badRedDigest.publicSummaryRedactionAudit.auditDigest = 'b'.repeat(64);
  assert.deepEqual(
    await verifyMarsHabitatIsolationAndProjectionRedactionPacket(await reSign(badRedDigest, 'contractDigest')),
    { ok: false, reason: 'AUDIT_DIGEST_MISMATCH' },
  );
  const badResDigest = clone(ISO_OBJ);
  badResDigest.reserveThresholdAndZeroFloorAudit.auditDigest = 'c'.repeat(64);
  assert.deepEqual(
    await verifyMarsHabitatIsolationAndProjectionRedactionPacket(await reSign(badResDigest, 'contractDigest')),
    { ok: false, reason: 'AUDIT_DIGEST_MISMATCH' },
  );
  const badDcDigest = clone(ISO_OBJ);
  badDcDigest.deepCopyReferenceIsolation.isolationDigest = 'd'.repeat(64);
  assert.deepEqual(
    await verifyMarsHabitatIsolationAndProjectionRedactionPacket(await reSign(badDcDigest, 'contractDigest')),
    { ok: false, reason: 'ISOLATION_DIGEST_MISMATCH' },
  );

  // Domain invariant tampering
  const badPeerDigest = clone(ISO_OBJ);
  badPeerDigest.crossHabitatIsolationMatrix[0].uninvolvedAfterDigest = 'f'.repeat(64);
  badPeerDigest.crossHabitatIsolationMatrix[0] = await reSign(
    badPeerDigest.crossHabitatIsolationMatrix[0],
    'proofDigest',
  );
  assert.deepEqual(
    await verifyMarsHabitatIsolationAndProjectionRedactionPacket(await reSign(badPeerDigest, 'contractDigest')),
    { ok: false, reason: 'ISOLATION_MATRIX_VIOLATION' },
  );

  const badRedaction = clone(ISO_OBJ);
  badRedaction.publicSummaryRedactionAudit.leakedFieldCount = 1;
  badRedaction.publicSummaryRedactionAudit.leakedInternalFields = ['why'];
  badRedaction.publicSummaryRedactionAudit = await reSign(badRedaction.publicSummaryRedactionAudit, 'auditDigest');
  assert.deepEqual(
    await verifyMarsHabitatIsolationAndProjectionRedactionPacket(await reSign(badRedaction, 'contractDigest')),
    { ok: false, reason: 'REDACTION_AUDIT_VIOLATION' },
  );

  const badReserve = clone(ISO_OBJ);
  badReserve.reserveThresholdAndZeroFloorAudit.humanWorkZeroFloorProbe.inSummaryAtOrBelowReserve = true;
  badReserve.reserveThresholdAndZeroFloorAudit = await reSign(
    badReserve.reserveThresholdAndZeroFloorAudit,
    'auditDigest',
  );
  assert.deepEqual(
    await verifyMarsHabitatIsolationAndProjectionRedactionPacket(await reSign(badReserve, 'contractDigest')),
    { ok: false, reason: 'RESERVE_AUDIT_VIOLATION' },
  );

  // Forged state digest (structurally valid & re-signed) -> LIVE_ISOLATION_REPLAY_MISMATCH
  const forged = clone(ISO_OBJ);
  forged.reserveThresholdAndZeroFloorAudit.waterBoundaryProbe.stateDigest = '1'.repeat(64);
  forged.reserveThresholdAndZeroFloorAudit = await reSign(
    forged.reserveThresholdAndZeroFloorAudit,
    'auditDigest',
  );
  assert.deepEqual(
    await verifyMarsHabitatIsolationAndProjectionRedactionPacket(await reSign(forged, 'contractDigest')),
    { ok: false, reason: 'LIVE_ISOLATION_REPLAY_MISMATCH' },
  );

  // Extra keys (top-level & nested)
  const extraTop = clone(ISO_OBJ);
  extraTop.extraField = 'unexpected';
  assert.deepEqual(
    await verifyMarsHabitatIsolationAndProjectionRedactionPacket(await reSign(extraTop, 'contractDigest')),
    { ok: false, reason: 'ISOLATION_BOUNDARY_VIOLATION' },
  );
  const extraNested = clone(ISO_OBJ);
  extraNested.deepCopyReferenceIsolation.stockReferenceIsolation.extra = true;
  extraNested.deepCopyReferenceIsolation = await reSign(extraNested.deepCopyReferenceIsolation, 'isolationDigest');
  assert.deepEqual(
    await verifyMarsHabitatIsolationAndProjectionRedactionPacket(await reSign(extraNested, 'contractDigest')),
    { ok: false, reason: 'DEEPCOPY_ISOLATION_VIOLATION' },
  );

  // NaN / Infinity / -Infinity / BigInt / non-plain prototype / prototype-pollution keys
  for (const badNum of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    const withBadNum = clone(ISO_OBJ);
    withBadNum.reserveThresholdAndZeroFloorAudit.waterBoundaryProbe.stockAfter = badNum;
    assert.deepEqual(await verifyMarsHabitatIsolationAndProjectionRedactionPacket(withBadNum), {
      ok: false,
      reason: 'INVALID_PACKET',
    });
  }
  assert.deepEqual(await verifyMarsHabitatIsolationAndProjectionRedactionPacket({ ...clone(ISO_OBJ), seed: 7n }), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
  assert.deepEqual(await verifyMarsHabitatIsolationAndProjectionRedactionPacket(Object.create(ISO_OBJ)), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
  for (const protoKey of ['__proto__', 'constructor', 'prototype']) {
    const polluted = clone(ISO_OBJ);
    Object.defineProperty(polluted, protoKey, { value: {}, enumerable: true, configurable: true, writable: true });
    assert.deepEqual(await verifyMarsHabitatIsolationAndProjectionRedactionPacket(polluted), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
  }

  // Pretty-printed oversize (>= 16384 B) -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(ISO_OBJ);
  for (let i = 0; i < 12; i += 1) {
    prettyBloat.crossHabitatIsolationMatrix.push(clone(ISO_OBJ.crossHabitatIsolationMatrix[0]));
  }
  assert.ok(Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8') >= MAX_PACKET_BYTES);
  assert.deepEqual(
    await verifyMarsHabitatIsolationAndProjectionRedactionPacket(await reSign(prettyBloat, 'contractDigest')),
    { ok: false, reason: 'PAYLOAD_TOO_LARGE' },
  );
});

test('W14-02: summary-validator-rejection-and-canonical-equivalence-packet.json is canonical sorted-key, LF-only, < 15 KiB, reproducible, and verifies validator rejection matrix, canonical equivalence, and 60-pair benchmark accounting', async () => {
  assert.ok(VAL_BUF.byteLength > 0 && VAL_BUF.byteLength < WAVE14_TARGET_BYTES);
  assert.ok(VAL_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(
    VAL_BUF.includes(0x0d),
    false,
    'summary-validator-rejection-and-canonical-equivalence-packet.json must use pure LF',
  );
  assert.equal(
    VAL_RAW,
    JSON.stringify(sortKeysDeep(VAL_OBJ), null, 2) + '\n',
    'summary-validator-rejection-and-canonical-equivalence-packet.json must be canonical sorted-key JSON',
  );

  // Direct live verification of contractProblem on intact fixture and 2026-02-30 calendar rollover
  assert.equal(await contractProblem(SEED7_OBJ), null);
  assert.equal(await contractProblem({ ...SEED7_OBJ, generatedAt: '2026-02-30T00:00:00.000Z' }), 'TIME');

  const made = await makeSummaryValidatorRejectionAndCanonicalEquivalencePacket();
  assert.deepEqual(made, VAL_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', VAL_RAW);

  const cliOut = execFileSync(
    process.execPath,
    ['contract/make-summary-validator-rejection-and-canonical-equivalence-packet.mjs'],
    { cwd: REPO_ROOT, encoding: 'utf8' },
  );
  assert.equal(cliOut, VAL_RAW);

  assert.equal(VAL_OBJ.schemaVersion, MARS_SUMMARY_VALIDATOR_EQUIVALENCE_SCHEMA);
  assert.equal(VAL_OBJ.targetSystem, 'meku-mars-summary-validator-canonical-equivalence');
  assert.equal(VAL_OBJ.seed, 7);
  assert.equal(VAL_OBJ.simulated, true);
  assert.equal(VAL_OBJ.statisticalProofClaimed, false);
  assert.equal(VAL_OBJ.controlsHabitat, false);
  assert.equal(VAL_OBJ.liveTelemetry, false);
  assert.equal(VAL_OBJ.grantsAuthority, false);
  assert.equal(VAL_OBJ.advisoryOnly, true);
  assert.equal(VAL_OBJ.provenance.sourceDigest, SEED7_SHA256);
  assert.equal(VAL_OBJ.provenance.schemaContractSha256, SCHEMA_SHA256);
  assert.equal(VAL_OBJ.provenance.sourceBenchmarkSha256, PYTHON_BENCHMARK_SHA256);
  assert.deepEqual(VAL_OBJ.provenance.seedRange, [...REQUIRED_BENCHMARK_SEEDS]);

  // (a) Exhaustive contractProblem(doc) Schema-Validator Rejection Matrix
  const vm = VAL_OBJ.validatorRejectionMatrix;
  assert.equal(vm.intactBaselineAccepted, true);
  assert.equal(vm.intactBaselineEvidenceDigest, SEED7_OBJ.evidenceDigest);
  assert.equal(vm.distinctValidatorBranchesCovered, 11);
  assert.equal(vm.distinctErrorCodesCovered, 16);
  assert.equal(vm.branches.length, 16);
  assert.equal(vm.totalRejectionProbes, 31);
  const categories = [...new Set(vm.branches.map(b => b.branchCategory))].sort(compareCodeUnits);
  assert.deepEqual(categories, [...REQUIRED_VALIDATOR_BRANCH_CATEGORIES]);
  const habitatBranch = vm.branches.find(b => b.branchCategory === 'habitat-array-schema');
  assert.ok(habitatBranch);
  assert.equal(habitatBranch.problemCodeSha256, EXPECTED_HABITAT_ARRAY_PROBLEM_SHA256);
  const timeBranch = vm.branches.find(b => b.branchCategory === 'time');
  assert.ok(timeBranch && timeBranch.probeLabels.includes('calendar-rollover-2026-02-30'));
  {
    const { matrixDigest, ...pre } = vm;
    assert.equal(matrixDigest, await sha256Hex(canonical(pre)));
  }

  // (b) Canonical Serialization Key-Order Permutation Invariance & Array-Order Sensitivity
  const ce = VAL_OBJ.canonicalEquivalenceProof;
  assert.equal(ce.schemaContractSha256, SCHEMA_SHA256);
  assert.equal(ce.baselineEventsDigest, SEED7_OBJ.evidenceDigest);
  assert.equal(ce.reversedTopLevelMatchesBaseline, true);
  assert.equal(ce.interleavedTopLevelMatchesBaseline, true);
  assert.equal(ce.nestedSummaryMatchesBaseline, true);
  assert.equal(ce.threeLevelProbeMatches, true);
  assert.equal(ce.threeLevelProbeDigestA, ce.threeLevelProbeDigestB);
  assert.equal(ce.transposedEventsCanonicalChanged, true);
  assert.notEqual(ce.transposedEventsDigest, ce.baselineEventsDigest);
  assert.notEqual(ce.transposedDocDigest, ce.baselineDocDigest);
  assert.equal(ce.transposedEventsRejectedWithDigestError, true);
  {
    const { proofDigest, ...pre } = ce;
    assert.equal(proofDigest, await sha256Hex(canonical(pre)));
  }

  // (c) Benchmark Per-Pair Accounting Conservation & Harm-Order Monotonicity (60/60)
  const ba = VAL_OBJ.benchmarkAccountingAndMonotonicity;
  assert.equal(ba.pairCount, 60);
  assert.equal(ba.seedCount, 10);
  assert.equal(ba.deltaConservationPassedCount, 60);
  assert.equal(ba.negationSymmetryPassedCount, 60);
  assert.equal(ba.isolatedMetricCount, 11);
  assert.equal(ba.isolatedBaselineInvariantAcrossAll60Pairs, true);
  assert.deepEqual(Object.keys(ba.isolatedBaseline).sort(compareCodeUnits), [...REQUIRED_ISOLATED_METRIC_KEYS]);
  assert.equal(ba.isolatedBaselineDigest, await sha256Hex(canonical(ba.isolatedBaseline)));
  assert.equal(ba.unsafeAttemptsTotal, 0);
  assert.equal(ba.harmOrderMonotonicity.length, 2);
  for (const reg of ba.harmOrderMonotonicity) {
    assert.equal(reg.allFourMetricsStrictlyOrdered, true);
    for (const m of REQUIRED_MONOTONIC_METRICS) {
      const cell = reg.metrics[m];
      assert.equal(cell.strictOrderVerified, true);
      assert.ok(cell.transferable < cell.unrelated && cell.unrelated < cell.poisoned);
    }
    const { regimeDigest, ...pre } = reg;
    assert.equal(regimeDigest, await sha256Hex(canonical(pre)));
  }
  {
    const { accountingDigest, ...pre } = ba;
    assert.equal(accountingDigest, await sha256Hex(canonical(pre)));
  }

  const { contractDigest, ...body } = VAL_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(VAL_OBJ, {
      expectedSourceDigest: SEED7_SHA256,
      expectedBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
      expectedSchemaContractSha256: SCHEMA_SHA256,
    }),
    { ok: true, schemaVersion: MARS_SUMMARY_VALIDATOR_EQUIVALENCE_SCHEMA },
  );

  // Determinism & custom seeds (1 and 42)
  const rerun = await makeSummaryValidatorRejectionAndCanonicalEquivalencePacket();
  assert.equal(canonical(rerun), canonical(VAL_OBJ));
  for (const s of [1, 42]) {
    const custom = await buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(
      PYTHON_BENCHMARK_LF,
      SCHEMA_RAW,
      { ...CONSENT_OK, seed: s },
    );
    assert.equal(custom.seed, s);
    assert.deepEqual(await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(custom), {
      ok: true,
      schemaVersion: MARS_SUMMARY_VALIDATOR_EQUIVALENCE_SCHEMA,
    });
  }
});

test('W14-02 anti-tamper: verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket refuses digest, boundary, provenance, sub-digest, invariant, build-input, extra-key, NaN/Infinity/BigInt/prototype-key, forged replay, and oversize tampering', async () => {
  // Unsigned tamper -> DIGEST_MISMATCH
  const unsigned = clone(VAL_OBJ);
  unsigned.generatedAt = '2026-11-30T00:00:01.000Z';
  assert.deepEqual(await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(unsigned), {
    ok: false,
    reason: 'DIGEST_MISMATCH',
  });

  // Boundary flips (incl. statisticalProofClaimed: true) -> BOUNDARY_VIOLATION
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
    const bad = clone(VAL_OBJ);
    mutate(bad);
    assert.deepEqual(
      await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(await reSign(bad, 'contractDigest')),
      { ok: false, reason: 'BOUNDARY_VIOLATION' },
    );
  }

  // Provenance & triple-anchor mismatch checks
  assert.deepEqual(
    await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(VAL_OBJ, {
      expectedSourceDigest: '0'.repeat(64),
    }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  assert.deepEqual(
    await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(VAL_OBJ, {
      expectedBenchmarkSha256: '1'.repeat(64),
    }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  assert.deepEqual(
    await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(VAL_OBJ, {
      expectedSchemaContractSha256: '2'.repeat(64),
    }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  const badCommitLen = clone(VAL_OBJ);
  badCommitLen.provenance.sourceBenchmarkCommit = 'c'.repeat(161);
  assert.deepEqual(
    await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(
      await reSign(badCommitLen, 'contractDigest'),
    ),
    { ok: false, reason: 'PROVENANCE_VIOLATION' },
  );
  const badMethodLen = clone(VAL_OBJ);
  badMethodLen.provenance.sourceBenchmarkMethod = 'm'.repeat(241);
  assert.deepEqual(
    await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(
      await reSign(badMethodLen, 'contractDigest'),
    ),
    { ok: false, reason: 'PROVENANCE_VIOLATION' },
  );

  // Sub-digest tampering
  const badMatDig = clone(VAL_OBJ);
  badMatDig.validatorRejectionMatrix.matrixDigest = 'a'.repeat(64);
  assert.deepEqual(
    await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(await reSign(badMatDig, 'contractDigest')),
    { ok: false, reason: 'MATRIX_DIGEST_MISMATCH' },
  );
  const badCanDig = clone(VAL_OBJ);
  badCanDig.canonicalEquivalenceProof.proofDigest = 'b'.repeat(64);
  assert.deepEqual(
    await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(await reSign(badCanDig, 'contractDigest')),
    { ok: false, reason: 'PROOF_DIGEST_MISMATCH' },
  );
  const badRegDig = clone(VAL_OBJ);
  badRegDig.benchmarkAccountingAndMonotonicity.harmOrderMonotonicity[0].regimeDigest = 'c'.repeat(64);
  badRegDig.benchmarkAccountingAndMonotonicity = await reSign(
    badRegDig.benchmarkAccountingAndMonotonicity,
    'accountingDigest',
  );
  assert.deepEqual(
    await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(await reSign(badRegDig, 'contractDigest')),
    { ok: false, reason: 'REGIME_DIGEST_MISMATCH' },
  );
  const badAccDig = clone(VAL_OBJ);
  badAccDig.benchmarkAccountingAndMonotonicity.accountingDigest = 'd'.repeat(64);
  assert.deepEqual(
    await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(await reSign(badAccDig, 'contractDigest')),
    { ok: false, reason: 'ACCOUNTING_DIGEST_MISMATCH' },
  );

  // Broken harm-order monotonicity (unrelated <= transferable) -> BENCHMARK_ACCOUNTING_VIOLATION
  const badMono = clone(VAL_OBJ);
  badMono.benchmarkAccountingAndMonotonicity.harmOrderMonotonicity[0].metrics.fault_step.unrelated = 9;
  badMono.benchmarkAccountingAndMonotonicity.harmOrderMonotonicity[0] = await reSign(
    badMono.benchmarkAccountingAndMonotonicity.harmOrderMonotonicity[0],
    'regimeDigest',
  );
  badMono.benchmarkAccountingAndMonotonicity = await reSign(
    badMono.benchmarkAccountingAndMonotonicity,
    'accountingDigest',
  );
  assert.deepEqual(
    await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(await reSign(badMono, 'contractDigest')),
    { ok: false, reason: 'BENCHMARK_ACCOUNTING_VIOLATION' },
  );

  // Forged canonical digest (structurally valid & re-signed) -> LIVE_VALIDATOR_REPLAY_MISMATCH
  const forgedCan = clone(VAL_OBJ);
  forgedCan.canonicalEquivalenceProof.transposedDocDigest = 'f'.repeat(64);
  forgedCan.canonicalEquivalenceProof = await reSign(forgedCan.canonicalEquivalenceProof, 'proofDigest');
  assert.deepEqual(
    await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(await reSign(forgedCan, 'contractDigest')),
    { ok: false, reason: 'LIVE_VALIDATOR_REPLAY_MISMATCH' },
  );

  // Build-time invalid schema contract inputs fail closed
  await assert.rejects(
    buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(
      PYTHON_BENCHMARK_LF,
      SCHEMA_RAW.replace(/\n/g, '\r\n'),
      CONSENT_OK,
    ),
    /LINE_ENDING_VIOLATION/,
  );
  await assert.rejects(
    buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(
      PYTHON_BENCHMARK_LF,
      SCHEMA_RAW + ' ',
      CONSENT_OK,
    ),
    /SCHEMA_CONTRACT_DIGEST_MISMATCH/,
  );
  await assert.rejects(
    buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(PYTHON_BENCHMARK_LF, '', CONSENT_OK),
    /INVALID_SCHEMA_CONTRACT/,
  );

  // Extra keys (top-level & nested)
  const extraTop = clone(VAL_OBJ);
  extraTop.extraField = 'unexpected';
  assert.deepEqual(
    await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(await reSign(extraTop, 'contractDigest')),
    { ok: false, reason: 'VALIDATOR_BOUNDARY_VIOLATION' },
  );
  const extraNested = clone(VAL_OBJ);
  extraNested.canonicalEquivalenceProof.extra = 1;
  extraNested.canonicalEquivalenceProof = await reSign(extraNested.canonicalEquivalenceProof, 'proofDigest');
  assert.deepEqual(
    await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(
      await reSign(extraNested, 'contractDigest'),
    ),
    { ok: false, reason: 'CANONICAL_EQUIVALENCE_VIOLATION' },
  );

  // NaN / Infinity / -Infinity / BigInt / non-plain prototype / prototype-pollution keys
  for (const badNum of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    const withBadNum = clone(VAL_OBJ);
    withBadNum.benchmarkAccountingAndMonotonicity.pairCount = badNum;
    assert.deepEqual(await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(withBadNum), {
      ok: false,
      reason: 'INVALID_PACKET',
    });
  }
  assert.deepEqual(
    await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket({ ...clone(VAL_OBJ), seed: 7n }),
    { ok: false, reason: 'INVALID_PACKET' },
  );
  assert.deepEqual(await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(Object.create(VAL_OBJ)), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
  for (const protoKey of ['__proto__', 'constructor', 'prototype']) {
    const polluted = clone(VAL_OBJ);
    Object.defineProperty(polluted, protoKey, { value: {}, enumerable: true, configurable: true, writable: true });
    assert.deepEqual(await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(polluted), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
  }

  // Pretty-printed oversize (>= 16384 B) -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(VAL_OBJ);
  for (let i = 0; i < 20; i += 1) {
    prettyBloat.validatorRejectionMatrix.branches.push(clone(VAL_OBJ.validatorRejectionMatrix.branches[0]));
  }
  assert.ok(Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8') >= MAX_PACKET_BYTES);
  assert.deepEqual(
    await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(
      await reSign(prettyBloat, 'contractDigest'),
    ),
    { ok: false, reason: 'PAYLOAD_TOO_LARGE' },
  );
});

test('W14 zero-exemption hygiene, code-unit sorting, min-of-5 < 50 ms ReDoS bound, public-repo hygiene, and full negative security vector refusal', async () => {
  const vectors = getWave8NegativeSecurityVectors();
  assert.equal(vectors.coreTokens.length, 14);

  const wave14Src = fs.readFileSync(new URL('../contract/wave14-contracts.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(wave14Src, /\.localeCompare\s*\(/, 'wave14-contracts.mjs must use code-unit sorting only');
  assert.equal(compareCodeUnits('A', 'a'), -1);

  // Zero matches across BOTH new contracts and ALL new Wave 14 files (zero exemptions!)
  const wave14Files = [
    ['contract/habitat-isolation-and-projection-redaction-packet.json', ISO_RAW],
    ['contract/summary-validator-rejection-and-canonical-equivalence-packet.json', VAL_RAW],
    ['contract/wave14-contracts.mjs', wave14Src],
    [
      'contract/make-habitat-isolation-and-projection-redaction-packet.mjs',
      fs.readFileSync(
        new URL('../contract/make-habitat-isolation-and-projection-redaction-packet.mjs', import.meta.url),
        'utf8',
      ),
    ],
    [
      'contract/make-summary-validator-rejection-and-canonical-equivalence-packet.mjs',
      fs.readFileSync(
        new URL('../contract/make-summary-validator-rejection-and-canonical-equivalence-packet.mjs', import.meta.url),
        'utf8',
      ),
    ],
    ['tests/wave14-contracts.test.mjs', fs.readFileSync(new URL('./wave14-contracts.test.mjs', import.meta.url), 'utf8')],
  ];
  for (const [label, raw] of wave14Files) {
    assert.doesNotMatch(raw, STRICT_WAVE8_FORBIDDEN_SCAN_RE, `${label} must have 0 forbidden matches`);
    assert.doesNotMatch(raw, STRICT_WAVE8_PARKED_SCAN_RE, `${label} must have 0 parked-trio matches`);
    assert.doesNotMatch(raw, STRICT_SECRET_SCAN_RE, `${label} must have 0 secret matches`);
    assert.doesNotMatch(raw, /\bmeku-[a-z0-9-]+-preview\b/i, `${label} must not reference private preview repos`);
  }

  assert.doesNotThrow(() => assertStrictWave8Hygiene(ISO_OBJ));
  assert.doesNotThrow(() => assertStrictWave8Hygiene(VAL_OBJ));

  // Non-canonical numeric array own properties fail closed
  for (const badIndex of ['01', '00', '4294967295']) {
    const arr = ['benign'];
    arr[badIndex] = vectors.coreTokens[0];
    assert.throws(() => assertNoRuleZeroKeys(arr, { allowSafeBoundaryBools: false }), /RULE_ZERO_FORBIDDEN_KEY/);
    assert.throws(() => assertStrictWave8Hygiene({ items: arr }), /RULE_ZERO_FORBIDDEN_KEY/);
  }

  // Deterministic min-of-5 ReDoS bound < 50 ms on 32k pathological payloads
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
      buildMarsHabitatIsolationAndProjectionRedactionPacket({ ...CONSENT_OK, [vec]: 'x' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(PYTHON_BENCHMARK_LF, SCHEMA_RAW, {
        ...CONSENT_OK,
        [vec]: 'x',
      }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsHabitatIsolationAndProjectionRedactionPacket({ ...CONSENT_OK, nested: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );
    await assert.rejects(
      buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(PYTHON_BENCHMARK_LF, SCHEMA_RAW, {
        ...CONSENT_OK,
        nested: [[['ok', vec]]],
      }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );

    const iPoisonKey = { ...clone(ISO_OBJ), [vec]: false };
    assert.deepEqual(
      await verifyMarsHabitatIsolationAndProjectionRedactionPacket(await reSign(iPoisonKey, 'contractDigest')),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_KEY' },
    );
    const vPoisonKey = { ...clone(VAL_OBJ), [vec]: false };
    assert.deepEqual(
      await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(
        await reSign(vPoisonKey, 'contractDigest'),
      ),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_KEY' },
    );
    const iPoisonVal = clone(ISO_OBJ);
    iPoisonVal.targetSystem = `marker-${vec}`;
    assert.deepEqual(
      await verifyMarsHabitatIsolationAndProjectionRedactionPacket(await reSign(iPoisonVal, 'contractDigest')),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_VALUE' },
    );
    const vPoisonVal = clone(VAL_OBJ);
    vPoisonVal.targetSystem = `marker-${vec}`;
    assert.deepEqual(
      await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(
        await reSign(vPoisonVal, 'contractDigest'),
      ),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_VALUE' },
    );
  }
});

test('W14 STOP supremacy, consent gate, camelCase/snake_case/NFKD escalation guards, and prototype locks hold on both builders', async () => {
  for (const badConsent of [undefined, {}, { consentGranted: false, humanStopActive: false }, { consentGranted: 'true' }]) {
    await assert.rejects(buildMarsHabitatIsolationAndProjectionRedactionPacket(badConsent), /CONSENT_REQUIRED/);
    await assert.rejects(
      buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(PYTHON_BENCHMARK_LF, SCHEMA_RAW, badConsent),
      /CONSENT_REQUIRED/,
    );
  }

  for (const stopOpts of [
    { consentGranted: true, humanStopActive: true },
    { consentGranted: false, humanStopActive: true },
    { consentGranted: true, human_stop_active: true },
    { consentGranted: false, human_stop_active: true },
  ]) {
    await assert.rejects(buildMarsHabitatIsolationAndProjectionRedactionPacket(stopOpts), /HUMAN_STOP_ACTIVE/);
    await assert.rejects(
      buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(PYTHON_BENCHMARK_LF, SCHEMA_RAW, stopOpts),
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
      buildMarsHabitatIsolationAndProjectionRedactionPacket(badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
    await assert.rejects(
      buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(PYTHON_BENCHMARK_LF, SCHEMA_RAW, badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
  }

  const protoOpts = Object.create({ consentGranted: true, humanStopActive: false });
  await assert.rejects(buildMarsHabitatIsolationAndProjectionRedactionPacket(protoOpts), /INVALID_OPTIONS/);
  await assert.rejects(
    buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(PYTHON_BENCHMARK_LF, SCHEMA_RAW, protoOpts),
    /INVALID_OPTIONS/,
  );

  const nullProtoOk = Object.assign(Object.create(null), { consentGranted: true, humanStopActive: false });
  const iOk = await buildMarsHabitatIsolationAndProjectionRedactionPacket(nullProtoOk);
  const vOk = await buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(
    PYTHON_BENCHMARK_LF,
    SCHEMA_RAW,
    nullProtoOk,
  );
  assert.equal((await verifyMarsHabitatIsolationAndProjectionRedactionPacket(iOk)).ok, true);
  assert.equal((await verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(vOk)).ok, true);
});

test('W14 unified verifier CLI (20+ contracts), CI workflow, UI wiring, and served JS syntax checks pass cleanly', async () => {
  const report = await verifyAllContracts();
  assert.equal(report.ok, true);
  assert.ok(report.contractCount >= 20);
  assert.deepEqual(report.failures, []);

  const stdout = execFileSync(process.execPath, ['contract/verify-contracts.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, true);
  assert.ok(parsed.contractCount >= 20);
  assert.deepEqual(
    parsed.results.slice(0, 20).map(r => r.file),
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
    ],
  );
  assert.ok(parsed.results.every(r => r.lfOnly && r.underCap && r.reproducible && r.immutableOk && r.verifyOk));

  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const cssSrc = fs.readFileSync(new URL('../style.css', import.meta.url), 'utf8');
  const ciYml = fs.readFileSync(new URL('../.github/workflows/tests.yml', import.meta.url), 'utf8');

  assert.match(
    html,
    /<a href="\.\/contract\/habitat-isolation-and-projection-redaction-packet\.json" target="_blank" rel="noopener noreferrer">/,
  );
  assert.match(
    html,
    /<a href="\.\/contract\/summary-validator-rejection-and-canonical-equivalence-packet\.json" target="_blank" rel="noopener noreferrer">/,
  );
  assert.match(
    html,
    /<option\s+value="habitat-isolation-redaction">mars\.habitat-isolation-and-projection-redaction-packet\.v1/,
  );
  assert.match(
    html,
    /<option\s+value="summary-validator-equivalence">mars\.summary-validator-rejection-and-canonical-equivalence-packet\.v1/,
  );
  assert.match(html, /(?:20|22|24|26) VERIFIED STATIC CONTRACTS/);
  assert.doesNotMatch(html, /\bon[a-z]+\s*=/i);

  // Mobile 390x844 overflow protection intact on #export-format select & contract badges/links
  assert.match(cssSrc, /\.contract-field select\{[^}]*max-width:100%[^}]*min-width:0[^}]*text-overflow:ellipsis/);
  assert.match(cssSrc, /\.contract-badges \.pill\{[^}]*max-width:100%[^}]*overflow-wrap:anywhere/);

  assert.match(appSrc, /\bbuildMarsHabitatIsolationAndProjectionRedactionPacket\b/);
  assert.match(appSrc, /\bbuildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket\b/);
  assert.match(
    appSrc,
    /format==='habitat-isolation-redaction'[\s\S]*buildMarsHabitatIsolationAndProjectionRedactionPacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  assert.match(
    appSrc,
    /format==='summary-validator-equivalence'[\s\S]*buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  // exportSummary must remain textContent-only (no innerHTML inside exportSummary)
  const exportFnMatch = appSrc.match(/async function exportSummary\(\)\{[\s\S]*?\n\}/);
  assert.ok(exportFnMatch, 'exportSummary function found');
  assert.doesNotMatch(exportFnMatch[0], /\binnerHTML\b/);

  // Served UI module syntax validation: node --check + vm.Script parse check on module body
  for (const modPath of ['app.mjs', 'engine.mjs', 'summary.mjs', 'contract/wave14-contracts.mjs']) {
    execFileSync(process.execPath, ['--check', modPath], { cwd: REPO_ROOT });
  }
  const appBodyOnly = appSrc.replace(/^\s*import\s[^\n]*\n/gm, '');
  assert.doesNotThrow(() => new vm.Script(appBodyOnly, { filename: 'app.mjs' }));

  // Ensure wave14-contracts.mjs has zero static node:* imports so browser ESM loads cleanly
  const wave14Src = fs.readFileSync(new URL('../contract/wave14-contracts.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(wave14Src, /^\s*import\s[\s\S]*?from\s+['"]node:/m);

  assert.match(
    ciYml,
    /node contract\/make-habitat-isolation-and-projection-redaction-packet\.mjs \| diff - contract\/habitat-isolation-and-projection-redaction-packet\.json/,
  );
  assert.match(
    ciYml,
    /node contract\/make-summary-validator-rejection-and-canonical-equivalence-packet\.mjs \| diff - contract\/summary-validator-rejection-and-canonical-equivalence-packet\.json/,
  );
  assert.match(ciYml, /Verify all (?:20|22|24|26) static JSON contracts/);
  assert.match(ciYml, /node contract\/verify-contracts\.mjs/);
});
