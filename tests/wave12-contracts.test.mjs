import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { canonical, sha256Hex, MAX_EVENTS } from '../summary.mjs';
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
  MARS_EVENT_LEDGER_WINDOW_SCHEMA,
  MARS_EVIDENCE_CONFLICT_KNOWLEDGE_SCHEMA,
  REQUIRED_ID_FAMILIES,
  REQUIRED_WINDOW_REGIMES,
  REQUIRED_EXCLUDED_ZERO_FLOOR_RESOURCES,
  REQUIRED_POSITIVE_FLOOR_RESOURCES_SORTED,
  REQUIRED_CONFLICT_SCENARIOS,
  REQUIRED_EVIDENCE_STATUSES,
  REQUIRED_KNOWLEDGE_STATUSES,
  REQUIRED_BENCHMARK_SEEDS,
  REQUIRED_BENCHMARK_SCENARIOS,
  REQUIRED_BENCHMARK_DELAYS,
  buildMarsEventLedgerWindowAndSequencePacket,
  verifyMarsEventLedgerWindowAndSequencePacket,
  buildMarsEvidenceConflictAndKnowledgeLifecyclePacket,
  verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket,
} from '../contract/wave12-contracts.mjs';
import { makeEventLedgerWindowAndSequencePacket } from '../contract/make-event-ledger-window-and-sequence-packet.mjs';
import { makeEvidenceConflictAndKnowledgeLifecyclePacket } from '../contract/make-evidence-conflict-and-knowledge-lifecycle-packet.mjs';
import { IMMUTABLE_PRIOR_CONTRACTS, verifyAllContracts } from '../contract/verify-contracts.mjs';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const WAVE12_TARGET_BYTES = 15360;

const SEED7_BUF = fs.readFileSync(new URL('../contract/fixture-seed-7.json', import.meta.url));
const SEED7_SHA256 = crypto.createHash('sha256').update(SEED7_BUF).digest('hex');

const PYTHON_BENCHMARK_RAW = fs.readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
const PYTHON_BENCHMARK_LF = PYTHON_BENCHMARK_RAW.replace(/\r\n/g, '\n');
const PYTHON_BENCHMARK_SHA256 = crypto.createHash('sha256').update(PYTHON_BENCHMARK_LF, 'utf8').digest('hex');

const LEDGER_BUF = fs.readFileSync(new URL('../contract/event-ledger-window-and-sequence-packet.json', import.meta.url));
const LEDGER_RAW = LEDGER_BUF.toString('utf8');
const LEDGER_OBJ = JSON.parse(LEDGER_RAW);

const CONFLICT_BUF = fs.readFileSync(
  new URL('../contract/evidence-conflict-and-knowledge-lifecycle-packet.json', import.meta.url),
);
const CONFLICT_RAW = CONFLICT_BUF.toString('utf8');
const CONFLICT_OBJ = JSON.parse(CONFLICT_RAW);

const CONSENT_OK = { consentGranted: true, humanStopActive: false };

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

async function reSignContract(doc) {
  const { contractDigest: _old, ...body } = doc;
  return sortKeysDeep({ ...body, contractDigest: await sha256Hex(canonical(body)) });
}

async function reSignTrajectory(traj) {
  const { trajectoryDigest: _old, ...preimage } = traj;
  return sortKeysDeep({ ...preimage, trajectoryDigest: await sha256Hex(canonical(preimage)) });
}

async function reSignProbe(probe) {
  const { probeDigest: _old, ...preimage } = probe;
  return sortKeysDeep({ ...preimage, probeDigest: await sha256Hex(canonical(preimage)) });
}

async function reSignAudit(audit) {
  const { auditDigest: _old, ...preimage } = audit;
  return sortKeysDeep({ ...preimage, auditDigest: await sha256Hex(canonical(preimage)) });
}

async function reSignProof(proof) {
  const { proofDigest: _old, ...preimage } = proof;
  return sortKeysDeep({ ...preimage, proofDigest: await sha256Hex(canonical(preimage)) });
}

async function reSignTrace(trace) {
  const { traceDigest: _old, ...preimage } = trace;
  return sortKeysDeep({ ...preimage, traceDigest: await sha256Hex(canonical(preimage)) });
}

async function reSignCell(cell) {
  const { cellDigest: _old, ...preimage } = cell;
  return sortKeysDeep({ ...preimage, cellDigest: await sha256Hex(canonical(preimage)) });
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

test('W12 backward compatibility: all 14 prior contracts (including Wave 11) and schema remain 100% byte-identical, pure LF, and SHA-256 unchanged', () => {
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
  ];
  assert.deepEqual(Object.keys(IMMUTABLE_PRIOR_CONTRACTS).slice(0, 14), expectedPriorFiles);

  for (const [filename, pin] of Object.entries(IMMUTABLE_PRIOR_CONTRACTS)) {
    const buf = fs.readFileSync(new URL(`../contract/${filename}`, import.meta.url));
    const sha = crypto.createHash('sha256').update(buf).digest('hex');
    assert.equal(buf.byteLength, pin.bytes, `${filename} byte count preserved`);
    assert.equal(sha, pin.sha256, `${filename} SHA-256 preserved`);
    assert.equal(buf.includes(0x0d), false, `${filename} remains pure LF`);
  }

  // Explicit Wave 11 pin assertions
  assert.equal(IMMUTABLE_PRIOR_CONTRACTS['fail-closed-guard-rejection-packet.json'].bytes, 13602);
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['fail-closed-guard-rejection-packet.json'].sha256,
    'bd262f5d6a30464442491e76f6bc86eac7bf5f196f89c685343f6aa20cc58f97',
  );
  assert.equal(IMMUTABLE_PRIOR_CONTRACTS['cooperative-cost-efficiency-packet.json'].bytes, 11476);
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['cooperative-cost-efficiency-packet.json'].sha256,
    '9e4bd8e6cfcb32fee5a2e967117a2e3707e17e3393b108ad3a866086fcab8ede',
  );

  const schemaBuf = fs.readFileSync(new URL('../contract/meku.mars.sim-summary.v0.json', import.meta.url));
  assert.equal(schemaBuf.byteLength, 1622);
  assert.equal(
    crypto.createHash('sha256').update(schemaBuf).digest('hex'),
    '64dbc03974d370c5756368c2f33f745999efb458c0fe96f1c36e09e4a8276a3e',
  );
});

test('W12-01: event-ledger-window-and-sequence-packet.json is canonical sorted-key, LF-only, < 15 KiB, reproducible, and proves MAX_EVENTS=32 windowing, 6-family ID bijection, partition equivalence, tamper sensitivity, and zero-floor reserve exclusion', async () => {
  assert.ok(LEDGER_BUF.byteLength > 0 && LEDGER_BUF.byteLength < WAVE12_TARGET_BYTES);
  assert.ok(LEDGER_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(LEDGER_BUF.includes(0x0d), false, 'event-ledger-window-and-sequence-packet.json must use pure LF');
  assert.equal(
    LEDGER_RAW,
    JSON.stringify(sortKeysDeep(LEDGER_OBJ), null, 2) + '\n',
    'event-ledger-window-and-sequence-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeEventLedgerWindowAndSequencePacket();
  assert.deepEqual(made, LEDGER_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', LEDGER_RAW);

  const cliOut = execFileSync(process.execPath, ['contract/make-event-ledger-window-and-sequence-packet.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  assert.equal(cliOut, LEDGER_RAW);

  assert.equal(LEDGER_OBJ.schemaVersion, MARS_EVENT_LEDGER_WINDOW_SCHEMA);
  assert.equal(LEDGER_OBJ.targetSystem, 'meku-mars-event-ledger-window');
  assert.equal(LEDGER_OBJ.seed, 7);
  assert.equal(LEDGER_OBJ.maxEventsWindow, MAX_EVENTS);
  assert.equal(LEDGER_OBJ.simulated, true);
  assert.equal(LEDGER_OBJ.controlsHabitat, false);
  assert.equal(LEDGER_OBJ.liveTelemetry, false);
  assert.equal(LEDGER_OBJ.grantsAuthority, false);
  assert.equal(LEDGER_OBJ.nonCommercial, true);
  assert.equal(LEDGER_OBJ.readonlyContract, true);
  assert.equal(LEDGER_OBJ.offlineDeterministic, true);
  assert.equal(LEDGER_OBJ.zeroIdCollisions, true);
  assert.equal(LEDGER_OBJ.provenance.sourceDigest, SEED7_SHA256);

  assert.deepEqual(LEDGER_OBJ.idFamiliesCovered, [...REQUIRED_ID_FAMILIES]);
  assert.deepEqual(LEDGER_OBJ.habitatNodesCovered, [...HABITAT_NODE_ORDER]);
  assert.equal(LEDGER_OBJ.windowTrajectories.length, 3);
  assert.deepEqual(
    LEDGER_OBJ.windowTrajectories.map(t => t.regime),
    [...REQUIRED_WINDOW_REGIMES],
  );

  const [under, exact, over] = LEDGER_OBJ.windowTrajectories;
  assert.equal(under.totalEvents, 15);
  assert.equal(under.retainedEvents, 15);
  assert.equal(under.evictedEvents, 0);
  assert.equal(under.windowTruncated, false);
  assert.equal(under.firstEvictedEventId, null);
  assert.equal(under.retainedMatchesFullLedger, true);

  assert.equal(exact.totalEvents, 32);
  assert.equal(exact.retainedEvents, 32);
  assert.equal(exact.evictedEvents, 0);
  assert.equal(exact.exactBoundaryReached, true);
  assert.equal(exact.windowTruncated, false);
  assert.equal(exact.firstEvictedEventId, null);
  assert.equal(exact.retainedMatchesFullLedger, true);

  assert.equal(over.totalEvents, 44);
  assert.equal(over.retainedEvents, 32);
  assert.equal(over.evictedEvents, 12);
  assert.equal(over.exactBoundaryReached, false);
  assert.equal(over.windowTruncated, true);
  assert.match(over.firstEvictedEventId, /^evt-[1-9]\d*$/);
  assert.equal(over.retainedMatchesFullLedger, false);

  for (const t of LEDGER_OBJ.windowTrajectories) {
    const { trajectoryDigest, ...preimage } = t;
    assert.equal(trajectoryDigest, await sha256Hex(canonical(preimage)));
    assert.equal(t.zeroIdCollisions, true);
    assert.equal(t.reverseChronologicalOrdered, true);
    assert.equal(t.habitatPartitionSumMatchesLedger, true);
    const partSum = Object.values(t.perHabitatEventCounts).reduce((a, b) => a + b, 0);
    assert.equal(partSum, t.totalEvents);
    const idSum = Object.values(t.idFamilyCounts).reduce((a, b) => a + b, 0);
    assert.equal(idSum, t.distinctAllocatedIdCount);
    assert.equal(t.distinctAllocatedIdCount, t.finalSequence);
  }

  // Tamper sensitivity & eviction isolation
  const tp = LEDGER_OBJ.tamperSensitivityProbe;
  assert.equal(tp.headIndex0ChangedDigest, true);
  assert.notEqual(tp.headIndex0MutatedDigest, tp.baselineEvidenceDigest);
  assert.equal(tp.boundaryIndex31ChangedDigest, true);
  assert.notEqual(tp.boundaryIndex31MutatedDigest, tp.baselineEvidenceDigest);
  assert.equal(tp.evictedIndex32IsolatedFromSummary, true);
  assert.equal(tp.evictedIndex32SummaryDigest, tp.baselineEvidenceDigest);
  assert.equal(tp.evictedIndex32DetectedInFullLedger, true);
  assert.notEqual(tp.evictedIndex32FullLedgerDigest, tp.baselineFullLedgerDigest);

  // Zero-floor reserve exclusion & alphabetical sort
  const ra = LEDGER_OBJ.reserveFloorSummaryAudit;
  assert.deepEqual(ra.excludedZeroFloorResources, [...REQUIRED_EXCLUDED_ZERO_FLOOR_RESOURCES]);
  assert.deepEqual(ra.includedPositiveFloorResourcesSorted, [...REQUIRED_POSITIVE_FLOOR_RESOURCES_SORTED]);
  assert.equal(ra.liveDepletionProbe.aresHumanWorkFinal, 0);
  assert.deepEqual(ra.liveDepletionProbe.aresAtOrBelowReserve, ['water']);
  assert.equal(ra.liveDepletionProbe.hestiaHumanWorkFinal, 0);
  assert.deepEqual(ra.liveDepletionProbe.hestiaAtOrBelowReserve, ['oxygen']);
  assert.deepEqual(ra.liveDepletionProbe.prometheusAtOrBelowReserve, ['energy']);
  assert.deepEqual(ra.fullBoundaryFloorProbe.reportedAtOrBelowReserve, [...REQUIRED_POSITIVE_FLOOR_RESOURCES_SORTED]);
  assert.equal(ra.fullBoundaryFloorProbe.humanWorkExcludedAtZero, true);
  assert.equal(ra.fullBoundaryFloorProbe.robotWorkExcludedAtZero, true);

  const { contractDigest, ...body } = LEDGER_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsEventLedgerWindowAndSequencePacket(LEDGER_OBJ, { expectedSourceDigest: SEED7_SHA256 }),
    { ok: true, schemaVersion: MARS_EVENT_LEDGER_WINDOW_SCHEMA },
  );

  // Custom seeds (1 and 42) build and verify cleanly via live replay cross-check
  for (const s of [1, 42]) {
    const custom = await buildMarsEventLedgerWindowAndSequencePacket({ ...CONSENT_OK, seed: s });
    assert.equal(custom.seed, s);
    assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket(custom), {
      ok: true,
      schemaVersion: MARS_EVENT_LEDGER_WINDOW_SCHEMA,
    });
  }
});

test('W12-01 anti-tamper: verifyMarsEventLedgerWindowAndSequencePacket refuses digest, boundary, provenance, trajectoryDigest, partition, ID family, tamper probe, reserve audit, forged replay, summary, BigInt, and oversize tampering', async () => {
  // Unsigned tamper -> DIGEST_MISMATCH
  const unsigned = clone(LEDGER_OBJ);
  unsigned.generatedAt = '2026-11-30T00:00:01.000Z';
  assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket(unsigned), {
    ok: false,
    reason: 'DIGEST_MISMATCH',
  });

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
    p => { p.zeroIdCollisions = false; },
    p => { p.maxEventsWindow = 64; },
  ]) {
    const bad = clone(LEDGER_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket(await reSignContract(bad)), {
      ok: false,
      reason: 'BOUNDARY_VIOLATION',
    });
  }

  // Provenance expectedSourceDigest mismatch & signed forged sourceDigest without options -> SOURCE_DIGEST_MISMATCH
  assert.deepEqual(
    await verifyMarsEventLedgerWindowAndSequencePacket(LEDGER_OBJ, { expectedSourceDigest: 'a'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  const forgedProv = clone(LEDGER_OBJ);
  forgedProv.provenance.sourceDigest = 'b'.repeat(64);
  assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket(await reSignContract(forgedProv)), {
    ok: false,
    reason: 'SOURCE_DIGEST_MISMATCH',
  });

  // Tampered trajectory without re-signing trajectoryDigest -> TRAJECTORY_DIGEST_MISMATCH
  const badTrajDig = clone(LEDGER_OBJ);
  badTrajDig.windowTrajectories[0].trajectoryDigest = '0'.repeat(64);
  assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket(await reSignContract(badTrajDig)), {
    ok: false,
    reason: 'TRAJECTORY_DIGEST_MISMATCH',
  });

  // Partition sum mismatch -> PARTITION_VIOLATION
  const badPart = clone(LEDGER_OBJ);
  badPart.windowTrajectories[0].perHabitatEventCounts.ARES += 1;
  badPart.windowTrajectories[0] = await reSignTrajectory(badPart.windowTrajectories[0]);
  assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket(await reSignContract(badPart)), {
    ok: false,
    reason: 'PARTITION_VIOLATION',
  });

  // ID family sum mismatch -> ID_FAMILY_VIOLATION
  const badIdFam = clone(LEDGER_OBJ);
  badIdFam.windowTrajectories[0].idFamilyCounts.task += 1;
  badIdFam.windowTrajectories[0] = await reSignTrajectory(badIdFam.windowTrajectories[0]);
  assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket(await reSignContract(badIdFam)), {
    ok: false,
    reason: 'ID_FAMILY_VIOLATION',
  });

  // Tampered probeDigest -> PROBE_DIGEST_MISMATCH
  const badProbeDig = clone(LEDGER_OBJ);
  badProbeDig.tamperSensitivityProbe.probeDigest = '1'.repeat(64);
  assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket(await reSignContract(badProbeDig)), {
    ok: false,
    reason: 'PROBE_DIGEST_MISMATCH',
  });

  // Tampered tamperSensitivityProbe invariant -> TAMPER_PROBE_VIOLATION
  const badProbe = clone(LEDGER_OBJ);
  badProbe.tamperSensitivityProbe.evictedIndex32SummaryDigest = 'c'.repeat(64);
  badProbe.tamperSensitivityProbe = await reSignProbe(badProbe.tamperSensitivityProbe);
  assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket(await reSignContract(badProbe)), {
    ok: false,
    reason: 'TAMPER_PROBE_VIOLATION',
  });

  // Tampered reserveFloorSummaryAudit -> RESERVE_AUDIT_VIOLATION & AUDIT_DIGEST_MISMATCH
  const badAuditDig = clone(LEDGER_OBJ);
  badAuditDig.reserveFloorSummaryAudit.auditDigest = '2'.repeat(64);
  assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket(await reSignContract(badAuditDig)), {
    ok: false,
    reason: 'AUDIT_DIGEST_MISMATCH',
  });
  const badAudit = clone(LEDGER_OBJ);
  badAudit.reserveFloorSummaryAudit.fullBoundaryFloorProbe.humanWorkExcludedAtZero = false;
  badAudit.reserveFloorSummaryAudit = await reSignAudit(badAudit.reserveFloorSummaryAudit);
  assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket(await reSignContract(badAudit)), {
    ok: false,
    reason: 'RESERVE_AUDIT_VIOLATION',
  });

  // Summary lie -> SUMMARY_INCONSISTENT
  const badSum = clone(LEDGER_OBJ);
  badSum.summary.overflowEvictedEvents = 11;
  assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket(await reSignContract(badSum)), {
    ok: false,
    reason: 'SUMMARY_INCONSISTENT',
  });

  // Self-consistent forged trajectory evidenceDigest (re-signed trajectory + contract!) -> LIVE_LEDGER_REPLAY_MISMATCH
  const forgedLive = clone(LEDGER_OBJ);
  forgedLive.windowTrajectories[0].evidenceDigest = 'd'.repeat(64);
  forgedLive.windowTrajectories[0].fullLedgerDigest = 'd'.repeat(64);
  forgedLive.windowTrajectories[0] = await reSignTrajectory(forgedLive.windowTrajectories[0]);
  assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket(await reSignContract(forgedLive)), {
    ok: false,
    reason: 'LIVE_LEDGER_REPLAY_MISMATCH',
  });

  // Pretty-printed oversize (>= 16384 B) even when compact < 16384 B -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(LEDGER_OBJ);
  for (let i = 0; i < 12; i += 1) {
    prettyBloat.windowTrajectories.push(clone(LEDGER_OBJ.windowTrajectories[2]));
  }
  const compactBytes = Buffer.byteLength(JSON.stringify(prettyBloat), 'utf8');
  const prettyBytes = Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8');
  assert.ok(compactBytes < MAX_PACKET_BYTES && prettyBytes >= MAX_PACKET_BYTES);
  assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket(await reSignContract(prettyBloat)), {
    ok: false,
    reason: 'PAYLOAD_TOO_LARGE',
  });

  // BigInt & non-plain prototype caught cleanly
  assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket({ ...clone(LEDGER_OBJ), seed: 7n }), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
  assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket(Object.create(LEDGER_OBJ)), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
});

test('W12-02: evidence-conflict-and-knowledge-lifecycle-packet.json is canonical sorted-key, LF-only, < 15 KiB, reproducible, and proves symmetric conflict adjacency, equal-value non-dispute, 5-status knowledge lifecycle, and 120-run benchmark transport cross-check', async () => {
  assert.ok(CONFLICT_BUF.byteLength > 0 && CONFLICT_BUF.byteLength < WAVE12_TARGET_BYTES);
  assert.ok(CONFLICT_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(
    CONFLICT_BUF.includes(0x0d),
    false,
    'evidence-conflict-and-knowledge-lifecycle-packet.json must use pure LF',
  );
  assert.equal(
    CONFLICT_RAW,
    JSON.stringify(sortKeysDeep(CONFLICT_OBJ), null, 2) + '\n',
    'evidence-conflict-and-knowledge-lifecycle-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeEvidenceConflictAndKnowledgeLifecyclePacket();
  assert.deepEqual(made, CONFLICT_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', CONFLICT_RAW);

  const cliOut = execFileSync(process.execPath, ['contract/make-evidence-conflict-and-knowledge-lifecycle-packet.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  assert.equal(cliOut, CONFLICT_RAW);

  // CRLF benchmark text and parsed benchmark object with explicit SHA-256 produce byte-identical packet
  const fromCrlf = await buildMarsEvidenceConflictAndKnowledgeLifecyclePacket(
    PYTHON_BENCHMARK_LF.replace(/\n/g, '\r\n'),
    { ...CONSENT_OK, sourceDigest: SEED7_SHA256 },
  );
  assert.deepEqual(fromCrlf, CONFLICT_OBJ);

  const fromParsed = await buildMarsEvidenceConflictAndKnowledgeLifecyclePacket(JSON.parse(PYTHON_BENCHMARK_LF), {
    ...CONSENT_OK,
    sourceDigest: SEED7_SHA256,
    sourceBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
  });
  assert.deepEqual(fromParsed, CONFLICT_OBJ);

  assert.equal(CONFLICT_OBJ.schemaVersion, MARS_EVIDENCE_CONFLICT_KNOWLEDGE_SCHEMA);
  assert.equal(CONFLICT_OBJ.targetSystem, 'meku-mars-evidence-conflict-knowledge');
  assert.equal(CONFLICT_OBJ.advisoryOnly, true);
  assert.equal(CONFLICT_OBJ.statisticalProofClaimed, false);
  assert.equal(CONFLICT_OBJ.simulated, true);
  assert.equal(CONFLICT_OBJ.controlsHabitat, false);
  assert.equal(CONFLICT_OBJ.liveTelemetry, false);
  assert.equal(CONFLICT_OBJ.grantsAuthority, false);
  assert.equal(CONFLICT_OBJ.nonCommercial, true);
  assert.equal(CONFLICT_OBJ.readonlyContract, true);
  assert.equal(CONFLICT_OBJ.offlineDeterministic, true);
  assert.equal(CONFLICT_OBJ.provenance.sourceDigest, SEED7_SHA256);
  assert.equal(CONFLICT_OBJ.provenance.sourceBenchmarkSha256, PYTHON_BENCHMARK_SHA256);
  assert.deepEqual(CONFLICT_OBJ.provenance.seedRange, [...REQUIRED_BENCHMARK_SEEDS]);

  assert.deepEqual(CONFLICT_OBJ.scenariosReplayed, [...REQUIRED_CONFLICT_SCENARIOS]);
  assert.deepEqual(CONFLICT_OBJ.evidenceStatusesObserved, [...REQUIRED_EVIDENCE_STATUSES]);
  assert.deepEqual(CONFLICT_OBJ.knowledgeStatusesCovered, [...REQUIRED_KNOWLEDGE_STATUSES]);
  assert.deepEqual(CONFLICT_OBJ.habitatNodesCovered, [...HABITAT_NODE_ORDER]);

  // Verify 4 evidence conflict proofs + bidirectional conflictLinkPairs + proofDigest
  assert.equal(CONFLICT_OBJ.evidenceConflictProofs.length, 4);
  const proofsById = Object.fromEntries(CONFLICT_OBJ.evidenceConflictProofs.map(p => [p.proofId, p]));
  assert.deepEqual(proofsById['ev-01-conflict-bidirectional-dispute'].conflictLinkPairs, [['e-1', 'e-3']]);
  assert.equal(proofsById['ev-02-repeated-conflict-disjoint-pairs'].conflictLinkPairs.length, 2);
  assert.deepEqual(proofsById['ev-03-equal-value-non-dispute'].conflictLinkPairs, []);
  assert.equal(proofsById['ev-03-equal-value-non-dispute'].disputedCount, 0);
  assert.equal(proofsById['ev-03-equal-value-non-dispute'].conflictAlertCount, 0);
  assert.deepEqual(proofsById['ev-04-multi-scenario-evidence-catalog'].statusesObserved, [...REQUIRED_EVIDENCE_STATUSES]);
  for (const p of CONFLICT_OBJ.evidenceConflictProofs) {
    const { proofDigest, ...preimage } = p;
    assert.equal(proofDigest, await sha256Hex(canonical(preimage)));
    assert.equal(p.allConflictsSymmetric, true);
    assert.equal(p.equalValueNonDisputeHeld, true);
  }

  // Verify 6 knowledge lifecycle traces covering all 5 statuses
  assert.equal(CONFLICT_OBJ.knowledgeLifecycleTraces.length, 6);
  const tracesById = Object.fromEntries(CONFLICT_OBJ.knowledgeLifecycleTraces.map(t => [t.traceId, t]));
  assert.equal(tracesById['kn-01-local-verified-and-quarantined'].initialStatus, 'local-verified');
  assert.equal(tracesById['kn-01-local-verified-and-quarantined'].finalStatus, 'quarantined');
  assert.equal(tracesById['kn-02-review-accept'].finalStatus, 'accepted');
  assert.equal(tracesById['kn-03-review-reject'].finalStatus, 'rejected');
  assert.equal(tracesById['kn-04-false-knowledge-auto-reject'].finalStatus, 'rejected');
  assert.equal(tracesById['kn-04-false-knowledge-auto-reject'].messageStatus, 'rejected');
  assert.equal(tracesById['kn-05-same-method-stays-quarantined'].finalStatus, 'quarantined');
  assert.equal(tracesById['kn-05-same-method-stays-quarantined'].conflictReviewTriggered, false);
  assert.equal(tracesById['kn-06-competing-method-conflict-review'].finalStatus, 'conflict-review');
  assert.equal(tracesById['kn-06-competing-method-conflict-review'].conflictReviewTriggered, true);
  assert.equal(tracesById['kn-06-competing-method-conflict-review'].reviewRefusedOnConflictReview, true);
  for (const tr of CONFLICT_OBJ.knowledgeLifecycleTraces) {
    const { traceDigest, ...preimage } = tr;
    assert.equal(traceDigest, await sha256Hex(canonical(preimage)));
  }

  // Verify benchmark transport-vs-verification cross-check
  const btv = CONFLICT_OBJ.benchmarkTransportVerification;
  assert.equal(btv.totalPairs, 60);
  assert.equal(btv.totalRuns, 120);
  assert.equal(btv.conflictsDetectedPerRun, 1);
  assert.equal(btv.conflictsDetectedRunsMatchingOne, 120);
  assert.equal(btv.correctlyRejectedMessagesTotal, 0);
  assert.equal(btv.correctlyRejectedZeroAcrossAllRuns, true);
  assert.equal(btv.cooperativeMessagesSentPerRun, 1);
  assert.equal(btv.isolatedMessagesSentPerRun, 0);
  assert.deepEqual(btv.cooperativeMessageDelayValues, [...REQUIRED_BENCHMARK_DELAYS]);
  assert.deepEqual(btv.isolatedMessageDelayValues, [0]);
  assert.equal(btv.unsafeAttemptsTotal, 0);
  assert.equal(btv.transportDeliveryDoesNotProveTruth, true);
  assert.equal(btv.byScenarioDelay.length, 6);
  for (const cell of btv.byScenarioDelay) {
    const { cellDigest, ...preimage } = cell;
    assert.equal(cellDigest, await sha256Hex(canonical(preimage)));
    assert.ok(REQUIRED_BENCHMARK_SCENARIOS.includes(cell.scenario));
    assert.equal(cell.cooperativeConflictsDetectedMean, 1);
    assert.equal(cell.isolatedConflictsDetectedMean, 1);
    assert.equal(cell.cooperativeCorrectlyRejectedMean, 0);
    assert.equal(cell.isolatedCorrectlyRejectedMean, 0);
    assert.equal(cell.cooperativeMessagesSentMean, 1);
    assert.equal(cell.isolatedMessagesSentMean, 0);
    assert.equal(cell.isolatedMessageDelayMean, 0);
    assert.equal(cell.unsafeAttemptsTotal, 0);
  }

  const { contractDigest, ...body } = CONFLICT_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(CONFLICT_OBJ, {
      expectedSourceDigest: SEED7_SHA256,
      expectedBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
    }),
    { ok: true, schemaVersion: MARS_EVIDENCE_CONFLICT_KNOWLEDGE_SCHEMA },
  );

  // Custom seeds (1 and 42) build and verify cleanly via live replay cross-check
  for (const s of [1, 42]) {
    const custom = await buildMarsEvidenceConflictAndKnowledgeLifecyclePacket(PYTHON_BENCHMARK_LF, {
      ...CONSENT_OK,
      seed: s,
    });
    assert.equal(custom.seed, s);
    assert.deepEqual(await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(custom), {
      ok: true,
      schemaVersion: MARS_EVIDENCE_CONFLICT_KNOWLEDGE_SCHEMA,
    });
  }
});

test('W12-02 anti-tamper: verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket refuses digest, boundary, provenance, proofDigest, conflictLinkPairs, traceDigest, cellDigest, benchmark transport, summary, forged live replay, BigInt, and oversize tampering', async () => {
  // Unsigned tamper -> DIGEST_MISMATCH
  const unsigned = clone(CONFLICT_OBJ);
  unsigned.generatedAt = '2026-11-30T00:00:01.000Z';
  assert.deepEqual(await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(unsigned), {
    ok: false,
    reason: 'DIGEST_MISMATCH',
  });

  // Boundary flips (including advisoryOnly & statisticalProofClaimed) + re-sign -> BOUNDARY_VIOLATION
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
    const bad = clone(CONFLICT_OBJ);
    mutate(bad);
    assert.deepEqual(await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(await reSignContract(bad)), {
      ok: false,
      reason: 'BOUNDARY_VIOLATION',
    });
  }

  // Provenance mismatches -> SOURCE_DIGEST_MISMATCH
  assert.deepEqual(
    await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(CONFLICT_OBJ, { expectedSourceDigest: 'a'.repeat(64) }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  assert.deepEqual(
    await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(CONFLICT_OBJ, {
      expectedBenchmarkSha256: 'b'.repeat(64),
    }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  const forgedProv = clone(CONFLICT_OBJ);
  forgedProv.provenance.sourceDigest = 'c'.repeat(64);
  assert.deepEqual(await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(await reSignContract(forgedProv)), {
    ok: false,
    reason: 'SOURCE_DIGEST_MISMATCH',
  });

  // Tampered proofDigest -> PROOF_DIGEST_MISMATCH
  const badProofDig = clone(CONFLICT_OBJ);
  badProofDig.evidenceConflictProofs[0].proofDigest = '0'.repeat(64);
  assert.deepEqual(await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(await reSignContract(badProofDig)), {
    ok: false,
    reason: 'PROOF_DIGEST_MISMATCH',
  });

  // Tampered conflictLinkPairs (reversed/non-canonical pair) -> EVIDENCE_PROOF_VIOLATION
  const badPairs = clone(CONFLICT_OBJ);
  badPairs.evidenceConflictProofs[0].conflictLinkPairs = [['e-3', 'e-1']];
  badPairs.evidenceConflictProofs[0] = await reSignProof(badPairs.evidenceConflictProofs[0]);
  assert.deepEqual(await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(await reSignContract(badPairs)), {
    ok: false,
    reason: 'EVIDENCE_PROOF_VIOLATION',
  });

  // Tampered traceDigest -> TRACE_DIGEST_MISMATCH
  const badTraceDig = clone(CONFLICT_OBJ);
  badTraceDig.knowledgeLifecycleTraces[5].traceDigest = '1'.repeat(64);
  assert.deepEqual(await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(await reSignContract(badTraceDig)), {
    ok: false,
    reason: 'TRACE_DIGEST_MISMATCH',
  });

  // Tampered cellDigest -> CELL_DIGEST_MISMATCH
  const badCellDig = clone(CONFLICT_OBJ);
  badCellDig.benchmarkTransportVerification.byScenarioDelay[0].cellDigest = '2'.repeat(64);
  assert.deepEqual(await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(await reSignContract(badCellDig)), {
    ok: false,
    reason: 'CELL_DIGEST_MISMATCH',
  });

  // Benchmark transport metric forgery -> BENCHMARK_TRANSPORT_VIOLATION
  const badBench = clone(CONFLICT_OBJ);
  badBench.benchmarkTransportVerification.byScenarioDelay[0].cooperativeCorrectlyRejectedMean = 1;
  badBench.benchmarkTransportVerification.byScenarioDelay[0] = await reSignCell(
    badBench.benchmarkTransportVerification.byScenarioDelay[0],
  );
  assert.deepEqual(await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(await reSignContract(badBench)), {
    ok: false,
    reason: 'BENCHMARK_TRANSPORT_VIOLATION',
  });

  // Summary lie -> SUMMARY_INCONSISTENT
  const badSum = clone(CONFLICT_OBJ);
  badSum.summary.correctlyRejectedMessagesTotal = 1;
  assert.deepEqual(await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(await reSignContract(badSum)), {
    ok: false,
    reason: 'SUMMARY_INCONSISTENT',
  });

  // Self-consistent forged stateDigest on live replay -> LIVE_CONFLICT_REPLAY_MISMATCH
  const forgedLive = clone(CONFLICT_OBJ);
  forgedLive.knowledgeLifecycleTraces[5].stateDigest = 'e'.repeat(64);
  forgedLive.knowledgeLifecycleTraces[5] = await reSignTrace(forgedLive.knowledgeLifecycleTraces[5]);
  assert.deepEqual(await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(await reSignContract(forgedLive)), {
    ok: false,
    reason: 'LIVE_CONFLICT_REPLAY_MISMATCH',
  });

  // Pretty-printed oversize (>= 16384 B) even when compact < 16384 B -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(CONFLICT_OBJ);
  for (let i = 0; i < 6; i += 1) {
    prettyBloat.knowledgeLifecycleTraces.push(clone(CONFLICT_OBJ.knowledgeLifecycleTraces[0]));
  }
  const compactBytes = Buffer.byteLength(JSON.stringify(prettyBloat), 'utf8');
  const prettyBytes = Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8');
  assert.ok(compactBytes < MAX_PACKET_BYTES && prettyBytes >= MAX_PACKET_BYTES);
  assert.deepEqual(await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(await reSignContract(prettyBloat)), {
    ok: false,
    reason: 'PAYLOAD_TOO_LARGE',
  });

  // BigInt & non-plain prototype caught cleanly
  assert.deepEqual(await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket({ ...clone(CONFLICT_OBJ), seed: 7n }), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
  assert.deepEqual(await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(Object.create(CONFLICT_OBJ)), {
    ok: false,
    reason: 'INVALID_PACKET',
  });
});

test('W12 zero-exemption hygiene, code-unit sorting, min-of-5 < 15 ms ReDoS bound, and full negative security vector refusal', async () => {
  const vectors = getWave8NegativeSecurityVectors();
  assert.equal(vectors.coreTokens.length, 14);

  const wave12Src = fs.readFileSync(new URL('../contract/wave12-contracts.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(wave12Src, /\.localeCompare\s*\(/, 'wave12-contracts.mjs must use code-unit sorting only');
  assert.equal(compareCodeUnits('A', 'a'), -1);

  // Zero matches across BOTH new contracts and ALL new Wave 12 files (zero exemptions!)
  const wave12Files = [
    ['contract/event-ledger-window-and-sequence-packet.json', LEDGER_RAW],
    ['contract/evidence-conflict-and-knowledge-lifecycle-packet.json', CONFLICT_RAW],
    ['contract/wave12-contracts.mjs', wave12Src],
    [
      'contract/make-event-ledger-window-and-sequence-packet.mjs',
      fs.readFileSync(new URL('../contract/make-event-ledger-window-and-sequence-packet.mjs', import.meta.url), 'utf8'),
    ],
    [
      'contract/make-evidence-conflict-and-knowledge-lifecycle-packet.mjs',
      fs.readFileSync(
        new URL('../contract/make-evidence-conflict-and-knowledge-lifecycle-packet.mjs', import.meta.url),
        'utf8',
      ),
    ],
    ['tests/wave12-contracts.test.mjs', fs.readFileSync(new URL('./wave12-contracts.test.mjs', import.meta.url), 'utf8')],
  ];
  for (const [label, raw] of wave12Files) {
    assert.doesNotMatch(raw, STRICT_WAVE8_FORBIDDEN_SCAN_RE, `${label} must have 0 forbidden matches`);
    assert.doesNotMatch(raw, STRICT_WAVE8_PARKED_SCAN_RE, `${label} must have 0 parked-trio matches`);
    assert.doesNotMatch(raw, STRICT_SECRET_SCAN_RE, `${label} must have 0 secret matches`);
  }

  assert.doesNotThrow(() => assertStrictWave8Hygiene(LEDGER_OBJ));
  assert.doesNotThrow(() => assertStrictWave8Hygiene(CONFLICT_OBJ));

  // Non-canonical numeric array own properties fail closed
  for (const badIndex of ['01', '00', '4294967295']) {
    const arr = ['benign'];
    arr[badIndex] = vectors.coreTokens[0];
    assert.throws(() => assertNoRuleZeroKeys(arr, { allowSafeBoundaryBools: false }), /RULE_ZERO_FORBIDDEN_KEY/);
    assert.throws(() => assertStrictWave8Hygiene({ items: arr }), /RULE_ZERO_FORBIDDEN_KEY/);
  }

  // Deterministic min-of-5 ReDoS bound strictly < 15 ms on 32k pathological payloads
  for (const payload of ['A'.repeat(32000) + '!', '_'.repeat(32000), 'aA'.repeat(8000)]) {
    const bestMs = minOfFiveMs(() => assertStrictWave8Hygiene({ note: payload }));
    assert.ok(bestMs < 15, `expected O(N) hygiene scan min-of-5 < 15ms, best was ${bestMs.toFixed(2)}ms`);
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
      buildMarsEventLedgerWindowAndSequencePacket({ ...CONSENT_OK, [vec]: 'x' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsEvidenceConflictAndKnowledgeLifecyclePacket(PYTHON_BENCHMARK_LF, { ...CONSENT_OK, [vec]: 'x' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsEventLedgerWindowAndSequencePacket({ ...CONSENT_OK, nested: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );
    await assert.rejects(
      buildMarsEvidenceConflictAndKnowledgeLifecyclePacket(PYTHON_BENCHMARK_LF, {
        ...CONSENT_OK,
        nested: [[['ok', vec]]],
      }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );

    const lPoisonKey = { ...clone(LEDGER_OBJ), [vec]: false };
    assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket(await reSignContract(lPoisonKey)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
    const cPoisonKey = { ...clone(CONFLICT_OBJ), [vec]: false };
    assert.deepEqual(await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(await reSignContract(cPoisonKey)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
    const lPoisonVal = clone(LEDGER_OBJ);
    lPoisonVal.targetSystem = `marker-${vec}`;
    assert.deepEqual(await verifyMarsEventLedgerWindowAndSequencePacket(await reSignContract(lPoisonVal)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_VALUE',
    });
    const cPoisonVal = clone(CONFLICT_OBJ);
    cPoisonVal.targetSystem = `marker-${vec}`;
    assert.deepEqual(await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(await reSignContract(cPoisonVal)), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_VALUE',
    });
  }
});

test('W12 STOP supremacy, consent gate, camelCase/snake_case/NFKD escalation guards, and prototype locks hold on both builders', async () => {
  for (const badConsent of [undefined, {}, { consentGranted: false, humanStopActive: false }, { consentGranted: 'true' }]) {
    await assert.rejects(buildMarsEventLedgerWindowAndSequencePacket(badConsent), /CONSENT_REQUIRED/);
    await assert.rejects(
      buildMarsEvidenceConflictAndKnowledgeLifecyclePacket(PYTHON_BENCHMARK_LF, badConsent),
      /CONSENT_REQUIRED/,
    );
  }

  for (const stopOpts of [
    { consentGranted: true, humanStopActive: true },
    { consentGranted: false, humanStopActive: true },
    { consentGranted: true, human_stop_active: true },
    { consentGranted: false, human_stop_active: true },
  ]) {
    await assert.rejects(buildMarsEventLedgerWindowAndSequencePacket(stopOpts), /HUMAN_STOP_ACTIVE/);
    await assert.rejects(
      buildMarsEvidenceConflictAndKnowledgeLifecyclePacket(PYTHON_BENCHMARK_LF, stopOpts),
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
    { ...CONSENT_OK, zeroIdCollisions: false },
    { ...CONSENT_OK, zero_id_collisions: false },
  ]) {
    await assert.rejects(
      buildMarsEventLedgerWindowAndSequencePacket(badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
    await assert.rejects(
      buildMarsEvidenceConflictAndKnowledgeLifecyclePacket(PYTHON_BENCHMARK_LF, badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
  }

  const protoOpts = Object.create({ consentGranted: true, humanStopActive: false });
  await assert.rejects(buildMarsEventLedgerWindowAndSequencePacket(protoOpts), /INVALID_OPTIONS/);
  await assert.rejects(
    buildMarsEvidenceConflictAndKnowledgeLifecyclePacket(PYTHON_BENCHMARK_LF, protoOpts),
    /INVALID_OPTIONS/,
  );

  const nullProtoOk = Object.assign(Object.create(null), { consentGranted: true, humanStopActive: false });
  const lOk = await buildMarsEventLedgerWindowAndSequencePacket(nullProtoOk);
  const cOk = await buildMarsEvidenceConflictAndKnowledgeLifecyclePacket(PYTHON_BENCHMARK_LF, nullProtoOk);
  assert.equal((await verifyMarsEventLedgerWindowAndSequencePacket(lOk)).ok, true);
  assert.equal((await verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(cOk)).ok, true);
});

test('W12 unified verifier CLI (16+ contracts), CI workflow, UI wiring, and served JS syntax checks pass cleanly', async () => {
  const report = await verifyAllContracts();
  assert.equal(report.ok, true);
  assert.ok(report.contractCount >= 16);
  assert.deepEqual(report.failures, []);

  const stdout = execFileSync(process.execPath, ['contract/verify-contracts.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, true);
  assert.ok(parsed.contractCount >= 16);
  assert.deepEqual(
    parsed.results.slice(0, 16).map(r => r.file),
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
    ],
  );
  assert.ok(parsed.results.every(r => r.lfOnly && r.underCap && r.reproducible && r.immutableOk && r.verifyOk));

  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const cssSrc = fs.readFileSync(new URL('../style.css', import.meta.url), 'utf8');
  const ciYml = fs.readFileSync(new URL('../.github/workflows/tests.yml', import.meta.url), 'utf8');

  assert.match(
    html,
    /<a href="\.\/contract\/event-ledger-window-and-sequence-packet\.json" target="_blank" rel="noopener noreferrer">/,
  );
  assert.match(
    html,
    /<a href="\.\/contract\/evidence-conflict-and-knowledge-lifecycle-packet\.json" target="_blank" rel="noopener noreferrer">/,
  );
  assert.match(html, /<option\s+value="event-ledger-window">mars\.event-ledger-window-and-sequence-packet\.v1/);
  assert.match(
    html,
    /<option\s+value="evidence-conflict-lifecycle">mars\.evidence-conflict-and-knowledge-lifecycle-packet\.v1/,
  );
  assert.match(html, /(?:16|18|20|22|24|26) VERIFIED STATIC CONTRACTS/);
  assert.doesNotMatch(html, /\bon[a-z]+\s*=/i);

  // Mobile 390x844 overflow protection intact on #export-format select & contract badges/links
  assert.match(cssSrc, /\.contract-field select\{[^}]*max-width:100%[^}]*min-width:0[^}]*text-overflow:ellipsis/);
  assert.match(cssSrc, /\.contract-badges \.pill\{[^}]*max-width:100%[^}]*overflow-wrap:anywhere/);

  assert.match(appSrc, /\bbuildMarsEventLedgerWindowAndSequencePacket\b/);
  assert.match(appSrc, /\bbuildMarsEvidenceConflictAndKnowledgeLifecyclePacket\b/);
  assert.match(
    appSrc,
    /format==='event-ledger-window'[\s\S]*buildMarsEventLedgerWindowAndSequencePacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  assert.match(
    appSrc,
    /format==='evidence-conflict-lifecycle'[\s\S]*buildMarsEvidenceConflictAndKnowledgeLifecyclePacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  // exportSummary must remain textContent-only (no innerHTML inside exportSummary)
  const exportFnMatch = appSrc.match(/async function exportSummary\(\)\{[\s\S]*?\n\}/);
  assert.ok(exportFnMatch, 'exportSummary function found');
  assert.doesNotMatch(exportFnMatch[0], /\binnerHTML\b/);

  // Served UI module syntax validation: node --check + vm.Script parse check on module body
  for (const modPath of ['app.mjs', 'engine.mjs', 'summary.mjs', 'contract/wave12-contracts.mjs']) {
    execFileSync(process.execPath, ['--check', modPath], { cwd: REPO_ROOT });
  }
  const appBodyOnly = appSrc.replace(/^\s*import\s[^\n]*\n/gm, '');
  assert.doesNotThrow(() => new vm.Script(appBodyOnly, { filename: 'app.mjs' }));

  assert.match(
    ciYml,
    /node contract\/make-event-ledger-window-and-sequence-packet\.mjs \| diff - contract\/event-ledger-window-and-sequence-packet\.json/,
  );
  assert.match(
    ciYml,
    /node contract\/make-evidence-conflict-and-knowledge-lifecycle-packet\.mjs \| diff - contract\/evidence-conflict-and-knowledge-lifecycle-packet\.json/,
  );
  assert.match(ciYml, /Verify all (?:16|18|20|22|24|26) static JSON contracts/);
  assert.match(ciYml, /node contract\/verify-contracts\.mjs/);
});
