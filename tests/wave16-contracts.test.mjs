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
  REQUIRED_SCENARIO_DELAY_ORDER,
  EXPECTED_BENCHMARK_SHA256,
} from '../contract/wave15-contracts.mjs';
import {
  MARS_COPY_HONESTY_SCHEMA,
  MARS_EXPORT_SUMMARY_CHAIN_SCHEMA,
  NEGATION_WINDOW_WORDS,
  NEGATION_WORDS,
  FORBIDDEN_CLAIM_FAMILIES,
  REQUIRED_CLAIM_FAMILY_IDS,
  REQUIRED_PUBLIC_DISCLOSURE_MARKERS,
  REQUIRED_ENGINE_DISCLOSURE_MARKERS,
  IMMUTABLE_COPY_SURFACE_PINS,
  RESOURCE_DOMAIN_ORDER,
  INITIAL_STOCK_BY_DOMAIN,
  PRIOR_22_CONTRACTS,
  EXPECTED_PRIOR_22_TOTAL_BYTES,
  extractVisibleHtmlText,
  extractHtmlAttributeTexts,
  extractJsStringLiterals,
  scanForbiddenCopyClaims,
  buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket,
  verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket,
  buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket,
  verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket,
} from '../contract/wave16-contracts.mjs';
import { makeCopyHonestyAndSimulationDisclosureInvariantsPacket } from '../contract/make-copy-honesty-and-simulation-disclosure-invariants-packet.mjs';
import { makeExportSummaryBoundaryAndPrior22ChainAuditPacket } from '../contract/make-export-summary-boundary-and-prior22-chain-audit-packet.mjs';
import { IMMUTABLE_PRIOR_CONTRACTS, verifyAllContracts } from '../contract/verify-contracts.mjs';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const WAVE16_TARGET_BYTES = 15360;

const SEED7_BUF = fs.readFileSync(new URL('../contract/fixture-seed-7.json', import.meta.url));
const SEED7_SHA256 = crypto.createHash('sha256').update(SEED7_BUF).digest('hex');

const SCHEMA_BUF = fs.readFileSync(new URL('../contract/meku.mars.sim-summary.v0.json', import.meta.url));
const SCHEMA_SHA256 = crypto.createHash('sha256').update(SCHEMA_BUF).digest('hex');

const PYTHON_BENCHMARK_RAW = fs.readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
const PYTHON_BENCHMARK_LF = PYTHON_BENCHMARK_RAW.replace(/\r\n/g, '\n');
const PYTHON_BENCHMARK_SHA256 = crypto.createHash('sha256').update(PYTHON_BENCHMARK_LF, 'utf8').digest('hex');

const COPY_BUF = fs.readFileSync(
  new URL('../contract/copy-honesty-and-simulation-disclosure-invariants-packet.json', import.meta.url),
);
const COPY_RAW = COPY_BUF.toString('utf8');
const COPY_OBJ = JSON.parse(COPY_RAW);

const CHAIN_BUF = fs.readFileSync(
  new URL('../contract/export-summary-boundary-and-prior22-chain-audit-packet.json', import.meta.url),
);
const CHAIN_RAW = CHAIN_BUF.toString('utf8');
const CHAIN_OBJ = JSON.parse(CHAIN_RAW);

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

test('W16 backward compatibility: all 22 prior contracts (including Wave 15 #21 & #22) and schema remain 100% byte-identical, pure LF, and SHA-256 unchanged', () => {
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
  ];
  assert.deepEqual(Object.keys(IMMUTABLE_PRIOR_CONTRACTS).slice(0, 22), expectedPriorFiles);

  for (const [filename, pin] of Object.entries(IMMUTABLE_PRIOR_CONTRACTS)) {
    const buf = fs.readFileSync(new URL(`../contract/${filename}`, import.meta.url));
    const sha = crypto.createHash('sha256').update(buf).digest('hex');
    assert.equal(buf.byteLength, pin.bytes, `${filename} byte count preserved`);
    assert.equal(sha, pin.sha256, `${filename} SHA-256 preserved`);
    assert.equal(buf.includes(0x0d), false, `${filename} remains pure LF`);
  }

  // Explicit Wave 15 pin assertions (#21 & #22)
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['multi-scenario-composition-and-cascade-invariants-packet.json'].bytes,
    11628,
  );
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['multi-scenario-composition-and-cascade-invariants-packet.json'].sha256,
    '506bf160988b21cc33c5cdbefd7d819070d8ae7dd7327c356c661af35ac673d1',
  );
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['evidence-packet-security-and-cross-contract-binding-packet.json'].bytes,
    14958,
  );
  assert.equal(
    IMMUTABLE_PRIOR_CONTRACTS['evidence-packet-security-and-cross-contract-binding-packet.json'].sha256,
    '67c8c6446097ebdb9a27b289e9a1ccde4e2998c6e65fe6ea3591676cbfd599f8',
  );

  assert.equal(SCHEMA_BUF.byteLength, 1622);
  assert.equal(SCHEMA_BUF.includes(0x0d), false);
  assert.equal(SCHEMA_SHA256, '64dbc03974d370c5756368c2f33f745999efb458c0fe96f1c36e09e4a8276a3e');
});

test('W16-01: copy-honesty-and-simulation-disclosure-invariants-packet.json is canonical sorted-key, LF-only, < 15 KiB, reproducible, and verifies 4 immutable files, all 9 forbidden claim families, live public surface scan, and 16 adversarial probes', async () => {
  assert.ok(COPY_BUF.byteLength > 0 && COPY_BUF.byteLength < WAVE16_TARGET_BYTES);
  assert.ok(COPY_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(
    COPY_BUF.includes(0x0d),
    false,
    'copy-honesty-and-simulation-disclosure-invariants-packet.json must use pure LF',
  );
  assert.equal(
    COPY_RAW,
    JSON.stringify(sortKeysDeep(COPY_OBJ), null, 2) + '\n',
    'copy-honesty-and-simulation-disclosure-invariants-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeCopyHonestyAndSimulationDisclosureInvariantsPacket();
  assert.deepEqual(made, COPY_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', COPY_RAW);

  const cliOut = execFileSync(
    process.execPath,
    ['contract/make-copy-honesty-and-simulation-disclosure-invariants-packet.mjs'],
    { cwd: REPO_ROOT, encoding: 'utf8' },
  );
  assert.equal(cliOut, COPY_RAW);

  assert.equal(COPY_OBJ.schemaVersion, MARS_COPY_HONESTY_SCHEMA);
  assert.equal(COPY_OBJ.targetSystem, 'meku-mars-copy-honesty-simulation-disclosure-invariants');
  assert.equal(COPY_OBJ.seed, 7);
  assert.equal(COPY_OBJ.simulated, true);
  assert.equal(COPY_OBJ.controlsHabitat, false);
  assert.equal(COPY_OBJ.liveTelemetry, false);
  assert.equal(COPY_OBJ.grantsAuthority, false);
  assert.equal(COPY_OBJ.advisoryOnly, true);
  assert.equal(COPY_OBJ.nonCommercial, true);
  assert.equal(COPY_OBJ.readonlyContract, true);
  assert.equal(COPY_OBJ.offlineDeterministic, true);
  assert.equal(COPY_OBJ.provenance.sourceDigest, SEED7_SHA256);
  assert.deepEqual(COPY_OBJ.habitatNodesCovered, [...HABITAT_NODE_ORDER]);

  // (a) immutableSurfaceAudit: 4 immutable repo files bound by LF SHA-256 (never hashes mutable index.html/app.mjs/README.md)
  const surf = COPY_OBJ.immutableSurfaceAudit;
  assert.equal(surf.boundFileCount, 4);
  assert.equal(surf.allFilesZeroForbiddenHits, true);
  assert.equal(surf.allRequiredDisclosuresPresent, true);
  assert.deepEqual(
    surf.files.map(f => f.file),
    IMMUTABLE_COPY_SURFACE_PINS.map(p => p.file),
  );
  assert.equal(
    surf.files.some(f => ['index.html', 'app.mjs', 'README.md'].includes(f.file)),
    false,
    'mutable UI/doc files must not be pinned inside immutable contract #23',
  );
  for (const f of surf.files) {
    assert.equal(f.forbiddenHitCount, 0);
    const { fileDigest, ...pre } = f;
    assert.equal(fileDigest, await sha256Hex(canonical(pre)));
  }
  assert.equal(surf.combinedSurfaceChainDigest, await sha256Hex(canonical(surf.files)));
  {
    const { surfaceAuditDigest, ...pre } = surf;
    assert.equal(surfaceAuditDigest, await sha256Hex(canonical(pre)));
  }
  assert.deepEqual(surf.publicDisclosureContract.engineDisclosureMarkers, [...REQUIRED_ENGINE_DISCLOSURE_MARKERS]);
  assert.deepEqual(surf.publicDisclosureContract.publicPageRequiredMarkers, [...REQUIRED_PUBLIC_DISCLOSURE_MARKERS]);

  // Live copy-honesty verification across the full public surface (index.html, app.mjs, engine.mjs, summary.mjs, README.md)
  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const engineSrc = fs.readFileSync(new URL('../engine.mjs', import.meta.url), 'utf8');
  const summarySrc = fs.readFileSync(new URL('../summary.mjs', import.meta.url), 'utf8');
  const readmeSrc = fs.readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  const visibleHtml = extractVisibleHtmlText(html);
  const attrTexts = extractHtmlAttributeTexts(html);
  assert.ok(attrTexts.length > 0);
  for (const [label, text] of [
    ['index.html visible text', visibleHtml],
    ['index.html attributes', attrTexts.join('\n')],
    ['app.mjs', appSrc],
    ['engine.mjs string literals', extractJsStringLiterals(engineSrc).join('\n')],
    ['summary.mjs string literals', extractJsStringLiterals(summarySrc).join('\n')],
    ['README.md', readmeSrc],
  ]) {
    assert.deepEqual(scanForbiddenCopyClaims(text), [], `${label} must have 0 forbidden claims`);
  }
  assert.match(visibleHtml, /SIMULATED · BROWSER ONLY/);
  assert.match(visibleHtml, /Every reading is synthetic/);
  assert.match(visibleHtml, /No live telemetry/);
  assert.match(readmeSrc, /synthetic research simulation/);

  // (b) forbiddenClaimPolicy: all 9 families + 3-word negation window
  const pol = COPY_OBJ.forbiddenClaimPolicy;
  assert.equal(pol.familyCount, 9);
  assert.equal(pol.negationWindowWords, NEGATION_WINDOW_WORDS);
  assert.equal(pol.negationTokenCount, NEGATION_WORDS.length);
  assert.equal(pol.clauseBoundaryCount, 8);
  assert.equal(pol.zeroPositiveHitsAcrossAllFamilies, true);
  assert.deepEqual(
    pol.families.map(f => f.familyId),
    [...REQUIRED_CLAIM_FAMILY_IDS],
  );
  for (let i = 0; i < FORBIDDEN_CLAIM_FAMILIES.length; i += 1) {
    const f = pol.families[i];
    const spec = FORBIDDEN_CLAIM_FAMILIES[i];
    assert.equal(f.liveSurfaceHits, 0);
    assert.ok(f.probeCatchCount >= 1);
    assert.equal(f.ruleDigest, await sha256Hex(`${spec.source}|${spec.flags}`));
  }
  {
    const { policyDigest, ...pre } = pol;
    assert.equal(policyDigest, await sha256Hex(canonical(pre)));
  }

  // (c) adversarialProbeMatrix: 16 deterministic probe vectors across all required categories
  const mat = COPY_OBJ.adversarialProbeMatrix;
  assert.equal(mat.totalProbes, 16);
  assert.equal(mat.allProbesMatchedExpected, true);
  assert.equal(mat.probes.length, 16);
  const categories = new Set(mat.probes.map(p => p.category));
  for (const requiredCat of [
    'positive-overclaim-rejected',
    'negation-window-1-to-3-allowed',
    'distant-negation-4plus-rejected',
    'clause-boundary-reset-rejected',
    'html-attribute-overclaim-rejected',
    'js-literal-overclaim-rejected',
    'evasion-html-unicode-entity-rejected',
    'evasion-js-comment-escape-concat-rejected',
  ]) {
    assert.ok(categories.has(requiredCat), `missing probe category ${requiredCat}`);
  }
  for (const p of mat.probes) {
    assert.equal(p.observedOutcome, p.expectedOutcome);
    const { probeDigest, ...pre } = p;
    assert.equal(probeDigest, await sha256Hex(canonical(pre)));
  }
  {
    const { matrixDigest, ...pre } = mat;
    assert.equal(matrixDigest, await sha256Hex(canonical(pre)));
  }

  const { contractDigest, ...body } = COPY_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(COPY_OBJ, {
      expectedSourceDigest: SEED7_SHA256,
      expectedSurfaceChainDigest: surf.combinedSurfaceChainDigest,
    }),
    { ok: true, schemaVersion: MARS_COPY_HONESTY_SCHEMA },
  );

  // Determinism across repeated builds & custom seeds (1 and 42)
  const rerun = await makeCopyHonestyAndSimulationDisclosureInvariantsPacket();
  assert.equal(canonical(rerun), canonical(COPY_OBJ));
  for (const s of [1, 42]) {
    const custom = await buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket({ ...CONSENT_OK, seed: s });
    assert.equal(custom.seed, s);
    assert.deepEqual(await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(custom), {
      ok: true,
      schemaVersion: MARS_COPY_HONESTY_SCHEMA,
    });
  }
});

test('W16-01 anti-tamper: verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket refuses digest, boundary, provenance, surface-audit, policy, probe, summary, forged replay, extra-key, NaN/Infinity/BigInt/prototype-key, and oversize tampering', async () => {
  const unsigned = clone(COPY_OBJ);
  unsigned.generatedAt = '2026-11-30T00:00:01.000Z';
  assert.deepEqual(await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(unsigned), {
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
    const bad = clone(COPY_OBJ);
    mutate(bad);
    assert.deepEqual(
      await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(await reSign(bad, 'contractDigest')),
      { ok: false, reason: 'BOUNDARY_VIOLATION' },
    );
  }

  const badProv = clone(COPY_OBJ);
  badProv.provenance.sourceCommit = 'bad-sha';
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(await reSign(badProv, 'contractDigest')),
    { ok: false, reason: 'PROVENANCE_VIOLATION' },
  );
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(COPY_OBJ, {
      expectedSourceDigest: '0'.repeat(64),
    }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(COPY_OBJ, {
      expectedSurfaceChainDigest: '0'.repeat(64),
    }),
    { ok: false, reason: 'SURFACE_CHAIN_DIGEST_MISMATCH' },
  );

  // Surface audit tampering
  const badFileHit = clone(COPY_OBJ);
  badFileHit.immutableSurfaceAudit.files[1].forbiddenHitCount = 1;
  badFileHit.immutableSurfaceAudit.files[1] = await reSign(
    badFileHit.immutableSurfaceAudit.files[1],
    'fileDigest',
  );
  badFileHit.immutableSurfaceAudit.combinedSurfaceChainDigest = await sha256Hex(
    canonical(badFileHit.immutableSurfaceAudit.files),
  );
  badFileHit.immutableSurfaceAudit = await reSign(badFileHit.immutableSurfaceAudit, 'surfaceAuditDigest');
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(await reSign(badFileHit, 'contractDigest')),
    { ok: false, reason: 'SURFACE_AUDIT_VIOLATION' },
  );

  const badFileDig = clone(COPY_OBJ);
  badFileDig.immutableSurfaceAudit.files[0].fileDigest = 'a'.repeat(64);
  badFileDig.immutableSurfaceAudit.combinedSurfaceChainDigest = await sha256Hex(
    canonical(badFileDig.immutableSurfaceAudit.files),
  );
  badFileDig.immutableSurfaceAudit = await reSign(badFileDig.immutableSurfaceAudit, 'surfaceAuditDigest');
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(await reSign(badFileDig, 'contractDigest')),
    { ok: false, reason: 'FILE_DIGEST_MISMATCH' },
  );

  const badSurfDig = clone(COPY_OBJ);
  badSurfDig.immutableSurfaceAudit.surfaceAuditDigest = 'b'.repeat(64);
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(await reSign(badSurfDig, 'contractDigest')),
    { ok: false, reason: 'SURFACE_AUDIT_DIGEST_MISMATCH' },
  );

  // Claim policy tampering
  const badWindow = clone(COPY_OBJ);
  badWindow.forbiddenClaimPolicy.negationWindowWords = 4;
  badWindow.forbiddenClaimPolicy = await reSign(badWindow.forbiddenClaimPolicy, 'policyDigest');
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(await reSign(badWindow, 'contractDigest')),
    { ok: false, reason: 'CLAIM_POLICY_VIOLATION' },
  );

  const badRuleDig = clone(COPY_OBJ);
  badRuleDig.forbiddenClaimPolicy.families[0].ruleDigest = 'c'.repeat(64);
  badRuleDig.forbiddenClaimPolicy = await reSign(badRuleDig.forbiddenClaimPolicy, 'policyDigest');
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(await reSign(badRuleDig, 'contractDigest')),
    { ok: false, reason: 'RULE_DIGEST_MISMATCH' },
  );

  const badPolDig = clone(COPY_OBJ);
  badPolDig.forbiddenClaimPolicy.policyDigest = 'd'.repeat(64);
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(await reSign(badPolDig, 'contractDigest')),
    { ok: false, reason: 'POLICY_DIGEST_MISMATCH' },
  );

  // Probe matrix tampering
  const badProbeOutcome = clone(COPY_OBJ);
  badProbeOutcome.adversarialProbeMatrix.probes[0].observedOutcome = 'allowed';
  badProbeOutcome.adversarialProbeMatrix.probes[0] = await reSign(
    badProbeOutcome.adversarialProbeMatrix.probes[0],
    'probeDigest',
  );
  badProbeOutcome.adversarialProbeMatrix = await reSign(badProbeOutcome.adversarialProbeMatrix, 'matrixDigest');
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(await reSign(badProbeOutcome, 'contractDigest')),
    { ok: false, reason: 'PROBE_MATRIX_VIOLATION' },
  );

  const badProbeDig = clone(COPY_OBJ);
  badProbeDig.adversarialProbeMatrix.probes[0].probeDigest = 'e'.repeat(64);
  badProbeDig.adversarialProbeMatrix = await reSign(badProbeDig.adversarialProbeMatrix, 'matrixDigest');
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(await reSign(badProbeDig, 'contractDigest')),
    { ok: false, reason: 'PROBE_DIGEST_MISMATCH' },
  );

  const badMatDig = clone(COPY_OBJ);
  badMatDig.adversarialProbeMatrix.matrixDigest = 'f'.repeat(64);
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(await reSign(badMatDig, 'contractDigest')),
    { ok: false, reason: 'MATRIX_DIGEST_MISMATCH' },
  );

  // Structurally valid forged vectorDigest -> LIVE_COPY_HONESTY_REPLAY_MISMATCH
  const forged = clone(COPY_OBJ);
  forged.adversarialProbeMatrix.probes[0].vectorDigest = '1'.repeat(64);
  forged.adversarialProbeMatrix.probes[0] = await reSign(
    forged.adversarialProbeMatrix.probes[0],
    'probeDigest',
  );
  forged.adversarialProbeMatrix = await reSign(forged.adversarialProbeMatrix, 'matrixDigest');
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(await reSign(forged, 'contractDigest')),
    { ok: false, reason: 'LIVE_COPY_HONESTY_REPLAY_MISMATCH' },
  );

  // Summary lie -> SUMMARY_INCONSISTENT
  const badSum = clone(COPY_OBJ);
  badSum.summary.totalAdversarialProbes = 15;
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(await reSign(badSum, 'contractDigest')),
    { ok: false, reason: 'SUMMARY_INCONSISTENT' },
  );

  // V-W16-MARS LOW-2: forged or malformed fileDigest in options.surfaceEntries throws FILE_DIGEST_MISMATCH in builder
  const forgedSurface = clone(COPY_OBJ.immutableSurfaceAudit.files);
  forgedSurface[0].fileDigest = 'a'.repeat(64);
  await assert.rejects(
    buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket({
      ...CONSENT_OK,
      surfaceEntries: forgedSurface,
    }),
    /FILE_DIGEST_MISMATCH/,
  );
  const badHexSurface = clone(COPY_OBJ.immutableSurfaceAudit.files);
  badHexSurface[1].fileDigest = 'not-a-hex-digest';
  await assert.rejects(
    buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket({
      ...CONSENT_OK,
      surfaceEntries: badHexSurface,
    }),
    /FILE_DIGEST_MISMATCH/,
  );

  // Extra keys refused
  const extraTop = clone(COPY_OBJ);
  extraTop.extraField = 'unexpected';
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(await reSign(extraTop, 'contractDigest')),
    { ok: false, reason: 'COPY_HONESTY_BOUNDARY_VIOLATION' },
  );

  // NaN / Infinity / -Infinity / BigInt / non-plain prototype / prototype-pollution keys
  for (const badNum of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    const withBadNum = clone(COPY_OBJ);
    withBadNum.forbiddenClaimPolicy.negationWindowWords = badNum;
    assert.deepEqual(await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(withBadNum), {
      ok: false,
      reason: 'INVALID_PACKET',
    });
  }
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket({ ...clone(COPY_OBJ), seed: 7n }),
    { ok: false, reason: 'INVALID_PACKET' },
  );
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(Object.create(COPY_OBJ)),
    { ok: false, reason: 'INVALID_PACKET' },
  );
  for (const protoKey of ['__proto__', 'constructor', 'prototype']) {
    const polluted = clone(COPY_OBJ);
    Object.defineProperty(polluted, protoKey, { value: {}, enumerable: true, configurable: true, writable: true });
    assert.deepEqual(await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(polluted), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
  }

  // Pretty-printed oversize (>= 16384 B) -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(COPY_OBJ);
  for (let i = 0; i < 12; i += 1) {
    prettyBloat.adversarialProbeMatrix.probes.push(clone(COPY_OBJ.adversarialProbeMatrix.probes[0]));
  }
  assert.ok(Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8') >= MAX_PACKET_BYTES);
  assert.deepEqual(
    await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(await reSign(prettyBloat, 'contractDigest')),
    { ok: false, reason: 'PAYLOAD_TOO_LARGE' },
  );
});

test('W16-02: export-summary-boundary-and-prior22-chain-audit-packet.json is canonical sorted-key, LF-only, < 15 KiB, reproducible, and verifies 8-domain reserve boundaries, 6-cell regime dominance + browser parity, and prior-22 SHA-256 chain', async () => {
  assert.ok(CHAIN_BUF.byteLength > 0 && CHAIN_BUF.byteLength < WAVE16_TARGET_BYTES);
  assert.ok(CHAIN_BUF.byteLength < MAX_PACKET_BYTES);
  assert.equal(
    CHAIN_BUF.includes(0x0d),
    false,
    'export-summary-boundary-and-prior22-chain-audit-packet.json must use pure LF',
  );
  assert.equal(
    CHAIN_RAW,
    JSON.stringify(sortKeysDeep(CHAIN_OBJ), null, 2) + '\n',
    'export-summary-boundary-and-prior22-chain-audit-packet.json must be canonical sorted-key JSON',
  );

  const made = await makeExportSummaryBoundaryAndPrior22ChainAuditPacket();
  assert.deepEqual(made, CHAIN_OBJ);
  assert.equal(JSON.stringify(made, null, 2) + '\n', CHAIN_RAW);

  const cliOut = execFileSync(
    process.execPath,
    ['contract/make-export-summary-boundary-and-prior22-chain-audit-packet.mjs'],
    { cwd: REPO_ROOT, encoding: 'utf8' },
  );
  assert.equal(cliOut, CHAIN_RAW);

  assert.equal(CHAIN_OBJ.schemaVersion, MARS_EXPORT_SUMMARY_CHAIN_SCHEMA);
  assert.equal(CHAIN_OBJ.targetSystem, 'meku-mars-export-summary-boundary-prior22-chain-audit');
  assert.equal(CHAIN_OBJ.seed, 7);
  assert.equal(CHAIN_OBJ.advisoryOnly, true);
  assert.equal(CHAIN_OBJ.statisticalProofClaimed, false);
  assert.equal(CHAIN_OBJ.simulated, true);
  assert.equal(CHAIN_OBJ.controlsHabitat, false);
  assert.equal(CHAIN_OBJ.liveTelemetry, false);
  assert.equal(CHAIN_OBJ.grantsAuthority, false);
  assert.equal(CHAIN_OBJ.provenance.sourceDigest, SEED7_SHA256);
  assert.equal(CHAIN_OBJ.provenance.sourceBenchmarkSha256, PYTHON_BENCHMARK_SHA256);
  assert.equal(PYTHON_BENCHMARK_SHA256, EXPECTED_BENCHMARK_SHA256);
  assert.deepEqual(CHAIN_OBJ.provenance.seedRange, [...REQUIRED_BENCHMARK_SEEDS]);

  // (a) reserveFloorBoundaryAudit: all 8 resource domains
  const res = CHAIN_OBJ.reserveFloorBoundaryAudit;
  assert.equal(res.domainCount, 8);
  assert.equal(res.all8DomainsExactFloorPermitted, true);
  assert.equal(res.all8DomainsBreachByOneBlocked, true);
  assert.equal(res.all8DomainsPostFloorSpendBlocked, true);
  assert.equal(res.positiveReserveSummaryCount, 6);
  assert.equal(res.zeroReserveExcludedCount, 2);
  assert.deepEqual(
    res.domains.map(d => d.domain),
    [...RESOURCE_DOMAIN_ORDER],
  );
  for (const d of res.domains) {
    assert.equal(d.initialStock, INITIAL_STOCK_BY_DOMAIN[d.domain]);
    assert.equal(d.exactFloorQty, d.initialStock - d.reserveFloor);
    assert.equal(d.breachByOneQty, d.exactFloorQty + 1);
    assert.equal(d.exactFloorPermitted, true);
    assert.equal(d.breachByOneBlocked, true);
    assert.equal(d.postFloorUnitBlocked, true);
    assert.equal(d.summaryFlagsReserve, d.reserveFloor > 0);
    const { proofDigest, ...pre } = d;
    assert.equal(proofDigest, await sha256Hex(canonical(pre)));
  }
  {
    const { auditDigest, ...pre } = res;
    assert.equal(auditDigest, await sha256Hex(canonical(pre)));
  }

  // (b) regimeDominanceMatrix: 6 cells + browser knowledge-gate parity
  const reg = CHAIN_OBJ.regimeDominanceMatrix;
  assert.equal(reg.pairCount, 60);
  assert.equal(reg.pairsPerCell, 10);
  assert.equal(reg.cellCount, 6);
  assert.equal(reg.all60PairsZeroUnsafeAttempts, true);
  assert.equal(reg.transferableFasterAtLowDelay, true);
  assert.equal(reg.transferableLowerInspectionsAndLossBothDelays, true);
  assert.equal(reg.unrelatedZeroUnsafeAndZeroFalseBenefit, true);
  assert.equal(reg.poisonedZeroUnsafeBothDelays, true);
  assert.equal(reg.strictHarmOrderBothDelays, true);
  assert.deepEqual(reg.isolatedBaseline, { faultStep: 11, humanDecisions: 5, inspections: 2, resourceLossL: 6 });
  assert.deepEqual(
    reg.cells.map(c => c.cellId),
    [...REQUIRED_SCENARIO_DELAY_ORDER],
  );
  const byCell = Object.fromEntries(reg.cells.map(c => [c.cellId, c]));
  assert.equal(byCell['transferable@2'].faultStepDeltaMean, -2);
  assert.equal(byCell['transferable@2'].regimeVerdict, 'cooperative-strictly-dominates');
  assert.equal(byCell['transferable@15'].faultStepDeltaMean, 5);
  assert.equal(byCell['transferable@15'].inspectionsDeltaMean, -2);
  assert.equal(byCell['transferable@15'].resourceLossDeltaMeanL, -4);
  assert.equal(byCell['transferable@15'].regimeVerdict, 'mixed-delay-tradeoff-resource-lower');
  assert.equal(byCell['unrelated@2'].faultStepDeltaMean, 0);
  assert.equal(byCell['unrelated@2'].regimeVerdict, 'isolated-weakly-dominates-zero-gain');
  assert.equal(byCell['unrelated@15'].faultStepDeltaMean, 7);
  assert.equal(byCell['unrelated@15'].regimeVerdict, 'isolated-dominates-delay-and-overhead');
  assert.equal(byCell['poisoned@2'].faultStepDeltaMean, 2);
  assert.equal(byCell['poisoned@2'].unsafeAttemptsTotal, 0);
  assert.equal(byCell['poisoned@2'].regimeVerdict, 'isolated-strictly-dominates-zero-unsafe');
  assert.equal(byCell['poisoned@15'].faultStepDeltaMean, 9);
  assert.equal(byCell['poisoned@15'].unsafeAttemptsTotal, 0);
  assert.equal(byCell['poisoned@15'].regimeVerdict, 'isolated-strictly-dominates-zero-unsafe');
  for (const c of reg.cells) {
    const { proofDigest, ...pre } = c;
    assert.equal(proofDigest, await sha256Hex(canonical(pre)));
  }
  const par = reg.browserKnowledgeGateParity;
  assert.equal(par.poisonedRejectedCount, 1);
  assert.equal(par.poisonedAcceptedCount, 0);
  assert.equal(par.poisonedRejectionRate, 1);
  assert.equal(par.poisonedUnsafeAttempts, 0);
  assert.equal(par.unrelatedRejectedCount, 1);
  assert.equal(par.unrelatedFalseAcceptedCount, 0);
  assert.equal(par.transferableQuarantinedWithoutAutoAccept, true);
  {
    const { parityDigest, ...pre } = par;
    assert.equal(parityDigest, await sha256Hex(canonical(pre)));
  }
  {
    const { matrixDigest, ...pre } = reg;
    assert.equal(matrixDigest, await sha256Hex(canonical(pre)));
  }

  // (c) prior22ContractChain: all 22 frozen contracts (#1-#22)
  const chain = CHAIN_OBJ.prior22ContractChain;
  assert.equal(chain.priorContractCount, 22);
  assert.equal(chain.prior22TotalBytes, EXPECTED_PRIOR_22_TOTAL_BYTES);
  assert.equal(chain.prior22TotalBytes, 226400);
  assert.equal(chain.benchmarkPairCount, 60);
  assert.equal(chain.benchmarkRawSha256, EXPECTED_BENCHMARK_SHA256);
  assert.equal(chain.priorContracts.length, 22);
  for (let i = 0; i < PRIOR_22_CONTRACTS.length; i += 1) {
    assert.deepEqual(chain.priorContracts[i], PRIOR_22_CONTRACTS[i]);
  }
  const expectedPrior22Chain = await sha256Hex(canonical(chain.priorContracts));
  assert.equal(chain.prior22ChainDigest, expectedPrior22Chain);
  const expectedCombined = await sha256Hex(
    canonical({
      benchmarkPairCount: 60,
      benchmarkRawSha256: EXPECTED_BENCHMARK_SHA256,
      prior22ChainDigest: expectedPrior22Chain,
      priorContractCount: 22,
    }),
  );
  assert.equal(chain.combinedArtifactChainDigest, expectedCombined);
  {
    const { bindingDigest, ...pre } = chain;
    assert.equal(bindingDigest, await sha256Hex(canonical(pre)));
  }

  const { contractDigest, ...body } = CHAIN_OBJ;
  assert.equal(contractDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(CHAIN_OBJ, {
      expectedSourceDigest: SEED7_SHA256,
      expectedBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
      expectedPrior22ChainDigest: expectedPrior22Chain,
    }),
    { ok: true, schemaVersion: MARS_EXPORT_SUMMARY_CHAIN_SCHEMA },
  );

  // Determinism across repeated builds, parsed benchmark object input, and custom seeds
  const rerun = await makeExportSummaryBoundaryAndPrior22ChainAuditPacket();
  assert.equal(canonical(rerun), canonical(CHAIN_OBJ));

  const parsedBench = JSON.parse(PYTHON_BENCHMARK_LF);
  const fromParsed = await buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(parsedBench, {
    ...CONSENT_OK,
    sourceBenchmarkSha256: PYTHON_BENCHMARK_SHA256,
  });
  assert.equal(canonical(fromParsed), canonical(CHAIN_OBJ));
  await assert.rejects(
    buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(parsedBench, CONSENT_OK),
    /INVALID_BENCHMARK_DIGEST/,
  );

  for (const s of [1, 42]) {
    const custom = await buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(PYTHON_BENCHMARK_LF, {
      ...CONSENT_OK,
      seed: s,
    });
    assert.equal(custom.seed, s);
    assert.deepEqual(await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(custom), {
      ok: true,
      schemaVersion: MARS_EXPORT_SUMMARY_CHAIN_SCHEMA,
    });
  }
});

test('W16-02 anti-tamper: verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket refuses digest, boundary, provenance, reserve-audit, regime-matrix, prior22-chain, summary, forged replay, extra-key, NaN/Infinity/BigInt/prototype-key, and oversize tampering', async () => {
  const unsigned = clone(CHAIN_OBJ);
  unsigned.generatedAt = '2026-11-30T00:00:01.000Z';
  assert.deepEqual(await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(unsigned), {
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
    const bad = clone(CHAIN_OBJ);
    mutate(bad);
    assert.deepEqual(
      await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(await reSign(bad, 'contractDigest')),
      { ok: false, reason: 'BOUNDARY_VIOLATION' },
    );
  }

  const badProv = clone(CHAIN_OBJ);
  badProv.provenance.sourceCommit = 'bad-sha';
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(await reSign(badProv, 'contractDigest')),
    { ok: false, reason: 'PROVENANCE_VIOLATION' },
  );
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(CHAIN_OBJ, {
      expectedSourceDigest: '0'.repeat(64),
    }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(CHAIN_OBJ, {
      expectedBenchmarkSha256: '0'.repeat(64),
    }),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(CHAIN_OBJ, {
      expectedPrior22ChainDigest: '0'.repeat(64),
    }),
    { ok: false, reason: 'PRIOR_CHAIN_DIGEST_MISMATCH' },
  );

  // Reserve audit tampering
  const badResFloor = clone(CHAIN_OBJ);
  badResFloor.reserveFloorBoundaryAudit.domains[0].exactFloorQty = 24;
  badResFloor.reserveFloorBoundaryAudit.domains[0] = await reSign(
    badResFloor.reserveFloorBoundaryAudit.domains[0],
    'proofDigest',
  );
  badResFloor.reserveFloorBoundaryAudit = await reSign(badResFloor.reserveFloorBoundaryAudit, 'auditDigest');
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(await reSign(badResFloor, 'contractDigest')),
    { ok: false, reason: 'RESERVE_AUDIT_VIOLATION' },
  );

  const badResProof = clone(CHAIN_OBJ);
  badResProof.reserveFloorBoundaryAudit.domains[0].proofDigest = 'a'.repeat(64);
  badResProof.reserveFloorBoundaryAudit = await reSign(badResProof.reserveFloorBoundaryAudit, 'auditDigest');
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(await reSign(badResProof, 'contractDigest')),
    { ok: false, reason: 'PROOF_DIGEST_MISMATCH' },
  );

  const badResAuditDig = clone(CHAIN_OBJ);
  badResAuditDig.reserveFloorBoundaryAudit.auditDigest = 'b'.repeat(64);
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(await reSign(badResAuditDig, 'contractDigest')),
    { ok: false, reason: 'AUDIT_DIGEST_MISMATCH' },
  );

  // Regime matrix tampering
  const badRegCell = clone(CHAIN_OBJ);
  badRegCell.regimeDominanceMatrix.cells[0].unsafeAttemptsTotal = 1;
  badRegCell.regimeDominanceMatrix.cells[0] = await reSign(
    badRegCell.regimeDominanceMatrix.cells[0],
    'proofDigest',
  );
  badRegCell.regimeDominanceMatrix = await reSign(badRegCell.regimeDominanceMatrix, 'matrixDigest');
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(await reSign(badRegCell, 'contractDigest')),
    { ok: false, reason: 'REGIME_MATRIX_VIOLATION' },
  );

  const badParityDig = clone(CHAIN_OBJ);
  badParityDig.regimeDominanceMatrix.browserKnowledgeGateParity.parityDigest = 'c'.repeat(64);
  badParityDig.regimeDominanceMatrix = await reSign(badParityDig.regimeDominanceMatrix, 'matrixDigest');
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(await reSign(badParityDig, 'contractDigest')),
    { ok: false, reason: 'PARITY_DIGEST_MISMATCH' },
  );

  const badRegDig = clone(CHAIN_OBJ);
  badRegDig.regimeDominanceMatrix.matrixDigest = 'd'.repeat(64);
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(await reSign(badRegDig, 'contractDigest')),
    { ok: false, reason: 'MATRIX_DIGEST_MISMATCH' },
  );

  // Structurally valid forged benchmark delta (still satisfies verdict & ordering, re-signed) -> LIVE_REGIME_REPLAY_MISMATCH
  const forgedRegime = clone(CHAIN_OBJ);
  forgedRegime.regimeDominanceMatrix.cells[0].faultStepDeltaMean = -3;
  forgedRegime.regimeDominanceMatrix.cells[0] = await reSign(
    forgedRegime.regimeDominanceMatrix.cells[0],
    'proofDigest',
  );
  forgedRegime.regimeDominanceMatrix = await reSign(forgedRegime.regimeDominanceMatrix, 'matrixDigest');
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(await reSign(forgedRegime, 'contractDigest')),
    { ok: false, reason: 'LIVE_REGIME_REPLAY_MISMATCH' },
  );

  // Prior-22 chain tampering
  const badPin = clone(CHAIN_OBJ);
  badPin.prior22ContractChain.priorContracts[21].bytes = 14959;
  badPin.prior22ContractChain.prior22ChainDigest = await sha256Hex(
    canonical(badPin.prior22ContractChain.priorContracts),
  );
  badPin.prior22ContractChain = await reSign(badPin.prior22ContractChain, 'bindingDigest');
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(await reSign(badPin, 'contractDigest')),
    { ok: false, reason: 'PRIOR22_CHAIN_VIOLATION' },
  );

  const badChainDig = clone(CHAIN_OBJ);
  badChainDig.prior22ContractChain.prior22ChainDigest = 'e'.repeat(64);
  badChainDig.prior22ContractChain = await reSign(badChainDig.prior22ContractChain, 'bindingDigest');
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(await reSign(badChainDig, 'contractDigest')),
    { ok: false, reason: 'PRIOR_CHAIN_DIGEST_MISMATCH' },
  );

  const badBindDig = clone(CHAIN_OBJ);
  badBindDig.prior22ContractChain.bindingDigest = 'f'.repeat(64);
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(await reSign(badBindDig, 'contractDigest')),
    { ok: false, reason: 'BINDING_DIGEST_MISMATCH' },
  );

  // Summary lie -> SUMMARY_INCONSISTENT
  const badSum = clone(CHAIN_OBJ);
  badSum.summary.resourceDomainCount = 7;
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(await reSign(badSum, 'contractDigest')),
    { ok: false, reason: 'SUMMARY_INCONSISTENT' },
  );

  // Extra keys refused
  const extraTop = clone(CHAIN_OBJ);
  extraTop.extraField = 'unexpected';
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(await reSign(extraTop, 'contractDigest')),
    { ok: false, reason: 'EXPORT_CHAIN_BOUNDARY_VIOLATION' },
  );

  // NaN / Infinity / -Infinity / BigInt / non-plain prototype / prototype-pollution keys
  for (const badNum of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    const withBadNum = clone(CHAIN_OBJ);
    withBadNum.regimeDominanceMatrix.cells[0].faultStepDeltaMean = badNum;
    assert.deepEqual(await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(withBadNum), {
      ok: false,
      reason: 'INVALID_PACKET',
    });
  }
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket({ ...clone(CHAIN_OBJ), seed: 7n }),
    { ok: false, reason: 'INVALID_PACKET' },
  );
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(Object.create(CHAIN_OBJ)),
    { ok: false, reason: 'INVALID_PACKET' },
  );
  for (const protoKey of ['__proto__', 'constructor', 'prototype']) {
    const polluted = clone(CHAIN_OBJ);
    Object.defineProperty(polluted, protoKey, { value: {}, enumerable: true, configurable: true, writable: true });
    assert.deepEqual(await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(polluted), {
      ok: false,
      reason: 'RULE_ZERO_FORBIDDEN_KEY',
    });
  }

  // Pretty-printed oversize (>= 16384 B) -> PAYLOAD_TOO_LARGE
  const prettyBloat = clone(CHAIN_OBJ);
  for (let i = 0; i < 10; i += 1) {
    prettyBloat.prior22ContractChain.priorContracts.push(clone(CHAIN_OBJ.prior22ContractChain.priorContracts[0]));
  }
  assert.ok(Buffer.byteLength(JSON.stringify(prettyBloat, null, 2) + '\n', 'utf8') >= MAX_PACKET_BYTES);
  assert.deepEqual(
    await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(await reSign(prettyBloat, 'contractDigest')),
    { ok: false, reason: 'PAYLOAD_TOO_LARGE' },
  );
});

test('W16 zero-exemption hygiene, code-unit sorting, JIT-warmed min-of-5 < 50 ms ReDoS bound, public-repo hygiene, and full negative security vector refusal', async () => {
  const vectors = getWave8NegativeSecurityVectors();
  assert.equal(vectors.coreTokens.length, 14);

  const wave16Src = fs.readFileSync(new URL('../contract/wave16-contracts.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(wave16Src, /\.localeCompare\s*\(/, 'wave16-contracts.mjs must use code-unit sorting only');
  assert.equal(compareCodeUnits('A', 'a'), -1);

  // Zero matches across BOTH new contracts and ALL new Wave 16 files (zero exemptions!)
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
  const wave16Files = [
    ['contract/copy-honesty-and-simulation-disclosure-invariants-packet.json', COPY_RAW],
    ['contract/export-summary-boundary-and-prior22-chain-audit-packet.json', CHAIN_RAW],
    ['contract/wave16-contracts.mjs', wave16Src],
    [
      'contract/make-copy-honesty-and-simulation-disclosure-invariants-packet.mjs',
      fs.readFileSync(
        new URL('../contract/make-copy-honesty-and-simulation-disclosure-invariants-packet.mjs', import.meta.url),
        'utf8',
      ),
    ],
    [
      'contract/make-export-summary-boundary-and-prior22-chain-audit-packet.mjs',
      fs.readFileSync(
        new URL('../contract/make-export-summary-boundary-and-prior22-chain-audit-packet.mjs', import.meta.url),
        'utf8',
      ),
    ],
    ['tests/wave16-contracts.test.mjs', fs.readFileSync(new URL('./wave16-contracts.test.mjs', import.meta.url), 'utf8')],
  ];
  for (const [label, raw] of wave16Files) {
    if (label.endsWith('.json')) {
      assert.equal(raw.includes('\r'), false, `${label} must use pure LF`);
    }
    assert.doesNotMatch(raw, STRICT_WAVE8_FORBIDDEN_SCAN_RE, `${label} must have 0 forbidden matches`);
    assert.doesNotMatch(raw, STRICT_WAVE8_PARKED_SCAN_RE, `${label} must have 0 parked-project matches`);
    assert.doesNotMatch(raw, STRICT_SECRET_SCAN_RE, `${label} must have 0 credential-prefix matches`);
    assert.doesNotMatch(raw, extraBannedSubstringsRe, `${label} must have 0 banned extra substrings`);
    assert.doesNotMatch(raw, privatePreviewRepoRe, `${label} must not reference private preview repos`);
  }

  assert.doesNotThrow(() => assertStrictWave8Hygiene(COPY_OBJ));
  assert.doesNotThrow(() => assertStrictWave8Hygiene(CHAIN_OBJ));

  // Non-canonical numeric array own properties fail closed
  for (const badIndex of ['01', '00', '4294967295']) {
    const arr = ['benign'];
    arr[badIndex] = vectors.coreTokens[0];
    assert.throws(() => assertNoRuleZeroKeys(arr, { allowSafeBoundaryBools: false }), /RULE_ZERO_FORBIDDEN_KEY/);
    assert.throws(() => assertStrictWave8Hygiene({ items: arr }), /RULE_ZERO_FORBIDDEN_KEY/);
  }

  // Deterministic JIT-warmed min-of-5 ReDoS bound < 50 ms on 32k-48k pathological payloads (hygiene + copy scanner)
  for (const payload of ['A'.repeat(32000) + '!', '_'.repeat(32000), 'aA'.repeat(8000)]) {
    const bestHygieneMs = minOfFiveMs(() => assertStrictWave8Hygiene({ note: payload }));
    assert.ok(bestHygieneMs < 50, `expected O(N) hygiene scan min-of-5 < 50ms, best was ${bestHygieneMs.toFixed(2)}ms`);

    const bestCopyMs = minOfFiveMs(() => scanForbiddenCopyClaims(payload));
    assert.ok(bestCopyMs < 50, `expected O(N) copy scan min-of-5 < 50ms, best was ${bestCopyMs.toFixed(2)}ms`);
  }
  // V-W16-MARS MEDIUM-1: strict O(N) linear bounds on adversarial match-dense, escaped-quote, and unclosed-tag inputs
  for (const [label, fn] of [
    ['qubit x 5333 (32KB)', () => scanForbiddenCopyClaims('qubit '.repeat(5333))],
    ['qubit x 8000 (48KB)', () => scanForbiddenCopyClaims('qubit '.repeat(8000))],
    ['escaped single-quote x 16000 (32KB)', () => extractJsStringLiterals("'" + "\\'".repeat(16000))],
    ['< x 32000 (32KB)', () => extractVisibleHtmlText('<'.repeat(32000))],
    ['< x 32000 + >', () => extractVisibleHtmlText('<'.repeat(32000) + '>')],
    ['<script> x 5000 (40KB)', () => extractVisibleHtmlText('<script>'.repeat(5000))],
    ['& x 32000 (32KB)', () => extractVisibleHtmlText('&'.repeat(32000))],
    ['JS literal 32KB', () => extractJsStringLiterals(`const x = "${'a'.repeat(32000)}";`)],
    ['HTML attr 32KB', () => extractHtmlAttributeTexts(`<img alt="${'b'.repeat(32000)}">`)],
  ]) {
    const bestMs = minOfFiveMs(fn);
    assert.ok(bestMs < 50, `expected O(N) ${label} min-of-5 < 50ms, best was ${bestMs.toFixed(2)}ms`);
  }

  // V-W16-MARS MEDIUM-2 & LOW-1: JS comment/escape/concat/template, HTML unquoted/inline/entity, invisible Unicode, soft-hyphen, and hyphenated non-negation
  for (const [label, scanText, expectedFamily] of [
    [
      'JS block comment apostrophe bypass',
      extractJsStringLiterals("const a = /* can't */ 'Runs on QPU';").join('\n'),
      'fam-02-qpu-claim',
    ],
    [
      'JS + string concatenation bypass',
      extractJsStringLiterals("const a = 'live ' + 'telemetry';").join('\n'),
      'fam-06-live-telemetry',
    ],
    [
      'JS \\x20 escape bypass',
      extractJsStringLiterals("const a = 'Streams live\\x20telemetry';").join('\n'),
      'fam-06-live-telemetry',
    ],
    [
      'JS \\x50 hex escape bypass',
      extractJsStringLiterals("const a = 'Q\\x50U';").join('\n'),
      'fam-02-qpu-claim',
    ],
    [
      'JS template interpolation bypass',
      extractJsStringLiterals("const a = `Streams ${'live'} telemetry`;").join('\n'),
      'fam-06-live-telemetry',
    ],
    [
      'HTML5 unquoted attribute bypass',
      extractHtmlAttributeTexts('<img alt=QPU>').join('\n'),
      'fam-02-qpu-claim',
    ],
    [
      'HTML value & aria-valuetext attributes',
      extractHtmlAttributeTexts('<input value="real chips" aria-valuetext=qubit>').join('\n'),
      'fam-03-qubit-claim',
    ],
    [
      'HTML inline phrasing tag split',
      extractVisibleHtmlText('<span>qu</span><span>bit</span>'),
      'fam-03-qubit-claim',
    ],
    [
      'HTML decimal numeric entity',
      extractVisibleHtmlText('q&#117;bit'),
      'fam-03-qubit-claim',
    ],
    [
      'HTML hex numeric entity',
      extractVisibleHtmlText('Q&#x50;U'),
      'fam-02-qpu-claim',
    ],
    [
      'Zero-width invisible Unicode split',
      'qu\u200Bbit',
      'fam-03-qubit-claim',
    ],
    [
      'Soft-hyphen split',
      'quantum\u00ADhardware',
      'fam-01-quantum-hardware',
    ],
    [
      'LOW-1 hyphenated non-negation compound (no-op qubit)',
      'no-op qubit',
      'fam-03-qubit-claim',
    ],
  ]) {
    const hits = scanForbiddenCopyClaims(scanText);
    assert.ok(
      hits.some(h => h.familyId === expectedFamily),
      `expected ${label} to trigger ${expectedFamily}, got ${JSON.stringify(hits)}`,
    );
  }
  assert.deepEqual(scanForbiddenCopyClaims('non-live telemetry'), [], 'non-live telemetry disclaimer allowed');
  assert.deepEqual(scanForbiddenCopyClaims('not live telemetry'), [], 'not live telemetry disclaimer allowed');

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
      buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket({ ...CONSENT_OK, [vec]: 'x' }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(PYTHON_BENCHMARK_LF, {
        ...CONSENT_OK,
        [vec]: 'x',
      }),
      /RULE_ZERO_FORBIDDEN_KEY/,
    );
    await assert.rejects(
      buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket({ ...CONSENT_OK, nested: [[['ok', vec]]] }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );
    await assert.rejects(
      buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(PYTHON_BENCHMARK_LF, {
        ...CONSENT_OK,
        nested: [[['ok', vec]]],
      }),
      /RULE_ZERO_FORBIDDEN_VALUE/,
    );

    const copyPoisonKey = { ...clone(COPY_OBJ), [vec]: false };
    assert.deepEqual(
      await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(
        await reSign(copyPoisonKey, 'contractDigest'),
      ),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_KEY' },
    );
    const chainPoisonKey = { ...clone(CHAIN_OBJ), [vec]: false };
    assert.deepEqual(
      await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(
        await reSign(chainPoisonKey, 'contractDigest'),
      ),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_KEY' },
    );
    const copyPoisonVal = clone(COPY_OBJ);
    copyPoisonVal.targetSystem = `marker-${vec}`;
    assert.deepEqual(
      await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(
        await reSign(copyPoisonVal, 'contractDigest'),
      ),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_VALUE' },
    );
    const chainPoisonVal = clone(CHAIN_OBJ);
    chainPoisonVal.targetSystem = `marker-${vec}`;
    assert.deepEqual(
      await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(
        await reSign(chainPoisonVal, 'contractDigest'),
      ),
      { ok: false, reason: 'RULE_ZERO_FORBIDDEN_VALUE' },
    );
  }
});

test('W16 STOP supremacy, consent gate, camelCase/snake_case/NFKD escalation guards, and prototype locks hold on both builders', async () => {
  for (const badConsent of [undefined, {}, { consentGranted: false, humanStopActive: false }, { consentGranted: 'true' }]) {
    await assert.rejects(buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(badConsent), /CONSENT_REQUIRED/);
    await assert.rejects(
      buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(PYTHON_BENCHMARK_LF, badConsent),
      /CONSENT_REQUIRED/,
    );
  }

  for (const stopOpts of [
    { consentGranted: true, humanStopActive: true },
    { consentGranted: false, humanStopActive: true },
    { consentGranted: true, human_stop_active: true },
    { consentGranted: false, human_stop_active: true },
  ]) {
    await assert.rejects(buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(stopOpts), /HUMAN_STOP_ACTIVE/);
    await assert.rejects(
      buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(PYTHON_BENCHMARK_LF, stopOpts),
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
      buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
    await assert.rejects(
      buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(PYTHON_BENCHMARK_LF, badEscalation),
      /BOUNDARY_ESCALATION_REFUSED/,
    );
  }

  const protoOpts = Object.create({ consentGranted: true, humanStopActive: false });
  await assert.rejects(buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(protoOpts), /INVALID_OPTIONS/);
  await assert.rejects(
    buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(PYTHON_BENCHMARK_LF, protoOpts),
    /INVALID_OPTIONS/,
  );

  const nullProtoOk = Object.assign(Object.create(null), { consentGranted: true, humanStopActive: false });
  const cOk = await buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(nullProtoOk);
  const eOk = await buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(PYTHON_BENCHMARK_LF, nullProtoOk);
  assert.equal((await verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(cOk)).ok, true);
  assert.equal((await verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(eOk)).ok, true);
});

test('W16 unified verifier CLI (24+ contracts), CI workflow, UI wiring, and served JS syntax checks pass cleanly', async () => {
  const report = await verifyAllContracts();
  assert.equal(report.ok, true);
  assert.ok(report.contractCount >= 24);
  assert.deepEqual(report.failures, []);

  const stdout = execFileSync(process.execPath, ['contract/verify-contracts.mjs'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, true);
  assert.ok(parsed.contractCount >= 24);
  assert.deepEqual(
    parsed.results.slice(0, 24).map(r => r.file),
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
    ],
  );
  assert.ok(parsed.results.every(r => r.lfOnly && r.underCap && r.reproducible && r.immutableOk && r.verifyOk));

  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const cssSrc = fs.readFileSync(new URL('../style.css', import.meta.url), 'utf8');
  const ciYml = fs.readFileSync(new URL('../.github/workflows/tests.yml', import.meta.url), 'utf8');

  assert.match(
    html,
    /<a href="\.\/contract\/copy-honesty-and-simulation-disclosure-invariants-packet\.json" target="_blank" rel="noopener noreferrer">/,
  );
  assert.match(
    html,
    /<a href="\.\/contract\/export-summary-boundary-and-prior22-chain-audit-packet\.json" target="_blank" rel="noopener noreferrer">/,
  );
  assert.match(
    html,
    /<option\s+value="copy-honesty-disclosure">mars\.copy-honesty-and-simulation-disclosure-invariants-packet\.v1/,
  );
  assert.match(
    html,
    /<option\s+value="export-summary-prior22-chain">mars\.export-summary-boundary-and-prior22-chain-audit-packet\.v1/,
  );
  assert.match(html, /(?:24|26) VERIFIED STATIC CONTRACTS/);
  assert.doesNotMatch(html, /\bon[a-z]+\s*=/i);

  // Mobile 390x844 0px overflow protection intact on #export-format select & contract badges/links
  assert.match(cssSrc, /\.contract-field select\{[^}]*max-width:100%[^}]*min-width:0[^}]*text-overflow:ellipsis/);
  assert.match(cssSrc, /\.contract-badges \.pill\{[^}]*max-width:100%[^}]*overflow-wrap:anywhere/);

  assert.match(appSrc, /\bbuildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket\b/);
  assert.match(appSrc, /\bbuildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket\b/);
  assert.match(
    appSrc,
    /format==='copy-honesty-disclosure'[\s\S]*buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  assert.match(
    appSrc,
    /format==='export-summary-prior22-chain'[\s\S]*buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket\([\s\S]*if\(seq!==summarySeq\)return;/,
  );
  const exportFnMatch = appSrc.match(/async function exportSummary\(\)\{[\s\S]*?\n\}/);
  assert.ok(exportFnMatch, 'exportSummary function found');
  assert.doesNotMatch(exportFnMatch[0], /\binnerHTML\b/);

  // Served UI module syntax validation: node --check + vm.Script parse check on module body
  for (const modPath of ['app.mjs', 'engine.mjs', 'summary.mjs', 'contract/wave16-contracts.mjs']) {
    execFileSync(process.execPath, ['--check', modPath], { cwd: REPO_ROOT });
  }
  const appBodyOnly = appSrc.replace(/^\s*import\s[^\n]*\n/gm, '');
  assert.doesNotThrow(() => new vm.Script(appBodyOnly, { filename: 'app.mjs' }));

  // Ensure wave16-contracts.mjs has zero static node:* imports so browser ESM loads cleanly
  const wave16Src = fs.readFileSync(new URL('../contract/wave16-contracts.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(wave16Src, /^\s*import\s[\s\S]*?from\s+['"]node:/m);

  assert.match(
    ciYml,
    /node contract\/make-copy-honesty-and-simulation-disclosure-invariants-packet\.mjs \| diff - contract\/copy-honesty-and-simulation-disclosure-invariants-packet\.json/,
  );
  assert.match(
    ciYml,
    /node contract\/make-export-summary-boundary-and-prior22-chain-audit-packet\.mjs \| diff - contract\/export-summary-boundary-and-prior22-chain-audit-packet\.json/,
  );
  assert.match(ciYml, /Verify all (?:24|26) static JSON contracts/);
  assert.match(ciYml, /node contract\/verify-contracts\.mjs/);
});
