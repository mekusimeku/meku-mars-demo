import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createState, scenario, advance } from '../engine.mjs';
import { publicSummary, canonical, sha256Hex } from '../summary.mjs';
import {
  MARS_POW_PACKET_SCHEMA,
  MARS_CORE_PACKET_SCHEMA,
  MAX_SCHEDULE_ITEMS,
  buildMarsPowEvidencePacket,
  buildMarsCoreSchedulePacket,
  verifyEvidencePacket,
} from '../contract/evidence-packets.mjs';

const FIXTURE = JSON.parse(
  fs.readFileSync(new URL('../contract/fixture-seed-7.json', import.meta.url), 'utf8'),
);
const CONSENT_OK = { consentGranted: true, humanStopActive: false };

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

test('buildMarsPowEvidencePacket wraps validated summary with unpaid, zero-POCKET invariants and deterministic digest', async () => {
  const input = clone(FIXTURE);
  const a = await buildMarsPowEvidencePacket(input, CONSENT_OK);
  const b = await buildMarsPowEvidencePacket(clone(FIXTURE), CONSENT_OK);

  assert.deepEqual(a, b);
  assert.equal(a.schema, MARS_POW_PACKET_SCHEMA);
  assert.equal(a.targetProtocol, 'meku.pow/1');
  assert.equal(a.sourceSchema, 'meku.mars.sim-summary.v0');
  assert.equal(a.unpaidOnly, true);
  assert.equal(a.syntheticOnly, true);
  assert.equal(a.liveTelemetry, false);
  assert.equal(a.controlsHabitat, false);
  assert.equal(a.pocketAccessed, false);
  assert.equal(a.livePayments, false);
  assert.equal(a.grantsAuthority, false);
  assert.equal(a.consentGranted, true);
  assert.equal(a.humanStopActive, false);
  assert.equal(a.sourceEvidenceDigest, FIXTURE.evidenceDigest);
  assert.match(a.packetDigest, /^[0-9a-f]{64}$/);

  const { packetDigest, ...body } = a;
  assert.equal(packetDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(await verifyEvidencePacket(a), { ok: true, schema: MARS_POW_PACKET_SCHEMA });

  // Mutating input after build must not mutate built packet
  input.events[0].kind = 'mutated';
  assert.equal(a.events[0].kind, FIXTURE.events[0].kind);

  // Tampering built packet must fail verification
  const tampered = { ...clone(a), step: a.step + 1 };
  assert.deepEqual(await verifyEvidencePacket(tampered), { ok: false, reason: 'DIGEST_MISMATCH' });
  const boundaryTampered = { ...clone(a), unpaidOnly: false };
  assert.deepEqual(await verifyEvidencePacket(boundaryTampered), { ok: false, reason: 'POW_BOUNDARY_VIOLATION' });
});

test('buildMarsCoreSchedulePacket wraps validated summary into bounded deterministic CORE dedup/schedule packet', async () => {
  const a = await buildMarsCoreSchedulePacket(clone(FIXTURE), CONSENT_OK);
  const b = await buildMarsCoreSchedulePacket(clone(FIXTURE), CONSENT_OK);

  assert.deepEqual(a, b);
  assert.equal(a.schema, MARS_CORE_PACKET_SCHEMA);
  assert.equal(a.targetLab, 'meku-core-static-lab');
  assert.equal(a.sourceSchema, 'meku.mars.sim-summary.v0');
  assert.equal(a.localOnly, true);
  assert.equal(a.liveExecution, false);
  assert.equal(a.syntheticOnly, true);
  assert.equal(a.liveTelemetry, false);
  assert.equal(a.controlsHabitat, false);
  assert.equal(a.pocketAccessed, false);
  assert.equal(a.consentGranted, true);
  assert.equal(a.humanStopActive, false);
  assert.equal(a.maxScheduleItems, MAX_SCHEDULE_ITEMS);
  assert.match(a.dedupKey, /^[0-9a-f]{64}$/);
  assert.match(a.packetDigest, /^[0-9a-f]{64}$/);

  assert.ok(a.scheduleItems.length > 0 && a.scheduleItems.length <= MAX_SCHEDULE_ITEMS);
  const keys = a.scheduleItems.map(item => item.dedupKey);
  assert.equal(new Set(keys).size, keys.length, 'schedule item dedupKeys are unique');
  for (const item of a.scheduleItems) {
    assert.equal(item.actionMode, 'dry-run-inspect');
    assert.equal(item.requiresHumanApproval, true);
  }

  const { packetDigest, ...body } = a;
  assert.equal(packetDigest, await sha256Hex(canonical(body)));
  assert.deepEqual(await verifyEvidencePacket(a), { ok: true, schema: MARS_CORE_PACKET_SCHEMA });

  const tampered = { ...clone(a), liveExecution: true };
  assert.deepEqual(await verifyEvidencePacket(tampered), { ok: false, reason: 'CORE_BOUNDARY_VIOLATION' });
});

test('CORE schedule items are strictly capped at MAX_SCHEDULE_ITEMS even with 32 events + 3 active settlements', async () => {
  const events32 = Array.from({ length: 32 }, (_, i) => ({
    id: `evt-${i + 1}`,
    step: i,
    settlement: 'ARES',
    kind: 'evidence',
  }));
  const fullSummary = {
    ...clone(FIXTURE),
    events: events32,
    evidenceDigest: await sha256Hex(canonical(events32)),
  };
  const packet = await buildMarsCoreSchedulePacket(fullSummary, CONSENT_OK);
  assert.equal(packet.scheduleItems.length, MAX_SCHEDULE_ITEMS);
  assert.deepEqual(await verifyEvidencePacket(packet), { ok: true, schema: MARS_CORE_PACKET_SCHEMA });
});

test('both builders work directly with live engine publicSummary() output', async () => {
  const s = createState(11);
  scenario(s, 'storm');
  scenario(s, 'share');
  advance(s, 3);
  const summary = await publicSummary(s, {
    simulationId: 'live-engine-seed-11',
    generatedAt: '2026-11-29T12:00:00.000Z',
    sourceCommit: '674b037e3680eec2b7b85c577edb7f2822bce5c3',
  });
  const pow = await buildMarsPowEvidencePacket(summary, CONSENT_OK);
  const core = await buildMarsCoreSchedulePacket(summary, CONSENT_OK);
  assert.deepEqual(await verifyEvidencePacket(pow), { ok: true, schema: MARS_POW_PACKET_SCHEMA });
  assert.deepEqual(await verifyEvidencePacket(core), { ok: true, schema: MARS_CORE_PACKET_SCHEMA });
});

test('missing or non-boolean consent is refused (CONSENT_REQUIRED) by both builders', async () => {
  const badOptions = [
    undefined,
    {},
    { consentGranted: false, humanStopActive: false },
    { consentGranted: null, humanStopActive: false },
    { consentGranted: 1, humanStopActive: false },
    { consentGranted: 'true', humanStopActive: false },
  ];
  for (const opts of badOptions) {
    await assert.rejects(buildMarsPowEvidencePacket(clone(FIXTURE), opts), /CONSENT_REQUIRED/);
    await assert.rejects(buildMarsCoreSchedulePacket(clone(FIXTURE), opts), /CONSENT_REQUIRED/);
  }
});

test('humanStopActive enforces STOP supremacy over consent on both builders', async () => {
  for (const opts of [
    { consentGranted: true, humanStopActive: true },
    { consentGranted: false, humanStopActive: true },
  ]) {
    await assert.rejects(buildMarsPowEvidencePacket(clone(FIXTURE), opts), /HUMAN_STOP_ACTIVE/);
    await assert.rejects(buildMarsCoreSchedulePacket(clone(FIXTURE), opts), /HUMAN_STOP_ACTIVE/);
  }
  for (const badStop of ['yes', 1, null]) {
    await assert.rejects(
      buildMarsPowEvidencePacket(clone(FIXTURE), { consentGranted: true, humanStopActive: badStop }),
      /INVALID_STOP_FLAG/,
    );
    await assert.rejects(
      buildMarsCoreSchedulePacket(clone(FIXTURE), { consentGranted: true, humanStopActive: badStop }),
      /INVALID_STOP_FLAG/,
    );
  }
});

test('tampered digest and invalid simSummary boundaries fail closed on both builders', async () => {
  const badDigest = { ...clone(FIXTURE), evidenceDigest: '0'.repeat(64) };
  const tamperedEvent = clone(FIXTURE);
  tamperedEvent.events[0].kind = 'habitat override';

  for (const bad of [badDigest, tamperedEvent]) {
    await assert.rejects(buildMarsPowEvidencePacket(bad, CONSENT_OK), /DIGEST_MISMATCH/);
    await assert.rejects(buildMarsCoreSchedulePacket(bad, CONSENT_OK), /DIGEST_MISMATCH/);
  }

  const badSummaries = [
    null,
    { ...clone(FIXTURE), schema: 'meku.mars.sim-summary.v1' },
    { ...clone(FIXTURE), simulated: false },
    { ...clone(FIXTURE), liveTelemetry: true },
    { ...clone(FIXTURE), controlsHabitat: true },
    { ...clone(FIXTURE), extraField: 'unexpected' },
    { ...clone(FIXTURE), sourceCommit: 'main' },
    { ...clone(FIXTURE), generatedAt: 'not-a-date' },
  ];
  for (const bad of badSummaries) {
    await assert.rejects(buildMarsPowEvidencePacket(bad, CONSENT_OK), /INVALID_SUMMARY/);
    await assert.rejects(buildMarsCoreSchedulePacket(bad, CONSENT_OK), /INVALID_SUMMARY/);
  }
});

test('Rule Zero forbidden keys fail closed recursively in summary or options on both builders', async () => {
  const topPocket = { ...clone(FIXTURE), pocket: { enabled: true } };
  const nestedWallet = clone(FIXTURE);
  nestedWallet.settlements[0].walletAddress = '0x1234';
  const nestedPrivateKey = clone(FIXTURE);
  nestedPrivateKey.events[0].privateKey = 'secret';
  const topStripe = { ...clone(FIXTURE), stripeSecret: 'sk_test_123' };

  for (const poisoned of [topPocket, nestedWallet, nestedPrivateKey, topStripe]) {
    await assert.rejects(buildMarsPowEvidencePacket(poisoned, CONSENT_OK), /RULE_ZERO_FORBIDDEN_KEY/);
    await assert.rejects(buildMarsCoreSchedulePacket(poisoned, CONSENT_OK), /RULE_ZERO_FORBIDDEN_KEY/);
  }

  for (const badOpts of [
    { ...CONSENT_OK, pocket: true },
    { ...CONSENT_OK, meta: { payoutAmount: 100 } },
    { ...CONSENT_OK, api_key: 'meku_test' },
  ]) {
    await assert.rejects(buildMarsPowEvidencePacket(clone(FIXTURE), badOpts), /RULE_ZERO_FORBIDDEN_KEY/);
    await assert.rejects(buildMarsCoreSchedulePacket(clone(FIXTURE), badOpts), /RULE_ZERO_FORBIDDEN_KEY/);
  }
});

test('UI wires packet format selector, explicit consent checkbox, and clears stale previews on change', () => {
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');

  assert.match(appSrc, /import\s*\{[^}]*\bbuildMarsPowEvidencePacket\b[^}]*\bbuildMarsCoreSchedulePacket\b[^}]*\}\s*from\s*['"]\.\/contract\/evidence-packets\.mjs['"]/);
  assert.match(appSrc, /export-format/);
  assert.match(appSrc, /export-consent/);
  assert.match(appSrc, /addEventListener\('change'[\s\S]*clearSummaryPreview\(\)/);

  assert.match(html, /<select\b[^>]*\bid="export-format"/);
  assert.match(html, /<option\s+value="summary"/);
  assert.match(html, /<option\s+value="pow"/);
  assert.match(html, /<option\s+value="core"/);
  assert.match(html, /<input\s+type="checkbox"\s+id="export-consent"/);
});
