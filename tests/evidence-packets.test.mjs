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

async function reSignPacket(packet) {
  const { packetDigest: _old, ...body } = packet;
  return { ...body, packetDigest: await sha256Hex(canonical(body)) };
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
  assert.equal(a.nonCommercial, true);
  assert.equal(a.simulated, true);
  assert.equal(a.syntheticOnly, true);
  assert.equal(a.liveTelemetry, false);
  assert.equal(a.controlsHabitat, false);
  assert.equal(a.liveWorkOrderDispatched, false);
  assert.equal(a.grantsAuthority, false);
  assert.equal(Object.hasOwn(a, 'pocketAccessed'), false);
  assert.equal(Object.hasOwn(a, 'zeroPocket'), false);
  assert.equal(Object.hasOwn(a, 'livePayments'), false);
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
  assert.equal(a.simulated, true);
  assert.equal(a.syntheticOnly, true);
  assert.equal(a.liveTelemetry, false);
  assert.equal(a.controlsHabitat, false);
  assert.equal(a.unpaidOnly, true);
  assert.equal(a.nonCommercial, true);
  assert.equal(a.grantsAuthority, false);
  assert.equal(Object.hasOwn(a, 'pocketAccessed'), false);
  assert.equal(Object.hasOwn(a, 'zeroPocket'), false);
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

test('verifyEvidencePacket detects tampered events, evidenceSummary, and dedupKey even with recomputed packetDigest', async () => {
  const pow = await buildMarsPowEvidencePacket(clone(FIXTURE), CONSENT_OK);

  // Tamper events and recompute packetDigest (leaving original sourceEvidenceDigest)
  const powTamperedEvents = clone(pow);
  powTamperedEvents.events[0].kind = 'forged event';
  assert.deepEqual(
    await verifyEvidencePacket(await reSignPacket(powTamperedEvents)),
    { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' },
  );

  // Tamper evidenceSummary and recompute packetDigest
  const powTamperedSummary = clone(pow);
  powTamperedSummary.evidenceSummary.eventCount = 999;
  assert.deepEqual(
    await verifyEvidencePacket(await reSignPacket(powTamperedSummary)),
    { ok: false, reason: 'SUMMARY_INCONSISTENT' },
  );

  // Tamper CORE dedupKey and recompute packetDigest
  const core = await buildMarsCoreSchedulePacket(clone(FIXTURE), CONSENT_OK);
  const coreTamperedDedup = clone(core);
  coreTamperedDedup.dedupKey = 'f'.repeat(64);
  assert.deepEqual(
    await verifyEvidencePacket(await reSignPacket(coreTamperedDedup)),
    { ok: false, reason: 'DEDUP_KEY_MISMATCH' },
  );

  // Inject Rule Zero string value into packet and recompute packetDigest
  const corePoisonedVal = clone(core);
  corePoisonedVal.scheduleItems[0].eventKind = 'usdc transfer';
  assert.deepEqual(
    await verifyEvidencePacket(await reSignPacket(corePoisonedVal)),
    { ok: false, reason: 'RULE_ZERO_FORBIDDEN_VALUE' },
  );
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

test('prototype-chain bypasses, non-plain objects, non-enumerable keys, and array properties are refused', async () => {
  // Inherited consentGranted on custom prototype MUST be rejected
  const protoConsent = Object.create({ consentGranted: true, humanStopActive: false });
  await assert.rejects(buildMarsPowEvidencePacket(clone(FIXTURE), protoConsent), /INVALID_OPTIONS/);
  await assert.rejects(buildMarsCoreSchedulePacket(clone(FIXTURE), protoConsent), /INVALID_OPTIONS/);

  // Class instance as options MUST be rejected
  class FakeOpts {
    constructor() {
      this.consentGranted = true;
      this.humanStopActive = false;
    }
  }
  await assert.rejects(buildMarsPowEvidencePacket(clone(FIXTURE), new FakeOpts()), /INVALID_OPTIONS/);
  await assert.rejects(buildMarsCoreSchedulePacket(clone(FIXTURE), new FakeOpts()), /INVALID_OPTIONS/);

  // Inherited simSummary MUST be rejected
  const protoSummary = Object.create(clone(FIXTURE));
  await assert.rejects(buildMarsPowEvidencePacket(protoSummary, CONSENT_OK), /INVALID_SUMMARY/);
  await assert.rejects(buildMarsCoreSchedulePacket(protoSummary, CONSENT_OK), /INVALID_SUMMARY/);

  // Nested non-plain prototype inside options MUST be rejected
  const nestedProtoOpts = { consentGranted: true, humanStopActive: false, meta: Object.create({ pocket: 1 }) };
  await assert.rejects(buildMarsPowEvidencePacket(clone(FIXTURE), nestedProtoOpts), /RULE_ZERO_FORBIDDEN_KEY/);

  // Non-enumerable own Rule Zero property MUST be caught via getOwnPropertyNames
  const hiddenPocket = clone(FIXTURE);
  Object.defineProperty(hiddenPocket, 'pocket', { value: 1, enumerable: false });
  await assert.rejects(buildMarsPowEvidencePacket(hiddenPocket, CONSENT_OK), /RULE_ZERO_FORBIDDEN_KEY/);
  await assert.rejects(buildMarsCoreSchedulePacket(hiddenPocket, CONSENT_OK), /RULE_ZERO_FORBIDDEN_KEY/);

  // Smuggled non-index property on array MUST be rejected
  const arr = ['safe'];
  arr.solana = 'mainnet';
  await assert.rejects(
    buildMarsPowEvidencePacket(clone(FIXTURE), { ...CONSENT_OK, tags: arr }),
    /RULE_ZERO_FORBIDDEN_KEY/,
  );

  // Symbol key MUST be rejected
  const symOpts = { ...CONSENT_OK, [Symbol('hidden')]: 'x' };
  await assert.rejects(buildMarsPowEvidencePacket(clone(FIXTURE), symOpts), /RULE_ZERO_FORBIDDEN_KEY/);

  // Non-plain packet passed to verifyEvidencePacket MUST fail
  const validPow = await buildMarsPowEvidencePacket(clone(FIXTURE), CONSENT_OK);
  assert.deepEqual(await verifyEvidencePacket(Object.create(validPow)), { ok: false, reason: 'INVALID_PACKET' });

  // Null-prototype plain object with valid own consentGranted IS accepted
  const nullProtoOpts = Object.assign(Object.create(null), { consentGranted: true, humanStopActive: false });
  const okPacket = await buildMarsPowEvidencePacket(clone(FIXTURE), nullProtoOpts);
  assert.equal(okPacket.schema, MARS_POW_PACKET_SCHEMA);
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
    { ...clone(FIXTURE), generatedAt: '2026-02-30T00:00:00.000Z' },
    { ...clone(FIXTURE), generatedAt: '9999-99-99T99:99:99.999Z' },
  ];
  for (const bad of badSummaries) {
    await assert.rejects(buildMarsPowEvidencePacket(bad, CONSENT_OK), /INVALID_SUMMARY/);
    await assert.rejects(buildMarsCoreSchedulePacket(bad, CONSENT_OK), /INVALID_SUMMARY/);
  }
});

test('Rule Zero forbidden keys, values, and N-D arrays (including solana/privy/phantom/usdc/x402) fail closed recursively', async () => {
  const topPocket = { ...clone(FIXTURE), pocket: { enabled: true } };
  const nestedWallet = clone(FIXTURE);
  nestedWallet.settlements[0].walletAddress = '0x1234';
  const nestedPrivateKey = clone(FIXTURE);
  nestedPrivateKey.events[0].privateKey = 'secret';
  const topStripe = { ...clone(FIXTURE), stripeSecret: 'sk_test_123' };

  for (const poisoned of [
    topPocket,
    nestedWallet,
    nestedPrivateKey,
    topStripe,
    { ...clone(FIXTURE), solana: 'devnet' },
    { ...clone(FIXTURE), privy: 'id' },
    { ...clone(FIXTURE), phantom: true },
    { ...clone(FIXTURE), usdc: 10 },
    { ...clone(FIXTURE), x402: true },
  ]) {
    await assert.rejects(buildMarsPowEvidencePacket(poisoned, CONSENT_OK), /RULE_ZERO_FORBIDDEN_KEY/);
    await assert.rejects(buildMarsCoreSchedulePacket(poisoned, CONSENT_OK), /RULE_ZERO_FORBIDDEN_KEY/);
  }

  for (const badOpts of [
    { ...CONSENT_OK, pocket: true },
    { ...CONSENT_OK, meta: { payoutAmount: 100 } },
    { ...CONSENT_OK, api_key: 'meku_test' },
    { ...CONSENT_OK, solanaRpc: 'https://example.invalid' },
    { ...CONSENT_OK, privyApp: 'x' },
    { ...CONSENT_OK, phantomWallet: 'y' },
    { ...CONSENT_OK, usdcMint: 'z' },
    { ...CONSENT_OK, x402Header: 'w' },
  ]) {
    await assert.rejects(buildMarsPowEvidencePacket(clone(FIXTURE), badOpts), /RULE_ZERO_FORBIDDEN_KEY/);
    await assert.rejects(buildMarsCoreSchedulePacket(clone(FIXTURE), badOpts), /RULE_ZERO_FORBIDDEN_KEY/);
  }

  // String values inside 2D/3D arrays in options
  for (const poisonedValue of [
    'solana',
    'privy',
    'phantom',
    'usdc',
    'x402',
    'pocket',
    'wallet',
    'sk_live_1234567890',
    'pk_live_1234567890',
    'ghp_1234567890',
    'Bearer abcdefghijklmno',
  ]) {
    const opts2d = { ...CONSENT_OK, tags: [[['benign', poisonedValue]]] };
    await assert.rejects(buildMarsPowEvidencePacket(clone(FIXTURE), opts2d), /RULE_ZERO_FORBIDDEN_VALUE/);
    await assert.rejects(buildMarsCoreSchedulePacket(clone(FIXTURE), opts2d), /RULE_ZERO_FORBIDDEN_VALUE/);

    // Poisoned string value inside validated event.kind with matching evidenceDigest
    const poisonedSummary = clone(FIXTURE);
    poisonedSummary.events[0].kind = poisonedValue.slice(0, 40);
    poisonedSummary.evidenceDigest = await sha256Hex(canonical(poisonedSummary.events));
    await assert.rejects(buildMarsPowEvidencePacket(poisonedSummary, CONSENT_OK), /RULE_ZERO_FORBIDDEN_VALUE/);
    await assert.rejects(buildMarsCoreSchedulePacket(poisonedSummary, CONSENT_OK), /RULE_ZERO_FORBIDDEN_VALUE/);
  }
});

test('UI wires packet format selector, fail-closed unknown format check, SOURCE_COMMIT, and mobile overflow guards', () => {
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const css = fs.readFileSync(new URL('../style.css', import.meta.url), 'utf8');

  assert.match(appSrc, /import\s*\{[^}]*\bbuildMarsPowEvidencePacket\b[^}]*\bbuildMarsCoreSchedulePacket\b[^}]*\}\s*from\s*['"]\.\/contract\/evidence-packets\.mjs['"]/);
  assert.match(appSrc, /export-format/);
  assert.match(appSrc, /export-consent/);
  assert.match(appSrc, /addEventListener\('change'[\s\S]*clearSummaryPreview\(\)/);
  assert.match(appSrc, /format!=='summary'&&format!=='pow'&&format!=='core'[\s\S]*throw Error\(`Unsupported export format:/);
  assert.match(appSrc, /const SOURCE_COMMIT='674b037e3680eec2b7b85c577edb7f2822bce5c3';/);

  assert.match(html, /<select\b[^>]*\bid="export-format"/);
  assert.match(html, /<option\s+value="summary"/);
  assert.match(html, /<option\s+value="pow"/);
  assert.match(html, /<option\s+value="core"/);
  assert.match(html, /<input\s+type="checkbox"\s+id="export-consent"/);

  // Mobile 390x844 horizontal overflow guards
  assert.match(css, /\.contract-field\{[^}]*max-width:100%[^}]*min-width:0/);
  assert.match(css, /\.contract-consent\{[^}]*max-width:100%[^}]*min-width:0/);
  assert.match(css, /\.contract-field select\{[^}]*width:100%[^}]*max-width:100%[^}]*min-width:0[^}]*text-overflow:ellipsis/);
  assert.match(css, /@media\(max-width:700px\)\{\.contract-export\{[^}]*\}\.contract-field\{[^}]*width:100%[^}]*max-width:100%[^}]*min-width:0\}\.contract-field select\{[^}]*width:100%[^}]*max-width:100%[^}]*min-width:0[^}]*text-overflow:ellipsis\}\.contract-consent\{[^}]*max-width:100%[^}]*min-width:0\}/);
});
