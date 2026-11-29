// MEKU MARS cross-evidence verifiable packet builders (zero-dependency ES module).
// Deterministic Web Crypto SHA-256 wrappers over validated meku.mars.sim-summary.v0:
//   1. buildMarsPowEvidencePacket  -> meku.mars-pow-evidence-packet.v0 (unpaid POW-001)
//   2. buildMarsCoreSchedulePacket -> meku.mars-core-schedule-packet.v0 (CORE static-lab dedup/schedule)
// Purely synthetic, read-only, fail-closed on STOP, missing consent, tampered digest, or Rule Zero keys.

import {
  canonical,
  sha256Hex,
  SUMMARY_SCHEMA,
  MODEL_VERSION,
  SOURCE_REPO,
  MAX_EVENTS,
} from '../summary.mjs';

export const MARS_POW_PACKET_SCHEMA = 'meku.mars-pow-evidence-packet.v0';
export const MARS_CORE_PACKET_SCHEMA = 'meku.mars-core-schedule-packet.v0';
export const MAX_SCHEDULE_ITEMS = 32;

const MAX_JSON_DEPTH = 16;
const SETTLEMENT_ORDER = ['ARES', 'HESTIA', 'PROMETHEUS'];
const EVENT_SETTLEMENTS = new Set(['ARES', 'HESTIA', 'PROMETHEUS', 'NETWORK']);
const TOP_LEVEL_KEYS = [
  'controlsHabitat',
  'dataClass',
  'evidenceDigest',
  'events',
  'generatedAt',
  'liveTelemetry',
  'modelVersion',
  'schema',
  'seed',
  'settlements',
  'simulated',
  'simulationId',
  'sourceCommit',
  'sourceRepo',
  'step',
];
const SETTLEMENT_KEYS = [
  'alerts',
  'atOrBelowReserve',
  'name',
  'online',
  'pendingTasks',
  'quarantinedPackages',
];
const EVENT_KEYS = ['id', 'kind', 'settlement', 'step'];

const RE_HEX40 = /^[0-9a-f]{40}$/;
const RE_HEX64 = /^[0-9a-f]{64}$/;
const RE_SIM_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
const RE_ISO_UTC_MS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const RE_EVENT_ID = /^evt-\d{1,6}$/;
const RE_RESERVE_KEY = /^[a-z_]{1,20}$/;

const RULE_ZERO_TOKENS = [
  'pocket',
  'wallet',
  'private_key',
  'signing_key',
  'secret',
  'mnemonic',
  'seed_phrase',
  'payout',
  'escrow',
  'stripe',
  'checkout',
  'mainnet',
  'treasury',
  'balance',
  'bank_account',
  'iban',
  'routing_number',
  'card_number',
  'credit_card',
  'debit_card',
  'cvv',
  'api_key',
  'access_token',
  'refresh_token',
  'session_token',
  'authorization',
  'bearer',
  'password',
  'passwd',
  'ed25519',
  'custody',
  'payment',
  'billing',
  'invoice',
  'jwt',
];

const SAFE_BOUNDARY_BOOL_KEYS = {
  pocket_accessed: false,
  zero_pocket: true,
  live_payments: false,
  grants_authority: false,
};

function normalizeKey(key) {
  return String(key)
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function keysEqual(obj, expectedKeys) {
  if (!isPlainObject(obj)) return false;
  const own = Object.keys(obj);
  if (own.length !== expectedKeys.length) return false;
  return own.sort().join(',') === [...expectedKeys].sort().join(',');
}

function nonNegSafeInt(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

function assertNoRuleZeroKeys(value, { allowSafeBoundaryBools = false, depth = 0 } = {}) {
  if (depth > MAX_JSON_DEPTH) {
    throw Error('CONTRACT_VIOLATION: Input nesting exceeded safety depth.');
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      assertNoRuleZeroKeys(item, { allowSafeBoundaryBools, depth: depth + 1 });
    }
    return;
  }
  if (!value || typeof value !== 'object') return;

  for (const key of Object.keys(value)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      throw Error('RULE_ZERO_FORBIDDEN_KEY: Prototype pollution key is refused.');
    }
    const norm = normalizeKey(key);
    const item = value[key];

    if (allowSafeBoundaryBools && Object.prototype.hasOwnProperty.call(SAFE_BOUNDARY_BOOL_KEYS, norm)) {
      if (item !== SAFE_BOUNDARY_BOOL_KEYS[norm]) {
        throw Error(`RULE_ZERO_FORBIDDEN_KEY: Unsafe boundary value for '${key}'.`);
      }
      continue;
    }

    for (const token of RULE_ZERO_TOKENS) {
      if (norm === token || `_${norm}_`.includes(`_${token}_`) || norm.includes(token)) {
        throw Error(`RULE_ZERO_FORBIDDEN_KEY: Forbidden Rule Zero key '${key}' detected.`);
      }
    }

    assertNoRuleZeroKeys(item, { allowSafeBoundaryBools, depth: depth + 1 });
  }
}

function assertControlGates(options) {
  if (options !== undefined && !isPlainObject(options)) {
    throw Error('INVALID_OPTIONS: Packet options must be an object.');
  }
  const opts = options ?? {};
  assertNoRuleZeroKeys(opts, { allowSafeBoundaryBools: false });

  // STOP supremacy: checked first, before consent.
  if (Object.prototype.hasOwnProperty.call(opts, 'humanStopActive') && typeof opts.humanStopActive !== 'boolean') {
    throw Error('INVALID_STOP_FLAG: humanStopActive must be a boolean.');
  }
  if (opts.humanStopActive === true) {
    throw Error('HUMAN_STOP_ACTIVE: Export refused while human STOP is active.');
  }
  if (opts.consentGranted !== true) {
    throw Error('CONSENT_REQUIRED: Explicit human consent (consentGranted: true) is required.');
  }
}

async function validateSimSummary(simSummary) {
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Packet export requires Web Crypto (HTTPS or localhost).');
  }
  if (!isPlainObject(simSummary)) {
    throw Error('INVALID_SUMMARY: simSummary must be a plain object.');
  }

  // Screen recursively for Rule Zero keys before structural field checks.
  assertNoRuleZeroKeys(simSummary, { allowSafeBoundaryBools: false });

  if (!keysEqual(simSummary, TOP_LEVEL_KEYS)) {
    throw Error('INVALID_SUMMARY: simSummary fields do not match meku.mars.sim-summary.v0.');
  }
  if (simSummary.schema !== SUMMARY_SCHEMA) {
    throw Error('INVALID_SUMMARY: simSummary.schema must be meku.mars.sim-summary.v0.');
  }
  if (simSummary.simulated !== true) {
    throw Error('INVALID_SUMMARY: simSummary.simulated must be true.');
  }
  if (simSummary.dataClass !== 'public-synthetic') {
    throw Error('INVALID_SUMMARY: simSummary.dataClass must be public-synthetic.');
  }
  if (simSummary.sourceRepo !== SOURCE_REPO) {
    throw Error('INVALID_SUMMARY: simSummary.sourceRepo mismatch.');
  }
  if (simSummary.modelVersion !== MODEL_VERSION) {
    throw Error('INVALID_SUMMARY: simSummary.modelVersion mismatch.');
  }
  if (simSummary.liveTelemetry !== false) {
    throw Error('INVALID_SUMMARY: simSummary.liveTelemetry must be false.');
  }
  if (simSummary.controlsHabitat !== false) {
    throw Error('INVALID_SUMMARY: simSummary.controlsHabitat must be false.');
  }
  if (typeof simSummary.sourceCommit !== 'string' || !RE_HEX40.test(simSummary.sourceCommit)) {
    throw Error('INVALID_SUMMARY: Invalid simSummary.sourceCommit.');
  }
  if (typeof simSummary.simulationId !== 'string' || !RE_SIM_ID.test(simSummary.simulationId)) {
    throw Error('INVALID_SUMMARY: Invalid simSummary.simulationId.');
  }
  if (
    typeof simSummary.generatedAt !== 'string' ||
    !RE_ISO_UTC_MS.test(simSummary.generatedAt) ||
    Number.isNaN(Date.parse(simSummary.generatedAt))
  ) {
    throw Error('INVALID_SUMMARY: Invalid simSummary.generatedAt.');
  }
  if (!Number.isInteger(simSummary.seed) || simSummary.seed < 1 || simSummary.seed > 1000000) {
    throw Error('INVALID_SUMMARY: Invalid simSummary.seed.');
  }
  if (!nonNegSafeInt(simSummary.step)) {
    throw Error('INVALID_SUMMARY: Invalid simSummary.step.');
  }

  if (!Array.isArray(simSummary.settlements) || simSummary.settlements.length !== SETTLEMENT_ORDER.length) {
    throw Error('INVALID_SUMMARY: Invalid simSummary.settlements.');
  }
  const settlements = [];
  for (let i = 0; i < simSummary.settlements.length; i += 1) {
    const s = simSummary.settlements[i];
    if (!keysEqual(s, SETTLEMENT_KEYS) || s.name !== SETTLEMENT_ORDER[i] || typeof s.online !== 'boolean') {
      throw Error('INVALID_SUMMARY: Invalid settlement record.');
    }
    if (!nonNegSafeInt(s.alerts) || !nonNegSafeInt(s.pendingTasks) || !nonNegSafeInt(s.quarantinedPackages)) {
      throw Error('INVALID_SUMMARY: Invalid settlement counts.');
    }
    if (
      !Array.isArray(s.atOrBelowReserve) ||
      s.atOrBelowReserve.length > 16 ||
      s.atOrBelowReserve.some(k => typeof k !== 'string' || !RE_RESERVE_KEY.test(k))
    ) {
      throw Error('INVALID_SUMMARY: Invalid settlement atOrBelowReserve.');
    }
    settlements.push({
      name: s.name,
      online: s.online,
      alerts: s.alerts,
      pendingTasks: s.pendingTasks,
      quarantinedPackages: s.quarantinedPackages,
      atOrBelowReserve: [...s.atOrBelowReserve],
    });
  }

  if (!Array.isArray(simSummary.events) || simSummary.events.length > MAX_EVENTS) {
    throw Error('INVALID_SUMMARY: Invalid simSummary.events.');
  }
  const events = [];
  for (const e of simSummary.events) {
    if (!keysEqual(e, EVENT_KEYS) || typeof e.id !== 'string' || !RE_EVENT_ID.test(e.id) || !nonNegSafeInt(e.step)) {
      throw Error('INVALID_SUMMARY: Invalid event record.');
    }
    if (
      typeof e.kind !== 'string' ||
      e.kind.length === 0 ||
      e.kind.length > 40 ||
      !EVENT_SETTLEMENTS.has(e.settlement)
    ) {
      throw Error('INVALID_SUMMARY: Invalid event kind or settlement.');
    }
    events.push({
      id: e.id,
      step: e.step,
      settlement: e.settlement,
      kind: e.kind,
    });
  }

  if (typeof simSummary.evidenceDigest !== 'string' || !RE_HEX64.test(simSummary.evidenceDigest)) {
    throw Error('DIGEST_MISMATCH: Invalid simSummary.evidenceDigest format.');
  }
  const expectedDigest = await sha256Hex(canonical(events));
  if (simSummary.evidenceDigest !== expectedDigest) {
    throw Error('DIGEST_MISMATCH: simSummary.evidenceDigest does not match canonical events digest.');
  }

  return { settlements, events };
}

/**
 * Wrap a validated meku.mars.sim-summary.v0 into an unpaid POW-001 compatible
 * synthetic evidence packet with deterministic SHA-256 packetDigest.
 */
export async function buildMarsPowEvidencePacket(simSummary, options = {}) {
  assertControlGates(options);
  const { settlements, events } = await validateSimSummary(simSummary);

  const body = {
    schema: MARS_POW_PACKET_SCHEMA,
    targetProtocol: 'meku.pow/1',
    sourceSchema: SUMMARY_SCHEMA,
    sourceRepo: simSummary.sourceRepo,
    sourceCommit: simSummary.sourceCommit,
    simulationId: simSummary.simulationId,
    modelVersion: simSummary.modelVersion,
    seed: simSummary.seed,
    step: simSummary.step,
    generatedAt: simSummary.generatedAt,
    unpaidOnly: true,
    syntheticOnly: true,
    liveTelemetry: false,
    controlsHabitat: false,
    pocketAccessed: false,
    livePayments: false,
    grantsAuthority: false,
    consentGranted: true,
    humanStopActive: false,
    sourceEvidenceDigest: simSummary.evidenceDigest,
    evidenceSummary: {
      settlementCount: settlements.length,
      eventCount: events.length,
      onlineSettlements: settlements.filter(s => s.online).map(s => s.name),
      reserveAlertSettlements: settlements.filter(s => s.atOrBelowReserve.length > 0).map(s => s.name),
      quarantinedTotal: settlements.reduce((sum, s) => sum + s.quarantinedPackages, 0),
      pendingTasksTotal: settlements.reduce((sum, s) => sum + s.pendingTasks, 0),
    },
    settlements,
    events,
  };

  const packetDigest = await sha256Hex(canonical(body));
  return { ...body, packetDigest };
}

/**
 * Wrap a validated meku.mars.sim-summary.v0 into a CORE static-lab compatible
 * bounded dedup/schedule packet with deterministic SHA-256 packetDigest.
 */
export async function buildMarsCoreSchedulePacket(simSummary, options = {}) {
  assertControlGates(options);
  const { settlements, events } = await validateSimSummary(simSummary);

  const scheduleItems = [];
  const seenKeys = new Set();

  for (const s of settlements) {
    if (scheduleItems.length >= MAX_SCHEDULE_ITEMS) break;
    const needsReview =
      !s.online ||
      s.alerts > 0 ||
      s.pendingTasks > 0 ||
      s.quarantinedPackages > 0 ||
      s.atOrBelowReserve.length > 0;
    if (!needsReview) continue;

    const itemDedupKey = `settlement:${s.name}:step:${simSummary.step}:a${s.alerts}:p${s.pendingTasks}:q${s.quarantinedPackages}:r${s.atOrBelowReserve.join('+') || 'none'}`;
    if (seenKeys.has(itemDedupKey)) continue;
    seenKeys.add(itemDedupKey);

    scheduleItems.push({
      dedupKey: itemDedupKey,
      sourceKind: 'settlement-state',
      settlement: s.name,
      step: simSummary.step,
      priority: !s.online || s.atOrBelowReserve.length > 0 ? 'high' : 'normal',
      alerts: s.alerts,
      pendingTasks: s.pendingTasks,
      quarantinedPackages: s.quarantinedPackages,
      atOrBelowReserve: [...s.atOrBelowReserve],
      actionMode: 'dry-run-inspect',
      requiresHumanApproval: true,
    });
  }

  for (const e of events) {
    if (scheduleItems.length >= MAX_SCHEDULE_ITEMS) break;
    const itemDedupKey = `event:${e.id}:${e.settlement}:step:${e.step}`;
    if (seenKeys.has(itemDedupKey)) continue;
    seenKeys.add(itemDedupKey);

    scheduleItems.push({
      dedupKey: itemDedupKey,
      sourceKind: 'simulation-event',
      eventId: e.id,
      settlement: e.settlement,
      step: e.step,
      eventKind: e.kind,
      actionMode: 'dry-run-inspect',
      requiresHumanApproval: true,
    });
  }

  const dedupKey = await sha256Hex(
    canonical({
      simulationId: simSummary.simulationId,
      sourceCommit: simSummary.sourceCommit,
      seed: simSummary.seed,
      step: simSummary.step,
      sourceEvidenceDigest: simSummary.evidenceDigest,
    }),
  );

  const body = {
    schema: MARS_CORE_PACKET_SCHEMA,
    targetLab: 'meku-core-static-lab',
    sourceSchema: SUMMARY_SCHEMA,
    sourceRepo: simSummary.sourceRepo,
    sourceCommit: simSummary.sourceCommit,
    simulationId: simSummary.simulationId,
    modelVersion: simSummary.modelVersion,
    seed: simSummary.seed,
    step: simSummary.step,
    generatedAt: simSummary.generatedAt,
    localOnly: true,
    liveExecution: false,
    syntheticOnly: true,
    liveTelemetry: false,
    controlsHabitat: false,
    pocketAccessed: false,
    consentGranted: true,
    humanStopActive: false,
    dedupKey,
    sourceEvidenceDigest: simSummary.evidenceDigest,
    maxScheduleItems: MAX_SCHEDULE_ITEMS,
    scheduleItems,
  };

  const packetDigest = await sha256Hex(canonical(body));
  return { ...body, packetDigest };
}

/**
 * Verify a previously generated POW-001 or CORE evidence packet's safety
 * boundaries and deterministic SHA-256 packetDigest.
 */
export async function verifyEvidencePacket(packet) {
  if (!isPlainObject(packet)) return { ok: false, reason: 'INVALID_PACKET' };
  try {
    assertNoRuleZeroKeys(packet, { allowSafeBoundaryBools: true });
  } catch (_err) {
    return { ok: false, reason: 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  const isPow = packet.schema === MARS_POW_PACKET_SCHEMA;
  const isCore = packet.schema === MARS_CORE_PACKET_SCHEMA;
  if (!isPow && !isCore) return { ok: false, reason: 'UNKNOWN_SCHEMA' };

  if (
    packet.syntheticOnly !== true ||
    packet.liveTelemetry !== false ||
    packet.controlsHabitat !== false ||
    packet.pocketAccessed !== false ||
    packet.consentGranted !== true ||
    packet.humanStopActive !== false
  ) {
    return { ok: false, reason: 'BOUNDARY_VIOLATION' };
  }

  if (isPow && (packet.unpaidOnly !== true || packet.livePayments !== false || packet.grantsAuthority !== false)) {
    return { ok: false, reason: 'POW_BOUNDARY_VIOLATION' };
  }
  if (
    isCore &&
    (packet.localOnly !== true ||
      packet.liveExecution !== false ||
      !Array.isArray(packet.scheduleItems) ||
      packet.scheduleItems.length > MAX_SCHEDULE_ITEMS)
  ) {
    return { ok: false, reason: 'CORE_BOUNDARY_VIOLATION' };
  }

  if (typeof packet.packetDigest !== 'string' || !RE_HEX64.test(packet.packetDigest)) {
    return { ok: false, reason: 'DIGEST_FORMAT' };
  }

  const { packetDigest, ...body } = packet;
  const expected = await sha256Hex(canonical(body));
  if (packetDigest !== expected) {
    return { ok: false, reason: 'DIGEST_MISMATCH' };
  }
  return { ok: true, schema: packet.schema };
}
