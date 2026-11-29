// MEKU MARS cross-evidence verifiable packet builders (zero-dependency ES module).
// Deterministic Web Crypto SHA-256 wrappers over validated meku.mars.sim-summary.v0:
//   1. buildMarsPowEvidencePacket  -> meku.mars-pow-evidence-packet.v0 (unpaid POW-001)
//   2. buildMarsCoreSchedulePacket -> meku.mars-core-schedule-packet.v0 (CORE static-lab dedup/schedule)
// Purely synthetic, read-only, fail-closed on STOP, missing consent, tampered digest,
// non-plain prototypes, or Rule Zero keys/values.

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
  'solana',
  'privy',
  'phantom',
  'usdc',
  'x402',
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

const RULE_ZERO_VALUE_SUBSTRING_TOKENS = [
  'pocket',
  'wallet',
  'solana',
  'privy',
  'phantom',
  'usdc',
  'x402',
  'private_key',
  'signing_key',
  'mnemonic',
  'seed_phrase',
  'payout',
  'escrow',
  'stripe',
  'mainnet',
  'treasury',
  'bank_account',
  'routing_number',
  'card_number',
  'credit_card',
  'debit_card',
  'api_key',
  'access_token',
  'refresh_token',
  'session_token',
  'password',
  'passwd',
  'secret',
];

const RE_SECRET_VALUE =
  /(?:meku_[A-Za-z0-9_-]{6,}|sk_live_[A-Za-z0-9]+|pk_live_[A-Za-z0-9]+|ghp_[A-Za-z0-9]+|-----BEGIN [A-Z ]*PRIVATE KEY-----|Bearer\s+[A-Za-z0-9._-]{10,})/;

const SAFE_BOUNDARY_BOOL_KEYS = {
  pocket_accessed: false,
  zero_pocket: true,
  live_payments: false,
  grants_authority: false,
};

function hasOwn(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function normalizeKey(key) {
  return String(key)
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function keysEqual(obj, expectedKeys) {
  if (!isPlainObject(obj)) return false;
  const own = Object.getOwnPropertyNames(obj);
  if (own.length !== expectedKeys.length || Object.getOwnPropertySymbols(obj).length > 0) return false;
  return own.sort().join(',') === [...expectedKeys].sort().join(',');
}

function nonNegSafeInt(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

function isValidIsoUtcMs(value) {
  if (typeof value !== 'string' || !RE_ISO_UTC_MS.test(value)) return false;
  const ms = Date.parse(value);
  return !Number.isNaN(ms) && new Date(ms).toISOString() === value;
}

function screenStringForRuleZero(text, kindLabel = 'value') {
  if (RE_SECRET_VALUE.test(text)) {
    throw Error(`RULE_ZERO_FORBIDDEN_VALUE: Forbidden credential/secret pattern in ${kindLabel}.`);
  }
  const norm = normalizeKey(text);
  if (!norm) return;
  const padded = `_${norm}_`;
  for (const token of RULE_ZERO_TOKENS) {
    if (norm === token || padded.includes(`_${token}_`)) {
      throw Error(`RULE_ZERO_FORBIDDEN_VALUE: Forbidden Rule Zero token '${token}' in ${kindLabel}.`);
    }
  }
  for (const token of RULE_ZERO_VALUE_SUBSTRING_TOKENS) {
    if (norm.includes(token)) {
      throw Error(`RULE_ZERO_FORBIDDEN_VALUE: Forbidden Rule Zero token '${token}' in ${kindLabel}.`);
    }
  }
}

function assertNoRuleZeroKeys(value, { allowSafeBoundaryBools = false, depth = 0 } = {}) {
  if (depth > MAX_JSON_DEPTH) {
    throw Error('CONTRACT_VIOLATION: Input nesting exceeded safety depth.');
  }
  if (typeof value === 'string') {
    screenStringForRuleZero(value, 'value');
    return;
  }
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype) {
      throw Error('RULE_ZERO_FORBIDDEN_KEY: Non-plain array prototype is refused.');
    }
    if (Object.getOwnPropertySymbols(value).length > 0) {
      throw Error('RULE_ZERO_FORBIDDEN_KEY: Symbol property on array is refused.');
    }
    for (const prop of Object.getOwnPropertyNames(value)) {
      if (prop === 'length') continue;
      if (!/^\d+$/.test(prop)) {
        throw Error(`RULE_ZERO_FORBIDDEN_KEY: Unexpected array property '${prop}' is refused.`);
      }
      assertNoRuleZeroKeys(value[Number(prop)], { allowSafeBoundaryBools, depth: depth + 1 });
    }
    return;
  }
  if (!value || typeof value !== 'object') return;

  if (!isPlainObject(value)) {
    throw Error('RULE_ZERO_FORBIDDEN_KEY: Non-plain object prototype is refused.');
  }
  if (Object.getOwnPropertySymbols(value).length > 0) {
    throw Error('RULE_ZERO_FORBIDDEN_KEY: Symbol property on object is refused.');
  }

  for (const key of Object.getOwnPropertyNames(value)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      throw Error('RULE_ZERO_FORBIDDEN_KEY: Prototype pollution key is refused.');
    }
    const norm = normalizeKey(key);
    const item = value[key];

    if (allowSafeBoundaryBools && hasOwn(SAFE_BOUNDARY_BOOL_KEYS, norm)) {
      if (item !== SAFE_BOUNDARY_BOOL_KEYS[norm]) {
        throw Error(`RULE_ZERO_FORBIDDEN_KEY: Unsafe boundary value for '${key}'.`);
      }
      continue;
    }

    const padded = `_${norm}_`;
    for (const token of RULE_ZERO_TOKENS) {
      if (norm === token || padded.includes(`_${token}_`) || norm.includes(token)) {
        throw Error(`RULE_ZERO_FORBIDDEN_KEY: Forbidden Rule Zero key '${key}' detected.`);
      }
    }

    screenStringForRuleZero(key, 'key');
    assertNoRuleZeroKeys(item, { allowSafeBoundaryBools, depth: depth + 1 });
  }
}

function assertControlGates(options) {
  if (options !== undefined && !isPlainObject(options)) {
    throw Error('INVALID_OPTIONS: Packet options must be a plain object.');
  }
  const opts = options ?? {};
  assertNoRuleZeroKeys(opts, { allowSafeBoundaryBools: false });

  // STOP supremacy: checked first, reading ONLY own properties.
  const hasStop = hasOwn(opts, 'humanStopActive');
  if (hasStop && typeof opts.humanStopActive !== 'boolean') {
    throw Error('INVALID_STOP_FLAG: humanStopActive must be a boolean.');
  }
  if (hasStop && opts.humanStopActive === true) {
    throw Error('HUMAN_STOP_ACTIVE: Export refused while human STOP is active.');
  }
  if (!hasOwn(opts, 'consentGranted') || opts.consentGranted !== true) {
    throw Error('CONSENT_REQUIRED: Explicit human consent (consentGranted: true) is required.');
  }
}

function validateSettlements(rawSettlements) {
  if (!Array.isArray(rawSettlements) || rawSettlements.length !== SETTLEMENT_ORDER.length) {
    throw Error('INVALID_SUMMARY: Invalid simSummary.settlements.');
  }
  const settlements = [];
  for (let i = 0; i < rawSettlements.length; i += 1) {
    const s = rawSettlements[i];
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
  return settlements;
}

function validateEvents(rawEvents) {
  if (!Array.isArray(rawEvents) || rawEvents.length > MAX_EVENTS) {
    throw Error('INVALID_SUMMARY: Invalid simSummary.events.');
  }
  const events = [];
  for (const e of rawEvents) {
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
  return events;
}

function buildEvidenceSummary(settlements, events) {
  return {
    settlementCount: settlements.length,
    eventCount: events.length,
    onlineSettlements: settlements.filter(s => s.online).map(s => s.name),
    reserveAlertSettlements: settlements.filter(s => s.atOrBelowReserve.length > 0).map(s => s.name),
    quarantinedTotal: settlements.reduce((sum, s) => sum + s.quarantinedPackages, 0),
    pendingTasksTotal: settlements.reduce((sum, s) => sum + s.pendingTasks, 0),
  };
}

async function computeCoreDedupKey({ simulationId, sourceCommit, seed, step, sourceEvidenceDigest }) {
  return sha256Hex(
    canonical({
      simulationId,
      sourceCommit,
      seed,
      step,
      sourceEvidenceDigest,
    }),
  );
}

async function validateSimSummary(simSummary) {
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Packet export requires Web Crypto (HTTPS or localhost).');
  }
  if (!isPlainObject(simSummary)) {
    throw Error('INVALID_SUMMARY: simSummary must be a plain object.');
  }

  // Screen recursively for Rule Zero keys, values, and non-plain prototypes first.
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
  if (!isValidIsoUtcMs(simSummary.generatedAt)) {
    throw Error('INVALID_SUMMARY: Invalid simSummary.generatedAt.');
  }
  if (!Number.isInteger(simSummary.seed) || simSummary.seed < 1 || simSummary.seed > 1000000) {
    throw Error('INVALID_SUMMARY: Invalid simSummary.seed.');
  }
  if (!nonNegSafeInt(simSummary.step)) {
    throw Error('INVALID_SUMMARY: Invalid simSummary.step.');
  }

  const settlements = validateSettlements(simSummary.settlements);
  const events = validateEvents(simSummary.events);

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
    evidenceSummary: buildEvidenceSummary(settlements, events),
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

  const dedupKey = await computeCoreDedupKey({
    simulationId: simSummary.simulationId,
    sourceCommit: simSummary.sourceCommit,
    seed: simSummary.seed,
    step: simSummary.step,
    sourceEvidenceDigest: simSummary.evidenceDigest,
  });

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
 * boundaries, internal consistency (sourceEvidenceDigest, evidenceSummary,
 * dedupKey), and deterministic SHA-256 packetDigest.
 */
export async function verifyEvidencePacket(packet) {
  if (!isPlainObject(packet)) return { ok: false, reason: 'INVALID_PACKET' };
  try {
    assertNoRuleZeroKeys(packet, { allowSafeBoundaryBools: true });
  } catch (err) {
    const code = String(err?.message || '').split(':', 1)[0];
    return { ok: false, reason: code || 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  const isPow = packet.schema === MARS_POW_PACKET_SCHEMA;
  const isCore = packet.schema === MARS_CORE_PACKET_SCHEMA;
  if (!isPow && !isCore) return { ok: false, reason: 'UNKNOWN_SCHEMA' };

  if (
    packet.sourceSchema !== SUMMARY_SCHEMA ||
    packet.sourceRepo !== SOURCE_REPO ||
    packet.modelVersion !== MODEL_VERSION ||
    typeof packet.sourceCommit !== 'string' ||
    !RE_HEX40.test(packet.sourceCommit) ||
    typeof packet.simulationId !== 'string' ||
    !RE_SIM_ID.test(packet.simulationId) ||
    !isValidIsoUtcMs(packet.generatedAt) ||
    !Number.isInteger(packet.seed) ||
    packet.seed < 1 ||
    packet.seed > 1000000 ||
    !nonNegSafeInt(packet.step) ||
    typeof packet.sourceEvidenceDigest !== 'string' ||
    !RE_HEX64.test(packet.sourceEvidenceDigest) ||
    packet.syntheticOnly !== true ||
    packet.liveTelemetry !== false ||
    packet.controlsHabitat !== false ||
    packet.pocketAccessed !== false ||
    packet.consentGranted !== true ||
    packet.humanStopActive !== false
  ) {
    return { ok: false, reason: 'BOUNDARY_VIOLATION' };
  }

  if (isPow) {
    if (
      packet.targetProtocol !== 'meku.pow/1' ||
      packet.unpaidOnly !== true ||
      packet.livePayments !== false ||
      packet.grantsAuthority !== false
    ) {
      return { ok: false, reason: 'POW_BOUNDARY_VIOLATION' };
    }
    let settlements;
    let events;
    try {
      settlements = validateSettlements(packet.settlements);
      events = validateEvents(packet.events);
    } catch (_err) {
      return { ok: false, reason: 'POW_BOUNDARY_VIOLATION' };
    }
    const expectedSourceDigest = await sha256Hex(canonical(events));
    if (packet.sourceEvidenceDigest !== expectedSourceDigest) {
      return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
    }
    const expectedSummary = buildEvidenceSummary(settlements, events);
    if (!isPlainObject(packet.evidenceSummary) || canonical(packet.evidenceSummary) !== canonical(expectedSummary)) {
      return { ok: false, reason: 'SUMMARY_INCONSISTENT' };
    }
  }

  if (isCore) {
    if (
      packet.targetLab !== 'meku-core-static-lab' ||
      packet.localOnly !== true ||
      packet.liveExecution !== false ||
      packet.maxScheduleItems !== MAX_SCHEDULE_ITEMS ||
      !Array.isArray(packet.scheduleItems) ||
      packet.scheduleItems.length > MAX_SCHEDULE_ITEMS
    ) {
      return { ok: false, reason: 'CORE_BOUNDARY_VIOLATION' };
    }
    const seen = new Set();
    for (const item of packet.scheduleItems) {
      if (
        !isPlainObject(item) ||
        typeof item.dedupKey !== 'string' ||
        !item.dedupKey ||
        seen.has(item.dedupKey) ||
        item.actionMode !== 'dry-run-inspect' ||
        item.requiresHumanApproval !== true
      ) {
        return { ok: false, reason: 'CORE_BOUNDARY_VIOLATION' };
      }
      seen.add(item.dedupKey);
    }
    const expectedDedupKey = await computeCoreDedupKey({
      simulationId: packet.simulationId,
      sourceCommit: packet.sourceCommit,
      seed: packet.seed,
      step: packet.step,
      sourceEvidenceDigest: packet.sourceEvidenceDigest,
    });
    if (packet.dedupKey !== expectedDedupKey) {
      return { ok: false, reason: 'DEDUP_KEY_MISMATCH' };
    }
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
