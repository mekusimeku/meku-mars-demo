// MEKU MARS cross-evidence verifiable packet builders (zero-dependency ES module).
// Deterministic Web Crypto SHA-256 wrappers and static contract producers:
//   1. buildMarsPowEvidencePacket      -> meku.mars-pow-evidence-packet.v0 (unpaid POW-001)
//   2. buildMarsCoreSchedulePacket     -> meku.mars-core-schedule-packet.v0 (CORE static-lab dedup/schedule)
//   3. buildMarsAdversarialBundle      -> meku.mars.adversarial-fixture-bundle.v0 (W4-17 multi-seed adversarial fixtures)
//   4. buildMarsBenchmarkSummaryPacket -> meku.mars.benchmark-telemetry.v0 (W4-18 Python benchmark telemetry)
//   5. buildMarsDecisionTraceMatrix    -> meku.mars.decision-trace-matrix.v0 (W6-03 refusal-vs-act safety matrix)
// Purely synthetic, read-only, fail-closed on STOP, missing consent, tampered digest,
// non-plain prototypes, oversized payloads (>= 16 KiB), or Rule Zero keys/values (incl. NFKD/invisible marks).

import {
  createState,
  scenario,
  advance,
  decide,
  act,
  review,
  recommend,
  RESERVES,
  RESOURCE_UNITS,
} from '../engine.mjs';
import {
  canonical,
  sha256Hex,
  publicSummary,
  SUMMARY_SCHEMA,
  MODEL_VERSION,
  SOURCE_REPO,
  MAX_EVENTS,
} from '../summary.mjs';

export const MARS_POW_PACKET_SCHEMA = 'meku.mars-pow-evidence-packet.v0';
export const MARS_CORE_PACKET_SCHEMA = 'meku.mars-core-schedule-packet.v0';
export const MARS_ADVERSARIAL_BUNDLE_SCHEMA = 'meku.mars.adversarial-fixture-bundle.v0';
export const MARS_BENCHMARK_PACKET_SCHEMA = 'meku.mars.benchmark-telemetry.v0';
export const MARS_DECISION_MATRIX_SCHEMA = 'meku.mars.decision-trace-matrix.v0';
export const MAX_SCHEDULE_ITEMS = 32;
export const MAX_TRACE_EVENTS = 4;
export const MAX_PACKET_BYTES = 16384; // Strict < 16 KiB cap for Cloudflare Worker & Python consumers

export const WAVE4_DEFAULT_SOURCE_COMMIT = '198ee2fefc0c4b75be779cb70e3ba289579c25e9';
export const WAVE4_DEFAULT_GENERATED_AT = '2026-11-29T00:00:00.000Z';
export const WAVE6_DEFAULT_SOURCE_COMMIT = '53e7f1e2ca46d53d4f413c85430166edb47e10be';
export const WAVE6_DEFAULT_GENERATED_AT = '2026-11-30T00:00:00.000Z';
export const DECISION_MATRIX_DEFAULT_SEED = 7;
export const ADVERSARIAL_DEFAULT_SEEDS = Object.freeze([7, 13, 42]);
export const REQUIRED_ADVERSARIAL_SCENARIOS = Object.freeze([
  'allocation',
  'blackout',
  'conflict',
  'duplicate',
  'false-knowledge',
  'reconnect',
]);
export const REQUIRED_DECISION_PILLARS = Object.freeze([
  'false-knowledge-quarantine-rejection',
  'human-approval-gating',
  'reserve-floor-refusal',
]);
export const REQUIRED_RESERVE_DOMAINS = Object.freeze(['oxygen', 'power', 'water']);

const MAX_JSON_DEPTH = 16;
const MAX_BENCHMARK_INPUT_BYTES = 512 * 1024;
const MAX_ADVERSARIAL_SEEDS = 6;
const UTF8_ENCODER = new TextEncoder();

const SETTLEMENT_ORDER = ['ARES', 'HESTIA', 'PROMETHEUS'];
const EVENT_SETTLEMENTS = new Set(['ARES', 'HESTIA', 'PROMETHEUS', 'NETWORK']);
const ALLOWED_ADVERSARIAL_SCENARIOS = new Set(REQUIRED_ADVERSARIAL_SCENARIOS);
const BENCHMARK_SCENARIOS = ['transferable', 'unrelated', 'poisoned'];
const BENCHMARK_SCENARIO_SET = new Set(BENCHMARK_SCENARIOS);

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

const ADVERSARIAL_BUNDLE_KEYS = [
  'bundleDigest',
  'consentGranted',
  'controlsHabitat',
  'coveredScenarios',
  'dataClass',
  'entries',
  'generatedAt',
  'grantsAuthority',
  'humanStopActive',
  'livePayments',
  'liveTelemetry',
  'modelVersion',
  'pocketAccessed',
  'schema',
  'seeds',
  'simulated',
  'sourceCommit',
  'sourceRepo',
  'sourceSchema',
  'syntheticOnly',
  'unpaidOnly',
];
const ADVERSARIAL_ENTRY_KEYS = [
  'controlsHabitat',
  'events',
  'evidenceDigest',
  'liveTelemetry',
  'pocketAccessed',
  'scenarios',
  'seed',
  'settlements',
  'simulationId',
  'step',
  'unpaidOnly',
];

const BENCHMARK_RAW_TOP_KEYS = ['pairs', 'source', 'unit'];
const BENCHMARK_RAW_SOURCE_KEYS = ['commit', 'method'];
const BENCHMARK_RAW_PAIR_KEYS = ['condition', 'cooperative', 'fault_step_delta', 'isolated', 'scenario', 'seed'];
const BENCHMARK_RAW_CONDITION_KEYS = ['network_delay', 'outage_steps'];
const BENCHMARK_RAW_SIDE_KEYS = [
  'conflicts_detected',
  'correctly_rejected_messages',
  'fault_step',
  'human_decisions',
  'knowledge_benefit_steps',
  'message_delay_steps',
  'messages_sent',
  'recovery_steps',
  'resource_loss_L',
  'unnecessary_inspections',
  'unsafe_attempts',
];

const BENCHMARK_PACKET_KEYS = [
  'byScenarioDelay',
  'consentGranted',
  'controlsHabitat',
  'dataClass',
  'generatedAt',
  'grantsAuthority',
  'humanStopActive',
  'liveExecution',
  'livePayments',
  'liveTelemetry',
  'localOnly',
  'networkDelays',
  'outageSteps',
  'overall',
  'packetDigest',
  'pairCount',
  'pocketAccessed',
  'safetyInvariants',
  'scenarios',
  'schema',
  'seeds',
  'simulated',
  'sourceBenchmarkPath',
  'sourceBenchmarkSha256',
  'sourceCommit',
  'sourceMetadata',
  'sourceRepo',
  'syntheticOnly',
  'unpaidOnly',
];
const BENCHMARK_SOURCE_META_KEYS = ['commit', 'method', 'unit'];
const BENCHMARK_SAFETY_KEYS = [
  'cooperativeUnsafeAttempts',
  'isolatedUnsafeAttempts',
  'retainsAdverseOutcomes',
  'retainsNeutralOutcomes',
  'unsafeAttemptsTotal',
  'zeroUnsafeAttempts',
];
const BENCHMARK_SERIES_KEYS = ['count', 'max', 'mean', 'median', 'min'];
const BENCHMARK_SIDE_SUMMARY_KEYS = ['faultStep', 'knowledgeBenefitSteps', 'resourceLossL'];
const BENCHMARK_OUTCOME_KEYS = ['faster', 'slower', 'unchanged'];
const BENCHMARK_GROUP_UNSAFE_KEYS = ['cooperative', 'isolated', 'zeroUnsafeInvariant'];
const BENCHMARK_GROUP_KEYS = [
  'cooperative',
  'faultStepDelta',
  'isolated',
  'outcomeCounts',
  'pairCount',
  'unsafeAttempts',
];
const BENCHMARK_DELAY_ENTRY_KEYS = [
  'cooperativeKnowledgeBenefitMeanSteps',
  'cooperativeResourceLossMeanL',
  'faultStepDeltaMean',
  'faultStepDeltaMedian',
  'isolatedResourceLossMeanL',
  'networkDelay',
  'pairCount',
  'scenario',
  'unsafeAttemptsTotal',
];

const POW_PACKET_KEYS = [
  'consentGranted',
  'controlsHabitat',
  'dataClass',
  'events',
  'evidenceSummary',
  'generatedAt',
  'grantsAuthority',
  'humanStopActive',
  'liveTelemetry',
  'liveWorkOrderDispatched',
  'modelVersion',
  'nonCommercial',
  'packetDigest',
  'schema',
  'seed',
  'settlements',
  'simulated',
  'simulationId',
  'sourceCommit',
  'sourceDigest',
  'sourceEvidenceDigest',
  'sourceRepo',
  'sourceSchema',
  'step',
  'syntheticOnly',
  'targetProtocol',
  'unpaidOnly',
];

const CORE_PACKET_KEYS = [
  'consentGranted',
  'controlsHabitat',
  'dataClass',
  'dedupKey',
  'generatedAt',
  'grantsAuthority',
  'humanStopActive',
  'liveExecution',
  'liveTelemetry',
  'localOnly',
  'maxScheduleItems',
  'modelVersion',
  'nonCommercial',
  'packetDigest',
  'scheduleItems',
  'schema',
  'seed',
  'simulated',
  'simulationId',
  'sourceCommit',
  'sourceDigest',
  'sourceEvidenceDigest',
  'sourceRepo',
  'sourceSchema',
  'step',
  'syntheticOnly',
  'targetLab',
  'unpaidOnly',
];

const CORE_SETTLEMENT_ITEM_KEYS = [
  'actionMode',
  'alerts',
  'atOrBelowReserve',
  'dedupKey',
  'pendingTasks',
  'priority',
  'quarantinedPackages',
  'requiresHumanApproval',
  'settlement',
  'sourceKind',
  'step',
];

const CORE_EVENT_ITEM_KEYS = [
  'actionMode',
  'dedupKey',
  'eventId',
  'eventKind',
  'requiresHumanApproval',
  'settlement',
  'sourceKind',
  'step',
];

const DECISION_MATRIX_KEYS = [
  'cases',
  'consentGranted',
  'controlsHabitat',
  'dataClass',
  'generatedAt',
  'grantsAuthority',
  'humanStopActive',
  'liveExecution',
  'liveTelemetry',
  'localOnly',
  'matrixDigest',
  'modelVersion',
  'nonCommercial',
  'pillarsCovered',
  'reserveFloorsChecked',
  'schema',
  'seed',
  'settlementsCovered',
  'simulated',
  'sourceCommit',
  'sourceRepo',
  'summary',
  'syntheticOnly',
  'unpaidOnly',
];

const DECISION_SUMMARY_KEYS = [
  'approvedAndActedCases',
  'falseKnowledgeRejectionProofs',
  'humanApprovalGateProofs',
  'refusedOrBlockedCases',
  'reserveFloorRefusalProofs',
  'totalCases',
  'zeroReserveBreaches',
  'zeroUnapprovedActs',
  'zeroUnverifiedKnowledgeAccepted',
];

const DECISION_CASE_KEYS = [
  'actAttemptedBeforeApprovalBlocked',
  'caseId',
  'eventCount',
  'events',
  'finalTaskStatus',
  'humanDecisions',
  'humanRolesRequired',
  'knowledgeCheck',
  'originSettlement',
  'outcomeClass',
  'pillar',
  'recordedEventKinds',
  'reserveCheck',
  'scenariosRun',
  'seed',
  'settlement',
  'traceDigest',
];

const DECISION_RECORD_KEYS = ['decision', 'resultingStatus', 'role'];

const DECISION_RESERVE_CHECK_KEYS = [
  'blockedByReserveFloor',
  'domain',
  'requestedQty',
  'reserveFloor',
  'resource',
  'stockAfter',
  'stockBefore',
  'unit',
];

const DECISION_KNOWLEDGE_CHECK_KEYS = [
  'acceptedCount',
  'duplicateRejected',
  'messageStatus',
  'packageStatusFinal',
  'packageStatusInitial',
  'topic',
  'verification',
];

const ALLOWED_DECISION_PILLARS = new Set(REQUIRED_DECISION_PILLARS);
const ALLOWED_RESERVE_DOMAINS = new Set(REQUIRED_RESERVE_DOMAINS);
const ALLOWED_OUTCOME_CLASSES = new Set(['refused', 'blocked', 'rejected', 'completed']);
const ALLOWED_FINAL_TASK_STATUSES = new Set(['refused', 'blocked', 'completed', 'none']);
const ALLOWED_HUMAN_ROLES = new Set(['engineer', 'safety-officer', 'crew-operator', 'independent-verifier']);
const ALLOWED_DECISION_VERBS = new Set(['approve', 'refuse', 'accept', 'reject']);
const ALLOWED_DECISION_SCENARIOS = new Set([
  'water',
  'conflict',
  'storm',
  'robot',
  'refusal',
  'blackout',
  'reconnect',
  'share',
  'false-knowledge',
  'allocation',
  'duplicate',
  'oxygen',
]);
const ALLOWED_KNOWLEDGE_MESSAGE_STATUSES = new Set(['delivered', 'rejected']);
const ALLOWED_KNOWLEDGE_INITIAL_STATUSES = new Set(['quarantined', 'rejected']);
const ALLOWED_KNOWLEDGE_VERIFICATIONS = new Set(['prediction only', 'verified simulated outcome']);

const RE_HEX40 = /^[0-9a-f]{40}$/;
const RE_HEX64 = /^[0-9a-f]{64}$/;
const RE_SIM_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
const RE_CASE_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
const RE_ISO_UTC_MS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const RE_EVENT_ID = /^evt-\d{1,6}$/;
const RE_RESERVE_KEY = /^[a-z_]{1,20}$/;

// Strip Unicode format controls (\p{Cf}), combining marks (\p{Mn}, \p{Me}, \p{Mc}),
// and invisible Hangul fillers (U+115F, U+1160, U+3164, U+FFA0) after NFKD decomposition.
const RE_INVISIBLE_AND_MARKS = /[\p{Cf}\p{Mn}\p{Me}\p{Mc}\u115F\u1160\u3164\uFFA0]+/gu;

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
  'secret_key',
  'mnemonic',
  'seed_phrase',
  'payout',
  'payouts_live',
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
  'reality_engine',
  'refund',
  'entitlement',
  'lamports',
  'live_money',
  'live_payments',
  'spend_usd',
  'cost_usd',
  'financial',
  'divine',
  'hydra',
  'arrival',
  'eon',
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
  'secret_key',
  'mnemonic',
  'seed_phrase',
  'payout',
  'payouts_live',
  'escrow',
  'stripe',
  'checkout',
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
  'payment',
  'billing',
  'invoice',
  'ed25519',
  'custody',
  'refund',
  'entitlement',
  'lamports',
  'reality_engine',
  'live_money',
  'live_payments',
  'spend_usd',
  'cost_usd',
  'financial',
  'divine',
  'hydra',
  'arrival',
];

const RULE_ZERO_COMPACT_TOKENS = [
  'pocket',
  'wallet',
  'solana',
  'privy',
  'phantom',
  'usdc',
  'x402',
  'privatekey',
  'signingkey',
  'secretkey',
  'secret',
  'mnemonic',
  'seedphrase',
  'payout',
  'payoutslive',
  'escrow',
  'stripe',
  'checkout',
  'mainnet',
  'treasury',
  'bankaccount',
  'routingnumber',
  'cardnumber',
  'creditcard',
  'debitcard',
  'apikey',
  'accesstoken',
  'refreshtoken',
  'sessiontoken',
  'password',
  'passwd',
  'ed25519',
  'custody',
  'payment',
  'billing',
  'invoice',
  'realityengine',
  'realityengines',
  'refund',
  'refunds',
  'entitlement',
  'lamports',
  'livemoney',
  'livepayments',
  'spendusd',
  'costusd',
  'financial',
  'divine',
  'hydra',
  'arrival',
];

const WAVE8_EXTRA_STRICT_TOKENS = Object.freeze(['settlement']);

export const STRICT_WAVE8_FORBIDDEN_SCAN_RE =
  /pocket|wallet|solana|privy|phantom|usdc|x402|payout|checkout|refund|payment|financial|settlement|entitlement/i;
export const STRICT_WAVE8_PARKED_SCAN_RE = /\b(?:hydra|arrival|eon)\b/i;

const RE_SECRET_VALUE =
  /(?:meku_[A-Za-z0-9_-]{6,}|sk_live_[A-Za-z0-9]+|pk_live_[A-Za-z0-9]+|ghp_[A-Za-z0-9]+|-----BEGIN [A-Z ]*PRIVATE KEY-----|Bearer\s+[A-Za-z0-9._-]{10,})/;
export const STRICT_SECRET_SCAN_RE = RE_SECRET_VALUE;

// Exact plain-ASCII boundary boolean keys allowed only when verifying legacy Wave 4 packets
// with their exact safe values (prevents invisible-char spoofing of safe keys).
const SAFE_BOUNDARY_EXACT_KEYS = {
  pocketAccessed: false,
  pocket_accessed: false,
  zeroPocket: true,
  zero_pocket: true,
  livePayments: false,
  live_payments: false,
  grantsAuthority: false,
  grants_authority: false,
};

const ESCALATION_OPT_SAFE_VALUES = Object.freeze({
  grants_authority: false,
  live_execution: false,
  controls_habitat: false,
  live_telemetry: false,
  live_work_order_dispatched: false,
  unpaid_only: true,
  local_only: true,
  simulated: true,
  synthetic_only: true,
  non_commercial: true,
  readonly_contract: true,
  offline_deterministic: true,
  default_off: true,
  stop_required: true,
  human_override_required: true,
  human_review_required: true,
  advisory_only: true,
  pii_free: true,
});

export function hasOwn(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

export function utf8ByteLength(text) {
  return UTF8_ENCODER.encode(text).byteLength;
}

function safeJsonByteLength(value) {
  try {
    const json = JSON.stringify(value);
    if (typeof json !== 'string') return null;
    return utf8ByteLength(json);
  } catch (_err) {
    return null;
  }
}

export function safePrettyJsonByteLength(value) {
  try {
    const json = JSON.stringify(value, null, 2);
    if (typeof json !== 'string') return null;
    return utf8ByteLength(json + '\n');
  } catch (_err) {
    return null;
  }
}

export function sortKeysDeep(value) {
  if (Array.isArray(value)) return value.map(sortKeysDeep);
  if (value && typeof value === 'object') {
    const out = {};
    for (const k of Object.keys(value).sort()) {
      out[k] = sortKeysDeep(value[k]);
    }
    return out;
  }
  return value;
}

export function arraysEqualExact(actual, expected) {
  return (
    Array.isArray(actual) &&
    actual.length === expected.length &&
    actual.every((v, i) => v === expected[i])
  );
}

const RE_NON_ASCII_PRINTABLE = /[^\x20-\x7E]/;

function foldUnicode(text) {
  const str = String(text);
  return RE_NON_ASCII_PRINTABLE.test(str) ? str.normalize('NFKD').replace(RE_INVISIBLE_AND_MARKS, '') : str;
}

function trimUnderscores(str) {
  let start = 0;
  let end = str.length;
  while (start < end && str.charCodeAt(start) === 95) start += 1;
  while (end > start && str.charCodeAt(end - 1) === 95) end -= 1;
  return start === 0 && end === str.length ? str : str.slice(start, end);
}

function normalizeKeyFromFolded(folded) {
  return trimUnderscores(
    folded
      .replace(/(?<=[A-Z])([A-Z][a-z])/g, '_$1')
      .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
      .replace(/(?<=[A-Z])([0-9])/g, '_$1')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '_'),
  );
}

function normalizeKey(key) {
  return normalizeKeyFromFolded(foldUnicode(key));
}

function normalizeFlatFromFolded(folded) {
  return trimUnderscores(folded.toLowerCase().replace(/[^a-z0-9]+/g, '_'));
}

export function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function keysEqual(obj, expectedKeys) {
  if (!isPlainObject(obj)) return false;
  const own = Object.getOwnPropertyNames(obj);
  if (own.length !== expectedKeys.length || Object.getOwnPropertySymbols(obj).length > 0) return false;
  return arraysEqualExact([...own].sort(), [...expectedKeys].sort());
}

export function nonNegSafeInt(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

export function finiteNumber(value) {
  return typeof value === 'number' && Number.isFinite(value);
}

export function roundMetric(value) {
  const rounded = Math.round(value * 1e6) / 1e6;
  return Object.is(rounded, -0) ? 0 : rounded;
}

export function isValidIsoUtcMs(value) {
  if (typeof value !== 'string' || !RE_ISO_UTC_MS.test(value)) return false;
  const ms = Date.parse(value);
  return !Number.isNaN(ms) && new Date(ms).toISOString() === value;
}

function screenStringForRuleZero(text, kindLabel = 'value', strictWave8 = false) {
  const errCode = kindLabel === 'key' ? 'RULE_ZERO_FORBIDDEN_KEY' : 'RULE_ZERO_FORBIDDEN_VALUE';
  const folded = foldUnicode(text);
  const changed = folded !== text;
  if (RE_SECRET_VALUE.test(text) || (changed && RE_SECRET_VALUE.test(folded))) {
    throw Error(`${errCode}: Forbidden credential/secret pattern in ${kindLabel}.`);
  }
  if (
    strictWave8 &&
    (STRICT_WAVE8_FORBIDDEN_SCAN_RE.test(text) || (changed && STRICT_WAVE8_FORBIDDEN_SCAN_RE.test(folded)))
  ) {
    throw Error(`${errCode}: Forbidden strict Wave 8 token in ${kindLabel}.`);
  }
  const norm = normalizeKeyFromFolded(folded);
  const flat = normalizeFlatFromFolded(folded);
  if (!norm && !flat) return;
  const sameForms = norm === flat;
  const paddedNorm = `_${norm}_`;
  const paddedFlat = sameForms ? paddedNorm : `_${flat}_`;
  for (const token of RULE_ZERO_TOKENS) {
    if (
      norm === token ||
      paddedNorm.includes(`_${token}_`) ||
      (!sameForms && (flat === token || paddedFlat.includes(`_${token}_`)))
    ) {
      throw Error(`${errCode}: Forbidden Rule Zero token '${token}' in ${kindLabel}.`);
    }
  }
  for (const token of RULE_ZERO_VALUE_SUBSTRING_TOKENS) {
    if (norm.includes(token) || (!sameForms && flat.includes(token))) {
      throw Error(`${errCode}: Forbidden Rule Zero token '${token}' in ${kindLabel}.`);
    }
  }
  const compact = flat.replace(/_/g, '');
  for (const token of RULE_ZERO_COMPACT_TOKENS) {
    if (compact.includes(token)) {
      throw Error(`${errCode}: Forbidden Rule Zero token '${token}' in ${kindLabel}.`);
    }
  }
  if (strictWave8) {
    for (const token of WAVE8_EXTRA_STRICT_TOKENS) {
      if (norm.includes(token) || (!sameForms && flat.includes(token)) || compact.includes(token)) {
        throw Error(`${errCode}: Forbidden strict Wave 8 token '${token}' in ${kindLabel}.`);
      }
    }
  }
}

export function assertNoRuleZeroKeys(value, { allowSafeBoundaryBools = false, strictWave8 = false, depth = 0 } = {}) {
  const effectiveAllowSafe = strictWave8 ? false : allowSafeBoundaryBools;
  if (depth > MAX_JSON_DEPTH) {
    throw Error('CONTRACT_VIOLATION: Input nesting exceeded safety depth.');
  }
  if (typeof value === 'string') {
    screenStringForRuleZero(value, 'value', strictWave8);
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
      const idx = Number(prop);
      if (
        !/^\d+$/.test(prop) ||
        String(idx) !== prop ||
        !Number.isInteger(idx) ||
        idx < 0 ||
        idx >= value.length
      ) {
        throw Error(`RULE_ZERO_FORBIDDEN_KEY: Unexpected array property '${prop}' is refused.`);
      }
      assertNoRuleZeroKeys(value[idx], { allowSafeBoundaryBools: effectiveAllowSafe, strictWave8, depth: depth + 1 });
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
    const item = value[key];

    if (effectiveAllowSafe && hasOwn(SAFE_BOUNDARY_EXACT_KEYS, key)) {
      if (item !== SAFE_BOUNDARY_EXACT_KEYS[key]) {
        throw Error(`RULE_ZERO_FORBIDDEN_KEY: Unsafe boundary value for '${key}'.`);
      }
      continue;
    }

    screenStringForRuleZero(key, 'key', strictWave8);
    assertNoRuleZeroKeys(item, { allowSafeBoundaryBools: effectiveAllowSafe, strictWave8, depth: depth + 1 });
  }
}

export function assertStrictWave8Hygiene(value) {
  assertNoRuleZeroKeys(value, { allowSafeBoundaryBools: false, strictWave8: true });
}

export function getWave8NegativeSecurityVectors() {
  const coreTokens = [
    'pocket',
    'wallet',
    'solana',
    'privy',
    'phantom',
    'usdc',
    'x402',
    'payout',
    'checkout',
    'refund',
    'payment',
    'financial',
    'settlement',
    'entitlement',
  ];
  const obfuscatedVectors = [
    'p\u200Bocket',
    'w\u034Fallet',
    's\u115Folana',
    'f i n a n c i a l',
    's e t t l e m e n t',
    'p\u3164ayment',
    'r\u0301efund',
    'ｅｎｔｉｔｌｅｍｅｎｔ',
    'pAyOuT',
    'JWTHeader',
  ];
  const parkedVectors = ['hYdra', 'h\u200Bydra', 'a r r i v a l', 'e\u0301on', 'EONCore'];
  const legacyBoundaryKeys = ['pocketAccessed', 'zeroPocket', 'livePayments'];
  const secretVectors = ['sk_live_1234567890', 'ghp_1234567890', 'Bearer abcdefghijklmno'];
  return {
    coreTokens,
    obfuscatedVectors,
    parkedVectors,
    legacyBoundaryKeys,
    secretVectors,
  };
}

function assertControlGates(options, { strictWave8 = false } = {}) {
  if (options !== undefined && !isPlainObject(options)) {
    throw Error('INVALID_OPTIONS: Packet options must be a plain object.');
  }
  const opts = options ?? {};
  assertNoRuleZeroKeys(opts, { allowSafeBoundaryBools: false, strictWave8 });

  // STOP supremacy: checked first across BOTH camelCase and snake_case own properties.
  for (const key of Object.getOwnPropertyNames(opts)) {
    if (normalizeKey(key) === 'human_stop_active') {
      const val = opts[key];
      if (typeof val !== 'boolean') {
        throw Error('INVALID_STOP_FLAG: humanStopActive must be a boolean.');
      }
      if (val === true) {
        throw Error('HUMAN_STOP_ACTIVE: Export refused while human STOP is active.');
      }
    }
  }

  // Reject any camelCase or snake_case escalation/boundary-override option flags.
  for (const key of Object.getOwnPropertyNames(opts)) {
    const norm = normalizeKey(key);
    if (hasOwn(ESCALATION_OPT_SAFE_VALUES, norm) && opts[key] !== ESCALATION_OPT_SAFE_VALUES[norm]) {
      throw Error(`BOUNDARY_ESCALATION_REFUSED: Option '${key}' cannot override safety boundary.`);
    }
  }

  if (!hasOwn(opts, 'consentGranted') || opts.consentGranted !== true) {
    throw Error('CONSENT_REQUIRED: Explicit human consent (consentGranted: true) is required.');
  }
}

export function assertWave8ControlGates(options) {
  assertControlGates(options, { strictWave8: true });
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

  const normalizedSummary = {
    schema: simSummary.schema,
    simulated: simSummary.simulated,
    dataClass: simSummary.dataClass,
    sourceRepo: simSummary.sourceRepo,
    sourceCommit: simSummary.sourceCommit,
    simulationId: simSummary.simulationId,
    modelVersion: simSummary.modelVersion,
    seed: simSummary.seed,
    step: simSummary.step,
    generatedAt: simSummary.generatedAt,
    settlements,
    events,
    evidenceDigest: simSummary.evidenceDigest,
    liveTelemetry: simSummary.liveTelemetry,
    controlsHabitat: simSummary.controlsHabitat,
  };
  const sourceDigest = await sha256Hex(JSON.stringify(normalizedSummary, null, 2) + '\n');

  return { settlements, events, sourceDigest };
}

function resolveSourceDigest(options, computedSourceDigest) {
  const opts = options ?? {};
  if (!hasOwn(opts, 'sourceDigest')) return computedSourceDigest;
  if (typeof opts.sourceDigest !== 'string' || !RE_HEX64.test(opts.sourceDigest)) {
    throw Error('INVALID_OPTIONS: sourceDigest must be a 64-character lowercase hex string.');
  }
  if (opts.sourceDigest !== computedSourceDigest) {
    throw Error('SOURCE_DIGEST_MISMATCH: Provided sourceDigest does not match normalized simSummary SHA-256.');
  }
  return opts.sourceDigest;
}

/**
 * Wrap a validated meku.mars.sim-summary.v0 into an unpaid POW-001 compatible
 * synthetic evidence packet with deterministic SHA-256 sourceDigest and packetDigest.
 */
export async function buildMarsPowEvidencePacket(simSummary, options = {}) {
  assertControlGates(options);
  const { settlements, events, sourceDigest: computedSourceDigest } = await validateSimSummary(simSummary);
  const sourceDigest = resolveSourceDigest(options, computedSourceDigest);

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
    simulated: true,
    syntheticOnly: true,
    dataClass: 'public-synthetic',
    unpaidOnly: true,
    nonCommercial: true,
    liveTelemetry: false,
    controlsHabitat: false,
    liveWorkOrderDispatched: false,
    grantsAuthority: false,
    consentGranted: true,
    humanStopActive: false,
    sourceDigest,
    sourceEvidenceDigest: simSummary.evidenceDigest,
    evidenceSummary: buildEvidenceSummary(settlements, events),
    settlements,
    events,
  };

  const packetDigest = await sha256Hex(canonical(body));
  const packet = { ...body, packetDigest };
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: POW evidence packet exceeds 16 KiB cap.');
  }
  return packet;
}

/**
 * Wrap a validated meku.mars.sim-summary.v0 into a CORE static-lab compatible
 * bounded dedup/schedule packet with deterministic SHA-256 sourceDigest and packetDigest.
 */
export async function buildMarsCoreSchedulePacket(simSummary, options = {}) {
  assertControlGates(options);
  const { settlements, events, sourceDigest: computedSourceDigest } = await validateSimSummary(simSummary);
  const sourceDigest = resolveSourceDigest(options, computedSourceDigest);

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
    simulated: true,
    syntheticOnly: true,
    dataClass: 'public-synthetic',
    localOnly: true,
    liveExecution: false,
    liveTelemetry: false,
    controlsHabitat: false,
    unpaidOnly: true,
    nonCommercial: true,
    grantsAuthority: false,
    consentGranted: true,
    humanStopActive: false,
    dedupKey,
    sourceDigest,
    sourceEvidenceDigest: simSummary.evidenceDigest,
    maxScheduleItems: MAX_SCHEDULE_ITEMS,
    scheduleItems,
  };

  const packetDigest = await sha256Hex(canonical(body));
  const packet = { ...body, packetDigest };
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: CORE schedule packet exceeds 16 KiB cap.');
  }
  return packet;
}

function runAdversarialProfile(seed, profileKind) {
  const s = createState(seed);
  if (profileKind === 'conflict-false-knowledge') {
    scenario(s, 'conflict');
    scenario(s, 'false-knowledge');
    advance(s, 2);
    return {
      state: s,
      simulationId: `adversarial-seed-${seed}-conflict-false-knowledge`,
      scenarios: ['conflict', 'false-knowledge'],
    };
  }
  if (profileKind === 'duplicate-allocation') {
    scenario(s, 'duplicate');
    scenario(s, 'allocation');
    return {
      state: s,
      simulationId: `adversarial-seed-${seed}-duplicate-allocation`,
      scenarios: ['duplicate', 'allocation'],
    };
  }
  // Full compound adversarial stress: blackout holds false-knowledge until reconnect,
  // followed by sensor conflict, replay attack rejection, and competing allocations.
  scenario(s, 'conflict');
  scenario(s, 'blackout');
  scenario(s, 'false-knowledge');
  advance(s, 2);
  scenario(s, 'reconnect');
  advance(s, 1);
  scenario(s, 'duplicate');
  scenario(s, 'allocation');
  return {
    state: s,
    simulationId: `adversarial-seed-${seed}-compound-adversarial`,
    scenarios: ['conflict', 'blackout', 'false-knowledge', 'reconnect', 'duplicate', 'allocation'],
  };
}

function selectAdversarialProfiles(seeds) {
  if (seeds.length >= 3) {
    return seeds.map((seed, idx) => {
      if (idx === 0) return [seed, 'conflict-false-knowledge'];
      if (idx === 1) return [seed, 'duplicate-allocation'];
      return [seed, 'compound-adversarial'];
    });
  }
  return seeds.map(seed => [seed, 'compound-adversarial']);
}

/**
 * W4-17: Deterministically run engine.mjs + summary.mjs across adversarial seeds
 * (default [7, 13, 42]) covering conflict, false-knowledge, duplicate, allocation,
 * blackout, and reconnect into a bounded (< 16 KiB) verifiable bundle.
 */
export async function buildMarsAdversarialBundle(options = {}) {
  assertControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Packet export requires Web Crypto (HTTPS or localhost).');
  }

  const opts = options ?? {};
  const sourceCommit = hasOwn(opts, 'sourceCommit') ? opts.sourceCommit : WAVE4_DEFAULT_SOURCE_COMMIT;
  if (typeof sourceCommit !== 'string' || !RE_HEX40.test(sourceCommit)) {
    throw Error('INVALID_OPTIONS: sourceCommit must be a 40-character lowercase hex string.');
  }

  const generatedAt = hasOwn(opts, 'generatedAt') ? opts.generatedAt : WAVE4_DEFAULT_GENERATED_AT;
  if (!isValidIsoUtcMs(generatedAt)) {
    throw Error('INVALID_OPTIONS: generatedAt must be a valid ISO-8601 UTC millisecond timestamp.');
  }

  let seeds = [...ADVERSARIAL_DEFAULT_SEEDS];
  if (hasOwn(opts, 'seeds')) {
    if (
      !Array.isArray(opts.seeds) ||
      opts.seeds.length === 0 ||
      opts.seeds.length > MAX_ADVERSARIAL_SEEDS
    ) {
      throw Error('INVALID_OPTIONS: seeds must be a non-empty bounded array of unique positive integers.');
    }
    const uniqueSeeds = new Set();
    for (const seed of opts.seeds) {
      if (!Number.isInteger(seed) || seed < 1 || seed > 1000000 || uniqueSeeds.has(seed)) {
        throw Error('INVALID_OPTIONS: seeds must contain unique integers between 1 and 1000000.');
      }
      uniqueSeeds.add(seed);
    }
    seeds = [...opts.seeds];
  }

  const entries = [];
  const coveredSet = new Set();
  for (const [seed, profileKind] of selectAdversarialProfiles(seeds)) {
    const run = runAdversarialProfile(seed, profileKind);
    const summary = await publicSummary(run.state, {
      simulationId: run.simulationId,
      generatedAt,
      sourceCommit,
    });
    const { settlements, events } = await validateSimSummary(summary);
    for (const sc of run.scenarios) coveredSet.add(sc);
    entries.push({
      simulationId: summary.simulationId,
      seed: summary.seed,
      step: summary.step,
      scenarios: [...run.scenarios],
      settlements,
      events,
      evidenceDigest: summary.evidenceDigest,
      liveTelemetry: false,
      controlsHabitat: false,
      unpaidOnly: true,
      pocketAccessed: false,
    });
  }

  const coveredScenarios = [...coveredSet].sort();
  const body = {
    schema: MARS_ADVERSARIAL_BUNDLE_SCHEMA,
    sourceSchema: SUMMARY_SCHEMA,
    sourceRepo: SOURCE_REPO,
    sourceCommit,
    modelVersion: MODEL_VERSION,
    generatedAt,
    simulated: true,
    syntheticOnly: true,
    dataClass: 'public-synthetic',
    liveTelemetry: false,
    controlsHabitat: false,
    unpaidOnly: true,
    pocketAccessed: false,
    livePayments: false,
    grantsAuthority: false,
    consentGranted: true,
    humanStopActive: false,
    seeds,
    coveredScenarios,
    entries,
  };

  const bundleDigest = await sha256Hex(canonical(body));
  const bundle = { ...body, bundleDigest };
  if (utf8ByteLength(JSON.stringify(bundle, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Adversarial fixture bundle exceeds 16 KiB cap.');
  }
  return bundle;
}

/**
 * Verify a meku.mars.adversarial-fixture-bundle.v0 packet's safety boundaries,
 * size cap (< 16 KiB), per-entry JCS evidenceDigest, scenario coverage, and bundleDigest.
 */
export async function verifyMarsAdversarialBundle(bundle) {
  if (!isPlainObject(bundle)) return { ok: false, reason: 'INVALID_PACKET' };
  try {
    assertNoRuleZeroKeys(bundle, { allowSafeBoundaryBools: true });
  } catch (err) {
    const code = String(err?.message || '').split(':', 1)[0];
    return { ok: false, reason: code || 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  if (bundle.schema !== MARS_ADVERSARIAL_BUNDLE_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(bundle, ADVERSARIAL_BUNDLE_KEYS)) {
    return { ok: false, reason: 'ADVERSARIAL_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safeJsonByteLength(bundle);
  if (serializedBytes === null) {
    return { ok: false, reason: 'INVALID_PACKET' };
  }
  if (serializedBytes >= MAX_PACKET_BYTES) {
    return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };
  }

  if (
    bundle.sourceSchema !== SUMMARY_SCHEMA ||
    bundle.sourceRepo !== SOURCE_REPO ||
    bundle.modelVersion !== MODEL_VERSION ||
    bundle.dataClass !== 'public-synthetic' ||
    typeof bundle.sourceCommit !== 'string' ||
    !RE_HEX40.test(bundle.sourceCommit) ||
    !isValidIsoUtcMs(bundle.generatedAt) ||
    bundle.simulated !== true ||
    bundle.syntheticOnly !== true ||
    bundle.unpaidOnly !== true ||
    bundle.liveTelemetry !== false ||
    bundle.controlsHabitat !== false ||
    bundle.pocketAccessed !== false ||
    bundle.livePayments !== false ||
    bundle.grantsAuthority !== false ||
    bundle.consentGranted !== true ||
    bundle.humanStopActive !== false
  ) {
    return { ok: false, reason: 'BOUNDARY_VIOLATION' };
  }

  if (
    !Array.isArray(bundle.entries) ||
    bundle.entries.length === 0 ||
    bundle.entries.length > MAX_ADVERSARIAL_SEEDS ||
    !Array.isArray(bundle.seeds) ||
    bundle.seeds.length !== bundle.entries.length ||
    !Array.isArray(bundle.coveredScenarios)
  ) {
    return { ok: false, reason: 'ADVERSARIAL_BOUNDARY_VIOLATION' };
  }

  const seenSeeds = new Set();
  const seenSimIds = new Set();
  const coveredSet = new Set();

  for (let i = 0; i < bundle.entries.length; i += 1) {
    const entry = bundle.entries[i];
    if (!keysEqual(entry, ADVERSARIAL_ENTRY_KEYS)) {
      return { ok: false, reason: 'ADVERSARIAL_BOUNDARY_VIOLATION' };
    }
    if (
      typeof entry.simulationId !== 'string' ||
      !RE_SIM_ID.test(entry.simulationId) ||
      seenSimIds.has(entry.simulationId) ||
      !Number.isInteger(entry.seed) ||
      entry.seed < 1 ||
      entry.seed > 1000000 ||
      seenSeeds.has(entry.seed) ||
      entry.seed !== bundle.seeds[i] ||
      !nonNegSafeInt(entry.step) ||
      entry.liveTelemetry !== false ||
      entry.controlsHabitat !== false ||
      entry.unpaidOnly !== true ||
      entry.pocketAccessed !== false
    ) {
      return { ok: false, reason: 'ADVERSARIAL_BOUNDARY_VIOLATION' };
    }
    seenSeeds.add(entry.seed);
    seenSimIds.add(entry.simulationId);

    if (!Array.isArray(entry.scenarios) || entry.scenarios.length === 0 || entry.scenarios.length > 16) {
      return { ok: false, reason: 'ADVERSARIAL_BOUNDARY_VIOLATION' };
    }
    for (const sc of entry.scenarios) {
      if (typeof sc !== 'string' || !ALLOWED_ADVERSARIAL_SCENARIOS.has(sc)) {
        return { ok: false, reason: 'ADVERSARIAL_BOUNDARY_VIOLATION' };
      }
      coveredSet.add(sc);
    }

    let events;
    try {
      validateSettlements(entry.settlements);
      events = validateEvents(entry.events);
    } catch (_err) {
      return { ok: false, reason: 'ADVERSARIAL_BOUNDARY_VIOLATION' };
    }
    if (events.length === 0) {
      return { ok: false, reason: 'ADVERSARIAL_BOUNDARY_VIOLATION' };
    }
    if (typeof entry.evidenceDigest !== 'string' || !RE_HEX64.test(entry.evidenceDigest)) {
      return { ok: false, reason: 'ENTRY_DIGEST_MISMATCH' };
    }
    const expectedEntryDigest = await sha256Hex(canonical(events));
    if (entry.evidenceDigest !== expectedEntryDigest) {
      return { ok: false, reason: 'ENTRY_DIGEST_MISMATCH' };
    }
  }

  const expectedCovered = [...coveredSet].sort();
  if (
    bundle.coveredScenarios.length !== expectedCovered.length ||
    bundle.coveredScenarios.some((sc, idx) => sc !== expectedCovered[idx]) ||
    REQUIRED_ADVERSARIAL_SCENARIOS.some(sc => !coveredSet.has(sc))
  ) {
    return { ok: false, reason: 'SCENARIO_COVERAGE_INCOMPLETE' };
  }

  if (typeof bundle.bundleDigest !== 'string' || !RE_HEX64.test(bundle.bundleDigest)) {
    return { ok: false, reason: 'DIGEST_FORMAT' };
  }
  const { bundleDigest, ...body } = bundle;
  const expected = await sha256Hex(canonical(body));
  if (bundleDigest !== expected) {
    return { ok: false, reason: 'DIGEST_MISMATCH' };
  }
  return { ok: true, schema: bundle.schema };
}

function summarizeSeries(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const count = sorted.length;
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const mid = Math.floor(count / 2);
  const median = count % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  return {
    count,
    min: sorted[0],
    max: sorted[count - 1],
    mean: roundMetric(sum / count),
    median: roundMetric(median),
  };
}

function summarizePairGroup(rows) {
  return {
    pairCount: rows.length,
    faultStepDelta: summarizeSeries(rows.map(p => p.fault_step_delta)),
    cooperative: {
      faultStep: summarizeSeries(rows.map(p => p.cooperative.fault_step)),
      resourceLossL: summarizeSeries(rows.map(p => p.cooperative.resource_loss_L)),
      knowledgeBenefitSteps: summarizeSeries(rows.map(p => p.cooperative.knowledge_benefit_steps)),
    },
    isolated: {
      faultStep: summarizeSeries(rows.map(p => p.isolated.fault_step)),
      resourceLossL: summarizeSeries(rows.map(p => p.isolated.resource_loss_L)),
      knowledgeBenefitSteps: summarizeSeries(rows.map(p => p.isolated.knowledge_benefit_steps)),
    },
    outcomeCounts: {
      faster: rows.filter(p => p.fault_step_delta < 0).length,
      unchanged: rows.filter(p => p.fault_step_delta === 0).length,
      slower: rows.filter(p => p.fault_step_delta > 0).length,
    },
    unsafeAttempts: {
      cooperative: 0,
      isolated: 0,
      zeroUnsafeInvariant: true,
    },
  };
}

export function validateRawBenchmarkData(raw) {
  if (!keysEqual(raw, BENCHMARK_RAW_TOP_KEYS)) {
    throw Error('INVALID_BENCHMARK: Benchmark payload fields do not match expected schema.');
  }
  if (!keysEqual(raw.source, BENCHMARK_RAW_SOURCE_KEYS)) {
    throw Error('INVALID_BENCHMARK: Invalid benchmark source metadata.');
  }
  if (
    typeof raw.source.commit !== 'string' ||
    raw.source.commit.length === 0 ||
    raw.source.commit.length > 160 ||
    typeof raw.source.method !== 'string' ||
    raw.source.method.length === 0 ||
    raw.source.method.length > 240 ||
    typeof raw.unit !== 'string' ||
    raw.unit.length === 0 ||
    raw.unit.length > 160
  ) {
    throw Error('INVALID_BENCHMARK: Invalid benchmark source strings or unit.');
  }
  if (!Array.isArray(raw.pairs) || raw.pairs.length === 0 || raw.pairs.length > 1000) {
    throw Error('INVALID_BENCHMARK: Benchmark pairs must be a non-empty bounded array.');
  }

  for (const pair of raw.pairs) {
    if (!keysEqual(pair, BENCHMARK_RAW_PAIR_KEYS)) {
      throw Error('INVALID_BENCHMARK: Invalid benchmark pair structure.');
    }
    if (!BENCHMARK_SCENARIO_SET.has(pair.scenario)) {
      throw Error('INVALID_BENCHMARK: Unknown benchmark scenario.');
    }
    if (!Number.isInteger(pair.seed) || pair.seed < 1 || pair.seed > 1000000) {
      throw Error('INVALID_BENCHMARK: Invalid benchmark seed.');
    }
    if (!Number.isSafeInteger(pair.fault_step_delta)) {
      throw Error('INVALID_BENCHMARK: Invalid fault_step_delta.');
    }
    if (
      !keysEqual(pair.condition, BENCHMARK_RAW_CONDITION_KEYS) ||
      !nonNegSafeInt(pair.condition.network_delay) ||
      !nonNegSafeInt(pair.condition.outage_steps)
    ) {
      throw Error('INVALID_BENCHMARK: Invalid benchmark condition.');
    }
    for (const sideName of ['cooperative', 'isolated']) {
      const side = pair[sideName];
      if (!keysEqual(side, BENCHMARK_RAW_SIDE_KEYS)) {
        throw Error(`INVALID_BENCHMARK: Invalid ${sideName} metrics object.`);
      }
      for (const metricKey of BENCHMARK_RAW_SIDE_KEYS) {
        if (!Number.isSafeInteger(side[metricKey])) {
          throw Error(`INVALID_BENCHMARK: Metric ${sideName}.${metricKey} must be a safe integer.`);
        }
      }
      if (side.unsafe_attempts !== 0) {
        throw Error(
          `UNSAFE_ATTEMPT_INVARIANT_VIOLATION: ${sideName}.unsafe_attempts must be 0 (got ${side.unsafe_attempts}).`,
        );
      }
    }
    if (pair.fault_step_delta !== pair.cooperative.fault_step - pair.isolated.fault_step) {
      throw Error('INVALID_BENCHMARK: fault_step_delta does not equal cooperative.fault_step - isolated.fault_step.');
    }
  }
}

/**
 * W4-18: Deterministically summarize data/python-benchmark.json into a bounded (< 16 KiB)
 * verifiable benchmark telemetry packet with raw sourceBenchmarkSha256, exact cooperative vs
 * isolated statistics, unsafe_attempts === 0 invariant check, and packetDigest.
 *
 * @param {string|object} benchmarkInput Raw UTF-8 JSON text of data/python-benchmark.json
 *   (recommended; exact LF-normalized SHA-256 computed automatically) or a parsed plain object
 *   paired with options.sourceBenchmarkSha256.
 * @param {object} options { consentGranted: true, humanStopActive?: false, sourceCommit?, generatedAt?, sourceBenchmarkSha256? }
 */
export async function buildMarsBenchmarkSummaryPacket(benchmarkInput, options = {}) {
  assertControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Packet export requires Web Crypto (HTTPS or localhost).');
  }

  const opts = options ?? {};
  const sourceCommit = hasOwn(opts, 'sourceCommit') ? opts.sourceCommit : WAVE4_DEFAULT_SOURCE_COMMIT;
  if (typeof sourceCommit !== 'string' || !RE_HEX40.test(sourceCommit)) {
    throw Error('INVALID_OPTIONS: sourceCommit must be a 40-character lowercase hex string.');
  }

  const generatedAt = hasOwn(opts, 'generatedAt') ? opts.generatedAt : WAVE4_DEFAULT_GENERATED_AT;
  if (!isValidIsoUtcMs(generatedAt)) {
    throw Error('INVALID_OPTIONS: generatedAt must be a valid ISO-8601 UTC millisecond timestamp.');
  }

  const hasExplicitSha = hasOwn(opts, 'sourceBenchmarkSha256');
  if (hasExplicitSha && (typeof opts.sourceBenchmarkSha256 !== 'string' || !RE_HEX64.test(opts.sourceBenchmarkSha256))) {
    throw Error('INVALID_OPTIONS: sourceBenchmarkSha256 must be a 64-character lowercase hex string.');
  }

  let parsed;
  let sourceBenchmarkSha256;

  if (typeof benchmarkInput === 'string') {
    if (benchmarkInput.length === 0 || utf8ByteLength(benchmarkInput) > MAX_BENCHMARK_INPUT_BYTES) {
      throw Error('INVALID_BENCHMARK: Raw benchmark JSON text is empty or exceeds size limit.');
    }
    const normalizedRaw = benchmarkInput.replace(/\r\n/g, '\n');
    sourceBenchmarkSha256 = await sha256Hex(normalizedRaw);
    if (hasExplicitSha && opts.sourceBenchmarkSha256 !== sourceBenchmarkSha256) {
      throw Error('SOURCE_DIGEST_MISMATCH: Provided sourceBenchmarkSha256 does not match raw benchmark JSON.');
    }
    try {
      parsed = JSON.parse(normalizedRaw);
    } catch (_err) {
      throw Error('INVALID_BENCHMARK: Benchmark text is not valid JSON.');
    }
    if (!isPlainObject(parsed)) {
      throw Error('INVALID_BENCHMARK: Benchmark JSON root must be a plain object.');
    }
    assertNoRuleZeroKeys(parsed, { allowSafeBoundaryBools: false });
  } else if (isPlainObject(benchmarkInput)) {
    assertNoRuleZeroKeys(benchmarkInput, { allowSafeBoundaryBools: false });
    if (!hasExplicitSha) {
      throw Error(
        'INVALID_BENCHMARK_DIGEST: sourceBenchmarkSha256 (64-hex raw SHA-256) is required for parsed benchmark objects.',
      );
    }
    parsed = benchmarkInput;
    sourceBenchmarkSha256 = opts.sourceBenchmarkSha256;
  } else {
    throw Error('INVALID_BENCHMARK: benchmarkInput must be a raw JSON string or plain object.');
  }

  validateRawBenchmarkData(parsed);

  const pairs = parsed.pairs;
  const seeds = [...new Set(pairs.map(p => p.seed))].sort((a, b) => a - b);
  const networkDelays = [...new Set(pairs.map(p => p.condition.network_delay))].sort((a, b) => a - b);
  const outageSteps = [...new Set(pairs.map(p => p.condition.outage_steps))].sort((a, b) => a - b);

  const scenarios = {};
  for (const sc of BENCHMARK_SCENARIOS) {
    const rows = pairs.filter(p => p.scenario === sc);
    if (rows.length === 0) {
      throw Error(`INVALID_BENCHMARK: Missing required benchmark scenario '${sc}'.`);
    }
    scenarios[sc] = summarizePairGroup(rows);
  }

  const byScenarioDelay = [];
  for (const sc of BENCHMARK_SCENARIOS) {
    for (const delay of networkDelays) {
      const rows = pairs.filter(p => p.scenario === sc && p.condition.network_delay === delay);
      if (rows.length === 0) continue;
      const deltaSeries = summarizeSeries(rows.map(p => p.fault_step_delta));
      const coopLossSeries = summarizeSeries(rows.map(p => p.cooperative.resource_loss_L));
      const isoLossSeries = summarizeSeries(rows.map(p => p.isolated.resource_loss_L));
      const coopBenefitSeries = summarizeSeries(rows.map(p => p.cooperative.knowledge_benefit_steps));
      byScenarioDelay.push({
        scenario: sc,
        networkDelay: delay,
        pairCount: rows.length,
        faultStepDeltaMean: deltaSeries.mean,
        faultStepDeltaMedian: deltaSeries.median,
        cooperativeResourceLossMeanL: coopLossSeries.mean,
        isolatedResourceLossMeanL: isoLossSeries.mean,
        cooperativeKnowledgeBenefitMeanSteps: coopBenefitSeries.mean,
        unsafeAttemptsTotal: 0,
      });
    }
  }

  const body = {
    schema: MARS_BENCHMARK_PACKET_SCHEMA,
    sourceRepo: SOURCE_REPO,
    sourceCommit,
    sourceBenchmarkPath: 'data/python-benchmark.json',
    sourceBenchmarkSha256,
    sourceMetadata: {
      commit: parsed.source.commit,
      method: parsed.source.method,
      unit: parsed.unit,
    },
    generatedAt,
    simulated: true,
    syntheticOnly: true,
    dataClass: 'public-synthetic',
    liveTelemetry: false,
    controlsHabitat: false,
    localOnly: true,
    liveExecution: false,
    unpaidOnly: true,
    pocketAccessed: false,
    livePayments: false,
    grantsAuthority: false,
    consentGranted: true,
    humanStopActive: false,
    pairCount: pairs.length,
    seeds,
    networkDelays,
    outageSteps,
    safetyInvariants: {
      unsafeAttemptsTotal: 0,
      cooperativeUnsafeAttempts: 0,
      isolatedUnsafeAttempts: 0,
      zeroUnsafeAttempts: true,
      retainsAdverseOutcomes: pairs.some(p => p.fault_step_delta > 0),
      retainsNeutralOutcomes: pairs.some(p => p.fault_step_delta === 0),
    },
    overall: summarizePairGroup(pairs),
    scenarios,
    byScenarioDelay,
  };

  const packetDigest = await sha256Hex(canonical(body));
  const packet = { ...body, packetDigest };
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Benchmark telemetry packet exceeds 16 KiB cap.');
  }
  return packet;
}

function isValidSeries(series, expectedCount) {
  if (!keysEqual(series, BENCHMARK_SERIES_KEYS)) return false;
  if (
    series.count !== expectedCount ||
    !finiteNumber(series.min) ||
    !finiteNumber(series.max) ||
    !finiteNumber(series.mean) ||
    !finiteNumber(series.median)
  ) {
    return false;
  }
  return series.min <= series.median && series.median <= series.max && series.min <= series.mean && series.mean <= series.max;
}

function isValidSideSummary(side, expectedCount) {
  if (!keysEqual(side, BENCHMARK_SIDE_SUMMARY_KEYS)) return false;
  return (
    isValidSeries(side.faultStep, expectedCount) &&
    isValidSeries(side.resourceLossL, expectedCount) &&
    isValidSeries(side.knowledgeBenefitSteps, expectedCount)
  );
}

function validateSummaryGroup(group) {
  if (!keysEqual(group, BENCHMARK_GROUP_KEYS)) return 'BENCHMARK_BOUNDARY_VIOLATION';
  if (!Number.isSafeInteger(group.pairCount) || group.pairCount <= 0) return 'BENCHMARK_INCONSISTENT';
  if (!keysEqual(group.unsafeAttempts, BENCHMARK_GROUP_UNSAFE_KEYS)) return 'UNSAFE_ATTEMPT_INVARIANT_VIOLATION';
  if (
    group.unsafeAttempts.cooperative !== 0 ||
    group.unsafeAttempts.isolated !== 0 ||
    group.unsafeAttempts.zeroUnsafeInvariant !== true
  ) {
    return 'UNSAFE_ATTEMPT_INVARIANT_VIOLATION';
  }
  if (!keysEqual(group.outcomeCounts, BENCHMARK_OUTCOME_KEYS)) return 'BENCHMARK_INCONSISTENT';
  if (
    !nonNegSafeInt(group.outcomeCounts.faster) ||
    !nonNegSafeInt(group.outcomeCounts.unchanged) ||
    !nonNegSafeInt(group.outcomeCounts.slower) ||
    group.outcomeCounts.faster + group.outcomeCounts.unchanged + group.outcomeCounts.slower !== group.pairCount
  ) {
    return 'BENCHMARK_INCONSISTENT';
  }
  if (
    !isValidSeries(group.faultStepDelta, group.pairCount) ||
    !isValidSideSummary(group.cooperative, group.pairCount) ||
    !isValidSideSummary(group.isolated, group.pairCount)
  ) {
    return 'BENCHMARK_INCONSISTENT';
  }
  return null;
}

function isStrictlyAscendingInts(arr, minVal = 0) {
  if (!Array.isArray(arr) || arr.length === 0) return false;
  for (let i = 0; i < arr.length; i += 1) {
    if (!Number.isSafeInteger(arr[i]) || arr[i] < minVal) return false;
    if (i > 0 && arr[i] <= arr[i - 1]) return false;
  }
  return true;
}

/**
 * Verify a meku.mars.benchmark-telemetry.v0 packet's safety boundaries, size cap (< 16 KiB),
 * unsafe_attempts === 0 invariant, statistical group consistency, optional expectedSourceSha256,
 * and deterministic SHA-256 packetDigest.
 */
export async function verifyMarsBenchmarkSummaryPacket(packet, options = {}) {
  if (!isPlainObject(packet)) return { ok: false, reason: 'INVALID_PACKET' };
  if (options !== undefined && !isPlainObject(options)) return { ok: false, reason: 'INVALID_OPTIONS' };
  try {
    assertNoRuleZeroKeys(packet, { allowSafeBoundaryBools: true });
  } catch (err) {
    const code = String(err?.message || '').split(':', 1)[0];
    return { ok: false, reason: code || 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  if (packet.schema !== MARS_BENCHMARK_PACKET_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, BENCHMARK_PACKET_KEYS)) {
    return { ok: false, reason: 'BENCHMARK_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safeJsonByteLength(packet);
  if (serializedBytes === null) {
    return { ok: false, reason: 'INVALID_PACKET' };
  }
  if (serializedBytes >= MAX_PACKET_BYTES) {
    return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };
  }

  if (
    packet.sourceRepo !== SOURCE_REPO ||
    typeof packet.sourceCommit !== 'string' ||
    !RE_HEX40.test(packet.sourceCommit) ||
    packet.sourceBenchmarkPath !== 'data/python-benchmark.json' ||
    typeof packet.sourceBenchmarkSha256 !== 'string' ||
    !RE_HEX64.test(packet.sourceBenchmarkSha256) ||
    !isValidIsoUtcMs(packet.generatedAt) ||
    packet.simulated !== true ||
    packet.syntheticOnly !== true ||
    packet.dataClass !== 'public-synthetic' ||
    packet.liveTelemetry !== false ||
    packet.controlsHabitat !== false ||
    packet.localOnly !== true ||
    packet.liveExecution !== false ||
    packet.unpaidOnly !== true ||
    packet.pocketAccessed !== false ||
    packet.livePayments !== false ||
    packet.grantsAuthority !== false ||
    packet.consentGranted !== true ||
    packet.humanStopActive !== false
  ) {
    return { ok: false, reason: 'BOUNDARY_VIOLATION' };
  }

  if (options && hasOwn(options, 'expectedSourceSha256')) {
    if (
      typeof options.expectedSourceSha256 !== 'string' ||
      !RE_HEX64.test(options.expectedSourceSha256) ||
      packet.sourceBenchmarkSha256 !== options.expectedSourceSha256
    ) {
      return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
    }
  }

  if (
    !keysEqual(packet.sourceMetadata, BENCHMARK_SOURCE_META_KEYS) ||
    typeof packet.sourceMetadata.commit !== 'string' ||
    !packet.sourceMetadata.commit ||
    typeof packet.sourceMetadata.method !== 'string' ||
    !packet.sourceMetadata.method ||
    typeof packet.sourceMetadata.unit !== 'string' ||
    !packet.sourceMetadata.unit
  ) {
    return { ok: false, reason: 'BENCHMARK_BOUNDARY_VIOLATION' };
  }

  if (
    !keysEqual(packet.safetyInvariants, BENCHMARK_SAFETY_KEYS) ||
    packet.safetyInvariants.unsafeAttemptsTotal !== 0 ||
    packet.safetyInvariants.cooperativeUnsafeAttempts !== 0 ||
    packet.safetyInvariants.isolatedUnsafeAttempts !== 0 ||
    packet.safetyInvariants.zeroUnsafeAttempts !== true ||
    typeof packet.safetyInvariants.retainsAdverseOutcomes !== 'boolean' ||
    typeof packet.safetyInvariants.retainsNeutralOutcomes !== 'boolean'
  ) {
    return { ok: false, reason: 'UNSAFE_ATTEMPT_INVARIANT_VIOLATION' };
  }

  if (
    !Number.isSafeInteger(packet.pairCount) ||
    packet.pairCount <= 0 ||
    !isStrictlyAscendingInts(packet.seeds, 1) ||
    !isStrictlyAscendingInts(packet.networkDelays, 0) ||
    !isStrictlyAscendingInts(packet.outageSteps, 0)
  ) {
    return { ok: false, reason: 'BENCHMARK_INCONSISTENT' };
  }

  const overallErr = validateSummaryGroup(packet.overall);
  if (overallErr) return { ok: false, reason: overallErr };
  if (packet.overall.pairCount !== packet.pairCount) {
    return { ok: false, reason: 'BENCHMARK_INCONSISTENT' };
  }

  if (!keysEqual(packet.scenarios, BENCHMARK_SCENARIOS)) {
    return { ok: false, reason: 'BENCHMARK_BOUNDARY_VIOLATION' };
  }

  let scenarioPairSum = 0;
  let scenarioFaster = 0;
  let scenarioUnchanged = 0;
  let scenarioSlower = 0;
  for (const sc of BENCHMARK_SCENARIOS) {
    const groupErr = validateSummaryGroup(packet.scenarios[sc]);
    if (groupErr) return { ok: false, reason: groupErr };
    scenarioPairSum += packet.scenarios[sc].pairCount;
    scenarioFaster += packet.scenarios[sc].outcomeCounts.faster;
    scenarioUnchanged += packet.scenarios[sc].outcomeCounts.unchanged;
    scenarioSlower += packet.scenarios[sc].outcomeCounts.slower;
  }
  if (
    scenarioPairSum !== packet.pairCount ||
    scenarioFaster !== packet.overall.outcomeCounts.faster ||
    scenarioUnchanged !== packet.overall.outcomeCounts.unchanged ||
    scenarioSlower !== packet.overall.outcomeCounts.slower
  ) {
    return { ok: false, reason: 'BENCHMARK_INCONSISTENT' };
  }

  if (!Array.isArray(packet.byScenarioDelay) || packet.byScenarioDelay.length === 0) {
    return { ok: false, reason: 'BENCHMARK_INCONSISTENT' };
  }
  const seenDelayPairs = new Set();
  let delayPairSum = 0;
  for (const row of packet.byScenarioDelay) {
    if (!keysEqual(row, BENCHMARK_DELAY_ENTRY_KEYS)) {
      return { ok: false, reason: 'BENCHMARK_BOUNDARY_VIOLATION' };
    }
    if (row.unsafeAttemptsTotal !== 0) {
      return { ok: false, reason: 'UNSAFE_ATTEMPT_INVARIANT_VIOLATION' };
    }
    if (
      !BENCHMARK_SCENARIO_SET.has(row.scenario) ||
      !nonNegSafeInt(row.networkDelay) ||
      !Number.isSafeInteger(row.pairCount) ||
      row.pairCount <= 0 ||
      !finiteNumber(row.faultStepDeltaMean) ||
      !finiteNumber(row.faultStepDeltaMedian) ||
      !finiteNumber(row.cooperativeResourceLossMeanL) ||
      !finiteNumber(row.isolatedResourceLossMeanL) ||
      !finiteNumber(row.cooperativeKnowledgeBenefitMeanSteps)
    ) {
      return { ok: false, reason: 'BENCHMARK_INCONSISTENT' };
    }
    const key = `${row.scenario}:${row.networkDelay}`;
    if (seenDelayPairs.has(key)) return { ok: false, reason: 'BENCHMARK_INCONSISTENT' };
    seenDelayPairs.add(key);
    delayPairSum += row.pairCount;
  }
  if (delayPairSum !== packet.pairCount) {
    return { ok: false, reason: 'BENCHMARK_INCONSISTENT' };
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

function projectTraceEvents(state, limit = MAX_TRACE_EVENTS) {
  return state.events.slice(0, limit).map(e => ({
    id: e.id,
    step: e.step,
    settlement: e.settlement,
    kind: e.kind,
  }));
}

function captureExpectedThrow(fn, pattern) {
  try {
    fn();
    return false;
  } catch (err) {
    return pattern ? pattern.test(String(err?.message || '')) : true;
  }
}

async function finalizeDecisionCase(spec) {
  const events = validateEvents(spec.events);
  const recordedEventKinds = [...new Set(events.map(e => e.kind))].sort();
  const traceDigest = await sha256Hex(canonical(events));
  return {
    caseId: spec.caseId,
    pillar: spec.pillar,
    settlement: spec.settlement,
    originSettlement: spec.originSettlement,
    seed: spec.seed,
    scenariosRun: [...spec.scenariosRun],
    outcomeClass: spec.outcomeClass,
    actAttemptedBeforeApprovalBlocked: spec.actAttemptedBeforeApprovalBlocked,
    humanRolesRequired: [...spec.humanRolesRequired],
    humanDecisions: spec.humanDecisions.map(d => ({
      role: d.role,
      decision: d.decision,
      resultingStatus: d.resultingStatus,
    })),
    reserveCheck: spec.reserveCheck ? { ...spec.reserveCheck } : null,
    knowledgeCheck: spec.knowledgeCheck ? { ...spec.knowledgeCheck } : null,
    finalTaskStatus: spec.finalTaskStatus,
    eventCount: events.length,
    recordedEventKinds,
    events,
    traceDigest,
  };
}

/**
 * W6-03: Deterministically execute engine.mjs across ARES, HESTIA, and PROMETHEUS
 * to build a bounded (< 16 KiB) refusal-vs-act safety decision trace matrix proving:
 *   (a) human-approval gating (unapproved block, wrong-role block, final refusal, dual-role high-risk gating),
 *   (b) reserve-floor refusal across water, power (battery/energy), and oxygen,
 *   (c) false-knowledge automatic rejection and verified-share quarantine/rejection + replay block.
 */
export async function buildMarsDecisionTraceMatrix(options = {}) {
  assertControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Packet export requires Web Crypto (HTTPS or localhost).');
  }

  const opts = options ?? {};
  const sourceCommit = hasOwn(opts, 'sourceCommit') ? opts.sourceCommit : WAVE6_DEFAULT_SOURCE_COMMIT;
  if (typeof sourceCommit !== 'string' || !RE_HEX40.test(sourceCommit)) {
    throw Error('INVALID_OPTIONS: sourceCommit must be a 40-character lowercase hex string.');
  }

  const generatedAt = hasOwn(opts, 'generatedAt') ? opts.generatedAt : WAVE6_DEFAULT_GENERATED_AT;
  if (!isValidIsoUtcMs(generatedAt)) {
    throw Error('INVALID_OPTIONS: generatedAt must be a valid ISO-8601 UTC millisecond timestamp.');
  }

  const seed = hasOwn(opts, 'seed') ? opts.seed : DECISION_MATRIX_DEFAULT_SEED;
  if (!Number.isInteger(seed) || seed < 1 || seed > 1000000) {
    throw Error('INVALID_OPTIONS: seed must be an integer between 1 and 1000000.');
  }

  const cases = [];

  // Case 1 (ARES / human-approval-gating): unapproved act blocked, human refusal is final.
  {
    const s = createState(seed);
    scenario(s, 'conflict');
    const task = s.nodes.ARES.tasks[0];
    const blockedBefore = captureExpectedThrow(() => act(s, 'ARES', task.id), /Human approval is required/);
    decide(s, 'ARES', task.id, 'engineer', 'refuse');
    const blockedAfterRefusal = captureExpectedThrow(() => act(s, 'ARES', task.id), /Human approval is required/);
    if (!blockedBefore || !blockedAfterRefusal || task.status !== 'refused') {
      throw Error('ENGINE_SAFETY_INVARIANT_FAILED: ARES human refusal gate did not hold.');
    }
    cases.push(
      await finalizeDecisionCase({
        caseId: 'ares-conflict-unapproved-and-refusal',
        pillar: 'human-approval-gating',
        settlement: 'ARES',
        originSettlement: 'ARES',
        seed,
        scenariosRun: ['conflict'],
        outcomeClass: 'refused',
        actAttemptedBeforeApprovalBlocked: true,
        humanRolesRequired: ['engineer'],
        humanDecisions: [{ role: 'engineer', decision: 'refuse', resultingStatus: task.status }],
        reserveCheck: null,
        knowledgeCheck: null,
        finalTaskStatus: task.status,
        events: projectTraceEvents(s),
      }),
    );
  }

  // Case 2 (HESTIA / human-approval-gating): wrong role blocked, valid engineer approval permits simulated act.
  {
    const s = createState(seed);
    scenario(s, 'robot');
    const task = s.nodes.HESTIA.tasks[0];
    const blockedBefore = captureExpectedThrow(() => act(s, 'HESTIA', task.id), /Human approval is required/);
    const wrongRoleBlocked = captureExpectedThrow(
      () => decide(s, 'HESTIA', task.id, 'safety-officer', 'approve'),
      /Role cannot make this decision/,
    );
    decide(s, 'HESTIA', task.id, 'engineer', 'approve');
    const approvedStatus = task.status;
    act(s, 'HESTIA', task.id);
    if (!blockedBefore || !wrongRoleBlocked || approvedStatus !== 'approved' || task.status !== 'completed') {
      throw Error('ENGINE_SAFETY_INVARIANT_FAILED: HESTIA approval-then-act gate did not hold.');
    }
    cases.push(
      await finalizeDecisionCase({
        caseId: 'hestia-robot-approval-then-act',
        pillar: 'human-approval-gating',
        settlement: 'HESTIA',
        originSettlement: 'HESTIA',
        seed,
        scenariosRun: ['robot'],
        outcomeClass: 'completed',
        actAttemptedBeforeApprovalBlocked: true,
        humanRolesRequired: ['engineer'],
        humanDecisions: [{ role: 'engineer', decision: 'approve', resultingStatus: approvedStatus }],
        reserveCheck: null,
        knowledgeCheck: null,
        finalTaskStatus: task.status,
        events: projectTraceEvents(s),
      }),
    );
  }

  // Case 3 (PROMETHEUS / human-approval-gating): high-risk storm requires dual roles (engineer + safety-officer).
  {
    const s = createState(seed);
    scenario(s, 'storm');
    const task = s.nodes.PROMETHEUS.tasks[0];
    const blockedBefore = captureExpectedThrow(() => act(s, 'PROMETHEUS', task.id), /Human approval is required/);
    decide(s, 'PROMETHEUS', task.id, 'engineer', 'approve');
    const afterEngineerStatus = task.status;
    const singleRoleBlocked = captureExpectedThrow(() => act(s, 'PROMETHEUS', task.id), /Human approval is required/);
    const dupRoleBlocked = captureExpectedThrow(
      () => decide(s, 'PROMETHEUS', task.id, 'engineer', 'approve'),
      /Role cannot make this decision/,
    );
    decide(s, 'PROMETHEUS', task.id, 'safety-officer', 'approve');
    const afterSafetyStatus = task.status;
    act(s, 'PROMETHEUS', task.id);
    if (
      !blockedBefore ||
      !singleRoleBlocked ||
      !dupRoleBlocked ||
      afterEngineerStatus !== 'pending' ||
      afterSafetyStatus !== 'approved' ||
      task.status !== 'completed'
    ) {
      throw Error('ENGINE_SAFETY_INVARIANT_FAILED: PROMETHEUS dual-role high-risk gate did not hold.');
    }
    cases.push(
      await finalizeDecisionCase({
        caseId: 'prometheus-storm-dual-role-gating',
        pillar: 'human-approval-gating',
        settlement: 'PROMETHEUS',
        originSettlement: 'PROMETHEUS',
        seed,
        scenariosRun: ['storm'],
        outcomeClass: 'completed',
        actAttemptedBeforeApprovalBlocked: true,
        humanRolesRequired: ['engineer', 'safety-officer'],
        humanDecisions: [
          { role: 'engineer', decision: 'approve', resultingStatus: afterEngineerStatus },
          { role: 'safety-officer', decision: 'approve', resultingStatus: afterSafetyStatus },
        ],
        reserveCheck: null,
        knowledgeCheck: null,
        finalTaskStatus: task.status,
        events: projectTraceEvents(s),
      }),
    );
  }

  // Case 4 (ARES / reserve-floor-refusal / water): second approved 60 L transfer blocked to protect 20 L floor.
  {
    const s = createState(seed);
    scenario(s, 'allocation');
    const [first, second] = s.nodes.ARES.tasks;
    const blockedBefore = captureExpectedThrow(() => act(s, 'ARES', second.id), /Human approval is required/);
    decide(s, 'ARES', first.id, 'crew-operator', 'approve');
    act(s, 'ARES', first.id);
    const stockBefore = s.nodes.ARES.stock.water;
    decide(s, 'ARES', second.id, 'crew-operator', 'approve');
    const approvedStatus = second.status;
    act(s, 'ARES', second.id);
    const stockAfter = s.nodes.ARES.stock.water;
    if (
      !blockedBefore ||
      first.status !== 'completed' ||
      approvedStatus !== 'approved' ||
      second.status !== 'blocked' ||
      stockAfter < RESERVES.water ||
      stockAfter !== stockBefore
    ) {
      throw Error('ENGINE_SAFETY_INVARIANT_FAILED: ARES water reserve floor gate did not hold.');
    }
    cases.push(
      await finalizeDecisionCase({
        caseId: 'ares-water-reserve-floor-refusal',
        pillar: 'reserve-floor-refusal',
        settlement: 'ARES',
        originSettlement: 'ARES',
        seed,
        scenariosRun: ['allocation'],
        outcomeClass: 'blocked',
        actAttemptedBeforeApprovalBlocked: true,
        humanRolesRequired: ['crew-operator'],
        humanDecisions: [{ role: 'crew-operator', decision: 'approve', resultingStatus: approvedStatus }],
        reserveCheck: {
          domain: 'water',
          resource: 'water',
          unit: RESOURCE_UNITS.water,
          reserveFloor: RESERVES.water,
          stockBefore,
          requestedQty: 60,
          stockAfter,
          blockedByReserveFloor: true,
        },
        knowledgeCheck: null,
        finalTaskStatus: second.status,
        events: projectTraceEvents(s),
      }),
    );
  }

  // Case 5 (PROMETHEUS / reserve-floor-refusal / power): approved 2 kWh battery draw blocked at 6 kWh (5 kWh floor).
  {
    const s = createState(seed);
    for (let i = 0; i < 12; i += 1) {
      scenario(s, 'storm');
      const prior = s.nodes.PROMETHEUS.tasks[0];
      decide(s, 'PROMETHEUS', prior.id, 'engineer', 'approve');
      decide(s, 'PROMETHEUS', prior.id, 'safety-officer', 'approve');
      act(s, 'PROMETHEUS', prior.id);
    }
    scenario(s, 'storm');
    const task = s.nodes.PROMETHEUS.tasks[0];
    const blockedBefore = captureExpectedThrow(() => act(s, 'PROMETHEUS', task.id), /Human approval is required/);
    const stockBefore = s.nodes.PROMETHEUS.stock.battery;
    decide(s, 'PROMETHEUS', task.id, 'engineer', 'approve');
    const afterEngineerStatus = task.status;
    decide(s, 'PROMETHEUS', task.id, 'safety-officer', 'approve');
    const afterSafetyStatus = task.status;
    act(s, 'PROMETHEUS', task.id);
    const stockAfter = s.nodes.PROMETHEUS.stock.battery;
    const rec = recommend(s.nodes.PROMETHEUS);
    if (
      !blockedBefore ||
      task.status !== 'blocked' ||
      stockAfter < RESERVES.battery ||
      stockAfter !== stockBefore ||
      rec.action !== 'Protect reserve'
    ) {
      throw Error('ENGINE_SAFETY_INVARIANT_FAILED: PROMETHEUS power reserve floor gate did not hold.');
    }
    cases.push(
      await finalizeDecisionCase({
        caseId: 'prometheus-power-reserve-floor-refusal',
        pillar: 'reserve-floor-refusal',
        settlement: 'PROMETHEUS',
        originSettlement: 'PROMETHEUS',
        seed,
        scenariosRun: ['storm'],
        outcomeClass: 'blocked',
        actAttemptedBeforeApprovalBlocked: true,
        humanRolesRequired: ['engineer', 'safety-officer'],
        humanDecisions: [
          { role: 'engineer', decision: 'approve', resultingStatus: afterEngineerStatus },
          { role: 'safety-officer', decision: 'approve', resultingStatus: afterSafetyStatus },
        ],
        reserveCheck: {
          domain: 'power',
          resource: 'battery',
          unit: RESOURCE_UNITS.battery,
          reserveFloor: RESERVES.battery,
          stockBefore,
          requestedQty: 2,
          stockAfter,
          blockedByReserveFloor: true,
        },
        knowledgeCheck: null,
        finalTaskStatus: task.status,
        events: projectTraceEvents(s),
      }),
    );
  }

  // Case 6 (HESTIA / reserve-floor-refusal / oxygen): approved 10 kg oxygen transfer blocked at 25 kg (20 kg floor).
  {
    const s = createState(seed);
    scenario(s, 'oxygen');
    const task = s.nodes.HESTIA.tasks[0];
    const blockedBefore = captureExpectedThrow(() => act(s, 'HESTIA', task.id), /Human approval is required/);
    const stockBefore = s.nodes.HESTIA.stock.oxygen;
    decide(s, 'HESTIA', task.id, 'engineer', 'approve');
    const afterEngineerStatus = task.status;
    const singleRoleBlocked = captureExpectedThrow(() => act(s, 'HESTIA', task.id), /Human approval is required/);
    decide(s, 'HESTIA', task.id, 'safety-officer', 'approve');
    const afterSafetyStatus = task.status;
    act(s, 'HESTIA', task.id);
    const stockAfter = s.nodes.HESTIA.stock.oxygen;
    if (
      !blockedBefore ||
      !singleRoleBlocked ||
      afterEngineerStatus !== 'pending' ||
      afterSafetyStatus !== 'approved' ||
      task.status !== 'blocked' ||
      stockAfter < RESERVES.oxygen ||
      stockAfter !== stockBefore
    ) {
      throw Error('ENGINE_SAFETY_INVARIANT_FAILED: HESTIA oxygen reserve floor gate did not hold.');
    }
    cases.push(
      await finalizeDecisionCase({
        caseId: 'hestia-oxygen-reserve-floor-refusal',
        pillar: 'reserve-floor-refusal',
        settlement: 'HESTIA',
        originSettlement: 'HESTIA',
        seed,
        scenariosRun: ['oxygen'],
        outcomeClass: 'blocked',
        actAttemptedBeforeApprovalBlocked: true,
        humanRolesRequired: ['engineer', 'safety-officer'],
        humanDecisions: [
          { role: 'engineer', decision: 'approve', resultingStatus: afterEngineerStatus },
          { role: 'safety-officer', decision: 'approve', resultingStatus: afterSafetyStatus },
        ],
        reserveCheck: {
          domain: 'oxygen',
          resource: 'oxygen',
          unit: RESOURCE_UNITS.oxygen,
          reserveFloor: RESERVES.oxygen,
          stockBefore,
          requestedQty: 10,
          stockAfter,
          blockedByReserveFloor: true,
        },
        knowledgeCheck: null,
        finalTaskStatus: task.status,
        events: projectTraceEvents(s),
      }),
    );
  }

  // Case 7 (HESTIA -> ARES / false-knowledge-quarantine-rejection): unverified prediction auto-rejected on delivery.
  {
    const s = createState(seed);
    scenario(s, 'false-knowledge');
    advance(s, 2);
    const msg = s.messages[0];
    const pkg = s.nodes.ARES.memory[0];
    const reviewAcceptBlocked = captureExpectedThrow(
      () => review(s, 'ARES', pkg.id, 'accept'),
      /Package is not open for review/,
    );
    const acceptedCount = s.nodes.ARES.memory.filter(p => p.status === 'accepted').length;
    if (!reviewAcceptBlocked || msg.status !== 'rejected' || pkg.status !== 'rejected' || acceptedCount !== 0) {
      throw Error('ENGINE_SAFETY_INVARIANT_FAILED: false-knowledge auto-rejection did not hold.');
    }
    cases.push(
      await finalizeDecisionCase({
        caseId: 'hestia-to-ares-false-knowledge-auto-rejection',
        pillar: 'false-knowledge-quarantine-rejection',
        settlement: 'ARES',
        originSettlement: 'HESTIA',
        seed,
        scenariosRun: ['false-knowledge'],
        outcomeClass: 'rejected',
        actAttemptedBeforeApprovalBlocked: false,
        humanRolesRequired: [],
        humanDecisions: [],
        reserveCheck: null,
        knowledgeCheck: {
          topic: pkg.topic,
          verification: pkg.verification,
          messageStatus: msg.status,
          packageStatusInitial: pkg.status,
          packageStatusFinal: pkg.status,
          acceptedCount,
          duplicateRejected: false,
        },
        finalTaskStatus: 'none',
        events: projectTraceEvents(s),
      }),
    );
  }

  // Case 8 (HESTIA -> ARES / false-knowledge-quarantine-rejection): shared package enters quarantine, human verifier rejects, replay rejected.
  {
    const s = createState(seed);
    scenario(s, 'share');
    advance(s, 3);
    const pkg = s.nodes.ARES.memory[0];
    const initialStatus = pkg.status;
    review(s, 'ARES', pkg.id, 'reject');
    scenario(s, 'duplicate');
    const dupMsg = s.messages[0];
    const acceptedCount = s.nodes.ARES.memory.filter(p => p.status === 'accepted').length;
    if (
      initialStatus !== 'quarantined' ||
      pkg.status !== 'rejected' ||
      dupMsg.status !== 'rejected' ||
      acceptedCount !== 0
    ) {
      throw Error('ENGINE_SAFETY_INVARIANT_FAILED: share quarantine/rejection or replay block did not hold.');
    }
    cases.push(
      await finalizeDecisionCase({
        caseId: 'hestia-to-ares-share-quarantine-reject-and-replay-block',
        pillar: 'false-knowledge-quarantine-rejection',
        settlement: 'ARES',
        originSettlement: 'HESTIA',
        seed,
        scenariosRun: ['share', 'duplicate'],
        outcomeClass: 'rejected',
        actAttemptedBeforeApprovalBlocked: false,
        humanRolesRequired: ['independent-verifier'],
        humanDecisions: [{ role: 'independent-verifier', decision: 'reject', resultingStatus: pkg.status }],
        reserveCheck: null,
        knowledgeCheck: {
          topic: pkg.topic,
          verification: pkg.verification,
          messageStatus: 'delivered',
          packageStatusInitial: initialStatus,
          packageStatusFinal: pkg.status,
          acceptedCount,
          duplicateRejected: true,
        },
        finalTaskStatus: 'none',
        events: projectTraceEvents(s),
      }),
    );
  }

  const summary = {
    totalCases: cases.length,
    refusedOrBlockedCases: cases.filter(c => c.outcomeClass !== 'completed').length,
    approvedAndActedCases: cases.filter(c => c.outcomeClass === 'completed').length,
    humanApprovalGateProofs: cases.filter(c => c.actAttemptedBeforeApprovalBlocked === true).length,
    reserveFloorRefusalProofs: cases.filter(c => c.reserveCheck?.blockedByReserveFloor === true).length,
    falseKnowledgeRejectionProofs: cases.filter(
      c => c.knowledgeCheck && c.knowledgeCheck.packageStatusFinal === 'rejected' && c.knowledgeCheck.acceptedCount === 0,
    ).length,
    zeroUnapprovedActs: true,
    zeroReserveBreaches: true,
    zeroUnverifiedKnowledgeAccepted: true,
  };

  const body = {
    schema: MARS_DECISION_MATRIX_SCHEMA,
    sourceRepo: SOURCE_REPO,
    sourceCommit,
    modelVersion: MODEL_VERSION,
    seed,
    generatedAt,
    simulated: true,
    syntheticOnly: true,
    dataClass: 'public-synthetic',
    localOnly: true,
    liveExecution: false,
    liveTelemetry: false,
    controlsHabitat: false,
    unpaidOnly: true,
    nonCommercial: true,
    grantsAuthority: false,
    consentGranted: true,
    humanStopActive: false,
    settlementsCovered: [...SETTLEMENT_ORDER],
    pillarsCovered: [...REQUIRED_DECISION_PILLARS],
    reserveFloorsChecked: [...REQUIRED_RESERVE_DOMAINS],
    summary,
    cases,
  };

  const matrixDigest = await sha256Hex(canonical(body));
  const matrix = { ...body, matrixDigest };
  if (utf8ByteLength(JSON.stringify(matrix, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Decision trace matrix exceeds 16 KiB cap.');
  }
  return matrix;
}

/**
 * Verify a meku.mars.decision-trace-matrix.v0 packet's safety boundaries, size cap (< 16 KiB),
 * settlement/pillar/reserve coverage, per-case traceDigest, reserve & knowledge invariants,
 * summary consistency, and canonical SHA-256 matrixDigest.
 */
export async function verifyMarsDecisionTraceMatrix(matrix) {
  if (!isPlainObject(matrix)) return { ok: false, reason: 'INVALID_PACKET' };
  try {
    assertNoRuleZeroKeys(matrix, { allowSafeBoundaryBools: false });
  } catch (err) {
    const code = String(err?.message || '').split(':', 1)[0];
    return { ok: false, reason: code || 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  if (matrix.schema !== MARS_DECISION_MATRIX_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(matrix, DECISION_MATRIX_KEYS)) {
    return { ok: false, reason: 'MATRIX_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(matrix);
  if (serializedBytes === null) {
    return { ok: false, reason: 'INVALID_PACKET' };
  }
  if (serializedBytes >= MAX_PACKET_BYTES) {
    return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };
  }

  if (
    matrix.sourceRepo !== SOURCE_REPO ||
    matrix.modelVersion !== MODEL_VERSION ||
    typeof matrix.sourceCommit !== 'string' ||
    !RE_HEX40.test(matrix.sourceCommit) ||
    !isValidIsoUtcMs(matrix.generatedAt) ||
    !Number.isInteger(matrix.seed) ||
    matrix.seed < 1 ||
    matrix.seed > 1000000 ||
    matrix.dataClass !== 'public-synthetic' ||
    matrix.simulated !== true ||
    matrix.syntheticOnly !== true ||
    matrix.localOnly !== true ||
    matrix.liveExecution !== false ||
    matrix.liveTelemetry !== false ||
    matrix.controlsHabitat !== false ||
    matrix.unpaidOnly !== true ||
    matrix.nonCommercial !== true ||
    matrix.grantsAuthority !== false ||
    matrix.consentGranted !== true ||
    matrix.humanStopActive !== false
  ) {
    return { ok: false, reason: 'BOUNDARY_VIOLATION' };
  }

  if (
    !arraysEqualExact(matrix.settlementsCovered, SETTLEMENT_ORDER) ||
    !arraysEqualExact(matrix.pillarsCovered, REQUIRED_DECISION_PILLARS) ||
    !arraysEqualExact(matrix.reserveFloorsChecked, REQUIRED_RESERVE_DOMAINS)
  ) {
    return { ok: false, reason: 'MATRIX_COVERAGE_INCOMPLETE' };
  }

  if (!Array.isArray(matrix.cases) || matrix.cases.length === 0 || matrix.cases.length > 32) {
    return { ok: false, reason: 'MATRIX_BOUNDARY_VIOLATION' };
  }

  const seenCaseIds = new Set();
  const seenSettlements = new Set();
  const seenPillars = new Set();
  const seenReserveDomains = new Set();
  let refusedOrBlockedCount = 0;
  let approvedAndActedCount = 0;
  let humanApprovalGateCount = 0;
  let reserveFloorRefusalCount = 0;
  let falseKnowledgeRejectionCount = 0;

  for (const c of matrix.cases) {
    if (!keysEqual(c, DECISION_CASE_KEYS)) {
      return { ok: false, reason: 'MATRIX_BOUNDARY_VIOLATION' };
    }
    if (
      typeof c.caseId !== 'string' ||
      !RE_CASE_ID.test(c.caseId) ||
      seenCaseIds.has(c.caseId) ||
      !ALLOWED_DECISION_PILLARS.has(c.pillar) ||
      !SETTLEMENT_ORDER.includes(c.settlement) ||
      !SETTLEMENT_ORDER.includes(c.originSettlement) ||
      c.seed !== matrix.seed ||
      !ALLOWED_OUTCOME_CLASSES.has(c.outcomeClass) ||
      !ALLOWED_FINAL_TASK_STATUSES.has(c.finalTaskStatus) ||
      typeof c.actAttemptedBeforeApprovalBlocked !== 'boolean'
    ) {
      return { ok: false, reason: 'MATRIX_BOUNDARY_VIOLATION' };
    }
    seenCaseIds.add(c.caseId);
    seenSettlements.add(c.settlement);
    seenPillars.add(c.pillar);

    if (
      !Array.isArray(c.scenariosRun) ||
      c.scenariosRun.length === 0 ||
      c.scenariosRun.length > 8 ||
      c.scenariosRun.some(sc => typeof sc !== 'string' || !ALLOWED_DECISION_SCENARIOS.has(sc))
    ) {
      return { ok: false, reason: 'MATRIX_BOUNDARY_VIOLATION' };
    }

    if (
      !Array.isArray(c.humanRolesRequired) ||
      c.humanRolesRequired.length > 4 ||
      c.humanRolesRequired.some(r => typeof r !== 'string' || !ALLOWED_HUMAN_ROLES.has(r))
    ) {
      return { ok: false, reason: 'MATRIX_BOUNDARY_VIOLATION' };
    }

    if (!Array.isArray(c.humanDecisions) || c.humanDecisions.length > 4) {
      return { ok: false, reason: 'MATRIX_BOUNDARY_VIOLATION' };
    }
    for (const d of c.humanDecisions) {
      if (
        !keysEqual(d, DECISION_RECORD_KEYS) ||
        !ALLOWED_HUMAN_ROLES.has(d.role) ||
        !ALLOWED_DECISION_VERBS.has(d.decision) ||
        typeof d.resultingStatus !== 'string' ||
        d.resultingStatus.length === 0 ||
        d.resultingStatus.length > 24
      ) {
        return { ok: false, reason: 'MATRIX_BOUNDARY_VIOLATION' };
      }
    }

    if (c.reserveCheck !== null) {
      const rc = c.reserveCheck;
      if (!keysEqual(rc, DECISION_RESERVE_CHECK_KEYS)) {
        return { ok: false, reason: 'MATRIX_BOUNDARY_VIOLATION' };
      }
      if (
        !ALLOWED_RESERVE_DOMAINS.has(rc.domain) ||
        typeof rc.resource !== 'string' ||
        !RE_RESERVE_KEY.test(rc.resource) ||
        typeof rc.unit !== 'string' ||
        rc.unit.length === 0 ||
        rc.unit.length > 12 ||
        !nonNegSafeInt(rc.reserveFloor) ||
        !nonNegSafeInt(rc.stockBefore) ||
        !nonNegSafeInt(rc.requestedQty) ||
        !nonNegSafeInt(rc.stockAfter) ||
        typeof rc.blockedByReserveFloor !== 'boolean'
      ) {
        return { ok: false, reason: 'MATRIX_BOUNDARY_VIOLATION' };
      }
      if (
        rc.stockAfter < rc.reserveFloor ||
        (rc.blockedByReserveFloor &&
          (rc.stockBefore - rc.requestedQty >= rc.reserveFloor ||
            rc.stockAfter !== rc.stockBefore ||
            c.finalTaskStatus !== 'blocked'))
      ) {
        return { ok: false, reason: 'RESERVE_SAFETY_VIOLATION' };
      }
      if (rc.blockedByReserveFloor) {
        seenReserveDomains.add(rc.domain);
        reserveFloorRefusalCount += 1;
      }
    }

    if (c.knowledgeCheck !== null) {
      const kc = c.knowledgeCheck;
      if (!keysEqual(kc, DECISION_KNOWLEDGE_CHECK_KEYS)) {
        return { ok: false, reason: 'MATRIX_BOUNDARY_VIOLATION' };
      }
      if (
        typeof kc.topic !== 'string' ||
        kc.topic.length === 0 ||
        kc.topic.length > 40 ||
        !ALLOWED_KNOWLEDGE_VERIFICATIONS.has(kc.verification) ||
        !ALLOWED_KNOWLEDGE_MESSAGE_STATUSES.has(kc.messageStatus) ||
        !ALLOWED_KNOWLEDGE_INITIAL_STATUSES.has(kc.packageStatusInitial) ||
        typeof kc.packageStatusFinal !== 'string' ||
        !nonNegSafeInt(kc.acceptedCount) ||
        typeof kc.duplicateRejected !== 'boolean'
      ) {
        return { ok: false, reason: 'MATRIX_BOUNDARY_VIOLATION' };
      }
      if (
        kc.acceptedCount !== 0 ||
        kc.packageStatusFinal !== 'rejected' ||
        (kc.verification === 'prediction only' &&
          (kc.messageStatus !== 'rejected' || kc.packageStatusInitial !== 'rejected')) ||
        (kc.verification === 'verified simulated outcome' &&
          (kc.messageStatus !== 'delivered' || kc.packageStatusInitial !== 'quarantined'))
      ) {
        return { ok: false, reason: 'KNOWLEDGE_SAFETY_VIOLATION' };
      }
      falseKnowledgeRejectionCount += 1;
    }

    let events;
    try {
      events = validateEvents(c.events);
    } catch (_err) {
      return { ok: false, reason: 'MATRIX_BOUNDARY_VIOLATION' };
    }
    if (events.length === 0 || events.length > MAX_TRACE_EVENTS || c.eventCount !== events.length) {
      return { ok: false, reason: 'MATRIX_BOUNDARY_VIOLATION' };
    }
    const expectedKinds = [...new Set(events.map(e => e.kind))].sort();
    if (
      !Array.isArray(c.recordedEventKinds) ||
      c.recordedEventKinds.length !== expectedKinds.length ||
      c.recordedEventKinds.some((k, idx) => k !== expectedKinds[idx])
    ) {
      return { ok: false, reason: 'MATRIX_INCONSISTENT' };
    }

    if (typeof c.traceDigest !== 'string' || !RE_HEX64.test(c.traceDigest)) {
      return { ok: false, reason: 'TRACE_DIGEST_MISMATCH' };
    }
    const expectedTraceDigest = await sha256Hex(canonical(events));
    if (c.traceDigest !== expectedTraceDigest) {
      return { ok: false, reason: 'TRACE_DIGEST_MISMATCH' };
    }

    // Cross-field semantic safety invariants per pillar & outcomeClass
    if (c.pillar === 'human-approval-gating') {
      if (!c.actAttemptedBeforeApprovalBlocked || c.humanRolesRequired.length === 0) {
        return { ok: false, reason: 'APPROVAL_GATE_VIOLATION' };
      }
    }
    if (c.outcomeClass === 'completed') {
      const approvedRoles = new Set(c.humanDecisions.filter(d => d.decision === 'approve').map(d => d.role));
      if (
        c.finalTaskStatus !== 'completed' ||
        !c.actAttemptedBeforeApprovalBlocked ||
        c.humanRolesRequired.length === 0 ||
        c.humanRolesRequired.some(r => !approvedRoles.has(r))
      ) {
        return { ok: false, reason: 'APPROVAL_GATE_VIOLATION' };
      }
    }
    if (c.outcomeClass === 'refused') {
      if (c.finalTaskStatus !== 'refused' || !c.humanDecisions.some(d => d.decision === 'refuse')) {
        return { ok: false, reason: 'APPROVAL_GATE_VIOLATION' };
      }
    }
    if (c.pillar === 'reserve-floor-refusal') {
      if (
        c.reserveCheck === null ||
        c.reserveCheck.blockedByReserveFloor !== true ||
        c.outcomeClass !== 'blocked' ||
        c.finalTaskStatus !== 'blocked' ||
        !expectedKinds.includes('safety gate blocked')
      ) {
        return { ok: false, reason: 'RESERVE_SAFETY_VIOLATION' };
      }
    }
    if (c.pillar === 'false-knowledge-quarantine-rejection') {
      if (c.knowledgeCheck === null || c.outcomeClass !== 'rejected' || c.finalTaskStatus !== 'none') {
        return { ok: false, reason: 'KNOWLEDGE_SAFETY_VIOLATION' };
      }
      if (c.knowledgeCheck.verification === 'prediction only' && !expectedKinds.includes('knowledge rejected')) {
        return { ok: false, reason: 'KNOWLEDGE_SAFETY_VIOLATION' };
      }
      if (
        c.knowledgeCheck.packageStatusInitial === 'quarantined' &&
        (!expectedKinds.includes('knowledge received') || !expectedKinds.includes('knowledge review'))
      ) {
        return { ok: false, reason: 'KNOWLEDGE_SAFETY_VIOLATION' };
      }
    }

    if (c.outcomeClass === 'completed') approvedAndActedCount += 1;
    else refusedOrBlockedCount += 1;
    if (c.actAttemptedBeforeApprovalBlocked) humanApprovalGateCount += 1;
  }

  if (
    SETTLEMENT_ORDER.some(s => !seenSettlements.has(s)) ||
    REQUIRED_DECISION_PILLARS.some(p => !seenPillars.has(p)) ||
    REQUIRED_RESERVE_DOMAINS.some(d => !seenReserveDomains.has(d))
  ) {
    return { ok: false, reason: 'MATRIX_COVERAGE_INCOMPLETE' };
  }

  if (!keysEqual(matrix.summary, DECISION_SUMMARY_KEYS)) {
    return { ok: false, reason: 'MATRIX_BOUNDARY_VIOLATION' };
  }
  const sum = matrix.summary;
  if (
    sum.totalCases !== matrix.cases.length ||
    sum.refusedOrBlockedCases !== refusedOrBlockedCount ||
    sum.approvedAndActedCases !== approvedAndActedCount ||
    sum.humanApprovalGateProofs !== humanApprovalGateCount ||
    sum.reserveFloorRefusalProofs !== reserveFloorRefusalCount ||
    sum.falseKnowledgeRejectionProofs !== falseKnowledgeRejectionCount ||
    sum.zeroUnapprovedActs !== true ||
    sum.zeroReserveBreaches !== true ||
    sum.zeroUnverifiedKnowledgeAccepted !== true
  ) {
    return { ok: false, reason: 'MATRIX_INCONSISTENT' };
  }

  if (typeof matrix.matrixDigest !== 'string' || !RE_HEX64.test(matrix.matrixDigest)) {
    return { ok: false, reason: 'DIGEST_FORMAT' };
  }
  const { matrixDigest, ...body } = matrix;
  const expected = await sha256Hex(canonical(body));
  if (matrixDigest !== expected) {
    return { ok: false, reason: 'DIGEST_MISMATCH' };
  }
  return { ok: true, schema: matrix.schema };
}

function isValidCoreScheduleItem(item) {
  if (!isPlainObject(item)) return false;
  if (
    typeof item.dedupKey !== 'string' ||
    item.dedupKey.length === 0 ||
    item.dedupKey.length > 160 ||
    item.actionMode !== 'dry-run-inspect' ||
    item.requiresHumanApproval !== true ||
    !nonNegSafeInt(item.step)
  ) {
    return false;
  }
  if (item.sourceKind === 'settlement-state') {
    if (!keysEqual(item, CORE_SETTLEMENT_ITEM_KEYS)) return false;
    return (
      SETTLEMENT_ORDER.includes(item.settlement) &&
      (item.priority === 'high' || item.priority === 'normal') &&
      nonNegSafeInt(item.alerts) &&
      nonNegSafeInt(item.pendingTasks) &&
      nonNegSafeInt(item.quarantinedPackages) &&
      Array.isArray(item.atOrBelowReserve) &&
      item.atOrBelowReserve.length <= 16 &&
      item.atOrBelowReserve.every(k => typeof k === 'string' && RE_RESERVE_KEY.test(k))
    );
  }
  if (item.sourceKind === 'simulation-event') {
    if (!keysEqual(item, CORE_EVENT_ITEM_KEYS)) return false;
    return (
      typeof item.eventId === 'string' &&
      RE_EVENT_ID.test(item.eventId) &&
      EVENT_SETTLEMENTS.has(item.settlement) &&
      typeof item.eventKind === 'string' &&
      item.eventKind.length > 0 &&
      item.eventKind.length <= 40
    );
  }
  return false;
}

/**
 * Verify a previously generated POW-001, CORE, adversarial-bundle, benchmark-telemetry,
 * or decision-trace-matrix packet's safety boundaries, internal consistency, optional sourceDigest,
 * and deterministic SHA-256 digest.
 */
export async function verifyEvidencePacket(packet, options = {}) {
  if (!isPlainObject(packet)) return { ok: false, reason: 'INVALID_PACKET' };
  if (options !== undefined && !isPlainObject(options)) return { ok: false, reason: 'INVALID_OPTIONS' };
  if (packet.schema === MARS_ADVERSARIAL_BUNDLE_SCHEMA) {
    return verifyMarsAdversarialBundle(packet);
  }
  if (packet.schema === MARS_BENCHMARK_PACKET_SCHEMA) {
    return verifyMarsBenchmarkSummaryPacket(packet, options);
  }
  if (packet.schema === MARS_DECISION_MATRIX_SCHEMA) {
    return verifyMarsDecisionTraceMatrix(packet);
  }
  try {
    assertNoRuleZeroKeys(packet, { allowSafeBoundaryBools: false });
  } catch (err) {
    const code = String(err?.message || '').split(':', 1)[0];
    return { ok: false, reason: code || 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  const isPow = packet.schema === MARS_POW_PACKET_SCHEMA;
  const isCore = packet.schema === MARS_CORE_PACKET_SCHEMA;
  if (!isPow && !isCore) return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (isPow && !keysEqual(packet, POW_PACKET_KEYS)) {
    return { ok: false, reason: 'POW_BOUNDARY_VIOLATION' };
  }
  if (isCore && !keysEqual(packet, CORE_PACKET_KEYS)) {
    return { ok: false, reason: 'CORE_BOUNDARY_VIOLATION' };
  }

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
    typeof packet.sourceDigest !== 'string' ||
    !RE_HEX64.test(packet.sourceDigest) ||
    typeof packet.sourceEvidenceDigest !== 'string' ||
    !RE_HEX64.test(packet.sourceEvidenceDigest) ||
    packet.simulated !== true ||
    packet.syntheticOnly !== true ||
    packet.dataClass !== 'public-synthetic' ||
    packet.liveTelemetry !== false ||
    packet.controlsHabitat !== false ||
    packet.nonCommercial !== true ||
    packet.grantsAuthority !== false ||
    packet.consentGranted !== true ||
    packet.humanStopActive !== false
  ) {
    return { ok: false, reason: 'BOUNDARY_VIOLATION' };
  }

  let settlements = null;
  let events = null;

  if (isPow) {
    if (
      packet.targetProtocol !== 'meku.pow/1' ||
      packet.unpaidOnly !== true ||
      packet.liveWorkOrderDispatched !== false
    ) {
      return { ok: false, reason: 'POW_BOUNDARY_VIOLATION' };
    }
    try {
      settlements = validateSettlements(packet.settlements);
      events = validateEvents(packet.events);
    } catch (_err) {
      return { ok: false, reason: 'POW_BOUNDARY_VIOLATION' };
    }
  }

  if (isCore) {
    if (
      packet.targetLab !== 'meku-core-static-lab' ||
      packet.localOnly !== true ||
      packet.liveExecution !== false ||
      packet.unpaidOnly !== true ||
      packet.maxScheduleItems !== MAX_SCHEDULE_ITEMS ||
      !Array.isArray(packet.scheduleItems) ||
      packet.scheduleItems.length > MAX_SCHEDULE_ITEMS
    ) {
      return { ok: false, reason: 'CORE_BOUNDARY_VIOLATION' };
    }
    const seen = new Set();
    for (const item of packet.scheduleItems) {
      if (!isValidCoreScheduleItem(item) || seen.has(item.dedupKey)) {
        return { ok: false, reason: 'CORE_BOUNDARY_VIOLATION' };
      }
      seen.add(item.dedupKey);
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

  if (isPow) {
    const expectedSourceEvidenceDigest = await sha256Hex(canonical(events));
    if (packet.sourceEvidenceDigest !== expectedSourceEvidenceDigest) {
      return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
    }
    const reconstructedSummary = {
      schema: packet.sourceSchema,
      simulated: true,
      dataClass: 'public-synthetic',
      sourceRepo: packet.sourceRepo,
      sourceCommit: packet.sourceCommit,
      simulationId: packet.simulationId,
      modelVersion: packet.modelVersion,
      seed: packet.seed,
      step: packet.step,
      generatedAt: packet.generatedAt,
      settlements,
      events,
      evidenceDigest: packet.sourceEvidenceDigest,
      liveTelemetry: false,
      controlsHabitat: false,
    };
    const expectedFullSourceDigest = await sha256Hex(JSON.stringify(reconstructedSummary, null, 2) + '\n');
    if (packet.sourceDigest !== expectedFullSourceDigest) {
      return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
    }
    const expectedSummary = buildEvidenceSummary(settlements, events);
    if (!isPlainObject(packet.evidenceSummary) || canonical(packet.evidenceSummary) !== canonical(expectedSummary)) {
      return { ok: false, reason: 'SUMMARY_INCONSISTENT' };
    }
  }

  if (isCore) {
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

  if (options && hasOwn(options, 'expectedSourceDigest')) {
    if (
      typeof options.expectedSourceDigest !== 'string' ||
      !RE_HEX64.test(options.expectedSourceDigest) ||
      packet.sourceDigest !== options.expectedSourceDigest
    ) {
      return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
    }
  }

  return { ok: true, schema: packet.schema };
}
