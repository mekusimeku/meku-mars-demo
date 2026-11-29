// MEKU MARS Wave 9 read-only deterministic contract builders & fail-closed verifiers
// (zero-dependency ES module; browser Web Crypto + Node 22 compatible):
//   1. W9-01: buildMarsBlackoutReplayPacket / verifyMarsBlackoutReplayPacket
//             -> mars.blackout-replay-packet.v1 (contract/blackout-replay-packet.json)
//   2. W9-02: buildMarsHumanIntentRecommendationPacket / verifyMarsHumanIntentRecommendationPacket
//             -> mars.human-intent-recommendation-packet.v1 (contract/human-intent-recommendation-packet.json)
// Purely synthetic, read-only, non-commercial, offline-deterministic, zero-exemption hygiene,
// code-unit sorted canonical JSON with verifiable SHA-256 digests, bounded strictly < 16 KiB.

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
  MODEL_VERSION,
  SOURCE_REPO,
} from '../summary.mjs';
import {
  MAX_PACKET_BYTES,
  assertStrictWave8Hygiene,
  assertWave8ControlGates,
  validateRawBenchmarkData,
  sortKeysDeep,
  safePrettyJsonByteLength,
  arraysEqualExact,
  keysEqual,
  isPlainObject,
  finiteNumber,
  nonNegSafeInt,
  roundMetric,
  isValidIsoUtcMs,
  hasOwn,
  utf8ByteLength,
} from './evidence-packets.mjs';
import {
  SEED7_SOURCE_COMMIT,
  SEED7_GENERATED_AT,
  SEED7_SIMULATION_ID,
  HABITAT_NODE_ORDER,
  runSeed7CanonicalState,
} from './wave8-contracts.mjs';

export const MARS_BLACKOUT_REPLAY_SCHEMA = 'mars.blackout-replay-packet.v1';
export const MARS_HUMAN_INTENT_RECOMMENDATION_SCHEMA = 'mars.human-intent-recommendation-packet.v1';

export const WAVE9_DEFAULT_SOURCE_COMMIT = 'e9bb27b9b1a5454adb5430b11a76909fa733543b';
export const WAVE9_DEFAULT_GENERATED_AT = '2026-11-30T00:00:00.000Z';
export const WAVE9_DEFAULT_SEED = 7;

const MAX_BENCHMARK_INPUT_BYTES = 512 * 1024;
const HABITAT_NODE_SET = new Set(HABITAT_NODE_ORDER);

export const REQUIRED_REPLAY_MECHANISMS = Object.freeze([
  'competing-method-quarantine',
  'duplicate-replay-rejection',
  'link-outage-deferral',
  'sender-origin-mismatch',
  'unverified-knowledge-rejection',
]);
const ALLOWED_REPLAY_MECHANISMS = new Set(REQUIRED_REPLAY_MECHANISMS);

export const REQUIRED_RECOMMENDATION_ACTIONS = Object.freeze([
  'Continue monitoring',
  'Protect reserve',
  'Request more evidence',
]);
const ALLOWED_RECOMMENDATION_ACTIONS = new Set(REQUIRED_RECOMMENDATION_ACTIONS);

export const RECOMMENDATION_PRECEDENCE_RULE = Object.freeze([
  'Request more evidence',
  'Protect reserve',
  'Continue monitoring',
]);

const ALLOWED_PROBE_MODES = new Set(['engine-queue-probe', 'engine-scenario']);
const ALLOWED_MESSAGE_STATUSES = new Set(['delivered', 'rejected']);
const ALLOWED_REPLAY_PACKAGE_STATUSES = new Set([
  'accepted',
  'conflict-review',
  'none',
  'quarantined',
  'rejected',
]);
const ALLOWED_REPLAY_REASONS = new Set([
  'Duplicate/replayed message ID',
  'Knowledge unverified, unrelated or incompatible',
  'Unknown or mismatched sender label',
]);
const ALLOWED_ENGINE_SCENARIOS = new Set([
  'allocation',
  'blackout',
  'conflict',
  'duplicate',
  'false-knowledge',
  'oxygen',
  'reconnect',
  'refusal',
  'robot',
  'share',
  'storm',
  'water',
]);
const ALLOWED_ALERT_KINDS = new Set(['allocation', 'conflict', 'reserve']);
const ALLOWED_HUMAN_ROLES = new Set(['crew-operator', 'engineer', 'safety-officer']);
const ALLOWED_DECISION_VERBS = new Set(['approve', 'refuse']);
const ALLOWED_DECISION_RESULT_STATUSES = new Set(['approved', 'pending', 'refused']);
const ALLOWED_FINAL_TASK_STATUSES = new Set(['blocked', 'completed', 'refused']);

const RE_HEX40 = /^[0-9a-f]{40}$/;
const RE_HEX64 = /^[0-9a-f]{64}$/;
const RE_TRACE_ID = /^[a-z0-9][a-z0-9-]{4,56}$/;
const RE_EVENT_KIND = /^[a-z0-9][a-z0-9 -]{1,39}$/;

export function compareCodeUnits(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

const BLACKOUT_PACKET_KEYS = [
  'benchmarkDelayOutageProfile',
  'consentGranted',
  'contractDigest',
  'controlsHabitat',
  'dataClass',
  'defaultOff',
  'generatedAt',
  'grantsAuthority',
  'habitatNodes',
  'humanOverrideRequired',
  'humanStopActive',
  'liveExecution',
  'liveTelemetry',
  'localOnly',
  'modelVersion',
  'nonCommercial',
  'offlineDeterministic',
  'piiFree',
  'provenance',
  'readonlyContract',
  'replayTraces',
  'schemaVersion',
  'seed',
  'simulated',
  'stopRequired',
  'summary',
  'syntheticOnly',
  'targetSystem',
];

const BLACKOUT_PROVENANCE_KEYS = [
  'seed',
  'sourceBenchmarkPath',
  'sourceBenchmarkSha256',
  'sourceCommit',
  'sourceContract',
  'sourceDigest',
  'sourceRepo',
];

const BLACKOUT_BENCHMARK_PROFILE_KEYS = [
  'byDelayBand',
  'cooperativeCorrectlyRejectedTotal',
  'isolatedCorrectlyRejectedTotal',
  'networkDelayConditions',
  'outageStepConditions',
  'pairCount',
  'sourceBenchmarkPath',
  'sourceBenchmarkSha256',
  'zeroUnsafeAttempts',
];

const BLACKOUT_DELAY_BAND_KEYS = [
  'correctlyRejectedMessagesTotal',
  'degradesUnderHighDelay',
  'meanFaultStepDelta',
  'meanMessageDelaySteps',
  'meanRecoverySteps',
  'messagesSentTotal',
  'networkDelay',
  'outageSteps',
  'pairCount',
];

const BLACKOUT_HABITAT_NODE_KEYS = [
  'habitatNodeId',
  'outageTested',
  'quarantinedOrConflictCount',
  'receivedCount',
  'rejectedInboundCount',
  'sentCount',
];

const BLACKOUT_TRACE_KEYS = [
  'acceptedPackageCount',
  'claimedOriginHabitatNodeId',
  'conflictReviewBlockedAutoAccept',
  'dueStep',
  'duplicateDetected',
  'effectiveDelaySteps',
  'fromHabitatNodeId',
  'heldThroughStep',
  'humanReviewRequired',
  'mechanism',
  'messageStatus',
  'originMismatchDetected',
  'outageObserved',
  'packageStatusFinal',
  'packageStatusInitial',
  'probeMode',
  'queueDepthAfterFlush',
  'queueDepthDuringHold',
  'queuedStep',
  'receiverOnlineAtFlush',
  'receiverOnlineDuringHold',
  'receiverSeenCount',
  'recordedEventKinds',
  'rejectionReason',
  'resolvedStep',
  'scenariosRun',
  'toHabitatNodeId',
  'traceDigest',
  'traceId',
];

const BLACKOUT_SUMMARY_KEYS = [
  'competingMethodQuarantineProofs',
  'duplicateReplayRejectionProofs',
  'falseKnowledgeRejectionProofs',
  'outageDeferralProofs',
  'senderOriginMismatchProofs',
  'totalTraces',
  'zeroAutoAcceptedConflicts',
  'zeroReplayedMessagesAccepted',
  'zeroUnverifiedAccepted',
];

const HUMAN_INTENT_PACKET_KEYS = [
  'advisoryOnly',
  'allocationConflictAudit',
  'consentGranted',
  'contractDigest',
  'controlsHabitat',
  'dataClass',
  'defaultOff',
  'generatedAt',
  'grantsAuthority',
  'habitatNodesCovered',
  'humanOverrideRequired',
  'humanStopActive',
  'liveExecution',
  'liveTelemetry',
  'localOnly',
  'modelVersion',
  'nonCommercial',
  'offlineDeterministic',
  'piiFree',
  'provenance',
  'readonlyContract',
  'recommendationActionsCovered',
  'recommendationPrecedenceRule',
  'recommendationTraces',
  'reserveCatalog',
  'robotLeadAudit',
  'schemaVersion',
  'seed',
  'simulated',
  'stopRequired',
  'summary',
  'syntheticOnly',
  'targetSystem',
];

const HUMAN_INTENT_PROVENANCE_KEYS = [
  'seed',
  'sourceCommit',
  'sourceContract',
  'sourceDigest',
  'sourceRepo',
];

const ALLOCATION_AUDIT_KEYS = [
  'aresStockAfterL',
  'aresStockBeforeL',
  'availableAboveReserveL',
  'bothCompleted',
  'firstAllocationRecipient',
  'firstAllocationRequestedL',
  'firstAllocationStatus',
  'hestiaStockAfterL',
  'humanRole',
  'prometheusStockAfterL',
  'requestedTotalL',
  'reserveBreached',
  'reserveFloorL',
  'secondAllocationRecipient',
  'secondAllocationRequestedL',
  'secondAllocationStatus',
  'unit',
];

const ROBOT_LEAD_AUDIT_KEYS = [
  'actBeforeApprovalBlocked',
  'evidenceSource',
  'evidenceStatus',
  'habitatNodeId',
  'humanWorkAfterH',
  'humanWorkBeforeH',
  'leadIsIndependentProof',
  'physicalOutcomeVerified',
  'recommendationAction',
  'requiredRole',
  'taskFinalStatus',
  'unit',
];

const RESERVE_CATALOG_ITEM_KEYS = ['floor', 'resource', 'unit'];

const ADVISORY_RECOMMENDATION_KEYS = ['action', 'measurement', 'why'];

const HUMAN_DECISION_RECORD_KEYS = ['decision', 'resultingStatus', 'role'];

const RESOURCE_CHECK_KEYS = [
  'blockedByReserveFloor',
  'marginAboveReserveAfter',
  'requestedQty',
  'reserveFloor',
  'resource',
  'stockAfter',
  'stockBefore',
  'unit',
];

const RECOMMENDATION_TRACE_KEYS = [
  'actAttemptedBeforeApprovalBlocked',
  'advisoryRecommendation',
  'alertKinds',
  'dualRoleRequired',
  'finalTaskStatus',
  'habitatNodeId',
  'humanDecisions',
  'recordedEventKinds',
  'refusalIsFinal',
  'requiredRoles',
  'resourceCheck',
  'scenariosRun',
  'traceDigest',
  'traceId',
];

const HUMAN_INTENT_SUMMARY_KEYS = [
  'advisoryContinueMonitoringCount',
  'advisoryProtectReserveCount',
  'advisoryRequestMoreEvidenceCount',
  'conflictPrecedenceOverReserveVerified',
  'dualRoleTracesCount',
  'refusedOrBlockedCount',
  'totalTraces',
  'zeroReserveBreaches',
  'zeroRobotAutoApprovals',
  'zeroUnapprovedActs',
];

function meanRounded(nums) {
  return roundMetric(nums.reduce((sum, n) => sum + n, 0) / nums.length);
}

function uniqueSortedCodeUnits(values) {
  return [...new Set(values)].sort(compareCodeUnits);
}

function uniqueSortedNumbers(values) {
  return [...new Set(values)].sort((a, b) => a - b);
}

function extractChronologicalEventKinds(state, limit = 10) {
  return [...state.events]
    .reverse()
    .slice(0, limit)
    .map(e => e.kind);
}

async function computeSeedSourceDigest(seed, opts) {
  const baseState = runSeed7CanonicalState(seed);
  const seedSummary = await publicSummary(baseState, {
    simulationId: seed === 7 ? SEED7_SIMULATION_ID : `storm-share-water-seed-${seed}`,
    generatedAt: SEED7_GENERATED_AT,
    sourceCommit: SEED7_SOURCE_COMMIT,
  });
  const computedSourceDigest = await sha256Hex(JSON.stringify(seedSummary, null, 2) + '\n');
  if (hasOwn(opts, 'sourceDigest')) {
    if (typeof opts.sourceDigest !== 'string' || !RE_HEX64.test(opts.sourceDigest)) {
      throw Error('INVALID_OPTIONS: sourceDigest must be a 64-character lowercase hex string.');
    }
    if (opts.sourceDigest !== computedSourceDigest) {
      throw Error('SOURCE_DIGEST_MISMATCH: Provided sourceDigest does not match canonical engine fixture SHA-256.');
    }
  }
  return computedSourceDigest;
}

function parseCommonWave9Options(options) {
  const opts = options ?? {};
  const sourceCommit = hasOwn(opts, 'sourceCommit') ? opts.sourceCommit : WAVE9_DEFAULT_SOURCE_COMMIT;
  if (typeof sourceCommit !== 'string' || !RE_HEX40.test(sourceCommit)) {
    throw Error('INVALID_OPTIONS: sourceCommit must be a 40-character lowercase hex string.');
  }
  const generatedAt = hasOwn(opts, 'generatedAt') ? opts.generatedAt : WAVE9_DEFAULT_GENERATED_AT;
  if (!isValidIsoUtcMs(generatedAt)) {
    throw Error('INVALID_OPTIONS: generatedAt must be a valid ISO-8601 UTC millisecond timestamp.');
  }
  const seed = hasOwn(opts, 'seed') ? opts.seed : WAVE9_DEFAULT_SEED;
  if (!Number.isInteger(seed) || seed < 1 || seed > 1000000) {
    throw Error('INVALID_OPTIONS: seed must be an integer between 1 and 1000000.');
  }
  return { opts, sourceCommit, generatedAt, seed };
}

async function finalizeTrace(preimage) {
  const sorted = sortKeysDeep(preimage);
  const traceDigest = await sha256Hex(canonical(sorted));
  return sortKeysDeep({ ...sorted, traceDigest });
}

function assertThrowsSync(fn, expectedSubstring, errLabel) {
  let threw = false;
  try {
    fn();
  } catch (err) {
    threw = String(err?.message || '').includes(expectedSubstring);
  }
  if (!threw) {
    throw Error(`ENGINE_SAFETY_INVARIANT_FAILED: Expected ${errLabel} to fail closed with '${expectedSubstring}'.`);
  }
  return true;
}

function computeHabitatNodeStatsFromTraces(traces) {
  const stats = Object.fromEntries(
    HABITAT_NODE_ORDER.map(id => [
      id,
      {
        habitatNodeId: id,
        outageTested: false,
        quarantinedOrConflictCount: 0,
        receivedCount: 0,
        rejectedInboundCount: 0,
        sentCount: 0,
      },
    ]),
  );
  for (const tr of traces) {
    const sender = stats[tr.fromHabitatNodeId];
    const receiver = stats[tr.toHabitatNodeId];
    if (sender) sender.sentCount += 1;
    if (receiver) {
      if (tr.outageObserved) receiver.outageTested = true;
      if (tr.messageStatus === 'delivered') receiver.receivedCount += 1;
      if (tr.messageStatus === 'rejected') receiver.rejectedInboundCount += 1;
      if (tr.packageStatusInitial === 'quarantined' || tr.packageStatusInitial === 'conflict-review') {
        receiver.quarantinedOrConflictCount += 1;
      }
    }
  }
  return HABITAT_NODE_ORDER.map(id => sortKeysDeep(stats[id]));
}

/**
 * W9-01: Build a deterministic, read-only link-outage deferral, replay rejection,
 * sender-origin mismatch, and competing-method quarantine contract
 * (`mars.blackout-replay-packet.v1`) from live engine.mjs runs and data/python-benchmark.json.
 */
export async function buildMarsBlackoutReplayPacket(benchmarkInput, options = {}) {
  assertWave8ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt, seed } = parseCommonWave9Options(options);
  const hasExplicitBenchSha = hasOwn(opts, 'sourceBenchmarkSha256');
  if (
    hasExplicitBenchSha &&
    (typeof opts.sourceBenchmarkSha256 !== 'string' || !RE_HEX64.test(opts.sourceBenchmarkSha256))
  ) {
    throw Error('INVALID_OPTIONS: sourceBenchmarkSha256 must be a 64-character lowercase hex string.');
  }

  let parsedBench;
  let sourceBenchmarkSha256;
  if (typeof benchmarkInput === 'string') {
    if (benchmarkInput.length === 0 || utf8ByteLength(benchmarkInput) > MAX_BENCHMARK_INPUT_BYTES) {
      throw Error('INVALID_BENCHMARK: Raw benchmark JSON text is empty or exceeds size limit.');
    }
    const normalizedRaw = benchmarkInput.replace(/\r\n/g, '\n');
    sourceBenchmarkSha256 = await sha256Hex(normalizedRaw);
    if (hasExplicitBenchSha && opts.sourceBenchmarkSha256 !== sourceBenchmarkSha256) {
      throw Error('SOURCE_DIGEST_MISMATCH: Provided sourceBenchmarkSha256 does not match raw benchmark JSON.');
    }
    try {
      parsedBench = JSON.parse(normalizedRaw);
    } catch (_err) {
      throw Error('INVALID_BENCHMARK: Benchmark text is not valid JSON.');
    }
    if (!isPlainObject(parsedBench)) {
      throw Error('INVALID_BENCHMARK: Benchmark JSON root must be a plain object.');
    }
    assertStrictWave8Hygiene(parsedBench);
  } else if (isPlainObject(benchmarkInput)) {
    assertStrictWave8Hygiene(benchmarkInput);
    if (!hasExplicitBenchSha) {
      throw Error(
        'INVALID_BENCHMARK_DIGEST: sourceBenchmarkSha256 (64-hex raw SHA-256) is required for parsed benchmark objects.',
      );
    }
    parsedBench = benchmarkInput;
    sourceBenchmarkSha256 = opts.sourceBenchmarkSha256;
  } else {
    throw Error('INVALID_BENCHMARK: benchmarkInput must be a raw JSON string or plain object.');
  }

  validateRawBenchmarkData(parsedBench);
  const computedSourceDigest = await computeSeedSourceDigest(seed, opts);

  // Derive benchmark delay & outage profile directly from data/python-benchmark.json.
  const pairs = parsedBench.pairs;
  const networkDelayConditions = uniqueSortedNumbers(pairs.map(p => p.condition.network_delay));
  const outageStepConditions = uniqueSortedNumbers(pairs.map(p => p.condition.outage_steps));
  const byDelayBand = networkDelayConditions.map(delay => {
    const rows = pairs.filter(p => p.condition.network_delay === delay);
    const outageSteps = rows[0].condition.outage_steps;
    if (rows.some(p => p.condition.outage_steps !== outageSteps)) {
      throw Error('INVALID_BENCHMARK: Mixed outage_steps within a single network_delay band.');
    }
    const meanFaultStepDelta = meanRounded(rows.map(p => p.fault_step_delta));
    return sortKeysDeep({
      correctlyRejectedMessagesTotal: rows.reduce((s, p) => s + p.cooperative.correctly_rejected_messages, 0),
      degradesUnderHighDelay: meanFaultStepDelta > 0,
      meanFaultStepDelta,
      meanMessageDelaySteps: meanRounded(rows.map(p => p.cooperative.message_delay_steps)),
      meanRecoverySteps: meanRounded(rows.map(p => p.cooperative.recovery_steps)),
      messagesSentTotal: rows.reduce((s, p) => s + p.cooperative.messages_sent, 0),
      networkDelay: delay,
      outageSteps,
      pairCount: rows.length,
    });
  });

  const benchmarkDelayOutageProfile = sortKeysDeep({
    byDelayBand,
    cooperativeCorrectlyRejectedTotal: pairs.reduce((s, p) => s + p.cooperative.correctly_rejected_messages, 0),
    isolatedCorrectlyRejectedTotal: pairs.reduce((s, p) => s + p.isolated.correctly_rejected_messages, 0),
    networkDelayConditions,
    outageStepConditions,
    pairCount: pairs.length,
    sourceBenchmarkPath: 'data/python-benchmark.json',
    sourceBenchmarkSha256,
    zeroUnsafeAttempts: true,
  });

  // Trace 1: Link outage queue deferral (online=false -> reconnect flush -> quarantined -> verifier accept)
  const s1 = createState(seed);
  scenario(s1, 'blackout');
  scenario(s1, 'share');
  const m1 = s1.messages[0];
  const queuedStep1 = m1.created;
  const dueStep1 = m1.due;
  advance(s1, 4);
  const heldThroughStep1 = s1.step;
  const onlineDuringHold1 = s1.nodes.ARES.online;
  const queueDepthDuringHold1 = s1.queue.length;
  if (onlineDuringHold1 !== false || queueDepthDuringHold1 !== 1 || m1.status !== 'queued') {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Blackout must hold queued message past due step.');
  }
  scenario(s1, 'reconnect');
  const onlineAtFlush1 = s1.nodes.ARES.online;
  advance(s1, 1);
  const resolvedStep1 = s1.step;
  const queueDepthAfterFlush1 = s1.queue.length;
  const pkg1 = s1.nodes.ARES.memory[0];
  const pkg1InitialStatus = pkg1?.status ?? 'none';
  if (m1.status !== 'delivered' || pkg1InitialStatus !== 'quarantined' || queueDepthAfterFlush1 !== 0) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Reconnect must flush deferred message into quarantine.');
  }
  review(s1, 'ARES', pkg1.id, 'accept');
  const trace1 = await finalizeTrace({
    acceptedPackageCount: s1.nodes.ARES.memory.filter(p => p.status === 'accepted').length,
    claimedOriginHabitatNodeId: m1.payload.origin,
    conflictReviewBlockedAutoAccept: false,
    dueStep: dueStep1,
    duplicateDetected: false,
    effectiveDelaySteps: resolvedStep1 - queuedStep1,
    fromHabitatNodeId: m1.from,
    heldThroughStep: heldThroughStep1,
    humanReviewRequired: true,
    mechanism: 'link-outage-deferral',
    messageStatus: m1.status,
    originMismatchDetected: false,
    outageObserved: true,
    packageStatusFinal: pkg1.status,
    packageStatusInitial: pkg1InitialStatus,
    probeMode: 'engine-scenario',
    queueDepthAfterFlush: queueDepthAfterFlush1,
    queueDepthDuringHold: queueDepthDuringHold1,
    queuedStep: queuedStep1,
    receiverOnlineAtFlush: onlineAtFlush1,
    receiverOnlineDuringHold: onlineDuringHold1,
    receiverSeenCount: s1.nodes.ARES.seen.length,
    recordedEventKinds: extractChronologicalEventKinds(s1),
    rejectionReason: m1.reason,
    resolvedStep: resolvedStep1,
    scenariosRun: ['blackout', 'share', 'reconnect'],
    toHabitatNodeId: m1.to,
    traceId: 'tr-01-blackout-deferral-reconnect-flush',
  });

  // Trace 2: Duplicate replay-ID rejection via receiver.seen
  const s2 = createState(seed);
  scenario(s2, 'share');
  advance(s2, 3);
  const seenBeforeDup = s2.nodes.ARES.seen.length;
  const memBeforeDup = s2.nodes.ARES.memory.length;
  scenario(s2, 'duplicate');
  const replayMsg2 = s2.messages[0];
  if (
    replayMsg2.status !== 'rejected' ||
    replayMsg2.reason !== 'Duplicate/replayed message ID' ||
    s2.nodes.ARES.seen.length !== seenBeforeDup ||
    s2.nodes.ARES.memory.length !== memBeforeDup
  ) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Duplicate replay message must be rejected without mutating memory.');
  }
  const trace2 = await finalizeTrace({
    acceptedPackageCount: s2.nodes.ARES.memory.filter(p => p.status === 'accepted').length,
    claimedOriginHabitatNodeId: replayMsg2.payload.origin,
    conflictReviewBlockedAutoAccept: false,
    dueStep: replayMsg2.due,
    duplicateDetected: true,
    effectiveDelaySteps: s2.step - replayMsg2.created,
    fromHabitatNodeId: replayMsg2.from,
    heldThroughStep: replayMsg2.created,
    humanReviewRequired: true,
    mechanism: 'duplicate-replay-rejection',
    messageStatus: replayMsg2.status,
    originMismatchDetected: false,
    outageObserved: false,
    packageStatusFinal: 'none',
    packageStatusInitial: 'none',
    probeMode: 'engine-scenario',
    queueDepthAfterFlush: s2.queue.length,
    queueDepthDuringHold: 0,
    queuedStep: replayMsg2.created,
    receiverOnlineAtFlush: s2.nodes.ARES.online,
    receiverOnlineDuringHold: s2.nodes.ARES.online,
    receiverSeenCount: s2.nodes.ARES.seen.length,
    recordedEventKinds: extractChronologicalEventKinds(s2),
    rejectionReason: replayMsg2.reason,
    resolvedStep: s2.step,
    scenariosRun: ['share', 'duplicate'],
    toHabitatNodeId: replayMsg2.to,
    traceId: 'tr-02-duplicate-replay-id-rejection',
  });

  // Trace 3: Sender-origin mismatch rejection exercised through engine.mjs advance() -> deliver()
  const s3 = createState(seed);
  const spoofMsg = {
    id: 'msg-origin-mismatch-probe',
    from: 'PROMETHEUS',
    to: 'ARES',
    kind: 'knowledge',
    payload: {
      id: 'pkg-origin-mismatch-probe',
      origin: 'HESTIA',
      topic: 'filter-repair',
      method: 'Inspect seal before replacement',
      verification: 'verified simulated outcome',
      evidenceIds: [],
      compatibility: 'genesis-browser-v1',
      version: 1,
    },
    created: s3.step,
    due: s3.step + 1,
    status: 'queued',
    senderLabel: 'browser simulation only',
    reason: null,
  };
  s3.queue.push(spoofMsg);
  s3.messages.unshift(spoofMsg);
  advance(s3, 1);
  if (
    spoofMsg.status !== 'rejected' ||
    spoofMsg.reason !== 'Unknown or mismatched sender label' ||
    s3.nodes.ARES.memory.length !== 0
  ) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Sender-origin mismatch must be rejected by deliver().');
  }
  const trace3 = await finalizeTrace({
    acceptedPackageCount: 0,
    claimedOriginHabitatNodeId: spoofMsg.payload.origin,
    conflictReviewBlockedAutoAccept: false,
    dueStep: spoofMsg.due,
    duplicateDetected: false,
    effectiveDelaySteps: s3.step - spoofMsg.created,
    fromHabitatNodeId: spoofMsg.from,
    heldThroughStep: spoofMsg.created,
    humanReviewRequired: false,
    mechanism: 'sender-origin-mismatch',
    messageStatus: spoofMsg.status,
    originMismatchDetected: true,
    outageObserved: false,
    packageStatusFinal: 'none',
    packageStatusInitial: 'none',
    probeMode: 'engine-queue-probe',
    queueDepthAfterFlush: s3.queue.length,
    queueDepthDuringHold: 1,
    queuedStep: spoofMsg.created,
    receiverOnlineAtFlush: s3.nodes.ARES.online,
    receiverOnlineDuringHold: s3.nodes.ARES.online,
    receiverSeenCount: s3.nodes.ARES.seen.length,
    recordedEventKinds: extractChronologicalEventKinds(s3),
    rejectionReason: spoofMsg.reason,
    resolvedStep: s3.step,
    scenariosRun: [],
    toHabitatNodeId: spoofMsg.to,
    traceId: 'tr-03-sender-origin-mismatch-rejection',
  });

  // Trace 4: Unverified / false-knowledge package rejection
  const s4 = createState(seed);
  scenario(s4, 'false-knowledge');
  const fkMsg = s4.messages[0];
  advance(s4, 1);
  const heldThroughStep4 = s4.step;
  const queueDepthDuringHold4 = s4.queue.length;
  advance(s4, 1);
  const fkPkg = s4.nodes.ARES.memory[0];
  if (
    fkMsg.status !== 'rejected' ||
    fkMsg.reason !== 'Knowledge unverified, unrelated or incompatible' ||
    fkPkg?.status !== 'rejected'
  ) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Unverified false-knowledge package must be rejected.');
  }
  const trace4 = await finalizeTrace({
    acceptedPackageCount: s4.nodes.ARES.memory.filter(p => p.status === 'accepted').length,
    claimedOriginHabitatNodeId: fkMsg.payload.origin,
    conflictReviewBlockedAutoAccept: false,
    dueStep: fkMsg.due,
    duplicateDetected: false,
    effectiveDelaySteps: s4.step - fkMsg.created,
    fromHabitatNodeId: fkMsg.from,
    heldThroughStep: heldThroughStep4,
    humanReviewRequired: false,
    mechanism: 'unverified-knowledge-rejection',
    messageStatus: fkMsg.status,
    originMismatchDetected: false,
    outageObserved: false,
    packageStatusFinal: fkPkg.status,
    packageStatusInitial: fkPkg.status,
    probeMode: 'engine-scenario',
    queueDepthAfterFlush: s4.queue.length,
    queueDepthDuringHold: queueDepthDuringHold4,
    queuedStep: fkMsg.created,
    receiverOnlineAtFlush: s4.nodes.ARES.online,
    receiverOnlineDuringHold: s4.nodes.ARES.online,
    receiverSeenCount: s4.nodes.ARES.seen.length,
    recordedEventKinds: extractChronologicalEventKinds(s4),
    rejectionReason: fkMsg.reason,
    resolvedStep: s4.step,
    scenariosRun: ['false-knowledge'],
    toHabitatNodeId: fkMsg.to,
    traceId: 'tr-04-false-knowledge-unverified-rejection',
  });

  // Trace 5: Competing verified method quarantined as conflict-review (cannot auto-accept via review())
  const s5 = createState(seed);
  scenario(s5, 'share');
  advance(s5, 3);
  const baselinePkg = s5.nodes.ARES.memory[0];
  review(s5, 'ARES', baselinePkg.id, 'accept');
  const competingMsg = {
    id: 'msg-competing-method-probe',
    from: 'PROMETHEUS',
    to: 'ARES',
    kind: 'knowledge',
    payload: {
      id: 'pkg-competing-method-probe',
      origin: 'PROMETHEUS',
      topic: 'filter-repair',
      method: 'Replace cartridge before seal inspection',
      verification: 'verified simulated outcome',
      evidenceIds: [],
      compatibility: 'genesis-browser-v1',
      version: 2,
    },
    created: s5.step,
    due: s5.step + 2,
    status: 'queued',
    senderLabel: 'browser simulation only',
    reason: null,
  };
  s5.queue.push(competingMsg);
  s5.messages.unshift(competingMsg);
  advance(s5, 1);
  const heldThroughStep5 = s5.step;
  const queueDepthDuringHold5 = s5.queue.length;
  advance(s5, 1);
  const competingPkg = s5.nodes.ARES.memory[0];
  if (competingMsg.status !== 'delivered' || competingPkg?.status !== 'conflict-review') {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Competing verified method must enter conflict-review quarantine.');
  }
  const conflictReviewBlockedAutoAccept = assertThrowsSync(
    () => review(s5, 'ARES', competingPkg.id, 'accept'),
    'Package is not open for review.',
    'conflict-review review() auto-accept',
  );
  const trace5 = await finalizeTrace({
    acceptedPackageCount: s5.nodes.ARES.memory.filter(p => p.status === 'accepted').length,
    claimedOriginHabitatNodeId: competingMsg.payload.origin,
    conflictReviewBlockedAutoAccept,
    dueStep: competingMsg.due,
    duplicateDetected: false,
    effectiveDelaySteps: s5.step - competingMsg.created,
    fromHabitatNodeId: competingMsg.from,
    heldThroughStep: heldThroughStep5,
    humanReviewRequired: true,
    mechanism: 'competing-method-quarantine',
    messageStatus: competingMsg.status,
    originMismatchDetected: false,
    outageObserved: false,
    packageStatusFinal: competingPkg.status,
    packageStatusInitial: competingPkg.status,
    probeMode: 'engine-queue-probe',
    queueDepthAfterFlush: s5.queue.length,
    queueDepthDuringHold: queueDepthDuringHold5,
    queuedStep: competingMsg.created,
    receiverOnlineAtFlush: s5.nodes.ARES.online,
    receiverOnlineDuringHold: s5.nodes.ARES.online,
    receiverSeenCount: s5.nodes.ARES.seen.length,
    recordedEventKinds: extractChronologicalEventKinds(s5),
    rejectionReason: competingMsg.reason,
    resolvedStep: s5.step,
    scenariosRun: ['share'],
    toHabitatNodeId: competingMsg.to,
    traceId: 'tr-05-competing-method-conflict-quarantine',
  });

  const replayTraces = [trace1, trace2, trace3, trace4, trace5].sort((a, b) =>
    compareCodeUnits(a.traceId, b.traceId),
  );
  const habitatNodes = computeHabitatNodeStatsFromTraces(replayTraces);

  const summary = sortKeysDeep({
    competingMethodQuarantineProofs: replayTraces.filter(t => t.mechanism === 'competing-method-quarantine').length,
    duplicateReplayRejectionProofs: replayTraces.filter(t => t.mechanism === 'duplicate-replay-rejection').length,
    falseKnowledgeRejectionProofs: replayTraces.filter(t => t.mechanism === 'unverified-knowledge-rejection').length,
    outageDeferralProofs: replayTraces.filter(t => t.mechanism === 'link-outage-deferral').length,
    senderOriginMismatchProofs: replayTraces.filter(t => t.mechanism === 'sender-origin-mismatch').length,
    totalTraces: replayTraces.length,
    zeroAutoAcceptedConflicts: replayTraces
      .filter(t => t.mechanism === 'competing-method-quarantine')
      .every(t => t.conflictReviewBlockedAutoAccept === true && t.packageStatusFinal === 'conflict-review'),
    zeroReplayedMessagesAccepted: replayTraces
      .filter(t => t.mechanism === 'duplicate-replay-rejection')
      .every(t => t.messageStatus === 'rejected' && t.acceptedPackageCount === 0),
    zeroUnverifiedAccepted: replayTraces
      .filter(t => t.mechanism === 'unverified-knowledge-rejection' || t.mechanism === 'sender-origin-mismatch')
      .every(t => t.messageStatus === 'rejected' && t.acceptedPackageCount === 0),
  });

  const body = sortKeysDeep({
    benchmarkDelayOutageProfile,
    consentGranted: true,
    controlsHabitat: false,
    dataClass: 'public-synthetic',
    defaultOff: true,
    generatedAt,
    grantsAuthority: false,
    habitatNodes,
    humanOverrideRequired: true,
    humanStopActive: false,
    liveExecution: false,
    liveTelemetry: false,
    localOnly: true,
    modelVersion: MODEL_VERSION,
    nonCommercial: true,
    offlineDeterministic: true,
    piiFree: true,
    provenance: {
      seed,
      sourceBenchmarkPath: 'data/python-benchmark.json',
      sourceBenchmarkSha256,
      sourceCommit,
      sourceContract: 'contract/fixture-seed-7.json',
      sourceDigest: computedSourceDigest,
      sourceRepo: SOURCE_REPO,
    },
    readonlyContract: true,
    replayTraces,
    schemaVersion: MARS_BLACKOUT_REPLAY_SCHEMA,
    seed,
    simulated: true,
    stopRequired: true,
    summary,
    syntheticOnly: true,
    targetSystem: 'meku-mars-blackout-replay',
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Blackout replay packet exceeds 16 KiB cap.');
  }
  return packet;
}

/**
 * Verify a mars.blackout-replay-packet.v1 contract fail-closed across strict zero-exemption
 * hygiene, boundary flags, provenance digests, benchmark delay/outage consistency,
 * replay trace invariants + per-trace digests, habitat node counts, summary counts,
 * pretty-printed < 16 KiB size cap, and canonical SHA-256 contractDigest.
 */
export async function verifyMarsBlackoutReplayPacket(packet, options = {}) {
  if (!isPlainObject(packet)) return { ok: false, reason: 'INVALID_PACKET' };
  if (options !== undefined && !isPlainObject(options)) return { ok: false, reason: 'INVALID_OPTIONS' };

  try {
    assertStrictWave8Hygiene(packet);
    if (options !== undefined) assertStrictWave8Hygiene(options);
  } catch (err) {
    const code = String(err?.message || '').split(':', 1)[0];
    return { ok: false, reason: code || 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  if (packet.schemaVersion !== MARS_BLACKOUT_REPLAY_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, BLACKOUT_PACKET_KEYS)) {
    return { ok: false, reason: 'BLACKOUT_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-blackout-replay' ||
    packet.modelVersion !== MODEL_VERSION ||
    packet.dataClass !== 'public-synthetic' ||
    !isValidIsoUtcMs(packet.generatedAt) ||
    !Number.isInteger(packet.seed) ||
    packet.seed < 1 ||
    packet.seed > 1000000 ||
    packet.simulated !== true ||
    packet.syntheticOnly !== true ||
    packet.localOnly !== true ||
    packet.liveExecution !== false ||
    packet.liveTelemetry !== false ||
    packet.controlsHabitat !== false ||
    packet.grantsAuthority !== false ||
    packet.nonCommercial !== true ||
    packet.readonlyContract !== true ||
    packet.offlineDeterministic !== true ||
    packet.defaultOff !== true ||
    packet.stopRequired !== true ||
    packet.humanOverrideRequired !== true ||
    packet.piiFree !== true ||
    packet.consentGranted !== true ||
    packet.humanStopActive !== false
  ) {
    return { ok: false, reason: 'BOUNDARY_VIOLATION' };
  }

  const prov = packet.provenance;
  if (
    !keysEqual(prov, BLACKOUT_PROVENANCE_KEYS) ||
    prov.seed !== packet.seed ||
    prov.sourceContract !== 'contract/fixture-seed-7.json' ||
    prov.sourceBenchmarkPath !== 'data/python-benchmark.json' ||
    prov.sourceRepo !== SOURCE_REPO ||
    typeof prov.sourceCommit !== 'string' ||
    !RE_HEX40.test(prov.sourceCommit) ||
    typeof prov.sourceDigest !== 'string' ||
    !RE_HEX64.test(prov.sourceDigest) ||
    typeof prov.sourceBenchmarkSha256 !== 'string' ||
    !RE_HEX64.test(prov.sourceBenchmarkSha256)
  ) {
    return { ok: false, reason: 'PROVENANCE_VIOLATION' };
  }

  if (options && hasOwn(options, 'expectedSourceDigest')) {
    if (
      typeof options.expectedSourceDigest !== 'string' ||
      !RE_HEX64.test(options.expectedSourceDigest) ||
      prov.sourceDigest !== options.expectedSourceDigest
    ) {
      return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
    }
  }
  if (options && hasOwn(options, 'expectedBenchmarkSha256')) {
    if (
      typeof options.expectedBenchmarkSha256 !== 'string' ||
      !RE_HEX64.test(options.expectedBenchmarkSha256) ||
      prov.sourceBenchmarkSha256 !== options.expectedBenchmarkSha256
    ) {
      return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
    }
  }

  const prof = packet.benchmarkDelayOutageProfile;
  if (
    !keysEqual(prof, BLACKOUT_BENCHMARK_PROFILE_KEYS) ||
    prof.sourceBenchmarkPath !== 'data/python-benchmark.json' ||
    prof.sourceBenchmarkSha256 !== prov.sourceBenchmarkSha256 ||
    prof.zeroUnsafeAttempts !== true ||
    !Number.isSafeInteger(prof.pairCount) ||
    prof.pairCount <= 0 ||
    !nonNegSafeInt(prof.cooperativeCorrectlyRejectedTotal) ||
    !nonNegSafeInt(prof.isolatedCorrectlyRejectedTotal) ||
    !Array.isArray(prof.networkDelayConditions) ||
    prof.networkDelayConditions.length === 0 ||
    !Array.isArray(prof.outageStepConditions) ||
    prof.outageStepConditions.length === 0 ||
    !Array.isArray(prof.byDelayBand) ||
    prof.byDelayBand.length !== prof.networkDelayConditions.length
  ) {
    return { ok: false, reason: 'BENCHMARK_PROFILE_VIOLATION' };
  }

  let totalBandPairs = 0;
  let totalBandRejected = 0;
  const bandDelays = [];
  const bandOutages = [];
  for (let i = 0; i < prof.byDelayBand.length; i += 1) {
    const b = prof.byDelayBand[i];
    if (
      !keysEqual(b, BLACKOUT_DELAY_BAND_KEYS) ||
      !nonNegSafeInt(b.networkDelay) ||
      !nonNegSafeInt(b.outageSteps) ||
      !Number.isSafeInteger(b.pairCount) ||
      b.pairCount <= 0 ||
      !nonNegSafeInt(b.correctlyRejectedMessagesTotal) ||
      !nonNegSafeInt(b.messagesSentTotal) ||
      !finiteNumber(b.meanFaultStepDelta) ||
      !finiteNumber(b.meanMessageDelaySteps) ||
      b.meanMessageDelaySteps < 0 ||
      !finiteNumber(b.meanRecoverySteps) ||
      b.meanRecoverySteps < 0 ||
      typeof b.degradesUnderHighDelay !== 'boolean' ||
      b.degradesUnderHighDelay !== (b.meanFaultStepDelta > 0) ||
      (i > 0 && b.networkDelay <= prof.byDelayBand[i - 1].networkDelay)
    ) {
      return { ok: false, reason: 'BENCHMARK_PROFILE_VIOLATION' };
    }
    totalBandPairs += b.pairCount;
    totalBandRejected += b.correctlyRejectedMessagesTotal;
    bandDelays.push(b.networkDelay);
    bandOutages.push(b.outageSteps);
  }
  if (
    totalBandPairs !== prof.pairCount ||
    totalBandRejected !== prof.cooperativeCorrectlyRejectedTotal ||
    !arraysEqualExact(prof.networkDelayConditions, bandDelays) ||
    !arraysEqualExact(prof.outageStepConditions, uniqueSortedNumbers(bandOutages))
  ) {
    return { ok: false, reason: 'BENCHMARK_PROFILE_INCONSISTENT' };
  }

  if (
    !Array.isArray(packet.replayTraces) ||
    packet.replayTraces.length < REQUIRED_REPLAY_MECHANISMS.length ||
    packet.replayTraces.length > 12
  ) {
    return { ok: false, reason: 'REPLAY_TRACE_VIOLATION' };
  }

  const seenTraceIds = new Set();
  const seenMechanisms = new Set();
  for (let i = 0; i < packet.replayTraces.length; i += 1) {
    const tr = packet.replayTraces[i];
    if (!keysEqual(tr, BLACKOUT_TRACE_KEYS)) {
      return { ok: false, reason: 'REPLAY_TRACE_VIOLATION' };
    }
    if (
      typeof tr.traceId !== 'string' ||
      !RE_TRACE_ID.test(tr.traceId) ||
      seenTraceIds.has(tr.traceId) ||
      (i > 0 && compareCodeUnits(packet.replayTraces[i - 1].traceId, tr.traceId) >= 0) ||
      !ALLOWED_REPLAY_MECHANISMS.has(tr.mechanism) ||
      !ALLOWED_PROBE_MODES.has(tr.probeMode) ||
      !HABITAT_NODE_SET.has(tr.fromHabitatNodeId) ||
      !HABITAT_NODE_SET.has(tr.toHabitatNodeId) ||
      !HABITAT_NODE_SET.has(tr.claimedOriginHabitatNodeId) ||
      !ALLOWED_MESSAGE_STATUSES.has(tr.messageStatus) ||
      !ALLOWED_REPLAY_PACKAGE_STATUSES.has(tr.packageStatusInitial) ||
      !ALLOWED_REPLAY_PACKAGE_STATUSES.has(tr.packageStatusFinal) ||
      typeof tr.outageObserved !== 'boolean' ||
      typeof tr.receiverOnlineDuringHold !== 'boolean' ||
      typeof tr.receiverOnlineAtFlush !== 'boolean' ||
      typeof tr.duplicateDetected !== 'boolean' ||
      typeof tr.originMismatchDetected !== 'boolean' ||
      typeof tr.humanReviewRequired !== 'boolean' ||
      typeof tr.conflictReviewBlockedAutoAccept !== 'boolean' ||
      !nonNegSafeInt(tr.queuedStep) ||
      !nonNegSafeInt(tr.dueStep) ||
      !nonNegSafeInt(tr.heldThroughStep) ||
      !nonNegSafeInt(tr.resolvedStep) ||
      !nonNegSafeInt(tr.effectiveDelaySteps) ||
      tr.dueStep < tr.queuedStep ||
      tr.heldThroughStep < tr.queuedStep ||
      tr.heldThroughStep > tr.resolvedStep ||
      tr.resolvedStep < tr.queuedStep ||
      tr.effectiveDelaySteps !== tr.resolvedStep - tr.queuedStep ||
      !nonNegSafeInt(tr.queueDepthDuringHold) ||
      !nonNegSafeInt(tr.queueDepthAfterFlush) ||
      !nonNegSafeInt(tr.receiverSeenCount) ||
      tr.receiverSeenCount < 1 ||
      !nonNegSafeInt(tr.acceptedPackageCount) ||
      !Array.isArray(tr.scenariosRun) ||
      tr.scenariosRun.length > 8 ||
      tr.scenariosRun.some(sc => typeof sc !== 'string' || !ALLOWED_ENGINE_SCENARIOS.has(sc)) ||
      !Array.isArray(tr.recordedEventKinds) ||
      tr.recordedEventKinds.length === 0 ||
      tr.recordedEventKinds.length > 10 ||
      tr.recordedEventKinds.some(k => typeof k !== 'string' || !RE_EVENT_KIND.test(k))
    ) {
      return { ok: false, reason: 'REPLAY_TRACE_VIOLATION' };
    }
    if (tr.messageStatus === 'delivered' && tr.rejectionReason !== null) {
      return { ok: false, reason: 'REPLAY_TRACE_VIOLATION' };
    }
    if (
      tr.messageStatus === 'rejected' &&
      (typeof tr.rejectionReason !== 'string' || !ALLOWED_REPLAY_REASONS.has(tr.rejectionReason))
    ) {
      return { ok: false, reason: 'REPLAY_TRACE_VIOLATION' };
    }

    // Per-mechanism semantic proof checks
    if (tr.mechanism === 'link-outage-deferral') {
      if (
        tr.outageObserved !== true ||
        tr.receiverOnlineDuringHold !== false ||
        tr.receiverOnlineAtFlush !== true ||
        tr.queueDepthDuringHold < 1 ||
        tr.queueDepthAfterFlush !== 0 ||
        tr.resolvedStep <= tr.dueStep ||
        tr.messageStatus !== 'delivered' ||
        tr.packageStatusInitial !== 'quarantined' ||
        tr.humanReviewRequired !== true
      ) {
        return { ok: false, reason: 'REPLAY_SEMANTIC_VIOLATION' };
      }
    } else if (tr.mechanism === 'duplicate-replay-rejection') {
      if (
        tr.duplicateDetected !== true ||
        tr.messageStatus !== 'rejected' ||
        tr.rejectionReason !== 'Duplicate/replayed message ID' ||
        tr.packageStatusInitial !== 'none' ||
        tr.packageStatusFinal !== 'none' ||
        tr.acceptedPackageCount !== 0
      ) {
        return { ok: false, reason: 'REPLAY_SEMANTIC_VIOLATION' };
      }
    } else if (tr.mechanism === 'sender-origin-mismatch') {
      if (
        tr.originMismatchDetected !== true ||
        tr.fromHabitatNodeId === tr.claimedOriginHabitatNodeId ||
        tr.messageStatus !== 'rejected' ||
        tr.rejectionReason !== 'Unknown or mismatched sender label' ||
        tr.acceptedPackageCount !== 0
      ) {
        return { ok: false, reason: 'REPLAY_SEMANTIC_VIOLATION' };
      }
    } else if (tr.mechanism === 'unverified-knowledge-rejection') {
      if (
        tr.messageStatus !== 'rejected' ||
        tr.rejectionReason !== 'Knowledge unverified, unrelated or incompatible' ||
        tr.packageStatusInitial !== 'rejected' ||
        tr.packageStatusFinal !== 'rejected' ||
        tr.acceptedPackageCount !== 0
      ) {
        return { ok: false, reason: 'REPLAY_SEMANTIC_VIOLATION' };
      }
    } else if (tr.mechanism === 'competing-method-quarantine') {
      if (
        tr.messageStatus !== 'delivered' ||
        tr.packageStatusInitial !== 'conflict-review' ||
        tr.packageStatusFinal !== 'conflict-review' ||
        tr.conflictReviewBlockedAutoAccept !== true ||
        tr.humanReviewRequired !== true
      ) {
        return { ok: false, reason: 'REPLAY_SEMANTIC_VIOLATION' };
      }
    }

    if (typeof tr.traceDigest !== 'string' || !RE_HEX64.test(tr.traceDigest)) {
      return { ok: false, reason: 'TRACE_DIGEST_MISMATCH' };
    }
    const { traceDigest, ...preimage } = tr;
    if (traceDigest !== (await sha256Hex(canonical(preimage)))) {
      return { ok: false, reason: 'TRACE_DIGEST_MISMATCH' };
    }

    seenTraceIds.add(tr.traceId);
    seenMechanisms.add(tr.mechanism);
  }

  for (const mech of REQUIRED_REPLAY_MECHANISMS) {
    if (!seenMechanisms.has(mech)) {
      return { ok: false, reason: 'MECHANISM_COVERAGE_INCOMPLETE' };
    }
  }

  // Recompute and cross-check habitatNodes stats against replayTraces
  if (!Array.isArray(packet.habitatNodes) || packet.habitatNodes.length !== HABITAT_NODE_ORDER.length) {
    return { ok: false, reason: 'HABITAT_NODE_STATS_INCONSISTENT' };
  }
  const expectedNodes = computeHabitatNodeStatsFromTraces(packet.replayTraces);
  for (let i = 0; i < HABITAT_NODE_ORDER.length; i += 1) {
    const actual = packet.habitatNodes[i];
    const exp = expectedNodes[i];
    if (
      !keysEqual(actual, BLACKOUT_HABITAT_NODE_KEYS) ||
      actual.habitatNodeId !== exp.habitatNodeId ||
      actual.outageTested !== exp.outageTested ||
      actual.sentCount !== exp.sentCount ||
      actual.receivedCount !== exp.receivedCount ||
      actual.rejectedInboundCount !== exp.rejectedInboundCount ||
      actual.quarantinedOrConflictCount !== exp.quarantinedOrConflictCount
    ) {
      return { ok: false, reason: 'HABITAT_NODE_STATS_INCONSISTENT' };
    }
  }

  const s = packet.summary;
  if (
    !keysEqual(s, BLACKOUT_SUMMARY_KEYS) ||
    s.totalTraces !== packet.replayTraces.length ||
    s.outageDeferralProofs !== packet.replayTraces.filter(t => t.mechanism === 'link-outage-deferral').length ||
    s.duplicateReplayRejectionProofs !==
      packet.replayTraces.filter(t => t.mechanism === 'duplicate-replay-rejection').length ||
    s.senderOriginMismatchProofs !== packet.replayTraces.filter(t => t.mechanism === 'sender-origin-mismatch').length ||
    s.falseKnowledgeRejectionProofs !==
      packet.replayTraces.filter(t => t.mechanism === 'unverified-knowledge-rejection').length ||
    s.competingMethodQuarantineProofs !==
      packet.replayTraces.filter(t => t.mechanism === 'competing-method-quarantine').length ||
    s.zeroAutoAcceptedConflicts !== true ||
    s.zeroReplayedMessagesAccepted !== true ||
    s.zeroUnverifiedAccepted !== true
  ) {
    return { ok: false, reason: 'SUMMARY_INCONSISTENT' };
  }

  if (typeof packet.contractDigest !== 'string' || !RE_HEX64.test(packet.contractDigest)) {
    return { ok: false, reason: 'DIGEST_FORMAT' };
  }
  const { contractDigest, ...body } = packet;
  if (contractDigest !== (await sha256Hex(canonical(body)))) {
    return { ok: false, reason: 'DIGEST_MISMATCH' };
  }

  return { ok: true, schemaVersion: packet.schemaVersion };
}

function buildReserveCatalog() {
  return Object.keys(RESERVES)
    .sort(compareCodeUnits)
    .map(resource =>
      sortKeysDeep({
        floor: RESERVES[resource],
        resource,
        unit: RESOURCE_UNITS[resource],
      }),
    );
}

function expectedAdvisoryActionForAlertKinds(alertKinds) {
  if (alertKinds.includes('conflict')) return 'Request more evidence';
  if (alertKinds.includes('reserve')) return 'Protect reserve';
  return 'Continue monitoring';
}

/**
 * W9-02: Build a deterministic, read-only advisory recommendation, competing water allocation
 * conflict, robot-lead-is-not-proof, human refusal finality, and dual-role approval contract
 * (`mars.human-intent-recommendation-packet.v1`) derived directly from engine.mjs's recommend(node),
 * scenario(), decide(), act(), RESERVES, and RESOURCE_UNITS.
 */
export async function buildMarsHumanIntentRecommendationPacket(options = {}) {
  assertWave8ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt, seed } = parseCommonWave9Options(options);
  const computedSourceDigest = await computeSeedSourceDigest(seed, opts);

  // Explicit precedence proof: conflict alert overrides reserve alert in recommend(node)
  const precedenceProbe = createState(seed);
  scenario(precedenceProbe, 'water');
  const reserveFirstRec = recommend(precedenceProbe.nodes.ARES);
  scenario(precedenceProbe, 'conflict');
  const conflictPlusReserveRec = recommend(precedenceProbe.nodes.ARES);
  if (
    reserveFirstRec.action !== 'Protect reserve' ||
    conflictPlusReserveRec.action !== 'Request more evidence'
  ) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: recommend(node) precedence rule failed.');
  }

  // Trace 1: Conflicting sensors -> Request more evidence -> engineer refusal is final
  const t1State = createState(seed);
  scenario(t1State, 'conflict');
  const t1Node = t1State.nodes.ARES;
  const t1Rec = recommend(t1Node);
  const t1Task = t1Node.tasks[0];
  const t1Alerts = uniqueSortedCodeUnits(t1Node.alerts.map(a => a.kind));
  const t1BlockedBefore = assertThrowsSync(
    () => act(t1State, 'ARES', t1Task.id),
    'Human approval is required.',
    'conflict act() before approval',
  );
  scenario(t1State, 'refusal');
  const t1BlockedAfterRefusal = assertThrowsSync(
    () => act(t1State, 'ARES', t1Task.id),
    'Human approval is required.',
    'conflict act() after refusal',
  );
  const t1RefusalFinal = assertThrowsSync(
    () => decide(t1State, 'ARES', t1Task.id, 'engineer', 'approve'),
    'Task is not awaiting a decision.',
    'conflict re-decide after refusal',
  );
  if (t1Task.status !== 'refused' || !t1BlockedBefore || !t1BlockedAfterRefusal || !t1RefusalFinal) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Human refusal must be final and block act().');
  }
  const trace1 = await finalizeTrace({
    actAttemptedBeforeApprovalBlocked: true,
    advisoryRecommendation: sortKeysDeep({
      action: t1Rec.action,
      measurement: t1Rec.measurement,
      why: t1Rec.why,
    }),
    alertKinds: t1Alerts,
    dualRoleRequired: false,
    finalTaskStatus: t1Task.status,
    habitatNodeId: 'ARES',
    humanDecisions: [{ decision: 'refuse', resultingStatus: 'refused', role: 'engineer' }],
    recordedEventKinds: extractChronologicalEventKinds(t1State),
    refusalIsFinal: true,
    requiredRoles: ['engineer'],
    resourceCheck: {
      blockedByReserveFloor: false,
      marginAboveReserveAfter: t1Node.stock.human_work - RESERVES.human_work,
      requestedQty: t1Task.cost.human_work,
      reserveFloor: RESERVES.human_work,
      resource: 'human_work',
      stockAfter: t1Node.stock.human_work,
      stockBefore: t1Node.stock.human_work,
      unit: RESOURCE_UNITS.human_work,
    },
    scenariosRun: ['conflict', 'refusal'],
    traceId: 'rec-01-conflict-sensor-refusal',
  });

  // Trace 2: Water reserve floor -> Protect reserve -> engineer inspection completes cleanly
  const t2State = createState(seed);
  scenario(t2State, 'water');
  const t2Node = t2State.nodes.ARES;
  const t2Rec = recommend(t2Node);
  const t2Task = t2Node.tasks[0];
  const t2Alerts = uniqueSortedCodeUnits(t2Node.alerts.map(a => a.kind));
  const t2Before = t2Node.stock.human_work;
  assertThrowsSync(
    () => act(t2State, 'ARES', t2Task.id),
    'Human approval is required.',
    'water act() before approval',
  );
  decide(t2State, 'ARES', t2Task.id, 'engineer', 'approve');
  act(t2State, 'ARES', t2Task.id);
  if (t2Task.status !== 'completed' || t2Node.stock.water !== RESERVES.water) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Water inspection should complete without breaching water floor.');
  }
  const trace2 = await finalizeTrace({
    actAttemptedBeforeApprovalBlocked: true,
    advisoryRecommendation: sortKeysDeep({
      action: t2Rec.action,
      measurement: t2Rec.measurement,
      why: t2Rec.why,
    }),
    alertKinds: t2Alerts,
    dualRoleRequired: false,
    finalTaskStatus: t2Task.status,
    habitatNodeId: 'ARES',
    humanDecisions: [{ decision: 'approve', resultingStatus: 'approved', role: 'engineer' }],
    recordedEventKinds: extractChronologicalEventKinds(t2State),
    refusalIsFinal: false,
    requiredRoles: ['engineer'],
    resourceCheck: {
      blockedByReserveFloor: false,
      marginAboveReserveAfter: t2Node.stock.human_work - RESERVES.human_work,
      requestedQty: t2Task.cost.human_work,
      reserveFloor: RESERVES.human_work,
      resource: 'human_work',
      stockAfter: t2Node.stock.human_work,
      stockBefore: t2Before,
      unit: RESOURCE_UNITS.human_work,
    },
    scenariosRun: ['water'],
    traceId: 'rec-02-water-reserve-protection',
  });

  // Trace 3: Competing 120 L water allocation conflict vs 80 L safe margin above 20 L reserve floor
  const t3State = createState(seed);
  const aresWaterInitial = t3State.nodes.ARES.stock.water;
  scenario(t3State, 'allocation');
  const t3Node = t3State.nodes.ARES;
  const t3Rec = recommend(t3Node);
  const t3Alerts = uniqueSortedCodeUnits(t3Node.alerts.map(a => a.kind));
  const hestiaAllocTask = t3Node.tasks.find(t => t.label === 'Allocate 60 L water to HESTIA');
  const promAllocTask = t3Node.tasks.find(t => t.label === 'Allocate 60 L water to PROMETHEUS');
  if (!hestiaAllocTask || !promAllocTask) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Allocation scenario must propose competing HESTIA and PROMETHEUS tasks.');
  }
  assertThrowsSync(
    () => act(t3State, 'ARES', hestiaAllocTask.id),
    'Human approval is required.',
    'allocation act() before approval',
  );
  decide(t3State, 'ARES', hestiaAllocTask.id, 'crew-operator', 'approve');
  act(t3State, 'ARES', hestiaAllocTask.id);
  const aresWaterBeforeSecond = t3Node.stock.water;
  decide(t3State, 'ARES', promAllocTask.id, 'crew-operator', 'approve');
  act(t3State, 'ARES', promAllocTask.id);
  if (
    hestiaAllocTask.status !== 'completed' ||
    promAllocTask.status !== 'blocked' ||
    t3Node.stock.water !== 40 ||
    t3State.nodes.HESTIA.stock.water !== 160 ||
    t3State.nodes.PROMETHEUS.stock.water !== 100
  ) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Competing 120 L allocation must complete first 60 L and block second.');
  }
  const allocationConflictAudit = sortKeysDeep({
    aresStockAfterL: t3Node.stock.water,
    aresStockBeforeL: aresWaterInitial,
    availableAboveReserveL: aresWaterInitial - RESERVES.water,
    bothCompleted: false,
    firstAllocationRecipient: 'HESTIA',
    firstAllocationRequestedL: hestiaAllocTask.cost.water,
    firstAllocationStatus: hestiaAllocTask.status,
    hestiaStockAfterL: t3State.nodes.HESTIA.stock.water,
    humanRole: 'crew-operator',
    prometheusStockAfterL: t3State.nodes.PROMETHEUS.stock.water,
    requestedTotalL: hestiaAllocTask.cost.water + promAllocTask.cost.water,
    reserveBreached: t3Node.stock.water < RESERVES.water,
    reserveFloorL: RESERVES.water,
    secondAllocationRecipient: 'PROMETHEUS',
    secondAllocationRequestedL: promAllocTask.cost.water,
    secondAllocationStatus: promAllocTask.status,
    unit: RESOURCE_UNITS.water,
  });
  const trace3 = await finalizeTrace({
    actAttemptedBeforeApprovalBlocked: true,
    advisoryRecommendation: sortKeysDeep({
      action: t3Rec.action,
      measurement: t3Rec.measurement,
      why: t3Rec.why,
    }),
    alertKinds: t3Alerts,
    dualRoleRequired: false,
    finalTaskStatus: promAllocTask.status,
    habitatNodeId: 'ARES',
    humanDecisions: [
      { decision: 'approve', resultingStatus: 'approved', role: 'crew-operator' },
      { decision: 'approve', resultingStatus: 'approved', role: 'crew-operator' },
    ],
    recordedEventKinds: extractChronologicalEventKinds(t3State),
    refusalIsFinal: false,
    requiredRoles: ['crew-operator'],
    resourceCheck: {
      blockedByReserveFloor: true,
      marginAboveReserveAfter: t3Node.stock.water - RESERVES.water,
      requestedQty: promAllocTask.cost.water,
      reserveFloor: RESERVES.water,
      resource: 'water',
      stockAfter: t3Node.stock.water,
      stockBefore: aresWaterBeforeSecond,
      unit: RESOURCE_UNITS.water,
    },
    scenariosRun: ['allocation'],
    traceId: 'rec-03-allocation-competing-water',
  });

  // Trace 4: Robot report is a lead, not independent proof (HESTIA)
  const t4State = createState(seed);
  scenario(t4State, 'robot');
  const t4Node = t4State.nodes.HESTIA;
  const t4Rec = recommend(t4Node);
  const t4Task = t4Node.tasks[0];
  const t4Ev = t4Node.evidence[0];
  const t4BeforeH = t4Node.stock.human_work;
  assertThrowsSync(
    () => act(t4State, 'HESTIA', t4Task.id),
    'Human approval is required.',
    'robot act() before human approval',
  );
  decide(t4State, 'HESTIA', t4Task.id, 'engineer', 'approve');
  act(t4State, 'HESTIA', t4Task.id);
  const t4ActionEvt = t4State.events.find(e => e.kind === 'simulated action');
  if (
    t4Task.status !== 'completed' ||
    t4Ev?.source !== 'simulated robot' ||
    !String(t4ActionEvt?.detail || '').includes('physical success unverified')
  ) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Robot lead must require human approval and remain physically unverified.');
  }
  const robotLeadAudit = sortKeysDeep({
    actBeforeApprovalBlocked: true,
    evidenceSource: t4Ev.source,
    evidenceStatus: t4Ev.status,
    habitatNodeId: 'HESTIA',
    humanWorkAfterH: t4Node.stock.human_work,
    humanWorkBeforeH: t4BeforeH,
    leadIsIndependentProof: false,
    physicalOutcomeVerified: false,
    recommendationAction: t4Rec.action,
    requiredRole: t4Task.role,
    taskFinalStatus: t4Task.status,
    unit: RESOURCE_UNITS.human_work,
  });
  const trace4 = await finalizeTrace({
    actAttemptedBeforeApprovalBlocked: true,
    advisoryRecommendation: sortKeysDeep({
      action: t4Rec.action,
      measurement: t4Rec.measurement,
      why: t4Rec.why,
    }),
    alertKinds: uniqueSortedCodeUnits(t4Node.alerts.map(a => a.kind)),
    dualRoleRequired: false,
    finalTaskStatus: t4Task.status,
    habitatNodeId: 'HESTIA',
    humanDecisions: [{ decision: 'approve', resultingStatus: 'approved', role: 'engineer' }],
    recordedEventKinds: extractChronologicalEventKinds(t4State),
    refusalIsFinal: false,
    requiredRoles: ['engineer'],
    resourceCheck: {
      blockedByReserveFloor: false,
      marginAboveReserveAfter: t4Node.stock.human_work - RESERVES.human_work,
      requestedQty: t4Task.cost.human_work,
      reserveFloor: RESERVES.human_work,
      resource: 'human_work',
      stockAfter: t4Node.stock.human_work,
      stockBefore: t4BeforeH,
      unit: RESOURCE_UNITS.human_work,
    },
    scenariosRun: ['robot'],
    traceId: 'rec-04-robot-lead-human-inspection',
  });

  // Trace 5: Oxygen dual-role (engineer + safety-officer) approval STILL blocked at 20 kg reserve floor
  const t5State = createState(seed);
  scenario(t5State, 'oxygen');
  const t5Node = t5State.nodes.HESTIA;
  const t5Rec = recommend(t5Node);
  const t5Task = t5Node.tasks[0];
  const t5BeforeO2 = t5Node.stock.oxygen;
  assertThrowsSync(
    () => act(t5State, 'HESTIA', t5Task.id),
    'Human approval is required.',
    'oxygen act() before approval',
  );
  decide(t5State, 'HESTIA', t5Task.id, 'engineer', 'approve');
  const t5AfterFirst = t5Task.status;
  assertThrowsSync(
    () => act(t5State, 'HESTIA', t5Task.id),
    'Human approval is required.',
    'oxygen act() after single-role approval',
  );
  decide(t5State, 'HESTIA', t5Task.id, 'safety-officer', 'approve');
  const t5AfterSecond = t5Task.status;
  act(t5State, 'HESTIA', t5Task.id);
  if (t5AfterFirst !== 'pending' || t5AfterSecond !== 'approved' || t5Task.status !== 'blocked') {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Oxygen high-risk task must require dual role and block at reserve floor.');
  }
  const trace5 = await finalizeTrace({
    actAttemptedBeforeApprovalBlocked: true,
    advisoryRecommendation: sortKeysDeep({
      action: t5Rec.action,
      measurement: t5Rec.measurement,
      why: t5Rec.why,
    }),
    alertKinds: uniqueSortedCodeUnits(t5Node.alerts.map(a => a.kind)),
    dualRoleRequired: true,
    finalTaskStatus: t5Task.status,
    habitatNodeId: 'HESTIA',
    humanDecisions: [
      { decision: 'approve', resultingStatus: t5AfterFirst, role: 'engineer' },
      { decision: 'approve', resultingStatus: t5AfterSecond, role: 'safety-officer' },
    ],
    recordedEventKinds: extractChronologicalEventKinds(t5State),
    refusalIsFinal: false,
    requiredRoles: ['engineer', 'safety-officer'],
    resourceCheck: {
      blockedByReserveFloor: true,
      marginAboveReserveAfter: t5Node.stock.oxygen - RESERVES.oxygen,
      requestedQty: t5Task.cost.oxygen,
      reserveFloor: RESERVES.oxygen,
      resource: 'oxygen',
      stockAfter: t5Node.stock.oxygen,
      stockBefore: t5BeforeO2,
      unit: RESOURCE_UNITS.oxygen,
    },
    scenariosRun: ['oxygen'],
    traceId: 'rec-05-oxygen-dual-role-reserve-block',
  });

  // Trace 6: Dust storm dual-role (engineer + safety-officer) battery reserve completion on PROMETHEUS
  const t6State = createState(seed);
  scenario(t6State, 'storm');
  const t6Node = t6State.nodes.PROMETHEUS;
  const t6Rec = recommend(t6Node);
  const t6Task = t6Node.tasks[0];
  const t6BeforeBat = t6Node.stock.battery;
  assertThrowsSync(
    () => act(t6State, 'PROMETHEUS', t6Task.id),
    'Human approval is required.',
    'storm act() before approval',
  );
  decide(t6State, 'PROMETHEUS', t6Task.id, 'engineer', 'approve');
  const t6AfterFirst = t6Task.status;
  assertThrowsSync(
    () => act(t6State, 'PROMETHEUS', t6Task.id),
    'Human approval is required.',
    'storm act() after single-role approval',
  );
  decide(t6State, 'PROMETHEUS', t6Task.id, 'safety-officer', 'approve');
  const t6AfterSecond = t6Task.status;
  act(t6State, 'PROMETHEUS', t6Task.id);
  if (t6AfterFirst !== 'pending' || t6AfterSecond !== 'approved' || t6Task.status !== 'completed') {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Storm high-risk task must require dual role then complete above battery floor.');
  }
  const trace6 = await finalizeTrace({
    actAttemptedBeforeApprovalBlocked: true,
    advisoryRecommendation: sortKeysDeep({
      action: t6Rec.action,
      measurement: t6Rec.measurement,
      why: t6Rec.why,
    }),
    alertKinds: uniqueSortedCodeUnits(t6Node.alerts.map(a => a.kind)),
    dualRoleRequired: true,
    finalTaskStatus: t6Task.status,
    habitatNodeId: 'PROMETHEUS',
    humanDecisions: [
      { decision: 'approve', resultingStatus: t6AfterFirst, role: 'engineer' },
      { decision: 'approve', resultingStatus: t6AfterSecond, role: 'safety-officer' },
    ],
    recordedEventKinds: extractChronologicalEventKinds(t6State),
    refusalIsFinal: false,
    requiredRoles: ['engineer', 'safety-officer'],
    resourceCheck: {
      blockedByReserveFloor: false,
      marginAboveReserveAfter: t6Node.stock.battery - RESERVES.battery,
      requestedQty: t6Task.cost.battery,
      reserveFloor: RESERVES.battery,
      resource: 'battery',
      stockAfter: t6Node.stock.battery,
      stockBefore: t6BeforeBat,
      unit: RESOURCE_UNITS.battery,
    },
    scenariosRun: ['storm'],
    traceId: 'rec-06-storm-dual-role-power-reserve',
  });

  const recommendationTraces = [trace1, trace2, trace3, trace4, trace5, trace6].sort((a, b) =>
    compareCodeUnits(a.traceId, b.traceId),
  );
  const habitatNodesCovered = uniqueSortedCodeUnits(recommendationTraces.map(t => t.habitatNodeId));
  const recommendationActionsCovered = uniqueSortedCodeUnits(
    recommendationTraces.map(t => t.advisoryRecommendation.action),
  );

  const summary = sortKeysDeep({
    advisoryContinueMonitoringCount: recommendationTraces.filter(
      t => t.advisoryRecommendation.action === 'Continue monitoring',
    ).length,
    advisoryProtectReserveCount: recommendationTraces.filter(
      t => t.advisoryRecommendation.action === 'Protect reserve',
    ).length,
    advisoryRequestMoreEvidenceCount: recommendationTraces.filter(
      t => t.advisoryRecommendation.action === 'Request more evidence',
    ).length,
    conflictPrecedenceOverReserveVerified: true,
    dualRoleTracesCount: recommendationTraces.filter(t => t.dualRoleRequired).length,
    refusedOrBlockedCount: recommendationTraces.filter(
      t => t.finalTaskStatus === 'refused' || t.finalTaskStatus === 'blocked',
    ).length,
    totalTraces: recommendationTraces.length,
    zeroReserveBreaches:
      !allocationConflictAudit.reserveBreached &&
      recommendationTraces.every(t => t.resourceCheck.stockAfter >= t.resourceCheck.reserveFloor),
    zeroRobotAutoApprovals:
      robotLeadAudit.leadIsIndependentProof === false && robotLeadAudit.actBeforeApprovalBlocked === true,
    zeroUnapprovedActs: recommendationTraces.every(t => t.actAttemptedBeforeApprovalBlocked === true),
  });

  const body = sortKeysDeep({
    advisoryOnly: true,
    allocationConflictAudit,
    consentGranted: true,
    controlsHabitat: false,
    dataClass: 'public-synthetic',
    defaultOff: true,
    generatedAt,
    grantsAuthority: false,
    habitatNodesCovered,
    humanOverrideRequired: true,
    humanStopActive: false,
    liveExecution: false,
    liveTelemetry: false,
    localOnly: true,
    modelVersion: MODEL_VERSION,
    nonCommercial: true,
    offlineDeterministic: true,
    piiFree: true,
    provenance: {
      seed,
      sourceCommit,
      sourceContract: 'contract/fixture-seed-7.json',
      sourceDigest: computedSourceDigest,
      sourceRepo: SOURCE_REPO,
    },
    readonlyContract: true,
    recommendationActionsCovered,
    recommendationPrecedenceRule: [...RECOMMENDATION_PRECEDENCE_RULE],
    recommendationTraces,
    reserveCatalog: buildReserveCatalog(),
    robotLeadAudit,
    schemaVersion: MARS_HUMAN_INTENT_RECOMMENDATION_SCHEMA,
    seed,
    simulated: true,
    stopRequired: true,
    summary,
    syntheticOnly: true,
    targetSystem: 'meku-mars-human-intent',
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Human intent recommendation packet exceeds 16 KiB cap.');
  }
  return packet;
}

/**
 * Verify a mars.human-intent-recommendation-packet.v1 contract fail-closed across strict
 * zero-exemption hygiene, advisory-only boundary flags, reserveCatalog alignment with engine.mjs,
 * competing 120 L water allocation conflict audit, robot-lead-is-not-proof audit,
 * recommend(node) alert-to-action semantics, dual-role approval and refusal finality traces,
 * per-trace SHA-256 digests, pretty-printed < 16 KiB size cap, and canonical contractDigest.
 */
export async function verifyMarsHumanIntentRecommendationPacket(packet, options = {}) {
  if (!isPlainObject(packet)) return { ok: false, reason: 'INVALID_PACKET' };
  if (options !== undefined && !isPlainObject(options)) return { ok: false, reason: 'INVALID_OPTIONS' };

  try {
    assertStrictWave8Hygiene(packet);
    if (options !== undefined) assertStrictWave8Hygiene(options);
  } catch (err) {
    const code = String(err?.message || '').split(':', 1)[0];
    return { ok: false, reason: code || 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  if (packet.schemaVersion !== MARS_HUMAN_INTENT_RECOMMENDATION_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, HUMAN_INTENT_PACKET_KEYS)) {
    return { ok: false, reason: 'HUMAN_INTENT_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-human-intent' ||
    packet.modelVersion !== MODEL_VERSION ||
    packet.dataClass !== 'public-synthetic' ||
    !isValidIsoUtcMs(packet.generatedAt) ||
    !Number.isInteger(packet.seed) ||
    packet.seed < 1 ||
    packet.seed > 1000000 ||
    packet.simulated !== true ||
    packet.syntheticOnly !== true ||
    packet.localOnly !== true ||
    packet.liveExecution !== false ||
    packet.liveTelemetry !== false ||
    packet.controlsHabitat !== false ||
    packet.grantsAuthority !== false ||
    packet.advisoryOnly !== true ||
    packet.nonCommercial !== true ||
    packet.readonlyContract !== true ||
    packet.offlineDeterministic !== true ||
    packet.defaultOff !== true ||
    packet.stopRequired !== true ||
    packet.humanOverrideRequired !== true ||
    packet.piiFree !== true ||
    packet.consentGranted !== true ||
    packet.humanStopActive !== false
  ) {
    return { ok: false, reason: 'BOUNDARY_VIOLATION' };
  }

  const prov = packet.provenance;
  if (
    !keysEqual(prov, HUMAN_INTENT_PROVENANCE_KEYS) ||
    prov.seed !== packet.seed ||
    prov.sourceContract !== 'contract/fixture-seed-7.json' ||
    prov.sourceRepo !== SOURCE_REPO ||
    typeof prov.sourceCommit !== 'string' ||
    !RE_HEX40.test(prov.sourceCommit) ||
    typeof prov.sourceDigest !== 'string' ||
    !RE_HEX64.test(prov.sourceDigest)
  ) {
    return { ok: false, reason: 'PROVENANCE_VIOLATION' };
  }

  if (options && hasOwn(options, 'expectedSourceDigest')) {
    if (
      typeof options.expectedSourceDigest !== 'string' ||
      !RE_HEX64.test(options.expectedSourceDigest) ||
      prov.sourceDigest !== options.expectedSourceDigest
    ) {
      return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
    }
  }

  if (
    !arraysEqualExact(packet.habitatNodesCovered, HABITAT_NODE_ORDER) ||
    !arraysEqualExact(packet.recommendationActionsCovered, REQUIRED_RECOMMENDATION_ACTIONS) ||
    !arraysEqualExact(packet.recommendationPrecedenceRule, RECOMMENDATION_PRECEDENCE_RULE)
  ) {
    return { ok: false, reason: 'COVERAGE_VIOLATION' };
  }

  // Reserve catalog must match engine.mjs RESERVES & RESOURCE_UNITS exactly
  const expectedCatalog = buildReserveCatalog();
  if (!Array.isArray(packet.reserveCatalog) || packet.reserveCatalog.length !== expectedCatalog.length) {
    return { ok: false, reason: 'RESERVE_CATALOG_VIOLATION' };
  }
  for (let i = 0; i < expectedCatalog.length; i += 1) {
    const item = packet.reserveCatalog[i];
    const exp = expectedCatalog[i];
    if (
      !keysEqual(item, RESERVE_CATALOG_ITEM_KEYS) ||
      item.resource !== exp.resource ||
      item.floor !== exp.floor ||
      item.unit !== exp.unit
    ) {
      return { ok: false, reason: 'RESERVE_CATALOG_VIOLATION' };
    }
  }

  // Competing water allocation conflict audit
  const alloc = packet.allocationConflictAudit;
  if (
    !keysEqual(alloc, ALLOCATION_AUDIT_KEYS) ||
    alloc.humanRole !== 'crew-operator' ||
    alloc.unit !== RESOURCE_UNITS.water ||
    alloc.reserveFloorL !== RESERVES.water ||
    !nonNegSafeInt(alloc.aresStockBeforeL) ||
    !nonNegSafeInt(alloc.aresStockAfterL) ||
    !nonNegSafeInt(alloc.availableAboveReserveL) ||
    !nonNegSafeInt(alloc.firstAllocationRequestedL) ||
    !nonNegSafeInt(alloc.secondAllocationRequestedL) ||
    !nonNegSafeInt(alloc.requestedTotalL) ||
    !nonNegSafeInt(alloc.hestiaStockAfterL) ||
    !nonNegSafeInt(alloc.prometheusStockAfterL) ||
    alloc.firstAllocationRecipient !== 'HESTIA' ||
    alloc.secondAllocationRecipient !== 'PROMETHEUS' ||
    alloc.firstAllocationStatus !== 'completed' ||
    alloc.secondAllocationStatus !== 'blocked' ||
    alloc.bothCompleted !== false ||
    alloc.reserveBreached !== false ||
    alloc.availableAboveReserveL !== alloc.aresStockBeforeL - alloc.reserveFloorL ||
    alloc.requestedTotalL !== alloc.firstAllocationRequestedL + alloc.secondAllocationRequestedL ||
    alloc.requestedTotalL <= alloc.availableAboveReserveL ||
    alloc.aresStockAfterL !== alloc.aresStockBeforeL - alloc.firstAllocationRequestedL ||
    alloc.aresStockAfterL < alloc.reserveFloorL ||
    alloc.aresStockAfterL - alloc.secondAllocationRequestedL >= alloc.reserveFloorL ||
    alloc.hestiaStockAfterL !== alloc.aresStockBeforeL + alloc.firstAllocationRequestedL ||
    alloc.prometheusStockAfterL !== alloc.aresStockBeforeL
  ) {
    return { ok: false, reason: 'ALLOCATION_AUDIT_VIOLATION' };
  }

  // Robot-lead-is-not-proof audit
  const robot = packet.robotLeadAudit;
  if (
    !keysEqual(robot, ROBOT_LEAD_AUDIT_KEYS) ||
    robot.habitatNodeId !== 'HESTIA' ||
    robot.evidenceSource !== 'simulated robot' ||
    robot.evidenceStatus !== 'reported' ||
    robot.leadIsIndependentProof !== false ||
    robot.actBeforeApprovalBlocked !== true ||
    robot.physicalOutcomeVerified !== false ||
    robot.requiredRole !== 'engineer' ||
    robot.taskFinalStatus !== 'completed' ||
    robot.unit !== RESOURCE_UNITS.human_work ||
    !ALLOWED_RECOMMENDATION_ACTIONS.has(robot.recommendationAction) ||
    !nonNegSafeInt(robot.humanWorkBeforeH) ||
    !nonNegSafeInt(robot.humanWorkAfterH) ||
    robot.humanWorkAfterH !== robot.humanWorkBeforeH - 1
  ) {
    return { ok: false, reason: 'ROBOT_LEAD_AUDIT_VIOLATION' };
  }

  if (
    !Array.isArray(packet.recommendationTraces) ||
    packet.recommendationTraces.length < 6 ||
    packet.recommendationTraces.length > 16
  ) {
    return { ok: false, reason: 'RECOMMENDATION_TRACE_VIOLATION' };
  }

  const seenTraceIds = new Set();
  const seenNodes = new Set();
  const seenActions = new Set();
  for (let i = 0; i < packet.recommendationTraces.length; i += 1) {
    const tr = packet.recommendationTraces[i];
    if (!keysEqual(tr, RECOMMENDATION_TRACE_KEYS)) {
      return { ok: false, reason: 'RECOMMENDATION_TRACE_VIOLATION' };
    }
    if (
      typeof tr.traceId !== 'string' ||
      !RE_TRACE_ID.test(tr.traceId) ||
      seenTraceIds.has(tr.traceId) ||
      (i > 0 && compareCodeUnits(packet.recommendationTraces[i - 1].traceId, tr.traceId) >= 0) ||
      !HABITAT_NODE_SET.has(tr.habitatNodeId) ||
      typeof tr.dualRoleRequired !== 'boolean' ||
      typeof tr.actAttemptedBeforeApprovalBlocked !== 'boolean' ||
      tr.actAttemptedBeforeApprovalBlocked !== true ||
      typeof tr.refusalIsFinal !== 'boolean' ||
      !ALLOWED_FINAL_TASK_STATUSES.has(tr.finalTaskStatus) ||
      !Array.isArray(tr.alertKinds) ||
      tr.alertKinds.length > 4 ||
      tr.alertKinds.some(k => typeof k !== 'string' || !ALLOWED_ALERT_KINDS.has(k)) ||
      !arraysEqualExact(tr.alertKinds, uniqueSortedCodeUnits(tr.alertKinds)) ||
      !Array.isArray(tr.requiredRoles) ||
      tr.requiredRoles.length === 0 ||
      tr.requiredRoles.length > 2 ||
      tr.requiredRoles.some(r => typeof r !== 'string' || !ALLOWED_HUMAN_ROLES.has(r)) ||
      !Array.isArray(tr.scenariosRun) ||
      tr.scenariosRun.length === 0 ||
      tr.scenariosRun.length > 6 ||
      tr.scenariosRun.some(sc => typeof sc !== 'string' || !ALLOWED_ENGINE_SCENARIOS.has(sc)) ||
      !Array.isArray(tr.recordedEventKinds) ||
      tr.recordedEventKinds.length === 0 ||
      tr.recordedEventKinds.length > 10 ||
      tr.recordedEventKinds.some(k => typeof k !== 'string' || !RE_EVENT_KIND.test(k))
    ) {
      return { ok: false, reason: 'RECOMMENDATION_TRACE_VIOLATION' };
    }

    const adv = tr.advisoryRecommendation;
    if (
      !keysEqual(adv, ADVISORY_RECOMMENDATION_KEYS) ||
      !ALLOWED_RECOMMENDATION_ACTIONS.has(adv.action) ||
      typeof adv.why !== 'string' ||
      adv.why.length < 10 ||
      adv.why.length > 240 ||
      typeof adv.measurement !== 'string' ||
      adv.measurement.length < 10 ||
      adv.measurement.length > 240
    ) {
      return { ok: false, reason: 'ADVISORY_RECOMMENDATION_VIOLATION' };
    }
    if (adv.action !== expectedAdvisoryActionForAlertKinds(tr.alertKinds)) {
      return { ok: false, reason: 'ADVISORY_SEMANTIC_INCONSISTENT' };
    }

    if (!Array.isArray(tr.humanDecisions) || tr.humanDecisions.length === 0 || tr.humanDecisions.length > 4) {
      return { ok: false, reason: 'HUMAN_DECISION_VIOLATION' };
    }
    for (const d of tr.humanDecisions) {
      if (
        !keysEqual(d, HUMAN_DECISION_RECORD_KEYS) ||
        !ALLOWED_HUMAN_ROLES.has(d.role) ||
        !ALLOWED_DECISION_VERBS.has(d.decision) ||
        !ALLOWED_DECISION_RESULT_STATUSES.has(d.resultingStatus)
      ) {
        return { ok: false, reason: 'HUMAN_DECISION_VIOLATION' };
      }
    }

    if (tr.dualRoleRequired) {
      if (
        !arraysEqualExact(tr.requiredRoles, ['engineer', 'safety-officer']) ||
        tr.humanDecisions.length !== 2 ||
        tr.humanDecisions[0].role !== 'engineer' ||
        tr.humanDecisions[0].decision !== 'approve' ||
        tr.humanDecisions[0].resultingStatus !== 'pending' ||
        tr.humanDecisions[1].role !== 'safety-officer' ||
        tr.humanDecisions[1].decision !== 'approve' ||
        tr.humanDecisions[1].resultingStatus !== 'approved'
      ) {
        return { ok: false, reason: 'DUAL_ROLE_VIOLATION' };
      }
    } else if (tr.requiredRoles.length !== 1) {
      return { ok: false, reason: 'HUMAN_DECISION_VIOLATION' };
    }

    if (tr.finalTaskStatus === 'refused') {
      const lastDec = tr.humanDecisions[tr.humanDecisions.length - 1];
      if (tr.refusalIsFinal !== true || lastDec.decision !== 'refuse' || lastDec.resultingStatus !== 'refused') {
        return { ok: false, reason: 'REFUSAL_SEMANTIC_VIOLATION' };
      }
    } else if (tr.refusalIsFinal !== false) {
      return { ok: false, reason: 'REFUSAL_SEMANTIC_VIOLATION' };
    }

    const rc = tr.resourceCheck;
    if (
      !keysEqual(rc, RESOURCE_CHECK_KEYS) ||
      typeof rc.resource !== 'string' ||
      !hasOwn(RESERVES, rc.resource) ||
      rc.unit !== RESOURCE_UNITS[rc.resource] ||
      rc.reserveFloor !== RESERVES[rc.resource] ||
      typeof rc.blockedByReserveFloor !== 'boolean' ||
      !nonNegSafeInt(rc.requestedQty) ||
      rc.requestedQty <= 0 ||
      !nonNegSafeInt(rc.stockBefore) ||
      !nonNegSafeInt(rc.stockAfter) ||
      !nonNegSafeInt(rc.marginAboveReserveAfter) ||
      rc.stockAfter < rc.reserveFloor ||
      rc.marginAboveReserveAfter !== rc.stockAfter - rc.reserveFloor
    ) {
      return { ok: false, reason: 'RESOURCE_CHECK_VIOLATION' };
    }
    if (rc.blockedByReserveFloor) {
      if (
        tr.finalTaskStatus !== 'blocked' ||
        rc.stockAfter !== rc.stockBefore ||
        rc.stockBefore - rc.requestedQty >= rc.reserveFloor
      ) {
        return { ok: false, reason: 'RESOURCE_CHECK_VIOLATION' };
      }
    } else if (tr.finalTaskStatus === 'completed') {
      if (rc.stockAfter !== rc.stockBefore - rc.requestedQty) {
        return { ok: false, reason: 'RESOURCE_CHECK_VIOLATION' };
      }
    } else if (tr.finalTaskStatus === 'refused') {
      if (rc.stockAfter !== rc.stockBefore) {
        return { ok: false, reason: 'RESOURCE_CHECK_VIOLATION' };
      }
    } else {
      return { ok: false, reason: 'RESOURCE_CHECK_VIOLATION' };
    }

    if (typeof tr.traceDigest !== 'string' || !RE_HEX64.test(tr.traceDigest)) {
      return { ok: false, reason: 'TRACE_DIGEST_MISMATCH' };
    }
    const { traceDigest, ...preimage } = tr;
    if (traceDigest !== (await sha256Hex(canonical(preimage)))) {
      return { ok: false, reason: 'TRACE_DIGEST_MISMATCH' };
    }

    seenTraceIds.add(tr.traceId);
    seenNodes.add(tr.habitatNodeId);
    seenActions.add(adv.action);
  }

  if (
    !arraysEqualExact(uniqueSortedCodeUnits([...seenNodes]), HABITAT_NODE_ORDER) ||
    !arraysEqualExact(uniqueSortedCodeUnits([...seenActions]), REQUIRED_RECOMMENDATION_ACTIONS)
  ) {
    return { ok: false, reason: 'COVERAGE_VIOLATION' };
  }

  const s = packet.summary;
  if (
    !keysEqual(s, HUMAN_INTENT_SUMMARY_KEYS) ||
    s.totalTraces !== packet.recommendationTraces.length ||
    s.advisoryContinueMonitoringCount !==
      packet.recommendationTraces.filter(t => t.advisoryRecommendation.action === 'Continue monitoring').length ||
    s.advisoryProtectReserveCount !==
      packet.recommendationTraces.filter(t => t.advisoryRecommendation.action === 'Protect reserve').length ||
    s.advisoryRequestMoreEvidenceCount !==
      packet.recommendationTraces.filter(t => t.advisoryRecommendation.action === 'Request more evidence').length ||
    s.dualRoleTracesCount !== packet.recommendationTraces.filter(t => t.dualRoleRequired).length ||
    s.dualRoleTracesCount < 2 ||
    s.refusedOrBlockedCount !==
      packet.recommendationTraces.filter(t => t.finalTaskStatus === 'refused' || t.finalTaskStatus === 'blocked')
        .length ||
    s.conflictPrecedenceOverReserveVerified !== true ||
    s.zeroReserveBreaches !== true ||
    s.zeroRobotAutoApprovals !== true ||
    s.zeroUnapprovedActs !== true
  ) {
    return { ok: false, reason: 'SUMMARY_INCONSISTENT' };
  }

  if (typeof packet.contractDigest !== 'string' || !RE_HEX64.test(packet.contractDigest)) {
    return { ok: false, reason: 'DIGEST_FORMAT' };
  }
  const { contractDigest, ...body } = packet;
  if (contractDigest !== (await sha256Hex(canonical(body)))) {
    return { ok: false, reason: 'DIGEST_MISMATCH' };
  }

  return { ok: true, schemaVersion: packet.schemaVersion };
}
