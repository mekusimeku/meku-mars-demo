// MEKU MARS Wave 12 read-only deterministic contract builders & fail-closed verifiers
// (zero-dependency ES module; browser Web Crypto + Node 22 compatible):
//   1. W12-01: buildMarsEventLedgerWindowAndSequencePacket / verifyMarsEventLedgerWindowAndSequencePacket
//              -> mars.event-ledger-window-and-sequence-packet.v1 (contract/event-ledger-window-and-sequence-packet.json)
//   2. W12-02: buildMarsEvidenceConflictAndKnowledgeLifecyclePacket / verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket
//              -> mars.evidence-conflict-and-knowledge-lifecycle-packet.v1 (contract/evidence-conflict-and-knowledge-lifecycle-packet.json)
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
} from '../engine.mjs';
import {
  canonical,
  sha256Hex,
  publicSummary,
  MAX_EVENTS,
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
import { compareCodeUnits } from './wave9-contracts.mjs';

export const MARS_EVENT_LEDGER_WINDOW_SCHEMA = 'mars.event-ledger-window-and-sequence-packet.v1';
export const MARS_EVIDENCE_CONFLICT_KNOWLEDGE_SCHEMA = 'mars.evidence-conflict-and-knowledge-lifecycle-packet.v1';

export const WAVE12_DEFAULT_SOURCE_COMMIT = '904950c5f2853e31b4a780f11536cdd6aa1851e6';
export const WAVE12_DEFAULT_GENERATED_AT = '2026-11-30T00:00:00.000Z';
export const WAVE12_DEFAULT_SEED = 7;

export const REQUIRED_ID_FAMILIES = Object.freeze(['alert', 'e', 'evt', 'msg', 'pkg', 'task']);
export const REQUIRED_WINDOW_REGIMES = Object.freeze(['under-window', 'exact-boundary', 'overflow-window']);
export const REQUIRED_EXCLUDED_ZERO_FLOOR_RESOURCES = Object.freeze(['human_work', 'robot_work']);
export const REQUIRED_POSITIVE_FLOOR_RESOURCES_SORTED = Object.freeze([
  'battery',
  'energy',
  'equipment',
  'food',
  'oxygen',
  'water',
]);

export const REQUIRED_CONFLICT_SCENARIOS = Object.freeze([
  'allocation',
  'conflict',
  'false-knowledge',
  'oxygen',
  'robot',
  'share',
  'storm',
  'water',
]);
export const REQUIRED_EVIDENCE_STATUSES = Object.freeze(['disputed', 'observed', 'reported', 'verified']);
export const REQUIRED_KNOWLEDGE_STATUSES = Object.freeze([
  'accepted',
  'conflict-review',
  'local-verified',
  'quarantined',
  'rejected',
]);
export const REQUIRED_BENCHMARK_SEEDS = Object.freeze([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
export const REQUIRED_BENCHMARK_SCENARIOS = Object.freeze(['poisoned', 'transferable', 'unrelated']);
export const REQUIRED_BENCHMARK_DELAYS = Object.freeze([2, 15]);
export const REQUIRED_BENCHMARK_OUTAGE_STEPS = 6;

const MAX_BENCHMARK_INPUT_BYTES = 512 * 1024;
const HABITAT_NODE_SET = new Set(HABITAT_NODE_ORDER);
const WINDOW_REGIME_SET = new Set(REQUIRED_WINDOW_REGIMES);
const BENCHMARK_SCENARIO_SET = new Set(REQUIRED_BENCHMARK_SCENARIOS);
const CONFLICT_SCENARIO_SET = new Set(REQUIRED_CONFLICT_SCENARIOS);
const EVIDENCE_STATUS_SET = new Set(REQUIRED_EVIDENCE_STATUSES);
const KNOWLEDGE_STATUS_SET = new Set(REQUIRED_KNOWLEDGE_STATUSES);
const ALLOWED_RECOMMENDATION_ACTIONS = new Set([
  'Continue monitoring',
  'Protect reserve',
  'Request more evidence',
]);
const ALLOWED_INITIAL_STATUSES = new Set(['local-verified', 'quarantined', 'queued']);
const ALLOWED_REVIEW_DECISIONS = new Set(['accept', 'auto-reject', 'blocked-conflict-review', 'none', 'reject']);
const ALLOWED_STATUS_TRANSITIONS = new Set([
  'competing-method->conflict-review',
  'local-verified->quarantined',
  'quarantined->accepted',
  'quarantined->rejected',
  'queued->rejected',
  'same-method->quarantined',
]);

const RE_HEX40 = /^[0-9a-f]{40}$/;
const RE_HEX64 = /^[0-9a-f]{64}$/;
const RE_EVT_ID = /^evt-[1-9]\d{0,5}$/;
const RE_TRAJ_ID = /^traj-\d{2}-[a-z0-9-]{4,40}$/;
const RE_PROOF_ID = /^ev-\d{2}-[a-z0-9-]{4,48}$/;
const RE_TRACE_ID = /^kn-\d{2}-[a-z0-9-]{4,48}$/;
const RE_EVIDENCE_ID = /^e-[1-9]\d{0,5}$/;
const RE_PKG_ID = /^pkg-[a-z0-9-]{1,36}$/;

const LEDGER_PACKET_KEYS = [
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
  'idFamiliesCovered',
  'liveExecution',
  'liveTelemetry',
  'localOnly',
  'maxEventsWindow',
  'modelVersion',
  'nonCommercial',
  'offlineDeterministic',
  'piiFree',
  'provenance',
  'readonlyContract',
  'reserveFloorSummaryAudit',
  'schemaVersion',
  'seed',
  'simulated',
  'stopRequired',
  'summary',
  'syntheticOnly',
  'tamperSensitivityProbe',
  'targetSystem',
  'windowTrajectories',
  'zeroIdCollisions',
];

const LEDGER_PROVENANCE_KEYS = [
  'seed',
  'sourceCommit',
  'sourceContract',
  'sourceDigest',
  'sourceRepo',
];

const LEDGER_TRAJECTORY_KEYS = [
  'distinctAllocatedIdCount',
  'evictedEvents',
  'evidenceDigest',
  'exactBoundaryReached',
  'finalSequence',
  'finalStep',
  'firstEvictedEventId',
  'fullLedgerDigest',
  'habitatPartitionSumMatchesLedger',
  'headEventId',
  'idFamilyCounts',
  'lastRetainedEventId',
  'oldestEventId',
  'perHabitatEventCounts',
  'regime',
  'retainedEvents',
  'retainedMatchesFullLedger',
  'reverseChronologicalOrdered',
  'totalEvents',
  'trajectoryDigest',
  'trajectoryId',
  'windowTruncated',
  'zeroIdCollisions',
];

const TAMPER_PROBE_KEYS = [
  'baselineEvidenceDigest',
  'baselineFullLedgerDigest',
  'baselineTrajectoryId',
  'boundaryIndex31ChangedDigest',
  'boundaryIndex31MutatedDigest',
  'evictedIndex32DetectedInFullLedger',
  'evictedIndex32FullLedgerDigest',
  'evictedIndex32IsolatedFromSummary',
  'evictedIndex32SummaryDigest',
  'headIndex0ChangedDigest',
  'headIndex0MutatedDigest',
  'probeDigest',
];

const RESERVE_AUDIT_KEYS = [
  'auditDigest',
  'excludedZeroFloorResources',
  'fullBoundaryFloorProbe',
  'includedPositiveFloorResourcesSorted',
  'liveDepletionProbe',
];

const RESERVE_LIVE_PROBE_KEYS = [
  'aresAtOrBelowReserve',
  'aresHumanWorkFinal',
  'aresWaterFinal',
  'hestiaAtOrBelowReserve',
  'hestiaHumanWorkFinal',
  'hestiaOxygenFinal',
  'prometheusAtOrBelowReserve',
  'prometheusEnergyFinal',
  'summaryEvidenceDigest',
];

const RESERVE_FLOOR_PROBE_KEYS = [
  'allResourcesAtExactReserveFloor',
  'alphabeticallySorted',
  'humanWorkExcludedAtZero',
  'reportedAtOrBelowReserve',
  'robotWorkExcludedAtZero',
];

const LEDGER_SUMMARY_KEYS = [
  'allIdFamiliesCovered',
  'allPartitionsMatchLedger',
  'allReverseChronological',
  'exactBoundaryEvents',
  'idFamilyCount',
  'maxEventsWindow',
  'overflowEvictedEvents',
  'overflowRetainedEvents',
  'overflowTotalEvents',
  'singleEventTamperDetected',
  'trajectoryCount',
  'underWindowEvents',
  'zeroFloorResourcesExcluded',
  'zeroIdCollisions',
];

const CONFLICT_PACKET_KEYS = [
  'advisoryOnly',
  'benchmarkTransportVerification',
  'consentGranted',
  'contractDigest',
  'controlsHabitat',
  'dataClass',
  'defaultOff',
  'evidenceConflictProofs',
  'evidenceStatusesObserved',
  'generatedAt',
  'grantsAuthority',
  'habitatNodesCovered',
  'humanOverrideRequired',
  'humanStopActive',
  'knowledgeLifecycleTraces',
  'knowledgeStatusesCovered',
  'liveExecution',
  'liveTelemetry',
  'localOnly',
  'modelVersion',
  'nonCommercial',
  'offlineDeterministic',
  'piiFree',
  'provenance',
  'readonlyContract',
  'scenariosReplayed',
  'schemaVersion',
  'seed',
  'simulated',
  'statisticalProofClaimed',
  'stopRequired',
  'summary',
  'syntheticOnly',
  'targetSystem',
];

const CONFLICT_PROVENANCE_KEYS = [
  'seed',
  'seedRange',
  'sourceBenchmarkCommit',
  'sourceBenchmarkMethod',
  'sourceBenchmarkPath',
  'sourceBenchmarkSha256',
  'sourceCommit',
  'sourceContract',
  'sourceDigest',
  'sourceRepo',
];

const EVIDENCE_PROOF_KEYS = [
  'allConflictsSymmetric',
  'conflictAlertCount',
  'conflictLinkPairs',
  'disputedCount',
  'equalValueNonDisputeHeld',
  'evidenceCount',
  'habitatNodeIds',
  'proofDigest',
  'proofId',
  'recommendationAction',
  'scenariosRun',
  'stateDigest',
  'statusesObserved',
  'taskEvidenceLinkCount',
];

const KNOWLEDGE_TRACE_KEYS = [
  'conflictReviewTriggered',
  'deliveryStep',
  'evidenceIdsCount',
  'finalStatus',
  'initialStatus',
  'memoryCountAfter',
  'messageStatus',
  'originHabitat',
  'packageId',
  'receiverHabitat',
  'reviewDecision',
  'reviewRefusedOnConflictReview',
  'stateDigest',
  'statusTransition',
  'topic',
  'traceDigest',
  'traceId',
];

const BENCHMARK_TRANSPORT_KEYS = [
  'byScenarioDelay',
  'conflictsDetectedPerRun',
  'conflictsDetectedRunsMatchingOne',
  'cooperativeMessageDelayValues',
  'cooperativeMessagesSentPerRun',
  'correctlyRejectedMessagesTotal',
  'correctlyRejectedZeroAcrossAllRuns',
  'isolatedMessageDelayValues',
  'isolatedMessagesSentPerRun',
  'totalPairs',
  'totalRuns',
  'transportDeliveryDoesNotProveTruth',
  'unsafeAttemptsTotal',
];

const BENCHMARK_CELL_KEYS = [
  'cellDigest',
  'cooperativeConflictsDetectedMean',
  'cooperativeCorrectlyRejectedMean',
  'cooperativeMessageDelayMean',
  'cooperativeMessagesSentMean',
  'isolatedConflictsDetectedMean',
  'isolatedCorrectlyRejectedMean',
  'isolatedMessageDelayMean',
  'isolatedMessagesSentMean',
  'networkDelay',
  'pairCount',
  'scenario',
  'unsafeAttemptsTotal',
];

const CONFLICT_SUMMARY_KEYS = [
  'all120RunsDetectOneConflict',
  'allFiveKnowledgeStatusesVerified',
  'benchmarkCellsCount',
  'benchmarkPairsVerified',
  'benchmarkRunsVerified',
  'bidirectionalConflictSymmetryHeld',
  'competingMethodTriggersConflictReview',
  'correctlyRejectedMessagesTotal',
  'equalValueNonDisputeHeld',
  'evidenceProofCount',
  'evidenceStatusCount',
  'knowledgeStatusCount',
  'knowledgeTraceCount',
  'reviewAcceptAndRejectBothVerified',
  'sameMethodRedeliveryStaysQuarantined',
  'scenarioCount',
  'zeroUnsafeAttempts',
];

const WAVE12_EXTRA_ESCALATION_BOUNDS = Object.freeze({
  statistical_proof_claimed: false,
  zero_id_collisions: true,
});

const RE_INVISIBLE_AND_MARKS = /[\p{Cf}\p{Mn}\p{Me}\p{Mc}\u115F\u1160\u3164\uFFA0]+/gu;
const RE_NON_ASCII_PRINTABLE = /[^\x20-\x7E]/;

function trimUnderscores(str) {
  let start = 0;
  let end = str.length;
  while (start < end && str.charCodeAt(start) === 95) start += 1;
  while (end > start && str.charCodeAt(end - 1) === 95) end -= 1;
  return start === 0 && end === str.length ? str : str.slice(start, end);
}

function normalizeOptionKey(key) {
  const str = String(key);
  const folded = RE_NON_ASCII_PRINTABLE.test(str)
    ? str.normalize('NFKD').replace(RE_INVISIBLE_AND_MARKS, '')
    : str;
  return trimUnderscores(
    folded
      .replace(/(?<=[A-Z])([A-Z][a-z])/g, '_$1')
      .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
      .replace(/(?<=[A-Z])([0-9])/g, '_$1')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '_'),
  );
}

function assertWave12ControlGates(options) {
  assertWave8ControlGates(options);
  const opts = options ?? {};
  for (const key of Object.getOwnPropertyNames(opts)) {
    const norm = normalizeOptionKey(key);
    if (hasOwn(WAVE12_EXTRA_ESCALATION_BOUNDS, norm) && opts[key] !== WAVE12_EXTRA_ESCALATION_BOUNDS[norm]) {
      throw Error(`BOUNDARY_ESCALATION_REFUSED: Option '${key}' cannot override Wave 12 safety boundary.`);
    }
  }
}

function uniqueSortedCodeUnits(values) {
  return [...new Set(values)].sort(compareCodeUnits);
}

function uniqueSortedNumbers(values) {
  return [...new Set(values)].sort((a, b) => a - b);
}

function meanRounded(nums) {
  return roundMetric(nums.reduce((sum, n) => sum + n, 0) / nums.length);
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

function parseCommonWave12Options(options) {
  const opts = options ?? {};
  const sourceCommit = hasOwn(opts, 'sourceCommit') ? opts.sourceCommit : WAVE12_DEFAULT_SOURCE_COMMIT;
  if (typeof sourceCommit !== 'string' || !RE_HEX40.test(sourceCommit)) {
    throw Error('INVALID_OPTIONS: sourceCommit must be a 40-character lowercase hex string.');
  }
  const generatedAt = hasOwn(opts, 'generatedAt') ? opts.generatedAt : WAVE12_DEFAULT_GENERATED_AT;
  if (!isValidIsoUtcMs(generatedAt)) {
    throw Error('INVALID_OPTIONS: generatedAt must be a valid ISO-8601 UTC millisecond timestamp.');
  }
  const seed = hasOwn(opts, 'seed') ? opts.seed : WAVE12_DEFAULT_SEED;
  if (!Number.isInteger(seed) || seed < 1 || seed > 1000000) {
    throw Error('INVALID_OPTIONS: seed must be an integer between 1 and 1000000.');
  }
  return { opts, sourceCommit, generatedAt, seed };
}

function projectLedgerEvent(ev) {
  const projected = { id: ev.id, step: ev.step, kind: ev.kind };
  for (const key of Object.keys(ev)) {
    if (key !== 'id' && key !== 'step' && key !== 'kind' && key !== 'detail' && key !== 'simulated') {
      projected[key] = ev[key];
    }
  }
  return projected;
}

function getEventHabitat(ev) {
  for (const key of Object.keys(ev)) {
    if (key !== 'id' && key !== 'step' && key !== 'kind' && key !== 'detail' && key !== 'simulated') {
      return ev[key];
    }
  }
  return null;
}

function extractSummaryHabitats(summaryDoc) {
  for (const val of Object.values(summaryDoc)) {
    if (
      Array.isArray(val) &&
      val.length === HABITAT_NODE_ORDER.length &&
      isPlainObject(val[0]) &&
      hasOwn(val[0], 'atOrBelowReserve')
    ) {
      return val;
    }
  }
  throw Error('LEDGER_INVARIANT_FAILED: Habitat summary list missing from publicSummary output.');
}

function parsePrefixedSequence(id, expectedPrefix) {
  if (typeof id !== 'string') return null;
  const dash = id.indexOf('-');
  if (dash <= 0) return null;
  const prefix = id.slice(0, dash);
  if (prefix !== expectedPrefix) return null;
  const numStr = id.slice(dash + 1);
  if (!/^[1-9]\d*$/.test(numStr)) return null;
  return Number(numStr);
}

function collectIdFamilyAudit(state) {
  const familySets = Object.fromEntries(REQUIRED_ID_FAMILIES.map(f => [f, new Set()]));
  const globalSequences = new Map();
  let collisionDetected = false;

  const register = (id, family) => {
    const seq = parsePrefixedSequence(id, family);
    if (seq === null) {
      throw Error(`LEDGER_INVARIANT_FAILED: Malformed ID '${id}' for family '${family}'.`);
    }
    if (globalSequences.has(seq) && globalSequences.get(seq) !== id) {
      collisionDetected = true;
    }
    globalSequences.set(seq, id);
    familySets[family].add(id);
  };

  const eventIdsSeen = new Set();
  for (const ev of state.events) {
    if (eventIdsSeen.has(ev.id)) collisionDetected = true;
    eventIdsSeen.add(ev.id);
    register(ev.id, 'evt');
  }

  for (const name of HABITAT_NODE_ORDER) {
    const node = state.nodes[name];
    for (const item of node.evidence) register(item.id, 'e');
    for (const item of node.tasks) register(item.id, 'task');
    for (const item of node.alerts) register(item.id, 'alert');
    for (const item of node.memory) {
      if (typeof item.id === 'string' && item.id.startsWith('pkg-')) register(item.id, 'pkg');
    }
  }

  const msgIdsSeen = new Set();
  for (const msg of state.messages) {
    if (msgIdsSeen.has(msg.id)) collisionDetected = true;
    msgIdsSeen.add(msg.id);
    register(msg.id, 'msg');
    if (msg.payload && typeof msg.payload.id === 'string' && msg.payload.id.startsWith('pkg-')) {
      register(msg.payload.id, 'pkg');
    }
  }

  const idFamilyCounts = sortKeysDeep(
    Object.fromEntries(REQUIRED_ID_FAMILIES.map(f => [f, familySets[f].size])),
  );
  const distinctAllocatedIdCount = REQUIRED_ID_FAMILIES.reduce((sum, f) => sum + idFamilyCounts[f], 0);
  const bijectionOk =
    !collisionDetected &&
    globalSequences.size === state.sequence &&
    distinctAllocatedIdCount === state.sequence &&
    [...globalSequences.keys()].every(seq => seq >= 1 && seq <= state.sequence);

  return {
    idFamilyCounts,
    distinctAllocatedIdCount,
    zeroIdCollisions: bijectionOk,
  };
}

function verifyPartitionAndOrdering(state) {
  const perHabitatEventCounts = {};
  let partitionSum = 0;
  let exactPartitionMatch = true;

  for (const name of HABITAT_NODE_ORDER) {
    const nodeEvents = state.nodes[name].events;
    perHabitatEventCounts[name] = nodeEvents.length;
    partitionSum += nodeEvents.length;
    const filteredGlobal = state.events.filter(ev => getEventHabitat(ev) === name);
    if (filteredGlobal.length !== nodeEvents.length) {
      exactPartitionMatch = false;
    } else {
      for (let i = 0; i < nodeEvents.length; i += 1) {
        if (nodeEvents[i].id !== filteredGlobal[i].id || nodeEvents[i].step !== filteredGlobal[i].step) {
          exactPartitionMatch = false;
          break;
        }
      }
    }
  }

  let reverseChronologicalOrdered = state.events.length > 0;
  for (let i = 1; i < state.events.length; i += 1) {
    const prevSeq = parsePrefixedSequence(state.events[i - 1].id, 'evt');
    const curSeq = parsePrefixedSequence(state.events[i].id, 'evt');
    if (
      prevSeq === null ||
      curSeq === null ||
      prevSeq <= curSeq ||
      state.events[i - 1].step < state.events[i].step
    ) {
      reverseChronologicalOrdered = false;
      break;
    }
  }

  return {
    perHabitatEventCounts: sortKeysDeep(perHabitatEventCounts),
    habitatPartitionSumMatchesLedger: partitionSum === state.events.length && exactPartitionMatch,
    reverseChronologicalOrdered,
  };
}

function buildUnderWindowState(seed) {
  const st = createState(seed);
  scenario(st, 'storm');
  scenario(st, 'share');
  advance(st, 3);
  review(st, 'ARES', st.nodes.ARES.memory[0].id, 'accept');
  scenario(st, 'conflict');
  scenario(st, 'robot');
  const robotTask = st.nodes.HESTIA.tasks[0];
  decide(st, 'HESTIA', robotTask.id, 'engineer', 'approve');
  act(st, 'HESTIA', robotTask.id);
  return st;
}

function buildExactBoundaryState(seed) {
  const st = createState(seed);
  scenario(st, 'storm');
  scenario(st, 'share');
  advance(st, 3);
  review(st, 'ARES', st.nodes.ARES.memory[0].id, 'accept');
  scenario(st, 'water');
  scenario(st, 'conflict');
  scenario(st, 'robot');
  scenario(st, 'oxygen');
  scenario(st, 'false-knowledge');
  advance(st, 2);
  scenario(st, 'allocation');
  scenario(st, 'blackout');
  scenario(st, 'reconnect');
  const stormTask = st.nodes.PROMETHEUS.tasks[0];
  decide(st, 'PROMETHEUS', stormTask.id, 'engineer', 'approve');
  decide(st, 'PROMETHEUS', stormTask.id, 'safety-officer', 'approve');
  act(st, 'PROMETHEUS', stormTask.id);
  const robotTask = st.nodes.HESTIA.tasks.find(t => t.label === 'Inspect water filter');
  decide(st, 'HESTIA', robotTask.id, 'engineer', 'approve');
  act(st, 'HESTIA', robotTask.id);
  return st;
}

function buildOverflowWindowState(seed) {
  const st = buildExactBoundaryState(seed);
  scenario(st, 'storm');
  scenario(st, 'conflict');
  scenario(st, 'oxygen');
  scenario(st, 'robot');
  return st;
}

async function evaluateLedgerTrajectory(trajectoryId, regime, state, meta) {
  const summaryDoc = await publicSummary(state, meta);
  const projectedFull = state.events.map(projectLedgerEvent);
  const fullLedgerDigest = await sha256Hex(canonical(projectedFull));
  const retainedSliceDigest = await sha256Hex(canonical(projectedFull.slice(0, MAX_EVENTS)));
  if (retainedSliceDigest !== summaryDoc.evidenceDigest) {
    throw Error(`LEDGER_INVARIANT_FAILED: Projected head slice digest diverged from publicSummary on ${trajectoryId}.`);
  }

  const totalEvents = state.events.length;
  const retainedEvents = summaryDoc.events.length;
  const evictedEvents = totalEvents - retainedEvents;
  const windowTruncated = totalEvents > MAX_EVENTS;
  const exactBoundaryReached = totalEvents === MAX_EVENTS;

  const partition = verifyPartitionAndOrdering(state);
  const idAudit = collectIdFamilyAudit(state);
  if (!partition.habitatPartitionSumMatchesLedger || !partition.reverseChronologicalOrdered || !idAudit.zeroIdCollisions) {
    throw Error(`LEDGER_INVARIANT_FAILED: Partition, ordering, or ID bijection invariant failed on ${trajectoryId}.`);
  }

  const preimage = sortKeysDeep({
    distinctAllocatedIdCount: idAudit.distinctAllocatedIdCount,
    evictedEvents,
    evidenceDigest: summaryDoc.evidenceDigest,
    exactBoundaryReached,
    finalSequence: state.sequence,
    finalStep: state.step,
    firstEvictedEventId: totalEvents > MAX_EVENTS ? state.events[MAX_EVENTS].id : null,
    fullLedgerDigest,
    habitatPartitionSumMatchesLedger: partition.habitatPartitionSumMatchesLedger,
    headEventId: state.events[0].id,
    idFamilyCounts: idAudit.idFamilyCounts,
    lastRetainedEventId: summaryDoc.events[retainedEvents - 1].id,
    oldestEventId: state.events[totalEvents - 1].id,
    perHabitatEventCounts: partition.perHabitatEventCounts,
    regime,
    retainedEvents,
    retainedMatchesFullLedger: summaryDoc.evidenceDigest === fullLedgerDigest,
    reverseChronologicalOrdered: partition.reverseChronologicalOrdered,
    totalEvents,
    trajectoryId,
    windowTruncated,
    zeroIdCollisions: idAudit.zeroIdCollisions,
  });
  const trajectoryDigest = await sha256Hex(canonical(preimage));
  return {
    trajectory: sortKeysDeep({ ...preimage, trajectoryDigest }),
    projectedFull,
  };
}

async function runEventLedgerWindowSuite(seed) {
  const fixedMeta = (simId) => ({
    simulationId: simId,
    generatedAt: WAVE12_DEFAULT_GENERATED_AT,
    sourceCommit: WAVE12_DEFAULT_SOURCE_COMMIT,
  });

  const underState = buildUnderWindowState(seed);
  const exactState = buildExactBoundaryState(seed);
  const overflowState = buildOverflowWindowState(seed);

  const underRes = await evaluateLedgerTrajectory(
    'traj-01-under-window',
    'under-window',
    underState,
    fixedMeta(`w12-under-window-seed-${seed}`),
  );
  const exactRes = await evaluateLedgerTrajectory(
    'traj-02-exact-boundary',
    'exact-boundary',
    exactState,
    fixedMeta(`w12-exact-boundary-seed-${seed}`),
  );
  const overflowRes = await evaluateLedgerTrajectory(
    'traj-03-overflow-window',
    'overflow-window',
    overflowState,
    fixedMeta(`w12-overflow-window-seed-${seed}`),
  );

  if (
    underRes.trajectory.totalEvents !== 15 ||
    underRes.trajectory.retainedEvents !== 15 ||
    underRes.trajectory.evictedEvents !== 0 ||
    exactRes.trajectory.totalEvents !== MAX_EVENTS ||
    exactRes.trajectory.retainedEvents !== MAX_EVENTS ||
    exactRes.trajectory.evictedEvents !== 0 ||
    overflowRes.trajectory.totalEvents !== 44 ||
    overflowRes.trajectory.retainedEvents !== MAX_EVENTS ||
    overflowRes.trajectory.evictedEvents !== 12
  ) {
    throw Error('LEDGER_INVARIANT_FAILED: Trajectory event counts diverged from deterministic replay.');
  }

  // Single-event tamper sensitivity probe + exact index-31/32 eviction boundary on overflow trajectory
  const baseProjected = overflowRes.projectedFull;
  const baselineEvidenceDigest = overflowRes.trajectory.evidenceDigest;
  const baselineFullLedgerDigest = overflowRes.trajectory.fullLedgerDigest;

  const headMutated = baseProjected.map((ev, idx) => (idx === 0 ? { ...ev, kind: 'tampered-head-event' } : ev));
  const headIndex0MutatedDigest = await sha256Hex(canonical(headMutated.slice(0, MAX_EVENTS)));

  const boundaryMutated = baseProjected.map((ev, idx) =>
    idx === MAX_EVENTS - 1 ? { ...ev, kind: 'tampered-boundary-event' } : ev,
  );
  const boundaryIndex31MutatedDigest = await sha256Hex(canonical(boundaryMutated.slice(0, MAX_EVENTS)));

  const evictedMutated = baseProjected.map((ev, idx) =>
    idx === MAX_EVENTS ? { ...ev, kind: 'tampered-evicted-event' } : ev,
  );
  const evictedIndex32SummaryDigest = await sha256Hex(canonical(evictedMutated.slice(0, MAX_EVENTS)));
  const evictedIndex32FullLedgerDigest = await sha256Hex(canonical(evictedMutated));

  const tamperPreimage = sortKeysDeep({
    baselineEvidenceDigest,
    baselineFullLedgerDigest,
    baselineTrajectoryId: 'traj-03-overflow-window',
    boundaryIndex31ChangedDigest: boundaryIndex31MutatedDigest !== baselineEvidenceDigest,
    boundaryIndex31MutatedDigest,
    evictedIndex32DetectedInFullLedger: evictedIndex32FullLedgerDigest !== baselineFullLedgerDigest,
    evictedIndex32FullLedgerDigest,
    evictedIndex32IsolatedFromSummary: evictedIndex32SummaryDigest === baselineEvidenceDigest,
    evictedIndex32SummaryDigest,
    headIndex0ChangedDigest: headIndex0MutatedDigest !== baselineEvidenceDigest,
    headIndex0MutatedDigest,
  });
  if (
    !tamperPreimage.headIndex0ChangedDigest ||
    !tamperPreimage.boundaryIndex31ChangedDigest ||
    !tamperPreimage.evictedIndex32IsolatedFromSummary ||
    !tamperPreimage.evictedIndex32DetectedInFullLedger
  ) {
    throw Error('LEDGER_INVARIANT_FAILED: Single-event tamper sensitivity or eviction boundary check failed.');
  }
  const tamperSensitivityProbe = sortKeysDeep({
    ...tamperPreimage,
    probeDigest: await sha256Hex(canonical(tamperPreimage)),
  });

  // Zero-floor reserve exclusion & alphabetical sort audit on publicSummary()
  const depState = createState(seed);
  scenario(depState, 'water');
  const firstWaterTask = depState.nodes.ARES.tasks[0];
  decide(depState, 'ARES', firstWaterTask.id, 'engineer', 'approve');
  act(depState, 'ARES', firstWaterTask.id);
  for (let i = 0; i < 19; i += 1) {
    scenario(depState, 'conflict');
    const cTask = depState.nodes.ARES.tasks[0];
    decide(depState, 'ARES', cTask.id, 'engineer', 'approve');
    act(depState, 'ARES', cTask.id);
  }
  scenario(depState, 'oxygen');
  scenario(depState, 'oxygen');
  for (let i = 0; i < 20; i += 1) {
    scenario(depState, 'robot');
    const rTask = depState.nodes.HESTIA.tasks[0];
    decide(depState, 'HESTIA', rTask.id, 'engineer', 'approve');
    act(depState, 'HESTIA', rTask.id);
  }
  scenario(depState, 'storm');

  const depSummary = await publicSummary(depState, fixedMeta(`w12-reserve-depletion-seed-${seed}`));
  const depHabitats = extractSummaryHabitats(depSummary);
  const depByName = Object.fromEntries(depHabitats.map(h => [h.name, h]));

  const liveDepletionProbe = sortKeysDeep({
    aresAtOrBelowReserve: depByName.ARES.atOrBelowReserve,
    aresHumanWorkFinal: depState.nodes.ARES.stock.human_work,
    aresWaterFinal: depState.nodes.ARES.stock.water,
    hestiaAtOrBelowReserve: depByName.HESTIA.atOrBelowReserve,
    hestiaHumanWorkFinal: depState.nodes.HESTIA.stock.human_work,
    hestiaOxygenFinal: depState.nodes.HESTIA.stock.oxygen,
    prometheusAtOrBelowReserve: depByName.PROMETHEUS.atOrBelowReserve,
    prometheusEnergyFinal: depState.nodes.PROMETHEUS.stock.energy,
    summaryEvidenceDigest: depSummary.evidenceDigest,
  });

  // Full 8-resource exact-floor probe proving alphabetical sort + exclusion of BOTH human_work & robot_work at 0
  const floorState = createState(seed);
  for (const [k, floorVal] of Object.entries(RESERVES)) {
    floorState.nodes.ARES.stock[k] = floorVal;
  }
  const floorSummary = await publicSummary(floorState, fixedMeta(`w12-exact-floor-seed-${seed}`));
  const floorAres = extractSummaryHabitats(floorSummary).find(h => h.name === 'ARES');
  const reportedAtOrBelowReserve = floorAres.atOrBelowReserve;
  const fullBoundaryFloorProbe = sortKeysDeep({
    allResourcesAtExactReserveFloor: Object.entries(RESERVES).every(([k, v]) => floorState.nodes.ARES.stock[k] === v),
    alphabeticallySorted: arraysEqualExact(
      reportedAtOrBelowReserve,
      [...reportedAtOrBelowReserve].sort(compareCodeUnits),
    ),
    humanWorkExcludedAtZero: floorState.nodes.ARES.stock.human_work === 0 && !reportedAtOrBelowReserve.includes('human_work'),
    reportedAtOrBelowReserve,
    robotWorkExcludedAtZero: floorState.nodes.ARES.stock.robot_work === 0 && !reportedAtOrBelowReserve.includes('robot_work'),
  });

  if (
    liveDepletionProbe.aresHumanWorkFinal !== 0 ||
    liveDepletionProbe.hestiaHumanWorkFinal !== 0 ||
    !arraysEqualExact(liveDepletionProbe.aresAtOrBelowReserve, ['water']) ||
    !arraysEqualExact(liveDepletionProbe.hestiaAtOrBelowReserve, ['oxygen']) ||
    !arraysEqualExact(liveDepletionProbe.prometheusAtOrBelowReserve, ['energy']) ||
    !arraysEqualExact(reportedAtOrBelowReserve, REQUIRED_POSITIVE_FLOOR_RESOURCES_SORTED) ||
    !fullBoundaryFloorProbe.humanWorkExcludedAtZero ||
    !fullBoundaryFloorProbe.robotWorkExcludedAtZero
  ) {
    throw Error('LEDGER_INVARIANT_FAILED: Reserve floor exclusion or alphabetical sort check failed.');
  }

  const reserveAuditPreimage = sortKeysDeep({
    excludedZeroFloorResources: [...REQUIRED_EXCLUDED_ZERO_FLOOR_RESOURCES],
    fullBoundaryFloorProbe,
    includedPositiveFloorResourcesSorted: [...REQUIRED_POSITIVE_FLOOR_RESOURCES_SORTED],
    liveDepletionProbe,
  });
  const reserveFloorSummaryAudit = sortKeysDeep({
    ...reserveAuditPreimage,
    auditDigest: await sha256Hex(canonical(reserveAuditPreimage)),
  });

  const windowTrajectories = [underRes.trajectory, exactRes.trajectory, overflowRes.trajectory];
  const summary = sortKeysDeep({
    allIdFamiliesCovered: windowTrajectories.every(t =>
      REQUIRED_ID_FAMILIES.every(f => t.idFamilyCounts[f] > 0),
    ),
    allPartitionsMatchLedger: windowTrajectories.every(t => t.habitatPartitionSumMatchesLedger === true),
    allReverseChronological: windowTrajectories.every(t => t.reverseChronologicalOrdered === true),
    exactBoundaryEvents: exactRes.trajectory.totalEvents,
    idFamilyCount: REQUIRED_ID_FAMILIES.length,
    maxEventsWindow: MAX_EVENTS,
    overflowEvictedEvents: overflowRes.trajectory.evictedEvents,
    overflowRetainedEvents: overflowRes.trajectory.retainedEvents,
    overflowTotalEvents: overflowRes.trajectory.totalEvents,
    singleEventTamperDetected:
      tamperSensitivityProbe.headIndex0ChangedDigest &&
      tamperSensitivityProbe.boundaryIndex31ChangedDigest &&
      tamperSensitivityProbe.evictedIndex32IsolatedFromSummary &&
      tamperSensitivityProbe.evictedIndex32DetectedInFullLedger,
    trajectoryCount: windowTrajectories.length,
    underWindowEvents: underRes.trajectory.totalEvents,
    zeroFloorResourcesExcluded:
      fullBoundaryFloorProbe.humanWorkExcludedAtZero &&
      fullBoundaryFloorProbe.robotWorkExcludedAtZero &&
      !liveDepletionProbe.aresAtOrBelowReserve.includes('human_work') &&
      !liveDepletionProbe.hestiaAtOrBelowReserve.includes('human_work'),
    zeroIdCollisions: windowTrajectories.every(t => t.zeroIdCollisions === true),
  });

  return {
    windowTrajectories,
    tamperSensitivityProbe,
    reserveFloorSummaryAudit,
    summary,
  };
}

/**
 * W12-01: Build a deterministic, read-only Event Ledger Window & Sequence Integrity contract
 * (`mars.event-ledger-window-and-sequence-packet.v1`) proving under-window (<32), exact-boundary
 * (===32), and overflow (>32) MAX_EVENTS retention/eviction, 6-family nextId bijection with zero
 * collisions, per-habitat partition equivalence, reverse-chronological ordering, single-event
 * evidenceDigest tamper sensitivity, and zero-floor reserve exclusion in publicSummary().
 */
export async function buildMarsEventLedgerWindowAndSequencePacket(options = {}) {
  assertWave12ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt, seed } = parseCommonWave12Options(options);
  const computedSourceDigest = await computeSeedSourceDigest(seed, opts);
  const suite = await runEventLedgerWindowSuite(seed);

  const body = sortKeysDeep({
    consentGranted: true,
    controlsHabitat: false,
    dataClass: 'public-synthetic',
    defaultOff: true,
    generatedAt,
    grantsAuthority: false,
    habitatNodesCovered: [...HABITAT_NODE_ORDER],
    humanOverrideRequired: true,
    humanStopActive: false,
    idFamiliesCovered: [...REQUIRED_ID_FAMILIES],
    liveExecution: false,
    liveTelemetry: false,
    localOnly: true,
    maxEventsWindow: MAX_EVENTS,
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
    reserveFloorSummaryAudit: suite.reserveFloorSummaryAudit,
    schemaVersion: MARS_EVENT_LEDGER_WINDOW_SCHEMA,
    seed,
    simulated: true,
    stopRequired: true,
    summary: suite.summary,
    syntheticOnly: true,
    tamperSensitivityProbe: suite.tamperSensitivityProbe,
    targetSystem: 'meku-mars-event-ledger-window',
    windowTrajectories: suite.windowTrajectories,
    zeroIdCollisions: suite.summary.zeroIdCollisions,
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Event ledger window packet exceeds 16 KiB cap.');
  }
  return packet;
}

/**
 * Verify a mars.event-ledger-window-and-sequence-packet.v1 contract fail-closed across strict
 * zero-exemption hygiene, boundary flags, provenance digest, trajectory invariants + trajectoryDigest,
 * tamperSensitivityProbe + probeDigest, reserveFloorSummaryAudit + auditDigest, summary consistency,
 * live engine.mjs/summary.mjs replay cross-check, < 16 KiB cap, and contractDigest.
 */
export async function verifyMarsEventLedgerWindowAndSequencePacket(packet, options = {}) {
  if (!isPlainObject(packet)) return { ok: false, reason: 'INVALID_PACKET' };
  if (options !== undefined && !isPlainObject(options)) return { ok: false, reason: 'INVALID_OPTIONS' };

  try {
    assertStrictWave8Hygiene(packet);
    if (options !== undefined) assertStrictWave8Hygiene(options);
  } catch (err) {
    const code = String(err?.message || '').split(':', 1)[0];
    return { ok: false, reason: code || 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  if (packet.schemaVersion !== MARS_EVENT_LEDGER_WINDOW_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, LEDGER_PACKET_KEYS)) {
    return { ok: false, reason: 'LEDGER_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-event-ledger-window' ||
    packet.modelVersion !== MODEL_VERSION ||
    packet.dataClass !== 'public-synthetic' ||
    !isValidIsoUtcMs(packet.generatedAt) ||
    !Number.isInteger(packet.seed) ||
    packet.seed < 1 ||
    packet.seed > 1000000 ||
    packet.maxEventsWindow !== MAX_EVENTS ||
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
    packet.humanStopActive !== false ||
    packet.zeroIdCollisions !== true
  ) {
    return { ok: false, reason: 'BOUNDARY_VIOLATION' };
  }

  const prov = packet.provenance;
  if (
    !keysEqual(prov, LEDGER_PROVENANCE_KEYS) ||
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
    !arraysEqualExact(packet.idFamiliesCovered, REQUIRED_ID_FAMILIES) ||
    !arraysEqualExact(packet.habitatNodesCovered, HABITAT_NODE_ORDER)
  ) {
    return { ok: false, reason: 'COVERAGE_VIOLATION' };
  }

  if (!Array.isArray(packet.windowTrajectories) || packet.windowTrajectories.length !== 3) {
    return { ok: false, reason: 'TRAJECTORY_VIOLATION' };
  }

  const seenTrajIds = new Set();
  for (let i = 0; i < packet.windowTrajectories.length; i += 1) {
    const t = packet.windowTrajectories[i];
    if (!keysEqual(t, LEDGER_TRAJECTORY_KEYS)) {
      return { ok: false, reason: 'TRAJECTORY_VIOLATION' };
    }
    if (
      typeof t.trajectoryId !== 'string' ||
      !RE_TRAJ_ID.test(t.trajectoryId) ||
      seenTrajIds.has(t.trajectoryId) ||
      (i > 0 && compareCodeUnits(packet.windowTrajectories[i - 1].trajectoryId, t.trajectoryId) >= 0) ||
      !WINDOW_REGIME_SET.has(t.regime) ||
      t.regime !== REQUIRED_WINDOW_REGIMES[i] ||
      !nonNegSafeInt(t.finalStep) ||
      !nonNegSafeInt(t.finalSequence) ||
      !nonNegSafeInt(t.totalEvents) ||
      !nonNegSafeInt(t.retainedEvents) ||
      !nonNegSafeInt(t.evictedEvents) ||
      !nonNegSafeInt(t.distinctAllocatedIdCount) ||
      t.totalEvents < 1 ||
      t.retainedEvents > MAX_EVENTS ||
      t.retainedEvents !== Math.min(t.totalEvents, MAX_EVENTS) ||
      t.evictedEvents !== t.totalEvents - t.retainedEvents ||
      t.windowTruncated !== (t.totalEvents > MAX_EVENTS) ||
      t.exactBoundaryReached !== (t.totalEvents === MAX_EVENTS) ||
      t.reverseChronologicalOrdered !== true ||
      t.habitatPartitionSumMatchesLedger !== true ||
      t.zeroIdCollisions !== true ||
      t.distinctAllocatedIdCount !== t.finalSequence ||
      typeof t.headEventId !== 'string' ||
      !RE_EVT_ID.test(t.headEventId) ||
      typeof t.lastRetainedEventId !== 'string' ||
      !RE_EVT_ID.test(t.lastRetainedEventId) ||
      typeof t.oldestEventId !== 'string' ||
      !RE_EVT_ID.test(t.oldestEventId) ||
      typeof t.evidenceDigest !== 'string' ||
      !RE_HEX64.test(t.evidenceDigest) ||
      typeof t.fullLedgerDigest !== 'string' ||
      !RE_HEX64.test(t.fullLedgerDigest) ||
      t.retainedMatchesFullLedger !== (t.evidenceDigest === t.fullLedgerDigest) ||
      t.retainedMatchesFullLedger !== !t.windowTruncated
    ) {
      return { ok: false, reason: 'TRAJECTORY_VIOLATION' };
    }

    if (t.windowTruncated) {
      if (typeof t.firstEvictedEventId !== 'string' || !RE_EVT_ID.test(t.firstEvictedEventId)) {
        return { ok: false, reason: 'TRAJECTORY_VIOLATION' };
      }
    } else if (t.firstEvictedEventId !== null) {
      return { ok: false, reason: 'TRAJECTORY_VIOLATION' };
    }

    const headSeq = parsePrefixedSequence(t.headEventId, 'evt');
    const lastRetainedSeq = parsePrefixedSequence(t.lastRetainedEventId, 'evt');
    const oldestSeq = parsePrefixedSequence(t.oldestEventId, 'evt');
    if (
      headSeq === null ||
      lastRetainedSeq === null ||
      oldestSeq === null ||
      headSeq < lastRetainedSeq ||
      lastRetainedSeq < oldestSeq
    ) {
      return { ok: false, reason: 'TRAJECTORY_VIOLATION' };
    }
    if (t.windowTruncated) {
      const firstEvictedSeq = parsePrefixedSequence(t.firstEvictedEventId, 'evt');
      if (firstEvictedSeq === null || lastRetainedSeq <= firstEvictedSeq || firstEvictedSeq < oldestSeq) {
        return { ok: false, reason: 'TRAJECTORY_VIOLATION' };
      }
    } else if (t.lastRetainedEventId !== t.oldestEventId) {
      return { ok: false, reason: 'TRAJECTORY_VIOLATION' };
    }

    if (
      (t.regime === 'under-window' && !(t.totalEvents < MAX_EVENTS)) ||
      (t.regime === 'exact-boundary' && t.totalEvents !== MAX_EVENTS) ||
      (t.regime === 'overflow-window' && !(t.totalEvents > MAX_EVENTS))
    ) {
      return { ok: false, reason: 'TRAJECTORY_VIOLATION' };
    }

    if (!keysEqual(t.perHabitatEventCounts, HABITAT_NODE_ORDER)) {
      return { ok: false, reason: 'PARTITION_VIOLATION' };
    }
    let partSum = 0;
    for (const h of HABITAT_NODE_ORDER) {
      if (!nonNegSafeInt(t.perHabitatEventCounts[h])) return { ok: false, reason: 'PARTITION_VIOLATION' };
      partSum += t.perHabitatEventCounts[h];
    }
    if (partSum !== t.totalEvents) {
      return { ok: false, reason: 'PARTITION_VIOLATION' };
    }

    if (!keysEqual(t.idFamilyCounts, REQUIRED_ID_FAMILIES)) {
      return { ok: false, reason: 'ID_FAMILY_VIOLATION' };
    }
    let idSum = 0;
    for (const f of REQUIRED_ID_FAMILIES) {
      if (!nonNegSafeInt(t.idFamilyCounts[f]) || t.idFamilyCounts[f] < 1) {
        return { ok: false, reason: 'ID_FAMILY_VIOLATION' };
      }
      idSum += t.idFamilyCounts[f];
    }
    if (idSum !== t.distinctAllocatedIdCount || t.idFamilyCounts.evt !== t.totalEvents) {
      return { ok: false, reason: 'ID_FAMILY_VIOLATION' };
    }

    if (typeof t.trajectoryDigest !== 'string' || !RE_HEX64.test(t.trajectoryDigest)) {
      return { ok: false, reason: 'TRAJECTORY_DIGEST_MISMATCH' };
    }
    const { trajectoryDigest, ...preimage } = t;
    if (trajectoryDigest !== (await sha256Hex(canonical(preimage)))) {
      return { ok: false, reason: 'TRAJECTORY_DIGEST_MISMATCH' };
    }
    seenTrajIds.add(t.trajectoryId);
  }

  // Validate tamperSensitivityProbe
  const tp = packet.tamperSensitivityProbe;
  const overflowTraj = packet.windowTrajectories[2];
  if (
    !keysEqual(tp, TAMPER_PROBE_KEYS) ||
    tp.baselineTrajectoryId !== overflowTraj.trajectoryId ||
    tp.baselineEvidenceDigest !== overflowTraj.evidenceDigest ||
    tp.baselineFullLedgerDigest !== overflowTraj.fullLedgerDigest ||
    typeof tp.headIndex0MutatedDigest !== 'string' ||
    !RE_HEX64.test(tp.headIndex0MutatedDigest) ||
    typeof tp.boundaryIndex31MutatedDigest !== 'string' ||
    !RE_HEX64.test(tp.boundaryIndex31MutatedDigest) ||
    typeof tp.evictedIndex32SummaryDigest !== 'string' ||
    !RE_HEX64.test(tp.evictedIndex32SummaryDigest) ||
    typeof tp.evictedIndex32FullLedgerDigest !== 'string' ||
    !RE_HEX64.test(tp.evictedIndex32FullLedgerDigest) ||
    tp.headIndex0ChangedDigest !== true ||
    tp.headIndex0MutatedDigest === tp.baselineEvidenceDigest ||
    tp.boundaryIndex31ChangedDigest !== true ||
    tp.boundaryIndex31MutatedDigest === tp.baselineEvidenceDigest ||
    tp.evictedIndex32IsolatedFromSummary !== true ||
    tp.evictedIndex32SummaryDigest !== tp.baselineEvidenceDigest ||
    tp.evictedIndex32DetectedInFullLedger !== true ||
    tp.evictedIndex32FullLedgerDigest === tp.baselineFullLedgerDigest
  ) {
    return { ok: false, reason: 'TAMPER_PROBE_VIOLATION' };
  }
  if (typeof tp.probeDigest !== 'string' || !RE_HEX64.test(tp.probeDigest)) {
    return { ok: false, reason: 'PROBE_DIGEST_MISMATCH' };
  }
  const { probeDigest, ...tpPreimage } = tp;
  if (probeDigest !== (await sha256Hex(canonical(tpPreimage)))) {
    return { ok: false, reason: 'PROBE_DIGEST_MISMATCH' };
  }

  // Validate reserveFloorSummaryAudit
  const ra = packet.reserveFloorSummaryAudit;
  if (
    !keysEqual(ra, RESERVE_AUDIT_KEYS) ||
    !arraysEqualExact(ra.excludedZeroFloorResources, REQUIRED_EXCLUDED_ZERO_FLOOR_RESOURCES) ||
    !arraysEqualExact(ra.includedPositiveFloorResourcesSorted, REQUIRED_POSITIVE_FLOOR_RESOURCES_SORTED) ||
    !keysEqual(ra.liveDepletionProbe, RESERVE_LIVE_PROBE_KEYS) ||
    !keysEqual(ra.fullBoundaryFloorProbe, RESERVE_FLOOR_PROBE_KEYS) ||
    ra.liveDepletionProbe.aresHumanWorkFinal !== 0 ||
    ra.liveDepletionProbe.aresWaterFinal !== 20 ||
    !arraysEqualExact(ra.liveDepletionProbe.aresAtOrBelowReserve, ['water']) ||
    ra.liveDepletionProbe.hestiaHumanWorkFinal !== 0 ||
    ra.liveDepletionProbe.hestiaOxygenFinal !== 0 ||
    !arraysEqualExact(ra.liveDepletionProbe.hestiaAtOrBelowReserve, ['oxygen']) ||
    ra.liveDepletionProbe.prometheusEnergyFinal !== 7 ||
    !arraysEqualExact(ra.liveDepletionProbe.prometheusAtOrBelowReserve, ['energy']) ||
    typeof ra.liveDepletionProbe.summaryEvidenceDigest !== 'string' ||
    !RE_HEX64.test(ra.liveDepletionProbe.summaryEvidenceDigest) ||
    ra.fullBoundaryFloorProbe.allResourcesAtExactReserveFloor !== true ||
    ra.fullBoundaryFloorProbe.alphabeticallySorted !== true ||
    ra.fullBoundaryFloorProbe.humanWorkExcludedAtZero !== true ||
    ra.fullBoundaryFloorProbe.robotWorkExcludedAtZero !== true ||
    !arraysEqualExact(ra.fullBoundaryFloorProbe.reportedAtOrBelowReserve, REQUIRED_POSITIVE_FLOOR_RESOURCES_SORTED)
  ) {
    return { ok: false, reason: 'RESERVE_AUDIT_VIOLATION' };
  }
  if (typeof ra.auditDigest !== 'string' || !RE_HEX64.test(ra.auditDigest)) {
    return { ok: false, reason: 'AUDIT_DIGEST_MISMATCH' };
  }
  const { auditDigest, ...raPreimage } = ra;
  if (auditDigest !== (await sha256Hex(canonical(raPreimage)))) {
    return { ok: false, reason: 'AUDIT_DIGEST_MISMATCH' };
  }

  // Validate summary
  const s = packet.summary;
  if (
    !keysEqual(s, LEDGER_SUMMARY_KEYS) ||
    s.allIdFamiliesCovered !== true ||
    s.allPartitionsMatchLedger !== true ||
    s.allReverseChronological !== true ||
    s.idFamilyCount !== REQUIRED_ID_FAMILIES.length ||
    s.maxEventsWindow !== MAX_EVENTS ||
    s.trajectoryCount !== packet.windowTrajectories.length ||
    s.underWindowEvents !== packet.windowTrajectories[0].totalEvents ||
    s.exactBoundaryEvents !== packet.windowTrajectories[1].totalEvents ||
    s.overflowTotalEvents !== packet.windowTrajectories[2].totalEvents ||
    s.overflowRetainedEvents !== packet.windowTrajectories[2].retainedEvents ||
    s.overflowEvictedEvents !== packet.windowTrajectories[2].evictedEvents ||
    s.singleEventTamperDetected !== true ||
    s.zeroFloorResourcesExcluded !== true ||
    s.zeroIdCollisions !== true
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

  // Live provenance & replay cross-check against engine.mjs & summary.mjs for packet.seed
  const liveSourceDigest = await computeSeedSourceDigest(packet.seed, {});
  if (prov.sourceDigest !== liveSourceDigest) {
    return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
  }
  const liveSuite = await runEventLedgerWindowSuite(packet.seed);
  if (
    canonical(packet.windowTrajectories) !== canonical(liveSuite.windowTrajectories) ||
    canonical(packet.tamperSensitivityProbe) !== canonical(liveSuite.tamperSensitivityProbe) ||
    canonical(packet.reserveFloorSummaryAudit) !== canonical(liveSuite.reserveFloorSummaryAudit)
  ) {
    return { ok: false, reason: 'LIVE_LEDGER_REPLAY_MISMATCH' };
  }

  return { ok: true, schemaVersion: packet.schemaVersion };
}

function extractCanonicalConflictPairs(evidenceItems) {
  const seen = new Set();
  const pairs = [];
  for (const e of evidenceItems) {
    if (!Array.isArray(e.conflicts)) continue;
    for (const peerId of e.conflicts) {
      const pair = [e.id, peerId].sort(compareCodeUnits);
      const key = `${pair[0]}::${pair[1]}`;
      if (!seen.has(key)) {
        seen.add(key);
        pairs.push(pair);
      }
    }
  }
  return pairs.sort((a, b) => compareCodeUnits(a[0], b[0]) || compareCodeUnits(a[1], b[1]));
}

function checkSymmetricConflictLinks(evidenceItems) {
  const byId = new Map(evidenceItems.map(e => [e.id, e]));
  for (const e of evidenceItems) {
    if (e.status === 'disputed') {
      if (!Array.isArray(e.conflicts) || e.conflicts.length === 0) return false;
      for (const peerId of e.conflicts) {
        if (peerId === e.id) return false;
        const peer = byId.get(peerId);
        if (!peer || peer.status !== 'disputed' || !peer.conflicts.includes(e.id)) return false;
      }
    } else if (Array.isArray(e.conflicts) && e.conflicts.length > 0) {
      return false;
    }
  }
  return true;
}

async function finalizeEvidenceProof(preimage) {
  const sorted = sortKeysDeep(preimage);
  const proofDigest = await sha256Hex(canonical(sorted));
  return sortKeysDeep({ ...sorted, proofDigest });
}

async function finalizeKnowledgeTrace(preimage) {
  const sorted = sortKeysDeep(preimage);
  const traceDigest = await sha256Hex(canonical(sorted));
  return sortKeysDeep({ ...sorted, traceDigest });
}

async function finalizeBenchmarkCell(preimage) {
  const sorted = sortKeysDeep(preimage);
  const cellDigest = await sha256Hex(canonical(sorted));
  return sortKeysDeep({ ...sorted, cellDigest });
}

async function runEvidenceConflictAndKnowledgeSuite(seed) {
  const evidenceConflictProofs = [];

  // Proof 01: Single conflict -> symmetric bidirectional adjacency (e1.conflicts=[e2.id], e2.conflicts=[e1.id])
  {
    const st = createState(seed);
    scenario(st, 'conflict');
    const ares = st.nodes.ARES;
    const [e2, e1] = ares.evidence;
    const task = ares.tasks[0];
    const rec = recommend(ares);
    const symmetric =
      e1.status === 'disputed' &&
      e2.status === 'disputed' &&
      e1.value === 8 &&
      e2.value === 5 &&
      arraysEqualExact(e1.conflicts, [e2.id]) &&
      arraysEqualExact(e2.conflicts, [e1.id]) &&
      checkSymmetricConflictLinks(ares.evidence);
    if (!symmetric || ares.alerts.filter(a => a.kind === 'conflict').length !== 1) {
      throw Error('CONFLICT_INVARIANT_FAILED: Single conflict bidirectional adjacency check failed.');
    }
    evidenceConflictProofs.push(
      await finalizeEvidenceProof({
        allConflictsSymmetric: symmetric,
        conflictAlertCount: ares.alerts.filter(a => a.kind === 'conflict').length,
        conflictLinkPairs: extractCanonicalConflictPairs(ares.evidence),
        disputedCount: ares.evidence.filter(e => e.status === 'disputed').length,
        equalValueNonDisputeHeld: true,
        evidenceCount: ares.evidence.length,
        habitatNodeIds: ['ARES'],
        proofId: 'ev-01-conflict-bidirectional-dispute',
        recommendationAction: rec.action,
        scenariosRun: ['conflict'],
        stateDigest: await sha256Hex(canonical(st)),
        statusesObserved: uniqueSortedCodeUnits(ares.evidence.map(e => e.status)),
        taskEvidenceLinkCount: task.evidenceIds.length,
      }),
    );
  }

  // Proof 02: Repeated conflict -> two disjoint symmetric pairs with zero cross-pair contamination
  {
    const st = createState(seed);
    scenario(st, 'conflict');
    scenario(st, 'conflict');
    const ares = st.nodes.ARES;
    const [e4, e3, e2, e1] = ares.evidence;
    const disjointSymmetric =
      ares.evidence.length === 4 &&
      arraysEqualExact(e1.conflicts, [e2.id]) &&
      arraysEqualExact(e2.conflicts, [e1.id]) &&
      arraysEqualExact(e3.conflicts, [e4.id]) &&
      arraysEqualExact(e4.conflicts, [e3.id]) &&
      !e1.conflicts.includes(e3.id) &&
      !e1.conflicts.includes(e4.id) &&
      checkSymmetricConflictLinks(ares.evidence);
    if (!disjointSymmetric || ares.alerts.filter(a => a.kind === 'conflict').length !== 2) {
      throw Error('CONFLICT_INVARIANT_FAILED: Repeated conflict disjoint-pair isolation check failed.');
    }
    evidenceConflictProofs.push(
      await finalizeEvidenceProof({
        allConflictsSymmetric: disjointSymmetric,
        conflictAlertCount: ares.alerts.filter(a => a.kind === 'conflict').length,
        conflictLinkPairs: extractCanonicalConflictPairs(ares.evidence),
        disputedCount: ares.evidence.filter(e => e.status === 'disputed').length,
        equalValueNonDisputeHeld: true,
        evidenceCount: ares.evidence.length,
        habitatNodeIds: ['ARES'],
        proofId: 'ev-02-repeated-conflict-disjoint-pairs',
        recommendationAction: recommend(ares).action,
        scenariosRun: ['conflict'],
        stateDigest: await sha256Hex(canonical(st)),
        statusesObserved: uniqueSortedCodeUnits(ares.evidence.map(e => e.status)),
        taskEvidenceLinkCount: ares.tasks.reduce((sum, t) => sum + t.evidenceIds.length, 0),
      }),
    );
  }

  // Proof 03: Equal-value observed readings stay non-disputed (storm 9===9 kWh on PROMETHEUS + oxygen 0===0 kg on HESTIA)
  {
    const st = createState(seed);
    scenario(st, 'storm');
    scenario(st, 'storm');
    scenario(st, 'oxygen');
    scenario(st, 'oxygen');
    scenario(st, 'oxygen');
    const promEv = st.nodes.PROMETHEUS.evidence;
    const hestEv = st.nodes.HESTIA.evidence;
    const allEv = [...promEv, ...hestEv];
    const stormEqual = promEv.length === 2 && promEv[0].value === 9 && promEv[1].value === 9;
    const oxygenEqual = hestEv.length === 3 && hestEv[0].value === 0 && hestEv[1].value === 0;
    const conflictAlerts = HABITAT_NODE_ORDER.reduce(
      (sum, h) => sum + st.nodes[h].alerts.filter(a => a.kind === 'conflict').length,
      0,
    );
    const nonDisputeHeld =
      stormEqual &&
      oxygenEqual &&
      conflictAlerts === 0 &&
      allEv.every(e => e.status === 'observed' && e.conflicts.length === 0) &&
      checkSymmetricConflictLinks(allEv);
    if (!nonDisputeHeld) {
      throw Error('CONFLICT_INVARIANT_FAILED: Equal-value observed readings must remain non-disputed.');
    }
    evidenceConflictProofs.push(
      await finalizeEvidenceProof({
        allConflictsSymmetric: true,
        conflictAlertCount: conflictAlerts,
        conflictLinkPairs: extractCanonicalConflictPairs(allEv),
        disputedCount: 0,
        equalValueNonDisputeHeld: nonDisputeHeld,
        evidenceCount: allEv.length,
        habitatNodeIds: ['HESTIA', 'PROMETHEUS'],
        proofId: 'ev-03-equal-value-non-dispute',
        recommendationAction: recommend(st.nodes.PROMETHEUS).action,
        scenariosRun: ['oxygen', 'storm'],
        stateDigest: await sha256Hex(canonical(st)),
        statusesObserved: uniqueSortedCodeUnits(allEv.map(e => e.status)),
        taskEvidenceLinkCount:
          st.nodes.PROMETHEUS.tasks.reduce((sum, t) => sum + t.evidenceIds.length, 0) +
          st.nodes.HESTIA.tasks.reduce((sum, t) => sum + t.evidenceIds.length, 0),
      }),
    );
  }

  // Proof 04: Full 8-scenario evidence catalog across all 3 habitats & all 4 live statuses
  {
    const st = createState(seed);
    for (const sc of ['water', 'conflict', 'storm', 'robot', 'share', 'false-knowledge', 'allocation', 'oxygen']) {
      scenario(st, sc);
    }
    const allEv = HABITAT_NODE_ORDER.flatMap(h => st.nodes[h].evidence);
    const allTasks = HABITAT_NODE_ORDER.flatMap(h => st.nodes[h].tasks);
    const conflictAlerts = HABITAT_NODE_ORDER.reduce(
      (sum, h) => sum + st.nodes[h].alerts.filter(a => a.kind === 'conflict').length,
      0,
    );
    const statuses = uniqueSortedCodeUnits(allEv.map(e => e.status));
    const symmetric = HABITAT_NODE_ORDER.every(h => checkSymmetricConflictLinks(st.nodes[h].evidence));
    if (
      !symmetric ||
      allEv.length !== 8 ||
      !arraysEqualExact(statuses, REQUIRED_EVIDENCE_STATUSES) ||
      conflictAlerts !== 1
    ) {
      throw Error('CONFLICT_INVARIANT_FAILED: 8-scenario evidence catalog diverged from engine replay.');
    }
    evidenceConflictProofs.push(
      await finalizeEvidenceProof({
        allConflictsSymmetric: symmetric,
        conflictAlertCount: conflictAlerts,
        conflictLinkPairs: extractCanonicalConflictPairs(allEv),
        disputedCount: allEv.filter(e => e.status === 'disputed').length,
        equalValueNonDisputeHeld: true,
        evidenceCount: allEv.length,
        habitatNodeIds: [...HABITAT_NODE_ORDER],
        proofId: 'ev-04-multi-scenario-evidence-catalog',
        recommendationAction: recommend(st.nodes.ARES).action,
        scenariosRun: [...REQUIRED_CONFLICT_SCENARIOS],
        stateDigest: await sha256Hex(canonical(st)),
        statusesObserved: statuses,
        taskEvidenceLinkCount: allTasks.reduce((sum, t) => sum + t.evidenceIds.length, 0),
      }),
    );
  }

  const knowledgeLifecycleTraces = [];

  // Trace 01: share -> HESTIA local-verified -> advance(3) -> ARES quarantined
  {
    const st = createState(seed);
    scenario(st, 'share');
    const localPkg = st.nodes.HESTIA.memory[0];
    if (!localPkg || localPkg.status !== 'local-verified') {
      throw Error('KNOWLEDGE_INVARIANT_FAILED: Share must create local-verified package on HESTIA.');
    }
    advance(st, 3);
    const recvPkg = st.nodes.ARES.memory[0];
    const msg = st.messages[0];
    if (!recvPkg || recvPkg.status !== 'quarantined' || msg.status !== 'delivered') {
      throw Error('KNOWLEDGE_INVARIANT_FAILED: Delivered share package must enter quarantined status.');
    }
    knowledgeLifecycleTraces.push(
      await finalizeKnowledgeTrace({
        conflictReviewTriggered: false,
        deliveryStep: st.step,
        evidenceIdsCount: recvPkg.evidenceIds.length,
        finalStatus: recvPkg.status,
        initialStatus: localPkg.status,
        memoryCountAfter: st.nodes.ARES.memory.length,
        messageStatus: msg.status,
        originHabitat: 'HESTIA',
        packageId: recvPkg.id,
        receiverHabitat: 'ARES',
        reviewDecision: 'none',
        reviewRefusedOnConflictReview: false,
        stateDigest: await sha256Hex(canonical(st)),
        statusTransition: 'local-verified->quarantined',
        topic: recvPkg.topic,
        traceId: 'kn-01-local-verified-and-quarantined',
      }),
    );
  }

  // Trace 02: share -> advance(3) -> review('accept') -> accepted
  {
    const st = createState(seed);
    scenario(st, 'share');
    advance(st, 3);
    const pkg = st.nodes.ARES.memory[0];
    const before = pkg.status;
    review(st, 'ARES', pkg.id, 'accept');
    if (before !== 'quarantined' || pkg.status !== 'accepted') {
      throw Error('KNOWLEDGE_INVARIANT_FAILED: review(accept) must transition quarantined -> accepted.');
    }
    knowledgeLifecycleTraces.push(
      await finalizeKnowledgeTrace({
        conflictReviewTriggered: false,
        deliveryStep: st.step,
        evidenceIdsCount: pkg.evidenceIds.length,
        finalStatus: pkg.status,
        initialStatus: before,
        memoryCountAfter: st.nodes.ARES.memory.length,
        messageStatus: st.messages[0].status,
        originHabitat: 'HESTIA',
        packageId: pkg.id,
        receiverHabitat: 'ARES',
        reviewDecision: 'accept',
        reviewRefusedOnConflictReview: false,
        stateDigest: await sha256Hex(canonical(st)),
        statusTransition: 'quarantined->accepted',
        topic: pkg.topic,
        traceId: 'kn-02-review-accept',
      }),
    );
  }

  // Trace 03: share -> advance(3) -> review('reject') -> rejected
  {
    const st = createState(seed);
    scenario(st, 'share');
    advance(st, 3);
    const pkg = st.nodes.ARES.memory[0];
    const before = pkg.status;
    review(st, 'ARES', pkg.id, 'reject');
    if (before !== 'quarantined' || pkg.status !== 'rejected') {
      throw Error('KNOWLEDGE_INVARIANT_FAILED: review(reject) must transition quarantined -> rejected.');
    }
    knowledgeLifecycleTraces.push(
      await finalizeKnowledgeTrace({
        conflictReviewTriggered: false,
        deliveryStep: st.step,
        evidenceIdsCount: pkg.evidenceIds.length,
        finalStatus: pkg.status,
        initialStatus: before,
        memoryCountAfter: st.nodes.ARES.memory.length,
        messageStatus: st.messages[0].status,
        originHabitat: 'HESTIA',
        packageId: pkg.id,
        receiverHabitat: 'ARES',
        reviewDecision: 'reject',
        reviewRefusedOnConflictReview: false,
        stateDigest: await sha256Hex(canonical(st)),
        statusTransition: 'quarantined->rejected',
        topic: pkg.topic,
        traceId: 'kn-03-review-reject',
      }),
    );
  }

  // Trace 04: false-knowledge -> advance(2) -> auto-rejected on deliver (prediction only, zero evidence)
  {
    const st = createState(seed);
    scenario(st, 'false-knowledge');
    advance(st, 2);
    const pkg = st.nodes.ARES.memory[0];
    const msg = st.messages[0];
    if (!pkg || pkg.status !== 'rejected' || msg.status !== 'rejected' || pkg.evidenceIds.length !== 0) {
      throw Error('KNOWLEDGE_INVARIANT_FAILED: false-knowledge must auto-reject on deliver.');
    }
    knowledgeLifecycleTraces.push(
      await finalizeKnowledgeTrace({
        conflictReviewTriggered: false,
        deliveryStep: st.step,
        evidenceIdsCount: pkg.evidenceIds.length,
        finalStatus: pkg.status,
        initialStatus: 'queued',
        memoryCountAfter: st.nodes.ARES.memory.length,
        messageStatus: msg.status,
        originHabitat: 'HESTIA',
        packageId: pkg.id,
        receiverHabitat: 'ARES',
        reviewDecision: 'auto-reject',
        reviewRefusedOnConflictReview: false,
        stateDigest: await sha256Hex(canonical(st)),
        statusTransition: 'queued->rejected',
        topic: pkg.topic,
        traceId: 'kn-04-false-knowledge-auto-reject',
      }),
    );
  }

  // Trace 05: Same-method re-delivery after prior accept stays 'quarantined' (NOT conflict-review)
  {
    const st = createState(seed);
    scenario(st, 'share');
    advance(st, 3);
    review(st, 'ARES', st.nodes.ARES.memory[0].id, 'accept');
    scenario(st, 'share');
    advance(st, 3);
    const secondPkg = st.nodes.ARES.memory[0];
    const msg = st.messages[0];
    if (!secondPkg || secondPkg.status !== 'quarantined' || msg.status !== 'delivered' || st.nodes.ARES.memory.length !== 2) {
      throw Error('KNOWLEDGE_INVARIANT_FAILED: Same-method re-delivery must stay quarantined.');
    }
    knowledgeLifecycleTraces.push(
      await finalizeKnowledgeTrace({
        conflictReviewTriggered: false,
        deliveryStep: st.step,
        evidenceIdsCount: secondPkg.evidenceIds.length,
        finalStatus: secondPkg.status,
        initialStatus: 'local-verified',
        memoryCountAfter: st.nodes.ARES.memory.length,
        messageStatus: msg.status,
        originHabitat: 'HESTIA',
        packageId: secondPkg.id,
        receiverHabitat: 'ARES',
        reviewDecision: 'none',
        reviewRefusedOnConflictReview: false,
        stateDigest: await sha256Hex(canonical(st)),
        statusTransition: 'same-method->quarantined',
        topic: secondPkg.topic,
        traceId: 'kn-05-same-method-stays-quarantined',
      }),
    );
  }

  // Trace 06: Competing-method verified delivery after prior accept triggers 'conflict-review' and refuses review()
  {
    const st = createState(seed);
    scenario(st, 'share');
    advance(st, 3);
    review(st, 'ARES', st.nodes.ARES.memory[0].id, 'accept');
    const competingMsg = {
      id: 'msg-w12-competing-method',
      from: 'PROMETHEUS',
      to: 'ARES',
      kind: 'knowledge',
      payload: {
        id: 'pkg-w12-competing-method',
        origin: 'PROMETHEUS',
        topic: 'filter-repair',
        method: 'Replace cartridge before seal inspection',
        verification: 'verified simulated outcome',
        evidenceIds: [],
        compatibility: 'genesis-browser-v1',
        version: 2,
      },
      created: st.step,
      due: st.step + 1,
      status: 'queued',
      senderLabel: 'browser simulation only',
      reason: null,
    };
    st.queue.push(competingMsg);
    st.messages.unshift(competingMsg);
    advance(st, 1);
    const conflictPkg = st.nodes.ARES.memory[0];
    let reviewRefused = false;
    const beforeThrow = canonical(st);
    try {
      review(st, 'ARES', conflictPkg.id, 'accept');
    } catch (err) {
      reviewRefused = err instanceof Error && err.message === 'Package is not open for review.';
    }
    if (
      !conflictPkg ||
      conflictPkg.status !== 'conflict-review' ||
      competingMsg.status !== 'delivered' ||
      !reviewRefused ||
      canonical(st) !== beforeThrow
    ) {
      throw Error('KNOWLEDGE_INVARIANT_FAILED: Competing method must enter conflict-review and refuse review().');
    }
    knowledgeLifecycleTraces.push(
      await finalizeKnowledgeTrace({
        conflictReviewTriggered: true,
        deliveryStep: st.step,
        evidenceIdsCount: conflictPkg.evidenceIds.length,
        finalStatus: conflictPkg.status,
        initialStatus: 'queued',
        memoryCountAfter: st.nodes.ARES.memory.length,
        messageStatus: competingMsg.status,
        originHabitat: 'PROMETHEUS',
        packageId: conflictPkg.id,
        receiverHabitat: 'ARES',
        reviewDecision: 'blocked-conflict-review',
        reviewRefusedOnConflictReview: reviewRefused,
        stateDigest: await sha256Hex(canonical(st)),
        statusTransition: 'competing-method->conflict-review',
        topic: conflictPkg.topic,
        traceId: 'kn-06-competing-method-conflict-review',
      }),
    );
  }

  return {
    evidenceConflictProofs,
    knowledgeLifecycleTraces,
  };
}

/**
 * W12-02: Build a deterministic, read-only Evidence Conflict & Knowledge Lifecycle contract
 * (`mars.evidence-conflict-and-knowledge-lifecycle-packet.v1`) proving symmetric bidirectional
 * conflicts adjacency, equal-value non-dispute, full 5-status knowledge memory state machine
 * (including review accept/reject, same-method quarantine vs competing-method conflict-review),
 * and Python benchmark transport-vs-verification cross-check across all 60 pairs / 120 runs.
 */
export async function buildMarsEvidenceConflictAndKnowledgeLifecyclePacket(benchmarkInput, options = {}) {
  assertWave12ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt, seed } = parseCommonWave12Options(options);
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
  const engineSuite = await runEvidenceConflictAndKnowledgeSuite(seed);

  const pairs = parsedBench.pairs;
  const seeds = uniqueSortedNumbers(pairs.map(p => p.seed));
  const scenarios = uniqueSortedCodeUnits(pairs.map(p => p.scenario));
  const delays = uniqueSortedNumbers(pairs.map(p => p.condition.network_delay));
  const outages = uniqueSortedNumbers(pairs.map(p => p.condition.outage_steps));

  if (
    pairs.length !== 60 ||
    !arraysEqualExact(seeds, REQUIRED_BENCHMARK_SEEDS) ||
    !arraysEqualExact(scenarios, REQUIRED_BENCHMARK_SCENARIOS) ||
    !arraysEqualExact(delays, REQUIRED_BENCHMARK_DELAYS) ||
    !arraysEqualExact(outages, [REQUIRED_BENCHMARK_OUTAGE_STEPS])
  ) {
    throw Error(
      'INVALID_BENCHMARK: Benchmark dataset must cover 60 pairs across seeds 1..10, 3 scenarios, delays [2, 15], outage 6.',
    );
  }

  const allSides = [...pairs.map(p => p.cooperative), ...pairs.map(p => p.isolated)];
  const conflictsMatchingOne = allSides.filter(s => s.conflicts_detected === 1).length;
  const correctlyRejectedTotal = allSides.reduce((sum, s) => sum + s.correctly_rejected_messages, 0);
  const unsafeAttemptsTotal = allSides.reduce((sum, s) => sum + s.unsafe_attempts, 0);
  const coopDelays = uniqueSortedNumbers(pairs.map(p => p.cooperative.message_delay_steps));
  const isoDelays = uniqueSortedNumbers(pairs.map(p => p.isolated.message_delay_steps));
  const coopMsgs = uniqueSortedNumbers(pairs.map(p => p.cooperative.messages_sent));
  const isoMsgs = uniqueSortedNumbers(pairs.map(p => p.isolated.messages_sent));

  if (
    conflictsMatchingOne !== 120 ||
    correctlyRejectedTotal !== 0 ||
    unsafeAttemptsTotal !== 0 ||
    !arraysEqualExact(coopDelays, REQUIRED_BENCHMARK_DELAYS) ||
    !arraysEqualExact(isoDelays, [0]) ||
    !arraysEqualExact(coopMsgs, [1]) ||
    !arraysEqualExact(isoMsgs, [0])
  ) {
    throw Error('BENCHMARK_TRANSPORT_INVARIANT_FAILED: Transport or conflict metrics diverged from verified dataset.');
  }

  const byScenarioDelay = [];
  for (const sc of REQUIRED_BENCHMARK_SCENARIOS) {
    for (const delay of REQUIRED_BENCHMARK_DELAYS) {
      const rows = pairs.filter(p => p.scenario === sc && p.condition.network_delay === delay);
      const rowSeeds = uniqueSortedNumbers(rows.map(r => r.seed));
      if (rows.length !== REQUIRED_BENCHMARK_SEEDS.length || !arraysEqualExact(rowSeeds, REQUIRED_BENCHMARK_SEEDS)) {
        throw Error(`INVALID_BENCHMARK: Incomplete seed coverage for ${sc} at delay ${delay}.`);
      }
      byScenarioDelay.push(
        await finalizeBenchmarkCell({
          cooperativeConflictsDetectedMean: meanRounded(rows.map(r => r.cooperative.conflicts_detected)),
          cooperativeCorrectlyRejectedMean: meanRounded(rows.map(r => r.cooperative.correctly_rejected_messages)),
          cooperativeMessageDelayMean: meanRounded(rows.map(r => r.cooperative.message_delay_steps)),
          cooperativeMessagesSentMean: meanRounded(rows.map(r => r.cooperative.messages_sent)),
          isolatedConflictsDetectedMean: meanRounded(rows.map(r => r.isolated.conflicts_detected)),
          isolatedCorrectlyRejectedMean: meanRounded(rows.map(r => r.isolated.correctly_rejected_messages)),
          isolatedMessageDelayMean: meanRounded(rows.map(r => r.isolated.message_delay_steps)),
          isolatedMessagesSentMean: meanRounded(rows.map(r => r.isolated.messages_sent)),
          networkDelay: delay,
          pairCount: rows.length,
          scenario: sc,
          unsafeAttemptsTotal: rows.reduce(
            (sum, r) => sum + r.cooperative.unsafe_attempts + r.isolated.unsafe_attempts,
            0,
          ),
        }),
      );
    }
  }

  const benchmarkTransportVerification = sortKeysDeep({
    byScenarioDelay,
    conflictsDetectedPerRun: 1,
    conflictsDetectedRunsMatchingOne: conflictsMatchingOne,
    cooperativeMessageDelayValues: coopDelays,
    cooperativeMessagesSentPerRun: 1,
    correctlyRejectedMessagesTotal: correctlyRejectedTotal,
    correctlyRejectedZeroAcrossAllRuns: correctlyRejectedTotal === 0,
    isolatedMessageDelayValues: isoDelays,
    isolatedMessagesSentPerRun: 0,
    totalPairs: pairs.length,
    totalRuns: allSides.length,
    transportDeliveryDoesNotProveTruth:
      correctlyRejectedTotal === 0 && pairs.some(p => p.scenario === 'poisoned' && p.fault_step_delta > 0),
    unsafeAttemptsTotal,
  });

  const summary = sortKeysDeep({
    all120RunsDetectOneConflict: conflictsMatchingOne === 120,
    allFiveKnowledgeStatusesVerified: true,
    benchmarkCellsCount: byScenarioDelay.length,
    benchmarkPairsVerified: pairs.length,
    benchmarkRunsVerified: allSides.length,
    bidirectionalConflictSymmetryHeld: engineSuite.evidenceConflictProofs.every(p => p.allConflictsSymmetric === true),
    competingMethodTriggersConflictReview: engineSuite.knowledgeLifecycleTraces.some(
      t =>
        t.traceId === 'kn-06-competing-method-conflict-review' &&
        t.finalStatus === 'conflict-review' &&
        t.conflictReviewTriggered === true &&
        t.reviewRefusedOnConflictReview === true,
    ),
    correctlyRejectedMessagesTotal: correctlyRejectedTotal,
    equalValueNonDisputeHeld: engineSuite.evidenceConflictProofs.every(p => p.equalValueNonDisputeHeld === true),
    evidenceProofCount: engineSuite.evidenceConflictProofs.length,
    evidenceStatusCount: REQUIRED_EVIDENCE_STATUSES.length,
    knowledgeStatusCount: REQUIRED_KNOWLEDGE_STATUSES.length,
    knowledgeTraceCount: engineSuite.knowledgeLifecycleTraces.length,
    reviewAcceptAndRejectBothVerified:
      engineSuite.knowledgeLifecycleTraces.some(t => t.reviewDecision === 'accept' && t.finalStatus === 'accepted') &&
      engineSuite.knowledgeLifecycleTraces.some(t => t.reviewDecision === 'reject' && t.finalStatus === 'rejected'),
    sameMethodRedeliveryStaysQuarantined: engineSuite.knowledgeLifecycleTraces.some(
      t =>
        t.traceId === 'kn-05-same-method-stays-quarantined' &&
        t.finalStatus === 'quarantined' &&
        t.conflictReviewTriggered === false,
    ),
    scenarioCount: REQUIRED_CONFLICT_SCENARIOS.length,
    zeroUnsafeAttempts: unsafeAttemptsTotal === 0,
  });

  const body = sortKeysDeep({
    advisoryOnly: true,
    benchmarkTransportVerification,
    consentGranted: true,
    controlsHabitat: false,
    dataClass: 'public-synthetic',
    defaultOff: true,
    evidenceConflictProofs: engineSuite.evidenceConflictProofs,
    evidenceStatusesObserved: [...REQUIRED_EVIDENCE_STATUSES],
    generatedAt,
    grantsAuthority: false,
    habitatNodesCovered: [...HABITAT_NODE_ORDER],
    humanOverrideRequired: true,
    humanStopActive: false,
    knowledgeLifecycleTraces: engineSuite.knowledgeLifecycleTraces,
    knowledgeStatusesCovered: [...REQUIRED_KNOWLEDGE_STATUSES],
    liveExecution: false,
    liveTelemetry: false,
    localOnly: true,
    modelVersion: MODEL_VERSION,
    nonCommercial: true,
    offlineDeterministic: true,
    piiFree: true,
    provenance: {
      seed,
      seedRange: [...REQUIRED_BENCHMARK_SEEDS],
      sourceBenchmarkCommit: parsedBench.source.commit,
      sourceBenchmarkMethod: parsedBench.source.method,
      sourceBenchmarkPath: 'data/python-benchmark.json',
      sourceBenchmarkSha256,
      sourceCommit,
      sourceContract: 'contract/fixture-seed-7.json',
      sourceDigest: computedSourceDigest,
      sourceRepo: SOURCE_REPO,
    },
    readonlyContract: true,
    scenariosReplayed: [...REQUIRED_CONFLICT_SCENARIOS],
    schemaVersion: MARS_EVIDENCE_CONFLICT_KNOWLEDGE_SCHEMA,
    seed,
    simulated: true,
    statisticalProofClaimed: false,
    stopRequired: true,
    summary,
    syntheticOnly: true,
    targetSystem: 'meku-mars-evidence-conflict-knowledge',
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Evidence conflict and knowledge lifecycle packet exceeds 16 KiB cap.');
  }
  return packet;
}

/**
 * Verify a mars.evidence-conflict-and-knowledge-lifecycle-packet.v1 contract fail-closed across
 * strict zero-exemption hygiene, boundary flags (advisoryOnly: true, statisticalProofClaimed: false),
 * dual provenance digests (fixture-seed-7.json + data/python-benchmark.json), all 4 evidence
 * conflict proofs + proofDigest, all 6 knowledge lifecycle traces + traceDigest, live engine.mjs
 * replay cross-check, benchmark transport-vs-verification cells + cellDigest, summary consistency,
 * < 16 KiB cap, and contractDigest.
 */
export async function verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(packet, options = {}) {
  if (!isPlainObject(packet)) return { ok: false, reason: 'INVALID_PACKET' };
  if (options !== undefined && !isPlainObject(options)) return { ok: false, reason: 'INVALID_OPTIONS' };

  try {
    assertStrictWave8Hygiene(packet);
    if (options !== undefined) assertStrictWave8Hygiene(options);
  } catch (err) {
    const code = String(err?.message || '').split(':', 1)[0];
    return { ok: false, reason: code || 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  if (packet.schemaVersion !== MARS_EVIDENCE_CONFLICT_KNOWLEDGE_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, CONFLICT_PACKET_KEYS)) {
    return { ok: false, reason: 'CONFLICT_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-evidence-conflict-knowledge' ||
    packet.modelVersion !== MODEL_VERSION ||
    packet.dataClass !== 'public-synthetic' ||
    !isValidIsoUtcMs(packet.generatedAt) ||
    !Number.isInteger(packet.seed) ||
    packet.seed < 1 ||
    packet.seed > 1000000 ||
    packet.advisoryOnly !== true ||
    packet.statisticalProofClaimed !== false ||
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
    !keysEqual(prov, CONFLICT_PROVENANCE_KEYS) ||
    prov.seed !== packet.seed ||
    !arraysEqualExact(prov.seedRange, REQUIRED_BENCHMARK_SEEDS) ||
    typeof prov.sourceBenchmarkCommit !== 'string' ||
    prov.sourceBenchmarkCommit.length === 0 ||
    prov.sourceBenchmarkCommit.length > 120 ||
    typeof prov.sourceBenchmarkMethod !== 'string' ||
    prov.sourceBenchmarkMethod.length === 0 ||
    prov.sourceBenchmarkMethod.length > 160 ||
    prov.sourceBenchmarkPath !== 'data/python-benchmark.json' ||
    prov.sourceContract !== 'contract/fixture-seed-7.json' ||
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

  if (
    !arraysEqualExact(packet.scenariosReplayed, REQUIRED_CONFLICT_SCENARIOS) ||
    !arraysEqualExact(packet.evidenceStatusesObserved, REQUIRED_EVIDENCE_STATUSES) ||
    !arraysEqualExact(packet.knowledgeStatusesCovered, REQUIRED_KNOWLEDGE_STATUSES) ||
    !arraysEqualExact(packet.habitatNodesCovered, HABITAT_NODE_ORDER)
  ) {
    return { ok: false, reason: 'COVERAGE_VIOLATION' };
  }

  // Validate evidenceConflictProofs
  if (!Array.isArray(packet.evidenceConflictProofs) || packet.evidenceConflictProofs.length !== 4) {
    return { ok: false, reason: 'EVIDENCE_PROOF_VIOLATION' };
  }
  const seenProofIds = new Set();
  for (let i = 0; i < packet.evidenceConflictProofs.length; i += 1) {
    const p = packet.evidenceConflictProofs[i];
    if (!keysEqual(p, EVIDENCE_PROOF_KEYS)) {
      return { ok: false, reason: 'EVIDENCE_PROOF_VIOLATION' };
    }
    if (
      typeof p.proofId !== 'string' ||
      !RE_PROOF_ID.test(p.proofId) ||
      seenProofIds.has(p.proofId) ||
      (i > 0 && compareCodeUnits(packet.evidenceConflictProofs[i - 1].proofId, p.proofId) >= 0) ||
      p.allConflictsSymmetric !== true ||
      p.equalValueNonDisputeHeld !== true ||
      !nonNegSafeInt(p.conflictAlertCount) ||
      !nonNegSafeInt(p.disputedCount) ||
      !nonNegSafeInt(p.evidenceCount) ||
      p.evidenceCount < 1 ||
      !nonNegSafeInt(p.taskEvidenceLinkCount) ||
      !Array.isArray(p.conflictLinkPairs) ||
      p.conflictLinkPairs.length * 2 !== p.disputedCount ||
      p.conflictLinkPairs.some(
        pair =>
          !Array.isArray(pair) ||
          pair.length !== 2 ||
          typeof pair[0] !== 'string' ||
          typeof pair[1] !== 'string' ||
          !RE_EVIDENCE_ID.test(pair[0]) ||
          !RE_EVIDENCE_ID.test(pair[1]) ||
          compareCodeUnits(pair[0], pair[1]) >= 0,
      ) ||
      !Array.isArray(p.habitatNodeIds) ||
      p.habitatNodeIds.length === 0 ||
      p.habitatNodeIds.some(h => !HABITAT_NODE_SET.has(h)) ||
      !arraysEqualExact(p.habitatNodeIds, uniqueSortedCodeUnits(p.habitatNodeIds)) ||
      !Array.isArray(p.scenariosRun) ||
      p.scenariosRun.length === 0 ||
      p.scenariosRun.some(sc => !CONFLICT_SCENARIO_SET.has(sc)) ||
      !arraysEqualExact(p.scenariosRun, uniqueSortedCodeUnits(p.scenariosRun)) ||
      !Array.isArray(p.statusesObserved) ||
      p.statusesObserved.length === 0 ||
      p.statusesObserved.some(st => !EVIDENCE_STATUS_SET.has(st)) ||
      !arraysEqualExact(p.statusesObserved, uniqueSortedCodeUnits(p.statusesObserved)) ||
      !ALLOWED_RECOMMENDATION_ACTIONS.has(p.recommendationAction) ||
      typeof p.stateDigest !== 'string' ||
      !RE_HEX64.test(p.stateDigest)
    ) {
      return { ok: false, reason: 'EVIDENCE_PROOF_VIOLATION' };
    }
    if (typeof p.proofDigest !== 'string' || !RE_HEX64.test(p.proofDigest)) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    const { proofDigest, ...preimage } = p;
    if (proofDigest !== (await sha256Hex(canonical(preimage)))) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    seenProofIds.add(p.proofId);
  }

  // Validate knowledgeLifecycleTraces
  if (!Array.isArray(packet.knowledgeLifecycleTraces) || packet.knowledgeLifecycleTraces.length !== 6) {
    return { ok: false, reason: 'KNOWLEDGE_TRACE_VIOLATION' };
  }
  const seenTraceIds = new Set();
  const observedKnowledgeStatuses = new Set();
  for (let i = 0; i < packet.knowledgeLifecycleTraces.length; i += 1) {
    const tr = packet.knowledgeLifecycleTraces[i];
    if (!keysEqual(tr, KNOWLEDGE_TRACE_KEYS)) {
      return { ok: false, reason: 'KNOWLEDGE_TRACE_VIOLATION' };
    }
    if (
      typeof tr.traceId !== 'string' ||
      !RE_TRACE_ID.test(tr.traceId) ||
      seenTraceIds.has(tr.traceId) ||
      (i > 0 && compareCodeUnits(packet.knowledgeLifecycleTraces[i - 1].traceId, tr.traceId) >= 0) ||
      typeof tr.conflictReviewTriggered !== 'boolean' ||
      typeof tr.reviewRefusedOnConflictReview !== 'boolean' ||
      !nonNegSafeInt(tr.deliveryStep) ||
      !nonNegSafeInt(tr.evidenceIdsCount) ||
      !nonNegSafeInt(tr.memoryCountAfter) ||
      tr.memoryCountAfter < 1 ||
      !KNOWLEDGE_STATUS_SET.has(tr.finalStatus) ||
      !ALLOWED_INITIAL_STATUSES.has(tr.initialStatus) ||
      !['delivered', 'rejected'].includes(tr.messageStatus) ||
      !HABITAT_NODE_SET.has(tr.originHabitat) ||
      !HABITAT_NODE_SET.has(tr.receiverHabitat) ||
      typeof tr.packageId !== 'string' ||
      !RE_PKG_ID.test(tr.packageId) ||
      !ALLOWED_REVIEW_DECISIONS.has(tr.reviewDecision) ||
      !ALLOWED_STATUS_TRANSITIONS.has(tr.statusTransition) ||
      tr.topic !== 'filter-repair' ||
      typeof tr.stateDigest !== 'string' ||
      !RE_HEX64.test(tr.stateDigest)
    ) {
      return { ok: false, reason: 'KNOWLEDGE_TRACE_VIOLATION' };
    }
    if (typeof tr.traceDigest !== 'string' || !RE_HEX64.test(tr.traceDigest)) {
      return { ok: false, reason: 'TRACE_DIGEST_MISMATCH' };
    }
    const { traceDigest, ...preimage } = tr;
    if (traceDigest !== (await sha256Hex(canonical(preimage)))) {
      return { ok: false, reason: 'TRACE_DIGEST_MISMATCH' };
    }
    if (KNOWLEDGE_STATUS_SET.has(tr.initialStatus)) observedKnowledgeStatuses.add(tr.initialStatus);
    observedKnowledgeStatuses.add(tr.finalStatus);
    seenTraceIds.add(tr.traceId);
  }
  if (!arraysEqualExact(uniqueSortedCodeUnits([...observedKnowledgeStatuses]), REQUIRED_KNOWLEDGE_STATUSES)) {
    return { ok: false, reason: 'KNOWLEDGE_TRACE_VIOLATION' };
  }

  // Validate benchmarkTransportVerification
  const btv = packet.benchmarkTransportVerification;
  if (
    !keysEqual(btv, BENCHMARK_TRANSPORT_KEYS) ||
    btv.totalPairs !== 60 ||
    btv.totalRuns !== 120 ||
    btv.conflictsDetectedPerRun !== 1 ||
    btv.conflictsDetectedRunsMatchingOne !== 120 ||
    btv.correctlyRejectedMessagesTotal !== 0 ||
    btv.correctlyRejectedZeroAcrossAllRuns !== true ||
    btv.cooperativeMessagesSentPerRun !== 1 ||
    btv.isolatedMessagesSentPerRun !== 0 ||
    !arraysEqualExact(btv.cooperativeMessageDelayValues, REQUIRED_BENCHMARK_DELAYS) ||
    !arraysEqualExact(btv.isolatedMessageDelayValues, [0]) ||
    btv.unsafeAttemptsTotal !== 0 ||
    btv.transportDeliveryDoesNotProveTruth !== true ||
    !Array.isArray(btv.byScenarioDelay) ||
    btv.byScenarioDelay.length !== 6
  ) {
    return { ok: false, reason: 'BENCHMARK_TRANSPORT_VIOLATION' };
  }

  const expectedOrder = [];
  for (const sc of REQUIRED_BENCHMARK_SCENARIOS) {
    for (const d of REQUIRED_BENCHMARK_DELAYS) {
      expectedOrder.push([sc, d]);
    }
  }
  for (let i = 0; i < expectedOrder.length; i += 1) {
    const cell = btv.byScenarioDelay[i];
    const [expSc, expDelay] = expectedOrder[i];
    if (!keysEqual(cell, BENCHMARK_CELL_KEYS)) {
      return { ok: false, reason: 'BENCHMARK_TRANSPORT_VIOLATION' };
    }
    if (
      !BENCHMARK_SCENARIO_SET.has(cell.scenario) ||
      cell.scenario !== expSc ||
      cell.networkDelay !== expDelay ||
      cell.pairCount !== REQUIRED_BENCHMARK_SEEDS.length ||
      !finiteNumber(cell.cooperativeConflictsDetectedMean) ||
      cell.cooperativeConflictsDetectedMean !== 1 ||
      !finiteNumber(cell.isolatedConflictsDetectedMean) ||
      cell.isolatedConflictsDetectedMean !== 1 ||
      !finiteNumber(cell.cooperativeCorrectlyRejectedMean) ||
      cell.cooperativeCorrectlyRejectedMean !== 0 ||
      !finiteNumber(cell.isolatedCorrectlyRejectedMean) ||
      cell.isolatedCorrectlyRejectedMean !== 0 ||
      !finiteNumber(cell.cooperativeMessagesSentMean) ||
      cell.cooperativeMessagesSentMean !== 1 ||
      !finiteNumber(cell.isolatedMessagesSentMean) ||
      cell.isolatedMessagesSentMean !== 0 ||
      !finiteNumber(cell.cooperativeMessageDelayMean) ||
      cell.cooperativeMessageDelayMean !== expDelay ||
      !finiteNumber(cell.isolatedMessageDelayMean) ||
      cell.isolatedMessageDelayMean !== 0 ||
      !nonNegSafeInt(cell.unsafeAttemptsTotal) ||
      cell.unsafeAttemptsTotal !== 0
    ) {
      return { ok: false, reason: 'BENCHMARK_TRANSPORT_VIOLATION' };
    }
    if (typeof cell.cellDigest !== 'string' || !RE_HEX64.test(cell.cellDigest)) {
      return { ok: false, reason: 'CELL_DIGEST_MISMATCH' };
    }
    const { cellDigest, ...preimage } = cell;
    if (cellDigest !== (await sha256Hex(canonical(preimage)))) {
      return { ok: false, reason: 'CELL_DIGEST_MISMATCH' };
    }
  }

  // Validate summary
  const sum = packet.summary;
  if (
    !keysEqual(sum, CONFLICT_SUMMARY_KEYS) ||
    sum.all120RunsDetectOneConflict !== true ||
    sum.allFiveKnowledgeStatusesVerified !== true ||
    sum.benchmarkCellsCount !== 6 ||
    sum.benchmarkPairsVerified !== 60 ||
    sum.benchmarkRunsVerified !== 120 ||
    sum.bidirectionalConflictSymmetryHeld !== true ||
    sum.competingMethodTriggersConflictReview !== true ||
    sum.correctlyRejectedMessagesTotal !== 0 ||
    sum.equalValueNonDisputeHeld !== true ||
    sum.evidenceProofCount !== 4 ||
    sum.evidenceStatusCount !== REQUIRED_EVIDENCE_STATUSES.length ||
    sum.knowledgeStatusCount !== REQUIRED_KNOWLEDGE_STATUSES.length ||
    sum.knowledgeTraceCount !== 6 ||
    sum.reviewAcceptAndRejectBothVerified !== true ||
    sum.sameMethodRedeliveryStaysQuarantined !== true ||
    sum.scenarioCount !== REQUIRED_CONFLICT_SCENARIOS.length ||
    sum.zeroUnsafeAttempts !== true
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

  // Live provenance & replay cross-check against engine.mjs for packet.seed
  const liveSourceDigest = await computeSeedSourceDigest(packet.seed, {});
  if (prov.sourceDigest !== liveSourceDigest) {
    return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
  }
  const liveSuite = await runEvidenceConflictAndKnowledgeSuite(packet.seed);
  if (
    canonical(packet.evidenceConflictProofs) !== canonical(liveSuite.evidenceConflictProofs) ||
    canonical(packet.knowledgeLifecycleTraces) !== canonical(liveSuite.knowledgeLifecycleTraces)
  ) {
    return { ok: false, reason: 'LIVE_CONFLICT_REPLAY_MISMATCH' };
  }

  return { ok: true, schemaVersion: packet.schemaVersion };
}
