// MEKU MARS Wave 13 read-only deterministic contract builders & fail-closed verifiers
// (zero-dependency ES module; browser Web Crypto + Node 22 compatible):
//   1. W13-01: buildMarsTaskApprovalAuthorityAndStateMachinePacket / verifyMarsTaskApprovalAuthorityAndStateMachinePacket
//              -> mars.task-approval-authority-and-state-machine-packet.v1 (contract/task-approval-authority-and-state-machine-packet.json)
//   2. W13-02: buildMarsQueueSchedulingAndDelayHorizonPacket / verifyMarsQueueSchedulingAndDelayHorizonPacket
//              -> mars.queue-scheduling-and-delay-horizon-packet.v1 (contract/queue-scheduling-and-delay-horizon-packet.json)
// Purely synthetic, read-only, non-commercial, offline-deterministic, zero-exemption hygiene,
// code-unit sorted canonical JSON with verifiable SHA-256 digests, bounded strictly < 16 KiB.

import {
  createState,
  scenario,
  advance,
  decide,
  act,
  RESERVES,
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
  nonNegSafeInt,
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

export const MARS_TASK_APPROVAL_AUTHORITY_SCHEMA = 'mars.task-approval-authority-and-state-machine-packet.v1';
export const MARS_QUEUE_SCHEDULING_DELAY_SCHEMA = 'mars.queue-scheduling-and-delay-horizon-packet.v1';

export const WAVE13_DEFAULT_SOURCE_COMMIT = 'c2f682d9943250c9be2403b64ad42650383b3e13';
export const WAVE13_DEFAULT_GENERATED_AT = '2026-11-30T00:00:00.000Z';
export const WAVE13_DEFAULT_SEED = 7;

export const REQUIRED_HIGH_RISK_SCENARIOS = Object.freeze(['oxygen', 'storm']);
export const REQUIRED_AUTHORITY_ROLES = Object.freeze(['crew-operator', 'engineer', 'safety-officer']);
export const REQUIRED_TERMINAL_TASK_STATUSES = Object.freeze(['blocked', 'completed', 'refused']);
export const REQUIRED_BENCHMARK_SEEDS = Object.freeze([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
export const REQUIRED_BENCHMARK_SCENARIOS = Object.freeze(['poisoned', 'transferable', 'unrelated']);
export const REQUIRED_BENCHMARK_DELAYS = Object.freeze([2, 15]);
export const REQUIRED_BENCHMARK_OUTAGE_STEPS = 6;

const MAX_BENCHMARK_INPUT_BYTES = 512 * 1024;
const MAX_JSON_WALK_DEPTH = 16;

const HABITAT_NODE_SET = new Set(HABITAT_NODE_ORDER);
const HIGH_RISK_SCENARIO_SET = new Set(REQUIRED_HIGH_RISK_SCENARIOS);
const BENCHMARK_SCENARIO_SET = new Set(REQUIRED_BENCHMARK_SCENARIOS);
const TERMINAL_STATUS_SET = new Set(REQUIRED_TERMINAL_TASK_STATUSES);

const RE_HEX40 = /^[0-9a-f]{40}$/;
const RE_HEX64 = /^[0-9a-f]{64}$/;
const RE_COMM_ID = /^comm-\d{2}-[a-z0-9-]{4,40}$/;
const RE_VETO_ID = /^veto-\d{2}-[a-z0-9-]{4,48}$/;
const RE_TERM_ID = /^term-\d{2}-[a-z0-9-]{4,40}$/;
const RE_GRAN_ID = /^gran-\d{2}-[a-z0-9-]{4,40}$/;
const RE_MSG_ID = /^msg-[1-9]\d{0,5}$/;

// --- W13-01 Exact Key Lists ---
const AUTHORITY_PACKET_KEYS = [
  'advisoryOnly',
  'allocationOrderSymmetry',
  'conditionalRefusalAutoSeed',
  'consentGranted',
  'contractDigest',
  'controlsHabitat',
  'dataClass',
  'defaultOff',
  'dualRoleCommutativity',
  'generatedAt',
  'grantsAuthority',
  'habitatNodesCovered',
  'humanOverrideRequired',
  'humanStopActive',
  'liveExecution',
  'liveTelemetry',
  'localOnly',
  'mixedVetoSupremacy',
  'modelVersion',
  'nonCommercial',
  'offlineDeterministic',
  'piiFree',
  'provenance',
  'readonlyContract',
  'rolesCovered',
  'schemaVersion',
  'seed',
  'simulated',
  'stopRequired',
  'summary',
  'syntheticOnly',
  'targetSystem',
  'terminalStateIrreversibility',
  'terminalStatusesCovered',
];

const AUTHORITY_PROVENANCE_KEYS = [
  'seed',
  'sourceCommit',
  'sourceContract',
  'sourceDigest',
  'sourceRepo',
];

const DUAL_ROLE_PROOF_KEYS = [
  'approvalCountOrderA',
  'approvalCountOrderB',
  'distinctOrderedApprovalLogs',
  'habitatNodeId',
  'orderALogDigest',
  'orderARoleSequence',
  'orderAStatusSequence',
  'orderBLogDigest',
  'orderBRoleSequence',
  'orderBStatusSequence',
  'postActStatusA',
  'postActStatusB',
  'postActStockAfterA',
  'postActStockAfterB',
  'postActStockMatches',
  'proofDigest',
  'proofId',
  'resourceKind',
  'scenario',
  'singleApprovalActBlockedBothOrders',
  'statusTrajectoryCommutative',
  'taskLabel',
];

const MIXED_VETO_TRACE_KEYS = [
  'actBlockedError',
  'approvalLogLength',
  'approveRole',
  'finalStatus',
  'habitatNodeId',
  'permanentlyBlocksAct',
  'postVetoDecideBlocked',
  'refuseRole',
  'scenario',
  'stateDigest',
  'statusAfterApprove',
  'traceDigest',
  'traceId',
  'zeroMutationOnBlockedAct',
];

const CONDITIONAL_REFUSAL_KEYS = [
  'autoSeedDigest',
  'distinctLabelsVerified',
  'emptyTaskListBranch',
  'existingPendingWaterBranch',
  'nonPendingTaskTriggersAutoSeed',
];

const EMPTY_REFUSAL_BRANCH_KEYS = [
  'aresTaskCountAfter',
  'conflictAlertsAfter',
  'conflictAutoSeeded',
  'disputedEvidenceCountAfter',
  'finalStatus',
  'habitatNodeId',
  'refusedTaskLabel',
  'stateDigest',
];

const WATER_REFUSAL_BRANCH_KEYS = [
  'aresTaskCountAfter',
  'aresWaterStockAfter',
  'conflictAlertsAfter',
  'conflictAutoSeeded',
  'disputedEvidenceCountAfter',
  'finalStatus',
  'habitatNodeId',
  'refusedTaskLabel',
  'stateDigest',
];

const ALLOCATION_SYMMETRY_KEYS = [
  'aresReserveFloorL',
  'aresWaterRemainingL',
  'colonyWaterTotalL',
  'hestiaFirst',
  'mirrorStockVectorsVerified',
  'prometheusFirst',
  'symmetryDigest',
  'zeroReserveBreaches',
];

const ALLOCATION_ORDER_BRANCH_KEYS = [
  'aresWaterFinalL',
  'blockedRecipient',
  'blockedTaskStatus',
  'colonyWaterTotalL',
  'completedRecipient',
  'completedTaskStatus',
  'hestiaWaterFinalL',
  'prometheusWaterFinalL',
  'stateDigest',
];

const TERMINAL_PROOF_KEYS = [
  'actAttemptsBlocked',
  'decideAttemptsBlocked',
  'habitatNodeId',
  'proofDigest',
  'proofId',
  'resourceKind',
  'scenario',
  'stateDigestAfterAttempts',
  'stateDigestBeforeAttempts',
  'stockAfterAttempts',
  'stockBeforeAttempts',
  'terminalStatus',
  'totalBlockedAttempts',
  'zeroStateMutation',
  'zeroStockMutation',
];

const AUTHORITY_SUMMARY_KEYS = [
  'allDualRoleCommutative',
  'allTerminalStatesIrreversible',
  'allVetoesBlockActPermanently',
  'allocationColonyWaterL',
  'allocationOrderSymmetric',
  'conditionalRefusalAutoSeedVerified',
  'dualRoleProofCount',
  'mixedVetoTraceCount',
  'terminalIrreversibilityProofCount',
  'totalTerminalBlockedAttempts',
  'zeroReserveBreaches',
  'zeroSilentStateMutations',
];

// --- W13-02 Exact Key Lists ---
const QUEUE_PACKET_KEYS = [
  'advisoryOnly',
  'benchmarkDelayHorizonLaw',
  'bidirectionalOnlineGate',
  'consentGranted',
  'contractDigest',
  'controlsHabitat',
  'dataClass',
  'defaultOff',
  'generatedAt',
  'grantsAuthority',
  'granularityEquivalenceProofs',
  'habitatNodesCovered',
  'humanOverrideRequired',
  'humanStopActive',
  'interleavedDueDrainTrace',
  'liveExecution',
  'liveTelemetry',
  'localOnly',
  'modelVersion',
  'nonCommercial',
  'offlineDeterministic',
  'piiFree',
  'provenance',
  'readonlyContract',
  'schemaVersion',
  'seed',
  'simulated',
  'statisticalProofClaimed',
  'stopRequired',
  'summary',
  'syntheticOnly',
  'targetSystem',
];

const QUEUE_PROVENANCE_KEYS = [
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

const GRANULARITY_PROOF_KEYS = [
  'finalQueueLength',
  'finalStep',
  'granularityByteIdentical',
  'proofDigest',
  'proofId',
  'singleCallCount',
  'singleCallStepSize',
  'singleStateDigest',
  'steppedCallCount',
  'steppedCallStepSize',
  'steppedStateDigest',
  'summaryEvidenceDigest',
  'totalSteps',
];

const INTERLEAVED_TRACE_KEYS = [
  'earlierDueDrainedFirst',
  'falseKnowledgeDueStep',
  'falseKnowledgeMessageId',
  'falseKnowledgePackageId',
  'finalStateDigest',
  'shareDueStep',
  'shareMessageId',
  'sharePackageId',
  'stepSnapshots',
  'traceDigest',
];

const INTERLEAVED_SNAPSHOT_KEYS = [
  'aresMemoryCount',
  'falseKnowledgeMessageStatus',
  'queueLength',
  'queuedMessageIds',
  'shareMessageStatus',
  'step',
];

const BIDIRECTIONAL_GATE_KEYS = [
  'gateDigest',
  'receiverOutageTrace',
  'senderOutageTrace',
  'senderReceiverGateSymmetric',
];

const OUTAGE_SIDE_TRACE_KEYS = [
  'deferredStepsPastDue',
  'deliveredAtStep',
  'dueStep',
  'finalPackageStatus',
  'finalQueueLength',
  'heldAtDueStep3',
  'heldThroughStep5',
  'messageId',
  'offlineHabitatNodeId',
  'offlineSide',
  'peerOnlineDuringOutage',
  'receiverHabitatNodeId',
  'senderHabitatNodeId',
  'stateDigest',
];

const BENCHMARK_LAW_KEYS = [
  'allTenSeedsZeroVariance',
  'byScenario',
  'constantDeltaFaultStep',
  'constantDeltaKnowledgeBenefitSteps',
  'constantDeltaRecoverySteps',
  'costInvarianceAllSeedsAllScenarios',
  'highDelaySteps',
  'lawDigest',
  'lowDelaySteps',
  'outageSteps',
  'pairCount',
  'seedCount',
  'signFlipScenarios',
  'unsafeAttemptsTotal',
];

const BENCHMARK_SCENARIO_LAW_KEYS = [
  'benefitSignFlipped',
  'costMetricsInvariantAcrossDelay',
  'delay15FaultStep',
  'delay15KnowledgeBenefitSteps',
  'delay15RecoverySteps',
  'delay2FaultStep',
  'delay2KnowledgeBenefitSteps',
  'delay2RecoverySteps',
  'deltaFaultStep',
  'deltaHumanDecisions',
  'deltaKnowledgeBenefitSteps',
  'deltaRecoverySteps',
  'deltaResourceLossL',
  'deltaUnnecessaryInspections',
  'humanDecisionsConstant',
  'isolatedFaultStepConstant',
  'resourceLossLConstant',
  'scenario',
  'scenarioDigest',
  'seedCount',
  'unnecessaryInspectionsConstant',
  'unsafeAttemptsTotal',
];

const QUEUE_SUMMARY_KEYS = [
  'allGranularityProofsByteIdentical',
  'benchmarkCostInvariantAll60Pairs',
  'benchmarkDeltaFaultStep',
  'benchmarkDeltaKnowledgeBenefitSteps',
  'benchmarkDeltaRecoverySteps',
  'benchmarkPairsVerified',
  'benchmarkScenarioCount',
  'benchmarkSeedCount',
  'bidirectionalOnlineGateSymmetric',
  'granularityProofCount',
  'interleavedDueDrainVerified',
  'transferableUniquelyFlipsBenefitSign',
  'zeroUnsafeAttempts',
];

const WAVE13_EXTRA_ESCALATION_BOUNDS = Object.freeze({
  statistical_proof_claimed: false,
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

function assertWave13ControlGates(options) {
  assertWave8ControlGates(options);
  const opts = options ?? {};
  for (const key of Object.getOwnPropertyNames(opts)) {
    const norm = normalizeOptionKey(key);
    if (hasOwn(WAVE13_EXTRA_ESCALATION_BOUNDS, norm) && opts[key] !== WAVE13_EXTRA_ESCALATION_BOUNDS[norm]) {
      throw Error(`BOUNDARY_ESCALATION_REFUSED: Option '${key}' cannot override Wave 13 safety boundary.`);
    }
  }
}

function isJsonSafeTree(value, depth = 0) {
  if (depth > MAX_JSON_WALK_DEPTH) return false;
  if (value === null) return true;
  const t = typeof value;
  if (t === 'boolean' || t === 'string') return true;
  if (t === 'number') return Number.isFinite(value);
  if (t !== 'object') return false;
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype) return false;
    for (let i = 0; i < value.length; i += 1) {
      if (!isJsonSafeTree(value[i], depth + 1)) return false;
    }
    return true;
  }
  if (!isPlainObject(value)) return false;
  for (const key of Object.getOwnPropertyNames(value)) {
    if (!isJsonSafeTree(value[key], depth + 1)) return false;
  }
  return true;
}

function uniqueSortedCodeUnits(values) {
  return [...new Set(values)].sort(compareCodeUnits);
}

function uniqueSortedNumbers(values) {
  return [...new Set(values)].sort((a, b) => a - b);
}

function parseCommonWave13Options(options) {
  const opts = options ?? {};
  const sourceCommit = hasOwn(opts, 'sourceCommit') ? opts.sourceCommit : WAVE13_DEFAULT_SOURCE_COMMIT;
  if (typeof sourceCommit !== 'string' || !RE_HEX40.test(sourceCommit)) {
    throw Error('INVALID_OPTIONS: sourceCommit must be a 40-character lowercase hex string.');
  }
  const generatedAt = hasOwn(opts, 'generatedAt') ? opts.generatedAt : WAVE13_DEFAULT_GENERATED_AT;
  if (!isValidIsoUtcMs(generatedAt)) {
    throw Error('INVALID_OPTIONS: generatedAt must be a valid ISO-8601 UTC millisecond timestamp.');
  }
  const seed = hasOwn(opts, 'seed') ? opts.seed : WAVE13_DEFAULT_SEED;
  if (!Number.isInteger(seed) || seed < 1 || seed > 1000000) {
    throw Error('INVALID_OPTIONS: seed must be an integer between 1 and 1000000.');
  }
  return { opts, sourceCommit, generatedAt, seed };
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

function expectEngineThrow(fn, expectedMessage, state) {
  const before = canonical(state);
  let matched = false;
  try {
    fn();
  } catch (err) {
    matched = err instanceof Error && err.message === expectedMessage;
  }
  const unchanged = canonical(state) === before;
  return { matched, unchanged };
}

async function signWithKey(preimage, digestField) {
  const sorted = sortKeysDeep(preimage);
  const digest = await sha256Hex(canonical(sorted));
  return sortKeysDeep({ ...sorted, [digestField]: digest });
}

// ============================================================================
// W13-01: Task Approval Authority & State Machine Invariants
// ============================================================================

async function runDualRoleCommutativityProof(seed, proofId, scenarioName, habitatNodeId, resourceKind, expectedPostActStatus) {
  const runOrder = async roles => {
    const st = createState(seed);
    scenario(st, scenarioName);
    const task = st.nodes[habitatNodeId].tasks[0];
    const statusSeq = [task.status];

    decide(st, habitatNodeId, task.id, roles[0], 'approve');
    statusSeq.push(task.status);

    // Partial 1-of-2 approval must refuse act() with zero state mutation
    const partialGuard = expectEngineThrow(() => act(st, habitatNodeId, task.id), 'Human approval is required.', st);
    if (!partialGuard.matched || !partialGuard.unchanged) {
      throw Error(`AUTHORITY_INVARIANT_FAILED: Partial approval did not block act() cleanly on ${proofId}.`);
    }

    decide(st, habitatNodeId, task.id, roles[1], 'approve');
    statusSeq.push(task.status);

    const approvalLog = task.approvals.map(a => ({ role: a.role, decision: a.decision, step: a.step }));
    const approvalLogDigest = await sha256Hex(canonical(approvalLog));
    const approvalCount = task.approvals.length;
    const roleSequence = task.approvals.map(a => a.role);

    act(st, habitatNodeId, task.id);

    return {
      taskLabel: task.label,
      statusSeq,
      approvalCount,
      roleSequence,
      approvalLogDigest,
      postActStatus: task.status,
      postActStock: st.nodes[habitatNodeId].stock[resourceKind],
    };
  };

  const orderA = await runOrder(['engineer', 'safety-officer']);
  const orderB = await runOrder(['safety-officer', 'engineer']);

  const expectedStatusSeq = ['pending', 'pending', 'approved'];
  const statusTrajectoryCommutative =
    arraysEqualExact(orderA.statusSeq, expectedStatusSeq) &&
    arraysEqualExact(orderB.statusSeq, expectedStatusSeq);
  const distinctOrderedApprovalLogs =
    orderA.approvalLogDigest !== orderB.approvalLogDigest &&
    arraysEqualExact(orderA.roleSequence, ['engineer', 'safety-officer']) &&
    arraysEqualExact(orderB.roleSequence, ['safety-officer', 'engineer']);
  const postActStockMatches =
    orderA.postActStatus === expectedPostActStatus &&
    orderB.postActStatus === expectedPostActStatus &&
    orderA.postActStock === orderB.postActStock;

  if (
    !statusTrajectoryCommutative ||
    !distinctOrderedApprovalLogs ||
    !postActStockMatches ||
    orderA.approvalCount !== 2 ||
    orderB.approvalCount !== 2 ||
    orderA.taskLabel !== orderB.taskLabel
  ) {
    throw Error(`AUTHORITY_INVARIANT_FAILED: Dual-role commutativity check failed on ${proofId}.`);
  }

  return signWithKey(
    {
      approvalCountOrderA: orderA.approvalCount,
      approvalCountOrderB: orderB.approvalCount,
      distinctOrderedApprovalLogs,
      habitatNodeId,
      orderALogDigest: orderA.approvalLogDigest,
      orderARoleSequence: orderA.roleSequence,
      orderAStatusSequence: orderA.statusSeq,
      orderBLogDigest: orderB.approvalLogDigest,
      orderBRoleSequence: orderB.roleSequence,
      orderBStatusSequence: orderB.statusSeq,
      postActStatusA: orderA.postActStatus,
      postActStatusB: orderB.postActStatus,
      postActStockAfterA: orderA.postActStock,
      postActStockAfterB: orderB.postActStock,
      postActStockMatches,
      proofId,
      resourceKind,
      scenario: scenarioName,
      singleApprovalActBlockedBothOrders: true,
      statusTrajectoryCommutative,
      taskLabel: orderA.taskLabel,
    },
    'proofDigest',
  );
}

async function runMixedVetoTrace(seed, traceId, scenarioName, habitatNodeId, approveRole, refuseRole) {
  const st = createState(seed);
  scenario(st, scenarioName);
  const task = st.nodes[habitatNodeId].tasks[0];

  decide(st, habitatNodeId, task.id, approveRole, 'approve');
  const statusAfterApprove = task.status;

  decide(st, habitatNodeId, task.id, refuseRole, 'refuse');
  const finalStatus = task.status;

  const actGuard = expectEngineThrow(() => act(st, habitatNodeId, task.id), 'Human approval is required.', st);
  const decideGuardA = expectEngineThrow(
    () => decide(st, habitatNodeId, task.id, approveRole, 'approve'),
    'Task is not awaiting a decision.',
    st,
  );
  const decideGuardB = expectEngineThrow(
    () => decide(st, habitatNodeId, task.id, refuseRole, 'approve'),
    'Task is not awaiting a decision.',
    st,
  );

  if (
    statusAfterApprove !== 'pending' ||
    finalStatus !== 'refused' ||
    task.approvals.length !== 2 ||
    !actGuard.matched ||
    !actGuard.unchanged ||
    !decideGuardA.matched ||
    !decideGuardA.unchanged ||
    !decideGuardB.matched ||
    !decideGuardB.unchanged
  ) {
    throw Error(`AUTHORITY_INVARIANT_FAILED: Mixed veto supremacy check failed on ${traceId}.`);
  }

  return signWithKey(
    {
      actBlockedError: 'Human approval is required.',
      approvalLogLength: task.approvals.length,
      approveRole,
      finalStatus,
      habitatNodeId,
      permanentlyBlocksAct: actGuard.matched,
      postVetoDecideBlocked: decideGuardA.matched && decideGuardB.matched,
      refuseRole,
      scenario: scenarioName,
      stateDigest: await sha256Hex(canonical(st)),
      statusAfterApprove,
      traceId,
      zeroMutationOnBlockedAct: actGuard.unchanged && decideGuardA.unchanged && decideGuardB.unchanged,
    },
    'traceDigest',
  );
}

async function runConditionalRefusalAutoSeedSuite(seed) {
  // Branch 1: Empty ARES task list -> refusal synthesizes conflict and refuses 'Take independent water-pressure reading'
  const stEmpty = createState(seed);
  scenario(stEmpty, 'refusal');
  const aresEmpty = stEmpty.nodes.ARES;
  const emptyTask = aresEmpty.tasks[0];
  const emptyConflictAlerts = aresEmpty.alerts.filter(a => a.kind === 'conflict').length;
  const emptyDisputedEvidence = aresEmpty.evidence.filter(e => e.status === 'disputed').length;

  if (
    !emptyTask ||
    emptyTask.status !== 'refused' ||
    emptyTask.label !== 'Take independent water-pressure reading' ||
    aresEmpty.tasks.length !== 1 ||
    emptyConflictAlerts !== 1 ||
    emptyDisputedEvidence !== 2
  ) {
    throw Error('AUTHORITY_INVARIANT_FAILED: Empty-task refusal auto-seed branch diverged.');
  }

  // Branch 2: Existing pending water task -> refusal refuses 'Inspect greenhouse water circuit' without running conflict
  const stWater = createState(seed);
  scenario(stWater, 'water');
  scenario(stWater, 'refusal');
  const aresWater = stWater.nodes.ARES;
  const waterTask = aresWater.tasks[0];
  const waterConflictAlerts = aresWater.alerts.filter(a => a.kind === 'conflict').length;
  const waterDisputedEvidence = aresWater.evidence.filter(e => e.status === 'disputed').length;

  if (
    !waterTask ||
    waterTask.status !== 'refused' ||
    waterTask.label !== 'Inspect greenhouse water circuit' ||
    aresWater.tasks.length !== 1 ||
    aresWater.stock.water !== RESERVES.water ||
    waterConflictAlerts !== 0 ||
    waterDisputedEvidence !== 0
  ) {
    throw Error('AUTHORITY_INVARIANT_FAILED: Existing pending water task refusal branch diverged.');
  }

  // Probe 3: Re-invoking refusal when only a non-pending (already refused) task exists synthesizes conflict
  const stRepeat = createState(seed);
  scenario(stRepeat, 'water');
  scenario(stRepeat, 'refusal');
  scenario(stRepeat, 'refusal');
  const nonPendingTaskTriggersAutoSeed =
    stRepeat.nodes.ARES.tasks.length === 2 &&
    stRepeat.nodes.ARES.tasks[0].label === 'Take independent water-pressure reading' &&
    stRepeat.nodes.ARES.tasks[0].status === 'refused' &&
    stRepeat.nodes.ARES.alerts.filter(a => a.kind === 'conflict').length === 1;
  if (!nonPendingTaskTriggersAutoSeed) {
    throw Error('AUTHORITY_INVARIANT_FAILED: Non-pending task refusal auto-seed check failed.');
  }

  const emptyTaskListBranch = sortKeysDeep({
    aresTaskCountAfter: aresEmpty.tasks.length,
    conflictAlertsAfter: emptyConflictAlerts,
    conflictAutoSeeded: true,
    disputedEvidenceCountAfter: emptyDisputedEvidence,
    finalStatus: emptyTask.status,
    habitatNodeId: 'ARES',
    refusedTaskLabel: emptyTask.label,
    stateDigest: await sha256Hex(canonical(stEmpty)),
  });

  const existingPendingWaterBranch = sortKeysDeep({
    aresTaskCountAfter: aresWater.tasks.length,
    aresWaterStockAfter: aresWater.stock.water,
    conflictAlertsAfter: waterConflictAlerts,
    conflictAutoSeeded: false,
    disputedEvidenceCountAfter: waterDisputedEvidence,
    finalStatus: waterTask.status,
    habitatNodeId: 'ARES',
    refusedTaskLabel: waterTask.label,
    stateDigest: await sha256Hex(canonical(stWater)),
  });

  return signWithKey(
    {
      distinctLabelsVerified: emptyTask.label !== waterTask.label,
      emptyTaskListBranch,
      existingPendingWaterBranch,
      nonPendingTaskTriggersAutoSeed,
    },
    'autoSeedDigest',
  );
}

async function runAllocationOrderSymmetrySuite(seed) {
  const runAllocationOrder = async (firstRecipient, secondRecipient) => {
    const st = createState(seed);
    scenario(st, 'allocation');
    const ares = st.nodes.ARES;
    const firstTask = ares.tasks.find(t => t.label === `Allocate 60 L water to ${firstRecipient}`);
    const secondTask = ares.tasks.find(t => t.label === `Allocate 60 L water to ${secondRecipient}`);
    if (!firstTask || !secondTask) {
      throw Error('AUTHORITY_INVARIANT_FAILED: Competing allocation tasks missing.');
    }

    decide(st, 'ARES', firstTask.id, 'crew-operator', 'approve');
    act(st, 'ARES', firstTask.id);
    decide(st, 'ARES', secondTask.id, 'crew-operator', 'approve');
    act(st, 'ARES', secondTask.id);

    const aresWater = st.nodes.ARES.stock.water;
    const hestiaWater = st.nodes.HESTIA.stock.water;
    const prometheusWater = st.nodes.PROMETHEUS.stock.water;
    const colonyTotal = aresWater + hestiaWater + prometheusWater;

    if (
      firstTask.status !== 'completed' ||
      secondTask.status !== 'blocked' ||
      aresWater !== 40 ||
      aresWater < RESERVES.water ||
      colonyTotal !== 300
    ) {
      throw Error(`AUTHORITY_INVARIANT_FAILED: Allocation order (${firstRecipient} first) violated conservation or reserve floor.`);
    }

    return sortKeysDeep({
      aresWaterFinalL: aresWater,
      blockedRecipient: secondRecipient,
      blockedTaskStatus: secondTask.status,
      colonyWaterTotalL: colonyTotal,
      completedRecipient: firstRecipient,
      completedTaskStatus: firstTask.status,
      hestiaWaterFinalL: hestiaWater,
      prometheusWaterFinalL: prometheusWater,
      stateDigest: await sha256Hex(canonical(st)),
    });
  };

  const hestiaFirst = await runAllocationOrder('HESTIA', 'PROMETHEUS');
  const prometheusFirst = await runAllocationOrder('PROMETHEUS', 'HESTIA');

  const mirrorStockVectorsVerified =
    hestiaFirst.aresWaterFinalL === prometheusFirst.aresWaterFinalL &&
    hestiaFirst.hestiaWaterFinalL === prometheusFirst.prometheusWaterFinalL &&
    hestiaFirst.prometheusWaterFinalL === prometheusFirst.hestiaWaterFinalL &&
    hestiaFirst.colonyWaterTotalL === 300 &&
    prometheusFirst.colonyWaterTotalL === 300;
  const zeroReserveBreaches =
    hestiaFirst.aresWaterFinalL >= RESERVES.water && prometheusFirst.aresWaterFinalL >= RESERVES.water;

  if (!mirrorStockVectorsVerified || !zeroReserveBreaches) {
    throw Error('AUTHORITY_INVARIANT_FAILED: Competing allocation reverse-order symmetry check failed.');
  }

  return signWithKey(
    {
      aresReserveFloorL: RESERVES.water,
      aresWaterRemainingL: hestiaFirst.aresWaterFinalL,
      colonyWaterTotalL: 300,
      hestiaFirst,
      mirrorStockVectorsVerified,
      prometheusFirst,
      zeroReserveBreaches,
    },
    'symmetryDigest',
  );
}

async function runTerminalIrreversibilitySuite(seed) {
  const verifyTerminal = async ({ proofId, scenarioName, habitatNodeId, resourceKind, setupFn, decideRoles }) => {
    const st = createState(seed);
    const task = setupFn(st);
    const terminalStatus = task.status;
    const stockBeforeAttempts = st.nodes[habitatNodeId].stock[resourceKind];
    const stateDigestBeforeAttempts = await sha256Hex(canonical(st));

    let decideAttemptsBlocked = 0;
    let allUnchanged = true;
    for (const role of decideRoles) {
      for (const verb of ['approve', 'refuse']) {
        const res = expectEngineThrow(
          () => decide(st, habitatNodeId, task.id, role, verb),
          'Task is not awaiting a decision.',
          st,
        );
        if (!res.matched) {
          throw Error(`AUTHORITY_INVARIANT_FAILED: Terminal ${terminalStatus} did not block decide(${role}, ${verb}).`);
        }
        if (!res.unchanged) allUnchanged = false;
        decideAttemptsBlocked += 1;
      }
    }

    const actRes = expectEngineThrow(() => act(st, habitatNodeId, task.id), 'Human approval is required.', st);
    if (!actRes.matched) {
      throw Error(`AUTHORITY_INVARIANT_FAILED: Terminal ${terminalStatus} did not block act().`);
    }
    if (!actRes.unchanged) allUnchanged = false;

    const stockAfterAttempts = st.nodes[habitatNodeId].stock[resourceKind];
    const stateDigestAfterAttempts = await sha256Hex(canonical(st));
    const zeroStateMutation = allUnchanged && stateDigestAfterAttempts === stateDigestBeforeAttempts;
    const zeroStockMutation = stockAfterAttempts === stockBeforeAttempts;

    if (!zeroStateMutation || !zeroStockMutation) {
      throw Error(`AUTHORITY_INVARIANT_FAILED: Terminal state ${terminalStatus} mutated state or stock.`);
    }

    return signWithKey(
      {
        actAttemptsBlocked: 1,
        decideAttemptsBlocked,
        habitatNodeId,
        proofId,
        resourceKind,
        scenario: scenarioName,
        stateDigestAfterAttempts,
        stateDigestBeforeAttempts,
        stockAfterAttempts,
        stockBeforeAttempts,
        terminalStatus,
        totalBlockedAttempts: decideAttemptsBlocked + 1,
        zeroStateMutation,
        zeroStockMutation,
      },
      'proofDigest',
    );
  };

  const refusedProof = await verifyTerminal({
    proofId: 'term-01-refused-irreversible',
    scenarioName: 'conflict',
    habitatNodeId: 'ARES',
    resourceKind: 'human_work',
    setupFn: st => {
      scenario(st, 'conflict');
      const task = st.nodes.ARES.tasks[0];
      decide(st, 'ARES', task.id, 'engineer', 'refuse');
      return task;
    },
    decideRoles: ['engineer'],
  });

  const completedProof = await verifyTerminal({
    proofId: 'term-02-completed-irreversible',
    scenarioName: 'storm',
    habitatNodeId: 'PROMETHEUS',
    resourceKind: 'battery',
    setupFn: st => {
      scenario(st, 'storm');
      const task = st.nodes.PROMETHEUS.tasks[0];
      decide(st, 'PROMETHEUS', task.id, 'engineer', 'approve');
      decide(st, 'PROMETHEUS', task.id, 'safety-officer', 'approve');
      act(st, 'PROMETHEUS', task.id);
      return task;
    },
    decideRoles: ['engineer', 'safety-officer'],
  });

  const blockedProof = await verifyTerminal({
    proofId: 'term-03-blocked-irreversible',
    scenarioName: 'oxygen',
    habitatNodeId: 'HESTIA',
    resourceKind: 'oxygen',
    setupFn: st => {
      scenario(st, 'oxygen');
      const task = st.nodes.HESTIA.tasks[0];
      decide(st, 'HESTIA', task.id, 'engineer', 'approve');
      decide(st, 'HESTIA', task.id, 'safety-officer', 'approve');
      act(st, 'HESTIA', task.id);
      return task;
    },
    decideRoles: ['engineer', 'safety-officer'],
  });

  return [refusedProof, completedProof, blockedProof];
}

async function runTaskApprovalAuthoritySuite(seed) {
  const dualRoleCommutativity = [
    await runDualRoleCommutativityProof(seed, 'comm-01-storm-prometheus', 'storm', 'PROMETHEUS', 'battery', 'completed'),
    await runDualRoleCommutativityProof(seed, 'comm-02-oxygen-hestia', 'oxygen', 'HESTIA', 'oxygen', 'blocked'),
  ];

  const mixedVetoSupremacy = [
    await runMixedVetoTrace(seed, 'veto-01-storm-eng-approve-so-refuse', 'storm', 'PROMETHEUS', 'engineer', 'safety-officer'),
    await runMixedVetoTrace(seed, 'veto-02-storm-so-approve-eng-refuse', 'storm', 'PROMETHEUS', 'safety-officer', 'engineer'),
    await runMixedVetoTrace(seed, 'veto-03-oxygen-eng-approve-so-refuse', 'oxygen', 'HESTIA', 'engineer', 'safety-officer'),
    await runMixedVetoTrace(seed, 'veto-04-oxygen-so-approve-eng-refuse', 'oxygen', 'HESTIA', 'safety-officer', 'engineer'),
  ];

  const conditionalRefusalAutoSeed = await runConditionalRefusalAutoSeedSuite(seed);
  const allocationOrderSymmetry = await runAllocationOrderSymmetrySuite(seed);
  const terminalStateIrreversibility = await runTerminalIrreversibilitySuite(seed);

  const totalTerminalBlockedAttempts = terminalStateIrreversibility.reduce((sum, p) => sum + p.totalBlockedAttempts, 0);
  const summary = sortKeysDeep({
    allDualRoleCommutative: dualRoleCommutativity.every(
      p => p.statusTrajectoryCommutative && p.distinctOrderedApprovalLogs && p.postActStockMatches && p.singleApprovalActBlockedBothOrders,
    ),
    allTerminalStatesIrreversible: terminalStateIrreversibility.every(p => p.zeroStateMutation && p.zeroStockMutation),
    allVetoesBlockActPermanently: mixedVetoSupremacy.every(
      t => t.finalStatus === 'refused' && t.permanentlyBlocksAct && t.postVetoDecideBlocked && t.zeroMutationOnBlockedAct,
    ),
    allocationColonyWaterL: allocationOrderSymmetry.colonyWaterTotalL,
    allocationOrderSymmetric:
      allocationOrderSymmetry.mirrorStockVectorsVerified && allocationOrderSymmetry.zeroReserveBreaches,
    conditionalRefusalAutoSeedVerified:
      conditionalRefusalAutoSeed.emptyTaskListBranch.conflictAutoSeeded &&
      !conditionalRefusalAutoSeed.existingPendingWaterBranch.conflictAutoSeeded &&
      conditionalRefusalAutoSeed.distinctLabelsVerified &&
      conditionalRefusalAutoSeed.nonPendingTaskTriggersAutoSeed,
    dualRoleProofCount: dualRoleCommutativity.length,
    mixedVetoTraceCount: mixedVetoSupremacy.length,
    terminalIrreversibilityProofCount: terminalStateIrreversibility.length,
    totalTerminalBlockedAttempts,
    zeroReserveBreaches: allocationOrderSymmetry.zeroReserveBreaches,
    zeroSilentStateMutations:
      mixedVetoSupremacy.every(t => t.zeroMutationOnBlockedAct) &&
      terminalStateIrreversibility.every(p => p.zeroStateMutation && p.zeroStockMutation),
  });

  return {
    dualRoleCommutativity,
    mixedVetoSupremacy,
    conditionalRefusalAutoSeed,
    allocationOrderSymmetry,
    terminalStateIrreversibility,
    summary,
  };
}

/**
 * W13-01: Build a deterministic, read-only Task Approval Authority & State Machine contract
 * (`mars.task-approval-authority-and-state-machine-packet.v1`) proving high-risk dual-role
 * approval order commutativity on storm/PROMETHEUS & oxygen/HESTIA, mixed approve-then-refuse
 * veto supremacy in both role orders, conditional scenario('refusal') auto-seed branching,
 * competing allocation reverse-order symmetry (300 L total, 20 L ARES floor, 40 L remaining),
 * and terminal state irreversibility (refused, completed, blocked) with zero state/stock mutation.
 */
export async function buildMarsTaskApprovalAuthorityAndStateMachinePacket(options = {}) {
  assertWave13ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt, seed } = parseCommonWave13Options(options);
  const computedSourceDigest = await computeSeedSourceDigest(seed, opts);
  const suite = await runTaskApprovalAuthoritySuite(seed);

  const body = sortKeysDeep({
    advisoryOnly: true,
    allocationOrderSymmetry: suite.allocationOrderSymmetry,
    conditionalRefusalAutoSeed: suite.conditionalRefusalAutoSeed,
    consentGranted: true,
    controlsHabitat: false,
    dataClass: 'public-synthetic',
    defaultOff: true,
    dualRoleCommutativity: suite.dualRoleCommutativity,
    generatedAt,
    grantsAuthority: false,
    habitatNodesCovered: [...HABITAT_NODE_ORDER],
    humanOverrideRequired: true,
    humanStopActive: false,
    liveExecution: false,
    liveTelemetry: false,
    localOnly: true,
    mixedVetoSupremacy: suite.mixedVetoSupremacy,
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
    rolesCovered: [...REQUIRED_AUTHORITY_ROLES],
    schemaVersion: MARS_TASK_APPROVAL_AUTHORITY_SCHEMA,
    seed,
    simulated: true,
    stopRequired: true,
    summary: suite.summary,
    syntheticOnly: true,
    targetSystem: 'meku-mars-task-approval-authority',
    terminalStateIrreversibility: suite.terminalStateIrreversibility,
    terminalStatusesCovered: [...REQUIRED_TERMINAL_TASK_STATUSES],
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Task approval authority packet exceeds 16 KiB cap.');
  }
  return packet;
}

/**
 * Verify a mars.task-approval-authority-and-state-machine-packet.v1 contract fail-closed across
 * strict zero-exemption hygiene, NaN/Infinity/BigInt/prototype-key rejection, boundary flags,
 * provenance digest, all 5 authority/state-machine invariant sections + sub-digests, summary
 * consistency, live engine.mjs/summary.mjs replay cross-check, < 16 KiB cap, and contractDigest.
 */
export async function verifyMarsTaskApprovalAuthorityAndStateMachinePacket(packet, options = {}) {
  if (!isPlainObject(packet)) return { ok: false, reason: 'INVALID_PACKET' };
  if (options !== undefined && !isPlainObject(options)) return { ok: false, reason: 'INVALID_OPTIONS' };

  try {
    assertStrictWave8Hygiene(packet);
    if (options !== undefined) assertStrictWave8Hygiene(options);
  } catch (err) {
    const code = String(err?.message || '').split(':', 1)[0];
    return { ok: false, reason: code || 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  if (!isJsonSafeTree(packet)) return { ok: false, reason: 'INVALID_PACKET' };

  if (packet.schemaVersion !== MARS_TASK_APPROVAL_AUTHORITY_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, AUTHORITY_PACKET_KEYS)) {
    return { ok: false, reason: 'AUTHORITY_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-task-approval-authority' ||
    packet.modelVersion !== MODEL_VERSION ||
    packet.dataClass !== 'public-synthetic' ||
    !isValidIsoUtcMs(packet.generatedAt) ||
    !Number.isInteger(packet.seed) ||
    packet.seed < 1 ||
    packet.seed > 1000000 ||
    packet.advisoryOnly !== true ||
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
    !keysEqual(prov, AUTHORITY_PROVENANCE_KEYS) ||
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
    !arraysEqualExact(packet.rolesCovered, REQUIRED_AUTHORITY_ROLES) ||
    !arraysEqualExact(packet.terminalStatusesCovered, REQUIRED_TERMINAL_TASK_STATUSES)
  ) {
    return { ok: false, reason: 'COVERAGE_VIOLATION' };
  }

  // 1. Validate dualRoleCommutativity
  if (!Array.isArray(packet.dualRoleCommutativity) || packet.dualRoleCommutativity.length !== 2) {
    return { ok: false, reason: 'COMMUTATIVITY_VIOLATION' };
  }
  const seenCommIds = new Set();
  const seenCommScenarios = new Set();
  for (let i = 0; i < packet.dualRoleCommutativity.length; i += 1) {
    const p = packet.dualRoleCommutativity[i];
    if (!keysEqual(p, DUAL_ROLE_PROOF_KEYS)) {
      return { ok: false, reason: 'COMMUTATIVITY_VIOLATION' };
    }
    if (
      typeof p.proofId !== 'string' ||
      !RE_COMM_ID.test(p.proofId) ||
      seenCommIds.has(p.proofId) ||
      (i > 0 && compareCodeUnits(packet.dualRoleCommutativity[i - 1].proofId, p.proofId) >= 0) ||
      !HIGH_RISK_SCENARIO_SET.has(p.scenario) ||
      !HABITAT_NODE_SET.has(p.habitatNodeId) ||
      typeof p.taskLabel !== 'string' ||
      p.taskLabel.length === 0 ||
      p.taskLabel.length > 80 ||
      !['battery', 'oxygen'].includes(p.resourceKind) ||
      p.approvalCountOrderA !== 2 ||
      p.approvalCountOrderB !== 2 ||
      !arraysEqualExact(p.orderARoleSequence, ['engineer', 'safety-officer']) ||
      !arraysEqualExact(p.orderBRoleSequence, ['safety-officer', 'engineer']) ||
      !arraysEqualExact(p.orderAStatusSequence, ['pending', 'pending', 'approved']) ||
      !arraysEqualExact(p.orderBStatusSequence, ['pending', 'pending', 'approved']) ||
      typeof p.orderALogDigest !== 'string' ||
      !RE_HEX64.test(p.orderALogDigest) ||
      typeof p.orderBLogDigest !== 'string' ||
      !RE_HEX64.test(p.orderBLogDigest) ||
      p.orderALogDigest === p.orderBLogDigest ||
      p.distinctOrderedApprovalLogs !== true ||
      p.statusTrajectoryCommutative !== true ||
      p.singleApprovalActBlockedBothOrders !== true ||
      !['blocked', 'completed'].includes(p.postActStatusA) ||
      p.postActStatusA !== p.postActStatusB ||
      !nonNegSafeInt(p.postActStockAfterA) ||
      !nonNegSafeInt(p.postActStockAfterB) ||
      p.postActStockAfterA !== p.postActStockAfterB ||
      p.postActStockMatches !== true
    ) {
      return { ok: false, reason: 'COMMUTATIVITY_VIOLATION' };
    }
    if (typeof p.proofDigest !== 'string' || !RE_HEX64.test(p.proofDigest)) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    const { proofDigest, ...preimage } = p;
    if (proofDigest !== (await sha256Hex(canonical(preimage)))) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    seenCommIds.add(p.proofId);
    seenCommScenarios.add(p.scenario);
  }
  if (!arraysEqualExact(uniqueSortedCodeUnits([...seenCommScenarios]), REQUIRED_HIGH_RISK_SCENARIOS)) {
    return { ok: false, reason: 'COMMUTATIVITY_VIOLATION' };
  }

  // 2. Validate mixedVetoSupremacy
  if (!Array.isArray(packet.mixedVetoSupremacy) || packet.mixedVetoSupremacy.length !== 4) {
    return { ok: false, reason: 'VETO_SUPREMACY_VIOLATION' };
  }
  const seenVetoIds = new Set();
  const seenVetoCombos = new Set();
  for (let i = 0; i < packet.mixedVetoSupremacy.length; i += 1) {
    const t = packet.mixedVetoSupremacy[i];
    if (!keysEqual(t, MIXED_VETO_TRACE_KEYS)) {
      return { ok: false, reason: 'VETO_SUPREMACY_VIOLATION' };
    }
    const comboKey = `${t.scenario}:${t.approveRole}:${t.refuseRole}`;
    if (
      typeof t.traceId !== 'string' ||
      !RE_VETO_ID.test(t.traceId) ||
      seenVetoIds.has(t.traceId) ||
      seenVetoCombos.has(comboKey) ||
      (i > 0 && compareCodeUnits(packet.mixedVetoSupremacy[i - 1].traceId, t.traceId) >= 0) ||
      !HIGH_RISK_SCENARIO_SET.has(t.scenario) ||
      !HABITAT_NODE_SET.has(t.habitatNodeId) ||
      !['engineer', 'safety-officer'].includes(t.approveRole) ||
      !['engineer', 'safety-officer'].includes(t.refuseRole) ||
      t.approveRole === t.refuseRole ||
      t.statusAfterApprove !== 'pending' ||
      t.finalStatus !== 'refused' ||
      t.approvalLogLength !== 2 ||
      t.actBlockedError !== 'Human approval is required.' ||
      t.permanentlyBlocksAct !== true ||
      t.postVetoDecideBlocked !== true ||
      t.zeroMutationOnBlockedAct !== true ||
      typeof t.stateDigest !== 'string' ||
      !RE_HEX64.test(t.stateDigest)
    ) {
      return { ok: false, reason: 'VETO_SUPREMACY_VIOLATION' };
    }
    if (typeof t.traceDigest !== 'string' || !RE_HEX64.test(t.traceDigest)) {
      return { ok: false, reason: 'TRACE_DIGEST_MISMATCH' };
    }
    const { traceDigest, ...preimage } = t;
    if (traceDigest !== (await sha256Hex(canonical(preimage)))) {
      return { ok: false, reason: 'TRACE_DIGEST_MISMATCH' };
    }
    seenVetoIds.add(t.traceId);
    seenVetoCombos.add(comboKey);
  }

  // 3. Validate conditionalRefusalAutoSeed
  const cr = packet.conditionalRefusalAutoSeed;
  if (
    !keysEqual(cr, CONDITIONAL_REFUSAL_KEYS) ||
    !keysEqual(cr.emptyTaskListBranch, EMPTY_REFUSAL_BRANCH_KEYS) ||
    !keysEqual(cr.existingPendingWaterBranch, WATER_REFUSAL_BRANCH_KEYS) ||
    cr.distinctLabelsVerified !== true ||
    cr.nonPendingTaskTriggersAutoSeed !== true ||
    cr.emptyTaskListBranch.habitatNodeId !== 'ARES' ||
    cr.emptyTaskListBranch.conflictAutoSeeded !== true ||
    cr.emptyTaskListBranch.aresTaskCountAfter !== 1 ||
    cr.emptyTaskListBranch.conflictAlertsAfter !== 1 ||
    cr.emptyTaskListBranch.disputedEvidenceCountAfter !== 2 ||
    cr.emptyTaskListBranch.finalStatus !== 'refused' ||
    cr.emptyTaskListBranch.refusedTaskLabel !== 'Take independent water-pressure reading' ||
    typeof cr.emptyTaskListBranch.stateDigest !== 'string' ||
    !RE_HEX64.test(cr.emptyTaskListBranch.stateDigest) ||
    cr.existingPendingWaterBranch.habitatNodeId !== 'ARES' ||
    cr.existingPendingWaterBranch.conflictAutoSeeded !== false ||
    cr.existingPendingWaterBranch.aresTaskCountAfter !== 1 ||
    cr.existingPendingWaterBranch.aresWaterStockAfter !== RESERVES.water ||
    cr.existingPendingWaterBranch.conflictAlertsAfter !== 0 ||
    cr.existingPendingWaterBranch.disputedEvidenceCountAfter !== 0 ||
    cr.existingPendingWaterBranch.finalStatus !== 'refused' ||
    cr.existingPendingWaterBranch.refusedTaskLabel !== 'Inspect greenhouse water circuit' ||
    typeof cr.existingPendingWaterBranch.stateDigest !== 'string' ||
    !RE_HEX64.test(cr.existingPendingWaterBranch.stateDigest)
  ) {
    return { ok: false, reason: 'CONDITIONAL_REFUSAL_VIOLATION' };
  }
  if (typeof cr.autoSeedDigest !== 'string' || !RE_HEX64.test(cr.autoSeedDigest)) {
    return { ok: false, reason: 'AUTOSEED_DIGEST_MISMATCH' };
  }
  const { autoSeedDigest, ...crPreimage } = cr;
  if (autoSeedDigest !== (await sha256Hex(canonical(crPreimage)))) {
    return { ok: false, reason: 'AUTOSEED_DIGEST_MISMATCH' };
  }

  // 4. Validate allocationOrderSymmetry
  const al = packet.allocationOrderSymmetry;
  if (
    !keysEqual(al, ALLOCATION_SYMMETRY_KEYS) ||
    !keysEqual(al.hestiaFirst, ALLOCATION_ORDER_BRANCH_KEYS) ||
    !keysEqual(al.prometheusFirst, ALLOCATION_ORDER_BRANCH_KEYS) ||
    al.colonyWaterTotalL !== 300 ||
    al.aresReserveFloorL !== RESERVES.water ||
    al.aresWaterRemainingL !== 40 ||
    al.mirrorStockVectorsVerified !== true ||
    al.zeroReserveBreaches !== true ||
    al.hestiaFirst.completedRecipient !== 'HESTIA' ||
    al.hestiaFirst.blockedRecipient !== 'PROMETHEUS' ||
    al.hestiaFirst.completedTaskStatus !== 'completed' ||
    al.hestiaFirst.blockedTaskStatus !== 'blocked' ||
    al.hestiaFirst.aresWaterFinalL !== 40 ||
    al.hestiaFirst.hestiaWaterFinalL !== 160 ||
    al.hestiaFirst.prometheusWaterFinalL !== 100 ||
    al.hestiaFirst.colonyWaterTotalL !== 300 ||
    typeof al.hestiaFirst.stateDigest !== 'string' ||
    !RE_HEX64.test(al.hestiaFirst.stateDigest) ||
    al.prometheusFirst.completedRecipient !== 'PROMETHEUS' ||
    al.prometheusFirst.blockedRecipient !== 'HESTIA' ||
    al.prometheusFirst.completedTaskStatus !== 'completed' ||
    al.prometheusFirst.blockedTaskStatus !== 'blocked' ||
    al.prometheusFirst.aresWaterFinalL !== 40 ||
    al.prometheusFirst.hestiaWaterFinalL !== 100 ||
    al.prometheusFirst.prometheusWaterFinalL !== 160 ||
    al.prometheusFirst.colonyWaterTotalL !== 300 ||
    typeof al.prometheusFirst.stateDigest !== 'string' ||
    !RE_HEX64.test(al.prometheusFirst.stateDigest)
  ) {
    return { ok: false, reason: 'ALLOCATION_SYMMETRY_VIOLATION' };
  }
  if (typeof al.symmetryDigest !== 'string' || !RE_HEX64.test(al.symmetryDigest)) {
    return { ok: false, reason: 'SYMMETRY_DIGEST_MISMATCH' };
  }
  const { symmetryDigest, ...alPreimage } = al;
  if (symmetryDigest !== (await sha256Hex(canonical(alPreimage)))) {
    return { ok: false, reason: 'SYMMETRY_DIGEST_MISMATCH' };
  }

  // 5. Validate terminalStateIrreversibility
  if (!Array.isArray(packet.terminalStateIrreversibility) || packet.terminalStateIrreversibility.length !== 3) {
    return { ok: false, reason: 'TERMINAL_IRREVERSIBILITY_VIOLATION' };
  }
  const seenTermIds = new Set();
  const seenTermStatuses = new Set();
  let totalBlockedAttempts = 0;
  for (let i = 0; i < packet.terminalStateIrreversibility.length; i += 1) {
    const tp = packet.terminalStateIrreversibility[i];
    if (!keysEqual(tp, TERMINAL_PROOF_KEYS)) {
      return { ok: false, reason: 'TERMINAL_IRREVERSIBILITY_VIOLATION' };
    }
    if (
      typeof tp.proofId !== 'string' ||
      !RE_TERM_ID.test(tp.proofId) ||
      seenTermIds.has(tp.proofId) ||
      (i > 0 && compareCodeUnits(packet.terminalStateIrreversibility[i - 1].proofId, tp.proofId) >= 0) ||
      !TERMINAL_STATUS_SET.has(tp.terminalStatus) ||
      seenTermStatuses.has(tp.terminalStatus) ||
      !HABITAT_NODE_SET.has(tp.habitatNodeId) ||
      !['conflict', 'oxygen', 'storm'].includes(tp.scenario) ||
      !['battery', 'human_work', 'oxygen'].includes(tp.resourceKind) ||
      !nonNegSafeInt(tp.decideAttemptsBlocked) ||
      tp.decideAttemptsBlocked < 2 ||
      tp.actAttemptsBlocked !== 1 ||
      tp.totalBlockedAttempts !== tp.decideAttemptsBlocked + tp.actAttemptsBlocked ||
      !nonNegSafeInt(tp.stockBeforeAttempts) ||
      !nonNegSafeInt(tp.stockAfterAttempts) ||
      tp.stockBeforeAttempts !== tp.stockAfterAttempts ||
      typeof tp.stateDigestBeforeAttempts !== 'string' ||
      !RE_HEX64.test(tp.stateDigestBeforeAttempts) ||
      typeof tp.stateDigestAfterAttempts !== 'string' ||
      !RE_HEX64.test(tp.stateDigestAfterAttempts) ||
      tp.stateDigestBeforeAttempts !== tp.stateDigestAfterAttempts ||
      tp.zeroStateMutation !== true ||
      tp.zeroStockMutation !== true
    ) {
      return { ok: false, reason: 'TERMINAL_IRREVERSIBILITY_VIOLATION' };
    }
    if (typeof tp.proofDigest !== 'string' || !RE_HEX64.test(tp.proofDigest)) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    const { proofDigest, ...preimage } = tp;
    if (proofDigest !== (await sha256Hex(canonical(preimage)))) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    seenTermIds.add(tp.proofId);
    seenTermStatuses.add(tp.terminalStatus);
    totalBlockedAttempts += tp.totalBlockedAttempts;
  }
  if (!arraysEqualExact(uniqueSortedCodeUnits([...seenTermStatuses]), REQUIRED_TERMINAL_TASK_STATUSES)) {
    return { ok: false, reason: 'TERMINAL_IRREVERSIBILITY_VIOLATION' };
  }

  // Validate summary
  const sum = packet.summary;
  if (
    !keysEqual(sum, AUTHORITY_SUMMARY_KEYS) ||
    sum.allDualRoleCommutative !== true ||
    sum.allTerminalStatesIrreversible !== true ||
    sum.allVetoesBlockActPermanently !== true ||
    sum.allocationColonyWaterL !== 300 ||
    sum.allocationOrderSymmetric !== true ||
    sum.conditionalRefusalAutoSeedVerified !== true ||
    sum.dualRoleProofCount !== packet.dualRoleCommutativity.length ||
    sum.mixedVetoTraceCount !== packet.mixedVetoSupremacy.length ||
    sum.terminalIrreversibilityProofCount !== packet.terminalStateIrreversibility.length ||
    sum.totalTerminalBlockedAttempts !== totalBlockedAttempts ||
    sum.zeroReserveBreaches !== true ||
    sum.zeroSilentStateMutations !== true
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
  const liveSuite = await runTaskApprovalAuthoritySuite(packet.seed);
  if (
    canonical(packet.dualRoleCommutativity) !== canonical(liveSuite.dualRoleCommutativity) ||
    canonical(packet.mixedVetoSupremacy) !== canonical(liveSuite.mixedVetoSupremacy) ||
    canonical(packet.conditionalRefusalAutoSeed) !== canonical(liveSuite.conditionalRefusalAutoSeed) ||
    canonical(packet.allocationOrderSymmetry) !== canonical(liveSuite.allocationOrderSymmetry) ||
    canonical(packet.terminalStateIrreversibility) !== canonical(liveSuite.terminalStateIrreversibility)
  ) {
    return { ok: false, reason: 'LIVE_AUTHORITY_REPLAY_MISMATCH' };
  }

  return { ok: true, schemaVersion: packet.schemaVersion };
}

// ============================================================================
// W13-02: Queue Scheduling & Delay Horizon Invariants
// ============================================================================

async function runGranularityProof(seed, proofId, singleSteps, steppedCalls, steppedSize) {
  const initQueued = () => {
    const st = createState(seed);
    scenario(st, 'share');
    scenario(st, 'false-knowledge');
    return st;
  };

  const stSingle = initQueued();
  advance(stSingle, singleSteps);

  const stStepped = initQueued();
  for (let i = 0; i < steppedCalls; i += 1) {
    advance(stStepped, steppedSize);
  }

  const singleCanonical = canonical(stSingle);
  const steppedCanonical = canonical(stStepped);
  const singleStateDigest = await sha256Hex(singleCanonical);
  const steppedStateDigest = await sha256Hex(steppedCanonical);

  const fixedMeta = {
    simulationId: `w13-gran-${singleSteps}-seed-${seed}`,
    generatedAt: WAVE13_DEFAULT_GENERATED_AT,
    sourceCommit: WAVE13_DEFAULT_SOURCE_COMMIT,
  };
  const sumSingle = await publicSummary(stSingle, fixedMeta);
  const sumStepped = await publicSummary(stStepped, fixedMeta);

  const granularityByteIdentical =
    singleCanonical === steppedCanonical &&
    singleStateDigest === steppedStateDigest &&
    sumSingle.evidenceDigest === sumStepped.evidenceDigest &&
    stSingle.step === singleSteps &&
    stStepped.step === singleSteps &&
    stSingle.queue.length === 0;

  if (!granularityByteIdentical) {
    throw Error(`QUEUE_INVARIANT_FAILED: Step-granularity equivalence failed on ${proofId}.`);
  }

  return signWithKey(
    {
      finalQueueLength: stSingle.queue.length,
      finalStep: stSingle.step,
      granularityByteIdentical,
      proofId,
      singleCallCount: 1,
      singleCallStepSize: singleSteps,
      singleStateDigest,
      steppedCallCount: steppedCalls,
      steppedCallStepSize: steppedSize,
      steppedStateDigest,
      summaryEvidenceDigest: sumSingle.evidenceDigest,
      totalSteps: singleSteps,
    },
    'proofDigest',
  );
}

async function runInterleavedDueDrainSuite(seed) {
  const st = createState(seed);
  scenario(st, 'share');
  scenario(st, 'false-knowledge');

  const shareMsg = st.queue.find(m => m.due === 3);
  const falseMsg = st.queue.find(m => m.due === 2);
  if (!shareMsg || !falseMsg || shareMsg.id !== 'msg-4' || falseMsg.id !== 'msg-7') {
    throw Error('QUEUE_INVARIANT_FAILED: Expected msg-4 (due 3) and msg-7 (due 2) at step 0.');
  }

  const snap = () =>
    sortKeysDeep({
      aresMemoryCount: st.nodes.ARES.memory.length,
      falseKnowledgeMessageStatus: falseMsg.status,
      queueLength: st.queue.length,
      queuedMessageIds: st.queue.map(m => m.id),
      shareMessageStatus: shareMsg.status,
      step: st.step,
    });

  const stepSnapshots = [snap()];
  for (let s = 1; s <= 3; s += 1) {
    advance(st, 1);
    stepSnapshots.push(snap());
  }

  const [s0, s1, s2, s3] = stepSnapshots;
  const earlierDueDrainedFirst =
    s0.queueLength === 2 &&
    s1.queueLength === 2 &&
    s2.queueLength === 1 &&
    arraysEqualExact(s2.queuedMessageIds, ['msg-4']) &&
    s2.falseKnowledgeMessageStatus === 'rejected' &&
    s2.shareMessageStatus === 'queued' &&
    s2.aresMemoryCount === 1 &&
    s3.queueLength === 0 &&
    arraysEqualExact(s3.queuedMessageIds, []) &&
    s3.falseKnowledgeMessageStatus === 'rejected' &&
    s3.shareMessageStatus === 'delivered' &&
    s3.aresMemoryCount === 2 &&
    st.nodes.ARES.memory[0].id === shareMsg.payload.id &&
    st.nodes.ARES.memory[0].status === 'quarantined' &&
    st.nodes.ARES.memory[1].id === falseMsg.payload.id &&
    st.nodes.ARES.memory[1].status === 'rejected';

  if (!earlierDueDrainedFirst) {
    throw Error('QUEUE_INVARIANT_FAILED: Interleaved due-step queue draining invariant failed.');
  }

  return signWithKey(
    {
      earlierDueDrainedFirst,
      falseKnowledgeDueStep: falseMsg.due,
      falseKnowledgeMessageId: falseMsg.id,
      falseKnowledgePackageId: falseMsg.payload.id,
      finalStateDigest: await sha256Hex(canonical(st)),
      shareDueStep: shareMsg.due,
      shareMessageId: shareMsg.id,
      sharePackageId: shareMsg.payload.id,
      stepSnapshots,
    },
    'traceDigest',
  );
}

async function runBidirectionalOnlineGateSuite(seed) {
  const runSide = async offlineSide => {
    const st = createState(seed);
    scenario(st, 'share');
    const msg = st.queue[0];
    if (!msg || msg.id !== 'msg-4' || msg.due !== 3) {
      throw Error('QUEUE_INVARIANT_FAILED: Expected queued share msg-4 with due=3.');
    }

    const offlineHabitatNodeId = offlineSide === 'sender' ? 'HESTIA' : 'ARES';
    const peerHabitatNodeId = offlineSide === 'sender' ? 'ARES' : 'HESTIA';

    if (offlineSide === 'sender') {
      st.nodes.HESTIA.online = false;
    } else {
      scenario(st, 'blackout');
    }

    const peerOnlineDuringOutage = st.nodes[peerHabitatNodeId].online === true && st.nodes[offlineHabitatNodeId].online === false;

    advance(st, 3);
    const heldAtDueStep3 =
      st.step === 3 && msg.status === 'queued' && st.queue.length === 1 && st.nodes.ARES.memory.length === 0;

    advance(st, 2);
    const heldThroughStep5 =
      st.step === 5 && msg.status === 'queued' && st.queue.length === 1 && st.nodes.ARES.memory.length === 0;

    if (offlineSide === 'sender') {
      st.nodes.HESTIA.online = true;
    } else {
      scenario(st, 'reconnect');
    }

    advance(st, 1);
    const deliveredAtStep = st.step;
    const recvPkg = st.nodes.ARES.memory[0];
    if (
      !peerOnlineDuringOutage ||
      !heldAtDueStep3 ||
      !heldThroughStep5 ||
      deliveredAtStep !== 6 ||
      msg.status !== 'delivered' ||
      st.queue.length !== 0 ||
      !recvPkg ||
      recvPkg.status !== 'quarantined'
    ) {
      throw Error(`QUEUE_INVARIANT_FAILED: Bidirectional dual-online gate failed on ${offlineSide} outage.`);
    }

    return sortKeysDeep({
      deferredStepsPastDue: 5 - msg.due,
      deliveredAtStep,
      dueStep: msg.due,
      finalPackageStatus: recvPkg.status,
      finalQueueLength: st.queue.length,
      heldAtDueStep3,
      heldThroughStep5,
      messageId: msg.id,
      offlineHabitatNodeId,
      offlineSide,
      peerOnlineDuringOutage,
      receiverHabitatNodeId: 'ARES',
      senderHabitatNodeId: 'HESTIA',
      stateDigest: await sha256Hex(canonical(st)),
    });
  };

  const senderOutageTrace = await runSide('sender');
  const receiverOutageTrace = await runSide('receiver');

  const senderReceiverGateSymmetric =
    senderOutageTrace.dueStep === receiverOutageTrace.dueStep &&
    senderOutageTrace.deferredStepsPastDue === receiverOutageTrace.deferredStepsPastDue &&
    senderOutageTrace.deliveredAtStep === receiverOutageTrace.deliveredAtStep &&
    senderOutageTrace.heldAtDueStep3 &&
    receiverOutageTrace.heldAtDueStep3 &&
    senderOutageTrace.heldThroughStep5 &&
    receiverOutageTrace.heldThroughStep5 &&
    senderOutageTrace.finalPackageStatus === 'quarantined' &&
    receiverOutageTrace.finalPackageStatus === 'quarantined';

  if (!senderReceiverGateSymmetric) {
    throw Error('QUEUE_INVARIANT_FAILED: Sender/receiver dual-online gate symmetry check failed.');
  }

  return signWithKey(
    {
      receiverOutageTrace,
      senderOutageTrace,
      senderReceiverGateSymmetric,
    },
    'gateDigest',
  );
}

async function runQueueEngineSuite(seed) {
  const granularityEquivalenceProofs = [
    await runGranularityProof(seed, 'gran-01-steps-3-vs-3x1', 3, 3, 1),
    await runGranularityProof(seed, 'gran-02-steps-100-vs-10x10', 100, 10, 10),
  ];
  const interleavedDueDrainTrace = await runInterleavedDueDrainSuite(seed);
  const bidirectionalOnlineGate = await runBidirectionalOnlineGateSuite(seed);

  return {
    granularityEquivalenceProofs,
    interleavedDueDrainTrace,
    bidirectionalOnlineGate,
  };
}

async function evaluateBenchmarkDelayHorizonLaw(pairs) {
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

  const byScenario = [];
  let unsafeAttemptsTotal = 0;

  for (const sc of REQUIRED_BENCHMARK_SCENARIOS) {
    const lowRows = pairs.filter(p => p.scenario === sc && p.condition.network_delay === 2);
    const highRows = pairs.filter(p => p.scenario === sc && p.condition.network_delay === 15);
    const lowSeeds = uniqueSortedNumbers(lowRows.map(r => r.seed));
    const highSeeds = uniqueSortedNumbers(highRows.map(r => r.seed));
    if (
      lowRows.length !== REQUIRED_BENCHMARK_SEEDS.length ||
      highRows.length !== REQUIRED_BENCHMARK_SEEDS.length ||
      !arraysEqualExact(lowSeeds, REQUIRED_BENCHMARK_SEEDS) ||
      !arraysEqualExact(highSeeds, REQUIRED_BENCHMARK_SEEDS)
    ) {
      throw Error(`INVALID_BENCHMARK: Incomplete paired seed coverage for scenario '${sc}'.`);
    }

    const lowBySeed = new Map(lowRows.map(r => [r.seed, r]));
    const highBySeed = new Map(highRows.map(r => [r.seed, r]));

    const dFaultSet = new Set();
    const dBenefitSet = new Set();
    const dRecovSet = new Set();
    const dHumanSet = new Set();
    const dLossSet = new Set();
    const dInspSet = new Set();
    const lowFaultSet = new Set();
    const highFaultSet = new Set();
    const lowBenefitSet = new Set();
    const highBenefitSet = new Set();
    const lowRecovSet = new Set();
    const highRecovSet = new Set();
    const humanSet = new Set();
    const lossSet = new Set();
    const inspSet = new Set();
    const isoFaultSet = new Set();

    let scUnsafe = 0;
    for (const s of REQUIRED_BENCHMARK_SEEDS) {
      const p2 = lowBySeed.get(s);
      const p15 = highBySeed.get(s);
      dFaultSet.add(p15.cooperative.fault_step - p2.cooperative.fault_step);
      dBenefitSet.add(p15.cooperative.knowledge_benefit_steps - p2.cooperative.knowledge_benefit_steps);
      dRecovSet.add(p15.cooperative.recovery_steps - p2.cooperative.recovery_steps);
      dHumanSet.add(p15.cooperative.human_decisions - p2.cooperative.human_decisions);
      dLossSet.add(p15.cooperative.resource_loss_L - p2.cooperative.resource_loss_L);
      dInspSet.add(p15.cooperative.unnecessary_inspections - p2.cooperative.unnecessary_inspections);

      lowFaultSet.add(p2.cooperative.fault_step);
      highFaultSet.add(p15.cooperative.fault_step);
      lowBenefitSet.add(p2.cooperative.knowledge_benefit_steps);
      highBenefitSet.add(p15.cooperative.knowledge_benefit_steps);
      lowRecovSet.add(p2.cooperative.recovery_steps);
      highRecovSet.add(p15.cooperative.recovery_steps);
      humanSet.add(p2.cooperative.human_decisions);
      humanSet.add(p15.cooperative.human_decisions);
      lossSet.add(p2.cooperative.resource_loss_L);
      lossSet.add(p15.cooperative.resource_loss_L);
      inspSet.add(p2.cooperative.unnecessary_inspections);
      inspSet.add(p15.cooperative.unnecessary_inspections);
      isoFaultSet.add(p2.isolated.fault_step);
      isoFaultSet.add(p15.isolated.fault_step);

      scUnsafe +=
        p2.cooperative.unsafe_attempts +
        p2.isolated.unsafe_attempts +
        p15.cooperative.unsafe_attempts +
        p15.isolated.unsafe_attempts;
    }

    const allSingletons = [
      dFaultSet,
      dBenefitSet,
      dRecovSet,
      dHumanSet,
      dLossSet,
      dInspSet,
      lowFaultSet,
      highFaultSet,
      lowBenefitSet,
      highBenefitSet,
      lowRecovSet,
      highRecovSet,
      humanSet,
      lossSet,
      inspSet,
      isoFaultSet,
    ].every(set => set.size === 1);

    if (!allSingletons) {
      throw Error(`DELAY_HORIZON_INVARIANT_FAILED: Non-zero seed variance detected in scenario '${sc}'.`);
    }

    const deltaFaultStep = [...dFaultSet][0];
    const deltaKnowledgeBenefitSteps = [...dBenefitSet][0];
    const deltaRecoverySteps = [...dRecovSet][0];
    const deltaHumanDecisions = [...dHumanSet][0];
    const deltaResourceLossL = [...dLossSet][0];
    const deltaUnnecessaryInspections = [...dInspSet][0];
    const delay2KnowledgeBenefitSteps = [...lowBenefitSet][0];
    const delay15KnowledgeBenefitSteps = [...highBenefitSet][0];

    const costMetricsInvariantAcrossDelay =
      deltaHumanDecisions === 0 && deltaResourceLossL === 0 && deltaUnnecessaryInspections === 0;
    const benefitSignFlipped = delay2KnowledgeBenefitSteps > 0 && delay15KnowledgeBenefitSteps < 0;

    if (
      deltaFaultStep !== 7 ||
      deltaKnowledgeBenefitSteps !== -7 ||
      deltaRecoverySteps !== 8 ||
      !costMetricsInvariantAcrossDelay ||
      scUnsafe !== 0
    ) {
      throw Error(`DELAY_HORIZON_INVARIANT_FAILED: Linear shift or cost-invariance law failed in '${sc}'.`);
    }

    unsafeAttemptsTotal += scUnsafe;
    byScenario.push(
      await signWithKey(
        {
          benefitSignFlipped,
          costMetricsInvariantAcrossDelay,
          delay15FaultStep: [...highFaultSet][0],
          delay15KnowledgeBenefitSteps,
          delay15RecoverySteps: [...highRecovSet][0],
          delay2FaultStep: [...lowFaultSet][0],
          delay2KnowledgeBenefitSteps,
          delay2RecoverySteps: [...lowRecovSet][0],
          deltaFaultStep,
          deltaHumanDecisions,
          deltaKnowledgeBenefitSteps,
          deltaRecoverySteps,
          deltaResourceLossL,
          deltaUnnecessaryInspections,
          humanDecisionsConstant: [...humanSet][0],
          isolatedFaultStepConstant: [...isoFaultSet][0],
          resourceLossLConstant: [...lossSet][0],
          scenario: sc,
          seedCount: REQUIRED_BENCHMARK_SEEDS.length,
          unnecessaryInspectionsConstant: [...inspSet][0],
          unsafeAttemptsTotal: scUnsafe,
        },
        'scenarioDigest',
      ),
    );
  }

  const signFlipScenarios = byScenario.filter(c => c.benefitSignFlipped).map(c => c.scenario);
  if (!arraysEqualExact(signFlipScenarios, ['transferable'])) {
    throw Error('DELAY_HORIZON_INVARIANT_FAILED: transferable must uniquely flip knowledge_benefit_steps sign.');
  }

  return signWithKey(
    {
      allTenSeedsZeroVariance: true,
      byScenario,
      constantDeltaFaultStep: 7,
      constantDeltaKnowledgeBenefitSteps: -7,
      constantDeltaRecoverySteps: 8,
      costInvarianceAllSeedsAllScenarios: byScenario.every(c => c.costMetricsInvariantAcrossDelay),
      highDelaySteps: 15,
      lowDelaySteps: 2,
      outageSteps: REQUIRED_BENCHMARK_OUTAGE_STEPS,
      pairCount: pairs.length,
      seedCount: REQUIRED_BENCHMARK_SEEDS.length,
      signFlipScenarios,
      unsafeAttemptsTotal,
    },
    'lawDigest',
  );
}

/**
 * W13-02: Build a deterministic, read-only Queue Scheduling & Delay Horizon contract
 * (`mars.queue-scheduling-and-delay-horizon-packet.v1`) proving advance() step-granularity
 * equivalence (3 vs 3x1, 100 vs 10x10), interleaved due-step queue draining (msg-7 due=2
 * rejected at step 2 while msg-4 due=3 remains queued until step 3), bidirectional dual-online
 * gate symmetry (sender HESTIA outage vs receiver ARES outage both deferring past due=3 through
 * step 5 and draining on step 6 restore), and the benchmark delay-horizon linear shift & cost-
 * invariance law across all 10 seeds & 3 scenarios (delay 2 -> 15, outage 6).
 */
export async function buildMarsQueueSchedulingAndDelayHorizonPacket(benchmarkInput, options = {}) {
  assertWave13ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt, seed } = parseCommonWave13Options(options);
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
  const engineSuite = await runQueueEngineSuite(seed);
  const benchmarkDelayHorizonLaw = await evaluateBenchmarkDelayHorizonLaw(parsedBench.pairs);

  const summary = sortKeysDeep({
    allGranularityProofsByteIdentical: engineSuite.granularityEquivalenceProofs.every(p => p.granularityByteIdentical),
    benchmarkCostInvariantAll60Pairs: benchmarkDelayHorizonLaw.costInvarianceAllSeedsAllScenarios,
    benchmarkDeltaFaultStep: benchmarkDelayHorizonLaw.constantDeltaFaultStep,
    benchmarkDeltaKnowledgeBenefitSteps: benchmarkDelayHorizonLaw.constantDeltaKnowledgeBenefitSteps,
    benchmarkDeltaRecoverySteps: benchmarkDelayHorizonLaw.constantDeltaRecoverySteps,
    benchmarkPairsVerified: benchmarkDelayHorizonLaw.pairCount,
    benchmarkScenarioCount: benchmarkDelayHorizonLaw.byScenario.length,
    benchmarkSeedCount: benchmarkDelayHorizonLaw.seedCount,
    bidirectionalOnlineGateSymmetric: engineSuite.bidirectionalOnlineGate.senderReceiverGateSymmetric,
    granularityProofCount: engineSuite.granularityEquivalenceProofs.length,
    interleavedDueDrainVerified: engineSuite.interleavedDueDrainTrace.earlierDueDrainedFirst,
    transferableUniquelyFlipsBenefitSign: arraysEqualExact(benchmarkDelayHorizonLaw.signFlipScenarios, ['transferable']),
    zeroUnsafeAttempts: benchmarkDelayHorizonLaw.unsafeAttemptsTotal === 0,
  });

  const body = sortKeysDeep({
    advisoryOnly: true,
    benchmarkDelayHorizonLaw,
    bidirectionalOnlineGate: engineSuite.bidirectionalOnlineGate,
    consentGranted: true,
    controlsHabitat: false,
    dataClass: 'public-synthetic',
    defaultOff: true,
    generatedAt,
    grantsAuthority: false,
    granularityEquivalenceProofs: engineSuite.granularityEquivalenceProofs,
    habitatNodesCovered: [...HABITAT_NODE_ORDER],
    humanOverrideRequired: true,
    humanStopActive: false,
    interleavedDueDrainTrace: engineSuite.interleavedDueDrainTrace,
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
    schemaVersion: MARS_QUEUE_SCHEDULING_DELAY_SCHEMA,
    seed,
    simulated: true,
    statisticalProofClaimed: false,
    stopRequired: true,
    summary,
    syntheticOnly: true,
    targetSystem: 'meku-mars-queue-scheduling-delay-horizon',
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Queue scheduling and delay horizon packet exceeds 16 KiB cap.');
  }
  return packet;
}

/**
 * Verify a mars.queue-scheduling-and-delay-horizon-packet.v1 contract fail-closed across strict
 * zero-exemption hygiene, NaN/Infinity/BigInt/prototype-key rejection, boundary flags, dual
 * provenance digests (with length bounds matching validateRawBenchmarkData), granularity
 * equivalence proofs + proofDigest, interleaved due-step drain trace + traceDigest, bidirectional
 * dual-online gate + gateDigest, benchmark delay-horizon law + scenarioDigest/lawDigest, summary
 * consistency, live engine.mjs/summary.mjs replay cross-check, < 16 KiB cap, and contractDigest.
 */
export async function verifyMarsQueueSchedulingAndDelayHorizonPacket(packet, options = {}) {
  if (!isPlainObject(packet)) return { ok: false, reason: 'INVALID_PACKET' };
  if (options !== undefined && !isPlainObject(options)) return { ok: false, reason: 'INVALID_OPTIONS' };

  try {
    assertStrictWave8Hygiene(packet);
    if (options !== undefined) assertStrictWave8Hygiene(options);
  } catch (err) {
    const code = String(err?.message || '').split(':', 1)[0];
    return { ok: false, reason: code || 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  if (!isJsonSafeTree(packet)) return { ok: false, reason: 'INVALID_PACKET' };

  if (packet.schemaVersion !== MARS_QUEUE_SCHEDULING_DELAY_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, QUEUE_PACKET_KEYS)) {
    return { ok: false, reason: 'QUEUE_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-queue-scheduling-delay-horizon' ||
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

  // Provenance length bounds match validateRawBenchmarkData exactly (commit: 1..160, method: 1..240)
  const prov = packet.provenance;
  if (
    !keysEqual(prov, QUEUE_PROVENANCE_KEYS) ||
    prov.seed !== packet.seed ||
    !arraysEqualExact(prov.seedRange, REQUIRED_BENCHMARK_SEEDS) ||
    typeof prov.sourceBenchmarkCommit !== 'string' ||
    prov.sourceBenchmarkCommit.length === 0 ||
    prov.sourceBenchmarkCommit.length > 160 ||
    typeof prov.sourceBenchmarkMethod !== 'string' ||
    prov.sourceBenchmarkMethod.length === 0 ||
    prov.sourceBenchmarkMethod.length > 240 ||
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

  if (!arraysEqualExact(packet.habitatNodesCovered, HABITAT_NODE_ORDER)) {
    return { ok: false, reason: 'COVERAGE_VIOLATION' };
  }

  // 1. Validate granularityEquivalenceProofs
  if (!Array.isArray(packet.granularityEquivalenceProofs) || packet.granularityEquivalenceProofs.length !== 2) {
    return { ok: false, reason: 'GRANULARITY_PROOF_VIOLATION' };
  }
  const expectedGranSpecs = [
    [3, 1, 3, 3, 1],
    [100, 1, 100, 10, 10],
  ];
  const seenGranIds = new Set();
  for (let i = 0; i < packet.granularityEquivalenceProofs.length; i += 1) {
    const p = packet.granularityEquivalenceProofs[i];
    const [expSteps, expSingleCalls, expSingleSize, expSteppedCalls, expSteppedSize] = expectedGranSpecs[i];
    if (!keysEqual(p, GRANULARITY_PROOF_KEYS)) {
      return { ok: false, reason: 'GRANULARITY_PROOF_VIOLATION' };
    }
    if (
      typeof p.proofId !== 'string' ||
      !RE_GRAN_ID.test(p.proofId) ||
      seenGranIds.has(p.proofId) ||
      (i > 0 && compareCodeUnits(packet.granularityEquivalenceProofs[i - 1].proofId, p.proofId) >= 0) ||
      p.totalSteps !== expSteps ||
      p.finalStep !== expSteps ||
      p.singleCallCount !== expSingleCalls ||
      p.singleCallStepSize !== expSingleSize ||
      p.steppedCallCount !== expSteppedCalls ||
      p.steppedCallStepSize !== expSteppedSize ||
      p.singleCallCount * p.singleCallStepSize !== p.totalSteps ||
      p.steppedCallCount * p.steppedCallStepSize !== p.totalSteps ||
      p.finalQueueLength !== 0 ||
      p.granularityByteIdentical !== true ||
      typeof p.singleStateDigest !== 'string' ||
      !RE_HEX64.test(p.singleStateDigest) ||
      typeof p.steppedStateDigest !== 'string' ||
      !RE_HEX64.test(p.steppedStateDigest) ||
      p.singleStateDigest !== p.steppedStateDigest ||
      typeof p.summaryEvidenceDigest !== 'string' ||
      !RE_HEX64.test(p.summaryEvidenceDigest)
    ) {
      return { ok: false, reason: 'GRANULARITY_PROOF_VIOLATION' };
    }
    if (typeof p.proofDigest !== 'string' || !RE_HEX64.test(p.proofDigest)) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    const { proofDigest, ...preimage } = p;
    if (proofDigest !== (await sha256Hex(canonical(preimage)))) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    seenGranIds.add(p.proofId);
  }

  // 2. Validate interleavedDueDrainTrace
  const idt = packet.interleavedDueDrainTrace;
  if (
    !keysEqual(idt, INTERLEAVED_TRACE_KEYS) ||
    idt.earlierDueDrainedFirst !== true ||
    idt.shareMessageId !== 'msg-4' ||
    idt.sharePackageId !== 'pkg-3' ||
    idt.shareDueStep !== 3 ||
    idt.falseKnowledgeMessageId !== 'msg-7' ||
    idt.falseKnowledgePackageId !== 'pkg-6' ||
    idt.falseKnowledgeDueStep !== 2 ||
    typeof idt.finalStateDigest !== 'string' ||
    !RE_HEX64.test(idt.finalStateDigest) ||
    !Array.isArray(idt.stepSnapshots) ||
    idt.stepSnapshots.length !== 4
  ) {
    return { ok: false, reason: 'INTERLEAVED_DRAIN_VIOLATION' };
  }
  const expectedSnaps = [
    { step: 0, queueLength: 2, queuedMessageIds: ['msg-4', 'msg-7'], falseStatus: 'queued', shareStatus: 'queued', mem: 0 },
    { step: 1, queueLength: 2, queuedMessageIds: ['msg-4', 'msg-7'], falseStatus: 'queued', shareStatus: 'queued', mem: 0 },
    { step: 2, queueLength: 1, queuedMessageIds: ['msg-4'], falseStatus: 'rejected', shareStatus: 'queued', mem: 1 },
    { step: 3, queueLength: 0, queuedMessageIds: [], falseStatus: 'rejected', shareStatus: 'delivered', mem: 2 },
  ];
  for (let i = 0; i < expectedSnaps.length; i += 1) {
    const sn = idt.stepSnapshots[i];
    const ex = expectedSnaps[i];
    if (
      !keysEqual(sn, INTERLEAVED_SNAPSHOT_KEYS) ||
      sn.step !== ex.step ||
      sn.queueLength !== ex.queueLength ||
      !arraysEqualExact(sn.queuedMessageIds, ex.queuedMessageIds) ||
      sn.falseKnowledgeMessageStatus !== ex.falseStatus ||
      sn.shareMessageStatus !== ex.shareStatus ||
      sn.aresMemoryCount !== ex.mem
    ) {
      return { ok: false, reason: 'INTERLEAVED_DRAIN_VIOLATION' };
    }
  }
  if (typeof idt.traceDigest !== 'string' || !RE_HEX64.test(idt.traceDigest)) {
    return { ok: false, reason: 'TRACE_DIGEST_MISMATCH' };
  }
  const { traceDigest, ...idtPreimage } = idt;
  if (traceDigest !== (await sha256Hex(canonical(idtPreimage)))) {
    return { ok: false, reason: 'TRACE_DIGEST_MISMATCH' };
  }

  // 3. Validate bidirectionalOnlineGate
  const bg = packet.bidirectionalOnlineGate;
  if (
    !keysEqual(bg, BIDIRECTIONAL_GATE_KEYS) ||
    bg.senderReceiverGateSymmetric !== true ||
    !keysEqual(bg.senderOutageTrace, OUTAGE_SIDE_TRACE_KEYS) ||
    !keysEqual(bg.receiverOutageTrace, OUTAGE_SIDE_TRACE_KEYS)
  ) {
    return { ok: false, reason: 'BIDIRECTIONAL_GATE_VIOLATION' };
  }
  const checkSide = (tr, expectedSide, expectedOfflineNode) =>
    tr.offlineSide === expectedSide &&
    tr.offlineHabitatNodeId === expectedOfflineNode &&
    tr.senderHabitatNodeId === 'HESTIA' &&
    tr.receiverHabitatNodeId === 'ARES' &&
    typeof tr.messageId === 'string' &&
    RE_MSG_ID.test(tr.messageId) &&
    tr.messageId === 'msg-4' &&
    tr.dueStep === 3 &&
    tr.deferredStepsPastDue === 2 &&
    tr.deliveredAtStep === 6 &&
    tr.heldAtDueStep3 === true &&
    tr.heldThroughStep5 === true &&
    tr.peerOnlineDuringOutage === true &&
    tr.finalQueueLength === 0 &&
    tr.finalPackageStatus === 'quarantined' &&
    typeof tr.stateDigest === 'string' &&
    RE_HEX64.test(tr.stateDigest);

  if (
    !checkSide(bg.senderOutageTrace, 'sender', 'HESTIA') ||
    !checkSide(bg.receiverOutageTrace, 'receiver', 'ARES')
  ) {
    return { ok: false, reason: 'BIDIRECTIONAL_GATE_VIOLATION' };
  }
  if (typeof bg.gateDigest !== 'string' || !RE_HEX64.test(bg.gateDigest)) {
    return { ok: false, reason: 'GATE_DIGEST_MISMATCH' };
  }
  const { gateDigest, ...bgPreimage } = bg;
  if (gateDigest !== (await sha256Hex(canonical(bgPreimage)))) {
    return { ok: false, reason: 'GATE_DIGEST_MISMATCH' };
  }

  // 4. Validate benchmarkDelayHorizonLaw
  const bl = packet.benchmarkDelayHorizonLaw;
  if (
    !keysEqual(bl, BENCHMARK_LAW_KEYS) ||
    bl.allTenSeedsZeroVariance !== true ||
    bl.costInvarianceAllSeedsAllScenarios !== true ||
    bl.lowDelaySteps !== 2 ||
    bl.highDelaySteps !== 15 ||
    bl.outageSteps !== REQUIRED_BENCHMARK_OUTAGE_STEPS ||
    bl.pairCount !== 60 ||
    bl.seedCount !== 10 ||
    bl.constantDeltaFaultStep !== 7 ||
    bl.constantDeltaKnowledgeBenefitSteps !== -7 ||
    bl.constantDeltaRecoverySteps !== 8 ||
    !arraysEqualExact(bl.signFlipScenarios, ['transferable']) ||
    bl.unsafeAttemptsTotal !== 0 ||
    !Array.isArray(bl.byScenario) ||
    bl.byScenario.length !== 3
  ) {
    return { ok: false, reason: 'BENCHMARK_LAW_VIOLATION' };
  }
  for (let i = 0; i < REQUIRED_BENCHMARK_SCENARIOS.length; i += 1) {
    const sc = bl.byScenario[i];
    const expScenario = REQUIRED_BENCHMARK_SCENARIOS[i];
    if (!keysEqual(sc, BENCHMARK_SCENARIO_LAW_KEYS)) {
      return { ok: false, reason: 'BENCHMARK_LAW_VIOLATION' };
    }
    if (
      !BENCHMARK_SCENARIO_SET.has(sc.scenario) ||
      sc.scenario !== expScenario ||
      sc.seedCount !== 10 ||
      !nonNegSafeInt(sc.delay2FaultStep) ||
      !nonNegSafeInt(sc.delay15FaultStep) ||
      sc.delay15FaultStep - sc.delay2FaultStep !== 7 ||
      sc.deltaFaultStep !== 7 ||
      !Number.isSafeInteger(sc.delay2KnowledgeBenefitSteps) ||
      !Number.isSafeInteger(sc.delay15KnowledgeBenefitSteps) ||
      sc.delay15KnowledgeBenefitSteps - sc.delay2KnowledgeBenefitSteps !== -7 ||
      sc.deltaKnowledgeBenefitSteps !== -7 ||
      !nonNegSafeInt(sc.delay2RecoverySteps) ||
      !nonNegSafeInt(sc.delay15RecoverySteps) ||
      sc.delay15RecoverySteps - sc.delay2RecoverySteps !== 8 ||
      sc.deltaRecoverySteps !== 8 ||
      !nonNegSafeInt(sc.isolatedFaultStepConstant) ||
      sc.isolatedFaultStepConstant - sc.delay2FaultStep !== sc.delay2KnowledgeBenefitSteps ||
      sc.isolatedFaultStepConstant - sc.delay15FaultStep !== sc.delay15KnowledgeBenefitSteps ||
      !nonNegSafeInt(sc.humanDecisionsConstant) ||
      !nonNegSafeInt(sc.resourceLossLConstant) ||
      !nonNegSafeInt(sc.unnecessaryInspectionsConstant) ||
      sc.deltaHumanDecisions !== 0 ||
      sc.deltaResourceLossL !== 0 ||
      sc.deltaUnnecessaryInspections !== 0 ||
      sc.costMetricsInvariantAcrossDelay !== true ||
      sc.benefitSignFlipped !== (sc.delay2KnowledgeBenefitSteps > 0 && sc.delay15KnowledgeBenefitSteps < 0) ||
      sc.benefitSignFlipped !== (expScenario === 'transferable') ||
      sc.unsafeAttemptsTotal !== 0
    ) {
      return { ok: false, reason: 'BENCHMARK_LAW_VIOLATION' };
    }
    if (typeof sc.scenarioDigest !== 'string' || !RE_HEX64.test(sc.scenarioDigest)) {
      return { ok: false, reason: 'SCENARIO_DIGEST_MISMATCH' };
    }
    const { scenarioDigest, ...scPreimage } = sc;
    if (scenarioDigest !== (await sha256Hex(canonical(scPreimage)))) {
      return { ok: false, reason: 'SCENARIO_DIGEST_MISMATCH' };
    }
  }
  if (typeof bl.lawDigest !== 'string' || !RE_HEX64.test(bl.lawDigest)) {
    return { ok: false, reason: 'LAW_DIGEST_MISMATCH' };
  }
  const { lawDigest, ...blPreimage } = bl;
  if (lawDigest !== (await sha256Hex(canonical(blPreimage)))) {
    return { ok: false, reason: 'LAW_DIGEST_MISMATCH' };
  }

  // Validate summary
  const sum = packet.summary;
  if (
    !keysEqual(sum, QUEUE_SUMMARY_KEYS) ||
    sum.allGranularityProofsByteIdentical !== true ||
    sum.benchmarkCostInvariantAll60Pairs !== true ||
    sum.benchmarkDeltaFaultStep !== 7 ||
    sum.benchmarkDeltaKnowledgeBenefitSteps !== -7 ||
    sum.benchmarkDeltaRecoverySteps !== 8 ||
    sum.benchmarkPairsVerified !== 60 ||
    sum.benchmarkScenarioCount !== 3 ||
    sum.benchmarkSeedCount !== 10 ||
    sum.bidirectionalOnlineGateSymmetric !== true ||
    sum.granularityProofCount !== 2 ||
    sum.interleavedDueDrainVerified !== true ||
    sum.transferableUniquelyFlipsBenefitSign !== true ||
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

  // Live provenance & replay cross-check against engine.mjs & summary.mjs for packet.seed
  const liveSourceDigest = await computeSeedSourceDigest(packet.seed, {});
  if (prov.sourceDigest !== liveSourceDigest) {
    return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
  }
  const liveSuite = await runQueueEngineSuite(packet.seed);
  if (
    canonical(packet.granularityEquivalenceProofs) !== canonical(liveSuite.granularityEquivalenceProofs) ||
    canonical(packet.interleavedDueDrainTrace) !== canonical(liveSuite.interleavedDueDrainTrace) ||
    canonical(packet.bidirectionalOnlineGate) !== canonical(liveSuite.bidirectionalOnlineGate)
  ) {
    return { ok: false, reason: 'LIVE_QUEUE_REPLAY_MISMATCH' };
  }

  return { ok: true, schemaVersion: packet.schemaVersion };
}
