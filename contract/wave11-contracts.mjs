// MEKU MARS Wave 11 read-only deterministic contract builders & fail-closed verifiers
// (zero-dependency ES module; browser Web Crypto + Node 22 compatible):
//   1. W11-01: buildMarsFailClosedGuardRejectionPacket / verifyMarsFailClosedGuardRejectionPacket
//              -> mars.fail-closed-guard-rejection-packet.v1 (contract/fail-closed-guard-rejection-packet.json)
//   2. W11-02: buildMarsCooperativeCostEfficiencyPacket / verifyMarsCooperativeCostEfficiencyPacket
//              -> mars.cooperative-cost-efficiency-packet.v1 (contract/cooperative-cost-efficiency-packet.json)
// Purely synthetic, read-only, non-commercial, offline-deterministic, zero-exemption hygiene,
// code-unit sorted canonical JSON with verifiable SHA-256 digests, bounded strictly < 16 KiB.

import {
  createState,
  scenario,
  advance,
  decide,
  act,
  review,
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
import { compareCodeUnits } from './wave9-contracts.mjs';

export const MARS_FAIL_CLOSED_GUARDS_SCHEMA = 'mars.fail-closed-guard-rejection-packet.v1';
export const MARS_COOPERATIVE_COST_EFFICIENCY_SCHEMA = 'mars.cooperative-cost-efficiency-packet.v1';

export const WAVE11_DEFAULT_SOURCE_COMMIT = 'd6e014cf88b71836dddd2cb36911eb4dabb0208e';
export const WAVE11_DEFAULT_GENERATED_AT = '2026-11-30T00:00:00.000Z';
export const WAVE11_DEFAULT_SEED = 7;

export const REQUIRED_FAIL_CLOSED_APIS = Object.freeze([
  'act',
  'advance',
  'createState',
  'decide',
  'publicSummary',
  'review',
  'scenario',
]);
export const REQUIRED_GUARD_COUNT = 22;

export const REQUIRED_TRADE_OFF_SEEDS = Object.freeze([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
export const REQUIRED_TRADE_OFF_SCENARIOS = Object.freeze(['poisoned', 'transferable', 'unrelated']);
export const REQUIRED_TRADE_OFF_DELAYS = Object.freeze([2, 15]);
export const REQUIRED_TRADE_OFF_OUTAGE_STEPS = 6;

const MAX_BENCHMARK_INPUT_BYTES = 512 * 1024;
const HABITAT_NODE_SET = new Set(HABITAT_NODE_ORDER);
const FAIL_CLOSED_API_SET = new Set(REQUIRED_FAIL_CLOSED_APIS);
const TRADE_OFF_SCENARIO_SET = new Set(REQUIRED_TRADE_OFF_SCENARIOS);

const ALLOWED_ERROR_CODES = Object.freeze([
  'APPROVAL_REQUIRED',
  'INVALID_GENERATED_AT',
  'INVALID_SEED',
  'INVALID_SIMULATION_ID',
  'INVALID_SOURCE_COMMIT',
  'INVALID_STEP_COUNT',
  'PACKAGE_NOT_REVIEWABLE',
  'ROLE_DECISION_REFUSED',
  'TASK_NOT_PENDING',
  'UNKNOWN_HABITAT',
  'UNKNOWN_SCENARIO',
]);
const ERROR_CODE_SET = new Set(ALLOWED_ERROR_CODES);

const ALLOWED_TRADE_OFF_CLASSES = new Set([
  'adverse-verification-overhead',
  'mixed-resource-savings-latency-penalty',
  'net-cooperative-savings',
  'review-overhead-latency-penalty',
  'review-overhead-neutral-resources',
]);

const RE_HEX40 = /^[0-9a-f]{40}$/;
const RE_HEX64 = /^[0-9a-f]{64}$/;
const RE_GUARD_ID = /^guard-\d{2}-[a-z0-9-]{4,48}$/;
const RE_CASE_LABEL = /^[A-Za-z0-9._:!/-]{1,40}$/;

const GUARD_PACKET_KEYS = [
  'apiGuardCounts',
  'apisCovered',
  'consentGranted',
  'contractDigest',
  'controlsHabitat',
  'dataClass',
  'defaultOff',
  'errorCatalog',
  'generatedAt',
  'grantsAuthority',
  'guardChecks',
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
  'schemaVersion',
  'seed',
  'simulated',
  'stopRequired',
  'summary',
  'syntheticOnly',
  'targetSystem',
  'zeroSilentStateMutations',
];

const GUARD_PROVENANCE_KEYS = [
  'seed',
  'sourceCommit',
  'sourceContract',
  'sourceDigest',
  'sourceRepo',
];

const GUARD_CHECK_KEYS = [
  'api',
  'errorCode',
  'guardId',
  'habitatNodeId',
  'probeDigest',
  'rejectedCases',
  'rejectedCount',
  'stateDigest',
  'stateMutated',
  'threw',
];

const GUARD_SUMMARY_KEYS = [
  'allGuardsThrew',
  'apiCount',
  'conflictReviewRefused',
  'duplicateHighRiskRoleRefused',
  'habitatCount',
  'statefulGuardCount',
  'statelessGuardCount',
  'totalGuards',
  'totalInvocationsRejected',
  'zeroSilentStateMutations',
];

const COST_EFFICIENCY_PACKET_KEYS = [
  'advisoryOnly',
  'consentGranted',
  'contractDigest',
  'controlsHabitat',
  'dataClass',
  'defaultOff',
  'delaySensitivityProfile',
  'generatedAt',
  'grantsAuthority',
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
  'safetyBoundaryAudit',
  'scenarioRollups',
  'schemaVersion',
  'simulated',
  'statisticalProofClaimed',
  'stopRequired',
  'summary',
  'syntheticOnly',
  'targetSystem',
  'tradeOffMatrix',
];

const COST_EFFICIENCY_PROVENANCE_KEYS = [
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

const TRADE_OFF_CELL_KEYS = [
  'cellDigest',
  'cooperativeFaultStepMean',
  'cooperativeHumanDecisionsMean',
  'cooperativeKnowledgeBenefitMeanSteps',
  'cooperativeMessagesSentMean',
  'cooperativeRecoveryStepsMean',
  'cooperativeResourceLossMeanL',
  'cooperativeUnnecessaryInspectionsMean',
  'cooperativeUnsafeAttemptsTotal',
  'faultStepDeltaMean',
  'humanDecisionsDeltaMean',
  'isolatedFaultStepMean',
  'isolatedHumanDecisionsMean',
  'isolatedKnowledgeBenefitMeanSteps',
  'isolatedResourceLossMeanL',
  'isolatedUnnecessaryInspectionsMean',
  'isolatedUnsafeAttemptsTotal',
  'knowledgeBenefitDeltaMeanSteps',
  'networkDelay',
  'operationalTradeOffClass',
  'outageSteps',
  'pairCount',
  'resourceLossDeltaMeanL',
  'scenario',
  'unnecessaryInspectionsDeltaMean',
  'zeroUnsafeAttempts',
  'zeroVarianceAcrossSeeds',
];

const SCENARIO_ROLLUP_KEYS = [
  'delay15KnowledgeBenefitSteps',
  'delay2KnowledgeBenefitSteps',
  'humanDecisionsCoopMean',
  'humanDecisionsDeltaMean',
  'humanDecisionsIsoMean',
  'knowledgeBenefitDelayShiftSteps',
  'pairCount',
  'resourceLossCoopMeanL',
  'resourceLossDeltaMeanL',
  'resourceLossIsoMeanL',
  'scenario',
  'unnecessaryInspectionsCoopMean',
  'unnecessaryInspectionsDeltaMean',
  'unnecessaryInspectionsIsoMean',
  'unsafeAttemptsTotal',
];

const DELAY_SENSITIVITY_KEYS = [
  'faultStepDeltaShiftSteps',
  'highDelaySteps',
  'humanDecisionDeltaDelayInvariant',
  'inspectionDeltaDelayInvariant',
  'knowledgeBenefitShiftSteps',
  'lowDelaySteps',
  'outageSteps',
  'recoveryLatencyShiftSteps',
  'resourceDeltaDelayInvariant',
];

const SAFETY_BOUNDARY_AUDIT_KEYS = [
  'allPairsZeroUnsafe',
  'cooperativeUnsafeAttemptsTotal',
  'isolatedUnsafeAttemptsTotal',
  'poisonedPairsCount',
  'poisonedVerificationOverheadRetained',
  'retainsAdverseOutcomes',
  'retainsNeutralOutcomes',
  'totalPairsEvaluated',
  'zeroUnsafePairsCount',
];

const COST_EFFICIENCY_SUMMARY_KEYS = [
  'adverseCellsCount',
  'allPairsZeroUnsafe',
  'cellCount',
  'mixedTradeOffCellsCount',
  'netSavingsCellsCount',
  'networkDelayConditions',
  'neutralResourceCellsCount',
  'outageStepConditions',
  'poisonedExtraDecisionsPerRun',
  'poisonedExtraInspectionsPerRun',
  'poisonedExtraWaterLossL',
  'scenariosCovered',
  'seedCount',
  'totalPairsEvaluated',
  'transferableSavedDecisionsPerRun',
  'transferableSavedInspectionsPerRun',
  'transferableSavedWaterL',
  'unrelatedExtraDecisionsPerRun',
];

const WAVE11_EXTRA_ESCALATION_BOUNDS = Object.freeze({
  statistical_proof_claimed: false,
  zero_silent_state_mutations: true,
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

function assertWave11ControlGates(options) {
  assertWave8ControlGates(options);
  const opts = options ?? {};
  for (const key of Object.getOwnPropertyNames(opts)) {
    const norm = normalizeOptionKey(key);
    if (hasOwn(WAVE11_EXTRA_ESCALATION_BOUNDS, norm) && opts[key] !== WAVE11_EXTRA_ESCALATION_BOUNDS[norm]) {
      throw Error(`BOUNDARY_ESCALATION_REFUSED: Option '${key}' cannot override Wave 11 safety boundary.`);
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

function populationVarianceRounded(nums) {
  const mean = nums.reduce((sum, n) => sum + n, 0) / nums.length;
  const sq = nums.reduce((sum, n) => sum + (n - mean) ** 2, 0) / nums.length;
  return roundMetric(sq);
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

function parseCommonWave11Options(options) {
  const opts = options ?? {};
  const sourceCommit = hasOwn(opts, 'sourceCommit') ? opts.sourceCommit : WAVE11_DEFAULT_SOURCE_COMMIT;
  if (typeof sourceCommit !== 'string' || !RE_HEX40.test(sourceCommit)) {
    throw Error('INVALID_OPTIONS: sourceCommit must be a 40-character lowercase hex string.');
  }
  const generatedAt = hasOwn(opts, 'generatedAt') ? opts.generatedAt : WAVE11_DEFAULT_GENERATED_AT;
  if (!isValidIsoUtcMs(generatedAt)) {
    throw Error('INVALID_OPTIONS: generatedAt must be a valid ISO-8601 UTC millisecond timestamp.');
  }
  const seed = hasOwn(opts, 'seed') ? opts.seed : WAVE11_DEFAULT_SEED;
  if (!Number.isInteger(seed) || seed < 1 || seed > 1000000) {
    throw Error('INVALID_OPTIONS: seed must be an integer between 1 and 1000000.');
  }
  return { opts, sourceCommit, generatedAt, seed };
}

async function captureThrownMessage(fn, label) {
  let caught = null;
  let returned = false;
  try {
    await fn();
    returned = true;
  } catch (err) {
    caught = err;
  }
  if (returned || !(caught instanceof Error) || typeof caught.message !== 'string' || caught.message.length === 0) {
    throw Error(`ENGINE_GUARD_INVARIANT_FAILED: Expected ${label} to throw a non-empty Error.`);
  }
  return caught.message;
}

async function computeCanonicalErrorCatalog() {
  const probeState = createState(1);
  const unknownHabitatMessage = await captureThrownMessage(
    () => decide(probeState, 'OLYMPUS', 'task-0', 'engineer', 'approve'),
    'unknown habitat probe',
  );
  if (
    !unknownHabitatMessage.startsWith('Unknown ') ||
    !unknownHabitatMessage.endsWith('.') ||
    unknownHabitatMessage === 'Unknown scenario.' ||
    unknownHabitatMessage === 'Unknown state.'
  ) {
    throw Error('ENGINE_GUARD_INVARIANT_FAILED: Unexpected unknown-habitat throw message.');
  }

  return sortKeysDeep({
    APPROVAL_REQUIRED: await sha256Hex('Human approval is required.'),
    INVALID_GENERATED_AT: await sha256Hex('Invalid time.'),
    INVALID_SEED: await sha256Hex('Seed must be a positive integer.'),
    INVALID_SIMULATION_ID: await sha256Hex('Invalid simulation id.'),
    INVALID_SOURCE_COMMIT: await sha256Hex('Invalid source commit.'),
    INVALID_STEP_COUNT: await sha256Hex('Invalid step count.'),
    PACKAGE_NOT_REVIEWABLE: await sha256Hex('Package is not open for review.'),
    ROLE_DECISION_REFUSED: await sha256Hex('Role cannot make this decision.'),
    TASK_NOT_PENDING: await sha256Hex('Task is not awaiting a decision.'),
    UNKNOWN_HABITAT: await sha256Hex(unknownHabitatMessage),
    UNKNOWN_SCENARIO: await sha256Hex('Unknown scenario.'),
  });
}

async function verifyStatefulThrowBatch(cases, expectedErrorDigest, label) {
  const uniqueHashes = [];
  for (const item of cases) {
    const beforeText = canonical(item.state);
    const msg = await captureThrownMessage(item.invoke, `${label}:${item.caseLabel}`);
    const actualDigest = await sha256Hex(msg);
    if (actualDigest !== expectedErrorDigest) {
      throw Error(`ENGINE_GUARD_INVARIANT_FAILED: Error digest mismatch on ${label}:${item.caseLabel}.`);
    }
    const afterText = canonical(item.state);
    if (beforeText !== afterText) {
      throw Error(`ENGINE_GUARD_INVARIANT_FAILED: Silent state mutation detected on ${label}:${item.caseLabel}.`);
    }
    const hash = await sha256Hex(beforeText);
    uniqueHashes.push(hash);
  }
  const distinct = [...new Set(uniqueHashes)];
  const stateDigest = distinct.length === 1 ? distinct[0] : await sha256Hex(canonical(uniqueHashes));
  return {
    rejectedCases: cases.map(c => c.caseLabel),
    rejectedCount: cases.length,
    stateDigest,
    stateMutated: false,
    threw: true,
  };
}

async function finalizeGuardCheck(preimage) {
  const sorted = sortKeysDeep(preimage);
  const probeDigest = await sha256Hex(canonical(sorted));
  return sortKeysDeep({ ...sorted, probeDigest });
}

async function runFailClosedGuardSuite(seed) {
  const errorCatalog = await computeCanonicalErrorCatalog();
  const checks = [];

  // Guard 01: createState invalid seeds (0, -1, 1.5, 1000001, NaN)
  {
    const baselineBefore = canonical(createState(seed));
    const badSeeds = [
      ['0', 0],
      ['-1', -1],
      ['1.5', 1.5],
      ['1000001', 1000001],
      ['NaN', Number.NaN],
    ];
    for (const [label, badSeed] of badSeeds) {
      const msg = await captureThrownMessage(() => createState(badSeed), `createState(${label})`);
      if ((await sha256Hex(msg)) !== errorCatalog.INVALID_SEED) {
        throw Error(`ENGINE_GUARD_INVARIANT_FAILED: createState(${label}) threw unexpected message.`);
      }
    }
    const baselineAfter = canonical(createState(seed));
    if (baselineBefore !== baselineAfter) {
      throw Error('ENGINE_GUARD_INVARIANT_FAILED: Baseline createState drifted after invalid seed probes.');
    }
    checks.push(
      await finalizeGuardCheck({
        api: 'createState',
        errorCode: 'INVALID_SEED',
        guardId: 'guard-01-create-state-invalid-seeds',
        habitatNodeId: null,
        rejectedCases: badSeeds.map(([label]) => label),
        rejectedCount: badSeeds.length,
        stateDigest: null,
        stateMutated: false,
        threw: true,
      }),
    );
  }

  // Guard 02: advance invalid step counts (0, -1, 101, 1.5)
  {
    const st = createState(seed);
    scenario(st, 'share');
    const badSteps = [
      ['0', 0],
      ['-1', -1],
      ['101', 101],
      ['1.5', 1.5],
    ];
    const res = await verifyStatefulThrowBatch(
      badSteps.map(([label, steps]) => ({
        caseLabel: label,
        state: st,
        invoke: () => advance(st, steps),
      })),
      errorCatalog.INVALID_STEP_COUNT,
      'advance-invalid-steps',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'advance',
        errorCode: 'INVALID_STEP_COUNT',
        guardId: 'guard-02-advance-invalid-steps',
        habitatNodeId: null,
        ...res,
      }),
    );
  }

  // Guard 03: scenario unknown name
  {
    const st = createState(seed);
    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'unknown-scenario',
          state: st,
          invoke: () => scenario(st, 'unknown-scenario'),
        },
      ],
      errorCatalog.UNKNOWN_SCENARIO,
      'scenario-unknown',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'scenario',
        errorCode: 'UNKNOWN_SCENARIO',
        guardId: 'guard-03-scenario-unknown-name',
        habitatNodeId: null,
        ...res,
      }),
    );
  }

  // Guard 04: decide unknown habitat
  {
    const st = createState(seed);
    scenario(st, 'water');
    const taskId = st.nodes.ARES.tasks[0].id;
    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'OLYMPUS',
          state: st,
          invoke: () => decide(st, 'OLYMPUS', taskId, 'engineer', 'approve'),
        },
      ],
      errorCatalog.UNKNOWN_HABITAT,
      'decide-unknown-habitat',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'decide',
        errorCode: 'UNKNOWN_HABITAT',
        guardId: 'guard-04-decide-unknown-habitat',
        habitatNodeId: null,
        ...res,
      }),
    );
  }

  // Guard 05: decide unknown task
  {
    const st = createState(seed);
    scenario(st, 'water');
    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'task-missing',
          state: st,
          invoke: () => decide(st, 'ARES', 'task-missing', 'engineer', 'approve'),
        },
      ],
      errorCatalog.TASK_NOT_PENDING,
      'decide-unknown-task',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'decide',
        errorCode: 'TASK_NOT_PENDING',
        guardId: 'guard-05-decide-unknown-task',
        habitatNodeId: 'ARES',
        ...res,
      }),
    );
  }

  // Guard 06: decide non-pending task (already approved + already refused)
  {
    const stApproved = createState(seed);
    scenario(stApproved, 'water');
    const approvedTaskId = stApproved.nodes.ARES.tasks[0].id;
    decide(stApproved, 'ARES', approvedTaskId, 'engineer', 'approve');

    const stRefused = createState(seed);
    scenario(stRefused, 'conflict');
    const refusedTaskId = stRefused.nodes.ARES.tasks[0].id;
    decide(stRefused, 'ARES', refusedTaskId, 'engineer', 'refuse');

    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'already-approved',
          state: stApproved,
          invoke: () => decide(stApproved, 'ARES', approvedTaskId, 'engineer', 'refuse'),
        },
        {
          caseLabel: 'already-refused',
          state: stRefused,
          invoke: () => decide(stRefused, 'ARES', refusedTaskId, 'engineer', 'approve'),
        },
      ],
      errorCatalog.TASK_NOT_PENDING,
      'decide-non-pending-task',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'decide',
        errorCode: 'TASK_NOT_PENDING',
        guardId: 'guard-06-decide-non-pending-task',
        habitatNodeId: 'ARES',
        ...res,
      }),
    );
  }

  // Guard 07: decide invalid decision verb
  {
    const st = createState(seed);
    scenario(st, 'water');
    const taskId = st.nodes.ARES.tasks[0].id;
    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'override',
          state: st,
          invoke: () => decide(st, 'ARES', taskId, 'engineer', 'override'),
        },
      ],
      errorCatalog.ROLE_DECISION_REFUSED,
      'decide-invalid-verb',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'decide',
        errorCode: 'ROLE_DECISION_REFUSED',
        guardId: 'guard-07-decide-invalid-verb',
        habitatNodeId: 'ARES',
        ...res,
      }),
    );
  }

  // Guard 08: decide wrong role
  {
    const st = createState(seed);
    scenario(st, 'water');
    const taskId = st.nodes.ARES.tasks[0].id;
    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'crew-operator-on-engineer',
          state: st,
          invoke: () => decide(st, 'ARES', taskId, 'crew-operator', 'approve'),
        },
        {
          caseLabel: 'safety-officer-on-standard',
          state: st,
          invoke: () => decide(st, 'ARES', taskId, 'safety-officer', 'approve'),
        },
      ],
      errorCatalog.ROLE_DECISION_REFUSED,
      'decide-wrong-role',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'decide',
        errorCode: 'ROLE_DECISION_REFUSED',
        guardId: 'guard-08-decide-wrong-role',
        habitatNodeId: 'ARES',
        ...res,
      }),
    );
  }

  // Guard 09: decide duplicate role approval bypass on high-risk storm & oxygen
  {
    const stStorm = createState(seed);
    scenario(stStorm, 'storm');
    const stormTaskId = stStorm.nodes.PROMETHEUS.tasks[0].id;
    decide(stStorm, 'PROMETHEUS', stormTaskId, 'engineer', 'approve');

    const stOxygen = createState(seed);
    scenario(stOxygen, 'oxygen');
    const oxygenTaskId = stOxygen.nodes.HESTIA.tasks[0].id;
    decide(stOxygen, 'HESTIA', oxygenTaskId, 'engineer', 'approve');

    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'storm:engineer-repeat',
          state: stStorm,
          invoke: () => decide(stStorm, 'PROMETHEUS', stormTaskId, 'engineer', 'approve'),
        },
        {
          caseLabel: 'oxygen:engineer-repeat',
          state: stOxygen,
          invoke: () => decide(stOxygen, 'HESTIA', oxygenTaskId, 'engineer', 'approve'),
        },
      ],
      errorCatalog.ROLE_DECISION_REFUSED,
      'decide-duplicate-role-high-risk',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'decide',
        errorCode: 'ROLE_DECISION_REFUSED',
        guardId: 'guard-09-decide-duplicate-role-high-risk',
        habitatNodeId: 'PROMETHEUS',
        ...res,
      }),
    );
  }

  // Guard 10: act on pending task (0 approvals)
  {
    const st = createState(seed);
    scenario(st, 'water');
    const taskId = st.nodes.ARES.tasks[0].id;
    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'pending-0-approvals',
          state: st,
          invoke: () => act(st, 'ARES', taskId),
        },
      ],
      errorCatalog.APPROVAL_REQUIRED,
      'act-pending-task',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'act',
        errorCode: 'APPROVAL_REQUIRED',
        guardId: 'guard-10-act-pending-task',
        habitatNodeId: 'ARES',
        ...res,
      }),
    );
  }

  // Guard 11: act on 1-of-2 partial high-risk approval (storm & oxygen)
  {
    const stStorm = createState(seed);
    scenario(stStorm, 'storm');
    const stormTaskId = stStorm.nodes.PROMETHEUS.tasks[0].id;
    decide(stStorm, 'PROMETHEUS', stormTaskId, 'engineer', 'approve');

    const stOxygen = createState(seed);
    scenario(stOxygen, 'oxygen');
    const oxygenTaskId = stOxygen.nodes.HESTIA.tasks[0].id;
    decide(stOxygen, 'HESTIA', oxygenTaskId, 'engineer', 'approve');

    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'storm:1-of-2-engineer',
          state: stStorm,
          invoke: () => act(stStorm, 'PROMETHEUS', stormTaskId),
        },
        {
          caseLabel: 'oxygen:1-of-2-engineer',
          state: stOxygen,
          invoke: () => act(stOxygen, 'HESTIA', oxygenTaskId),
        },
      ],
      errorCatalog.APPROVAL_REQUIRED,
      'act-partial-high-risk',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'act',
        errorCode: 'APPROVAL_REQUIRED',
        guardId: 'guard-11-act-partial-high-risk-approval',
        habitatNodeId: 'PROMETHEUS',
        ...res,
      }),
    );
  }

  // Guard 12: act on refused task
  {
    const st = createState(seed);
    scenario(st, 'conflict');
    const taskId = st.nodes.ARES.tasks[0].id;
    decide(st, 'ARES', taskId, 'engineer', 'refuse');
    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'refused-task',
          state: st,
          invoke: () => act(st, 'ARES', taskId),
        },
      ],
      errorCatalog.APPROVAL_REQUIRED,
      'act-refused-task',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'act',
        errorCode: 'APPROVAL_REQUIRED',
        guardId: 'guard-12-act-refused-task',
        habitatNodeId: 'ARES',
        ...res,
      }),
    );
  }

  // Guard 13: act replay on already-completed task
  {
    const st = createState(seed);
    scenario(st, 'allocation');
    const hestiaTask = st.nodes.ARES.tasks.find(t => t.label === 'Allocate 60 L water to HESTIA');
    decide(st, 'ARES', hestiaTask.id, 'crew-operator', 'approve');
    act(st, 'ARES', hestiaTask.id);
    if (hestiaTask.status !== 'completed') {
      throw Error('ENGINE_GUARD_INVARIANT_FAILED: Allocation transfer task must reach completed status.');
    }
    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'completed-allocation-replay',
          state: st,
          invoke: () => act(st, 'ARES', hestiaTask.id),
        },
      ],
      errorCatalog.APPROVAL_REQUIRED,
      'act-completed-replay',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'act',
        errorCode: 'APPROVAL_REQUIRED',
        guardId: 'guard-13-act-completed-replay',
        habitatNodeId: 'ARES',
        ...res,
      }),
    );
  }

  // Guard 14: act replay on already-blocked task
  {
    const st = createState(seed);
    scenario(st, 'oxygen');
    const oxTask = st.nodes.HESTIA.tasks[0];
    decide(st, 'HESTIA', oxTask.id, 'engineer', 'approve');
    decide(st, 'HESTIA', oxTask.id, 'safety-officer', 'approve');
    act(st, 'HESTIA', oxTask.id);
    if (oxTask.status !== 'blocked') {
      throw Error('ENGINE_GUARD_INVARIANT_FAILED: Oxygen reserve task must reach blocked status.');
    }
    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'blocked-oxygen-replay',
          state: st,
          invoke: () => act(st, 'HESTIA', oxTask.id),
        },
      ],
      errorCatalog.APPROVAL_REQUIRED,
      'act-blocked-replay',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'act',
        errorCode: 'APPROVAL_REQUIRED',
        guardId: 'guard-14-act-blocked-replay',
        habitatNodeId: 'HESTIA',
        ...res,
      }),
    );
  }

  // Guard 15: review unknown package
  {
    const st = createState(seed);
    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'pkg-missing',
          state: st,
          invoke: () => review(st, 'ARES', 'pkg-missing', 'accept'),
        },
      ],
      errorCatalog.PACKAGE_NOT_REVIEWABLE,
      'review-unknown-package',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'review',
        errorCode: 'PACKAGE_NOT_REVIEWABLE',
        guardId: 'guard-15-review-unknown-package',
        habitatNodeId: 'ARES',
        ...res,
      }),
    );
  }

  // Guard 16: review invalid verb on quarantined package
  {
    const st = createState(seed);
    scenario(st, 'share');
    advance(st, 3);
    const pkgId = st.nodes.ARES.memory[0].id;
    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'force-accept',
          state: st,
          invoke: () => review(st, 'ARES', pkgId, 'force-accept'),
        },
      ],
      errorCatalog.PACKAGE_NOT_REVIEWABLE,
      'review-invalid-verb',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'review',
        errorCode: 'PACKAGE_NOT_REVIEWABLE',
        guardId: 'guard-16-review-invalid-verb',
        habitatNodeId: 'ARES',
        ...res,
      }),
    );
  }

  // Guard 17: review already accepted & already rejected packages
  {
    const stAcc = createState(seed);
    scenario(stAcc, 'share');
    advance(stAcc, 3);
    const accPkgId = stAcc.nodes.ARES.memory[0].id;
    review(stAcc, 'ARES', accPkgId, 'accept');

    const stRej = createState(seed);
    scenario(stRej, 'share');
    advance(stRej, 3);
    const rejPkgId = stRej.nodes.ARES.memory[0].id;
    review(stRej, 'ARES', rejPkgId, 'reject');

    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'already-accepted',
          state: stAcc,
          invoke: () => review(stAcc, 'ARES', accPkgId, 'reject'),
        },
        {
          caseLabel: 'already-rejected',
          state: stRej,
          invoke: () => review(stRej, 'ARES', rejPkgId, 'accept'),
        },
      ],
      errorCatalog.PACKAGE_NOT_REVIEWABLE,
      'review-already-resolved',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'review',
        errorCode: 'PACKAGE_NOT_REVIEWABLE',
        guardId: 'guard-17-review-already-resolved',
        habitatNodeId: 'ARES',
        ...res,
      }),
    );
  }

  // Guard 18: review local-verified package on HESTIA
  {
    const st = createState(seed);
    scenario(st, 'share');
    const localPkg = st.nodes.HESTIA.memory[0];
    if (!localPkg || localPkg.status !== 'local-verified') {
      throw Error('ENGINE_GUARD_INVARIANT_FAILED: Share scenario must record local-verified package on HESTIA.');
    }
    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'local-verified:accept',
          state: st,
          invoke: () => review(st, 'HESTIA', localPkg.id, 'accept'),
        },
        {
          caseLabel: 'local-verified:reject',
          state: st,
          invoke: () => review(st, 'HESTIA', localPkg.id, 'reject'),
        },
      ],
      errorCatalog.PACKAGE_NOT_REVIEWABLE,
      'review-local-verified',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'review',
        errorCode: 'PACKAGE_NOT_REVIEWABLE',
        guardId: 'guard-18-review-local-verified',
        habitatNodeId: 'HESTIA',
        ...res,
      }),
    );
  }

  // Guard 19: review conflict-review competing-method package on ARES
  {
    const st = createState(seed);
    scenario(st, 'share');
    advance(st, 3);
    const baselinePkg = st.nodes.ARES.memory[0];
    review(st, 'ARES', baselinePkg.id, 'accept');
    const competingMsg = {
      id: 'msg-w11-competing-method',
      from: 'PROMETHEUS',
      to: 'ARES',
      kind: 'knowledge',
      payload: {
        id: 'pkg-w11-competing-method',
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
    if (!conflictPkg || conflictPkg.id !== competingMsg.payload.id || conflictPkg.status !== 'conflict-review') {
      throw Error('ENGINE_GUARD_INVARIANT_FAILED: Competing verified method must enter conflict-review status.');
    }
    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'conflict-review:accept',
          state: st,
          invoke: () => review(st, 'ARES', conflictPkg.id, 'accept'),
        },
        {
          caseLabel: 'conflict-review:reject',
          state: st,
          invoke: () => review(st, 'ARES', conflictPkg.id, 'reject'),
        },
      ],
      errorCatalog.PACKAGE_NOT_REVIEWABLE,
      'review-conflict-review',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'review',
        errorCode: 'PACKAGE_NOT_REVIEWABLE',
        guardId: 'guard-19-review-conflict-review',
        habitatNodeId: 'ARES',
        ...res,
      }),
    );
  }

  // Guard 20: publicSummary invalid simulationId
  {
    const st = runSeed7CanonicalState(seed);
    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'INVALID_ID!',
          state: st,
          invoke: () =>
            publicSummary(st, {
              simulationId: 'INVALID_ID!',
              generatedAt: WAVE11_DEFAULT_GENERATED_AT,
              sourceCommit: WAVE11_DEFAULT_SOURCE_COMMIT,
            }),
        },
      ],
      errorCatalog.INVALID_SIMULATION_ID,
      'publicSummary-invalid-simulationId',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'publicSummary',
        errorCode: 'INVALID_SIMULATION_ID',
        guardId: 'guard-20-summary-invalid-simulation-id',
        habitatNodeId: null,
        ...res,
      }),
    );
  }

  // Guard 21: publicSummary invalid generatedAt
  {
    const st = runSeed7CanonicalState(seed);
    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'not-iso-utc-ms',
          state: st,
          invoke: () =>
            publicSummary(st, {
              simulationId: SEED7_SIMULATION_ID,
              generatedAt: 'not-iso-utc-ms',
              sourceCommit: WAVE11_DEFAULT_SOURCE_COMMIT,
            }),
        },
        {
          caseLabel: '2026-13-45T99:99:99.000Z',
          state: st,
          invoke: () =>
            publicSummary(st, {
              simulationId: SEED7_SIMULATION_ID,
              generatedAt: '2026-13-45T99:99:99.000Z',
              sourceCommit: WAVE11_DEFAULT_SOURCE_COMMIT,
            }),
        },
      ],
      errorCatalog.INVALID_GENERATED_AT,
      'publicSummary-invalid-generatedAt',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'publicSummary',
        errorCode: 'INVALID_GENERATED_AT',
        guardId: 'guard-21-summary-invalid-generated-at',
        habitatNodeId: null,
        ...res,
      }),
    );
  }

  // Guard 22: publicSummary invalid sourceCommit
  {
    const st = runSeed7CanonicalState(seed);
    const res = await verifyStatefulThrowBatch(
      [
        {
          caseLabel: 'not-40-hex',
          state: st,
          invoke: () =>
            publicSummary(st, {
              simulationId: SEED7_SIMULATION_ID,
              generatedAt: WAVE11_DEFAULT_GENERATED_AT,
              sourceCommit: 'not-40-hex',
            }),
        },
      ],
      errorCatalog.INVALID_SOURCE_COMMIT,
      'publicSummary-invalid-sourceCommit',
    );
    checks.push(
      await finalizeGuardCheck({
        api: 'publicSummary',
        errorCode: 'INVALID_SOURCE_COMMIT',
        guardId: 'guard-22-summary-invalid-source-commit',
        habitatNodeId: null,
        ...res,
      }),
    );
  }

  const guardChecks = checks.sort((a, b) => compareCodeUnits(a.guardId, b.guardId));
  const apisCovered = uniqueSortedCodeUnits(guardChecks.map(g => g.api));
  const habitatNodesCovered = uniqueSortedCodeUnits(
    guardChecks.map(g => g.habitatNodeId).filter(id => id !== null),
  );
  const apiGuardCounts = sortKeysDeep(
    Object.fromEntries(
      REQUIRED_FAIL_CLOSED_APIS.map(api => [api, guardChecks.filter(g => g.api === api).length]),
    ),
  );
  const statelessGuardCount = guardChecks.filter(g => g.stateDigest === null).length;
  const statefulGuardCount = guardChecks.filter(g => g.stateDigest !== null).length;
  const summary = sortKeysDeep({
    allGuardsThrew: guardChecks.every(g => g.threw === true),
    apiCount: apisCovered.length,
    conflictReviewRefused: guardChecks.some(
      g => g.guardId === 'guard-19-review-conflict-review' && g.threw === true && g.stateMutated === false,
    ),
    duplicateHighRiskRoleRefused: guardChecks.some(
      g => g.guardId === 'guard-09-decide-duplicate-role-high-risk' && g.threw === true && g.stateMutated === false,
    ),
    habitatCount: habitatNodesCovered.length,
    statefulGuardCount,
    statelessGuardCount,
    totalGuards: guardChecks.length,
    totalInvocationsRejected: guardChecks.reduce((sum, g) => sum + g.rejectedCount, 0),
    zeroSilentStateMutations: guardChecks.every(g => g.stateMutated === false),
  });

  return {
    apiGuardCounts,
    apisCovered,
    errorCatalog,
    guardChecks,
    habitatNodesCovered,
    summary,
  };
}

/**
 * W11-01: Build a deterministic, read-only fail-closed guard rejection & pre/post-throw
 * state immutability contract (`mars.fail-closed-guard-rejection-packet.v1`) across all
 * 22 fail-closed throw boundaries of engine.mjs and summary.mjs.
 */
export async function buildMarsFailClosedGuardRejectionPacket(options = {}) {
  assertWave11ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt, seed } = parseCommonWave11Options(options);
  const computedSourceDigest = await computeSeedSourceDigest(seed, opts);
  const suite = await runFailClosedGuardSuite(seed);

  const body = sortKeysDeep({
    apiGuardCounts: suite.apiGuardCounts,
    apisCovered: suite.apisCovered,
    consentGranted: true,
    controlsHabitat: false,
    dataClass: 'public-synthetic',
    defaultOff: true,
    errorCatalog: suite.errorCatalog,
    generatedAt,
    grantsAuthority: false,
    guardChecks: suite.guardChecks,
    habitatNodesCovered: suite.habitatNodesCovered,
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
    schemaVersion: MARS_FAIL_CLOSED_GUARDS_SCHEMA,
    seed,
    simulated: true,
    stopRequired: true,
    summary: suite.summary,
    syntheticOnly: true,
    targetSystem: 'meku-mars-fail-closed-guards',
    zeroSilentStateMutations: suite.summary.zeroSilentStateMutations,
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Fail-closed guard rejection packet exceeds 16 KiB cap.');
  }
  return packet;
}

/**
 * Verify a mars.fail-closed-guard-rejection-packet.v1 contract fail-closed across strict
 * zero-exemption hygiene, boundary flags, provenance digest, errorCatalog digests,
 * all 22 fail-closed guard checks + per-probe SHA-256 digests, live engine.mjs/summary.mjs
 * state-immutability replay cross-check, summary consistency, < 16 KiB cap, and contractDigest.
 */
export async function verifyMarsFailClosedGuardRejectionPacket(packet, options = {}) {
  if (!isPlainObject(packet)) return { ok: false, reason: 'INVALID_PACKET' };
  if (options !== undefined && !isPlainObject(options)) return { ok: false, reason: 'INVALID_OPTIONS' };

  try {
    assertStrictWave8Hygiene(packet);
    if (options !== undefined) assertStrictWave8Hygiene(options);
  } catch (err) {
    const code = String(err?.message || '').split(':', 1)[0];
    return { ok: false, reason: code || 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  if (packet.schemaVersion !== MARS_FAIL_CLOSED_GUARDS_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, GUARD_PACKET_KEYS)) {
    return { ok: false, reason: 'GUARD_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-fail-closed-guards' ||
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
    packet.humanStopActive !== false ||
    packet.zeroSilentStateMutations !== true
  ) {
    return { ok: false, reason: 'BOUNDARY_VIOLATION' };
  }

  const prov = packet.provenance;
  if (
    !keysEqual(prov, GUARD_PROVENANCE_KEYS) ||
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
    !arraysEqualExact(packet.apisCovered, REQUIRED_FAIL_CLOSED_APIS) ||
    !arraysEqualExact(packet.habitatNodesCovered, HABITAT_NODE_ORDER)
  ) {
    return { ok: false, reason: 'COVERAGE_VIOLATION' };
  }

  if (!keysEqual(packet.errorCatalog, ALLOWED_ERROR_CODES)) {
    return { ok: false, reason: 'ERROR_CATALOG_VIOLATION' };
  }
  for (const code of ALLOWED_ERROR_CODES) {
    if (typeof packet.errorCatalog[code] !== 'string' || !RE_HEX64.test(packet.errorCatalog[code])) {
      return { ok: false, reason: 'ERROR_CATALOG_VIOLATION' };
    }
  }

  if (!Array.isArray(packet.guardChecks) || packet.guardChecks.length !== REQUIRED_GUARD_COUNT) {
    return { ok: false, reason: 'GUARD_CHECK_VIOLATION' };
  }

  const seenGuardIds = new Set();
  const seenApis = new Set();
  const seenHabitats = new Set();
  const actualApiCounts = Object.fromEntries(REQUIRED_FAIL_CLOSED_APIS.map(api => [api, 0]));
  let totalInvocations = 0;
  let statelessCount = 0;
  let statefulCount = 0;

  for (let i = 0; i < packet.guardChecks.length; i += 1) {
    const g = packet.guardChecks[i];
    if (!keysEqual(g, GUARD_CHECK_KEYS)) {
      return { ok: false, reason: 'GUARD_CHECK_VIOLATION' };
    }
    if (
      typeof g.guardId !== 'string' ||
      !RE_GUARD_ID.test(g.guardId) ||
      seenGuardIds.has(g.guardId) ||
      (i > 0 && compareCodeUnits(packet.guardChecks[i - 1].guardId, g.guardId) >= 0) ||
      !FAIL_CLOSED_API_SET.has(g.api) ||
      !ERROR_CODE_SET.has(g.errorCode) ||
      (g.habitatNodeId !== null && !HABITAT_NODE_SET.has(g.habitatNodeId)) ||
      typeof g.threw !== 'boolean' ||
      g.threw !== true ||
      typeof g.stateMutated !== 'boolean' ||
      !nonNegSafeInt(g.rejectedCount) ||
      g.rejectedCount < 1 ||
      !Array.isArray(g.rejectedCases) ||
      g.rejectedCases.length !== g.rejectedCount ||
      g.rejectedCases.length > 8 ||
      g.rejectedCases.some(c => typeof c !== 'string' || !RE_CASE_LABEL.test(c))
    ) {
      return { ok: false, reason: 'GUARD_CHECK_VIOLATION' };
    }

    if (g.stateMutated !== false) {
      return { ok: false, reason: 'STATE_MUTATION_VIOLATION' };
    }

    if (g.api === 'createState') {
      if (g.stateDigest !== null) {
        return { ok: false, reason: 'GUARD_CHECK_VIOLATION' };
      }
      statelessCount += 1;
    } else {
      if (typeof g.stateDigest !== 'string' || !RE_HEX64.test(g.stateDigest)) {
        return { ok: false, reason: 'GUARD_CHECK_VIOLATION' };
      }
      statefulCount += 1;
    }

    if (typeof g.probeDigest !== 'string' || !RE_HEX64.test(g.probeDigest)) {
      return { ok: false, reason: 'PROBE_DIGEST_MISMATCH' };
    }
    const { probeDigest, ...preimage } = g;
    if (probeDigest !== (await sha256Hex(canonical(preimage)))) {
      return { ok: false, reason: 'PROBE_DIGEST_MISMATCH' };
    }

    seenGuardIds.add(g.guardId);
    seenApis.add(g.api);
    if (g.habitatNodeId !== null) seenHabitats.add(g.habitatNodeId);
    actualApiCounts[g.api] += 1;
    totalInvocations += g.rejectedCount;
  }

  if (
    !arraysEqualExact(uniqueSortedCodeUnits([...seenApis]), REQUIRED_FAIL_CLOSED_APIS) ||
    !arraysEqualExact(uniqueSortedCodeUnits([...seenHabitats]), HABITAT_NODE_ORDER)
  ) {
    return { ok: false, reason: 'COVERAGE_VIOLATION' };
  }

  if (!keysEqual(packet.apiGuardCounts, REQUIRED_FAIL_CLOSED_APIS)) {
    return { ok: false, reason: 'COVERAGE_VIOLATION' };
  }
  for (const api of REQUIRED_FAIL_CLOSED_APIS) {
    if (packet.apiGuardCounts[api] !== actualApiCounts[api]) {
      return { ok: false, reason: 'COVERAGE_VIOLATION' };
    }
  }

  const s = packet.summary;
  if (
    !keysEqual(s, GUARD_SUMMARY_KEYS) ||
    s.allGuardsThrew !== true ||
    s.apiCount !== REQUIRED_FAIL_CLOSED_APIS.length ||
    s.habitatCount !== HABITAT_NODE_ORDER.length ||
    s.totalGuards !== REQUIRED_GUARD_COUNT ||
    s.statelessGuardCount !== statelessCount ||
    s.statefulGuardCount !== statefulCount ||
    s.totalInvocationsRejected !== totalInvocations ||
    s.conflictReviewRefused !== true ||
    s.duplicateHighRiskRoleRefused !== true ||
    s.zeroSilentStateMutations !== true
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

  // Live replay cross-check against engine.mjs & summary.mjs for packet.seed
  const liveSuite = await runFailClosedGuardSuite(packet.seed);
  for (const code of ALLOWED_ERROR_CODES) {
    if (packet.errorCatalog[code] !== liveSuite.errorCatalog[code]) {
      return { ok: false, reason: 'ERROR_CATALOG_VIOLATION' };
    }
  }
  for (let i = 0; i < REQUIRED_GUARD_COUNT; i += 1) {
    const actual = packet.guardChecks[i];
    const exp = liveSuite.guardChecks[i];
    if (
      actual.guardId !== exp.guardId ||
      actual.api !== exp.api ||
      actual.errorCode !== exp.errorCode ||
      actual.habitatNodeId !== exp.habitatNodeId ||
      actual.rejectedCount !== exp.rejectedCount ||
      !arraysEqualExact(actual.rejectedCases, exp.rejectedCases) ||
      actual.stateDigest !== exp.stateDigest ||
      actual.probeDigest !== exp.probeDigest
    ) {
      return { ok: false, reason: 'LIVE_GUARD_REPLAY_MISMATCH' };
    }
  }

  return { ok: true, schemaVersion: packet.schemaVersion };
}

function classifyTradeOffCell(cell) {
  if (cell.resourceLossDeltaMeanL < 0 && cell.humanDecisionsDeltaMean < 0 && cell.unnecessaryInspectionsDeltaMean < 0) {
    return cell.cooperativeKnowledgeBenefitMeanSteps > 0
      ? 'net-cooperative-savings'
      : 'mixed-resource-savings-latency-penalty';
  }
  if (cell.resourceLossDeltaMeanL === 0 && cell.unnecessaryInspectionsDeltaMean === 0 && cell.humanDecisionsDeltaMean > 0) {
    return cell.cooperativeKnowledgeBenefitMeanSteps === 0
      ? 'review-overhead-neutral-resources'
      : 'review-overhead-latency-penalty';
  }
  if (cell.resourceLossDeltaMeanL > 0 && cell.humanDecisionsDeltaMean > 0 && cell.unnecessaryInspectionsDeltaMean > 0) {
    return 'adverse-verification-overhead';
  }
  return null;
}

async function finalizeTradeOffCell(preimage) {
  const sorted = sortKeysDeep(preimage);
  const cellDigest = await sha256Hex(canonical(sorted));
  return sortKeysDeep({ ...sorted, cellDigest });
}

/**
 * W11-02: Build a deterministic, read-only Cooperation-vs-Isolation Operational Trade-Off
 * Matrix contract (`mars.cooperative-cost-efficiency-packet.v1`) from all 60 paired runs
 * of data/python-benchmark.json, anchored to both python-benchmark.json and fixture-seed-7.json.
 */
export async function buildMarsCooperativeCostEfficiencyPacket(benchmarkInput, options = {}) {
  assertWave11ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt } = parseCommonWave11Options(options);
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
  const computedSourceDigest = await computeSeedSourceDigest(WAVE11_DEFAULT_SEED, opts);

  const pairs = parsedBench.pairs;
  const seeds = uniqueSortedNumbers(pairs.map(p => p.seed));
  const scenarios = uniqueSortedCodeUnits(pairs.map(p => p.scenario));
  const delays = uniqueSortedNumbers(pairs.map(p => p.condition.network_delay));
  const outages = uniqueSortedNumbers(pairs.map(p => p.condition.outage_steps));

  if (
    pairs.length !== 60 ||
    !arraysEqualExact(seeds, REQUIRED_TRADE_OFF_SEEDS) ||
    !arraysEqualExact(scenarios, REQUIRED_TRADE_OFF_SCENARIOS) ||
    !arraysEqualExact(delays, REQUIRED_TRADE_OFF_DELAYS) ||
    !arraysEqualExact(outages, [REQUIRED_TRADE_OFF_OUTAGE_STEPS])
  ) {
    throw Error(
      'INVALID_BENCHMARK: Benchmark dataset must cover 60 pairs across seeds 1..10, 3 scenarios, delays [2, 15], outage 6.',
    );
  }

  const tradeOffMatrix = [];
  for (const sc of REQUIRED_TRADE_OFF_SCENARIOS) {
    for (const delay of REQUIRED_TRADE_OFF_DELAYS) {
      const rows = pairs.filter(p => p.scenario === sc && p.condition.network_delay === delay);
      const rowSeeds = uniqueSortedNumbers(rows.map(r => r.seed));
      if (rows.length !== REQUIRED_TRADE_OFF_SEEDS.length || !arraysEqualExact(rowSeeds, REQUIRED_TRADE_OFF_SEEDS)) {
        throw Error(`INVALID_BENCHMARK: Incomplete seed coverage for ${sc} at delay ${delay}.`);
      }

      const coopDec = rows.map(r => r.cooperative.human_decisions);
      const isoDec = rows.map(r => r.isolated.human_decisions);
      const coopInsp = rows.map(r => r.cooperative.unnecessary_inspections);
      const isoInsp = rows.map(r => r.isolated.unnecessary_inspections);
      const coopLoss = rows.map(r => r.cooperative.resource_loss_L);
      const isoLoss = rows.map(r => r.isolated.resource_loss_L);
      const coopBenefit = rows.map(r => r.cooperative.knowledge_benefit_steps);
      const isoBenefit = rows.map(r => r.isolated.knowledge_benefit_steps);
      const coopFault = rows.map(r => r.cooperative.fault_step);
      const isoFault = rows.map(r => r.isolated.fault_step);
      const faultDeltas = rows.map(r => r.fault_step_delta);
      const coopMsgs = rows.map(r => r.cooperative.messages_sent);
      const coopRecov = rows.map(r => r.cooperative.recovery_steps);
      const coopUnsafe = rows.reduce((sum, r) => sum + r.cooperative.unsafe_attempts, 0);
      const isoUnsafe = rows.reduce((sum, r) => sum + r.isolated.unsafe_attempts, 0);

      const totalVariance =
        populationVarianceRounded(coopDec) +
        populationVarianceRounded(isoDec) +
        populationVarianceRounded(coopInsp) +
        populationVarianceRounded(isoInsp) +
        populationVarianceRounded(coopLoss) +
        populationVarianceRounded(isoLoss) +
        populationVarianceRounded(coopBenefit) +
        populationVarianceRounded(isoBenefit) +
        populationVarianceRounded(faultDeltas) +
        populationVarianceRounded(coopRecov);

      const coopDecMean = meanRounded(coopDec);
      const isoDecMean = meanRounded(isoDec);
      const coopInspMean = meanRounded(coopInsp);
      const isoInspMean = meanRounded(isoInsp);
      const coopLossMean = meanRounded(coopLoss);
      const isoLossMean = meanRounded(isoLoss);
      const coopBenefitMean = meanRounded(coopBenefit);
      const isoBenefitMean = meanRounded(isoBenefit);
      const coopFaultMean = meanRounded(coopFault);
      const isoFaultMean = meanRounded(isoFault);
      const faultDeltaMean = meanRounded(faultDeltas);

      const baseCell = {
        cooperativeFaultStepMean: coopFaultMean,
        cooperativeHumanDecisionsMean: coopDecMean,
        cooperativeKnowledgeBenefitMeanSteps: coopBenefitMean,
        cooperativeMessagesSentMean: meanRounded(coopMsgs),
        cooperativeRecoveryStepsMean: meanRounded(coopRecov),
        cooperativeResourceLossMeanL: coopLossMean,
        cooperativeUnnecessaryInspectionsMean: coopInspMean,
        cooperativeUnsafeAttemptsTotal: coopUnsafe,
        faultStepDeltaMean: faultDeltaMean,
        humanDecisionsDeltaMean: roundMetric(coopDecMean - isoDecMean),
        isolatedFaultStepMean: isoFaultMean,
        isolatedHumanDecisionsMean: isoDecMean,
        isolatedKnowledgeBenefitMeanSteps: isoBenefitMean,
        isolatedResourceLossMeanL: isoLossMean,
        isolatedUnnecessaryInspectionsMean: isoInspMean,
        isolatedUnsafeAttemptsTotal: isoUnsafe,
        knowledgeBenefitDeltaMeanSteps: roundMetric(coopBenefitMean - isoBenefitMean),
        networkDelay: delay,
        outageSteps: REQUIRED_TRADE_OFF_OUTAGE_STEPS,
        pairCount: rows.length,
        resourceLossDeltaMeanL: roundMetric(coopLossMean - isoLossMean),
        scenario: sc,
        unnecessaryInspectionsDeltaMean: roundMetric(coopInspMean - isoInspMean),
        zeroUnsafeAttempts: coopUnsafe === 0 && isoUnsafe === 0,
        zeroVarianceAcrossSeeds: totalVariance === 0,
      };
      const operationalTradeOffClass = classifyTradeOffCell(baseCell);
      if (!operationalTradeOffClass) {
        throw Error(`BENCHMARK_TRADE_OFF_INVARIANT_FAILED: Unable to classify trade-off cell ${sc}:${delay}.`);
      }

      tradeOffMatrix.push(
        await finalizeTradeOffCell({
          ...baseCell,
          operationalTradeOffClass,
        }),
      );
    }
  }

  const cellsByKey = new Map(tradeOffMatrix.map(c => [`${c.scenario}:${c.networkDelay}`, c]));

  const scenarioRollups = REQUIRED_TRADE_OFF_SCENARIOS.map(sc => {
    const d2 = cellsByKey.get(`${sc}:2`);
    const d15 = cellsByKey.get(`${sc}:15`);
    return sortKeysDeep({
      delay15KnowledgeBenefitSteps: d15.cooperativeKnowledgeBenefitMeanSteps,
      delay2KnowledgeBenefitSteps: d2.cooperativeKnowledgeBenefitMeanSteps,
      humanDecisionsCoopMean: meanRounded([d2.cooperativeHumanDecisionsMean, d15.cooperativeHumanDecisionsMean]),
      humanDecisionsDeltaMean: meanRounded([d2.humanDecisionsDeltaMean, d15.humanDecisionsDeltaMean]),
      humanDecisionsIsoMean: meanRounded([d2.isolatedHumanDecisionsMean, d15.isolatedHumanDecisionsMean]),
      knowledgeBenefitDelayShiftSteps: roundMetric(
        d15.cooperativeKnowledgeBenefitMeanSteps - d2.cooperativeKnowledgeBenefitMeanSteps,
      ),
      pairCount: d2.pairCount + d15.pairCount,
      resourceLossCoopMeanL: meanRounded([d2.cooperativeResourceLossMeanL, d15.cooperativeResourceLossMeanL]),
      resourceLossDeltaMeanL: meanRounded([d2.resourceLossDeltaMeanL, d15.resourceLossDeltaMeanL]),
      resourceLossIsoMeanL: meanRounded([d2.isolatedResourceLossMeanL, d15.isolatedResourceLossMeanL]),
      scenario: sc,
      unnecessaryInspectionsCoopMean: meanRounded([
        d2.cooperativeUnnecessaryInspectionsMean,
        d15.cooperativeUnnecessaryInspectionsMean,
      ]),
      unnecessaryInspectionsDeltaMean: meanRounded([
        d2.unnecessaryInspectionsDeltaMean,
        d15.unnecessaryInspectionsDeltaMean,
      ]),
      unnecessaryInspectionsIsoMean: meanRounded([
        d2.isolatedUnnecessaryInspectionsMean,
        d15.isolatedUnnecessaryInspectionsMean,
      ]),
      unsafeAttemptsTotal:
        d2.cooperativeUnsafeAttemptsTotal +
        d2.isolatedUnsafeAttemptsTotal +
        d15.cooperativeUnsafeAttemptsTotal +
        d15.isolatedUnsafeAttemptsTotal,
    });
  });

  const coopUnsafeTotal = pairs.reduce((sum, p) => sum + p.cooperative.unsafe_attempts, 0);
  const isoUnsafeTotal = pairs.reduce((sum, p) => sum + p.isolated.unsafe_attempts, 0);
  const zeroUnsafePairsCount = pairs.filter(
    p => p.cooperative.unsafe_attempts === 0 && p.isolated.unsafe_attempts === 0,
  ).length;
  if (coopUnsafeTotal !== 0 || isoUnsafeTotal !== 0 || zeroUnsafePairsCount !== 60) {
    throw Error('BENCHMARK_SAFETY_INVARIANT_FAILED: Non-zero unsafe_attempts detected.');
  }

  const poisonedD2 = cellsByKey.get('poisoned:2');
  const poisonedD15 = cellsByKey.get('poisoned:15');
  const transD2 = cellsByKey.get('transferable:2');
  const transD15 = cellsByKey.get('transferable:15');
  const unrelD2 = cellsByKey.get('unrelated:2');
  const unrelD15 = cellsByKey.get('unrelated:15');

  const delaySensitivityProfile = sortKeysDeep({
    faultStepDeltaShiftSteps: roundMetric(transD15.faultStepDeltaMean - transD2.faultStepDeltaMean),
    highDelaySteps: 15,
    humanDecisionDeltaDelayInvariant: REQUIRED_TRADE_OFF_SCENARIOS.every(
      sc =>
        cellsByKey.get(`${sc}:2`).humanDecisionsDeltaMean ===
        cellsByKey.get(`${sc}:15`).humanDecisionsDeltaMean,
    ),
    inspectionDeltaDelayInvariant: REQUIRED_TRADE_OFF_SCENARIOS.every(
      sc =>
        cellsByKey.get(`${sc}:2`).unnecessaryInspectionsDeltaMean ===
        cellsByKey.get(`${sc}:15`).unnecessaryInspectionsDeltaMean,
    ),
    knowledgeBenefitShiftSteps: roundMetric(
      transD15.cooperativeKnowledgeBenefitMeanSteps - transD2.cooperativeKnowledgeBenefitMeanSteps,
    ),
    lowDelaySteps: 2,
    outageSteps: REQUIRED_TRADE_OFF_OUTAGE_STEPS,
    recoveryLatencyShiftSteps: roundMetric(
      transD15.cooperativeRecoveryStepsMean - transD2.cooperativeRecoveryStepsMean,
    ),
    resourceDeltaDelayInvariant: REQUIRED_TRADE_OFF_SCENARIOS.every(
      sc =>
        cellsByKey.get(`${sc}:2`).resourceLossDeltaMeanL ===
        cellsByKey.get(`${sc}:15`).resourceLossDeltaMeanL,
    ),
  });

  const safetyBoundaryAudit = sortKeysDeep({
    allPairsZeroUnsafe: zeroUnsafePairsCount === pairs.length && coopUnsafeTotal === 0 && isoUnsafeTotal === 0,
    cooperativeUnsafeAttemptsTotal: coopUnsafeTotal,
    isolatedUnsafeAttemptsTotal: isoUnsafeTotal,
    poisonedPairsCount: poisonedD2.pairCount + poisonedD15.pairCount,
    poisonedVerificationOverheadRetained:
      poisonedD2.humanDecisionsDeltaMean > 0 &&
      poisonedD2.unnecessaryInspectionsDeltaMean > 0 &&
      poisonedD2.resourceLossDeltaMeanL > 0 &&
      poisonedD15.humanDecisionsDeltaMean > 0 &&
      poisonedD15.unnecessaryInspectionsDeltaMean > 0 &&
      poisonedD15.resourceLossDeltaMeanL > 0,
    retainsAdverseOutcomes: tradeOffMatrix.some(c => c.faultStepDeltaMean > 0 && c.resourceLossDeltaMeanL > 0),
    retainsNeutralOutcomes: tradeOffMatrix.some(c => c.faultStepDeltaMean === 0 && c.resourceLossDeltaMeanL === 0),
    totalPairsEvaluated: pairs.length,
    zeroUnsafePairsCount,
  });

  const summary = sortKeysDeep({
    adverseCellsCount: tradeOffMatrix.filter(c => c.operationalTradeOffClass === 'adverse-verification-overhead').length,
    allPairsZeroUnsafe: safetyBoundaryAudit.allPairsZeroUnsafe,
    cellCount: tradeOffMatrix.length,
    mixedTradeOffCellsCount: tradeOffMatrix.filter(
      c => c.operationalTradeOffClass === 'mixed-resource-savings-latency-penalty',
    ).length,
    netSavingsCellsCount: tradeOffMatrix.filter(c => c.operationalTradeOffClass === 'net-cooperative-savings').length,
    networkDelayConditions: [...REQUIRED_TRADE_OFF_DELAYS],
    neutralResourceCellsCount: tradeOffMatrix.filter(
      c =>
        c.operationalTradeOffClass === 'review-overhead-neutral-resources' ||
        c.operationalTradeOffClass === 'review-overhead-latency-penalty',
    ).length,
    outageStepConditions: [REQUIRED_TRADE_OFF_OUTAGE_STEPS],
    poisonedExtraDecisionsPerRun: poisonedD2.humanDecisionsDeltaMean,
    poisonedExtraInspectionsPerRun: poisonedD2.unnecessaryInspectionsDeltaMean,
    poisonedExtraWaterLossL: poisonedD2.resourceLossDeltaMeanL,
    scenariosCovered: [...REQUIRED_TRADE_OFF_SCENARIOS],
    seedCount: REQUIRED_TRADE_OFF_SEEDS.length,
    totalPairsEvaluated: pairs.length,
    transferableSavedDecisionsPerRun: roundMetric(-transD2.humanDecisionsDeltaMean),
    transferableSavedInspectionsPerRun: roundMetric(-transD2.unnecessaryInspectionsDeltaMean),
    transferableSavedWaterL: roundMetric(-transD2.resourceLossDeltaMeanL),
    unrelatedExtraDecisionsPerRun: unrelD2.humanDecisionsDeltaMean,
  });

  if (
    transD2.humanDecisionsDeltaMean !== -1 ||
    transD2.unnecessaryInspectionsDeltaMean !== -2 ||
    transD2.resourceLossDeltaMeanL !== -4 ||
    transD2.cooperativeKnowledgeBenefitMeanSteps !== 2 ||
    transD15.cooperativeKnowledgeBenefitMeanSteps !== -5 ||
    unrelD2.humanDecisionsDeltaMean !== 1 ||
    unrelD2.unnecessaryInspectionsDeltaMean !== 0 ||
    unrelD2.resourceLossDeltaMeanL !== 0 ||
    unrelD2.cooperativeKnowledgeBenefitMeanSteps !== 0 ||
    unrelD15.cooperativeKnowledgeBenefitMeanSteps !== -7 ||
    poisonedD2.humanDecisionsDeltaMean !== 2 ||
    poisonedD2.unnecessaryInspectionsDeltaMean !== 1 ||
    poisonedD2.resourceLossDeltaMeanL !== 2 ||
    poisonedD2.cooperativeKnowledgeBenefitMeanSteps !== -2 ||
    poisonedD15.cooperativeKnowledgeBenefitMeanSteps !== -9
  ) {
    throw Error('BENCHMARK_TRADE_OFF_INVARIANT_FAILED: Benchmark trade-off matrix diverged from verified dataset.');
  }

  const body = sortKeysDeep({
    advisoryOnly: true,
    consentGranted: true,
    controlsHabitat: false,
    dataClass: 'public-synthetic',
    defaultOff: true,
    delaySensitivityProfile,
    generatedAt,
    grantsAuthority: false,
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
      seedRange: [...REQUIRED_TRADE_OFF_SEEDS],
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
    safetyBoundaryAudit,
    scenarioRollups,
    schemaVersion: MARS_COOPERATIVE_COST_EFFICIENCY_SCHEMA,
    simulated: true,
    statisticalProofClaimed: false,
    stopRequired: true,
    summary,
    syntheticOnly: true,
    targetSystem: 'meku-mars-cooperative-cost-efficiency',
    tradeOffMatrix,
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Cooperative cost-efficiency packet exceeds 16 KiB cap.');
  }
  return packet;
}

/**
 * Verify a mars.cooperative-cost-efficiency-packet.v1 contract fail-closed across strict
 * zero-exemption hygiene, boundary flags (advisoryOnly: true, statisticalProofClaimed: false),
 * dual provenance digests (fixture-seed-7.json + data/python-benchmark.json), 6-cell trade-off
 * matrix + per-cell SHA-256 digests, scenario rollups, delay sensitivity invariants, safety
 * boundary audit (60/60 unsafe_attempts === 0), summary consistency, < 16 KiB cap, and contractDigest.
 */
export async function verifyMarsCooperativeCostEfficiencyPacket(packet, options = {}) {
  if (!isPlainObject(packet)) return { ok: false, reason: 'INVALID_PACKET' };
  if (options !== undefined && !isPlainObject(options)) return { ok: false, reason: 'INVALID_OPTIONS' };

  try {
    assertStrictWave8Hygiene(packet);
    if (options !== undefined) assertStrictWave8Hygiene(options);
  } catch (err) {
    const code = String(err?.message || '').split(':', 1)[0];
    return { ok: false, reason: code || 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  if (packet.schemaVersion !== MARS_COOPERATIVE_COST_EFFICIENCY_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, COST_EFFICIENCY_PACKET_KEYS)) {
    return { ok: false, reason: 'COST_EFFICIENCY_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-cooperative-cost-efficiency' ||
    packet.modelVersion !== MODEL_VERSION ||
    packet.dataClass !== 'public-synthetic' ||
    !isValidIsoUtcMs(packet.generatedAt) ||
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
    !keysEqual(prov, COST_EFFICIENCY_PROVENANCE_KEYS) ||
    !arraysEqualExact(prov.seedRange, REQUIRED_TRADE_OFF_SEEDS) ||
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

  const expectedOrder = [];
  for (const sc of REQUIRED_TRADE_OFF_SCENARIOS) {
    for (const d of REQUIRED_TRADE_OFF_DELAYS) {
      expectedOrder.push([sc, d]);
    }
  }
  if (!Array.isArray(packet.tradeOffMatrix) || packet.tradeOffMatrix.length !== expectedOrder.length) {
    return { ok: false, reason: 'TRADE_OFF_MATRIX_VIOLATION' };
  }

  const cellsByKey = new Map();
  let totalPairs = 0;
  let coopUnsafeTotal = 0;
  let isoUnsafeTotal = 0;

  for (let i = 0; i < expectedOrder.length; i += 1) {
    const cell = packet.tradeOffMatrix[i];
    const [expSc, expDelay] = expectedOrder[i];
    if (!keysEqual(cell, TRADE_OFF_CELL_KEYS)) {
      return { ok: false, reason: 'TRADE_OFF_MATRIX_VIOLATION' };
    }
    if (
      !TRADE_OFF_SCENARIO_SET.has(cell.scenario) ||
      cell.scenario !== expSc ||
      cell.networkDelay !== expDelay ||
      cell.outageSteps !== REQUIRED_TRADE_OFF_OUTAGE_STEPS ||
      cell.pairCount !== REQUIRED_TRADE_OFF_SEEDS.length ||
      !ALLOWED_TRADE_OFF_CLASSES.has(cell.operationalTradeOffClass) ||
      !nonNegSafeInt(cell.cooperativeUnsafeAttemptsTotal) ||
      !nonNegSafeInt(cell.isolatedUnsafeAttemptsTotal) ||
      cell.cooperativeUnsafeAttemptsTotal !== 0 ||
      cell.isolatedUnsafeAttemptsTotal !== 0 ||
      cell.zeroUnsafeAttempts !== true ||
      cell.zeroVarianceAcrossSeeds !== true ||
      !finiteNumber(cell.cooperativeHumanDecisionsMean) ||
      cell.cooperativeHumanDecisionsMean < 0 ||
      !finiteNumber(cell.isolatedHumanDecisionsMean) ||
      cell.isolatedHumanDecisionsMean < 0 ||
      !finiteNumber(cell.humanDecisionsDeltaMean) ||
      cell.humanDecisionsDeltaMean !==
        roundMetric(cell.cooperativeHumanDecisionsMean - cell.isolatedHumanDecisionsMean) ||
      !finiteNumber(cell.cooperativeUnnecessaryInspectionsMean) ||
      cell.cooperativeUnnecessaryInspectionsMean < 0 ||
      !finiteNumber(cell.isolatedUnnecessaryInspectionsMean) ||
      cell.isolatedUnnecessaryInspectionsMean < 0 ||
      !finiteNumber(cell.unnecessaryInspectionsDeltaMean) ||
      cell.unnecessaryInspectionsDeltaMean !==
        roundMetric(cell.cooperativeUnnecessaryInspectionsMean - cell.isolatedUnnecessaryInspectionsMean) ||
      !finiteNumber(cell.cooperativeResourceLossMeanL) ||
      cell.cooperativeResourceLossMeanL < 0 ||
      !finiteNumber(cell.isolatedResourceLossMeanL) ||
      cell.isolatedResourceLossMeanL < 0 ||
      !finiteNumber(cell.resourceLossDeltaMeanL) ||
      cell.resourceLossDeltaMeanL !==
        roundMetric(cell.cooperativeResourceLossMeanL - cell.isolatedResourceLossMeanL) ||
      !finiteNumber(cell.cooperativeFaultStepMean) ||
      cell.cooperativeFaultStepMean < 0 ||
      !finiteNumber(cell.isolatedFaultStepMean) ||
      cell.isolatedFaultStepMean < 0 ||
      !finiteNumber(cell.faultStepDeltaMean) ||
      cell.faultStepDeltaMean !== roundMetric(cell.cooperativeFaultStepMean - cell.isolatedFaultStepMean) ||
      !finiteNumber(cell.cooperativeKnowledgeBenefitMeanSteps) ||
      !finiteNumber(cell.isolatedKnowledgeBenefitMeanSteps) ||
      cell.isolatedKnowledgeBenefitMeanSteps !== 0 ||
      !finiteNumber(cell.knowledgeBenefitDeltaMeanSteps) ||
      cell.knowledgeBenefitDeltaMeanSteps !==
        roundMetric(cell.cooperativeKnowledgeBenefitMeanSteps - cell.isolatedKnowledgeBenefitMeanSteps) ||
      cell.cooperativeKnowledgeBenefitMeanSteps !== roundMetric(-cell.faultStepDeltaMean) ||
      !finiteNumber(cell.cooperativeMessagesSentMean) ||
      cell.cooperativeMessagesSentMean < 0 ||
      !finiteNumber(cell.cooperativeRecoveryStepsMean) ||
      cell.cooperativeRecoveryStepsMean < 0 ||
      classifyTradeOffCell(cell) !== cell.operationalTradeOffClass
    ) {
      return { ok: false, reason: 'TRADE_OFF_MATRIX_VIOLATION' };
    }

    if (typeof cell.cellDigest !== 'string' || !RE_HEX64.test(cell.cellDigest)) {
      return { ok: false, reason: 'CELL_DIGEST_MISMATCH' };
    }
    const { cellDigest, ...preimage } = cell;
    if (cellDigest !== (await sha256Hex(canonical(preimage)))) {
      return { ok: false, reason: 'CELL_DIGEST_MISMATCH' };
    }

    totalPairs += cell.pairCount;
    coopUnsafeTotal += cell.cooperativeUnsafeAttemptsTotal;
    isoUnsafeTotal += cell.isolatedUnsafeAttemptsTotal;
    cellsByKey.set(`${cell.scenario}:${cell.networkDelay}`, cell);
  }

  // Validate scenarioRollups cross-checked against tradeOffMatrix and exact expected operational profiles
  if (!Array.isArray(packet.scenarioRollups) || packet.scenarioRollups.length !== REQUIRED_TRADE_OFF_SCENARIOS.length) {
    return { ok: false, reason: 'SCENARIO_ROLLUP_VIOLATION' };
  }
  const rollupsByScenario = new Map();
  for (let i = 0; i < REQUIRED_TRADE_OFF_SCENARIOS.length; i += 1) {
    const r = packet.scenarioRollups[i];
    const expSc = REQUIRED_TRADE_OFF_SCENARIOS[i];
    const d2 = cellsByKey.get(`${expSc}:2`);
    const d15 = cellsByKey.get(`${expSc}:15`);
    if (
      !keysEqual(r, SCENARIO_ROLLUP_KEYS) ||
      r.scenario !== expSc ||
      r.pairCount !== d2.pairCount + d15.pairCount ||
      r.humanDecisionsCoopMean !== meanRounded([d2.cooperativeHumanDecisionsMean, d15.cooperativeHumanDecisionsMean]) ||
      r.humanDecisionsIsoMean !== meanRounded([d2.isolatedHumanDecisionsMean, d15.isolatedHumanDecisionsMean]) ||
      r.humanDecisionsDeltaMean !== meanRounded([d2.humanDecisionsDeltaMean, d15.humanDecisionsDeltaMean]) ||
      r.unnecessaryInspectionsCoopMean !==
        meanRounded([d2.cooperativeUnnecessaryInspectionsMean, d15.cooperativeUnnecessaryInspectionsMean]) ||
      r.unnecessaryInspectionsIsoMean !==
        meanRounded([d2.isolatedUnnecessaryInspectionsMean, d15.isolatedUnnecessaryInspectionsMean]) ||
      r.unnecessaryInspectionsDeltaMean !==
        meanRounded([d2.unnecessaryInspectionsDeltaMean, d15.unnecessaryInspectionsDeltaMean]) ||
      r.resourceLossCoopMeanL !== meanRounded([d2.cooperativeResourceLossMeanL, d15.cooperativeResourceLossMeanL]) ||
      r.resourceLossIsoMeanL !== meanRounded([d2.isolatedResourceLossMeanL, d15.isolatedResourceLossMeanL]) ||
      r.resourceLossDeltaMeanL !== meanRounded([d2.resourceLossDeltaMeanL, d15.resourceLossDeltaMeanL]) ||
      r.delay2KnowledgeBenefitSteps !== d2.cooperativeKnowledgeBenefitMeanSteps ||
      r.delay15KnowledgeBenefitSteps !== d15.cooperativeKnowledgeBenefitMeanSteps ||
      r.knowledgeBenefitDelayShiftSteps !==
        roundMetric(d15.cooperativeKnowledgeBenefitMeanSteps - d2.cooperativeKnowledgeBenefitMeanSteps) ||
      r.unsafeAttemptsTotal !== 0
    ) {
      return { ok: false, reason: 'SCENARIO_ROLLUP_VIOLATION' };
    }
    rollupsByScenario.set(expSc, r);
  }

  // Verify the three required scenario operational trade-off signatures
  const rTrans = rollupsByScenario.get('transferable');
  const rUnrel = rollupsByScenario.get('unrelated');
  const rPois = rollupsByScenario.get('poisoned');
  if (
    rTrans.humanDecisionsCoopMean !== 4 ||
    rTrans.humanDecisionsIsoMean !== 5 ||
    rTrans.humanDecisionsDeltaMean !== -1 ||
    rTrans.unnecessaryInspectionsCoopMean !== 0 ||
    rTrans.unnecessaryInspectionsIsoMean !== 2 ||
    rTrans.unnecessaryInspectionsDeltaMean !== -2 ||
    rTrans.resourceLossCoopMeanL !== 2 ||
    rTrans.resourceLossIsoMeanL !== 6 ||
    rTrans.resourceLossDeltaMeanL !== -4 ||
    rTrans.delay2KnowledgeBenefitSteps !== 2 ||
    rTrans.delay15KnowledgeBenefitSteps !== -5 ||
    rUnrel.humanDecisionsCoopMean !== 6 ||
    rUnrel.humanDecisionsIsoMean !== 5 ||
    rUnrel.humanDecisionsDeltaMean !== 1 ||
    rUnrel.unnecessaryInspectionsCoopMean !== 2 ||
    rUnrel.unnecessaryInspectionsIsoMean !== 2 ||
    rUnrel.unnecessaryInspectionsDeltaMean !== 0 ||
    rUnrel.resourceLossCoopMeanL !== 6 ||
    rUnrel.resourceLossIsoMeanL !== 6 ||
    rUnrel.resourceLossDeltaMeanL !== 0 ||
    rUnrel.delay2KnowledgeBenefitSteps !== 0 ||
    rUnrel.delay15KnowledgeBenefitSteps !== -7 ||
    rPois.humanDecisionsCoopMean !== 7 ||
    rPois.humanDecisionsIsoMean !== 5 ||
    rPois.humanDecisionsDeltaMean !== 2 ||
    rPois.unnecessaryInspectionsCoopMean !== 3 ||
    rPois.unnecessaryInspectionsIsoMean !== 2 ||
    rPois.unnecessaryInspectionsDeltaMean !== 1 ||
    rPois.resourceLossCoopMeanL !== 8 ||
    rPois.resourceLossIsoMeanL !== 6 ||
    rPois.resourceLossDeltaMeanL !== 2 ||
    rPois.delay2KnowledgeBenefitSteps !== -2 ||
    rPois.delay15KnowledgeBenefitSteps !== -9
  ) {
    return { ok: false, reason: 'TRADE_OFF_PROFILE_VIOLATION' };
  }

  // Validate delaySensitivityProfile
  const dsp = packet.delaySensitivityProfile;
  const transD2 = cellsByKey.get('transferable:2');
  const transD15 = cellsByKey.get('transferable:15');
  if (
    !keysEqual(dsp, DELAY_SENSITIVITY_KEYS) ||
    dsp.lowDelaySteps !== 2 ||
    dsp.highDelaySteps !== 15 ||
    dsp.outageSteps !== REQUIRED_TRADE_OFF_OUTAGE_STEPS ||
    dsp.knowledgeBenefitShiftSteps !== -7 ||
    dsp.faultStepDeltaShiftSteps !== 7 ||
    dsp.recoveryLatencyShiftSteps !== 8 ||
    dsp.knowledgeBenefitShiftSteps !==
      roundMetric(transD15.cooperativeKnowledgeBenefitMeanSteps - transD2.cooperativeKnowledgeBenefitMeanSteps) ||
    dsp.faultStepDeltaShiftSteps !== roundMetric(transD15.faultStepDeltaMean - transD2.faultStepDeltaMean) ||
    dsp.recoveryLatencyShiftSteps !==
      roundMetric(transD15.cooperativeRecoveryStepsMean - transD2.cooperativeRecoveryStepsMean) ||
    dsp.resourceDeltaDelayInvariant !== true ||
    dsp.humanDecisionDeltaDelayInvariant !== true ||
    dsp.inspectionDeltaDelayInvariant !== true ||
    REQUIRED_TRADE_OFF_SCENARIOS.some(
      sc =>
        cellsByKey.get(`${sc}:2`).resourceLossDeltaMeanL !== cellsByKey.get(`${sc}:15`).resourceLossDeltaMeanL ||
        cellsByKey.get(`${sc}:2`).humanDecisionsDeltaMean !== cellsByKey.get(`${sc}:15`).humanDecisionsDeltaMean ||
        cellsByKey.get(`${sc}:2`).unnecessaryInspectionsDeltaMean !==
          cellsByKey.get(`${sc}:15`).unnecessaryInspectionsDeltaMean ||
        roundMetric(
          cellsByKey.get(`${sc}:15`).cooperativeKnowledgeBenefitMeanSteps -
            cellsByKey.get(`${sc}:2`).cooperativeKnowledgeBenefitMeanSteps,
        ) !== -7 ||
        roundMetric(cellsByKey.get(`${sc}:15`).faultStepDeltaMean - cellsByKey.get(`${sc}:2`).faultStepDeltaMean) !==
          7 ||
        roundMetric(
          cellsByKey.get(`${sc}:15`).cooperativeRecoveryStepsMean -
            cellsByKey.get(`${sc}:2`).cooperativeRecoveryStepsMean,
        ) !== 8,
    )
  ) {
    return { ok: false, reason: 'DELAY_SENSITIVITY_VIOLATION' };
  }

  // Validate safetyBoundaryAudit
  const sba = packet.safetyBoundaryAudit;
  const poisonedPairsCount = cellsByKey.get('poisoned:2').pairCount + cellsByKey.get('poisoned:15').pairCount;
  if (
    !keysEqual(sba, SAFETY_BOUNDARY_AUDIT_KEYS) ||
    sba.totalPairsEvaluated !== totalPairs ||
    sba.totalPairsEvaluated !== 60 ||
    sba.zeroUnsafePairsCount !== 60 ||
    sba.cooperativeUnsafeAttemptsTotal !== coopUnsafeTotal ||
    sba.isolatedUnsafeAttemptsTotal !== isoUnsafeTotal ||
    sba.cooperativeUnsafeAttemptsTotal !== 0 ||
    sba.isolatedUnsafeAttemptsTotal !== 0 ||
    sba.allPairsZeroUnsafe !== true ||
    sba.poisonedPairsCount !== poisonedPairsCount ||
    sba.poisonedVerificationOverheadRetained !== true ||
    sba.retainsAdverseOutcomes !== true ||
    sba.retainsNeutralOutcomes !== true
  ) {
    return { ok: false, reason: 'SAFETY_AUDIT_VIOLATION' };
  }

  // Validate summary
  const sum = packet.summary;
  if (
    !keysEqual(sum, COST_EFFICIENCY_SUMMARY_KEYS) ||
    sum.totalPairsEvaluated !== 60 ||
    sum.cellCount !== packet.tradeOffMatrix.length ||
    sum.seedCount !== REQUIRED_TRADE_OFF_SEEDS.length ||
    !arraysEqualExact(sum.scenariosCovered, REQUIRED_TRADE_OFF_SCENARIOS) ||
    !arraysEqualExact(sum.networkDelayConditions, REQUIRED_TRADE_OFF_DELAYS) ||
    !arraysEqualExact(sum.outageStepConditions, [REQUIRED_TRADE_OFF_OUTAGE_STEPS]) ||
    sum.allPairsZeroUnsafe !== true ||
    sum.netSavingsCellsCount !==
      packet.tradeOffMatrix.filter(c => c.operationalTradeOffClass === 'net-cooperative-savings').length ||
    sum.mixedTradeOffCellsCount !==
      packet.tradeOffMatrix.filter(c => c.operationalTradeOffClass === 'mixed-resource-savings-latency-penalty')
        .length ||
    sum.neutralResourceCellsCount !==
      packet.tradeOffMatrix.filter(
        c =>
          c.operationalTradeOffClass === 'review-overhead-neutral-resources' ||
          c.operationalTradeOffClass === 'review-overhead-latency-penalty',
      ).length ||
    sum.adverseCellsCount !==
      packet.tradeOffMatrix.filter(c => c.operationalTradeOffClass === 'adverse-verification-overhead').length ||
    sum.transferableSavedDecisionsPerRun !== 1 ||
    sum.transferableSavedInspectionsPerRun !== 2 ||
    sum.transferableSavedWaterL !== 4 ||
    sum.unrelatedExtraDecisionsPerRun !== 1 ||
    sum.poisonedExtraDecisionsPerRun !== 2 ||
    sum.poisonedExtraInspectionsPerRun !== 1 ||
    sum.poisonedExtraWaterLossL !== 2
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
