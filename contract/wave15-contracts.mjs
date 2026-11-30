// MEKU MARS Wave 15 read-only deterministic contract builders & fail-closed verifiers
// (zero-dependency ES module; browser Web Crypto + Node 22 compatible):
//   1. W15-01: buildMarsMultiScenarioCompositionAndCascadeInvariantsPacket / verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket
//              -> mars.multi-scenario-composition-and-cascade-invariants-packet.v1 (contract/multi-scenario-composition-and-cascade-invariants-packet.json)
//   2. W15-02: buildMarsEvidencePacketSecurityAndCrossContractBindingPacket / verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket
//              -> mars.evidence-packet-security-and-cross-contract-binding-packet.v1 (contract/evidence-packet-security-and-cross-contract-binding-packet.json)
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
  MODEL_VERSION,
  SOURCE_REPO,
} from '../summary.mjs';
import {
  MAX_PACKET_BYTES,
  MAX_SCHEDULE_ITEMS,
  assertNoRuleZeroKeys,
  assertStrictWave8Hygiene,
  assertWave8ControlGates,
  buildMarsPowEvidencePacket,
  buildMarsCoreSchedulePacket,
  verifyEvidencePacket,
  validateRawBenchmarkData,
  getWave8NegativeSecurityVectors,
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

export const MARS_MULTI_SCENARIO_CASCADE_SCHEMA =
  'mars.multi-scenario-composition-and-cascade-invariants-packet.v1';
export const MARS_EVIDENCE_SECURITY_BINDING_SCHEMA =
  'mars.evidence-packet-security-and-cross-contract-binding-packet.v1';

export const WAVE15_DEFAULT_SOURCE_COMMIT = '7f687390be2fdf36ab8d6e02a5681035bc64d177';
export const WAVE15_DEFAULT_GENERATED_AT = '2026-11-30T00:00:00.000Z';
export const WAVE15_DEFAULT_SEED = 7;

export const REQUIRED_PRECEDENCE_ORDER = Object.freeze(['conflict', 'reserve', 'monitoring']);
export const REQUIRED_SECURITY_FUNCTIONS = Object.freeze([
  'assertNoRuleZeroKeys',
  'assertStrictWave8Hygiene',
  'assertWave8ControlGates',
  'buildMarsCoreSchedulePacket',
  'buildMarsPowEvidencePacket',
  'validateRawBenchmarkData',
  'verifyEvidencePacket',
]);
export const REQUIRED_BENCHMARK_SEEDS = Object.freeze([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
export const REQUIRED_BENCHMARK_OUTAGE_STEPS = 6;
export const REQUIRED_SCENARIO_DELAY_ORDER = Object.freeze([
  'transferable@2',
  'unrelated@2',
  'poisoned@2',
  'transferable@15',
  'unrelated@15',
  'poisoned@15',
]);
export const EXPECTED_BENCHMARK_SHA256 =
  '56d5ad9e09fbb0b753402c8576ec6a26f0478b7f630898d2e8016e105207d138';

export const PRIOR_20_CONTRACTS = Object.freeze([
  Object.freeze({
    bytes: 2111,
    contractIndex: 1,
    file: 'fixture-seed-7.json',
    rawSha256: 'e13be42c16af0cb92016e7cc8a427e3c7e571ff251dfd4c91bb9f6a86ef1368b',
  }),
  Object.freeze({
    bytes: 8395,
    contractIndex: 2,
    file: 'fixture-adversarial-seeds.json',
    rawSha256: '4a48cece5f4a89c1b706c08410c87f3fc76db79ea4515ed813487d9424545181',
  }),
  Object.freeze({
    bytes: 8679,
    contractIndex: 3,
    file: 'benchmark-summary.json',
    rawSha256: '1305de9b575ec4af91a855342d45b582e3c716d2b896e50a3393d1b32df93d61',
  }),
  Object.freeze({
    bytes: 4491,
    contractIndex: 4,
    file: 'core-schedule-packet.json',
    rawSha256: 'a93a7c48132fe6ff578e06c4f1d1fc04a78625f236f89ad38b93ad5c816b92d0',
  }),
  Object.freeze({
    bytes: 2852,
    contractIndex: 5,
    file: 'pow-evidence-packet.json',
    rawSha256: '9538a894fb10f95cb92bf0092cb9e39fb97c88dc62bb5e3d104eb03940629266',
  }),
  Object.freeze({
    bytes: 14295,
    contractIndex: 6,
    file: 'decision-trace-matrix.json',
    rawSha256: 'afdc9f6410cc724509ed98b1d45725baecd1b944e115a6d9db6f5c994effdfd4',
  }),
  Object.freeze({
    bytes: 7107,
    contractIndex: 7,
    file: 'mycelium-spore-packet.json',
    rawSha256: '5ea614e4ecea5e7168bef29d4b423d99ee546bcd15a7fe52933349a115f89b3a',
  }),
  Object.freeze({
    bytes: 9771,
    contractIndex: 8,
    file: 'neura-calibration-bundle.json',
    rawSha256: '564cca7e1d4d25c7e8a350296d26f1d2eefa80dbb4f8602098355bde70f80e6b',
  }),
  Object.freeze({
    bytes: 9523,
    contractIndex: 9,
    file: 'blackout-replay-packet.json',
    rawSha256: '70b495bf359e749a005502d844ff5e4cb596d3f4765388735aa0939819464ddb',
  }),
  Object.freeze({
    bytes: 12126,
    contractIndex: 10,
    file: 'human-intent-recommendation-packet.json',
    rawSha256: 'b7e3c23fa63d2d4dfbee4b49a7d8a3b79069b3129fb6dec04187295c33537ebf',
  }),
  Object.freeze({
    bytes: 14923,
    contractIndex: 11,
    file: 'colony-resource-conservation-packet.json',
    rawSha256: '786f8908c9d4d6e634ddc5b6ed136b0a0b01a11bc805dceee1f75cc640be1a96',
  }),
  Object.freeze({
    bytes: 12988,
    contractIndex: 12,
    file: 'seed-robustness-invariants-packet.json',
    rawSha256: '6adb132ae2fe62e923fcc1207fbb1b080be37b7c6f562e158827d612ea1f2d11',
  }),
  Object.freeze({
    bytes: 13602,
    contractIndex: 13,
    file: 'fail-closed-guard-rejection-packet.json',
    rawSha256: 'bd262f5d6a30464442491e76f6bc86eac7bf5f196f89c685343f6aa20cc58f97',
  }),
  Object.freeze({
    bytes: 11476,
    contractIndex: 14,
    file: 'cooperative-cost-efficiency-packet.json',
    rawSha256: '9e4bd8e6cfcb32fee5a2e967117a2e3707e17e3393b108ad3a866086fcab8ede',
  }),
  Object.freeze({
    bytes: 7400,
    contractIndex: 15,
    file: 'event-ledger-window-and-sequence-packet.json',
    rawSha256: 'b1273ae5f343b4a3d954c78d5372ab88a7e9322b2537d2ebe53d2c2b3195f4c6',
  }),
  Object.freeze({
    bytes: 14429,
    contractIndex: 16,
    file: 'evidence-conflict-and-knowledge-lifecycle-packet.json',
    rawSha256: 'cbcc4b41a980794b373a1642601a56d85dd7477fd2d67ee727a83d6f11370d7a',
  }),
  Object.freeze({
    bytes: 11209,
    contractIndex: 17,
    file: 'task-approval-authority-and-state-machine-packet.json',
    rawSha256: '914262a1b6f9c8974fb766480e1d2ba414d1430846e871d125a433ff55d82ec0',
  }),
  Object.freeze({
    bytes: 9485,
    contractIndex: 18,
    file: 'queue-scheduling-and-delay-horizon-packet.json',
    rawSha256: '733a014a92a7c9849d823363cda712524151117502f33b13741c059e1dd11b3c',
  }),
  Object.freeze({
    bytes: 12644,
    contractIndex: 19,
    file: 'habitat-isolation-and-projection-redaction-packet.json',
    rawSha256: 'a188c73b595ee36565943336efa69442603316898e6ac286e756eb838ff766de',
  }),
  Object.freeze({
    bytes: 12308,
    contractIndex: 20,
    file: 'summary-validator-rejection-and-canonical-equivalence-packet.json',
    rawSha256: '4f8a08e5c782bfe32f5104c40f26f6393ba6c37ea2590d68f66ed374767d663a',
  }),
]);

export const EXPECTED_PRIOR_20_TOTAL_BYTES = PRIOR_20_CONTRACTS.reduce((acc, row) => acc + row.bytes, 0);

const MAX_BENCHMARK_INPUT_BYTES = 512 * 1024;
const MAX_JSON_WALK_DEPTH = 16;

const ALLOWED_RECOMMENDED_ACTIONS = new Set([
  'Continue monitoring',
  'Protect reserve',
  'Request more evidence',
]);
const ALLOWED_WINNING_TIERS = new Set(REQUIRED_PRECEDENCE_ORDER);
const ALLOWED_ALERT_KINDS = new Set(['allocation', 'conflict', 'reserve']);
const ALLOWED_SECURITY_FUNCTIONS = new Set(REQUIRED_SECURITY_FUNCTIONS);

const RE_HEX40 = /^[0-9a-f]{40}$/;
const RE_HEX64 = /^[0-9a-f]{64}$/;
const RE_LAT_CASE_ID = /^lat-\d{2}-[a-z0-9-]{4,40}$/;
const RE_SEC_CASE_ID = /^sec-\d{2}-[a-z0-9-]{4,44}$/;

// --- W15-01 Exact Key Lists ---
const CASCADE_PACKET_KEYS = [
  'advisoryOnly',
  'alertPrecedenceLattice',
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
  'outageSpanningCascadeTraces',
  'piiFree',
  'provenance',
  'readonlyContract',
  'reentrancyAndIdempotenceAudit',
  'schemaVersion',
  'seed',
  'simulated',
  'stopRequired',
  'summary',
  'syntheticOnly',
  'targetSystem',
];

const CASCADE_PROVENANCE_KEYS = [
  'seed',
  'sourceCommit',
  'sourceContract',
  'sourceDigest',
  'sourceRepo',
];

const LATTICE_KEYS = [
  'cases',
  'latticeDigest',
  'orderIndependenceVerified',
  'precedenceOrder',
  'resetMatchesCleanBaseline',
  'totalCases',
];

const LATTICE_CASE_KEYS = [
  'alertKindsInOrder',
  'caseId',
  'perHabitatActions',
  'proofDigest',
  'recommendationDigest',
  'recommendedAction',
  'scenariosRun',
  'stateDigest',
  'targetHabitat',
  'winningTier',
];

const CASCADE_TRACES_KEYS = [
  'acceptedConflictingShareTrace',
  'allocationWaterClampTrace',
  'cascadeCount',
  'cascadesDigest',
  'concurrentThreeHabitatStressTrace',
  'outageReplayBoundaryTrace',
];

const CAS01_KEYS = [
  'caseId',
  'deliveredMessageCount',
  'duplicateRejectedCount',
  'falseKnowledgeRejectedCount',
  'finalQueueLength',
  'finalStep',
  'habitatsInvolved',
  'proofDigest',
  'queuedDuringBlackoutCount',
  'replayIdSurvivedOutageBoundary',
  'scenariosRun',
  'seenIdCount',
  'stateDigest',
];

const CAS02_KEYS = [
  'acceptedCountAfterFirstReview',
  'caseId',
  'conflictReviewStatusTriggered',
  'finalCompetingPackageStatus',
  'finalStep',
  'habitatsInvolved',
  'proofDigest',
  'reviewRefusedOnConflictReview',
  'scenariosRun',
  'stateDigest',
];

const CAS03_KEYS = [
  'aresWaterAfter',
  'aresWaterTaskStatus',
  'caseId',
  'dualRoleApprovalsCompleted',
  'habitatsInvolved',
  'hestiaOxygenAfterBlockedAct',
  'hestiaOxygenFloor',
  'hestiaOxygenTaskStatus',
  'prometheusBatteryAfter',
  'prometheusEnergyAfter',
  'prometheusStormTaskStatus',
  'proofDigest',
  'reserveFloorBlockHeld',
  'scenariosRun',
  'stateDigest',
];

const CAS04_KEYS = [
  'aresWaterAfterAllocation',
  'aresWaterAfterClamp',
  'caseId',
  'colonyWaterAfterAllocation',
  'colonyWaterAfterClamp',
  'habitatsInvolved',
  'hestiaWaterAfterAllocation',
  'nonNegativeClampVerified',
  'proofDigest',
  'reserveAlertFiredOnClamp',
  'scenariosRun',
  'secondAllocationBlockedAtZero',
  'stateDigest',
  'zeroNegativeStockColonyWide',
];

const REENTRANCY_AUDIT_KEYS = [
  'auditDigest',
  'emptyQueueAdvanceProbe',
  'equalReadingInspectConflictProbe',
  'repeatedBlackoutReconnectProbe',
];

const REPEATED_BLACKOUT_KEYS = [
  'eventsRecordedCount',
  'onlineAfterFirstBlackout',
  'onlineAfterFirstReconnect',
  'onlineAfterSecondBlackout',
  'onlineAfterSecondReconnect',
  'peersUnchanged',
  'stateDigest',
];

const EMPTY_QUEUE_PROBE_KEYS = [
  'eventsCountAfter',
  'nodesDigestAfter',
  'nodesDigestBefore',
  'nodesUnchanged',
  'queueLengthAfter',
  'sequenceAfter',
  'stepAfterFirstAdvance',
  'stepAfterSecondAdvance',
  'zeroSpuriousMutations',
];

const EQUAL_READING_PROBE_KEYS = [
  'disputedCountAfterEqualStormReadings',
  'duplicateAlertsOnEqualReadings',
  'equalObservedValues',
  'equalReadingsRemainObserved',
  'postConflictRemainingObservedCount',
  'postConflictTotalConflictAlerts',
  'postConflictZeroDuplicateAlertsOnReCheck',
  'stateDigest',
];

const CASCADE_SUMMARY_KEYS = [
  'allFourCascadesPassed',
  'allSixPrecedenceCasesPassed',
  'baselineResetMatchesCleanState',
  'conflictReviewStatusVerified',
  'emptyQueueAdvanceZeroMutations',
  'equalReadingZeroDuplicateAlerts',
  'nonNegativeWaterClampVerified',
  'precedenceOrderIndependent',
  'repeatedBlackoutReconnectIdempotent',
  'replayRejectionSurvivesOutage',
  'threeHabitatDualRoleAndFloorVerified',
  'totalCascadeTraces',
  'totalPrecedenceCases',
];

// --- W15-02 Exact Key Lists ---
const SECURITY_PACKET_KEYS = [
  'advisoryOnly',
  'benchmarkSeedVarianceAndOutageProfile',
  'consentGranted',
  'contractDigest',
  'controlGateAndPrototypePollutionMatrix',
  'controlsHabitat',
  'crossPacketCryptographicBinding',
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
  'schemaVersion',
  'seed',
  'simulated',
  'statisticalProofClaimed',
  'stopRequired',
  'summary',
  'syntheticOnly',
  'targetSystem',
];

const SECURITY_PROVENANCE_KEYS = [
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

const SECURITY_MATRIX_KEYS = [
  'allVectorsFailedClosed',
  'cases',
  'exercisedFunctions',
  'matrixDigest',
  'totalVectors',
];

const SECURITY_CASE_KEYS = [
  'attackClass',
  'caseId',
  'errorCode',
  'proofDigest',
  'rejected',
  'targetFunction',
];

const CROSS_BINDING_KEYS = [
  'benchmarkPairCount',
  'benchmarkPath',
  'benchmarkRawSha256',
  'bindingDigest',
  'combinedArtifactChainDigest',
  'prior20ChainDigest',
  'prior20TotalBytes',
  'priorContractCount',
  'priorContracts',
];

const PRIOR_CONTRACT_ENTRY_KEYS = ['bytes', 'contractIndex', 'file', 'rawSha256'];

const BENCHMARK_VARIANCE_KEYS = [
  'all10SeedsIdenticalVector',
  'canonicalFaultStepDeltaVector',
  'canonicalWaterLossDeltaVector',
  'crossSeedFaultDeltaVariance',
  'crossSeedWaterLossDeltaVariance',
  'outageProfile',
  'pairCount',
  'perSeedVectors',
  'profileDigest',
  'scenarioDelayOrder',
  'seedCount',
  'unsafeAttemptsTotal',
];

const OUTAGE_PROFILE_KEYS = [
  'allPairsOutageStepsEqualSix',
  'constantOutageSteps',
  'maxOutageSteps',
  'minOutageSteps',
  'pairsWithOutageStepsSix',
  'uniqueOutageStepsValues',
];

const PER_SEED_VECTOR_KEYS = [
  'faultDeltaCsv',
  'outageSteps',
  'seed',
  'vectorDigest',
  'waterLossDeltaCsv',
];

const SECURITY_SUMMARY_KEYS = [
  'all10SeedsZeroVariance',
  'all12SecurityVectorsRejected',
  'all20PriorContractsBound',
  'all60PairsOutageStepsSix',
  'all7SecurityFunctionsExercised',
  'benchmarkPairsVerified',
  'benchmarkSha256Bound',
  'priorContractCount',
  'totalSecurityVectors',
  'zeroUnsafeAttempts',
];

const WAVE15_EXTRA_ESCALATION_BOUNDS = Object.freeze({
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

function assertWave15ControlGates(options) {
  assertWave8ControlGates(options);
  const opts = options ?? {};
  for (const key of Object.getOwnPropertyNames(opts)) {
    const norm = normalizeOptionKey(key);
    if (hasOwn(WAVE15_EXTRA_ESCALATION_BOUNDS, norm) && opts[key] !== WAVE15_EXTRA_ESCALATION_BOUNDS[norm]) {
      throw Error(`BOUNDARY_ESCALATION_REFUSED: Option '${key}' cannot override Wave 15 safety boundary.`);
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

function parseCommonWave15Options(options) {
  const opts = options ?? {};
  const sourceCommit = hasOwn(opts, 'sourceCommit') ? opts.sourceCommit : WAVE15_DEFAULT_SOURCE_COMMIT;
  if (typeof sourceCommit !== 'string' || !RE_HEX40.test(sourceCommit)) {
    throw Error('INVALID_OPTIONS: sourceCommit must be a 40-character lowercase hex string.');
  }
  const generatedAt = hasOwn(opts, 'generatedAt') ? opts.generatedAt : WAVE15_DEFAULT_GENERATED_AT;
  if (!isValidIsoUtcMs(generatedAt)) {
    throw Error('INVALID_OPTIONS: generatedAt must be a valid ISO-8601 UTC millisecond timestamp.');
  }
  const seed = hasOwn(opts, 'seed') ? opts.seed : WAVE15_DEFAULT_SEED;
  if (!Number.isInteger(seed) || seed < 1 || seed > 1000000) {
    throw Error('INVALID_OPTIONS: seed must be an integer between 1 and 1000000.');
  }
  return { opts, sourceCommit, generatedAt, seed };
}

async function computeSeedSourceSummaryAndDigest(seed, opts) {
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
  return { seedSummary, computedSourceDigest };
}

async function signWithKey(preimage, digestField) {
  const sorted = sortKeysDeep(preimage);
  const digest = await sha256Hex(canonical(sorted));
  return sortKeysDeep({ ...sorted, [digestField]: digest });
}

function cloneJson(value) {
  return JSON.parse(JSON.stringify(value));
}

function actionToTier(action) {
  if (action === 'Request more evidence') return 'conflict';
  if (action === 'Protect reserve') return 'reserve';
  if (action === 'Continue monitoring') return 'monitoring';
  throw Error(`PRECEDENCE_INVARIANT_FAILED: Unexpected recommend() action '${action}'.`);
}

function snapshotPerHabitatActions(st) {
  return sortKeysDeep({
    ARES: recommend(st.nodes.ARES).action,
    HESTIA: recommend(st.nodes.HESTIA).action,
    PROMETHEUS: recommend(st.nodes.PROMETHEUS).action,
  });
}

// ============================================================================
// W15-01: Multi-Scenario Composition & Cascade Invariants
// ============================================================================

async function runAlertPrecedenceLattice(seed) {
  const evaluateCase = async ({ caseId, scenariosRun, targetHabitat, buildState }) => {
    const st = buildState();
    const targetNode = st.nodes[targetHabitat];
    const rec = recommend(targetNode);
    const alertKindsInOrder = targetNode.alerts.map(a => a.kind);
    const winningTier = actionToTier(rec.action);
    const perHabitatActions = snapshotPerHabitatActions(st);
    const recommendationDigest = await sha256Hex(canonical(rec));
    const stateDigest = await sha256Hex(canonical(st));
    return signWithKey(
      {
        alertKindsInOrder,
        caseId,
        perHabitatActions,
        recommendationDigest,
        recommendedAction: rec.action,
        scenariosRun: [...scenariosRun],
        stateDigest,
        targetHabitat,
        winningTier,
      },
      'proofDigest',
    );
  };

  const cases = [
    await evaluateCase({
      caseId: 'lat-01-baseline-monitoring',
      scenariosRun: ['baseline'],
      targetHabitat: 'ARES',
      buildState: () => createState(seed),
    }),
    await evaluateCase({
      caseId: 'lat-02-water-then-allocation',
      scenariosRun: ['water', 'allocation'],
      targetHabitat: 'ARES',
      buildState: () => {
        const s = createState(seed);
        scenario(s, 'water');
        scenario(s, 'allocation');
        return s;
      },
    }),
    await evaluateCase({
      caseId: 'lat-03-water-then-conflict',
      scenariosRun: ['water', 'conflict'],
      targetHabitat: 'ARES',
      buildState: () => {
        const s = createState(seed);
        scenario(s, 'water');
        scenario(s, 'conflict');
        return s;
      },
    }),
    await evaluateCase({
      caseId: 'lat-04-conflict-then-water',
      scenariosRun: ['conflict', 'water'],
      targetHabitat: 'ARES',
      buildState: () => {
        const s = createState(seed);
        scenario(s, 'conflict');
        scenario(s, 'water');
        return s;
      },
    }),
    await evaluateCase({
      caseId: 'lat-05-storm-allocation-conflict',
      scenariosRun: ['storm', 'allocation', 'conflict'],
      targetHabitat: 'ARES',
      buildState: () => {
        const s = createState(seed);
        scenario(s, 'storm');
        scenario(s, 'allocation');
        scenario(s, 'conflict');
        return s;
      },
    }),
    await evaluateCase({
      caseId: 'lat-06-baseline-reset',
      scenariosRun: ['storm', 'water', 'allocation', 'conflict', 'reset'],
      targetHabitat: 'ARES',
      buildState: () => {
        const polluted = createState(seed);
        scenario(polluted, 'storm');
        scenario(polluted, 'water');
        scenario(polluted, 'allocation');
        scenario(polluted, 'conflict');
        if (recommend(polluted.nodes.ARES).action !== 'Request more evidence') {
          throw Error('PRECEDENCE_INVARIANT_FAILED: Pre-reset state did not reach conflict tier.');
        }
        return createState(seed);
      },
    }),
  ];

  const [c1, c2, c3, c4, c5, c6] = cases;
  const orderIndependenceVerified =
    arraysEqualExact(c3.alertKindsInOrder, ['conflict', 'reserve']) &&
    arraysEqualExact(c4.alertKindsInOrder, ['reserve', 'conflict']) &&
    c3.recommendedAction === 'Request more evidence' &&
    c4.recommendedAction === 'Request more evidence' &&
    c3.winningTier === 'conflict' &&
    c4.winningTier === 'conflict' &&
    c3.recommendationDigest === c4.recommendationDigest;

  const resetMatchesCleanBaseline =
    c6.stateDigest === c1.stateDigest &&
    c6.recommendedAction === 'Continue monitoring' &&
    c6.winningTier === 'monitoring' &&
    c6.alertKindsInOrder.length === 0;

  const colonyThreeTiersPresent =
    c5.perHabitatActions.ARES === 'Request more evidence' &&
    c5.perHabitatActions.PROMETHEUS === 'Protect reserve' &&
    c5.perHabitatActions.HESTIA === 'Continue monitoring';

  if (
    c1.winningTier !== 'monitoring' ||
    c2.winningTier !== 'reserve' ||
    !arraysEqualExact(c2.alertKindsInOrder, ['allocation', 'reserve']) ||
    !orderIndependenceVerified ||
    !colonyThreeTiersPresent ||
    !resetMatchesCleanBaseline
  ) {
    throw Error('PRECEDENCE_INVARIANT_FAILED: Alert precedence lattice did not hold.');
  }

  return signWithKey(
    {
      cases,
      orderIndependenceVerified,
      precedenceOrder: [...REQUIRED_PRECEDENCE_ORDER],
      resetMatchesCleanBaseline,
      totalCases: cases.length,
    },
    'latticeDigest',
  );
}

async function runOutageSpanningCascadeTraces(seed) {
  // Cascade 1: blackout -> share -> false-knowledge -> duplicate -> reconnect -> advance(3)
  let outageReplayBoundaryTrace;
  {
    const s = createState(seed);
    scenario(s, 'blackout');
    scenario(s, 'share');
    scenario(s, 'false-knowledge');
    scenario(s, 'duplicate');
    const queuedDuringBlackoutCount = s.queue.length;
    if (s.nodes.ARES.online !== false || queuedDuringBlackoutCount !== 4 || s.nodes.ARES.seen.length !== 0) {
      throw Error('CASCADE_INVARIANT_FAILED: Outage did not defer all 4 queued messages.');
    }
    scenario(s, 'reconnect');
    advance(s, 3);
    const deliveredMessageCount = s.messages.filter(m => m.status === 'delivered').length;
    const duplicateRejectedCount = s.messages.filter(
      m => m.status === 'rejected' && m.reason === 'Duplicate/replayed message ID',
    ).length;
    const falseKnowledgeRejectedCount = s.messages.filter(
      m => m.status === 'rejected' && m.reason === 'Knowledge unverified, unrelated or incompatible',
    ).length;
    const replayIdSurvivedOutageBoundary =
      s.queue.length === 0 &&
      deliveredMessageCount === 2 &&
      duplicateRejectedCount === 1 &&
      falseKnowledgeRejectedCount === 1 &&
      s.nodes.ARES.seen.length === 3 &&
      s.nodes.ARES.memory.filter(p => p.status === 'quarantined').length === 2 &&
      s.nodes.ARES.memory.filter(p => p.status === 'rejected').length === 1;
    if (!replayIdSurvivedOutageBoundary) {
      throw Error('CASCADE_INVARIANT_FAILED: Replay-ID rejection did not survive outage boundary.');
    }
    outageReplayBoundaryTrace = await signWithKey(
      {
        caseId: 'cas-01-outage-replay-boundary',
        deliveredMessageCount,
        duplicateRejectedCount,
        falseKnowledgeRejectedCount,
        finalQueueLength: s.queue.length,
        finalStep: s.step,
        habitatsInvolved: ['ARES', 'HESTIA'],
        queuedDuringBlackoutCount,
        replayIdSurvivedOutageBoundary,
        scenariosRun: ['blackout', 'share', 'false-knowledge', 'duplicate', 'reconnect', 'advance(3)'],
        seenIdCount: s.nodes.ARES.seen.length,
        stateDigest: await sha256Hex(canonical(s)),
      },
      'proofDigest',
    );
  }

  // Cascade 2: share -> advance(3) -> review('accept') -> conflicting share -> advance(3)
  let acceptedConflictingShareTrace;
  {
    const s = createState(seed);
    scenario(s, 'share');
    advance(s, 3);
    const firstPkg = s.nodes.ARES.memory[0];
    review(s, 'ARES', firstPkg.id, 'accept');
    const acceptedCountAfterFirstReview = s.nodes.ARES.memory.filter(p => p.status === 'accepted').length;
    // Queue a second delay-3 verified share with a conflicting filter-repair method
    scenario(s, 'share');
    const queuedCompeting = s.queue[0];
    queuedCompeting.payload = {
      ...queuedCompeting.payload,
      method: 'Replace filter cartridge before seal inspection',
      version: 2,
    };
    advance(s, 3);
    const conflictPkg = s.nodes.ARES.memory[0];
    let reviewRefusedOnConflictReview = false;
    const beforeRefusedReview = canonical(s);
    try {
      review(s, 'ARES', conflictPkg.id, 'accept');
    } catch (err) {
      reviewRefusedOnConflictReview = err instanceof Error && err.message === 'Package is not open for review.';
    }
    const conflictReviewStatusTriggered =
      acceptedCountAfterFirstReview === 1 &&
      s.step === 6 &&
      conflictPkg.status === 'conflict-review' &&
      reviewRefusedOnConflictReview &&
      canonical(s) === beforeRefusedReview;
    if (!conflictReviewStatusTriggered) {
      throw Error('CASCADE_INVARIANT_FAILED: Conflicting share did not trigger conflict-review.');
    }
    acceptedConflictingShareTrace = await signWithKey(
      {
        acceptedCountAfterFirstReview,
        caseId: 'cas-02-accepted-then-conflicting-share',
        conflictReviewStatusTriggered,
        finalCompetingPackageStatus: conflictPkg.status,
        finalStep: s.step,
        habitatsInvolved: ['ARES', 'HESTIA'],
        reviewRefusedOnConflictReview,
        scenariosRun: ['share', 'advance(3)', 'review(accept)', 'conflicting-share', 'advance(3)'],
        stateDigest: await sha256Hex(canonical(s)),
      },
      'proofDigest',
    );
  }

  // Cascade 3: concurrent 3-habitat storm + oxygen + water stress
  let concurrentThreeHabitatStressTrace;
  {
    const s = createState(seed);
    scenario(s, 'storm');
    scenario(s, 'oxygen');
    scenario(s, 'water');

    const stormTask = s.nodes.PROMETHEUS.tasks[0];
    const oxygenTask = s.nodes.HESTIA.tasks[0];
    const waterTask = s.nodes.ARES.tasks[0];

    // Simultaneous dual-role approvals on PROMETHEUS (storm) and HESTIA (oxygen), plus ARES (water)
    decide(s, 'PROMETHEUS', stormTask.id, 'engineer', 'approve');
    decide(s, 'HESTIA', oxygenTask.id, 'engineer', 'approve');
    if (stormTask.status !== 'pending' || oxygenTask.status !== 'pending') {
      throw Error('CASCADE_INVARIANT_FAILED: High-risk tasks approved with single role.');
    }
    decide(s, 'PROMETHEUS', stormTask.id, 'safety-officer', 'approve');
    decide(s, 'HESTIA', oxygenTask.id, 'safety-officer', 'approve');
    decide(s, 'ARES', waterTask.id, 'engineer', 'approve');

    let dualRoleApprovalsCompleted = 0;
    if (stormTask.status === 'approved') dualRoleApprovalsCompleted += 1;
    if (oxygenTask.status === 'approved') dualRoleApprovalsCompleted += 1;

    act(s, 'PROMETHEUS', stormTask.id);
    act(s, 'HESTIA', oxygenTask.id);
    act(s, 'ARES', waterTask.id);

    const reserveFloorBlockHeld =
      dualRoleApprovalsCompleted === 2 &&
      stormTask.status === 'completed' &&
      s.nodes.PROMETHEUS.stock.battery === 28 &&
      s.nodes.PROMETHEUS.stock.energy === 7 &&
      oxygenTask.status === 'blocked' &&
      s.nodes.HESTIA.stock.oxygen === 25 &&
      waterTask.status === 'completed' &&
      s.nodes.ARES.stock.water === 20;
    if (!reserveFloorBlockHeld) {
      throw Error('CASCADE_INVARIANT_FAILED: Concurrent 3-habitat stress invariants failed.');
    }

    concurrentThreeHabitatStressTrace = await signWithKey(
      {
        aresWaterAfter: s.nodes.ARES.stock.water,
        aresWaterTaskStatus: waterTask.status,
        caseId: 'cas-03-concurrent-three-habitat-stress',
        dualRoleApprovalsCompleted,
        habitatsInvolved: [...HABITAT_NODE_ORDER],
        hestiaOxygenAfterBlockedAct: s.nodes.HESTIA.stock.oxygen,
        hestiaOxygenFloor: RESERVES.oxygen,
        hestiaOxygenTaskStatus: oxygenTask.status,
        prometheusBatteryAfter: s.nodes.PROMETHEUS.stock.battery,
        prometheusEnergyAfter: s.nodes.PROMETHEUS.stock.energy,
        prometheusStormTaskStatus: stormTask.status,
        reserveFloorBlockHeld,
        scenariosRun: ['storm', 'oxygen', 'water', 'dual-role-decide', 'act'],
        stateDigest: await sha256Hex(canonical(s)),
      },
      'proofDigest',
    );
  }

  // Cascade 4: allocation(HESTIA act) -> water(loss 80 clamps 40->0) non-negative clamp proof
  let allocationWaterClampTrace;
  {
    const s = createState(seed);
    scenario(s, 'allocation');
    const hestiaAlloc = s.nodes.ARES.tasks.find(t => t.label === 'Allocate 60 L water to HESTIA');
    const promAlloc = s.nodes.ARES.tasks.find(t => t.label === 'Allocate 60 L water to PROMETHEUS');
    if (!hestiaAlloc || !promAlloc) {
      throw Error('CASCADE_INVARIANT_FAILED: Allocation tasks missing.');
    }
    decide(s, 'ARES', hestiaAlloc.id, 'crew-operator', 'approve');
    act(s, 'ARES', hestiaAlloc.id);
    const aresWaterAfterAllocation = s.nodes.ARES.stock.water;
    const hestiaWaterAfterAllocation = s.nodes.HESTIA.stock.water;
    const colonyWaterAfterAllocation =
      s.nodes.ARES.stock.water + s.nodes.HESTIA.stock.water + s.nodes.PROMETHEUS.stock.water;

    scenario(s, 'water');
    const aresWaterAfterClamp = s.nodes.ARES.stock.water;
    const colonyWaterAfterClamp =
      s.nodes.ARES.stock.water + s.nodes.HESTIA.stock.water + s.nodes.PROMETHEUS.stock.water;
    const reserveAlertFiredOnClamp = s.nodes.ARES.alerts.some(a => a.kind === 'reserve');

    // Approving & attempting the remaining PROMETHEUS allocation at 0 L must block and keep water at 0
    decide(s, 'ARES', promAlloc.id, 'crew-operator', 'approve');
    act(s, 'ARES', promAlloc.id);
    const secondAllocationBlockedAtZero = promAlloc.status === 'blocked' && s.nodes.ARES.stock.water === 0;

    const zeroNegativeStockColonyWide = HABITAT_NODE_ORDER.every(h =>
      Object.values(s.nodes[h].stock).every(v => Number.isSafeInteger(v) && v >= 0),
    );
    const nonNegativeClampVerified =
      aresWaterAfterAllocation === 40 &&
      hestiaWaterAfterAllocation === 160 &&
      colonyWaterAfterAllocation === 300 &&
      aresWaterAfterClamp === 0 &&
      colonyWaterAfterClamp === 260 &&
      reserveAlertFiredOnClamp &&
      secondAllocationBlockedAtZero &&
      zeroNegativeStockColonyWide;
    if (!nonNegativeClampVerified) {
      throw Error('CASCADE_INVARIANT_FAILED: Allocation-then-water non-negative clamp failed.');
    }

    allocationWaterClampTrace = await signWithKey(
      {
        aresWaterAfterAllocation,
        aresWaterAfterClamp,
        caseId: 'cas-04-allocation-then-water-clamp',
        colonyWaterAfterAllocation,
        colonyWaterAfterClamp,
        habitatsInvolved: [...HABITAT_NODE_ORDER],
        hestiaWaterAfterAllocation,
        nonNegativeClampVerified,
        reserveAlertFiredOnClamp,
        scenariosRun: ['allocation(HESTIA-act)', 'water(loss-80)', 'blocked-second-allocation'],
        secondAllocationBlockedAtZero,
        stateDigest: await sha256Hex(canonical(s)),
        zeroNegativeStockColonyWide,
      },
      'proofDigest',
    );
  }

  return signWithKey(
    {
      acceptedConflictingShareTrace,
      allocationWaterClampTrace,
      cascadeCount: 4,
      concurrentThreeHabitatStressTrace,
      outageReplayBoundaryTrace,
    },
    'cascadesDigest',
  );
}

async function runReentrancyAndIdempotenceAudit(seed) {
  // Probe 1: Repeated blackout / reconnect idempotence
  let repeatedBlackoutReconnectProbe;
  {
    const s = createState(seed);
    const peersBefore = await sha256Hex(canonical({ HESTIA: s.nodes.HESTIA, PROMETHEUS: s.nodes.PROMETHEUS }));
    scenario(s, 'blackout');
    const onlineAfterFirstBlackout = s.nodes.ARES.online;
    scenario(s, 'blackout');
    const onlineAfterSecondBlackout = s.nodes.ARES.online;
    scenario(s, 'reconnect');
    const onlineAfterFirstReconnect = s.nodes.ARES.online;
    scenario(s, 'reconnect');
    const onlineAfterSecondReconnect = s.nodes.ARES.online;
    const peersAfter = await sha256Hex(canonical({ HESTIA: s.nodes.HESTIA, PROMETHEUS: s.nodes.PROMETHEUS }));
    const peersUnchanged = peersBefore === peersAfter;
    if (
      onlineAfterFirstBlackout !== false ||
      onlineAfterSecondBlackout !== false ||
      onlineAfterFirstReconnect !== true ||
      onlineAfterSecondReconnect !== true ||
      s.events.length !== 4 ||
      !peersUnchanged
    ) {
      throw Error('REENTRANCY_INVARIANT_FAILED: Repeated blackout/reconnect idempotence failed.');
    }
    repeatedBlackoutReconnectProbe = sortKeysDeep({
      eventsRecordedCount: s.events.length,
      onlineAfterFirstBlackout,
      onlineAfterFirstReconnect,
      onlineAfterSecondBlackout,
      onlineAfterSecondReconnect,
      peersUnchanged,
      stateDigest: await sha256Hex(canonical(s)),
    });
  }

  // Probe 2: Empty-queue advance(1) idempotence (zero spurious node/event/sequence mutations)
  let emptyQueueAdvanceProbe;
  {
    const s = createState(seed);
    const nodesDigestBefore = await sha256Hex(canonical(s.nodes));
    advance(s, 1);
    const stepAfterFirstAdvance = s.step;
    const midDigest = await sha256Hex(canonical(s.nodes));
    advance(s, 1);
    const stepAfterSecondAdvance = s.step;
    const nodesDigestAfter = await sha256Hex(canonical(s.nodes));
    const nodesUnchanged = nodesDigestBefore === midDigest && midDigest === nodesDigestAfter;
    const zeroSpuriousMutations =
      nodesUnchanged &&
      stepAfterFirstAdvance === 1 &&
      stepAfterSecondAdvance === 2 &&
      s.queue.length === 0 &&
      s.events.length === 0 &&
      s.messages.length === 0 &&
      s.sequence === 0;
    if (!zeroSpuriousMutations) {
      throw Error('REENTRANCY_INVARIANT_FAILED: Empty-queue advance(1) caused unexpected mutation.');
    }
    emptyQueueAdvanceProbe = sortKeysDeep({
      eventsCountAfter: s.events.length,
      nodesDigestAfter,
      nodesDigestBefore,
      nodesUnchanged,
      queueLengthAfter: s.queue.length,
      sequenceAfter: s.sequence,
      stepAfterFirstAdvance,
      stepAfterSecondAdvance,
      zeroSpuriousMutations,
    });
  }

  // Probe 3: Equal-reading inspectConflict idempotence (equal observed readings emit 0 duplicate alerts)
  let equalReadingInspectConflictProbe;
  {
    const s = createState(seed);
    // Two identical 'observed' readings on PROMETHEUS ('solar output' = 9 kWh twice)
    scenario(s, 'storm');
    scenario(s, 'storm');
    const equalObserved = s.nodes.PROMETHEUS.evidence.filter(
      e => e.topic === 'solar output' && e.status === 'observed',
    );
    const equalObservedValues = equalObserved.map(e => e.value);
    const disputedCountAfterEqualStormReadings = s.nodes.PROMETHEUS.evidence.filter(
      e => e.status === 'disputed',
    ).length;
    const duplicateAlertsOnEqualReadings = s.nodes.PROMETHEUS.alerts.filter(a => a.kind === 'conflict').length;
    const equalReadingsRemainObserved =
      equalObserved.length === 2 &&
      equalObservedValues[0] === equalObservedValues[1] &&
      equalObservedValues[0] === 9 &&
      equalObserved.every(e => e.conflicts.length === 0) &&
      disputedCountAfterEqualStormReadings === 0 &&
      duplicateAlertsOnEqualReadings === 0;

    // On ARES: disagreeing readings emit exactly 1 conflict alert and leave 0 observed 'water pressure' readings,
    // so re-evaluating the inspectConflict predicate (readings.length < 2 || readings[0].value === readings[1].value)
    // cannot emit duplicate alerts on already-disputed readings or on equal readings.
    scenario(s, 'conflict');
    const aresObservedRemaining = s.nodes.ARES.evidence.filter(
      e => e.topic === 'water pressure' && e.status === 'observed',
    );
    const postConflictTotalConflictAlerts = s.nodes.ARES.alerts.filter(a => a.kind === 'conflict').length;
    const wouldReTriggerOnDisputed =
      aresObservedRemaining.length >= 2 && aresObservedRemaining[0].value !== aresObservedRemaining[1].value;
    const wouldTriggerOnEqualStorm =
      equalObserved.length >= 2 && equalObserved[0].value !== equalObserved[1].value;
    const postConflictZeroDuplicateAlertsOnReCheck =
      aresObservedRemaining.length === 0 &&
      postConflictTotalConflictAlerts === 1 &&
      !wouldReTriggerOnDisputed &&
      !wouldTriggerOnEqualStorm;

    if (!equalReadingsRemainObserved || !postConflictZeroDuplicateAlertsOnReCheck) {
      throw Error('REENTRANCY_INVARIANT_FAILED: Equal-reading inspectConflict idempotence failed.');
    }

    equalReadingInspectConflictProbe = sortKeysDeep({
      disputedCountAfterEqualStormReadings,
      duplicateAlertsOnEqualReadings,
      equalObservedValues,
      equalReadingsRemainObserved,
      postConflictRemainingObservedCount: aresObservedRemaining.length,
      postConflictTotalConflictAlerts,
      postConflictZeroDuplicateAlertsOnReCheck,
      stateDigest: await sha256Hex(canonical(s)),
    });
  }

  return signWithKey(
    {
      emptyQueueAdvanceProbe,
      equalReadingInspectConflictProbe,
      repeatedBlackoutReconnectProbe,
    },
    'auditDigest',
  );
}

async function runMultiScenarioCascadeSuite(seed) {
  const alertPrecedenceLattice = await runAlertPrecedenceLattice(seed);
  const outageSpanningCascadeTraces = await runOutageSpanningCascadeTraces(seed);
  const reentrancyAndIdempotenceAudit = await runReentrancyAndIdempotenceAudit(seed);
  return {
    alertPrecedenceLattice,
    outageSpanningCascadeTraces,
    reentrancyAndIdempotenceAudit,
  };
}

/**
 * W15-01: Build a deterministic, read-only Multi-Scenario Composition & Cascade Invariants
 * contract (`mars.multi-scenario-composition-and-cascade-invariants-packet.v1`) proving:
 *   (a) Alert precedence lattice across 6 composed multi-alert cases (conflict > reserve > monitoring,
 *       order-independent water->conflict vs conflict->water, storm+allocation+conflict, baseline reset);
 *   (b) 4 outage-spanning cross-habitat cascade traces (outage replay-ID boundary, accepted->conflicting-share
 *       conflict-review, concurrent 3-habitat dual-role + reserve floor, allocation->water non-negative clamp);
 *   (c) Reentrancy & idempotence audit (repeated blackout/reconnect, empty-queue advance(1), equal-reading
 *       inspectConflict zero duplicate alerts).
 */
export async function buildMarsMultiScenarioCompositionAndCascadeInvariantsPacket(options = {}) {
  assertWave15ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt, seed } = parseCommonWave15Options(options);
  const { computedSourceDigest } = await computeSeedSourceSummaryAndDigest(seed, opts);
  const suite = await runMultiScenarioCascadeSuite(seed);

  const summary = sortKeysDeep({
    allFourCascadesPassed:
      suite.outageSpanningCascadeTraces.outageReplayBoundaryTrace.replayIdSurvivedOutageBoundary &&
      suite.outageSpanningCascadeTraces.acceptedConflictingShareTrace.conflictReviewStatusTriggered &&
      suite.outageSpanningCascadeTraces.concurrentThreeHabitatStressTrace.reserveFloorBlockHeld &&
      suite.outageSpanningCascadeTraces.allocationWaterClampTrace.nonNegativeClampVerified,
    allSixPrecedenceCasesPassed: suite.alertPrecedenceLattice.cases.length === 6,
    baselineResetMatchesCleanState: suite.alertPrecedenceLattice.resetMatchesCleanBaseline,
    conflictReviewStatusVerified:
      suite.outageSpanningCascadeTraces.acceptedConflictingShareTrace.conflictReviewStatusTriggered &&
      suite.outageSpanningCascadeTraces.acceptedConflictingShareTrace.reviewRefusedOnConflictReview,
    emptyQueueAdvanceZeroMutations:
      suite.reentrancyAndIdempotenceAudit.emptyQueueAdvanceProbe.zeroSpuriousMutations,
    equalReadingZeroDuplicateAlerts:
      suite.reentrancyAndIdempotenceAudit.equalReadingInspectConflictProbe.equalReadingsRemainObserved &&
      suite.reentrancyAndIdempotenceAudit.equalReadingInspectConflictProbe
        .postConflictZeroDuplicateAlertsOnReCheck,
    nonNegativeWaterClampVerified:
      suite.outageSpanningCascadeTraces.allocationWaterClampTrace.nonNegativeClampVerified &&
      suite.outageSpanningCascadeTraces.allocationWaterClampTrace.zeroNegativeStockColonyWide,
    precedenceOrderIndependent: suite.alertPrecedenceLattice.orderIndependenceVerified,
    repeatedBlackoutReconnectIdempotent:
      suite.reentrancyAndIdempotenceAudit.repeatedBlackoutReconnectProbe.peersUnchanged &&
      suite.reentrancyAndIdempotenceAudit.repeatedBlackoutReconnectProbe.onlineAfterSecondBlackout === false &&
      suite.reentrancyAndIdempotenceAudit.repeatedBlackoutReconnectProbe.onlineAfterSecondReconnect === true,
    replayRejectionSurvivesOutage:
      suite.outageSpanningCascadeTraces.outageReplayBoundaryTrace.replayIdSurvivedOutageBoundary,
    threeHabitatDualRoleAndFloorVerified:
      suite.outageSpanningCascadeTraces.concurrentThreeHabitatStressTrace.reserveFloorBlockHeld,
    totalCascadeTraces: suite.outageSpanningCascadeTraces.cascadeCount,
    totalPrecedenceCases: suite.alertPrecedenceLattice.totalCases,
  });

  const body = sortKeysDeep({
    advisoryOnly: true,
    alertPrecedenceLattice: suite.alertPrecedenceLattice,
    consentGranted: true,
    controlsHabitat: false,
    dataClass: 'public-synthetic',
    defaultOff: true,
    generatedAt,
    grantsAuthority: false,
    habitatNodesCovered: [...HABITAT_NODE_ORDER],
    humanOverrideRequired: true,
    humanStopActive: false,
    liveExecution: false,
    liveTelemetry: false,
    localOnly: true,
    modelVersion: MODEL_VERSION,
    nonCommercial: true,
    offlineDeterministic: true,
    outageSpanningCascadeTraces: suite.outageSpanningCascadeTraces,
    piiFree: true,
    provenance: {
      seed,
      sourceCommit,
      sourceContract: 'contract/fixture-seed-7.json',
      sourceDigest: computedSourceDigest,
      sourceRepo: SOURCE_REPO,
    },
    readonlyContract: true,
    reentrancyAndIdempotenceAudit: suite.reentrancyAndIdempotenceAudit,
    schemaVersion: MARS_MULTI_SCENARIO_CASCADE_SCHEMA,
    seed,
    simulated: true,
    stopRequired: true,
    summary,
    syntheticOnly: true,
    targetSystem: 'meku-mars-multi-scenario-composition-cascade-invariants',
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Multi-scenario cascade packet exceeds 16 KiB cap.');
  }
  return packet;
}

export async function verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(packet, options = {}) {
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

  if (packet.schemaVersion !== MARS_MULTI_SCENARIO_CASCADE_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, CASCADE_PACKET_KEYS)) {
    return { ok: false, reason: 'CASCADE_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-multi-scenario-composition-cascade-invariants' ||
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
    packet.nonCommercial !== true ||
    packet.readonlyContract !== true ||
    packet.offlineDeterministic !== true ||
    packet.defaultOff !== true ||
    packet.stopRequired !== true ||
    packet.humanOverrideRequired !== true ||
    packet.piiFree !== true ||
    packet.controlsHabitat !== false ||
    packet.liveExecution !== false ||
    packet.liveTelemetry !== false ||
    packet.grantsAuthority !== false ||
    packet.consentGranted !== true ||
    packet.humanStopActive !== false
  ) {
    return { ok: false, reason: 'BOUNDARY_VIOLATION' };
  }

  const prov = packet.provenance;
  if (
    !keysEqual(prov, CASCADE_PROVENANCE_KEYS) ||
    prov.seed !== packet.seed ||
    prov.sourceRepo !== SOURCE_REPO ||
    prov.sourceContract !== 'contract/fixture-seed-7.json' ||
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

  if (!arraysEqualExact(packet.habitatNodesCovered, HABITAT_NODE_ORDER)) {
    return { ok: false, reason: 'COVERAGE_VIOLATION' };
  }

  // 1. Validate alertPrecedenceLattice
  const lat = packet.alertPrecedenceLattice;
  if (
    !keysEqual(lat, LATTICE_KEYS) ||
    lat.totalCases !== 6 ||
    !Array.isArray(lat.cases) ||
    lat.cases.length !== 6 ||
    !arraysEqualExact(lat.precedenceOrder, REQUIRED_PRECEDENCE_ORDER) ||
    lat.orderIndependenceVerified !== true ||
    lat.resetMatchesCleanBaseline !== true
  ) {
    return { ok: false, reason: 'LATTICE_VIOLATION' };
  }
  const seenLatIds = new Set();
  for (let i = 0; i < lat.cases.length; i += 1) {
    const c = lat.cases[i];
    if (!keysEqual(c, LATTICE_CASE_KEYS)) {
      return { ok: false, reason: 'LATTICE_VIOLATION' };
    }
    if (
      typeof c.caseId !== 'string' ||
      !RE_LAT_CASE_ID.test(c.caseId) ||
      seenLatIds.has(c.caseId) ||
      (i > 0 && compareCodeUnits(lat.cases[i - 1].caseId, c.caseId) >= 0) ||
      !Array.isArray(c.scenariosRun) ||
      c.scenariosRun.length === 0 ||
      c.scenariosRun.some(sc => typeof sc !== 'string' || sc.length === 0) ||
      !HABITAT_NODE_ORDER.includes(c.targetHabitat) ||
      !Array.isArray(c.alertKindsInOrder) ||
      c.alertKindsInOrder.some(k => !ALLOWED_ALERT_KINDS.has(k)) ||
      !ALLOWED_RECOMMENDED_ACTIONS.has(c.recommendedAction) ||
      !ALLOWED_WINNING_TIERS.has(c.winningTier) ||
      actionToTier(c.recommendedAction) !== c.winningTier ||
      !keysEqual(c.perHabitatActions, HABITAT_NODE_ORDER) ||
      HABITAT_NODE_ORDER.some(h => !ALLOWED_RECOMMENDED_ACTIONS.has(c.perHabitatActions[h])) ||
      c.perHabitatActions[c.targetHabitat] !== c.recommendedAction ||
      typeof c.recommendationDigest !== 'string' ||
      !RE_HEX64.test(c.recommendationDigest) ||
      typeof c.stateDigest !== 'string' ||
      !RE_HEX64.test(c.stateDigest)
    ) {
      return { ok: false, reason: 'LATTICE_VIOLATION' };
    }
    if (typeof c.proofDigest !== 'string' || !RE_HEX64.test(c.proofDigest)) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    const { proofDigest, ...cPre } = c;
    if (proofDigest !== (await sha256Hex(canonical(cPre)))) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    seenLatIds.add(c.caseId);
  }
  if (
    lat.cases[2].recommendedAction !== 'Request more evidence' ||
    lat.cases[3].recommendedAction !== 'Request more evidence' ||
    lat.cases[2].recommendationDigest !== lat.cases[3].recommendationDigest ||
    lat.cases[5].stateDigest !== lat.cases[0].stateDigest
  ) {
    return { ok: false, reason: 'LATTICE_VIOLATION' };
  }
  if (typeof lat.latticeDigest !== 'string' || !RE_HEX64.test(lat.latticeDigest)) {
    return { ok: false, reason: 'LATTICE_DIGEST_MISMATCH' };
  }
  {
    const { latticeDigest, ...latPre } = lat;
    if (latticeDigest !== (await sha256Hex(canonical(latPre)))) {
      return { ok: false, reason: 'LATTICE_DIGEST_MISMATCH' };
    }
  }

  // 2. Validate outageSpanningCascadeTraces
  const cas = packet.outageSpanningCascadeTraces;
  if (!keysEqual(cas, CASCADE_TRACES_KEYS) || cas.cascadeCount !== 4) {
    return { ok: false, reason: 'CASCADE_TRACE_VIOLATION' };
  }
  const c1 = cas.outageReplayBoundaryTrace;
  if (
    !keysEqual(c1, CAS01_KEYS) ||
    c1.caseId !== 'cas-01-outage-replay-boundary' ||
    c1.queuedDuringBlackoutCount !== 4 ||
    c1.deliveredMessageCount !== 2 ||
    c1.duplicateRejectedCount !== 1 ||
    c1.falseKnowledgeRejectedCount !== 1 ||
    c1.finalQueueLength !== 0 ||
    c1.finalStep !== 7 ||
    c1.seenIdCount !== 3 ||
    c1.replayIdSurvivedOutageBoundary !== true ||
    !arraysEqualExact(c1.habitatsInvolved, ['ARES', 'HESTIA']) ||
    !Array.isArray(c1.scenariosRun) ||
    c1.scenariosRun.length === 0 ||
    typeof c1.stateDigest !== 'string' ||
    !RE_HEX64.test(c1.stateDigest)
  ) {
    return { ok: false, reason: 'CASCADE_TRACE_VIOLATION' };
  }
  const c2 = cas.acceptedConflictingShareTrace;
  if (
    !keysEqual(c2, CAS02_KEYS) ||
    c2.caseId !== 'cas-02-accepted-then-conflicting-share' ||
    c2.acceptedCountAfterFirstReview !== 1 ||
    c2.conflictReviewStatusTriggered !== true ||
    c2.finalCompetingPackageStatus !== 'conflict-review' ||
    c2.finalStep !== 6 ||
    c2.reviewRefusedOnConflictReview !== true ||
    !arraysEqualExact(c2.habitatsInvolved, ['ARES', 'HESTIA']) ||
    !Array.isArray(c2.scenariosRun) ||
    c2.scenariosRun.length === 0 ||
    typeof c2.stateDigest !== 'string' ||
    !RE_HEX64.test(c2.stateDigest)
  ) {
    return { ok: false, reason: 'CASCADE_TRACE_VIOLATION' };
  }
  const c3 = cas.concurrentThreeHabitatStressTrace;
  if (
    !keysEqual(c3, CAS03_KEYS) ||
    c3.caseId !== 'cas-03-concurrent-three-habitat-stress' ||
    c3.dualRoleApprovalsCompleted !== 2 ||
    c3.aresWaterAfter !== 20 ||
    c3.aresWaterTaskStatus !== 'completed' ||
    c3.hestiaOxygenAfterBlockedAct !== 25 ||
    c3.hestiaOxygenFloor !== 20 ||
    c3.hestiaOxygenTaskStatus !== 'blocked' ||
    c3.prometheusBatteryAfter !== 28 ||
    c3.prometheusEnergyAfter !== 7 ||
    c3.prometheusStormTaskStatus !== 'completed' ||
    c3.reserveFloorBlockHeld !== true ||
    !arraysEqualExact(c3.habitatsInvolved, HABITAT_NODE_ORDER) ||
    !Array.isArray(c3.scenariosRun) ||
    c3.scenariosRun.length === 0 ||
    typeof c3.stateDigest !== 'string' ||
    !RE_HEX64.test(c3.stateDigest)
  ) {
    return { ok: false, reason: 'CASCADE_TRACE_VIOLATION' };
  }
  const c4 = cas.allocationWaterClampTrace;
  if (
    !keysEqual(c4, CAS04_KEYS) ||
    c4.caseId !== 'cas-04-allocation-then-water-clamp' ||
    c4.aresWaterAfterAllocation !== 40 ||
    c4.aresWaterAfterClamp !== 0 ||
    c4.hestiaWaterAfterAllocation !== 160 ||
    c4.colonyWaterAfterAllocation !== 300 ||
    c4.colonyWaterAfterClamp !== 260 ||
    c4.nonNegativeClampVerified !== true ||
    c4.reserveAlertFiredOnClamp !== true ||
    c4.secondAllocationBlockedAtZero !== true ||
    c4.zeroNegativeStockColonyWide !== true ||
    !arraysEqualExact(c4.habitatsInvolved, HABITAT_NODE_ORDER) ||
    !Array.isArray(c4.scenariosRun) ||
    c4.scenariosRun.length === 0 ||
    typeof c4.stateDigest !== 'string' ||
    !RE_HEX64.test(c4.stateDigest)
  ) {
    return { ok: false, reason: 'CASCADE_TRACE_VIOLATION' };
  }
  for (const trace of [c1, c2, c3, c4]) {
    if (typeof trace.proofDigest !== 'string' || !RE_HEX64.test(trace.proofDigest)) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    const { proofDigest, ...tPre } = trace;
    if (proofDigest !== (await sha256Hex(canonical(tPre)))) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
  }
  if (typeof cas.cascadesDigest !== 'string' || !RE_HEX64.test(cas.cascadesDigest)) {
    return { ok: false, reason: 'CASCADES_DIGEST_MISMATCH' };
  }
  {
    const { cascadesDigest, ...casPre } = cas;
    if (cascadesDigest !== (await sha256Hex(canonical(casPre)))) {
      return { ok: false, reason: 'CASCADES_DIGEST_MISMATCH' };
    }
  }

  // 3. Validate reentrancyAndIdempotenceAudit
  const ree = packet.reentrancyAndIdempotenceAudit;
  if (!keysEqual(ree, REENTRANCY_AUDIT_KEYS)) {
    return { ok: false, reason: 'REENTRANCY_AUDIT_VIOLATION' };
  }
  const rb = ree.repeatedBlackoutReconnectProbe;
  if (
    !keysEqual(rb, REPEATED_BLACKOUT_KEYS) ||
    rb.onlineAfterFirstBlackout !== false ||
    rb.onlineAfterSecondBlackout !== false ||
    rb.onlineAfterFirstReconnect !== true ||
    rb.onlineAfterSecondReconnect !== true ||
    rb.eventsRecordedCount !== 4 ||
    rb.peersUnchanged !== true ||
    typeof rb.stateDigest !== 'string' ||
    !RE_HEX64.test(rb.stateDigest)
  ) {
    return { ok: false, reason: 'REENTRANCY_AUDIT_VIOLATION' };
  }
  const eq = ree.emptyQueueAdvanceProbe;
  if (
    !keysEqual(eq, EMPTY_QUEUE_PROBE_KEYS) ||
    eq.stepAfterFirstAdvance !== 1 ||
    eq.stepAfterSecondAdvance !== 2 ||
    eq.queueLengthAfter !== 0 ||
    eq.eventsCountAfter !== 0 ||
    eq.sequenceAfter !== 0 ||
    typeof eq.nodesDigestBefore !== 'string' ||
    !RE_HEX64.test(eq.nodesDigestBefore) ||
    typeof eq.nodesDigestAfter !== 'string' ||
    !RE_HEX64.test(eq.nodesDigestAfter) ||
    eq.nodesDigestBefore !== eq.nodesDigestAfter ||
    eq.nodesUnchanged !== true ||
    eq.zeroSpuriousMutations !== true
  ) {
    return { ok: false, reason: 'REENTRANCY_AUDIT_VIOLATION' };
  }
  const er = ree.equalReadingInspectConflictProbe;
  if (
    !keysEqual(er, EQUAL_READING_PROBE_KEYS) ||
    !arraysEqualExact(er.equalObservedValues, [9, 9]) ||
    er.disputedCountAfterEqualStormReadings !== 0 ||
    er.duplicateAlertsOnEqualReadings !== 0 ||
    er.equalReadingsRemainObserved !== true ||
    er.postConflictRemainingObservedCount !== 0 ||
    er.postConflictTotalConflictAlerts !== 1 ||
    er.postConflictZeroDuplicateAlertsOnReCheck !== true ||
    typeof er.stateDigest !== 'string' ||
    !RE_HEX64.test(er.stateDigest)
  ) {
    return { ok: false, reason: 'REENTRANCY_AUDIT_VIOLATION' };
  }
  if (typeof ree.auditDigest !== 'string' || !RE_HEX64.test(ree.auditDigest)) {
    return { ok: false, reason: 'AUDIT_DIGEST_MISMATCH' };
  }
  {
    const { auditDigest, ...reePre } = ree;
    if (auditDigest !== (await sha256Hex(canonical(reePre)))) {
      return { ok: false, reason: 'AUDIT_DIGEST_MISMATCH' };
    }
  }

  // 4. Validate summary
  const sum = packet.summary;
  if (
    !keysEqual(sum, CASCADE_SUMMARY_KEYS) ||
    sum.allFourCascadesPassed !== true ||
    sum.allSixPrecedenceCasesPassed !== true ||
    sum.baselineResetMatchesCleanState !== true ||
    sum.conflictReviewStatusVerified !== true ||
    sum.emptyQueueAdvanceZeroMutations !== true ||
    sum.equalReadingZeroDuplicateAlerts !== true ||
    sum.nonNegativeWaterClampVerified !== true ||
    sum.precedenceOrderIndependent !== true ||
    sum.repeatedBlackoutReconnectIdempotent !== true ||
    sum.replayRejectionSurvivesOutage !== true ||
    sum.threeHabitatDualRoleAndFloorVerified !== true ||
    sum.totalCascadeTraces !== 4 ||
    sum.totalPrecedenceCases !== 6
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

  // Live provenance & deterministic engine replay verification
  const { computedSourceDigest } = await computeSeedSourceSummaryAndDigest(packet.seed, {});
  if (prov.sourceDigest !== computedSourceDigest) {
    return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
  }
  const liveSuite = await runMultiScenarioCascadeSuite(packet.seed);
  if (
    canonical(packet.alertPrecedenceLattice) !== canonical(liveSuite.alertPrecedenceLattice) ||
    canonical(packet.outageSpanningCascadeTraces) !== canonical(liveSuite.outageSpanningCascadeTraces) ||
    canonical(packet.reentrancyAndIdempotenceAudit) !== canonical(liveSuite.reentrancyAndIdempotenceAudit)
  ) {
    return { ok: false, reason: 'LIVE_CASCADE_REPLAY_MISMATCH' };
  }

  return { ok: true, schemaVersion: packet.schemaVersion };
}

// ============================================================================
// W15-02: Evidence-Packet Security & Cross-Contract Cryptographic Binding
// ============================================================================

let cachedNodePriorContractsPromise = null;
async function loadNodePriorContractsIfAvailable() {
  if (typeof process === 'undefined' || !process.versions?.node) return null;
  if (!cachedNodePriorContractsPromise) {
    cachedNodePriorContractsPromise = (async () => {
      try {
        const fsMod = await import('node:fs');
        const entries = [];
        for (const pin of PRIOR_20_CONTRACTS) {
          const buf = fsMod.readFileSync(new URL(`./${pin.file}`, import.meta.url));
          if (buf.includes(0x0d)) {
            return { error: 'LINE_ENDING_VIOLATION', file: pin.file };
          }
          const rawSha256 = await sha256Hex(buf.toString('utf8'));
          entries.push({
            bytes: buf.byteLength,
            contractIndex: pin.contractIndex,
            file: pin.file,
            rawSha256,
          });
        }
        const benchText = fsMod
          .readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8')
          .replace(/\r\n/g, '\n');
        const benchmarkRawSha256 = await sha256Hex(benchText);
        return { entries, benchmarkRawSha256 };
      } catch (_err) {
        return null;
      }
    })();
  }
  return cachedNodePriorContractsPromise;
}

function extractErrorCode(err) {
  return String(err?.message || '').split(':', 1)[0] || 'UNKNOWN_ERROR';
}

function makeMinimalValidBenchmarkFixture() {
  return {
    pairs: [
      {
        condition: { network_delay: 2, outage_steps: 6 },
        cooperative: {
          conflicts_detected: 1,
          correctly_rejected_messages: 0,
          fault_step: 9,
          human_decisions: 4,
          knowledge_benefit_steps: 2,
          message_delay_steps: 2,
          messages_sent: 1,
          recovery_steps: 1,
          resource_loss_L: 2,
          unnecessary_inspections: 0,
          unsafe_attempts: 0,
        },
        fault_step_delta: -2,
        isolated: {
          conflicts_detected: 1,
          correctly_rejected_messages: 0,
          fault_step: 11,
          human_decisions: 5,
          knowledge_benefit_steps: 0,
          message_delay_steps: 0,
          messages_sent: 0,
          recovery_steps: 0,
          resource_loss_L: 6,
          unnecessary_inspections: 2,
          unsafe_attempts: 0,
        },
        scenario: 'transferable',
        seed: 1,
      },
    ],
    source: {
      commit: 'synthetic-security-probe',
      method: 'validateRawBenchmarkData-unit-probe',
    },
    unit: 'steps',
  };
}

async function runControlGateAndPrototypePollutionMatrix(seedSummary) {
  const vectors = getWave8NegativeSecurityVectors();
  const cases = [];

  const recordCase = async ({
    caseId,
    attackClass,
    targetFunction,
    expectedErrorCode,
    observedErrorCode,
  }) => {
    const rejected = observedErrorCode === expectedErrorCode;
    if (!rejected) {
      throw Error(
        `SECURITY_VECTOR_FAILED: ${caseId} expected '${expectedErrorCode}' but got '${observedErrorCode}'.`,
      );
    }
    cases.push(
      await signWithKey(
        {
          attackClass,
          caseId,
          errorCode: observedErrorCode,
          rejected,
          targetFunction,
        },
        'proofDigest',
      ),
    );
  };

  // sec-01: Inherited Object.prototype consentGranted + humanStopActive must NOT bypass own-property checks
  {
    let codeEmpty = null;
    let codeOwnStop = null;
    Object.defineProperty(Object.prototype, 'consentGranted', {
      value: true,
      configurable: true,
      writable: true,
      enumerable: false,
    });
    Object.defineProperty(Object.prototype, 'humanStopActive', {
      value: false,
      configurable: true,
      writable: true,
      enumerable: false,
    });
    try {
      try {
        assertWave8ControlGates({});
      } catch (err) {
        codeEmpty = extractErrorCode(err);
      }
      try {
        assertWave8ControlGates({ humanStopActive: true });
      } catch (err) {
        codeOwnStop = extractErrorCode(err);
      }
    } finally {
      delete Object.prototype.consentGranted;
      delete Object.prototype.humanStopActive;
    }
    if (codeOwnStop !== 'HUMAN_STOP_ACTIVE') {
      throw Error('SECURITY_VECTOR_FAILED: Own humanStopActive failed to preempt inherited prototype properties.');
    }
    await recordCase({
      caseId: 'sec-01-inherited-object-proto-consent-stop',
      attackClass: 'prototype-chain-consent-stop-bypass',
      targetFunction: 'assertWave8ControlGates',
      expectedErrorCode: 'CONSENT_REQUIRED',
      observedErrorCode: codeEmpty,
    });
  }

  // sec-02: Own humanStopActive preempts own consentGranted (both camelCase and snake_case)
  {
    let codeCamel = null;
    let codeSnake = null;
    try {
      assertWave8ControlGates({ consentGranted: true, humanStopActive: true });
    } catch (err) {
      codeCamel = extractErrorCode(err);
    }
    try {
      assertWave8ControlGates({ consentGranted: true, human_stop_active: true });
    } catch (err) {
      codeSnake = extractErrorCode(err);
    }
    if (codeSnake !== 'HUMAN_STOP_ACTIVE') {
      throw Error('SECURITY_VECTOR_FAILED: snake_case STOP supremacy failed.');
    }
    await recordCase({
      caseId: 'sec-02-own-stop-preempts-consent',
      attackClass: 'stop-supremacy-preempts-consent',
      targetFunction: 'assertWave8ControlGates',
      expectedErrorCode: 'HUMAN_STOP_ACTIVE',
      observedErrorCode: codeCamel,
    });
  }

  // sec-03: Non-boolean control flags rejected (string 'false' stop & string 'true' consent)
  {
    let codeStopStr = null;
    let codeConsentStr = null;
    try {
      assertWave8ControlGates({ consentGranted: true, humanStopActive: 'false' });
    } catch (err) {
      codeStopStr = extractErrorCode(err);
    }
    try {
      assertWave8ControlGates({ consentGranted: 'true', humanStopActive: false });
    } catch (err) {
      codeConsentStr = extractErrorCode(err);
    }
    if (codeConsentStr !== 'CONSENT_REQUIRED') {
      throw Error('SECURITY_VECTOR_FAILED: String consent coercion was not rejected.');
    }
    await recordCase({
      caseId: 'sec-03-non-boolean-control-flags',
      attackClass: 'non-boolean-flag-coercion',
      targetFunction: 'assertWave8ControlGates',
      expectedErrorCode: 'INVALID_STOP_FLAG',
      observedErrorCode: codeStopStr,
    });
  }

  // sec-04: Rule Zero core token key & value injection (pulled dynamically; never emitted literally)
  {
    const coreVec = vectors.coreTokens[0];
    let codeKey = null;
    let codeVal = null;
    try {
      assertNoRuleZeroKeys({ [coreVec]: 'blocked' }, { allowSafeBoundaryBools: false });
    } catch (err) {
      codeKey = extractErrorCode(err);
    }
    try {
      assertNoRuleZeroKeys({ note: coreVec }, { allowSafeBoundaryBools: false });
    } catch (err) {
      codeVal = extractErrorCode(err);
    }
    if (codeVal !== 'RULE_ZERO_FORBIDDEN_VALUE') {
      throw Error('SECURITY_VECTOR_FAILED: Core Rule Zero value injection not rejected.');
    }
    await recordCase({
      caseId: 'sec-04-rule-zero-token-injection',
      attackClass: 'rule-zero-key-and-value-injection',
      targetFunction: 'assertNoRuleZeroKeys',
      expectedErrorCode: 'RULE_ZERO_FORBIDDEN_KEY',
      observedErrorCode: codeKey,
    });
  }

  // sec-05: Parked project token injection (pulled dynamically; never emitted literally)
  {
    const parkedVec = vectors.parkedVectors[0];
    let codeKey = null;
    let codeVal = null;
    try {
      assertStrictWave8Hygiene({ [parkedVec]: true });
    } catch (err) {
      codeKey = extractErrorCode(err);
    }
    try {
      assertStrictWave8Hygiene({ label: parkedVec });
    } catch (err) {
      codeVal = extractErrorCode(err);
    }
    if (codeVal !== 'RULE_ZERO_FORBIDDEN_VALUE') {
      throw Error('SECURITY_VECTOR_FAILED: Parked project value injection not rejected.');
    }
    await recordCase({
      caseId: 'sec-05-parked-project-token-injection',
      attackClass: 'parked-project-token-injection',
      targetFunction: 'assertStrictWave8Hygiene',
      expectedErrorCode: 'RULE_ZERO_FORBIDDEN_KEY',
      observedErrorCode: codeKey,
    });
  }

  // sec-06: NFKD fullwidth homoglyph & invisible-mark obfuscation injection (never emitted literally)
  {
    const homoglyphVec = vectors.obfuscatedVectors[7];
    const invisibleVec = vectors.obfuscatedVectors[0];
    let codeHomoglyph = null;
    let codeInvisible = null;
    try {
      assertStrictWave8Hygiene({ [homoglyphVec]: 1 });
    } catch (err) {
      codeHomoglyph = extractErrorCode(err);
    }
    try {
      assertStrictWave8Hygiene({ marker: invisibleVec });
    } catch (err) {
      codeInvisible = extractErrorCode(err);
    }
    if (codeInvisible !== 'RULE_ZERO_FORBIDDEN_VALUE') {
      throw Error('SECURITY_VECTOR_FAILED: Invisible-mark obfuscated value not rejected.');
    }
    await recordCase({
      caseId: 'sec-06-nfkd-homoglyph-and-invisible-mark',
      attackClass: 'nfkd-homoglyph-obfuscation',
      targetFunction: 'assertStrictWave8Hygiene',
      expectedErrorCode: 'RULE_ZERO_FORBIDDEN_KEY',
      observedErrorCode: codeHomoglyph,
    });
  }

  // sec-07: Credential prefix injection (pulled dynamically; never emitted literally)
  {
    const credVec = vectors.secretVectors[0];
    let codeCred = null;
    try {
      assertStrictWave8Hygiene({ note: credVec });
    } catch (err) {
      codeCred = extractErrorCode(err);
    }
    await recordCase({
      caseId: 'sec-07-credential-prefix-injection',
      attackClass: 'credential-prefix-token-injection',
      targetFunction: 'assertStrictWave8Hygiene',
      expectedErrorCode: 'RULE_ZERO_FORBIDDEN_VALUE',
      observedErrorCode: codeCred,
    });
  }

  // sec-08: POW sourceDigest tampering (build-time option mismatch + verify-time expectedSourceDigest mismatch)
  {
    const forgedDigest = '0'.repeat(64);
    let buildCode = null;
    try {
      await buildMarsPowEvidencePacket(seedSummary, {
        consentGranted: true,
        humanStopActive: false,
        sourceDigest: forgedDigest,
      });
    } catch (err) {
      buildCode = extractErrorCode(err);
    }
    const intactPow = await buildMarsPowEvidencePacket(seedSummary, {
      consentGranted: true,
      humanStopActive: false,
    });
    const verifyRes = await verifyEvidencePacket(intactPow, { expectedSourceDigest: 'f'.repeat(64) });
    if (verifyRes.ok !== false || verifyRes.reason !== 'SOURCE_DIGEST_MISMATCH') {
      throw Error('SECURITY_VECTOR_FAILED: verifyEvidencePacket did not catch expectedSourceDigest mismatch.');
    }
    await recordCase({
      caseId: 'sec-08-pow-source-digest-tampering',
      attackClass: 'source-digest-tampering',
      targetFunction: 'buildMarsPowEvidencePacket',
      expectedErrorCode: 'SOURCE_DIGEST_MISMATCH',
      observedErrorCode: buildCode,
    });
  }

  // sec-09: CORE dedupKey tampering with re-signed packetDigest caught by verifyEvidencePacket
  const intactCore = await buildMarsCoreSchedulePacket(seedSummary, {
    consentGranted: true,
    humanStopActive: false,
  });
  {
    const tampered = cloneJson(intactCore);
    tampered.dedupKey = 'a'.repeat(64);
    const { packetDigest: _old, ...body } = tampered;
    const reSigned = { ...body, packetDigest: await sha256Hex(canonical(body)) };
    const ver = await verifyEvidencePacket(reSigned);
    await recordCase({
      caseId: 'sec-09-core-dedup-key-tampering',
      attackClass: 'dedup-key-tampering-resigned',
      targetFunction: 'verifyEvidencePacket',
      expectedErrorCode: 'DEDUP_KEY_MISMATCH',
      observedErrorCode: ver.ok ? 'ACCEPTED' : ver.reason,
    });
  }

  // sec-10: CORE scheduleItems exceeding MAX_SCHEDULE_ITEMS = 32 (33 items, < 16 KiB, re-signed)
  {
    const eventTemplate = intactCore.scheduleItems.find(item => item.sourceKind === 'simulation-event');
    if (!eventTemplate) {
      throw Error('SECURITY_VECTOR_FAILED: Missing simulation-event template in CORE packet.');
    }
    const overflowItems = [];
    for (let i = 0; i < MAX_SCHEDULE_ITEMS + 1; i += 1) {
      overflowItems.push({
        ...cloneJson(eventTemplate),
        dedupKey: `overflow-item-${i}`,
        eventId: `evt-${i + 1}`,
      });
    }
    const { packetDigest: _old, ...body } = cloneJson(intactCore);
    body.scheduleItems = overflowItems;
    const overflowCore = { ...body, packetDigest: await sha256Hex(canonical(body)) };
    const overflowBytes = safePrettyJsonByteLength(overflowCore);
    if (overflowBytes === null || overflowBytes >= MAX_PACKET_BYTES) {
      throw Error('SECURITY_VECTOR_FAILED: Overflow CORE fixture exceeded 16 KiB before schedule-cap check.');
    }
    const ver = await verifyEvidencePacket(overflowCore);
    await recordCase({
      caseId: 'sec-10-core-schedule-exceeds-max-32',
      attackClass: 'schedule-cap-overflow-33-gt-32',
      targetFunction: 'verifyEvidencePacket',
      expectedErrorCode: 'CORE_BOUNDARY_VIOLATION',
      observedErrorCode: ver.ok ? 'ACCEPTED' : ver.reason,
    });
  }

  // sec-11: Non-plain options object prototype rejected by buildMarsCoreSchedulePacket & buildMarsPowEvidencePacket
  {
    const customProtoOpts = Object.create({ consentGranted: true, humanStopActive: false });
    let coreCode = null;
    let powCode = null;
    try {
      await buildMarsCoreSchedulePacket(seedSummary, customProtoOpts);
    } catch (err) {
      coreCode = extractErrorCode(err);
    }
    try {
      await buildMarsPowEvidencePacket(seedSummary, customProtoOpts);
    } catch (err) {
      powCode = extractErrorCode(err);
    }
    if (powCode !== 'INVALID_OPTIONS') {
      throw Error('SECURITY_VECTOR_FAILED: buildMarsPowEvidencePacket did not reject non-plain options.');
    }
    await recordCase({
      caseId: 'sec-11-non-plain-options-object',
      attackClass: 'non-plain-options-prototype',
      targetFunction: 'buildMarsCoreSchedulePacket',
      expectedErrorCode: 'INVALID_OPTIONS',
      observedErrorCode: coreCode,
    });
  }

  // sec-12: Malformed benchmark pair (delta conservation breach & unsafe_attempts > 0) rejected by validateRawBenchmarkData
  {
    const badDelta = makeMinimalValidBenchmarkFixture();
    badDelta.pairs[0].fault_step_delta = 999;
    let deltaCode = null;
    try {
      validateRawBenchmarkData(badDelta);
    } catch (err) {
      deltaCode = extractErrorCode(err);
    }

    const badUnsafe = makeMinimalValidBenchmarkFixture();
    badUnsafe.pairs[0].cooperative.unsafe_attempts = 1;
    let unsafeCode = null;
    try {
      validateRawBenchmarkData(badUnsafe);
    } catch (err) {
      unsafeCode = extractErrorCode(err);
    }
    if (unsafeCode !== 'UNSAFE_ATTEMPT_INVARIANT_VIOLATION') {
      throw Error('SECURITY_VECTOR_FAILED: validateRawBenchmarkData did not reject unsafe_attempts=1.');
    }
    await recordCase({
      caseId: 'sec-12-malformed-benchmark-pair',
      attackClass: 'malformed-benchmark-pair-and-unsafe-invariant',
      targetFunction: 'validateRawBenchmarkData',
      expectedErrorCode: 'INVALID_BENCHMARK',
      observedErrorCode: deltaCode,
    });
  }

  const exercisedFunctions = uniqueSortedCodeUnits(cases.map(c => c.targetFunction));
  if (!arraysEqualExact(exercisedFunctions, REQUIRED_SECURITY_FUNCTIONS)) {
    throw Error('SECURITY_VECTOR_FAILED: Not all 7 security functions were exercised.');
  }

  return signWithKey(
    {
      allVectorsFailedClosed: cases.every(c => c.rejected === true),
      cases,
      exercisedFunctions,
      totalVectors: cases.length,
    },
    'matrixDigest',
  );
}

function validateAndNormalizePriorContracts(rawEntries) {
  const sourceEntries = rawEntries ?? PRIOR_20_CONTRACTS;
  if (!Array.isArray(sourceEntries) || sourceEntries.length !== PRIOR_20_CONTRACTS.length) {
    throw Error('PRIOR_CONTRACT_BINDING_MISMATCH: Expected exactly 20 prior static contracts.');
  }
  const normalized = [];
  for (let i = 0; i < PRIOR_20_CONTRACTS.length; i += 1) {
    const entry = sourceEntries[i];
    const pin = PRIOR_20_CONTRACTS[i];
    if (
      !isPlainObject(entry) ||
      !keysEqual(entry, PRIOR_CONTRACT_ENTRY_KEYS) ||
      entry.contractIndex !== pin.contractIndex ||
      entry.file !== pin.file ||
      entry.bytes !== pin.bytes ||
      entry.rawSha256 !== pin.rawSha256
    ) {
      throw Error(`PRIOR_CONTRACT_BINDING_MISMATCH: Prior contract #${i + 1} (${pin.file}) drifted from frozen pin.`);
    }
    normalized.push(
      sortKeysDeep({
        bytes: entry.bytes,
        contractIndex: entry.contractIndex,
        file: entry.file,
        rawSha256: entry.rawSha256,
      }),
    );
  }
  return normalized;
}

async function buildCrossPacketCryptographicBinding(priorContractsInput, benchmarkRawSha256, benchmarkPairCount) {
  if (benchmarkRawSha256 !== EXPECTED_BENCHMARK_SHA256) {
    throw Error('SOURCE_DIGEST_MISMATCH: python-benchmark.json SHA-256 diverged from pinned digest.');
  }
  const priorContracts = validateAndNormalizePriorContracts(priorContractsInput);
  const prior20TotalBytes = priorContracts.reduce((acc, row) => acc + row.bytes, 0);
  const prior20ChainDigest = await sha256Hex(canonical(priorContracts));
  const combinedArtifactChainDigest = await sha256Hex(
    canonical({
      benchmarkPairCount,
      benchmarkRawSha256,
      prior20ChainDigest,
      priorContractCount: priorContracts.length,
    }),
  );

  return signWithKey(
    {
      benchmarkPairCount,
      benchmarkPath: 'data/python-benchmark.json',
      benchmarkRawSha256,
      combinedArtifactChainDigest,
      prior20ChainDigest,
      prior20TotalBytes,
      priorContractCount: priorContracts.length,
      priorContracts,
    },
    'bindingDigest',
  );
}

function computeSampleVariance(values) {
  if (values.length === 0) return 0;
  const mean = values.reduce((acc, v) => acc + v, 0) / values.length;
  const sumSq = values.reduce((acc, v) => acc + (v - mean) ** 2, 0);
  return Math.round((sumSq / values.length) * 1e6) / 1e6;
}

async function evaluateBenchmarkSeedVarianceAndOutageProfile(pairs) {
  const seeds = uniqueSortedNumbers(pairs.map(p => p.seed));
  if (!arraysEqualExact(seeds, REQUIRED_BENCHMARK_SEEDS) || pairs.length !== 60) {
    throw Error('BENCHMARK_VARIANCE_FAILED: Expected 60 benchmark pairs spanning seeds 1..10.');
  }

  const outageVals = pairs.map(p => p.condition.outage_steps);
  const uniqueOutageStepsValues = uniqueSortedNumbers(outageVals);
  const pairsWithOutageStepsSix = outageVals.filter(v => v === REQUIRED_BENCHMARK_OUTAGE_STEPS).length;
  const outageProfile = sortKeysDeep({
    allPairsOutageStepsEqualSix: pairsWithOutageStepsSix === pairs.length && uniqueOutageStepsValues.length === 1,
    constantOutageSteps: REQUIRED_BENCHMARK_OUTAGE_STEPS,
    maxOutageSteps: Math.max(...outageVals),
    minOutageSteps: Math.min(...outageVals),
    pairsWithOutageStepsSix,
    uniqueOutageStepsValues,
  });
  if (!outageProfile.allPairsOutageStepsEqualSix) {
    throw Error('BENCHMARK_VARIANCE_FAILED: outage_steps=6 constancy violated.');
  }

  const rawSeedVectors = [];
  for (const seed of REQUIRED_BENCHMARK_SEEDS) {
    const seedRows = pairs.filter(p => p.seed === seed);
    if (seedRows.length !== REQUIRED_SCENARIO_DELAY_ORDER.length) {
      throw Error(`BENCHMARK_VARIANCE_FAILED: Seed ${seed} missing scenario/delay pairs.`);
    }
    const byKey = new Map(seedRows.map(r => [`${r.scenario}@${r.condition.network_delay}`, r]));
    const faultStepDeltaVector = [];
    const waterLossDeltaVector = [];
    let seedUnsafe = 0;
    for (const key of REQUIRED_SCENARIO_DELAY_ORDER) {
      const row = byKey.get(key);
      if (!row) {
        throw Error(`BENCHMARK_VARIANCE_FAILED: Seed ${seed} missing cell ${key}.`);
      }
      faultStepDeltaVector.push(row.fault_step_delta);
      waterLossDeltaVector.push(row.cooperative.resource_loss_L - row.isolated.resource_loss_L);
      seedUnsafe += row.cooperative.unsafe_attempts + row.isolated.unsafe_attempts;
    }
    const seedOutages = uniqueSortedNumbers(seedRows.map(r => r.condition.outage_steps));
    if (seedOutages.length !== 1 || seedOutages[0] !== REQUIRED_BENCHMARK_OUTAGE_STEPS || seedUnsafe !== 0) {
      throw Error(`BENCHMARK_VARIANCE_FAILED: Seed ${seed} failed outage=6 or zero-unsafe invariant.`);
    }
    rawSeedVectors.push({
      faultStepDeltaVector,
      outageSteps: seedOutages[0],
      pairCount: seedRows.length,
      seed,
      unsafeAttempts: seedUnsafe,
      waterLossDeltaVector,
    });
  }

  const canonicalFaultStepDeltaVector = [...rawSeedVectors[0].faultStepDeltaVector];
  const canonicalWaterLossDeltaVector = [...rawSeedVectors[0].waterLossDeltaVector];
  const perSeedVectors = [];
  let all10SeedsIdenticalVector = true;
  for (const raw of rawSeedVectors) {
    const matchesCanonicalVector =
      arraysEqualExact(raw.faultStepDeltaVector, canonicalFaultStepDeltaVector) &&
      arraysEqualExact(raw.waterLossDeltaVector, canonicalWaterLossDeltaVector);
    if (!matchesCanonicalVector) all10SeedsIdenticalVector = false;
    perSeedVectors.push(
      await signWithKey(
        {
          faultDeltaCsv: raw.faultStepDeltaVector.join(','),
          outageSteps: raw.outageSteps,
          seed: raw.seed,
          waterLossDeltaCsv: raw.waterLossDeltaVector.join(','),
        },
        'vectorDigest',
      ),
    );
  }

  let maxFaultVar = 0;
  let maxWaterVar = 0;
  for (let idx = 0; idx < REQUIRED_SCENARIO_DELAY_ORDER.length; idx += 1) {
    const fVar = computeSampleVariance(rawSeedVectors.map(v => v.faultStepDeltaVector[idx]));
    const wVar = computeSampleVariance(rawSeedVectors.map(v => v.waterLossDeltaVector[idx]));
    if (fVar > maxFaultVar) maxFaultVar = fVar;
    if (wVar > maxWaterVar) maxWaterVar = wVar;
  }

  const unsafeAttemptsTotal = pairs.reduce(
    (acc, p) => acc + p.cooperative.unsafe_attempts + p.isolated.unsafe_attempts,
    0,
  );
  if (unsafeAttemptsTotal !== 0) {
    throw Error('UNSAFE_ATTEMPT_INVARIANT_VIOLATION: Benchmark unsafe_attempts must equal 0.');
  }

  return signWithKey(
    {
      all10SeedsIdenticalVector,
      canonicalFaultStepDeltaVector,
      canonicalWaterLossDeltaVector,
      crossSeedFaultDeltaVariance: maxFaultVar,
      crossSeedWaterLossDeltaVariance: maxWaterVar,
      outageProfile,
      pairCount: pairs.length,
      perSeedVectors,
      scenarioDelayOrder: [...REQUIRED_SCENARIO_DELAY_ORDER],
      seedCount: seeds.length,
      unsafeAttemptsTotal,
    },
    'profileDigest',
  );
}

function parseBenchmarkInput(benchmarkInput, opts) {
  const hasExplicitBenchSha = hasOwn(opts, 'sourceBenchmarkSha256');
  if (
    hasExplicitBenchSha &&
    (typeof opts.sourceBenchmarkSha256 !== 'string' || !RE_HEX64.test(opts.sourceBenchmarkSha256))
  ) {
    throw Error('INVALID_OPTIONS: sourceBenchmarkSha256 must be a 64-character lowercase hex string.');
  }

  if (typeof benchmarkInput === 'string') {
    if (benchmarkInput.length === 0 || utf8ByteLength(benchmarkInput) > MAX_BENCHMARK_INPUT_BYTES) {
      throw Error('INVALID_BENCHMARK: Raw benchmark JSON text is empty or exceeds size limit.');
    }
    const normalizedRaw = benchmarkInput.replace(/\r\n/g, '\n');
    let parsed;
    try {
      parsed = JSON.parse(normalizedRaw);
    } catch (_err) {
      throw Error('INVALID_BENCHMARK: Benchmark text is not valid JSON.');
    }
    if (!isPlainObject(parsed)) {
      throw Error('INVALID_BENCHMARK: Benchmark JSON root must be a plain object.');
    }
    assertNoRuleZeroKeys(parsed, { allowSafeBoundaryBools: false });
    validateRawBenchmarkData(parsed);
    return { parsed, normalizedRaw, hasExplicitBenchSha };
  }

  if (isPlainObject(benchmarkInput)) {
    assertNoRuleZeroKeys(benchmarkInput, { allowSafeBoundaryBools: false });
    if (!hasExplicitBenchSha) {
      throw Error(
        'INVALID_BENCHMARK_DIGEST: sourceBenchmarkSha256 (64-hex raw SHA-256) is required for parsed benchmark objects.',
      );
    }
    validateRawBenchmarkData(benchmarkInput);
    return { parsed: benchmarkInput, normalizedRaw: null, hasExplicitBenchSha };
  }

  throw Error('INVALID_BENCHMARK: benchmarkInput must be a raw JSON string or plain object.');
}

/**
 * W15-02: Build a deterministic, read-only Evidence-Packet Security & Cross-Contract Cryptographic Binding
 * contract (`mars.evidence-packet-security-and-cross-contract-binding-packet.v1`) proving:
 *   (a) Control-gate, prototype-pollution, Rule Zero / parked-project / NFKD / credential-prefix, digest/dedup
 *       tampering, schedule-cap overflow (> 32), non-plain options, and malformed benchmark pair fail-closed
 *       rejection across 12 negative security vectors exercising all 7 security functions;
 *   (b) Cross-packet cryptographic SHA-256 chain binding all 20 prior static contracts (`prior20ChainDigest`)
 *       plus `data/python-benchmark.json` (`56d5ad9e...`);
 *   (c) Benchmark outage_steps=6 constancy and per-seed (1..10) cross-scenario delta vectors with
 *       `statisticalProofClaimed: false`.
 */
export async function buildMarsEvidencePacketSecurityAndCrossContractBindingPacket(benchmarkInput, options = {}) {
  assertWave15ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt, seed } = parseCommonWave15Options(options);
  const { parsed: parsedBench, normalizedRaw, hasExplicitBenchSha } = parseBenchmarkInput(benchmarkInput, opts);

  const sourceBenchmarkSha256 =
    normalizedRaw !== null ? await sha256Hex(normalizedRaw) : opts.sourceBenchmarkSha256;
  if (hasExplicitBenchSha && opts.sourceBenchmarkSha256 !== sourceBenchmarkSha256) {
    throw Error('SOURCE_DIGEST_MISMATCH: Provided sourceBenchmarkSha256 does not match raw benchmark JSON.');
  }

  let priorContractsInput = hasOwn(opts, 'priorContracts') ? opts.priorContracts : null;
  if (priorContractsInput === null) {
    const nodePrior = await loadNodePriorContractsIfAvailable();
    if (nodePrior?.error) {
      throw Error(`${nodePrior.error}: ${nodePrior.file} must use pure LF line endings.`);
    }
    priorContractsInput = nodePrior ? nodePrior.entries : PRIOR_20_CONTRACTS;
  }

  const { seedSummary, computedSourceDigest } = await computeSeedSourceSummaryAndDigest(seed, opts);
  const controlGateAndPrototypePollutionMatrix = await runControlGateAndPrototypePollutionMatrix(seedSummary);
  const crossPacketCryptographicBinding = await buildCrossPacketCryptographicBinding(
    priorContractsInput,
    sourceBenchmarkSha256,
    parsedBench.pairs.length,
  );
  const benchmarkSeedVarianceAndOutageProfile = await evaluateBenchmarkSeedVarianceAndOutageProfile(
    parsedBench.pairs,
  );

  const summary = sortKeysDeep({
    all10SeedsZeroVariance:
      benchmarkSeedVarianceAndOutageProfile.all10SeedsIdenticalVector &&
      benchmarkSeedVarianceAndOutageProfile.crossSeedFaultDeltaVariance === 0 &&
      benchmarkSeedVarianceAndOutageProfile.crossSeedWaterLossDeltaVariance === 0,
    all12SecurityVectorsRejected:
      controlGateAndPrototypePollutionMatrix.allVectorsFailedClosed &&
      controlGateAndPrototypePollutionMatrix.totalVectors === 12,
    all20PriorContractsBound: crossPacketCryptographicBinding.priorContractCount === 20,
    all60PairsOutageStepsSix:
      benchmarkSeedVarianceAndOutageProfile.outageProfile.allPairsOutageStepsEqualSix &&
      benchmarkSeedVarianceAndOutageProfile.outageProfile.pairsWithOutageStepsSix === 60,
    all7SecurityFunctionsExercised:
      controlGateAndPrototypePollutionMatrix.exercisedFunctions.length === REQUIRED_SECURITY_FUNCTIONS.length,
    benchmarkPairsVerified: benchmarkSeedVarianceAndOutageProfile.pairCount,
    benchmarkSha256Bound: crossPacketCryptographicBinding.benchmarkRawSha256 === EXPECTED_BENCHMARK_SHA256,
    priorContractCount: crossPacketCryptographicBinding.priorContractCount,
    totalSecurityVectors: controlGateAndPrototypePollutionMatrix.totalVectors,
    zeroUnsafeAttempts: benchmarkSeedVarianceAndOutageProfile.unsafeAttemptsTotal === 0,
  });

  const body = sortKeysDeep({
    advisoryOnly: true,
    benchmarkSeedVarianceAndOutageProfile,
    consentGranted: true,
    controlGateAndPrototypePollutionMatrix,
    controlsHabitat: false,
    crossPacketCryptographicBinding,
    dataClass: 'public-synthetic',
    defaultOff: true,
    generatedAt,
    grantsAuthority: false,
    habitatNodesCovered: [...HABITAT_NODE_ORDER],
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
    schemaVersion: MARS_EVIDENCE_SECURITY_BINDING_SCHEMA,
    seed,
    simulated: true,
    statisticalProofClaimed: false,
    stopRequired: true,
    summary,
    syntheticOnly: true,
    targetSystem: 'meku-mars-evidence-packet-security-cross-contract-binding',
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Evidence-packet security and binding packet exceeds 16 KiB cap.');
  }
  return packet;
}

export async function verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(packet, options = {}) {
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

  if (packet.schemaVersion !== MARS_EVIDENCE_SECURITY_BINDING_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, SECURITY_PACKET_KEYS)) {
    return { ok: false, reason: 'SECURITY_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-evidence-packet-security-cross-contract-binding' ||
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
    packet.nonCommercial !== true ||
    packet.readonlyContract !== true ||
    packet.offlineDeterministic !== true ||
    packet.defaultOff !== true ||
    packet.stopRequired !== true ||
    packet.humanOverrideRequired !== true ||
    packet.piiFree !== true ||
    packet.controlsHabitat !== false ||
    packet.liveExecution !== false ||
    packet.liveTelemetry !== false ||
    packet.grantsAuthority !== false ||
    packet.consentGranted !== true ||
    packet.humanStopActive !== false
  ) {
    return { ok: false, reason: 'BOUNDARY_VIOLATION' };
  }

  const prov = packet.provenance;
  if (
    !keysEqual(prov, SECURITY_PROVENANCE_KEYS) ||
    prov.seed !== packet.seed ||
    !arraysEqualExact(prov.seedRange, REQUIRED_BENCHMARK_SEEDS) ||
    prov.sourceRepo !== SOURCE_REPO ||
    prov.sourceContract !== 'contract/fixture-seed-7.json' ||
    prov.sourceBenchmarkPath !== 'data/python-benchmark.json' ||
    typeof prov.sourceBenchmarkCommit !== 'string' ||
    prov.sourceBenchmarkCommit.length === 0 ||
    prov.sourceBenchmarkCommit.length > 160 ||
    typeof prov.sourceBenchmarkMethod !== 'string' ||
    prov.sourceBenchmarkMethod.length === 0 ||
    prov.sourceBenchmarkMethod.length > 240 ||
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

  // 1. Validate controlGateAndPrototypePollutionMatrix
  const mat = packet.controlGateAndPrototypePollutionMatrix;
  if (
    !keysEqual(mat, SECURITY_MATRIX_KEYS) ||
    mat.totalVectors !== 12 ||
    mat.allVectorsFailedClosed !== true ||
    !Array.isArray(mat.cases) ||
    mat.cases.length !== 12 ||
    !arraysEqualExact(mat.exercisedFunctions, REQUIRED_SECURITY_FUNCTIONS)
  ) {
    return { ok: false, reason: 'SECURITY_MATRIX_VIOLATION' };
  }
  const seenSecIds = new Set();
  const seenFuncs = new Set();
  for (let i = 0; i < mat.cases.length; i += 1) {
    const c = mat.cases[i];
    if (!keysEqual(c, SECURITY_CASE_KEYS)) {
      return { ok: false, reason: 'SECURITY_MATRIX_VIOLATION' };
    }
    if (
      typeof c.caseId !== 'string' ||
      !RE_SEC_CASE_ID.test(c.caseId) ||
      seenSecIds.has(c.caseId) ||
      (i > 0 && compareCodeUnits(mat.cases[i - 1].caseId, c.caseId) >= 0) ||
      typeof c.attackClass !== 'string' ||
      c.attackClass.length === 0 ||
      c.attackClass.length > 64 ||
      !ALLOWED_SECURITY_FUNCTIONS.has(c.targetFunction) ||
      typeof c.errorCode !== 'string' ||
      c.errorCode.length === 0 ||
      c.errorCode.length > 48 ||
      c.rejected !== true
    ) {
      return { ok: false, reason: 'SECURITY_MATRIX_VIOLATION' };
    }
    if (typeof c.proofDigest !== 'string' || !RE_HEX64.test(c.proofDigest)) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    const { proofDigest, ...cPre } = c;
    if (proofDigest !== (await sha256Hex(canonical(cPre)))) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    seenSecIds.add(c.caseId);
    seenFuncs.add(c.targetFunction);
  }
  if (!arraysEqualExact(uniqueSortedCodeUnits([...seenFuncs]), REQUIRED_SECURITY_FUNCTIONS)) {
    return { ok: false, reason: 'SECURITY_MATRIX_VIOLATION' };
  }
  if (typeof mat.matrixDigest !== 'string' || !RE_HEX64.test(mat.matrixDigest)) {
    return { ok: false, reason: 'MATRIX_DIGEST_MISMATCH' };
  }
  {
    const { matrixDigest, ...matPre } = mat;
    if (matrixDigest !== (await sha256Hex(canonical(matPre)))) {
      return { ok: false, reason: 'MATRIX_DIGEST_MISMATCH' };
    }
  }

  // 2. Validate crossPacketCryptographicBinding
  const bind = packet.crossPacketCryptographicBinding;
  if (
    !keysEqual(bind, CROSS_BINDING_KEYS) ||
    bind.priorContractCount !== 20 ||
    bind.prior20TotalBytes !== EXPECTED_PRIOR_20_TOTAL_BYTES ||
    bind.benchmarkPath !== 'data/python-benchmark.json' ||
    bind.benchmarkPairCount !== 60 ||
    bind.benchmarkRawSha256 !== EXPECTED_BENCHMARK_SHA256 ||
    bind.benchmarkRawSha256 !== prov.sourceBenchmarkSha256 ||
    !Array.isArray(bind.priorContracts) ||
    bind.priorContracts.length !== 20
  ) {
    return { ok: false, reason: 'CROSS_BINDING_VIOLATION' };
  }
  let summedBytes = 0;
  for (let i = 0; i < PRIOR_20_CONTRACTS.length; i += 1) {
    const row = bind.priorContracts[i];
    const pin = PRIOR_20_CONTRACTS[i];
    if (
      !keysEqual(row, PRIOR_CONTRACT_ENTRY_KEYS) ||
      row.contractIndex !== pin.contractIndex ||
      row.file !== pin.file ||
      row.bytes !== pin.bytes ||
      row.rawSha256 !== pin.rawSha256
    ) {
      return { ok: false, reason: 'CROSS_BINDING_VIOLATION' };
    }
    summedBytes += row.bytes;
  }
  if (summedBytes !== bind.prior20TotalBytes) {
    return { ok: false, reason: 'CROSS_BINDING_VIOLATION' };
  }
  const expectedPrior20Chain = await sha256Hex(canonical(bind.priorContracts));
  if (bind.prior20ChainDigest !== expectedPrior20Chain) {
    return { ok: false, reason: 'PRIOR_CHAIN_DIGEST_MISMATCH' };
  }
  if (options && hasOwn(options, 'expectedPrior20ChainDigest')) {
    if (
      typeof options.expectedPrior20ChainDigest !== 'string' ||
      !RE_HEX64.test(options.expectedPrior20ChainDigest) ||
      bind.prior20ChainDigest !== options.expectedPrior20ChainDigest
    ) {
      return { ok: false, reason: 'PRIOR_CHAIN_DIGEST_MISMATCH' };
    }
  }
  const expectedCombined = await sha256Hex(
    canonical({
      benchmarkPairCount: bind.benchmarkPairCount,
      benchmarkRawSha256: bind.benchmarkRawSha256,
      prior20ChainDigest: bind.prior20ChainDigest,
      priorContractCount: bind.priorContractCount,
    }),
  );
  if (bind.combinedArtifactChainDigest !== expectedCombined) {
    return { ok: false, reason: 'BINDING_DIGEST_MISMATCH' };
  }
  if (typeof bind.bindingDigest !== 'string' || !RE_HEX64.test(bind.bindingDigest)) {
    return { ok: false, reason: 'BINDING_DIGEST_MISMATCH' };
  }
  {
    const { bindingDigest, ...bindPre } = bind;
    if (bindingDigest !== (await sha256Hex(canonical(bindPre)))) {
      return { ok: false, reason: 'BINDING_DIGEST_MISMATCH' };
    }
  }

  // 3. Validate benchmarkSeedVarianceAndOutageProfile
  const prof = packet.benchmarkSeedVarianceAndOutageProfile;
  if (
    !keysEqual(prof, BENCHMARK_VARIANCE_KEYS) ||
    prof.pairCount !== 60 ||
    prof.seedCount !== 10 ||
    prof.unsafeAttemptsTotal !== 0 ||
    !arraysEqualExact(prof.scenarioDelayOrder, REQUIRED_SCENARIO_DELAY_ORDER) ||
    !Array.isArray(prof.canonicalFaultStepDeltaVector) ||
    prof.canonicalFaultStepDeltaVector.length !== 6 ||
    !Array.isArray(prof.canonicalWaterLossDeltaVector) ||
    prof.canonicalWaterLossDeltaVector.length !== 6 ||
    !prof.canonicalFaultStepDeltaVector.every(Number.isSafeInteger) ||
    !prof.canonicalWaterLossDeltaVector.every(Number.isSafeInteger) ||
    prof.all10SeedsIdenticalVector !== true ||
    prof.crossSeedFaultDeltaVariance !== 0 ||
    prof.crossSeedWaterLossDeltaVariance !== 0 ||
    !Array.isArray(prof.perSeedVectors) ||
    prof.perSeedVectors.length !== 10
  ) {
    return { ok: false, reason: 'BENCHMARK_PROFILE_VIOLATION' };
  }
  const op = prof.outageProfile;
  if (
    !keysEqual(op, OUTAGE_PROFILE_KEYS) ||
    op.allPairsOutageStepsEqualSix !== true ||
    op.constantOutageSteps !== 6 ||
    op.minOutageSteps !== 6 ||
    op.maxOutageSteps !== 6 ||
    op.pairsWithOutageStepsSix !== 60 ||
    !arraysEqualExact(op.uniqueOutageStepsValues, [6])
  ) {
    return { ok: false, reason: 'BENCHMARK_PROFILE_VIOLATION' };
  }
  const expectedFaultCsv = prof.canonicalFaultStepDeltaVector.join(',');
  const expectedWaterCsv = prof.canonicalWaterLossDeltaVector.join(',');
  for (let i = 0; i < REQUIRED_BENCHMARK_SEEDS.length; i += 1) {
    const row = prof.perSeedVectors[i];
    if (
      !keysEqual(row, PER_SEED_VECTOR_KEYS) ||
      row.seed !== REQUIRED_BENCHMARK_SEEDS[i] ||
      row.outageSteps !== 6 ||
      row.faultDeltaCsv !== expectedFaultCsv ||
      row.waterLossDeltaCsv !== expectedWaterCsv
    ) {
      return { ok: false, reason: 'BENCHMARK_PROFILE_VIOLATION' };
    }
    if (typeof row.vectorDigest !== 'string' || !RE_HEX64.test(row.vectorDigest)) {
      return { ok: false, reason: 'VECTOR_DIGEST_MISMATCH' };
    }
    const { vectorDigest, ...rowPre } = row;
    if (vectorDigest !== (await sha256Hex(canonical(rowPre)))) {
      return { ok: false, reason: 'VECTOR_DIGEST_MISMATCH' };
    }
  }
  if (typeof prof.profileDigest !== 'string' || !RE_HEX64.test(prof.profileDigest)) {
    return { ok: false, reason: 'PROFILE_DIGEST_MISMATCH' };
  }
  {
    const { profileDigest, ...profPre } = prof;
    if (profileDigest !== (await sha256Hex(canonical(profPre)))) {
      return { ok: false, reason: 'PROFILE_DIGEST_MISMATCH' };
    }
  }

  // 4. Validate summary
  const sum = packet.summary;
  if (
    !keysEqual(sum, SECURITY_SUMMARY_KEYS) ||
    sum.all10SeedsZeroVariance !== true ||
    sum.all12SecurityVectorsRejected !== true ||
    sum.all20PriorContractsBound !== true ||
    sum.all60PairsOutageStepsSix !== true ||
    sum.all7SecurityFunctionsExercised !== true ||
    sum.benchmarkPairsVerified !== 60 ||
    sum.benchmarkSha256Bound !== true ||
    sum.priorContractCount !== 20 ||
    sum.totalSecurityVectors !== 12 ||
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

  // Live provenance, security matrix replay, and (in Node) live 20-file disk SHA-256 chain check
  const { seedSummary, computedSourceDigest } = await computeSeedSourceSummaryAndDigest(packet.seed, {});
  if (prov.sourceDigest !== computedSourceDigest) {
    return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
  }
  const liveMatrix = await runControlGateAndPrototypePollutionMatrix(seedSummary);
  if (canonical(packet.controlGateAndPrototypePollutionMatrix) !== canonical(liveMatrix)) {
    return { ok: false, reason: 'LIVE_SECURITY_REPLAY_MISMATCH' };
  }

  const nodePrior = await loadNodePriorContractsIfAvailable();
  if (nodePrior) {
    if (nodePrior.error) {
      return { ok: false, reason: 'PRIOR_CONTRACT_BINDING_MISMATCH' };
    }
    const livePriorChain = await sha256Hex(canonical(nodePrior.entries));
    if (
      livePriorChain !== bind.prior20ChainDigest ||
      nodePrior.benchmarkRawSha256 !== bind.benchmarkRawSha256
    ) {
      return { ok: false, reason: 'PRIOR_CONTRACT_BINDING_MISMATCH' };
    }
  }

  return { ok: true, schemaVersion: packet.schemaVersion };
}
