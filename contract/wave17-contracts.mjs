// MEKU MARS Wave 17 read-only deterministic contract builders & fail-closed verifiers
// (zero-dependency ES module; browser Web Crypto + Node 22 compatible):
//   1. W17-01: buildMarsStepAssociativityAndOxygenReserveMatrixPacket / verifyMarsStepAssociativityAndOxygenReserveMatrixPacket
//              -> mars.step-associativity-and-oxygen-reserve-matrix-packet.v1 (contract/step-associativity-and-oxygen-reserve-matrix-packet.json)
//   2. W17-02: buildMarsMessageSeenReplayAndPrior24ChainAuditPacket / verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket
//              -> mars.message-seen-replay-and-prior24-chain-audit-packet.v1 (contract/message-seen-replay-and-prior24-chain-audit-packet.json)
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
  assertNoRuleZeroKeys,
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
import {
  REQUIRED_BENCHMARK_SEEDS,
  EXPECTED_BENCHMARK_SHA256,
} from './wave15-contracts.mjs';
import {
  PRIOR_22_CONTRACTS,
  RESOURCE_DOMAIN_ORDER,
} from './wave16-contracts.mjs';

export const MARS_STEP_ASSOCIATIVITY_OXYGEN_SCHEMA =
  'mars.step-associativity-and-oxygen-reserve-matrix-packet.v1';
export const MARS_MESSAGE_REPLAY_PRIOR24_CHAIN_SCHEMA =
  'mars.message-seen-replay-and-prior24-chain-audit-packet.v1';

export const WAVE17_DEFAULT_SOURCE_COMMIT = '312417ac0c3e2a6f2acfb31b260b95d8bded1cd0';
export const WAVE17_DEFAULT_GENERATED_AT = '2026-12-01T00:00:00.000Z';
export const WAVE17_DEFAULT_SEED = 7;

export const ALL_12_SCENARIOS = Object.freeze([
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

export const REQUIRED_ASSOCIATIVITY_CASE_IDS = Object.freeze([
  'assoc-01-split-1-1-1-vs-3',
  'assoc-02-split-2-3-vs-5',
  'assoc-03-split-1-4-5-vs-10',
  'assoc-04-split-50-50-vs-100',
  'assoc-05-blackout-hold-1-2-vs-3',
  'assoc-06-blackout-reconnect-2-2-vs-4',
]);

export const REQUIRED_INVALID_STEP_CASE_IDS = Object.freeze([
  'invalid-01-zero',
  'invalid-02-negative-one',
  'invalid-03-over-max-101',
  'invalid-04-fractional-1-5',
  'invalid-05-nan',
]);

export const REQUIRED_REJECTION_CASE_IDS = Object.freeze([
  'rej-01-duplicate-msg-id',
  'rej-02-mismatched-sender-origin',
  'rej-03-incompatible-compatibility',
  'rej-04-unverified-prediction',
  'rej-05-off-topic-knowledge',
]);

export const REQUIRED_SHADOWING_CASE_IDS = Object.freeze([
  'shadow-01-accepted-diff-method-conflict-review',
  'shadow-02-accepted-same-method-quarantined',
  'shadow-03-quarantined-diff-method-stays-quarantined',
]);

export const PRIOR_24_CONTRACTS = Object.freeze([
  ...PRIOR_22_CONTRACTS,
  Object.freeze({
    bytes: 15117,
    contractIndex: 23,
    file: 'copy-honesty-and-simulation-disclosure-invariants-packet.json',
    rawSha256: 'd94107461568b446b543dc180e79971e15ece52cca0bf13fbc9977c71242ae0a',
  }),
  Object.freeze({
    bytes: 14895,
    contractIndex: 24,
    file: 'export-summary-boundary-and-prior22-chain-audit-packet.json',
    rawSha256: '81157b4215ccae224b5511204a63b107296a903aee8aae1fba5fada7a9ba5b0a',
  }),
]);

export const EXPECTED_PRIOR_24_TOTAL_BYTES = PRIOR_24_CONTRACTS.reduce((acc, row) => acc + row.bytes, 0);

const MAX_BENCHMARK_INPUT_BYTES = 512 * 1024;
const MAX_JSON_WALK_DEPTH = 16;

const RE_HEX40 = /^[0-9a-f]{40}$/;
const RE_HEX64 = /^[0-9a-f]{64}$/;
const RE_INVISIBLE_AND_MARKS = /[\p{Cf}\p{Mn}\p{Me}\p{Mc}\u115F\u1160\u3164\uFFA0]+/gu;
const RE_NON_ASCII_PRINTABLE = /[^\x20-\x7E]/;

const WAVE17_EXTRA_ESCALATION_BOUNDS = Object.freeze({
  statistical_proof_claimed: false,
});

const ASSOCIATIVITY_SPECS = Object.freeze([
  Object.freeze({
    caseId: 'assoc-01-split-1-1-1-vs-3',
    setupScenarios: Object.freeze(['share']),
    setupLabel: 'share',
    splitPartitions: Object.freeze([1, 1, 1]),
    splitPlan: '1+1+1',
    monolithicSteps: 3,
    outageReconnectAtStep: null,
    includesOutageTransition: false,
  }),
  Object.freeze({
    caseId: 'assoc-02-split-2-3-vs-5',
    setupScenarios: Object.freeze(['share', 'false-knowledge']),
    setupLabel: 'share+false-knowledge',
    splitPartitions: Object.freeze([2, 3]),
    splitPlan: '2+3',
    monolithicSteps: 5,
    outageReconnectAtStep: null,
    includesOutageTransition: false,
  }),
  Object.freeze({
    caseId: 'assoc-03-split-1-4-5-vs-10',
    setupScenarios: Object.freeze(['share', 'false-knowledge', 'storm']),
    setupLabel: 'share+false-knowledge+storm',
    splitPartitions: Object.freeze([1, 4, 5]),
    splitPlan: '1+4+5',
    monolithicSteps: 10,
    outageReconnectAtStep: null,
    includesOutageTransition: false,
  }),
  Object.freeze({
    caseId: 'assoc-04-split-50-50-vs-100',
    setupScenarios: Object.freeze(['share', 'water', 'conflict']),
    setupLabel: 'share+water+conflict',
    splitPartitions: Object.freeze([50, 50]),
    splitPlan: '50+50',
    monolithicSteps: 100,
    outageReconnectAtStep: null,
    includesOutageTransition: false,
  }),
  Object.freeze({
    caseId: 'assoc-05-blackout-hold-1-2-vs-3',
    setupScenarios: Object.freeze(['blackout', 'share']),
    setupLabel: 'blackout+share',
    splitPartitions: Object.freeze([1, 2]),
    splitPlan: '1+2',
    monolithicSteps: 3,
    outageReconnectAtStep: null,
    includesOutageTransition: true,
  }),
  Object.freeze({
    caseId: 'assoc-06-blackout-reconnect-2-2-vs-4',
    setupScenarios: Object.freeze(['blackout', 'share']),
    setupLabel: 'blackout+share',
    splitPartitions: Object.freeze([1, 1, 1, 1]),
    splitPlan: '1+1|reconnect|1+1',
    monolithicSteps: 4,
    outageReconnectAtStep: 2,
    includesOutageTransition: true,
  }),
]);

const INVALID_STEP_SPECS = Object.freeze([
  Object.freeze({ caseId: 'invalid-01-zero', inputLabel: '0', rawValue: 0 }),
  Object.freeze({ caseId: 'invalid-02-negative-one', inputLabel: '-1', rawValue: -1 }),
  Object.freeze({ caseId: 'invalid-03-over-max-101', inputLabel: '101', rawValue: 101 }),
  Object.freeze({ caseId: 'invalid-04-fractional-1-5', inputLabel: '1.5', rawValue: 1.5 }),
  Object.freeze({ caseId: 'invalid-05-nan', inputLabel: 'NaN', rawValue: Number.NaN }),
]);

// --- W17-01 Exact Key Lists ---
const STEP_OXYGEN_PACKET_KEYS = [
  'advisoryOnly',
  'all12ScenarioTransitionMatrix',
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
  'oxygenScenarioLifecycle',
  'piiFree',
  'provenance',
  'readonlyContract',
  'schemaVersion',
  'seed',
  'simulated',
  'stepAssociativityMatrix',
  'stopRequired',
  'summary',
  'syntheticOnly',
  'targetSystem',
];

const STEP_OXYGEN_PROVENANCE_KEYS = [
  'seed',
  'sourceCommit',
  'sourceContract',
  'sourceDigest',
  'sourceRepo',
];

const STEP_ASSOCIATIVITY_MATRIX_KEYS = [
  'allCasesBitIdentical',
  'allInvalidStepsRejected',
  'caseCount',
  'cases',
  'expectedInvalidStepError',
  'invalidStepCount',
  'invalidStepRejections',
  'matrixDigest',
];

const ASSOCIATIVITY_CASE_KEYS = [
  'canonicalStateDigest',
  'caseId',
  'deliveredCountAfter',
  'finalStep',
  'includesOutageTransition',
  'monolithicSteps',
  'outageReconnectAtStep',
  'proofDigest',
  'publicSummaryDigest',
  'queueLengthAfter',
  'setupLabel',
  'splitPlan',
  'stateBitIdentical',
  'summaryBitIdentical',
];

const INVALID_STEP_ENTRY_KEYS = [
  'caseId',
  'inputLabel',
  'observedError',
  'proofDigest',
  'stateUnchanged',
  'threwExpectedError',
];

const OXYGEN_LIFECYCLE_KEYS = [
  'blockEventKind',
  'habitatNode',
  'initialStockKg',
  'lifecycleDigest',
  'lossAmountKg',
  'postActStockKg',
  'postScenarioStockKg',
  'recommendationAt20Kg',
  'recommendationAt25Kg',
  'requiredRoles',
  'reserveBreached',
  'reserveFloorKg',
  'resourceKind',
  'scenarioName',
  'singleRoleActRefused',
  'stateAt20KgDigest',
  'stateAt25KgDigest',
  'statusAfterAct',
  'statusAfterDualRoleApproval',
  'statusAfterScenario',
  'statusAfterSingleRoleEngineer',
  'statusAfterSingleRoleSafetyOfficer',
  'summaryFlagsOxygenAt20Kg',
  'summaryFlagsOxygenAt25Kg',
  'taskCostKg',
  'taskRisk',
  'thresholdAt20KgActBlocked',
  'thresholdAt20KgAlertKind',
  'thresholdAt20KgReserveBreached',
  'thresholdAt20KgStockKg',
  'unit',
];

const ALL12_MATRIX_KEYS = [
  'all12DistinctDeltaDigests',
  'matrixDigest',
  'scenarioCount',
  'scenarios',
];

const SCENARIO_DELTA_ENTRY_KEYS = [
  'affectedHabitats',
  'alertDelta',
  'deltaDigest',
  'eventDelta',
  'latestEventKind',
  'messageDelta',
  'queueDelta',
  'scenario',
  'sequenceDelta',
  'stepDelta',
  'taskDelta',
];

const STEP_OXYGEN_SUMMARY_KEYS = [
  'all12ScenariosDistinctDeltas',
  'all6AssociativityCasesBitIdentical',
  'all5InvalidStepsRejected',
  'associativityCaseCount',
  'invalidStepCaseCount',
  'oxygenBlockedAt25KgZeroBreach',
  'oxygenRecommendationTransitionsAt20Kg',
  'scenarioCount',
];

// --- W17-02 Exact Key Lists ---
const REPLAY_CHAIN_PACKET_KEYS = [
  'advisoryOnly',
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
  'messageSeenReplayAndRejectionMatrix',
  'modelVersion',
  'nonCommercial',
  'offlineDeterministic',
  'piiFree',
  'prior24ContractChain',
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

const REPLAY_CHAIN_PROVENANCE_KEYS = [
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

const REPLAY_MATRIX_KEYS = [
  'allRejectionsVerified',
  'allShadowingCasesVerified',
  'conflictReviewShadowingCases',
  'matrixDigest',
  'rejectionCaseCount',
  'rejectionCases',
  'shadowingCaseCount',
  'zeroDuplicateSeenEntries',
  'zeroUnintendedMemoryMutations',
];

const REJECTION_CASE_KEYS = [
  'caseId',
  'eventKind',
  'memoryCountDelta',
  'memoryEntryStatus',
  'memoryMutated',
  'messageStatus',
  'postStateDigest',
  'proofDigest',
  'reason',
  'rejectedEntryUnreviewable',
  'seenContainsMsgId',
  'seenCountAfter',
  'seenCountBefore',
  'seenDuplicated',
  'subsequentReplayBlocked',
];

const SHADOWING_CASE_KEYS = [
  'caseId',
  'incomingMemoryStatus',
  'messageStatus',
  'methodMatchesPrior',
  'postStateDigest',
  'priorMemoryStatus',
  'proofDigest',
  'reason',
  'reviewAcceptAllowed',
  'reviewRejectAllowed',
  'seenCountAfter',
];

const PRIOR24_CHAIN_KEYS = [
  'benchmarkPairCount',
  'benchmarkPath',
  'benchmarkRawSha256',
  'bindingDigest',
  'combinedArtifactChainDigest',
  'prior24ChainDigest',
  'prior24TotalBytes',
  'priorContractCount',
  'priorContracts',
];

const PRIOR_CONTRACT_ENTRY_KEYS = ['bytes', 'contractIndex', 'file', 'rawSha256'];

const REPLAY_CHAIN_SUMMARY_KEYS = [
  'all24PriorContractsBound',
  'all5MessageRejectionCasesVerified',
  'all3ShadowingCasesVerified',
  'benchmarkSha256Bound',
  'conflictReviewUnreviewableVerified',
  'mismatchedOriginRecordedInSeen',
  'priorContractCount',
  'rejectionCaseCount',
  'shadowingCaseCount',
  'zeroDuplicateSeenEntries',
];

// ============================================================================
// Shared O(N) Helpers & Control Gates
// ============================================================================

function trimUnderscores(str) {
  let start = 0;
  let end = str.length;
  while (start < end && str.charCodeAt(start) === 95) start += 1;
  while (end > start && str.charCodeAt(end - 1) === 95) end -= 1;
  return start === 0 && end === str.length ? str : str.slice(start, end);
}

/**
 * Strictly O(N) linear option-key normalizer (zero nested quantifiers, NFKD + invisible-mark fold).
 */
export function normalizeWave17OptionKey(key) {
  const str = String(key);
  const folded = RE_NON_ASCII_PRINTABLE.test(str)
    ? str.normalize('NFKD').replace(RE_INVISIBLE_AND_MARKS, '')
    : str;
  const len = folded.length;
  let out = '';
  let prevUnderscore = true;
  for (let i = 0; i < len; i += 1) {
    const code = folded.charCodeAt(i);
    const isUpper = code >= 65 && code <= 90;
    const isLower = code >= 97 && code <= 122;
    const isDigit = code >= 48 && code <= 57;
    if (isUpper || isLower || isDigit) {
      if (i > 0) {
        const prev = folded.charCodeAt(i - 1);
        const prevIsUpper = prev >= 65 && prev <= 90;
        const prevIsLower = prev >= 97 && prev <= 122;
        const prevIsDigit = prev >= 48 && prev <= 57;
        const next = i + 1 < len ? folded.charCodeAt(i + 1) : 0;
        const nextIsLower = next >= 97 && next <= 122;
        if (
          !prevUnderscore &&
          ((isUpper && (prevIsLower || prevIsDigit || (prevIsUpper && nextIsLower))) ||
            (isDigit && prevIsUpper))
        ) {
          out += '_';
        }
      }
      out += isUpper ? String.fromCharCode(code + 32) : folded[i];
      prevUnderscore = false;
    } else if (!prevUnderscore) {
      out += '_';
      prevUnderscore = true;
    }
  }
  return trimUnderscores(out);
}

export function assertWave17ControlGates(options) {
  assertWave8ControlGates(options);
  const opts = options ?? {};
  for (const key of Object.getOwnPropertyNames(opts)) {
    const norm = normalizeWave17OptionKey(key);
    if (hasOwn(WAVE17_EXTRA_ESCALATION_BOUNDS, norm) && opts[key] !== WAVE17_EXTRA_ESCALATION_BOUNDS[norm]) {
      throw Error(`BOUNDARY_ESCALATION_REFUSED: Option '${key}' cannot override Wave 17 safety boundary.`);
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

function parseCommonWave17Options(options) {
  const opts = options ?? {};
  const sourceCommit = hasOwn(opts, 'sourceCommit') ? opts.sourceCommit : WAVE17_DEFAULT_SOURCE_COMMIT;
  if (typeof sourceCommit !== 'string' || !RE_HEX40.test(sourceCommit)) {
    throw Error('INVALID_OPTIONS: sourceCommit must be a 40-character lowercase hex string.');
  }
  const generatedAt = hasOwn(opts, 'generatedAt') ? opts.generatedAt : WAVE17_DEFAULT_GENERATED_AT;
  if (!isValidIsoUtcMs(generatedAt)) {
    throw Error('INVALID_OPTIONS: generatedAt must be a valid ISO-8601 UTC millisecond timestamp.');
  }
  const seed = hasOwn(opts, 'seed') ? opts.seed : WAVE17_DEFAULT_SEED;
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

function getHabitatRecordsFromSummary(summaryDoc) {
  const key = Object.keys(summaryDoc).find(k => k !== 'events' && Array.isArray(summaryDoc[k]));
  if (!key || !Array.isArray(summaryDoc[key])) {
    throw Error('SUMMARY_INVARIANT_FAILED: Habitat array key missing from publicSummary output.');
  }
  return summaryDoc[key];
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

// ============================================================================
// W17-01: Step Associativity, Oxygen Reserve Lifecycle & All-12 Scenario Deltas
// ============================================================================

async function runStepAssociativityMatrix(seed) {
  const cases = [];

  for (const spec of ASSOCIATIVITY_SPECS) {
    const stSplit = createState(seed);
    const stMono = createState(seed);
    for (const sName of spec.setupScenarios) {
      scenario(stSplit, sName);
      scenario(stMono, sName);
    }

    if (spec.outageReconnectAtStep !== null) {
      let elapsed = 0;
      let reconnected = false;
      for (const chunk of spec.splitPartitions) {
        advance(stSplit, chunk);
        elapsed += chunk;
        if (!reconnected && elapsed === spec.outageReconnectAtStep) {
          scenario(stSplit, 'reconnect');
          reconnected = true;
        }
      }
      if (!reconnected) {
        throw Error(`STEP_ASSOCIATIVITY_FAILED: Reconnect boundary never reached for '${spec.caseId}'.`);
      }
      advance(stMono, spec.outageReconnectAtStep);
      scenario(stMono, 'reconnect');
      advance(stMono, spec.monolithicSteps - spec.outageReconnectAtStep);
    } else {
      for (const chunk of spec.splitPartitions) {
        advance(stSplit, chunk);
      }
      advance(stMono, spec.monolithicSteps);
    }

    const splitStateCanon = canonical(stSplit);
    const monoStateCanon = canonical(stMono);
    const stateBitIdentical = splitStateCanon === monoStateCanon;
    if (!stateBitIdentical) {
      throw Error(`STEP_ASSOCIATIVITY_FAILED: Split vs monolithic canonical state diverged for '${spec.caseId}'.`);
    }

    const summaryMeta = {
      simulationId: `${spec.caseId}-seed-${seed}`,
      generatedAt: WAVE17_DEFAULT_GENERATED_AT,
      sourceCommit: WAVE17_DEFAULT_SOURCE_COMMIT,
    };
    const splitSummary = await publicSummary(stSplit, summaryMeta);
    const monoSummary = await publicSummary(stMono, summaryMeta);
    const splitSummaryCanon = canonical(splitSummary);
    const monoSummaryCanon = canonical(monoSummary);
    const summaryBitIdentical =
      splitSummaryCanon === monoSummaryCanon && splitSummary.evidenceDigest === monoSummary.evidenceDigest;
    if (!summaryBitIdentical) {
      throw Error(`STEP_ASSOCIATIVITY_FAILED: Split vs monolithic publicSummary diverged for '${spec.caseId}'.`);
    }

    const totalSteps = spec.splitPartitions.reduce((acc, n) => acc + n, 0);
    if (totalSteps !== spec.monolithicSteps || stSplit.step !== totalSteps || stMono.step !== totalSteps) {
      throw Error(`STEP_ASSOCIATIVITY_FAILED: Step count mismatch for '${spec.caseId}'.`);
    }

    const deliveredCountAfter = stSplit.messages.filter(m => m.status === 'delivered').length;

    cases.push(
      await signWithKey(
        {
          canonicalStateDigest: await sha256Hex(splitStateCanon),
          caseId: spec.caseId,
          deliveredCountAfter,
          finalStep: stSplit.step,
          includesOutageTransition: spec.includesOutageTransition,
          monolithicSteps: spec.monolithicSteps,
          outageReconnectAtStep: spec.outageReconnectAtStep,
          publicSummaryDigest: await sha256Hex(splitSummaryCanon),
          queueLengthAfter: stSplit.queue.length,
          setupLabel: spec.setupLabel,
          splitPlan: spec.splitPlan,
          stateBitIdentical,
          summaryBitIdentical,
        },
        'proofDigest',
      ),
    );
  }

  const invalidStepRejections = [];
  for (const badSpec of INVALID_STEP_SPECS) {
    const st = createState(seed);
    scenario(st, 'share');
    const beforeCanon = canonical(st);
    let observedError = 'NONE';
    let threwExpectedError = false;
    try {
      advance(st, badSpec.rawValue);
    } catch (err) {
      observedError = String(err?.message ?? '');
      threwExpectedError = observedError === 'Invalid step count.';
    }
    const stateUnchanged = canonical(st) === beforeCanon;
    if (!threwExpectedError || !stateUnchanged) {
      throw Error(`INVALID_STEP_REJECTION_FAILED: '${badSpec.caseId}' did not fail closed without state mutation.`);
    }
    invalidStepRejections.push(
      await signWithKey(
        {
          caseId: badSpec.caseId,
          inputLabel: badSpec.inputLabel,
          observedError,
          stateUnchanged,
          threwExpectedError,
        },
        'proofDigest',
      ),
    );
  }

  return signWithKey(
    {
      allCasesBitIdentical: cases.every(c => c.stateBitIdentical === true && c.summaryBitIdentical === true),
      allInvalidStepsRejected: invalidStepRejections.every(
        r => r.threwExpectedError === true && r.stateUnchanged === true,
      ),
      caseCount: cases.length,
      cases,
      expectedInvalidStepError: 'Invalid step count.',
      invalidStepCount: invalidStepRejections.length,
      invalidStepRejections,
    },
    'matrixDigest',
  );
}

async function runOxygenScenarioLifecycle(seed) {
  // Path A: Standard oxygen scenario on fresh HESTIA (80 -> 25 kg)
  const st25 = createState(seed);
  const initialStockKg = st25.nodes.HESTIA.stock.oxygen;
  scenario(st25, 'oxygen');
  const postScenarioStockKg = st25.nodes.HESTIA.stock.oxygen;
  const task25 = st25.nodes.HESTIA.tasks[0];
  if (!task25 || initialStockKg !== 80 || postScenarioStockKg !== 25 || task25.cost?.oxygen !== 10) {
    throw Error('OXYGEN_LIFECYCLE_FAILED: Unexpected initial oxygen scenario state.');
  }
  const statusAfterScenario = task25.status;

  // Verify single-role engineer leaves task pending and act() refuses
  decide(st25, 'HESTIA', task25.id, 'engineer', 'approve');
  const statusAfterSingleRoleEngineer = task25.status;
  let singleRoleActRefused = false;
  try {
    act(st25, 'HESTIA', task25.id);
  } catch (err) {
    singleRoleActRefused = String(err?.message ?? '') === 'Human approval is required.';
  }

  // Verify reverse single-role (safety-officer first) also stays pending
  const stRev = createState(seed);
  scenario(stRev, 'oxygen');
  const taskRev = stRev.nodes.HESTIA.tasks[0];
  decide(stRev, 'HESTIA', taskRev.id, 'safety-officer', 'approve');
  const statusAfterSingleRoleSafetyOfficer = taskRev.status;

  // Dual-role completion -> approved -> act() -> blocked (safety gate blocked, stock remains 25 kg)
  decide(st25, 'HESTIA', task25.id, 'safety-officer', 'approve');
  const statusAfterDualRoleApproval = task25.status;
  act(st25, 'HESTIA', task25.id);
  const statusAfterAct = task25.status;
  const blockEventKind = st25.events[0]?.kind ?? '';
  const postActStockKg = st25.nodes.HESTIA.stock.oxygen;
  const reserveFloorKg = RESERVES.oxygen;
  const reserveBreached = postActStockKg < reserveFloorKg;
  const recommendationAt25Kg = recommend(st25.nodes.HESTIA).action;

  const summary25 = await publicSummary(st25, {
    simulationId: `oxygen-25kg-seed-${seed}`,
    generatedAt: WAVE17_DEFAULT_GENERATED_AT,
    sourceCommit: WAVE17_DEFAULT_SOURCE_COMMIT,
  });
  const hestia25Summary = getHabitatRecordsFromSummary(summary25).find(h => h.name === 'HESTIA');
  const summaryFlagsOxygenAt25Kg = Boolean(hestia25Summary?.atOrBelowReserve?.includes('oxygen'));

  // Path B: Exact 20 kg threshold transition (approved 5 kg spend 80 -> 75 kg, then oxygen loss 55 -> 20 kg)
  const st20 = createState(seed);
  scenario(st20, 'robot');
  const prepTask = st20.nodes.HESTIA.tasks[0];
  prepTask.cost = { oxygen: 5 };
  decide(st20, 'HESTIA', prepTask.id, 'engineer', 'approve');
  act(st20, 'HESTIA', prepTask.id);
  if (prepTask.status !== 'completed' || st20.nodes.HESTIA.stock.oxygen !== 75) {
    throw Error('OXYGEN_LIFECYCLE_FAILED: Preparatory 5 kg oxygen reduction failed.');
  }
  scenario(st20, 'oxygen');
  const thresholdAt20KgStockKg = st20.nodes.HESTIA.stock.oxygen;
  const thresholdAt20KgAlertKind = st20.nodes.HESTIA.alerts[0]?.kind ?? '';
  const recommendationAt20Kg = recommend(st20.nodes.HESTIA).action;

  const summary20 = await publicSummary(st20, {
    simulationId: `oxygen-20kg-seed-${seed}`,
    generatedAt: WAVE17_DEFAULT_GENERATED_AT,
    sourceCommit: WAVE17_DEFAULT_SOURCE_COMMIT,
  });
  const hestia20Summary = getHabitatRecordsFromSummary(summary20).find(h => h.name === 'HESTIA');
  const summaryFlagsOxygenAt20Kg = Boolean(hestia20Summary?.atOrBelowReserve?.includes('oxygen'));

  const task20 = st20.nodes.HESTIA.tasks[0];
  decide(st20, 'HESTIA', task20.id, 'engineer', 'approve');
  decide(st20, 'HESTIA', task20.id, 'safety-officer', 'approve');
  act(st20, 'HESTIA', task20.id);
  const thresholdAt20KgActBlocked =
    task20.status === 'blocked' &&
    st20.nodes.HESTIA.stock.oxygen === 20 &&
    st20.events[0]?.kind === 'safety gate blocked';
  const thresholdAt20KgReserveBreached = st20.nodes.HESTIA.stock.oxygen < reserveFloorKg;

  if (
    statusAfterScenario !== 'pending' ||
    statusAfterSingleRoleEngineer !== 'pending' ||
    statusAfterSingleRoleSafetyOfficer !== 'pending' ||
    !singleRoleActRefused ||
    statusAfterDualRoleApproval !== 'approved' ||
    statusAfterAct !== 'blocked' ||
    blockEventKind !== 'safety gate blocked' ||
    postActStockKg !== 25 ||
    reserveBreached !== false ||
    recommendationAt25Kg !== 'Continue monitoring' ||
    summaryFlagsOxygenAt25Kg !== false ||
    thresholdAt20KgStockKg !== 20 ||
    thresholdAt20KgAlertKind !== 'reserve' ||
    recommendationAt20Kg !== 'Protect reserve' ||
    summaryFlagsOxygenAt20Kg !== true ||
    !thresholdAt20KgActBlocked ||
    thresholdAt20KgReserveBreached !== false
  ) {
    throw Error('OXYGEN_LIFECYCLE_FAILED: One or more oxygen lifecycle invariants failed.');
  }

  return signWithKey(
    {
      blockEventKind,
      habitatNode: 'HESTIA',
      initialStockKg,
      lossAmountKg: initialStockKg - postScenarioStockKg,
      postActStockKg,
      postScenarioStockKg,
      recommendationAt20Kg,
      recommendationAt25Kg,
      requiredRoles: ['engineer', 'safety-officer'],
      reserveBreached,
      reserveFloorKg,
      resourceKind: 'oxygen',
      scenarioName: 'oxygen',
      singleRoleActRefused,
      stateAt20KgDigest: await sha256Hex(canonical(st20)),
      stateAt25KgDigest: await sha256Hex(canonical(st25)),
      statusAfterAct,
      statusAfterDualRoleApproval,
      statusAfterScenario,
      statusAfterSingleRoleEngineer,
      statusAfterSingleRoleSafetyOfficer,
      summaryFlagsOxygenAt20Kg,
      summaryFlagsOxygenAt25Kg,
      taskCostKg: task25.cost.oxygen,
      taskRisk: task25.risk,
      thresholdAt20KgActBlocked,
      thresholdAt20KgAlertKind,
      thresholdAt20KgReserveBreached,
      thresholdAt20KgStockKg,
      unit: RESOURCE_UNITS.oxygen,
    },
    'lifecycleDigest',
  );
}

async function runAll12ScenarioTransitionMatrix(seed) {
  const baseline = createState(seed);
  const scenarios = [];
  const seenDeltaDigests = new Set();

  for (const name of ALL_12_SCENARIOS) {
    const st = createState(seed);
    scenario(st, name);

    const affectedHabitats = [];
    const perHabitatDeltas = {};
    let alertDelta = 0;
    let taskDelta = 0;

    for (const hName of HABITAT_NODE_ORDER) {
      const pre = baseline.nodes[hName];
      const post = st.nodes[hName];
      const stockDiffs = {};
      for (const domain of RESOURCE_DOMAIN_ORDER) {
        const diff = post.stock[domain] - pre.stock[domain];
        if (diff !== 0) stockDiffs[domain] = diff;
      }
      const hAlertDelta = post.alerts.length - pre.alerts.length;
      const hTaskDelta = post.tasks.length - pre.tasks.length;
      const hEvidenceDelta = post.evidence.length - pre.evidence.length;
      const hMemoryDelta = post.memory.length - pre.memory.length;
      const hEventDelta = post.events.length - pre.events.length;
      const hSeenDelta = post.seen.length - pre.seen.length;
      const onlineChanged = post.online !== pre.online;

      alertDelta += hAlertDelta;
      taskDelta += hTaskDelta;

      if (
        Object.keys(stockDiffs).length > 0 ||
        hAlertDelta !== 0 ||
        hTaskDelta !== 0 ||
        hEvidenceDelta !== 0 ||
        hMemoryDelta !== 0 ||
        hEventDelta !== 0 ||
        hSeenDelta !== 0 ||
        onlineChanged
      ) {
        affectedHabitats.push(hName);
      }

      perHabitatDeltas[hName] = {
        alertKinds: post.alerts.map(a => a.kind),
        eventDelta: hEventDelta,
        evidenceDelta: hEvidenceDelta,
        memoryStatuses: post.memory.map(m => m.status),
        onlineAfter: post.online,
        recommendationAfter: recommend(post).action,
        seenDelta: hSeenDelta,
        stockDiffs,
        taskStatuses: post.tasks.map(t => `${t.status}:${t.risk}`),
      };
    }

    affectedHabitats.sort(compareCodeUnits);

    const postSummary = await publicSummary(st, {
      simulationId: `scenario-delta-${name}-seed-${seed}`,
      generatedAt: WAVE17_DEFAULT_GENERATED_AT,
      sourceCommit: WAVE17_DEFAULT_SOURCE_COMMIT,
    });

    const latestEventKind = st.events[0]?.kind ?? 'none';
    const stepDelta = st.step - baseline.step;
    const sequenceDelta = st.sequence - baseline.sequence;
    const eventDelta = st.events.length - baseline.events.length;
    const queueDelta = st.queue.length - baseline.queue.length;
    const messageDelta = st.messages.length - baseline.messages.length;

    const deltaPayload = sortKeysDeep({
      affectedHabitats,
      alertDelta,
      eventDelta,
      latestEventKind,
      messageDelta,
      perHabitatDeltas,
      postSummaryDigest: await sha256Hex(canonical(postSummary)),
      queueDelta,
      scenario: name,
      sequenceDelta,
      stepDelta,
      taskDelta,
    });
    const deltaDigest = await sha256Hex(canonical(deltaPayload));
    seenDeltaDigests.add(deltaDigest);

    scenarios.push(
      sortKeysDeep({
        affectedHabitats: affectedHabitats.join('+'),
        alertDelta,
        deltaDigest,
        eventDelta,
        latestEventKind,
        messageDelta,
        queueDelta,
        scenario: name,
        sequenceDelta,
        stepDelta,
        taskDelta,
      }),
    );
  }

  const all12DistinctDeltaDigests = seenDeltaDigests.size === ALL_12_SCENARIOS.length;
  if (!all12DistinctDeltaDigests) {
    throw Error('SCENARIO_MATRIX_FAILED: Expected 12 distinct per-scenario transition delta digests.');
  }

  return signWithKey(
    {
      all12DistinctDeltaDigests,
      scenarioCount: scenarios.length,
      scenarios,
    },
    'matrixDigest',
  );
}

/**
 * W17-01: Build a deterministic, read-only Step-Splitting Associativity, Oxygen Reserve Lifecycle &
 * All-12 Scenario Transition Delta Matrix contract
 * (`mars.step-associativity-and-oxygen-reserve-matrix-packet.v1`).
 */
export async function buildMarsStepAssociativityAndOxygenReserveMatrixPacket(options = {}) {
  assertWave17ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt, seed } = parseCommonWave17Options(options);
  const { computedSourceDigest } = await computeSeedSourceSummaryAndDigest(seed, opts);

  const stepAssociativityMatrix = await runStepAssociativityMatrix(seed);
  const oxygenScenarioLifecycle = await runOxygenScenarioLifecycle(seed);
  const all12ScenarioTransitionMatrix = await runAll12ScenarioTransitionMatrix(seed);

  const summary = sortKeysDeep({
    all12ScenariosDistinctDeltas:
      all12ScenarioTransitionMatrix.scenarioCount === 12 &&
      all12ScenarioTransitionMatrix.all12DistinctDeltaDigests === true,
    all5InvalidStepsRejected:
      stepAssociativityMatrix.invalidStepCount === 5 &&
      stepAssociativityMatrix.allInvalidStepsRejected === true,
    all6AssociativityCasesBitIdentical:
      stepAssociativityMatrix.caseCount === 6 &&
      stepAssociativityMatrix.allCasesBitIdentical === true,
    associativityCaseCount: stepAssociativityMatrix.caseCount,
    invalidStepCaseCount: stepAssociativityMatrix.invalidStepCount,
    oxygenBlockedAt25KgZeroBreach:
      oxygenScenarioLifecycle.statusAfterAct === 'blocked' &&
      oxygenScenarioLifecycle.postActStockKg === 25 &&
      oxygenScenarioLifecycle.reserveBreached === false,
    oxygenRecommendationTransitionsAt20Kg:
      oxygenScenarioLifecycle.recommendationAt25Kg === 'Continue monitoring' &&
      oxygenScenarioLifecycle.recommendationAt20Kg === 'Protect reserve',
    scenarioCount: all12ScenarioTransitionMatrix.scenarioCount,
  });

  const body = sortKeysDeep({
    advisoryOnly: true,
    all12ScenarioTransitionMatrix,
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
    oxygenScenarioLifecycle,
    piiFree: true,
    provenance: {
      seed,
      sourceCommit,
      sourceContract: 'contract/fixture-seed-7.json',
      sourceDigest: computedSourceDigest,
      sourceRepo: SOURCE_REPO,
    },
    readonlyContract: true,
    schemaVersion: MARS_STEP_ASSOCIATIVITY_OXYGEN_SCHEMA,
    seed,
    simulated: true,
    stepAssociativityMatrix,
    stopRequired: true,
    summary,
    syntheticOnly: true,
    targetSystem: 'meku-mars-step-associativity-oxygen-reserve-matrix',
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Step associativity & oxygen reserve packet exceeds 16 KiB cap.');
  }
  return packet;
}

export async function verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(packet, options = {}) {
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

  if (packet.schemaVersion !== MARS_STEP_ASSOCIATIVITY_OXYGEN_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, STEP_OXYGEN_PACKET_KEYS)) {
    return { ok: false, reason: 'STEP_OXYGEN_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-step-associativity-oxygen-reserve-matrix' ||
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
    !keysEqual(prov, STEP_OXYGEN_PROVENANCE_KEYS) ||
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

  // 1. Validate stepAssociativityMatrix
  const assoc = packet.stepAssociativityMatrix;
  if (
    !keysEqual(assoc, STEP_ASSOCIATIVITY_MATRIX_KEYS) ||
    assoc.allCasesBitIdentical !== true ||
    assoc.allInvalidStepsRejected !== true ||
    assoc.expectedInvalidStepError !== 'Invalid step count.' ||
    assoc.caseCount !== ASSOCIATIVITY_SPECS.length ||
    assoc.invalidStepCount !== INVALID_STEP_SPECS.length ||
    !Array.isArray(assoc.cases) ||
    assoc.cases.length !== ASSOCIATIVITY_SPECS.length ||
    !Array.isArray(assoc.invalidStepRejections) ||
    assoc.invalidStepRejections.length !== INVALID_STEP_SPECS.length
  ) {
    return { ok: false, reason: 'STEP_ASSOCIATIVITY_VIOLATION' };
  }
  for (let i = 0; i < ASSOCIATIVITY_SPECS.length; i += 1) {
    const c = assoc.cases[i];
    const spec = ASSOCIATIVITY_SPECS[i];
    if (
      !keysEqual(c, ASSOCIATIVITY_CASE_KEYS) ||
      c.caseId !== spec.caseId ||
      c.setupLabel !== spec.setupLabel ||
      c.splitPlan !== spec.splitPlan ||
      c.monolithicSteps !== spec.monolithicSteps ||
      c.outageReconnectAtStep !== spec.outageReconnectAtStep ||
      c.includesOutageTransition !== spec.includesOutageTransition ||
      c.finalStep !== spec.monolithicSteps ||
      c.stateBitIdentical !== true ||
      c.summaryBitIdentical !== true ||
      !nonNegSafeInt(c.queueLengthAfter) ||
      !nonNegSafeInt(c.deliveredCountAfter) ||
      typeof c.canonicalStateDigest !== 'string' ||
      !RE_HEX64.test(c.canonicalStateDigest) ||
      typeof c.publicSummaryDigest !== 'string' ||
      !RE_HEX64.test(c.publicSummaryDigest)
    ) {
      return { ok: false, reason: 'STEP_ASSOCIATIVITY_VIOLATION' };
    }
    if (typeof c.proofDigest !== 'string' || !RE_HEX64.test(c.proofDigest)) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    const { proofDigest, ...cPre } = c;
    if (proofDigest !== (await sha256Hex(canonical(cPre)))) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
  }
  for (let i = 0; i < INVALID_STEP_SPECS.length; i += 1) {
    const r = assoc.invalidStepRejections[i];
    const spec = INVALID_STEP_SPECS[i];
    if (
      !keysEqual(r, INVALID_STEP_ENTRY_KEYS) ||
      r.caseId !== spec.caseId ||
      r.inputLabel !== spec.inputLabel ||
      r.observedError !== 'Invalid step count.' ||
      r.threwExpectedError !== true ||
      r.stateUnchanged !== true
    ) {
      return { ok: false, reason: 'INVALID_STEP_VIOLATION' };
    }
    if (typeof r.proofDigest !== 'string' || !RE_HEX64.test(r.proofDigest)) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    const { proofDigest, ...rPre } = r;
    if (proofDigest !== (await sha256Hex(canonical(rPre)))) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
  }
  if (typeof assoc.matrixDigest !== 'string' || !RE_HEX64.test(assoc.matrixDigest)) {
    return { ok: false, reason: 'MATRIX_DIGEST_MISMATCH' };
  }
  {
    const { matrixDigest, ...assocPre } = assoc;
    if (matrixDigest !== (await sha256Hex(canonical(assocPre)))) {
      return { ok: false, reason: 'MATRIX_DIGEST_MISMATCH' };
    }
  }

  // 2. Validate oxygenScenarioLifecycle
  const oxy = packet.oxygenScenarioLifecycle;
  if (
    !keysEqual(oxy, OXYGEN_LIFECYCLE_KEYS) ||
    oxy.habitatNode !== 'HESTIA' ||
    oxy.scenarioName !== 'oxygen' ||
    oxy.resourceKind !== 'oxygen' ||
    oxy.unit !== 'kg' ||
    oxy.initialStockKg !== 80 ||
    oxy.lossAmountKg !== 55 ||
    oxy.postScenarioStockKg !== 25 ||
    oxy.reserveFloorKg !== 20 ||
    oxy.taskCostKg !== 10 ||
    oxy.taskRisk !== 'high' ||
    !arraysEqualExact(oxy.requiredRoles, ['engineer', 'safety-officer']) ||
    oxy.statusAfterScenario !== 'pending' ||
    oxy.statusAfterSingleRoleEngineer !== 'pending' ||
    oxy.statusAfterSingleRoleSafetyOfficer !== 'pending' ||
    oxy.singleRoleActRefused !== true ||
    oxy.statusAfterDualRoleApproval !== 'approved' ||
    oxy.statusAfterAct !== 'blocked' ||
    oxy.blockEventKind !== 'safety gate blocked' ||
    oxy.postActStockKg !== 25 ||
    oxy.reserveBreached !== false ||
    oxy.recommendationAt25Kg !== 'Continue monitoring' ||
    oxy.summaryFlagsOxygenAt25Kg !== false ||
    oxy.thresholdAt20KgStockKg !== 20 ||
    oxy.thresholdAt20KgAlertKind !== 'reserve' ||
    oxy.recommendationAt20Kg !== 'Protect reserve' ||
    oxy.summaryFlagsOxygenAt20Kg !== true ||
    oxy.thresholdAt20KgActBlocked !== true ||
    oxy.thresholdAt20KgReserveBreached !== false ||
    typeof oxy.stateAt25KgDigest !== 'string' ||
    !RE_HEX64.test(oxy.stateAt25KgDigest) ||
    typeof oxy.stateAt20KgDigest !== 'string' ||
    !RE_HEX64.test(oxy.stateAt20KgDigest)
  ) {
    return { ok: false, reason: 'OXYGEN_LIFECYCLE_VIOLATION' };
  }
  if (typeof oxy.lifecycleDigest !== 'string' || !RE_HEX64.test(oxy.lifecycleDigest)) {
    return { ok: false, reason: 'LIFECYCLE_DIGEST_MISMATCH' };
  }
  {
    const { lifecycleDigest, ...oxyPre } = oxy;
    if (lifecycleDigest !== (await sha256Hex(canonical(oxyPre)))) {
      return { ok: false, reason: 'LIFECYCLE_DIGEST_MISMATCH' };
    }
  }

  // 3. Validate all12ScenarioTransitionMatrix
  const mat12 = packet.all12ScenarioTransitionMatrix;
  if (
    !keysEqual(mat12, ALL12_MATRIX_KEYS) ||
    mat12.scenarioCount !== ALL_12_SCENARIOS.length ||
    mat12.all12DistinctDeltaDigests !== true ||
    !Array.isArray(mat12.scenarios) ||
    mat12.scenarios.length !== ALL_12_SCENARIOS.length
  ) {
    return { ok: false, reason: 'SCENARIO_MATRIX_VIOLATION' };
  }
  const seenDeltaDigests = new Set();
  for (let i = 0; i < ALL_12_SCENARIOS.length; i += 1) {
    const s = mat12.scenarios[i];
    const habitats = typeof s?.affectedHabitats === 'string' && s.affectedHabitats.length > 0
      ? s.affectedHabitats.split('+')
      : [];
    if (
      !keysEqual(s, SCENARIO_DELTA_ENTRY_KEYS) ||
      s.scenario !== ALL_12_SCENARIOS[i] ||
      habitats.length < 1 ||
      habitats.length > HABITAT_NODE_ORDER.length ||
      habitats.some(h => !HABITAT_NODE_ORDER.includes(h)) ||
      !arraysEqualExact(habitats, [...new Set(habitats)].sort(compareCodeUnits)) ||
      !nonNegSafeInt(s.stepDelta) ||
      !nonNegSafeInt(s.sequenceDelta) ||
      !nonNegSafeInt(s.eventDelta) ||
      !nonNegSafeInt(s.alertDelta) ||
      !nonNegSafeInt(s.taskDelta) ||
      !nonNegSafeInt(s.queueDelta) ||
      !nonNegSafeInt(s.messageDelta) ||
      typeof s.latestEventKind !== 'string' ||
      s.latestEventKind.length === 0 ||
      typeof s.deltaDigest !== 'string' ||
      !RE_HEX64.test(s.deltaDigest)
    ) {
      return { ok: false, reason: 'SCENARIO_MATRIX_VIOLATION' };
    }
    if (seenDeltaDigests.has(s.deltaDigest)) {
      return { ok: false, reason: 'SCENARIO_MATRIX_VIOLATION' };
    }
    seenDeltaDigests.add(s.deltaDigest);
  }
  if (typeof mat12.matrixDigest !== 'string' || !RE_HEX64.test(mat12.matrixDigest)) {
    return { ok: false, reason: 'MATRIX_DIGEST_MISMATCH' };
  }
  {
    const { matrixDigest, ...matPre } = mat12;
    if (matrixDigest !== (await sha256Hex(canonical(matPre)))) {
      return { ok: false, reason: 'MATRIX_DIGEST_MISMATCH' };
    }
  }

  // 4. Validate summary
  const sum = packet.summary;
  if (
    !keysEqual(sum, STEP_OXYGEN_SUMMARY_KEYS) ||
    sum.all12ScenariosDistinctDeltas !== true ||
    sum.all5InvalidStepsRejected !== true ||
    sum.all6AssociativityCasesBitIdentical !== true ||
    sum.associativityCaseCount !== 6 ||
    sum.invalidStepCaseCount !== 5 ||
    sum.oxygenBlockedAt25KgZeroBreach !== true ||
    sum.oxygenRecommendationTransitionsAt20Kg !== true ||
    sum.scenarioCount !== 12
  ) {
    return { ok: false, reason: 'SUMMARY_INCONSISTENT' };
  }

  // 5. Verify top-level contractDigest
  if (typeof packet.contractDigest !== 'string' || !RE_HEX64.test(packet.contractDigest)) {
    return { ok: false, reason: 'DIGEST_FORMAT' };
  }
  const { contractDigest, ...body } = packet;
  if (contractDigest !== (await sha256Hex(canonical(body)))) {
    return { ok: false, reason: 'DIGEST_MISMATCH' };
  }

  // 6. Live engine replay anti-tamper checks (catches forged re-signed matrices)
  const { computedSourceDigest } = await computeSeedSourceSummaryAndDigest(packet.seed, {});
  if (prov.sourceDigest !== computedSourceDigest) {
    return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
  }
  const liveAssoc = await runStepAssociativityMatrix(packet.seed);
  if (canonical(packet.stepAssociativityMatrix) !== canonical(liveAssoc)) {
    return { ok: false, reason: 'LIVE_ASSOCIATIVITY_REPLAY_MISMATCH' };
  }
  const liveOxygen = await runOxygenScenarioLifecycle(packet.seed);
  if (canonical(packet.oxygenScenarioLifecycle) !== canonical(liveOxygen)) {
    return { ok: false, reason: 'LIVE_OXYGEN_REPLAY_MISMATCH' };
  }
  const liveAll12 = await runAll12ScenarioTransitionMatrix(packet.seed);
  if (canonical(packet.all12ScenarioTransitionMatrix) !== canonical(liveAll12)) {
    return { ok: false, reason: 'LIVE_SCENARIO_MATRIX_REPLAY_MISMATCH' };
  }

  return { ok: true, schemaVersion: packet.schemaVersion };
}

// ============================================================================
// W17-02: Message seen[] Replay-Set, Rejection Matrix & Prior-24 Chain Audit
// ============================================================================

let cachedNodePrior24ContractsPromise = null;
async function loadNodePrior24ContractsIfAvailable() {
  if (typeof process === 'undefined' || !process.versions?.node) return null;
  if (!cachedNodePrior24ContractsPromise) {
    cachedNodePrior24ContractsPromise = (async () => {
      try {
        const fsMod = await import('node:fs');
        const entries = [];
        for (const pin of PRIOR_24_CONTRACTS) {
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
  return cachedNodePrior24ContractsPromise;
}

function checkReviewThrows(state, habitat, packageId, decision) {
  try {
    review(state, habitat, packageId, decision);
    return false;
  } catch (err) {
    return String(err?.message ?? '') === 'Package is not open for review.';
  }
}

function verifyReplayBlockedBySeen(state, msgId, payloadTemplate) {
  const seenBefore = state.nodes.ARES.seen.length;
  const memBeforeCanon = canonical(state.nodes.ARES.memory);
  const replayMsg = {
    id: msgId,
    from: 'HESTIA',
    to: 'ARES',
    kind: 'knowledge',
    payload: JSON.parse(JSON.stringify(payloadTemplate)),
    created: state.step,
    due: state.step + 1,
    status: 'queued',
    senderLabel: 'browser simulation only',
    reason: null,
  };
  state.queue.push(replayMsg);
  state.messages.unshift(replayMsg);
  advance(state, 1);
  return (
    replayMsg.status === 'rejected' &&
    replayMsg.reason === 'Duplicate/replayed message ID' &&
    state.nodes.ARES.seen.length === seenBefore &&
    canonical(state.nodes.ARES.memory) === memBeforeCanon
  );
}

async function runMessageSeenReplayAndRejectionMatrix(seed) {
  const rejectionCases = [];

  // 1. Duplicate msgId rejected without mutating memory or duplicating seen
  {
    const st = createState(seed);
    scenario(st, 'share');
    advance(st, 3);
    const originalMsg = st.messages[0];
    const seenBefore = st.nodes.ARES.seen.length;
    const memBefore = st.nodes.ARES.memory.length;
    const memCanonBefore = canonical(st.nodes.ARES.memory);

    scenario(st, 'duplicate');
    const replayedMsg = st.messages[0];
    const seenAfter = st.nodes.ARES.seen.length;
    const seenUnique = new Set(st.nodes.ARES.seen).size === seenAfter;
    const memoryMutated = canonical(st.nodes.ARES.memory) !== memCanonBefore;
    const eventKind = st.events[0]?.kind ?? '';

    const postStateDigest = await sha256Hex(canonical(st));
    const subsequentReplayBlocked = verifyReplayBlockedBySeen(st, originalMsg.id, originalMsg.payload);
    if (
      replayedMsg.status !== 'rejected' ||
      replayedMsg.reason !== 'Duplicate/replayed message ID' ||
      seenBefore !== 1 ||
      seenAfter !== 1 ||
      !seenUnique ||
      memoryMutated ||
      !subsequentReplayBlocked
    ) {
      throw Error('REPLAY_MATRIX_FAILED: Duplicate msgId replay guard invariant failed.');
    }

    rejectionCases.push(
      await signWithKey(
        {
          caseId: 'rej-01-duplicate-msg-id',
          eventKind,
          memoryCountDelta: st.nodes.ARES.memory.length - memBefore,
          memoryEntryStatus: 'none',
          memoryMutated,
          messageStatus: replayedMsg.status,
          postStateDigest,
          reason: replayedMsg.reason,
          rejectedEntryUnreviewable: false,
          seenContainsMsgId: st.nodes.ARES.seen.includes(originalMsg.id),
          seenCountAfter: seenAfter,
          seenCountBefore: seenBefore,
          seenDuplicated: !seenUnique,
          subsequentReplayBlocked,
        },
        'proofDigest',
      ),
    );
  }

  // 2. Mismatched from !== payload.origin rejected while STILL recording msgId in seen
  {
    const st = createState(seed);
    scenario(st, 'share');
    const msg = st.queue[0];
    const seenBefore = st.nodes.ARES.seen.length;
    const memBefore = st.nodes.ARES.memory.length;
    const memCanonBefore = canonical(st.nodes.ARES.memory);
    msg.payload.origin = 'PROMETHEUS'; // mismatched vs msg.from === 'HESTIA'
    advance(st, 3);

    const seenAfter = st.nodes.ARES.seen.length;
    const seenContainsMsgId = st.nodes.ARES.seen.includes(msg.id);
    const seenUnique = new Set(st.nodes.ARES.seen).size === seenAfter;
    const memoryMutated = canonical(st.nodes.ARES.memory) !== memCanonBefore;
    const eventKind = st.events[0]?.kind ?? '';

    const postStateDigest = await sha256Hex(canonical(st));
    const correctedPayload = { ...msg.payload, origin: 'HESTIA' };
    const subsequentReplayBlocked = verifyReplayBlockedBySeen(st, msg.id, correctedPayload);
    if (
      msg.status !== 'rejected' ||
      msg.reason !== 'Unknown or mismatched sender label' ||
      seenBefore !== 0 ||
      seenAfter !== 1 ||
      !seenContainsMsgId ||
      !seenUnique ||
      memoryMutated ||
      !subsequentReplayBlocked
    ) {
      throw Error('REPLAY_MATRIX_FAILED: Mismatched sender origin guard invariant failed.');
    }

    rejectionCases.push(
      await signWithKey(
        {
          caseId: 'rej-02-mismatched-sender-origin',
          eventKind,
          memoryCountDelta: st.nodes.ARES.memory.length - memBefore,
          memoryEntryStatus: 'none',
          memoryMutated,
          messageStatus: msg.status,
          postStateDigest,
          reason: msg.reason,
          rejectedEntryUnreviewable: false,
          seenContainsMsgId,
          seenCountAfter: seenAfter,
          seenCountBefore: seenBefore,
          seenDuplicated: !seenUnique,
          subsequentReplayBlocked,
        },
        'proofDigest',
      ),
    );
  }

  // 3. Incompatible compatibility -> status: 'rejected' in memory, recorded in seen, unreviewable
  {
    const st = createState(seed);
    scenario(st, 'share');
    const msg = st.queue[0];
    const seenBefore = st.nodes.ARES.seen.length;
    const memBefore = st.nodes.ARES.memory.length;
    msg.payload.compatibility = 'genesis-browser-v999';
    advance(st, 3);

    const seenAfter = st.nodes.ARES.seen.length;
    const seenContainsMsgId = st.nodes.ARES.seen.includes(msg.id);
    const seenUnique = new Set(st.nodes.ARES.seen).size === seenAfter;
    const memEntry = st.nodes.ARES.memory[0];
    const eventKind = st.events[0]?.kind ?? '';
    const postStateDigest = await sha256Hex(canonical(st));
    const rejectedEntryUnreviewable =
      Boolean(memEntry) &&
      checkReviewThrows(st, 'ARES', memEntry.id, 'accept') &&
      checkReviewThrows(st, 'ARES', memEntry.id, 'reject');
    const subsequentReplayBlocked = verifyReplayBlockedBySeen(st, msg.id, {
      ...msg.payload,
      compatibility: 'genesis-browser-v1',
    });

    if (
      msg.status !== 'rejected' ||
      msg.reason !== 'Knowledge unverified, unrelated or incompatible' ||
      memEntry?.status !== 'rejected' ||
      !seenContainsMsgId ||
      !seenUnique ||
      !rejectedEntryUnreviewable ||
      !subsequentReplayBlocked
    ) {
      throw Error('REPLAY_MATRIX_FAILED: Incompatible compatibility rejection invariant failed.');
    }

    rejectionCases.push(
      await signWithKey(
        {
          caseId: 'rej-03-incompatible-compatibility',
          eventKind,
          memoryCountDelta: st.nodes.ARES.memory.length - memBefore,
          memoryEntryStatus: memEntry.status,
          memoryMutated: true,
          messageStatus: msg.status,
          postStateDigest,
          reason: msg.reason,
          rejectedEntryUnreviewable,
          seenContainsMsgId,
          seenCountAfter: seenAfter,
          seenCountBefore: seenBefore,
          seenDuplicated: !seenUnique,
          subsequentReplayBlocked,
        },
        'proofDigest',
      ),
    );
  }

  // 4. Unverified verification ('prediction only' via false-knowledge) -> status: 'rejected'
  {
    const st = createState(seed);
    scenario(st, 'false-knowledge');
    const msg = st.queue[0];
    const seenBefore = st.nodes.ARES.seen.length;
    const memBefore = st.nodes.ARES.memory.length;
    advance(st, 2);

    const seenAfter = st.nodes.ARES.seen.length;
    const seenContainsMsgId = st.nodes.ARES.seen.includes(msg.id);
    const seenUnique = new Set(st.nodes.ARES.seen).size === seenAfter;
    const memEntry = st.nodes.ARES.memory[0];
    const eventKind = st.events[0]?.kind ?? '';
    const postStateDigest = await sha256Hex(canonical(st));
    const rejectedEntryUnreviewable =
      Boolean(memEntry) &&
      checkReviewThrows(st, 'ARES', memEntry.id, 'accept') &&
      checkReviewThrows(st, 'ARES', memEntry.id, 'reject');
    const subsequentReplayBlocked = verifyReplayBlockedBySeen(st, msg.id, {
      ...msg.payload,
      verification: 'verified simulated outcome',
    });

    if (
      msg.status !== 'rejected' ||
      msg.reason !== 'Knowledge unverified, unrelated or incompatible' ||
      memEntry?.status !== 'rejected' ||
      !seenContainsMsgId ||
      !seenUnique ||
      !rejectedEntryUnreviewable ||
      !subsequentReplayBlocked
    ) {
      throw Error('REPLAY_MATRIX_FAILED: Unverified prediction rejection invariant failed.');
    }

    rejectionCases.push(
      await signWithKey(
        {
          caseId: 'rej-04-unverified-prediction',
          eventKind,
          memoryCountDelta: st.nodes.ARES.memory.length - memBefore,
          memoryEntryStatus: memEntry.status,
          memoryMutated: true,
          messageStatus: msg.status,
          postStateDigest,
          reason: msg.reason,
          rejectedEntryUnreviewable,
          seenContainsMsgId,
          seenCountAfter: seenAfter,
          seenCountBefore: seenBefore,
          seenDuplicated: !seenUnique,
          subsequentReplayBlocked,
        },
        'proofDigest',
      ),
    );
  }

  // 5. Off-topic topic -> status: 'rejected'
  {
    const st = createState(seed);
    scenario(st, 'share');
    const msg = st.queue[0];
    const seenBefore = st.nodes.ARES.seen.length;
    const memBefore = st.nodes.ARES.memory.length;
    msg.payload.topic = 'solar-array-routing';
    advance(st, 3);

    const seenAfter = st.nodes.ARES.seen.length;
    const seenContainsMsgId = st.nodes.ARES.seen.includes(msg.id);
    const seenUnique = new Set(st.nodes.ARES.seen).size === seenAfter;
    const memEntry = st.nodes.ARES.memory[0];
    const eventKind = st.events[0]?.kind ?? '';
    const postStateDigest = await sha256Hex(canonical(st));
    const rejectedEntryUnreviewable =
      Boolean(memEntry) &&
      checkReviewThrows(st, 'ARES', memEntry.id, 'accept') &&
      checkReviewThrows(st, 'ARES', memEntry.id, 'reject');
    const subsequentReplayBlocked = verifyReplayBlockedBySeen(st, msg.id, {
      ...msg.payload,
      topic: 'filter-repair',
    });

    if (
      msg.status !== 'rejected' ||
      msg.reason !== 'Knowledge unverified, unrelated or incompatible' ||
      memEntry?.status !== 'rejected' ||
      !seenContainsMsgId ||
      !seenUnique ||
      !rejectedEntryUnreviewable ||
      !subsequentReplayBlocked
    ) {
      throw Error('REPLAY_MATRIX_FAILED: Off-topic knowledge rejection invariant failed.');
    }

    rejectionCases.push(
      await signWithKey(
        {
          caseId: 'rej-05-off-topic-knowledge',
          eventKind,
          memoryCountDelta: st.nodes.ARES.memory.length - memBefore,
          memoryEntryStatus: memEntry.status,
          memoryMutated: true,
          messageStatus: msg.status,
          postStateDigest,
          reason: msg.reason,
          rejectedEntryUnreviewable,
          seenContainsMsgId,
          seenCountAfter: seenAfter,
          seenCountBefore: seenBefore,
          seenDuplicated: !seenUnique,
          subsequentReplayBlocked,
        },
        'proofDigest',
      ),
    );
  }

  // --- Conflict-Review Shadowing Matrix (3 cases isolating every predicate clause) ---
  const conflictReviewShadowingCases = [];

  // Shadow 1: prior.status === 'accepted' && prior.method !== pkg.method -> 'conflict-review' (non-reviewable)
  {
    const st = createState(seed);
    scenario(st, 'share');
    advance(st, 3);
    const firstPkg = st.nodes.ARES.memory[0];
    review(st, 'ARES', firstPkg.id, 'accept');

    scenario(st, 'share');
    const secondMsg = st.queue[0];
    secondMsg.payload.method = 'Replace filter cartridge immediately';
    advance(st, 3);

    const postStateDigest = await sha256Hex(canonical(st));
    const incoming = st.nodes.ARES.memory[0];
    const reviewAcceptAllowed = !checkReviewThrows(st, 'ARES', incoming.id, 'accept');
    const reviewRejectAllowed = !checkReviewThrows(st, 'ARES', incoming.id, 'reject');
    if (
      secondMsg.status !== 'delivered' ||
      incoming.status !== 'conflict-review' ||
      incoming.reason !== 'Conflicts with accepted local method; human review required' ||
      reviewAcceptAllowed !== false ||
      reviewRejectAllowed !== false ||
      st.nodes.ARES.seen.length !== 2
    ) {
      throw Error('SHADOWING_MATRIX_FAILED: Accepted differing-method conflict-review invariant failed.');
    }

    conflictReviewShadowingCases.push(
      await signWithKey(
        {
          caseId: 'shadow-01-accepted-diff-method-conflict-review',
          incomingMemoryStatus: incoming.status,
          messageStatus: secondMsg.status,
          methodMatchesPrior: false,
          postStateDigest,
          priorMemoryStatus: 'accepted',
          reason: incoming.reason,
          reviewAcceptAllowed,
          reviewRejectAllowed,
          seenCountAfter: st.nodes.ARES.seen.length,
        },
        'proofDigest',
      ),
    );
  }

  // Shadow 2: prior.status === 'accepted' && prior.method === pkg.method -> 'quarantined' (reviewable)
  {
    const stAcc = createState(seed);
    scenario(stAcc, 'share');
    advance(stAcc, 3);
    review(stAcc, 'ARES', stAcc.nodes.ARES.memory[0].id, 'accept');
    scenario(stAcc, 'share');
    const secondMsg = stAcc.queue[0];
    advance(stAcc, 3);

    const postStateDigest = await sha256Hex(canonical(stAcc));
    const incoming = stAcc.nodes.ARES.memory[0];
    const snapshot = JSON.parse(JSON.stringify(stAcc));
    review(stAcc, 'ARES', incoming.id, 'accept');
    const reviewAcceptAllowed = stAcc.nodes.ARES.memory[0].status === 'accepted';
    review(snapshot, 'ARES', snapshot.nodes.ARES.memory[0].id, 'reject');
    const reviewRejectAllowed = snapshot.nodes.ARES.memory[0].status === 'rejected';

    if (
      secondMsg.status !== 'delivered' ||
      incoming.status !== 'accepted' ||
      snapshot.nodes.ARES.memory[0].status !== 'rejected' ||
      !reviewAcceptAllowed ||
      !reviewRejectAllowed ||
      stAcc.nodes.ARES.seen.length !== 2
    ) {
      throw Error('SHADOWING_MATRIX_FAILED: Accepted matching-method quarantine invariant failed.');
    }

    // Re-read pre-review status/reason from fresh identical trace
    const stCheck = createState(seed);
    scenario(stCheck, 'share');
    advance(stCheck, 3);
    review(stCheck, 'ARES', stCheck.nodes.ARES.memory[0].id, 'accept');
    scenario(stCheck, 'share');
    advance(stCheck, 3);
    const preReviewIncoming = stCheck.nodes.ARES.memory[0];
    if (
      preReviewIncoming.status !== 'quarantined' ||
      preReviewIncoming.reason !== 'Human verification review required'
    ) {
      throw Error('SHADOWING_MATRIX_FAILED: Accepted matching-method pre-review status failed.');
    }

    conflictReviewShadowingCases.push(
      await signWithKey(
        {
          caseId: 'shadow-02-accepted-same-method-quarantined',
          incomingMemoryStatus: preReviewIncoming.status,
          messageStatus: secondMsg.status,
          methodMatchesPrior: true,
          postStateDigest,
          priorMemoryStatus: 'accepted',
          reason: preReviewIncoming.reason,
          reviewAcceptAllowed,
          reviewRejectAllowed,
          seenCountAfter: stCheck.nodes.ARES.seen.length,
        },
        'proofDigest',
      ),
    );
  }

  // Shadow 3: prior.status === 'quarantined' (NOT accepted) && prior.method !== pkg.method -> 'quarantined'
  {
    const st = createState(seed);
    scenario(st, 'share');
    advance(st, 3);
    // Keep prior in 'quarantined' (do NOT accept)
    scenario(st, 'share');
    const secondMsg = st.queue[0];
    secondMsg.payload.method = 'Replace filter cartridge immediately';
    advance(st, 3);

    const postStateDigest = await sha256Hex(canonical(st));
    const preReviewIncoming = st.nodes.ARES.memory[0];
    const incomingStatus = preReviewIncoming.status;
    const incomingReason = preReviewIncoming.reason;
    const stClone = JSON.parse(JSON.stringify(st));
    review(st, 'ARES', preReviewIncoming.id, 'accept');
    const reviewAcceptAllowed = st.nodes.ARES.memory[0].status === 'accepted';
    review(stClone, 'ARES', stClone.nodes.ARES.memory[0].id, 'reject');
    const reviewRejectAllowed = stClone.nodes.ARES.memory[0].status === 'rejected';

    if (
      secondMsg.status !== 'delivered' ||
      incomingStatus !== 'quarantined' ||
      incomingReason !== 'Human verification review required' ||
      !reviewAcceptAllowed ||
      !reviewRejectAllowed ||
      st.nodes.ARES.seen.length !== 2
    ) {
      throw Error('SHADOWING_MATRIX_FAILED: Quarantined differing-method non-shadowing invariant failed.');
    }

    conflictReviewShadowingCases.push(
      await signWithKey(
        {
          caseId: 'shadow-03-quarantined-diff-method-stays-quarantined',
          incomingMemoryStatus: incomingStatus,
          messageStatus: secondMsg.status,
          methodMatchesPrior: false,
          postStateDigest,
          priorMemoryStatus: 'quarantined',
          reason: incomingReason,
          reviewAcceptAllowed,
          reviewRejectAllowed,
          seenCountAfter: st.nodes.ARES.seen.length,
        },
        'proofDigest',
      ),
    );
  }

  return signWithKey(
    {
      allRejectionsVerified: rejectionCases.every(
        c =>
          c.messageStatus === 'rejected' &&
          c.seenContainsMsgId === true &&
          c.seenDuplicated === false &&
          c.subsequentReplayBlocked === true,
      ),
      allShadowingCasesVerified: conflictReviewShadowingCases.every(c => c.messageStatus === 'delivered'),
      conflictReviewShadowingCases,
      rejectionCaseCount: rejectionCases.length,
      rejectionCases,
      shadowingCaseCount: conflictReviewShadowingCases.length,
      zeroDuplicateSeenEntries: rejectionCases.every(c => c.seenDuplicated === false),
      zeroUnintendedMemoryMutations:
        rejectionCases[0].memoryMutated === false && rejectionCases[1].memoryMutated === false,
    },
    'matrixDigest',
  );
}

function validateAndNormalizePrior24Contracts(rawEntries) {
  const sourceEntries = rawEntries ?? PRIOR_24_CONTRACTS;
  if (!Array.isArray(sourceEntries) || sourceEntries.length !== PRIOR_24_CONTRACTS.length) {
    throw Error('PRIOR_CONTRACT_BINDING_MISMATCH: Expected exactly 24 prior static contracts.');
  }
  const normalized = [];
  for (let i = 0; i < PRIOR_24_CONTRACTS.length; i += 1) {
    const entry = sourceEntries[i];
    const pin = PRIOR_24_CONTRACTS[i];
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

async function buildPrior24ContractChain(priorContractsInput, benchmarkRawSha256, benchmarkPairCount) {
  if (benchmarkRawSha256 !== EXPECTED_BENCHMARK_SHA256) {
    throw Error('SOURCE_DIGEST_MISMATCH: python-benchmark.json SHA-256 diverged from pinned digest.');
  }
  const priorContracts = validateAndNormalizePrior24Contracts(priorContractsInput);
  const prior24TotalBytes = priorContracts.reduce((acc, row) => acc + row.bytes, 0);
  const prior24ChainDigest = await sha256Hex(canonical(priorContracts));
  const combinedArtifactChainDigest = await sha256Hex(
    canonical({
      benchmarkPairCount,
      benchmarkRawSha256,
      prior24ChainDigest,
      priorContractCount: priorContracts.length,
    }),
  );

  return signWithKey(
    {
      benchmarkPairCount,
      benchmarkPath: 'data/python-benchmark.json',
      benchmarkRawSha256,
      combinedArtifactChainDigest,
      prior24ChainDigest,
      prior24TotalBytes,
      priorContractCount: priorContracts.length,
      priorContracts,
    },
    'bindingDigest',
  );
}

/**
 * W17-02: Build a deterministic, read-only Inter-Habitat Message seen[] Replay-Set,
 * Rejection & Shadowing Matrix + Immutable Prior-24 Contract Chain Audit contract
 * (`mars.message-seen-replay-and-prior24-chain-audit-packet.v1`).
 */
export async function buildMarsMessageSeenReplayAndPrior24ChainAuditPacket(benchmarkInput, options = {}) {
  assertWave17ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt, seed } = parseCommonWave17Options(options);
  const { parsed: parsedBench, normalizedRaw, hasExplicitBenchSha } = parseBenchmarkInput(benchmarkInput, opts);

  const sourceBenchmarkSha256 =
    normalizedRaw !== null ? await sha256Hex(normalizedRaw) : opts.sourceBenchmarkSha256;
  if (hasExplicitBenchSha && opts.sourceBenchmarkSha256 !== sourceBenchmarkSha256) {
    throw Error('SOURCE_DIGEST_MISMATCH: Provided sourceBenchmarkSha256 does not match raw benchmark JSON.');
  }

  let priorContractsInput = hasOwn(opts, 'priorContracts') ? opts.priorContracts : null;
  if (priorContractsInput === null) {
    const nodePrior = await loadNodePrior24ContractsIfAvailable();
    if (nodePrior?.error) {
      throw Error(`${nodePrior.error}: ${nodePrior.file} must use pure LF line endings.`);
    }
    priorContractsInput = nodePrior ? nodePrior.entries : PRIOR_24_CONTRACTS;
  }

  const { computedSourceDigest } = await computeSeedSourceSummaryAndDigest(seed, opts);
  const messageSeenReplayAndRejectionMatrix = await runMessageSeenReplayAndRejectionMatrix(seed);
  const prior24ContractChain = await buildPrior24ContractChain(
    priorContractsInput,
    sourceBenchmarkSha256,
    parsedBench.pairs.length,
  );

  const shadow1 = messageSeenReplayAndRejectionMatrix.conflictReviewShadowingCases[0];
  const rej2 = messageSeenReplayAndRejectionMatrix.rejectionCases[1];

  const summary = sortKeysDeep({
    all24PriorContractsBound: prior24ContractChain.priorContractCount === 24,
    all3ShadowingCasesVerified:
      messageSeenReplayAndRejectionMatrix.shadowingCaseCount === 3 &&
      messageSeenReplayAndRejectionMatrix.allShadowingCasesVerified === true,
    all5MessageRejectionCasesVerified:
      messageSeenReplayAndRejectionMatrix.rejectionCaseCount === 5 &&
      messageSeenReplayAndRejectionMatrix.allRejectionsVerified === true,
    benchmarkSha256Bound: prior24ContractChain.benchmarkRawSha256 === EXPECTED_BENCHMARK_SHA256,
    conflictReviewUnreviewableVerified:
      shadow1.incomingMemoryStatus === 'conflict-review' &&
      shadow1.reviewAcceptAllowed === false &&
      shadow1.reviewRejectAllowed === false,
    mismatchedOriginRecordedInSeen:
      rej2.seenContainsMsgId === true &&
      rej2.seenCountAfter === 1 &&
      rej2.subsequentReplayBlocked === true,
    priorContractCount: prior24ContractChain.priorContractCount,
    rejectionCaseCount: messageSeenReplayAndRejectionMatrix.rejectionCaseCount,
    shadowingCaseCount: messageSeenReplayAndRejectionMatrix.shadowingCaseCount,
    zeroDuplicateSeenEntries: messageSeenReplayAndRejectionMatrix.zeroDuplicateSeenEntries,
  });

  const body = sortKeysDeep({
    advisoryOnly: true,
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
    messageSeenReplayAndRejectionMatrix,
    modelVersion: MODEL_VERSION,
    nonCommercial: true,
    offlineDeterministic: true,
    piiFree: true,
    prior24ContractChain,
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
    schemaVersion: MARS_MESSAGE_REPLAY_PRIOR24_CHAIN_SCHEMA,
    seed,
    simulated: true,
    statisticalProofClaimed: false,
    stopRequired: true,
    summary,
    syntheticOnly: true,
    targetSystem: 'meku-mars-message-seen-replay-prior24-chain-audit',
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Message replay & prior-24 chain packet exceeds 16 KiB cap.');
  }
  return packet;
}

export async function verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(packet, options = {}) {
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

  if (packet.schemaVersion !== MARS_MESSAGE_REPLAY_PRIOR24_CHAIN_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, REPLAY_CHAIN_PACKET_KEYS)) {
    return { ok: false, reason: 'REPLAY_CHAIN_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-message-seen-replay-prior24-chain-audit' ||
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
    !keysEqual(prov, REPLAY_CHAIN_PROVENANCE_KEYS) ||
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

  // 1. Validate messageSeenReplayAndRejectionMatrix
  const mat = packet.messageSeenReplayAndRejectionMatrix;
  if (
    !keysEqual(mat, REPLAY_MATRIX_KEYS) ||
    mat.allRejectionsVerified !== true ||
    mat.allShadowingCasesVerified !== true ||
    mat.rejectionCaseCount !== REQUIRED_REJECTION_CASE_IDS.length ||
    mat.shadowingCaseCount !== REQUIRED_SHADOWING_CASE_IDS.length ||
    mat.zeroDuplicateSeenEntries !== true ||
    mat.zeroUnintendedMemoryMutations !== true ||
    !Array.isArray(mat.rejectionCases) ||
    mat.rejectionCases.length !== REQUIRED_REJECTION_CASE_IDS.length ||
    !Array.isArray(mat.conflictReviewShadowingCases) ||
    mat.conflictReviewShadowingCases.length !== REQUIRED_SHADOWING_CASE_IDS.length
  ) {
    return { ok: false, reason: 'REPLAY_MATRIX_VIOLATION' };
  }

  const expectedRejSpecs = [
    {
      caseId: 'rej-01-duplicate-msg-id',
      eventKind: 'message rejected',
      memoryCountDelta: 0,
      memoryEntryStatus: 'none',
      memoryMutated: false,
      reason: 'Duplicate/replayed message ID',
      rejectedEntryUnreviewable: false,
      seenCountBefore: 1,
      seenCountAfter: 1,
    },
    {
      caseId: 'rej-02-mismatched-sender-origin',
      eventKind: 'message rejected',
      memoryCountDelta: 0,
      memoryEntryStatus: 'none',
      memoryMutated: false,
      reason: 'Unknown or mismatched sender label',
      rejectedEntryUnreviewable: false,
      seenCountBefore: 0,
      seenCountAfter: 1,
    },
    {
      caseId: 'rej-03-incompatible-compatibility',
      eventKind: 'knowledge rejected',
      memoryCountDelta: 1,
      memoryEntryStatus: 'rejected',
      memoryMutated: true,
      reason: 'Knowledge unverified, unrelated or incompatible',
      rejectedEntryUnreviewable: true,
      seenCountBefore: 0,
      seenCountAfter: 1,
    },
    {
      caseId: 'rej-04-unverified-prediction',
      eventKind: 'knowledge rejected',
      memoryCountDelta: 1,
      memoryEntryStatus: 'rejected',
      memoryMutated: true,
      reason: 'Knowledge unverified, unrelated or incompatible',
      rejectedEntryUnreviewable: true,
      seenCountBefore: 0,
      seenCountAfter: 1,
    },
    {
      caseId: 'rej-05-off-topic-knowledge',
      eventKind: 'knowledge rejected',
      memoryCountDelta: 1,
      memoryEntryStatus: 'rejected',
      memoryMutated: true,
      reason: 'Knowledge unverified, unrelated or incompatible',
      rejectedEntryUnreviewable: true,
      seenCountBefore: 0,
      seenCountAfter: 1,
    },
  ];
  for (let i = 0; i < expectedRejSpecs.length; i += 1) {
    const r = mat.rejectionCases[i];
    const exp = expectedRejSpecs[i];
    if (
      !keysEqual(r, REJECTION_CASE_KEYS) ||
      r.caseId !== exp.caseId ||
      r.eventKind !== exp.eventKind ||
      r.memoryCountDelta !== exp.memoryCountDelta ||
      r.memoryEntryStatus !== exp.memoryEntryStatus ||
      r.memoryMutated !== exp.memoryMutated ||
      r.messageStatus !== 'rejected' ||
      r.reason !== exp.reason ||
      r.rejectedEntryUnreviewable !== exp.rejectedEntryUnreviewable ||
      r.seenContainsMsgId !== true ||
      r.seenCountBefore !== exp.seenCountBefore ||
      r.seenCountAfter !== exp.seenCountAfter ||
      r.seenDuplicated !== false ||
      r.subsequentReplayBlocked !== true ||
      typeof r.postStateDigest !== 'string' ||
      !RE_HEX64.test(r.postStateDigest)
    ) {
      return { ok: false, reason: 'REPLAY_MATRIX_VIOLATION' };
    }
    if (typeof r.proofDigest !== 'string' || !RE_HEX64.test(r.proofDigest)) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    const { proofDigest, ...rPre } = r;
    if (proofDigest !== (await sha256Hex(canonical(rPre)))) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
  }

  const expectedShadowSpecs = [
    {
      caseId: 'shadow-01-accepted-diff-method-conflict-review',
      priorMemoryStatus: 'accepted',
      methodMatchesPrior: false,
      incomingMemoryStatus: 'conflict-review',
      reason: 'Conflicts with accepted local method; human review required',
      reviewAcceptAllowed: false,
      reviewRejectAllowed: false,
    },
    {
      caseId: 'shadow-02-accepted-same-method-quarantined',
      priorMemoryStatus: 'accepted',
      methodMatchesPrior: true,
      incomingMemoryStatus: 'quarantined',
      reason: 'Human verification review required',
      reviewAcceptAllowed: true,
      reviewRejectAllowed: true,
    },
    {
      caseId: 'shadow-03-quarantined-diff-method-stays-quarantined',
      priorMemoryStatus: 'quarantined',
      methodMatchesPrior: false,
      incomingMemoryStatus: 'quarantined',
      reason: 'Human verification review required',
      reviewAcceptAllowed: true,
      reviewRejectAllowed: true,
    },
  ];
  for (let i = 0; i < expectedShadowSpecs.length; i += 1) {
    const s = mat.conflictReviewShadowingCases[i];
    const exp = expectedShadowSpecs[i];
    if (
      !keysEqual(s, SHADOWING_CASE_KEYS) ||
      s.caseId !== exp.caseId ||
      s.priorMemoryStatus !== exp.priorMemoryStatus ||
      s.methodMatchesPrior !== exp.methodMatchesPrior ||
      s.messageStatus !== 'delivered' ||
      s.incomingMemoryStatus !== exp.incomingMemoryStatus ||
      s.reason !== exp.reason ||
      s.reviewAcceptAllowed !== exp.reviewAcceptAllowed ||
      s.reviewRejectAllowed !== exp.reviewRejectAllowed ||
      s.seenCountAfter !== 2 ||
      typeof s.postStateDigest !== 'string' ||
      !RE_HEX64.test(s.postStateDigest)
    ) {
      return { ok: false, reason: 'SHADOWING_MATRIX_VIOLATION' };
    }
    if (typeof s.proofDigest !== 'string' || !RE_HEX64.test(s.proofDigest)) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    const { proofDigest, ...sPre } = s;
    if (proofDigest !== (await sha256Hex(canonical(sPre)))) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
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

  // 2. Validate prior24ContractChain
  const chain = packet.prior24ContractChain;
  if (
    !keysEqual(chain, PRIOR24_CHAIN_KEYS) ||
    chain.priorContractCount !== 24 ||
    chain.prior24TotalBytes !== EXPECTED_PRIOR_24_TOTAL_BYTES ||
    chain.benchmarkPath !== 'data/python-benchmark.json' ||
    chain.benchmarkPairCount !== 60 ||
    chain.benchmarkRawSha256 !== EXPECTED_BENCHMARK_SHA256 ||
    chain.benchmarkRawSha256 !== prov.sourceBenchmarkSha256 ||
    !Array.isArray(chain.priorContracts) ||
    chain.priorContracts.length !== 24
  ) {
    return { ok: false, reason: 'PRIOR24_CHAIN_VIOLATION' };
  }
  let summedBytes = 0;
  for (let i = 0; i < PRIOR_24_CONTRACTS.length; i += 1) {
    const row = chain.priorContracts[i];
    const pin = PRIOR_24_CONTRACTS[i];
    if (
      !keysEqual(row, PRIOR_CONTRACT_ENTRY_KEYS) ||
      row.contractIndex !== pin.contractIndex ||
      row.file !== pin.file ||
      row.bytes !== pin.bytes ||
      row.rawSha256 !== pin.rawSha256
    ) {
      return { ok: false, reason: 'PRIOR24_CHAIN_VIOLATION' };
    }
    summedBytes += row.bytes;
  }
  if (summedBytes !== chain.prior24TotalBytes) {
    return { ok: false, reason: 'PRIOR24_CHAIN_VIOLATION' };
  }
  const expectedPrior24Chain = await sha256Hex(canonical(chain.priorContracts));
  if (chain.prior24ChainDigest !== expectedPrior24Chain) {
    return { ok: false, reason: 'PRIOR_CHAIN_DIGEST_MISMATCH' };
  }
  if (options && hasOwn(options, 'expectedPrior24ChainDigest')) {
    if (
      typeof options.expectedPrior24ChainDigest !== 'string' ||
      !RE_HEX64.test(options.expectedPrior24ChainDigest) ||
      chain.prior24ChainDigest !== options.expectedPrior24ChainDigest
    ) {
      return { ok: false, reason: 'PRIOR_CHAIN_DIGEST_MISMATCH' };
    }
  }
  const expectedCombined = await sha256Hex(
    canonical({
      benchmarkPairCount: chain.benchmarkPairCount,
      benchmarkRawSha256: chain.benchmarkRawSha256,
      prior24ChainDigest: chain.prior24ChainDigest,
      priorContractCount: chain.priorContractCount,
    }),
  );
  if (chain.combinedArtifactChainDigest !== expectedCombined) {
    return { ok: false, reason: 'BINDING_DIGEST_MISMATCH' };
  }
  if (typeof chain.bindingDigest !== 'string' || !RE_HEX64.test(chain.bindingDigest)) {
    return { ok: false, reason: 'BINDING_DIGEST_MISMATCH' };
  }
  {
    const { bindingDigest, ...chainPre } = chain;
    if (bindingDigest !== (await sha256Hex(canonical(chainPre)))) {
      return { ok: false, reason: 'BINDING_DIGEST_MISMATCH' };
    }
  }

  // 3. Validate summary
  const sum = packet.summary;
  if (
    !keysEqual(sum, REPLAY_CHAIN_SUMMARY_KEYS) ||
    sum.all24PriorContractsBound !== true ||
    sum.all3ShadowingCasesVerified !== true ||
    sum.all5MessageRejectionCasesVerified !== true ||
    sum.benchmarkSha256Bound !== true ||
    sum.conflictReviewUnreviewableVerified !== true ||
    sum.mismatchedOriginRecordedInSeen !== true ||
    sum.priorContractCount !== 24 ||
    sum.rejectionCaseCount !== 5 ||
    sum.shadowingCaseCount !== 3 ||
    sum.zeroDuplicateSeenEntries !== true
  ) {
    return { ok: false, reason: 'SUMMARY_INCONSISTENT' };
  }

  // 4. Verify top-level contractDigest
  if (typeof packet.contractDigest !== 'string' || !RE_HEX64.test(packet.contractDigest)) {
    return { ok: false, reason: 'DIGEST_FORMAT' };
  }
  const { contractDigest, ...body } = packet;
  if (contractDigest !== (await sha256Hex(canonical(body)))) {
    return { ok: false, reason: 'DIGEST_MISMATCH' };
  }

  // 5. Live provenance, message replay/shadowing replay, and (in Node) 24-file disk SHA-256 chain check
  const { computedSourceDigest } = await computeSeedSourceSummaryAndDigest(packet.seed, {});
  if (prov.sourceDigest !== computedSourceDigest) {
    return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
  }
  const liveMatrix = await runMessageSeenReplayAndRejectionMatrix(packet.seed);
  if (canonical(packet.messageSeenReplayAndRejectionMatrix) !== canonical(liveMatrix)) {
    return { ok: false, reason: 'LIVE_REPLAY_MATRIX_MISMATCH' };
  }

  const nodePrior = await loadNodePrior24ContractsIfAvailable();
  if (nodePrior) {
    if (nodePrior.error) {
      return { ok: false, reason: 'PRIOR_CONTRACT_BINDING_MISMATCH' };
    }
    const livePriorChain = await sha256Hex(canonical(nodePrior.entries));
    if (
      livePriorChain !== chain.prior24ChainDigest ||
      nodePrior.benchmarkRawSha256 !== chain.benchmarkRawSha256
    ) {
      return { ok: false, reason: 'PRIOR_CONTRACT_BINDING_MISMATCH' };
    }
  }

  return { ok: true, schemaVersion: packet.schemaVersion };
}
