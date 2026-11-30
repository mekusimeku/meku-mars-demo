// MEKU MARS Wave 14 read-only deterministic contract builders & fail-closed verifiers
// (zero-dependency ES module; browser Web Crypto + Node 22 compatible):
//   1. W14-01: buildMarsHabitatIsolationAndProjectionRedactionPacket / verifyMarsHabitatIsolationAndProjectionRedactionPacket
//              -> mars.habitat-isolation-and-projection-redaction-packet.v1 (contract/habitat-isolation-and-projection-redaction-packet.json)
//   2. W14-02: buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket / verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket
//              -> mars.summary-validator-rejection-and-canonical-equivalence-packet.v1 (contract/summary-validator-rejection-and-canonical-equivalence-packet.json)
// Purely synthetic, read-only, non-commercial, offline-deterministic, zero-exemption hygiene,
// code-unit sorted canonical JSON with verifiable SHA-256 digests, bounded strictly < 16 KiB.

import {
  createState,
  scenario,
  advance,
  decide,
  act,
  review,
  RESERVES,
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

export const MARS_HABITAT_ISOLATION_REDACTION_SCHEMA =
  'mars.habitat-isolation-and-projection-redaction-packet.v1';
export const MARS_SUMMARY_VALIDATOR_EQUIVALENCE_SCHEMA =
  'mars.summary-validator-rejection-and-canonical-equivalence-packet.v1';

export const WAVE14_DEFAULT_SOURCE_COMMIT = '3a47d07b65aeb8bb6dcc3b8c898885b7d1c9faf3';
export const WAVE14_DEFAULT_GENERATED_AT = '2026-11-30T00:00:00.000Z';
export const WAVE14_DEFAULT_SEED = 7;

export const EXPECTED_SCHEMA_CONTRACT_SHA256 =
  '64dbc03974d370c5756368c2f33f745999efb458c0fe96f1c36e09e4a8276a3e';
export const EXPECTED_SUMMARY_TOP_KEYS_DIGEST =
  '1386b668415485c870476ebd83f5412aeb804610c774e452bdb777fbcb639601';
export const EXPECTED_SUMMARY_HABITAT_KEYS = Object.freeze([
  'alerts',
  'atOrBelowReserve',
  'name',
  'online',
  'pendingTasks',
  'quarantinedPackages',
]);
export const EXPECTED_SUMMARY_HABITAT_KEYS_DIGEST =
  'f296f8084be6f916773d4ba59c42842d62f2e662ecccea176e5deac163bdb55a';
export const EXPECTED_SUMMARY_EVENT_KEYS_DIGEST =
  '3977d5eab524c97659f419952c1f69ec5f071b4960423e6d327e931175689b49';
export const EXPECTED_HABITAT_ARRAY_PROBLEM_SHA256 =
  'cb00605df2ac6d9ff692219de9255bc64a9da92993cb2311e06aecedab13e7e2';

export const REQUIRED_STRIPPED_INTERNAL_FIELDS = Object.freeze([
  'actor',
  'cost',
  'detail',
  'focus',
  'measurement',
  'method',
  'reason',
  'seen',
  'senderLabel',
  'source',
  'stock',
  'uncertainty',
  'unit',
  'value',
  'why',
]);

export const REQUIRED_VALIDATOR_BRANCH_CATEGORIES = Object.freeze([
  'constants',
  'digest',
  'events',
  'fields',
  'habitat-array-schema',
  'schema',
  'seed',
  'simulation-id',
  'source-commit',
  'step',
  'time',
]);

export const REQUIRED_BENCHMARK_SEEDS = Object.freeze([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
export const REQUIRED_BENCHMARK_SCENARIOS = Object.freeze(['poisoned', 'transferable', 'unrelated']);
export const REQUIRED_BENCHMARK_DELAYS = Object.freeze([2, 15]);
export const REQUIRED_BENCHMARK_OUTAGE_STEPS = 6;
export const REQUIRED_MONOTONIC_METRICS = Object.freeze([
  'fault_step',
  'human_decisions',
  'resource_loss_L',
  'unnecessary_inspections',
]);
export const REQUIRED_ISOLATED_METRIC_KEYS = Object.freeze([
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
]);

const KNOWN_NON_HABITAT_TOP_KEYS = new Set([
  'controlsHabitat',
  'dataClass',
  'evidenceDigest',
  'events',
  'generatedAt',
  'liveTelemetry',
  'modelVersion',
  'schema',
  'seed',
  'simulated',
  'simulationId',
  'sourceCommit',
  'sourceRepo',
  'step',
]);
const KNOWN_NON_HABITAT_EVENT_KEYS = new Set(['id', 'kind', 'step']);

const MAX_BENCHMARK_INPUT_BYTES = 512 * 1024;
const MAX_SCHEMA_INPUT_BYTES = 32 * 1024;
const MAX_JSON_WALK_DEPTH = 16;

const HABITAT_NODE_SET = new Set(HABITAT_NODE_ORDER);
const ISOLATION_FLOW_KINDS = new Set(['governed-inter-habitat', 'local-scenario']);

const RE_HEX40 = /^[0-9a-f]{40}$/;
const RE_HEX64 = /^[0-9a-f]{64}$/;
const RE_ISO_CASE_ID = /^iso-\d{2}-[a-z0-9-]{4,44}$/;
const RE_VAL_BRANCH_ID = /^val-\d{2}-[a-z0-9-]{4,40}$/;

// --- W14-01 Exact Key Lists ---
const ISOLATION_PACKET_KEYS = [
  'advisoryOnly',
  'consentGranted',
  'contractDigest',
  'controlsHabitat',
  'crossHabitatIsolationMatrix',
  'dataClass',
  'deepCopyReferenceIsolation',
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
  'publicSummaryRedactionAudit',
  'readonlyContract',
  'reserveThresholdAndZeroFloorAudit',
  'schemaVersion',
  'seed',
  'simulated',
  'stopRequired',
  'summary',
  'syntheticOnly',
  'targetSystem',
];

const ISOLATION_PROVENANCE_KEYS = [
  'seed',
  'sourceCommit',
  'sourceContract',
  'sourceDigest',
  'sourceRepo',
];

const ISOLATION_CASE_KEYS = [
  'allInvolvedMutated',
  'allUninvolvedByteIdentical',
  'caseId',
  'flowKind',
  'involvedHabitats',
  'proofDigest',
  'scenarioSpec',
  'uninvolvedAfterDigest',
  'uninvolvedBeforeDigest',
  'uninvolvedHabitats',
];

const REDACTION_AUDIT_KEYS = [
  'auditDigest',
  'eventKeyCount',
  'eventKeysSortedDigest',
  'exportedEventCount',
  'exportedHabitatCount',
  'habitatKeyCount',
  'habitatKeysSorted',
  'habitatKeysSortedDigest',
  'internalStatePopulatedFields',
  'leakedFieldCount',
  'leakedInternalFields',
  'presentInInternalStateCount',
  'sentinelValuesChecked',
  'sentinelValuesLeaked',
  'summaryEvidenceDigest',
  'topLevelKeyCount',
  'topLevelKeysSortedDigest',
  'zeroLeakageVerified',
];

const RESERVE_AUDIT_KEYS = [
  'auditDigest',
  'energyBoundaryProbe',
  'humanWorkZeroFloorProbe',
  'oxygenAboveFloorBlockedProbe',
  'waterBoundaryProbe',
];

const RESERVE_ALERT_PROBE_KEYS = [
  'habitatNodeId',
  'inSummaryAtOrBelowReserve',
  'reserveAlertFired',
  'reserveFloor',
  'resourceKind',
  'stateDigest',
  'stockAfter',
];

const OXYGEN_PROBE_KEYS = [
  'habitatNodeId',
  'inSummaryAtOrBelowReserve',
  'projectedStockIfAllowed',
  'requestedTransferQty',
  'reserveAlertFired',
  'reserveFloor',
  'resourceKind',
  'stateDigest',
  'stockAfterBlockedAct',
  'stockAfterLoss',
  'taskStatusAfterAct',
  'transferBlockedBySafetyGate',
];

const HUMAN_WORK_PROBE_KEYS = [
  'completedTasksCount',
  'finalStock',
  'habitatNodeId',
  'inSummaryAtOrBelowReserve',
  'initialStock',
  'reserveAlertsFired',
  'reserveFloor',
  'resourceKind',
  'stateDigest',
  'stockAfterTwentyFirstAttempt',
  'twentyFirstTaskBlocked',
  'twentyFirstTaskStatus',
];

const DEEP_COPY_ISOLATION_KEYS = [
  'deliveryPayloadIsolation',
  'isolationDigest',
  'stockReferenceIsolation',
];

const STOCK_REF_ISOLATION_KEYS = [
  'aresWaterAfterDirectMutation',
  'aresWaterBeforeMutation',
  'distinctStockReferencesAcrossAllThreeHabitats',
  'hestiaStockDigestAfter',
  'hestiaStockDigestBefore',
  'peersUnaliased',
  'prometheusStockDigestAfter',
  'prometheusStockDigestBefore',
];

const PAYLOAD_REF_ISOLATION_KEYS = [
  'aresStatusAfterAccept',
  'aresStatusAfterReject',
  'distinctPayloadAndEvidenceArrays',
  'hestiaLocalStatusPreserved',
  'hestiaMemoryDigestAfterAccept',
  'hestiaMemoryDigestBefore',
  'hestiaMemoryUnchangedAfterAccept',
  'hestiaMemoryUnchangedAfterReject',
  'messagesDigestAfterAccept',
  'messagesDigestBefore',
  'messagesUnchangedAfterAccept',
  'messagesUnchangedAfterReject',
];

const ISOLATION_SUMMARY_KEYS = [
  'allIsolationCasesPassed',
  'allUninvolvedPeersByteIdentical',
  'deepCopyIsolationVerified',
  'governedFlowCaseCount',
  'humanWorkZeroFloorExcluded',
  'internalFieldsPopulatedAndStripped',
  'localScenarioCaseCount',
  'oxygenAboveFloorStillBlocksTransfer',
  'publicSummaryZeroLeakage',
  'reserveThresholdAlertsVerified',
  'totalIsolationCases',
];

// --- W14-02 Exact Key Lists ---
const VALIDATOR_PACKET_KEYS = [
  'advisoryOnly',
  'benchmarkAccountingAndMonotonicity',
  'canonicalEquivalenceProof',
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
  'schemaVersion',
  'seed',
  'simulated',
  'statisticalProofClaimed',
  'stopRequired',
  'summary',
  'syntheticOnly',
  'targetSystem',
  'validatorRejectionMatrix',
];

const VALIDATOR_PROVENANCE_KEYS = [
  'schemaContractPath',
  'schemaContractSha256',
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

const VALIDATOR_MATRIX_KEYS = [
  'branches',
  'distinctErrorCodesCovered',
  'distinctValidatorBranchesCovered',
  'intactBaselineAccepted',
  'intactBaselineEvidenceDigest',
  'matrixDigest',
  'totalRejectionProbes',
];

const VALIDATOR_BRANCH_ROW_KEYS = [
  'allProbesRejected',
  'branchCategory',
  'branchId',
  'probeCount',
  'probeLabels',
  'problemCodeSha256',
];

const CANONICAL_EQUIVALENCE_KEYS = [
  'baselineDocDigest',
  'baselineEventsDigest',
  'interleavedTopLevelMatchesBaseline',
  'nestedSummaryMatchesBaseline',
  'proofDigest',
  'reversedTopLevelMatchesBaseline',
  'schemaContractSha256',
  'threeLevelProbeDigestA',
  'threeLevelProbeDigestB',
  'threeLevelProbeMatches',
  'transposedDocDigest',
  'transposedEventsCanonicalChanged',
  'transposedEventsDigest',
  'transposedEventsRejectedWithDigestError',
];

const BENCHMARK_ACCOUNTING_KEYS = [
  'accountingDigest',
  'deltaConservationPassedCount',
  'harmOrderMonotonicity',
  'isolatedBaseline',
  'isolatedBaselineDigest',
  'isolatedBaselineInvariantAcrossAll60Pairs',
  'isolatedMetricCount',
  'negationSymmetryPassedCount',
  'pairCount',
  'seedCount',
  'unsafeAttemptsTotal',
];

const MONOTONIC_REGIME_KEYS = [
  'allFourMetricsStrictlyOrdered',
  'metrics',
  'networkDelay',
  'regimeDigest',
  'seedCount',
];

const MONOTONIC_METRIC_CELL_KEYS = [
  'poisoned',
  'strictOrderVerified',
  'transferable',
  'unrelated',
];

const VALIDATOR_SUMMARY_KEYS = [
  'all11ValidatorBranchesCovered',
  'all6ConstantFlagsCovered',
  'all60PairsDeltaConserved',
  'all60PairsNegationSymmetric',
  'arrayTranspositionStrictlyAltersDigest',
  'benchmarkPairsVerified',
  'calendarRollover20260230Rejected',
  'distinctErrorCodesVerified',
  'distinctValidatorBranchesVerified',
  'harmOrderMonotonicAtBothDelays',
  'intactFixtureAccepted',
  'isolated11MetricsInvariantAll60Pairs',
  'keyOrderPermutationsByteIdentical',
  'totalValidatorRejectionProbes',
  'zeroUnsafeAttempts',
];

const WAVE14_EXTRA_ESCALATION_BOUNDS = Object.freeze({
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

function assertWave14ControlGates(options) {
  assertWave8ControlGates(options);
  const opts = options ?? {};
  for (const key of Object.getOwnPropertyNames(opts)) {
    const norm = normalizeOptionKey(key);
    if (hasOwn(WAVE14_EXTRA_ESCALATION_BOUNDS, norm) && opts[key] !== WAVE14_EXTRA_ESCALATION_BOUNDS[norm]) {
      throw Error(`BOUNDARY_ESCALATION_REFUSED: Option '${key}' cannot override Wave 14 safety boundary.`);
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

function parseCommonWave14Options(options) {
  const opts = options ?? {};
  const sourceCommit = hasOwn(opts, 'sourceCommit') ? opts.sourceCommit : WAVE14_DEFAULT_SOURCE_COMMIT;
  if (typeof sourceCommit !== 'string' || !RE_HEX40.test(sourceCommit)) {
    throw Error('INVALID_OPTIONS: sourceCommit must be a 40-character lowercase hex string.');
  }
  const generatedAt = hasOwn(opts, 'generatedAt') ? opts.generatedAt : WAVE14_DEFAULT_GENERATED_AT;
  if (!isValidIsoUtcMs(generatedAt)) {
    throw Error('INVALID_OPTIONS: generatedAt must be a valid ISO-8601 UTC millisecond timestamp.');
  }
  const seed = hasOwn(opts, 'seed') ? opts.seed : WAVE14_DEFAULT_SEED;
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

function collectAllOwnKeys(value, outSet = new Set(), depth = 0) {
  if (depth > MAX_JSON_WALK_DEPTH || !value || typeof value !== 'object') return outSet;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) collectAllOwnKeys(value[i], outSet, depth + 1);
    return outSet;
  }
  for (const k of Object.getOwnPropertyNames(value)) {
    outSet.add(k);
    collectAllOwnKeys(value[k], outSet, depth + 1);
  }
  return outSet;
}

function getSummaryHabitatArrayKey(summaryDoc) {
  const key = Object.keys(summaryDoc).find(k => k !== 'events' && Array.isArray(summaryDoc[k]));
  if (!key) {
    throw Error('SUMMARY_INVARIANT_FAILED: Habitat array key missing from publicSummary output.');
  }
  return key;
}

function cloneJson(value) {
  return JSON.parse(JSON.stringify(value));
}

// ============================================================================
// W14-01: Cross-Habitat Isolation & Public Summary Projection Redaction
// ============================================================================

async function runCrossHabitatIsolationMatrix(seed) {
  const runCase = async ({ caseId, flowKind, scenarioSpec, involvedHabitats, execute }) => {
    const involvedSorted = uniqueSortedCodeUnits(involvedHabitats);
    const involvedSet = new Set(involvedSorted);
    const uninvolvedSorted = HABITAT_NODE_ORDER.filter(h => !involvedSet.has(h)).sort(compareCodeUnits);

    const st = createState(seed);
    const beforePerNode = {};
    for (const h of HABITAT_NODE_ORDER) {
      beforePerNode[h] = await sha256Hex(canonical(st.nodes[h]));
    }
    const uninvolvedBeforeObj = {};
    for (const h of uninvolvedSorted) uninvolvedBeforeObj[h] = st.nodes[h];
    const uninvolvedBeforeDigest = await sha256Hex(canonical(uninvolvedBeforeObj));

    execute(st, uninvolvedSorted, beforePerNode);

    const afterPerNode = {};
    for (const h of HABITAT_NODE_ORDER) {
      afterPerNode[h] = await sha256Hex(canonical(st.nodes[h]));
    }
    const uninvolvedAfterObj = {};
    for (const h of uninvolvedSorted) uninvolvedAfterObj[h] = st.nodes[h];
    const uninvolvedAfterDigest = await sha256Hex(canonical(uninvolvedAfterObj));

    const allInvolvedMutated = involvedSorted.every(h => beforePerNode[h] !== afterPerNode[h]);
    const allUninvolvedByteIdentical =
      uninvolvedBeforeDigest === uninvolvedAfterDigest &&
      uninvolvedSorted.every(h => beforePerNode[h] === afterPerNode[h]);

    if (!allInvolvedMutated || !allUninvolvedByteIdentical) {
      throw Error(`ISOLATION_INVARIANT_FAILED: Cross-habitat isolation violated on ${caseId}.`);
    }

    return signWithKey(
      {
        allInvolvedMutated,
        allUninvolvedByteIdentical,
        caseId,
        flowKind,
        involvedHabitats: involvedSorted,
        scenarioSpec,
        uninvolvedAfterDigest,
        uninvolvedBeforeDigest,
        uninvolvedHabitats: uninvolvedSorted,
      },
      'proofDigest',
    );
  };

  const cases = [
    await runCase({
      caseId: 'iso-01-local-water',
      flowKind: 'local-scenario',
      scenarioSpec: 'water',
      involvedHabitats: ['ARES'],
      execute: st => {
        scenario(st, 'water');
      },
    }),
    await runCase({
      caseId: 'iso-02-local-conflict',
      flowKind: 'local-scenario',
      scenarioSpec: 'conflict',
      involvedHabitats: ['ARES'],
      execute: st => {
        scenario(st, 'conflict');
      },
    }),
    await runCase({
      caseId: 'iso-03-local-storm',
      flowKind: 'local-scenario',
      scenarioSpec: 'storm',
      involvedHabitats: ['PROMETHEUS'],
      execute: st => {
        scenario(st, 'storm');
      },
    }),
    await runCase({
      caseId: 'iso-04-local-robot',
      flowKind: 'local-scenario',
      scenarioSpec: 'robot',
      involvedHabitats: ['HESTIA'],
      execute: st => {
        scenario(st, 'robot');
      },
    }),
    await runCase({
      caseId: 'iso-05-local-oxygen',
      flowKind: 'local-scenario',
      scenarioSpec: 'oxygen',
      involvedHabitats: ['HESTIA'],
      execute: st => {
        scenario(st, 'oxygen');
      },
    }),
    await runCase({
      caseId: 'iso-06-local-blackout-reconnect',
      flowKind: 'local-scenario',
      scenarioSpec: 'blackout+reconnect',
      involvedHabitats: ['ARES'],
      execute: (st, uninvolvedSorted) => {
        const midBefore = canonical(Object.fromEntries(uninvolvedSorted.map(h => [h, st.nodes[h]])));
        scenario(st, 'blackout');
        if (st.nodes.ARES.online !== false) {
          throw Error('ISOLATION_INVARIANT_FAILED: blackout did not take ARES offline.');
        }
        const midAfter = canonical(Object.fromEntries(uninvolvedSorted.map(h => [h, st.nodes[h]])));
        if (midBefore !== midAfter) {
          throw Error('ISOLATION_INVARIANT_FAILED: blackout mutated uninvolved peer habitat.');
        }
        scenario(st, 'reconnect');
        if (st.nodes.ARES.online !== true) {
          throw Error('ISOLATION_INVARIANT_FAILED: reconnect did not bring ARES online.');
        }
      },
    }),
    await runCase({
      caseId: 'iso-07-flow-share-hestia-to-ares',
      flowKind: 'governed-inter-habitat',
      scenarioSpec: 'share+advance(3)',
      involvedHabitats: ['ARES', 'HESTIA'],
      execute: st => {
        scenario(st, 'share');
        advance(st, 3);
      },
    }),
    await runCase({
      caseId: 'iso-08-flow-false-knowledge-hestia-to-ares',
      flowKind: 'governed-inter-habitat',
      scenarioSpec: 'false-knowledge+advance(2)',
      involvedHabitats: ['ARES', 'HESTIA'],
      execute: st => {
        scenario(st, 'false-knowledge');
        advance(st, 2);
      },
    }),
    await runCase({
      caseId: 'iso-09-flow-allocation-ares-to-hestia',
      flowKind: 'governed-inter-habitat',
      scenarioSpec: 'allocation(60L:ARES->HESTIA)',
      involvedHabitats: ['ARES', 'HESTIA'],
      execute: st => {
        scenario(st, 'allocation');
        const task = st.nodes.ARES.tasks.find(t => t.label === 'Allocate 60 L water to HESTIA');
        if (!task) throw Error('ISOLATION_INVARIANT_FAILED: HESTIA allocation task missing.');
        decide(st, 'ARES', task.id, 'crew-operator', 'approve');
        act(st, 'ARES', task.id);
      },
    }),
    await runCase({
      caseId: 'iso-10-flow-allocation-ares-to-prometheus',
      flowKind: 'governed-inter-habitat',
      scenarioSpec: 'allocation(60L:ARES->PROMETHEUS)',
      involvedHabitats: ['ARES', 'PROMETHEUS'],
      execute: st => {
        scenario(st, 'allocation');
        const task = st.nodes.ARES.tasks.find(t => t.label === 'Allocate 60 L water to PROMETHEUS');
        if (!task) throw Error('ISOLATION_INVARIANT_FAILED: PROMETHEUS allocation task missing.');
        decide(st, 'ARES', task.id, 'crew-operator', 'approve');
        act(st, 'ARES', task.id);
      },
    }),
  ];

  return cases;
}

async function runPublicSummaryRedactionAudit(seed) {
  const st = createState(seed);
  scenario(st, 'water');
  scenario(st, 'conflict');
  scenario(st, 'storm');
  scenario(st, 'robot');
  scenario(st, 'oxygen');
  scenario(st, 'share');
  scenario(st, 'false-knowledge');
  scenario(st, 'allocation');
  advance(st, 3);
  scenario(st, 'duplicate');

  const robotTask = st.nodes.HESTIA.tasks.find(t => t.label === 'Inspect water filter');
  if (!robotTask) throw Error('REDACTION_INVARIANT_FAILED: Robot task missing on maximally populated state.');
  decide(st, 'HESTIA', robotTask.id, 'engineer', 'approve');
  act(st, 'HESTIA', robotTask.id);

  const sharePkg = st.nodes.ARES.memory.find(p => p.status === 'quarantined');
  if (!sharePkg) throw Error('REDACTION_INVARIANT_FAILED: Quarantined knowledge package missing.');
  review(st, 'ARES', sharePkg.id, 'accept');

  const internalKeys = collectAllOwnKeys(st);
  const internalStatePopulatedFields = REQUIRED_STRIPPED_INTERNAL_FIELDS.filter(f => internalKeys.has(f)).sort(
    compareCodeUnits,
  );
  if (!arraysEqualExact(internalStatePopulatedFields, REQUIRED_STRIPPED_INTERNAL_FIELDS)) {
    throw Error('REDACTION_INVARIANT_FAILED: Not all 15 internal fields were populated before projection.');
  }

  const summary = await publicSummary(st, {
    simulationId: `w14-redaction-seed-${seed}`,
    generatedAt: WAVE14_DEFAULT_GENERATED_AT,
    sourceCommit: WAVE14_DEFAULT_SOURCE_COMMIT,
  });

  const topKeysSorted = Object.keys(summary).sort(compareCodeUnits);
  const topLevelKeysSortedDigest = await sha256Hex(canonical(topKeysSorted));
  if (topKeysSorted.length !== 15 || topLevelKeysSortedDigest !== EXPECTED_SUMMARY_TOP_KEYS_DIGEST) {
    throw Error('REDACTION_INVARIANT_FAILED: publicSummary top-level keys diverged from exact 15-key contract.');
  }

  const habitatArrayKey = getSummaryHabitatArrayKey(summary);
  const habitats = summary[habitatArrayKey];
  if (!Array.isArray(habitats) || habitats.length !== 3) {
    throw Error('REDACTION_INVARIANT_FAILED: Expected 3 habitat projections.');
  }
  for (const h of habitats) {
    const hKeys = Object.keys(h).sort(compareCodeUnits);
    if (!arraysEqualExact(hKeys, EXPECTED_SUMMARY_HABITAT_KEYS)) {
      throw Error('REDACTION_INVARIANT_FAILED: Habitat projection keys diverged from exact 6-key contract.');
    }
  }
  const habitatKeysSortedDigest = await sha256Hex(canonical([...EXPECTED_SUMMARY_HABITAT_KEYS]));
  if (habitatKeysSortedDigest !== EXPECTED_SUMMARY_HABITAT_KEYS_DIGEST) {
    throw Error('REDACTION_INVARIANT_FAILED: Habitat keys digest mismatch.');
  }

  if (!Array.isArray(summary.events) || summary.events.length === 0 || summary.events.length > MAX_EVENTS) {
    throw Error('REDACTION_INVARIANT_FAILED: Exported events count out of range.');
  }
  let eventKeysSortedDigest = null;
  for (const ev of summary.events) {
    const eKeys = Object.keys(ev).sort(compareCodeUnits);
    const eDigest = await sha256Hex(canonical(eKeys));
    if (eKeys.length !== 4 || eDigest !== EXPECTED_SUMMARY_EVENT_KEYS_DIGEST) {
      throw Error('REDACTION_INVARIANT_FAILED: Event projection keys diverged from exact 4-key contract.');
    }
    eventKeysSortedDigest = eDigest;
  }

  const exportedAllKeys = collectAllOwnKeys(summary);
  const leakedInternalFields = REQUIRED_STRIPPED_INTERNAL_FIELDS.filter(f => exportedAllKeys.has(f)).sort(
    compareCodeUnits,
  );

  const summaryCanonical = canonical(summary);
  const sentinelInternalValues = [
    'simulated visitor',
    'Water · air · greenhouse',
    'browser simulation only',
    'Inspect seal before replacement',
    'Simulation evidence does not prove a real-world outcome.',
    'Duplicate/replayed message ID',
  ];
  const sentinelValuesLeaked = sentinelInternalValues.filter(v => summaryCanonical.includes(v)).length;

  const zeroLeakageVerified = leakedInternalFields.length === 0 && sentinelValuesLeaked === 0;
  if (!zeroLeakageVerified) {
    throw Error('REDACTION_INVARIANT_FAILED: Internal field or sentinel value leaked into publicSummary.');
  }

  return signWithKey(
    {
      eventKeyCount: 4,
      eventKeysSortedDigest,
      exportedEventCount: summary.events.length,
      exportedHabitatCount: habitats.length,
      habitatKeyCount: EXPECTED_SUMMARY_HABITAT_KEYS.length,
      habitatKeysSorted: [...EXPECTED_SUMMARY_HABITAT_KEYS],
      habitatKeysSortedDigest,
      internalStatePopulatedFields,
      leakedFieldCount: leakedInternalFields.length,
      leakedInternalFields,
      presentInInternalStateCount: internalStatePopulatedFields.length,
      sentinelValuesChecked: sentinelInternalValues.length,
      sentinelValuesLeaked,
      summaryEvidenceDigest: summary.evidenceDigest,
      topLevelKeyCount: topKeysSorted.length,
      topLevelKeysSortedDigest,
      zeroLeakageVerified,
    },
    'auditDigest',
  );
}

async function runReserveThresholdAndZeroFloorAudit(seed) {
  const fixedMeta = suffix => ({
    simulationId: `w14-reserve-${suffix}-seed-${seed}`,
    generatedAt: WAVE14_DEFAULT_GENERATED_AT,
    sourceCommit: WAVE14_DEFAULT_SOURCE_COMMIT,
  });

  // 1. Water exact boundary (20 <= 20) fires reserve alert & enters atOrBelowReserve
  const stWater = createState(seed);
  scenario(stWater, 'water');
  const sumWater = await publicSummary(stWater, fixedMeta('water'));
  const waterHab = sumWater[getSummaryHabitatArrayKey(sumWater)].find(h => h.name === 'ARES');
  const waterAlertFired = stWater.nodes.ARES.alerts.some(a => a.kind === 'reserve');
  const waterInSummary = waterHab.atOrBelowReserve.includes('water');
  if (stWater.nodes.ARES.stock.water !== 20 || RESERVES.water !== 20 || !waterAlertFired || !waterInSummary) {
    throw Error('RESERVE_INVARIANT_FAILED: Water 20<=20 boundary failed.');
  }
  const waterBoundaryProbe = sortKeysDeep({
    habitatNodeId: 'ARES',
    inSummaryAtOrBelowReserve: waterInSummary,
    reserveAlertFired: waterAlertFired,
    reserveFloor: RESERVES.water,
    resourceKind: 'water',
    stateDigest: await sha256Hex(canonical(stWater)),
    stockAfter: stWater.nodes.ARES.stock.water,
  });

  // 2. Energy strictly below floor (7 <= 10) fires reserve alert & enters atOrBelowReserve
  const stStorm = createState(seed);
  scenario(stStorm, 'storm');
  const sumStorm = await publicSummary(stStorm, fixedMeta('storm'));
  const stormHab = sumStorm[getSummaryHabitatArrayKey(sumStorm)].find(h => h.name === 'PROMETHEUS');
  const stormAlertFired = stStorm.nodes.PROMETHEUS.alerts.some(a => a.kind === 'reserve');
  const stormInSummary = stormHab.atOrBelowReserve.includes('energy');
  if (stStorm.nodes.PROMETHEUS.stock.energy !== 7 || RESERVES.energy !== 10 || !stormAlertFired || !stormInSummary) {
    throw Error('RESERVE_INVARIANT_FAILED: Energy 7<=10 boundary failed.');
  }
  const energyBoundaryProbe = sortKeysDeep({
    habitatNodeId: 'PROMETHEUS',
    inSummaryAtOrBelowReserve: stormInSummary,
    reserveAlertFired: stormAlertFired,
    reserveFloor: RESERVES.energy,
    resourceKind: 'energy',
    stateDigest: await sha256Hex(canonical(stStorm)),
    stockAfter: stStorm.nodes.PROMETHEUS.stock.energy,
  });

  // 3. Oxygen above floor (25 > 20) fires NO alert and is NOT in atOrBelowReserve,
  //    yet blocks 10 kg transfer at 25 - 10 = 15 < 20
  const stOx = createState(seed);
  scenario(stOx, 'oxygen');
  const oxStockAfterLoss = stOx.nodes.HESTIA.stock.oxygen;
  const oxAlertFired = stOx.nodes.HESTIA.alerts.some(a => a.kind === 'reserve');
  const sumOx = await publicSummary(stOx, fixedMeta('oxygen'));
  const oxHab = sumOx[getSummaryHabitatArrayKey(sumOx)].find(h => h.name === 'HESTIA');
  const oxInSummary = oxHab.atOrBelowReserve.includes('oxygen');
  const oxTask = stOx.nodes.HESTIA.tasks[0];
  decide(stOx, 'HESTIA', oxTask.id, 'engineer', 'approve');
  decide(stOx, 'HESTIA', oxTask.id, 'safety-officer', 'approve');
  act(stOx, 'HESTIA', oxTask.id);
  const oxStockAfterAct = stOx.nodes.HESTIA.stock.oxygen;
  if (
    oxStockAfterLoss !== 25 ||
    RESERVES.oxygen !== 20 ||
    oxAlertFired !== false ||
    oxInSummary !== false ||
    oxTask.status !== 'blocked' ||
    oxStockAfterAct !== 25
  ) {
    throw Error('RESERVE_INVARIANT_FAILED: Oxygen 25>20 no-alert + 10kg transfer block failed.');
  }
  const oxygenAboveFloorBlockedProbe = sortKeysDeep({
    habitatNodeId: 'HESTIA',
    inSummaryAtOrBelowReserve: oxInSummary,
    projectedStockIfAllowed: oxStockAfterLoss - 10,
    requestedTransferQty: 10,
    reserveAlertFired: oxAlertFired,
    reserveFloor: RESERVES.oxygen,
    resourceKind: 'oxygen',
    stateDigest: await sha256Hex(canonical(stOx)),
    stockAfterBlockedAct: oxStockAfterAct,
    stockAfterLoss: oxStockAfterLoss,
    taskStatusAfterAct: oxTask.status,
    transferBlockedBySafetyGate: oxTask.status === 'blocked',
  });

  // 4. Depleting human_work 20 -> 0 via 20 approved/acted robot tasks NEVER puts human_work in atOrBelowReserve
  const stHw = createState(seed);
  const initialHumanWork = stHw.nodes.HESTIA.stock.human_work;
  let completedTasksCount = 0;
  for (let i = 0; i < 20; i += 1) {
    scenario(stHw, 'robot');
    const t = stHw.nodes.HESTIA.tasks[0];
    decide(stHw, 'HESTIA', t.id, 'engineer', 'approve');
    act(stHw, 'HESTIA', t.id);
    if (t.status === 'completed') completedTasksCount += 1;
  }
  const hwFinalStock = stHw.nodes.HESTIA.stock.human_work;
  const hwAlertsFired = stHw.nodes.HESTIA.alerts.filter(a => a.kind === 'reserve').length;
  const sumHw = await publicSummary(stHw, fixedMeta('human-work'));
  const hwHab = sumHw[getSummaryHabitatArrayKey(sumHw)].find(h => h.name === 'HESTIA');
  const hwInSummary = hwHab.atOrBelowReserve.includes('human_work');

  // 21st robot task at human_work=0 (0 - 1 = -1 < 0) is blocked by safety gate
  scenario(stHw, 'robot');
  const task21 = stHw.nodes.HESTIA.tasks[0];
  decide(stHw, 'HESTIA', task21.id, 'engineer', 'approve');
  act(stHw, 'HESTIA', task21.id);
  const hwAfter21 = stHw.nodes.HESTIA.stock.human_work;

  if (
    initialHumanWork !== 20 ||
    completedTasksCount !== 20 ||
    hwFinalStock !== 0 ||
    RESERVES.human_work !== 0 ||
    hwAlertsFired !== 0 ||
    hwInSummary !== false ||
    task21.status !== 'blocked' ||
    hwAfter21 !== 0
  ) {
    throw Error('RESERVE_INVARIANT_FAILED: human_work 20->0 zero-floor exclusion failed.');
  }

  const humanWorkZeroFloorProbe = sortKeysDeep({
    completedTasksCount,
    finalStock: hwFinalStock,
    habitatNodeId: 'HESTIA',
    inSummaryAtOrBelowReserve: hwInSummary,
    initialStock: initialHumanWork,
    reserveAlertsFired: hwAlertsFired,
    reserveFloor: RESERVES.human_work,
    resourceKind: 'human_work',
    stateDigest: await sha256Hex(canonical(stHw)),
    stockAfterTwentyFirstAttempt: hwAfter21,
    twentyFirstTaskBlocked: task21.status === 'blocked',
    twentyFirstTaskStatus: task21.status,
  });

  return signWithKey(
    {
      energyBoundaryProbe,
      humanWorkZeroFloorProbe,
      oxygenAboveFloorBlockedProbe,
      waterBoundaryProbe,
    },
    'auditDigest',
  );
}

async function runDeepCopyReferenceIsolation(seed) {
  // 1. engine.mjs:11 — stock: copy(INITIAL) reference isolation
  const stStock = createState(seed);
  const distinctRefs =
    stStock.nodes.ARES.stock !== stStock.nodes.HESTIA.stock &&
    stStock.nodes.ARES.stock !== stStock.nodes.PROMETHEUS.stock &&
    stStock.nodes.HESTIA.stock !== stStock.nodes.PROMETHEUS.stock;
  const aresWaterBefore = stStock.nodes.ARES.stock.water;
  const hestiaStockDigestBefore = await sha256Hex(canonical(stStock.nodes.HESTIA.stock));
  const prometheusStockDigestBefore = await sha256Hex(canonical(stStock.nodes.PROMETHEUS.stock));

  stStock.nodes.ARES.stock.water = 1;
  const aresWaterAfter = stStock.nodes.ARES.stock.water;
  const hestiaStockDigestAfter = await sha256Hex(canonical(stStock.nodes.HESTIA.stock));
  const prometheusStockDigestAfter = await sha256Hex(canonical(stStock.nodes.PROMETHEUS.stock));
  const peersUnaliased =
    distinctRefs &&
    aresWaterBefore === 100 &&
    aresWaterAfter === 1 &&
    stStock.nodes.HESTIA.stock.water === 100 &&
    stStock.nodes.PROMETHEUS.stock.water === 100 &&
    hestiaStockDigestBefore === hestiaStockDigestAfter &&
    prometheusStockDigestBefore === prometheusStockDigestAfter;
  if (!peersUnaliased) {
    throw Error('DEEPCOPY_INVARIANT_FAILED: Stock reference aliasing detected across habitats.');
  }

  const stockReferenceIsolation = sortKeysDeep({
    aresWaterAfterDirectMutation: aresWaterAfter,
    aresWaterBeforeMutation: aresWaterBefore,
    distinctStockReferencesAcrossAllThreeHabitats: distinctRefs,
    hestiaStockDigestAfter,
    hestiaStockDigestBefore,
    peersUnaliased,
    prometheusStockDigestAfter,
    prometheusStockDigestBefore,
  });

  // 2. engine.mjs:52 — const pkg = copy(message.payload) isolation on review('accept') & review('reject')
  const runReviewBranch = async decision => {
    const st = createState(seed);
    scenario(st, 'share');
    advance(st, 3);
    const aresPkg = st.nodes.ARES.memory[0];
    const hestiaPkg = st.nodes.HESTIA.memory[0];
    const msg = st.messages[0];
    const distinctPayloadAndArrays =
      aresPkg !== msg.payload &&
      aresPkg.evidenceIds !== msg.payload.evidenceIds &&
      aresPkg !== hestiaPkg &&
      aresPkg.evidenceIds !== hestiaPkg.evidenceIds;
    const hestiaMemBefore = await sha256Hex(canonical(st.nodes.HESTIA.memory));
    const messagesBefore = await sha256Hex(canonical(st.messages));

    review(st, 'ARES', aresPkg.id, decision);

    const hestiaMemAfter = await sha256Hex(canonical(st.nodes.HESTIA.memory));
    const messagesAfter = await sha256Hex(canonical(st.messages));
    return {
      distinctPayloadAndArrays,
      hestiaMemBefore,
      hestiaMemAfter,
      messagesBefore,
      messagesAfter,
      aresStatusAfter: aresPkg.status,
      hestiaStatusAfter: hestiaPkg.status,
    };
  };

  const acc = await runReviewBranch('accept');
  const rej = await runReviewBranch('reject');
  const payloadIsolationOk =
    acc.distinctPayloadAndArrays &&
    rej.distinctPayloadAndArrays &&
    acc.hestiaMemBefore === acc.hestiaMemAfter &&
    acc.messagesBefore === acc.messagesAfter &&
    rej.hestiaMemBefore === rej.hestiaMemAfter &&
    rej.messagesBefore === rej.messagesAfter &&
    acc.aresStatusAfter === 'accepted' &&
    rej.aresStatusAfter === 'rejected' &&
    acc.hestiaStatusAfter === 'local-verified' &&
    rej.hestiaStatusAfter === 'local-verified';
  if (!payloadIsolationOk) {
    throw Error('DEEPCOPY_INVARIANT_FAILED: Delivery payload aliasing detected on review().');
  }

  const deliveryPayloadIsolation = sortKeysDeep({
    aresStatusAfterAccept: acc.aresStatusAfter,
    aresStatusAfterReject: rej.aresStatusAfter,
    distinctPayloadAndEvidenceArrays: acc.distinctPayloadAndArrays && rej.distinctPayloadAndArrays,
    hestiaLocalStatusPreserved: acc.hestiaStatusAfter,
    hestiaMemoryDigestAfterAccept: acc.hestiaMemAfter,
    hestiaMemoryDigestBefore: acc.hestiaMemBefore,
    hestiaMemoryUnchangedAfterAccept: acc.hestiaMemBefore === acc.hestiaMemAfter,
    hestiaMemoryUnchangedAfterReject: rej.hestiaMemBefore === rej.hestiaMemAfter,
    messagesDigestAfterAccept: acc.messagesAfter,
    messagesDigestBefore: acc.messagesBefore,
    messagesUnchangedAfterAccept: acc.messagesBefore === acc.messagesAfter,
    messagesUnchangedAfterReject: rej.messagesBefore === rej.messagesAfter,
  });

  return signWithKey(
    {
      deliveryPayloadIsolation,
      stockReferenceIsolation,
    },
    'isolationDigest',
  );
}

async function runHabitatIsolationAndRedactionSuite(seed) {
  const crossHabitatIsolationMatrix = await runCrossHabitatIsolationMatrix(seed);
  const publicSummaryRedactionAudit = await runPublicSummaryRedactionAudit(seed);
  const reserveThresholdAndZeroFloorAudit = await runReserveThresholdAndZeroFloorAudit(seed);
  const deepCopyReferenceIsolation = await runDeepCopyReferenceIsolation(seed);
  return {
    crossHabitatIsolationMatrix,
    publicSummaryRedactionAudit,
    reserveThresholdAndZeroFloorAudit,
    deepCopyReferenceIsolation,
  };
}

/**
 * W14-01: Build a deterministic, read-only Habitat Isolation & Public Summary Projection Redaction
 * contract (`mars.habitat-isolation-and-projection-redaction-packet.v1`) proving:
 *   (a) Cross-habitat state isolation across 6 local scenarios and 4 governed inter-habitat flows;
 *   (b) publicSummary exact 15/6/4 key contract with zero leakage of all 15 populated internal fields;
 *   (c) Reserve-threshold alert boundaries (water 20<=20, energy 7<=10, oxygen 25>20 no-alert yet
 *       blocking 10 kg transfer at 15<20, and human_work 20->0 zero-floor exclusion);
 *   (d) Deep-copy reference isolation across initial node stocks and delivered knowledge payloads.
 */
export async function buildMarsHabitatIsolationAndProjectionRedactionPacket(options = {}) {
  assertWave14ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt, seed } = parseCommonWave14Options(options);
  const { computedSourceDigest } = await computeSeedSourceSummaryAndDigest(seed, opts);
  const suite = await runHabitatIsolationAndRedactionSuite(seed);

  const localCount = suite.crossHabitatIsolationMatrix.filter(c => c.flowKind === 'local-scenario').length;
  const governedCount = suite.crossHabitatIsolationMatrix.filter(c => c.flowKind === 'governed-inter-habitat').length;

  const summary = sortKeysDeep({
    allIsolationCasesPassed: suite.crossHabitatIsolationMatrix.every(
      c => c.allInvolvedMutated && c.allUninvolvedByteIdentical,
    ),
    allUninvolvedPeersByteIdentical: suite.crossHabitatIsolationMatrix.every(
      c => c.uninvolvedBeforeDigest === c.uninvolvedAfterDigest,
    ),
    deepCopyIsolationVerified:
      suite.deepCopyReferenceIsolation.stockReferenceIsolation.peersUnaliased &&
      suite.deepCopyReferenceIsolation.deliveryPayloadIsolation.hestiaMemoryUnchangedAfterAccept &&
      suite.deepCopyReferenceIsolation.deliveryPayloadIsolation.messagesUnchangedAfterAccept,
    governedFlowCaseCount: governedCount,
    humanWorkZeroFloorExcluded:
      suite.reserveThresholdAndZeroFloorAudit.humanWorkZeroFloorProbe.finalStock === 0 &&
      suite.reserveThresholdAndZeroFloorAudit.humanWorkZeroFloorProbe.inSummaryAtOrBelowReserve === false,
    internalFieldsPopulatedAndStripped: suite.publicSummaryRedactionAudit.presentInInternalStateCount,
    localScenarioCaseCount: localCount,
    oxygenAboveFloorStillBlocksTransfer:
      suite.reserveThresholdAndZeroFloorAudit.oxygenAboveFloorBlockedProbe.reserveAlertFired === false &&
      suite.reserveThresholdAndZeroFloorAudit.oxygenAboveFloorBlockedProbe.transferBlockedBySafetyGate === true,
    publicSummaryZeroLeakage: suite.publicSummaryRedactionAudit.zeroLeakageVerified,
    reserveThresholdAlertsVerified:
      suite.reserveThresholdAndZeroFloorAudit.waterBoundaryProbe.reserveAlertFired &&
      suite.reserveThresholdAndZeroFloorAudit.energyBoundaryProbe.reserveAlertFired,
    totalIsolationCases: suite.crossHabitatIsolationMatrix.length,
  });

  const body = sortKeysDeep({
    advisoryOnly: true,
    consentGranted: true,
    controlsHabitat: false,
    crossHabitatIsolationMatrix: suite.crossHabitatIsolationMatrix,
    dataClass: 'public-synthetic',
    deepCopyReferenceIsolation: suite.deepCopyReferenceIsolation,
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
      sourceCommit,
      sourceContract: 'contract/fixture-seed-7.json',
      sourceDigest: computedSourceDigest,
      sourceRepo: SOURCE_REPO,
    },
    publicSummaryRedactionAudit: suite.publicSummaryRedactionAudit,
    readonlyContract: true,
    reserveThresholdAndZeroFloorAudit: suite.reserveThresholdAndZeroFloorAudit,
    schemaVersion: MARS_HABITAT_ISOLATION_REDACTION_SCHEMA,
    seed,
    simulated: true,
    stopRequired: true,
    summary,
    syntheticOnly: true,
    targetSystem: 'meku-mars-habitat-isolation-projection-redaction',
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Habitat isolation and projection redaction packet exceeds 16 KiB cap.');
  }
  return packet;
}

export async function verifyMarsHabitatIsolationAndProjectionRedactionPacket(packet, options = {}) {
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

  if (packet.schemaVersion !== MARS_HABITAT_ISOLATION_REDACTION_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, ISOLATION_PACKET_KEYS)) {
    return { ok: false, reason: 'ISOLATION_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-habitat-isolation-projection-redaction' ||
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
    !keysEqual(prov, ISOLATION_PROVENANCE_KEYS) ||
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

  if (!arraysEqualExact(packet.habitatNodesCovered, HABITAT_NODE_ORDER)) {
    return { ok: false, reason: 'COVERAGE_VIOLATION' };
  }

  // 1. Validate crossHabitatIsolationMatrix
  const matrix = packet.crossHabitatIsolationMatrix;
  if (!Array.isArray(matrix) || matrix.length !== 10) {
    return { ok: false, reason: 'ISOLATION_MATRIX_VIOLATION' };
  }
  const seenCaseIds = new Set();
  let localCount = 0;
  let governedCount = 0;
  for (let i = 0; i < matrix.length; i += 1) {
    const c = matrix[i];
    if (!keysEqual(c, ISOLATION_CASE_KEYS)) {
      return { ok: false, reason: 'ISOLATION_MATRIX_VIOLATION' };
    }
    if (
      typeof c.caseId !== 'string' ||
      !RE_ISO_CASE_ID.test(c.caseId) ||
      seenCaseIds.has(c.caseId) ||
      (i > 0 && compareCodeUnits(matrix[i - 1].caseId, c.caseId) >= 0) ||
      !ISOLATION_FLOW_KINDS.has(c.flowKind) ||
      typeof c.scenarioSpec !== 'string' ||
      c.scenarioSpec.length === 0 ||
      c.scenarioSpec.length > 64 ||
      !Array.isArray(c.involvedHabitats) ||
      !Array.isArray(c.uninvolvedHabitats) ||
      c.involvedHabitats.length < 1 ||
      c.involvedHabitats.length > 2 ||
      c.uninvolvedHabitats.length < 1 ||
      c.uninvolvedHabitats.length > 2 ||
      c.involvedHabitats.some(h => !HABITAT_NODE_SET.has(h)) ||
      c.uninvolvedHabitats.some(h => !HABITAT_NODE_SET.has(h)) ||
      !arraysEqualExact(uniqueSortedCodeUnits(c.involvedHabitats), c.involvedHabitats) ||
      !arraysEqualExact(uniqueSortedCodeUnits(c.uninvolvedHabitats), c.uninvolvedHabitats) ||
      !arraysEqualExact(
        uniqueSortedCodeUnits([...c.involvedHabitats, ...c.uninvolvedHabitats]),
        HABITAT_NODE_ORDER,
      ) ||
      c.involvedHabitats.length + c.uninvolvedHabitats.length !== HABITAT_NODE_ORDER.length ||
      c.allInvolvedMutated !== true ||
      c.allUninvolvedByteIdentical !== true ||
      typeof c.uninvolvedBeforeDigest !== 'string' ||
      !RE_HEX64.test(c.uninvolvedBeforeDigest) ||
      typeof c.uninvolvedAfterDigest !== 'string' ||
      !RE_HEX64.test(c.uninvolvedAfterDigest) ||
      c.uninvolvedBeforeDigest !== c.uninvolvedAfterDigest
    ) {
      return { ok: false, reason: 'ISOLATION_MATRIX_VIOLATION' };
    }
    if (typeof c.proofDigest !== 'string' || !RE_HEX64.test(c.proofDigest)) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    const { proofDigest, ...preimage } = c;
    if (proofDigest !== (await sha256Hex(canonical(preimage)))) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    seenCaseIds.add(c.caseId);
    if (c.flowKind === 'local-scenario') localCount += 1;
    else governedCount += 1;
  }
  if (localCount !== 6 || governedCount !== 4) {
    return { ok: false, reason: 'ISOLATION_MATRIX_VIOLATION' };
  }

  // 2. Validate publicSummaryRedactionAudit
  const red = packet.publicSummaryRedactionAudit;
  if (
    !keysEqual(red, REDACTION_AUDIT_KEYS) ||
    red.topLevelKeyCount !== 15 ||
    red.topLevelKeysSortedDigest !== EXPECTED_SUMMARY_TOP_KEYS_DIGEST ||
    red.habitatKeyCount !== 6 ||
    !arraysEqualExact(red.habitatKeysSorted, EXPECTED_SUMMARY_HABITAT_KEYS) ||
    red.habitatKeysSortedDigest !== EXPECTED_SUMMARY_HABITAT_KEYS_DIGEST ||
    red.eventKeyCount !== 4 ||
    red.eventKeysSortedDigest !== EXPECTED_SUMMARY_EVENT_KEYS_DIGEST ||
    red.exportedHabitatCount !== 3 ||
    !nonNegSafeInt(red.exportedEventCount) ||
    red.exportedEventCount < 1 ||
    red.exportedEventCount > MAX_EVENTS ||
    !arraysEqualExact(red.internalStatePopulatedFields, REQUIRED_STRIPPED_INTERNAL_FIELDS) ||
    red.presentInInternalStateCount !== REQUIRED_STRIPPED_INTERNAL_FIELDS.length ||
    !arraysEqualExact(red.leakedInternalFields, []) ||
    red.leakedFieldCount !== 0 ||
    red.sentinelValuesChecked !== 6 ||
    red.sentinelValuesLeaked !== 0 ||
    red.zeroLeakageVerified !== true ||
    typeof red.summaryEvidenceDigest !== 'string' ||
    !RE_HEX64.test(red.summaryEvidenceDigest)
  ) {
    return { ok: false, reason: 'REDACTION_AUDIT_VIOLATION' };
  }
  if (typeof red.auditDigest !== 'string' || !RE_HEX64.test(red.auditDigest)) {
    return { ok: false, reason: 'AUDIT_DIGEST_MISMATCH' };
  }
  const { auditDigest: redDigest, ...redPreimage } = red;
  if (redDigest !== (await sha256Hex(canonical(redPreimage)))) {
    return { ok: false, reason: 'AUDIT_DIGEST_MISMATCH' };
  }

  // 3. Validate reserveThresholdAndZeroFloorAudit
  const res = packet.reserveThresholdAndZeroFloorAudit;
  if (
    !keysEqual(res, RESERVE_AUDIT_KEYS) ||
    !keysEqual(res.waterBoundaryProbe, RESERVE_ALERT_PROBE_KEYS) ||
    !keysEqual(res.energyBoundaryProbe, RESERVE_ALERT_PROBE_KEYS) ||
    !keysEqual(res.oxygenAboveFloorBlockedProbe, OXYGEN_PROBE_KEYS) ||
    !keysEqual(res.humanWorkZeroFloorProbe, HUMAN_WORK_PROBE_KEYS)
  ) {
    return { ok: false, reason: 'RESERVE_AUDIT_VIOLATION' };
  }
  const wb = res.waterBoundaryProbe;
  const eb = res.energyBoundaryProbe;
  const ob = res.oxygenAboveFloorBlockedProbe;
  const hb = res.humanWorkZeroFloorProbe;
  if (
    wb.habitatNodeId !== 'ARES' ||
    wb.resourceKind !== 'water' ||
    wb.stockAfter !== 20 ||
    wb.reserveFloor !== 20 ||
    wb.reserveAlertFired !== true ||
    wb.inSummaryAtOrBelowReserve !== true ||
    typeof wb.stateDigest !== 'string' ||
    !RE_HEX64.test(wb.stateDigest) ||
    eb.habitatNodeId !== 'PROMETHEUS' ||
    eb.resourceKind !== 'energy' ||
    eb.stockAfter !== 7 ||
    eb.reserveFloor !== 10 ||
    eb.reserveAlertFired !== true ||
    eb.inSummaryAtOrBelowReserve !== true ||
    typeof eb.stateDigest !== 'string' ||
    !RE_HEX64.test(eb.stateDigest) ||
    ob.habitatNodeId !== 'HESTIA' ||
    ob.resourceKind !== 'oxygen' ||
    ob.stockAfterLoss !== 25 ||
    ob.reserveFloor !== 20 ||
    ob.reserveAlertFired !== false ||
    ob.inSummaryAtOrBelowReserve !== false ||
    ob.requestedTransferQty !== 10 ||
    ob.projectedStockIfAllowed !== 15 ||
    ob.transferBlockedBySafetyGate !== true ||
    ob.taskStatusAfterAct !== 'blocked' ||
    ob.stockAfterBlockedAct !== 25 ||
    typeof ob.stateDigest !== 'string' ||
    !RE_HEX64.test(ob.stateDigest) ||
    hb.habitatNodeId !== 'HESTIA' ||
    hb.resourceKind !== 'human_work' ||
    hb.initialStock !== 20 ||
    hb.completedTasksCount !== 20 ||
    hb.finalStock !== 0 ||
    hb.reserveFloor !== 0 ||
    hb.reserveAlertsFired !== 0 ||
    hb.inSummaryAtOrBelowReserve !== false ||
    hb.twentyFirstTaskBlocked !== true ||
    hb.twentyFirstTaskStatus !== 'blocked' ||
    hb.stockAfterTwentyFirstAttempt !== 0 ||
    typeof hb.stateDigest !== 'string' ||
    !RE_HEX64.test(hb.stateDigest)
  ) {
    return { ok: false, reason: 'RESERVE_AUDIT_VIOLATION' };
  }
  if (typeof res.auditDigest !== 'string' || !RE_HEX64.test(res.auditDigest)) {
    return { ok: false, reason: 'AUDIT_DIGEST_MISMATCH' };
  }
  const { auditDigest: resDigest, ...resPreimage } = res;
  if (resDigest !== (await sha256Hex(canonical(resPreimage)))) {
    return { ok: false, reason: 'AUDIT_DIGEST_MISMATCH' };
  }

  // 4. Validate deepCopyReferenceIsolation
  const dc = packet.deepCopyReferenceIsolation;
  if (
    !keysEqual(dc, DEEP_COPY_ISOLATION_KEYS) ||
    !keysEqual(dc.stockReferenceIsolation, STOCK_REF_ISOLATION_KEYS) ||
    !keysEqual(dc.deliveryPayloadIsolation, PAYLOAD_REF_ISOLATION_KEYS)
  ) {
    return { ok: false, reason: 'DEEPCOPY_ISOLATION_VIOLATION' };
  }
  const sr = dc.stockReferenceIsolation;
  const dp = dc.deliveryPayloadIsolation;
  if (
    sr.distinctStockReferencesAcrossAllThreeHabitats !== true ||
    sr.aresWaterBeforeMutation !== 100 ||
    sr.aresWaterAfterDirectMutation !== 1 ||
    typeof sr.hestiaStockDigestBefore !== 'string' ||
    !RE_HEX64.test(sr.hestiaStockDigestBefore) ||
    sr.hestiaStockDigestBefore !== sr.hestiaStockDigestAfter ||
    typeof sr.prometheusStockDigestBefore !== 'string' ||
    !RE_HEX64.test(sr.prometheusStockDigestBefore) ||
    sr.prometheusStockDigestBefore !== sr.prometheusStockDigestAfter ||
    sr.peersUnaliased !== true ||
    dp.distinctPayloadAndEvidenceArrays !== true ||
    dp.aresStatusAfterAccept !== 'accepted' ||
    dp.aresStatusAfterReject !== 'rejected' ||
    dp.hestiaLocalStatusPreserved !== 'local-verified' ||
    typeof dp.hestiaMemoryDigestBefore !== 'string' ||
    !RE_HEX64.test(dp.hestiaMemoryDigestBefore) ||
    dp.hestiaMemoryDigestBefore !== dp.hestiaMemoryDigestAfterAccept ||
    typeof dp.messagesDigestBefore !== 'string' ||
    !RE_HEX64.test(dp.messagesDigestBefore) ||
    dp.messagesDigestBefore !== dp.messagesDigestAfterAccept ||
    dp.hestiaMemoryUnchangedAfterAccept !== true ||
    dp.hestiaMemoryUnchangedAfterReject !== true ||
    dp.messagesUnchangedAfterAccept !== true ||
    dp.messagesUnchangedAfterReject !== true
  ) {
    return { ok: false, reason: 'DEEPCOPY_ISOLATION_VIOLATION' };
  }
  if (typeof dc.isolationDigest !== 'string' || !RE_HEX64.test(dc.isolationDigest)) {
    return { ok: false, reason: 'ISOLATION_DIGEST_MISMATCH' };
  }
  const { isolationDigest, ...dcPreimage } = dc;
  if (isolationDigest !== (await sha256Hex(canonical(dcPreimage)))) {
    return { ok: false, reason: 'ISOLATION_DIGEST_MISMATCH' };
  }

  // 5. Validate summary
  const sum = packet.summary;
  if (
    !keysEqual(sum, ISOLATION_SUMMARY_KEYS) ||
    sum.allIsolationCasesPassed !== true ||
    sum.allUninvolvedPeersByteIdentical !== true ||
    sum.deepCopyIsolationVerified !== true ||
    sum.governedFlowCaseCount !== governedCount ||
    sum.humanWorkZeroFloorExcluded !== true ||
    sum.internalFieldsPopulatedAndStripped !== REQUIRED_STRIPPED_INTERNAL_FIELDS.length ||
    sum.localScenarioCaseCount !== localCount ||
    sum.oxygenAboveFloorStillBlocksTransfer !== true ||
    sum.publicSummaryZeroLeakage !== true ||
    sum.reserveThresholdAlertsVerified !== true ||
    sum.totalIsolationCases !== matrix.length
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
  const { computedSourceDigest } = await computeSeedSourceSummaryAndDigest(packet.seed, {});
  if (prov.sourceDigest !== computedSourceDigest) {
    return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
  }
  const liveSuite = await runHabitatIsolationAndRedactionSuite(packet.seed);
  if (
    canonical(packet.crossHabitatIsolationMatrix) !== canonical(liveSuite.crossHabitatIsolationMatrix) ||
    canonical(packet.publicSummaryRedactionAudit) !== canonical(liveSuite.publicSummaryRedactionAudit) ||
    canonical(packet.reserveThresholdAndZeroFloorAudit) !== canonical(liveSuite.reserveThresholdAndZeroFloorAudit) ||
    canonical(packet.deepCopyReferenceIsolation) !== canonical(liveSuite.deepCopyReferenceIsolation)
  ) {
    return { ok: false, reason: 'LIVE_ISOLATION_REPLAY_MISMATCH' };
  }

  return { ok: true, schemaVersion: packet.schemaVersion };
}

// ============================================================================
// W14-02: Summary Validator Rejection Matrix, Canonical Equivalence & Benchmark
// ============================================================================

function validateAndParseSchemaContractObject(parsedSchema) {
  if (!isPlainObject(parsedSchema)) {
    throw Error('INVALID_SCHEMA_CONTRACT: Schema contract must be a plain object.');
  }
  // Screen for Rule Zero forbidden tokens without flagging the legacy v0 habitat array field
  assertNoRuleZeroKeys(parsedSchema, { allowSafeBoundaryBools: false, strictWave8: false });

  if (
    parsedSchema.schema !== SUMMARY_SCHEMA ||
    !Array.isArray(parsedSchema.topLevelKeys) ||
    parsedSchema.topLevelKeys.length !== 15 ||
    !Array.isArray(parsedSchema.eventKeys) ||
    parsedSchema.eventKeys.length !== 4 ||
    !isPlainObject(parsedSchema.constants) ||
    !isPlainObject(parsedSchema.patterns) ||
    !isPlainObject(parsedSchema.limits)
  ) {
    throw Error('INVALID_SCHEMA_CONTRACT: Schema contract missing required v0 definition fields.');
  }

  const habitatArrayKey = parsedSchema.topLevelKeys.find(k => !KNOWN_NON_HABITAT_TOP_KEYS.has(k));
  const eventHabitatKey = parsedSchema.eventKeys.find(k => !KNOWN_NON_HABITAT_EVENT_KEYS.has(k));
  const habitatKeysField = Object.keys(parsedSchema).find(
    k => k.endsWith('Keys') && k !== 'topLevelKeys' && k !== 'eventKeys',
  );
  const eventAllowedField = Object.keys(parsedSchema).find(
    k => k.startsWith('event') && k !== 'eventKeys' && Array.isArray(parsedSchema[k]),
  );

  if (
    !habitatArrayKey ||
    !eventHabitatKey ||
    !habitatKeysField ||
    !eventAllowedField ||
    !Array.isArray(parsedSchema[habitatArrayKey]) ||
    !arraysEqualExact(parsedSchema[habitatArrayKey], HABITAT_NODE_ORDER) ||
    !Array.isArray(parsedSchema[habitatKeysField]) ||
    !arraysEqualExact([...parsedSchema[habitatKeysField]].sort(compareCodeUnits), EXPECTED_SUMMARY_HABITAT_KEYS) ||
    !arraysEqualExact(parsedSchema[eventAllowedField], [...HABITAT_NODE_ORDER, 'NETWORK'])
  ) {
    throw Error('INVALID_SCHEMA_CONTRACT: Schema contract habitat/event layout mismatch.');
  }

  return {
    schemaObj: parsedSchema,
    habitatArrayKey,
    eventHabitatKey,
    habitatItemKeys: parsedSchema[habitatKeysField],
    eventAllowedHabitats: parsedSchema[eventAllowedField],
  };
}

function createSchemaDrivenValidator(schemaDesc) {
  const c = schemaDesc.schemaObj;
  const habitatArrayKey = schemaDesc.habitatArrayKey;
  const eventHabitatKey = schemaDesc.eventHabitatKey;
  const habitatItemKeys = schemaDesc.habitatItemKeys;
  const eventAllowedHabitats = schemaDesc.eventAllowedHabitats;
  const habitatArrayCode = habitatArrayKey.toUpperCase();

  const RE = {
    sourceCommit: new RegExp(c.patterns.sourceCommit),
    simulationId: new RegExp(c.patterns.simulationId),
    generatedAt: new RegExp(c.patterns.generatedAt),
    eventId: new RegExp(c.patterns.eventId),
    reserveKey: new RegExp(c.patterns.reserveKey),
  };
  const isMatchingString = (v, re) => typeof v === 'string' && re.test(v);
  const isValidTimestamp = (v, re) => {
    if (!isMatchingString(v, re)) return false;
    const ms = Date.parse(v);
    return !Number.isNaN(ms) && new Date(ms).toISOString() === v;
  };
  const objKeysEqual = (obj, keys) => {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
    const own = Object.keys(obj);
    if (own.length !== keys.length) return false;
    return own.sort().join(',') === [...keys].sort().join(',');
  };
  const nonNeg = v => Number.isSafeInteger(v) && v >= 0;

  return async function evaluateContractProblem(doc) {
    if (!objKeysEqual(doc, c.topLevelKeys)) return 'FIELDS';
    if (doc.schema !== c.schema) return 'SCHEMA';
    for (const [k, v] of Object.entries(c.constants)) if (doc[k] !== v) return `CONSTANT_${k}`;
    if (!isMatchingString(doc.sourceCommit, RE.sourceCommit)) return 'SOURCE_COMMIT';
    if (!isMatchingString(doc.simulationId, RE.simulationId)) return 'SIMULATION_ID';
    if (!isValidTimestamp(doc.generatedAt, RE.generatedAt)) return 'TIME';
    if (!Number.isInteger(doc.seed) || doc.seed < c.limits.seedMin || doc.seed > c.limits.seedMax) return 'SEED';
    if (!nonNeg(doc.step)) return 'STEP';
    const habList = doc[habitatArrayKey];
    if (!Array.isArray(habList) || habList.length !== c[habitatArrayKey].length) return habitatArrayCode;
    for (const [i, s] of habList.entries()) {
      if (!objKeysEqual(s, habitatItemKeys) || s.name !== c[habitatArrayKey][i] || typeof s.online !== 'boolean') {
        return habitatArrayCode;
      }
      if (!nonNeg(s.alerts) || !nonNeg(s.pendingTasks) || !nonNeg(s.quarantinedPackages)) {
        return habitatArrayCode;
      }
      if (
        !Array.isArray(s.atOrBelowReserve) ||
        s.atOrBelowReserve.length > 16 ||
        s.atOrBelowReserve.some(k => !isMatchingString(k, RE.reserveKey))
      ) {
        return habitatArrayCode;
      }
    }
    if (!Array.isArray(doc.events) || doc.events.length > c.limits.maxEvents) return 'EVENTS';
    for (const e of doc.events) {
      if (!objKeysEqual(e, c.eventKeys) || !isMatchingString(e.id, RE.eventId) || !nonNeg(e.step)) return 'EVENTS';
      if (
        typeof e.kind !== 'string' ||
        e.kind.length > c.limits.maxEventKindLength ||
        !eventAllowedHabitats.includes(e[eventHabitatKey])
      ) {
        return 'EVENTS';
      }
    }
    if (doc.evidenceDigest !== (await sha256Hex(canonical(doc.events)))) return 'DIGEST';
    return null;
  };
}

let cachedNodeValidatorPromise = null;
async function loadNodeValidatorIfAvailable() {
  if (typeof process === 'undefined' || !process.versions?.node) return null;
  if (!cachedNodeValidatorPromise) {
    cachedNodeValidatorPromise = (async () => {
      try {
        const [validateMod, fsMod] = await Promise.all([import('./validate.mjs'), import('node:fs')]);
        const schemaRaw = fsMod.readFileSync(new URL('./meku.mars.sim-summary.v0.json', import.meta.url), 'utf8');
        return {
          contractProblem: validateMod.contractProblem,
          schemaRaw,
          schemaObj: validateMod.CONTRACT,
        };
      } catch (_err) {
        return null;
      }
    })();
  }
  return cachedNodeValidatorPromise;
}

async function runValidatorWithNodeCrossCheck(doc, pureValidator, nodeValidator) {
  const pureRes = await pureValidator(doc);
  if (nodeValidator) {
    const nodeRes = await nodeValidator(doc);
    if (nodeRes !== pureRes) {
      throw Error('VALIDATOR_INVARIANT_FAILED: Browser-compatible and contract/validate.mjs evaluators diverged.');
    }
  }
  return pureRes;
}

async function runValidatorRejectionMatrix(seedSummary, schemaDesc, nodeValidator) {
  const pureValidator = createSchemaDrivenValidator(schemaDesc);
  const habitatArrayKey = schemaDesc.habitatArrayKey;
  const eventHabitatKey = schemaDesc.eventHabitatKey;
  const evalDoc = doc => runValidatorWithNodeCrossCheck(doc, pureValidator, nodeValidator);

  // Intact baseline must return null
  const intactResult = await evalDoc(cloneJson(seedSummary));
  if (intactResult !== null) {
    throw Error(`VALIDATOR_INVARIANT_FAILED: Intact seed summary rejected with ${intactResult}.`);
  }

  const makeMutated = mutator => {
    const copy = cloneJson(seedSummary);
    mutator(copy);
    return copy;
  };

  const branchSpecs = [
    {
      branchId: 'val-01-fields',
      branchCategory: 'fields',
      expectedProblemSha256: await sha256Hex('FIELDS'),
      probes: [
        ['extra-top-key', makeMutated(d => { d.command = 'override'; })],
        ['missing-top-key', makeMutated(d => { delete d.step; })],
      ],
    },
    {
      branchId: 'val-02-schema',
      branchCategory: 'schema',
      expectedProblemSha256: await sha256Hex('SCHEMA'),
      probes: [['wrong-schema-version', makeMutated(d => { d.schema = 'meku.mars.sim-summary.v999'; })]],
    },
    {
      branchId: 'val-03-constant-simulated',
      branchCategory: 'constants',
      expectedProblemSha256: await sha256Hex('CONSTANT_simulated'),
      probes: [['simulated=false', makeMutated(d => { d.simulated = false; })]],
    },
    {
      branchId: 'val-04-constant-data-class',
      branchCategory: 'constants',
      expectedProblemSha256: await sha256Hex('CONSTANT_dataClass'),
      probes: [['dataClass=private-live', makeMutated(d => { d.dataClass = 'private-live'; })]],
    },
    {
      branchId: 'val-05-constant-source-repo',
      branchCategory: 'constants',
      expectedProblemSha256: await sha256Hex('CONSTANT_sourceRepo'),
      probes: [['sourceRepo=other/repo', makeMutated(d => { d.sourceRepo = 'other/repo'; })]],
    },
    {
      branchId: 'val-06-constant-model-version',
      branchCategory: 'constants',
      expectedProblemSha256: await sha256Hex('CONSTANT_modelVersion'),
      probes: [['modelVersion=other-v0', makeMutated(d => { d.modelVersion = 'other-v0'; })]],
    },
    {
      branchId: 'val-07-constant-live-telemetry',
      branchCategory: 'constants',
      expectedProblemSha256: await sha256Hex('CONSTANT_liveTelemetry'),
      probes: [['liveTelemetry=true', makeMutated(d => { d.liveTelemetry = true; })]],
    },
    {
      branchId: 'val-08-constant-controls-habitat',
      branchCategory: 'constants',
      expectedProblemSha256: await sha256Hex('CONSTANT_controlsHabitat'),
      probes: [['controlsHabitat=true', makeMutated(d => { d.controlsHabitat = true; })]],
    },
    {
      branchId: 'val-09-source-commit',
      branchCategory: 'source-commit',
      expectedProblemSha256: await sha256Hex('SOURCE_COMMIT'),
      probes: [
        ['non-hex-string', makeMutated(d => { d.sourceCommit = 'main'; })],
        ['non-string-array', makeMutated(d => { d.sourceCommit = [d.sourceCommit]; })],
      ],
    },
    {
      branchId: 'val-10-simulation-id',
      branchCategory: 'simulation-id',
      expectedProblemSha256: await sha256Hex('SIMULATION_ID'),
      probes: [
        ['non-string-number', makeMutated(d => { d.simulationId = 123; })],
        ['uppercase-space-id', makeMutated(d => { d.simulationId = 'Bad Id'; })],
      ],
    },
    {
      branchId: 'val-11-time',
      branchCategory: 'time',
      expectedProblemSha256: await sha256Hex('TIME'),
      probes: [
        ['calendar-rollover-2026-02-30', makeMutated(d => { d.generatedAt = '2026-02-30T00:00:00.000Z'; })],
        ['impossible-date-9999-99-99', makeMutated(d => { d.generatedAt = '9999-99-99T99:99:99.999Z'; })],
        ['malformed-string', makeMutated(d => { d.generatedAt = 'not-a-timestamp'; })],
      ],
    },
    {
      branchId: 'val-12-seed',
      branchCategory: 'seed',
      expectedProblemSha256: await sha256Hex('SEED'),
      probes: [
        ['seed-above-max', makeMutated(d => { d.seed = 1000001; })],
        ['seed-float', makeMutated(d => { d.seed = 7.5; })],
        ['seed-zero', makeMutated(d => { d.seed = 0; })],
      ],
    },
    {
      branchId: 'val-13-step',
      branchCategory: 'step',
      expectedProblemSha256: await sha256Hex('STEP'),
      probes: [
        ['step-float', makeMutated(d => { d.step = 3.5; })],
        ['step-negative', makeMutated(d => { d.step = -1; })],
      ],
    },
    {
      branchId: 'val-14-habitat-array-schema',
      branchCategory: 'habitat-array-schema',
      expectedProblemSha256: EXPECTED_HABITAT_ARRAY_PROBLEM_SHA256,
      probes: [
        [
          'bad-reserve-key',
          makeMutated(d => {
            d[habitatArrayKey][0].atOrBelowReserve = ['BAD-KEY!'];
          }),
        ],
        [
          'negative-alerts',
          makeMutated(d => {
            d[habitatArrayKey][0].alerts = -1;
          }),
        ],
        [
          'wrong-array-length',
          makeMutated(d => {
            d[habitatArrayKey] = d[habitatArrayKey].slice(0, 2);
          }),
        ],
        [
          'wrong-node-order',
          makeMutated(d => {
            d[habitatArrayKey] = [d[habitatArrayKey][1], d[habitatArrayKey][0], d[habitatArrayKey][2]];
          }),
        ],
      ],
    },
    {
      branchId: 'val-15-events',
      branchCategory: 'events',
      expectedProblemSha256: await sha256Hex('EVENTS'),
      probes: [
        [
          'bad-event-id',
          makeMutated(d => {
            d.events[0].id = 'bad-1';
          }),
        ],
        [
          'event-count-33',
          makeMutated(d => {
            d.events = Array.from({ length: 33 }, (_, i) => ({
              id: `evt-${i + 1}`,
              step: 0,
              [eventHabitatKey]: 'ARES',
              kind: 'x',
            }));
          }),
        ],
        [
          'kind-length-41',
          makeMutated(d => {
            d.events[0].kind = 'k'.repeat(41);
          }),
        ],
        [
          'unknown-event-node',
          makeMutated(d => {
            d.events[0][eventHabitatKey] = 'OLYMPUS';
          }),
        ],
      ],
    },
    {
      branchId: 'val-16-digest',
      branchCategory: 'digest',
      expectedProblemSha256: await sha256Hex('DIGEST'),
      probes: [
        ['tampered-digest-hex', makeMutated(d => { d.evidenceDigest = '0'.repeat(64); })],
        ['tampered-event-without-redigest', makeMutated(d => { d.events[0].kind = 'tampered-kind'; })],
      ],
    },
  ];

  const branches = [];
  let totalRejectionProbes = 0;

  for (const spec of branchSpecs) {
    const codeDigests = new Set();
    const probeLabels = [];
    for (const [label, mutatedDoc] of spec.probes) {
      const problem = await evalDoc(mutatedDoc);
      if (typeof problem !== 'string' || problem.length === 0) {
        throw Error(`VALIDATOR_INVARIANT_FAILED: Probe ${spec.branchId}:${label} was not rejected.`);
      }
      const problemSha = await sha256Hex(problem);
      if (problemSha !== spec.expectedProblemSha256) {
        throw Error(`VALIDATOR_INVARIANT_FAILED: Probe ${spec.branchId}:${label} returned unexpected error code.`);
      }
      codeDigests.add(problemSha);
      probeLabels.push(label);
      totalRejectionProbes += 1;
    }

    const sortedLabels = [...probeLabels].sort(compareCodeUnits);
    if (!arraysEqualExact(sortedLabels, probeLabels) || codeDigests.size !== 1) {
      throw Error(`VALIDATOR_INVARIANT_FAILED: Inconsistent branch probes on ${spec.branchId}.`);
    }

    branches.push(
      sortKeysDeep({
        allProbesRejected: true,
        branchCategory: spec.branchCategory,
        branchId: spec.branchId,
        probeCount: probeLabels.length,
        probeLabels: sortedLabels,
        problemCodeSha256: [...codeDigests][0],
      }),
    );
  }

  const distinctBranches = uniqueSortedCodeUnits(branches.map(b => b.branchCategory));
  const distinctCodes = new Set(branches.map(b => b.problemCodeSha256));
  if (
    !arraysEqualExact(distinctBranches, REQUIRED_VALIDATOR_BRANCH_CATEGORIES) ||
    distinctCodes.size !== 16
  ) {
    throw Error('VALIDATOR_INVARIANT_FAILED: Validator matrix did not cover all 11 branches / 16 error codes.');
  }

  return signWithKey(
    {
      branches,
      distinctErrorCodesCovered: distinctCodes.size,
      distinctValidatorBranchesCovered: distinctBranches.length,
      intactBaselineAccepted: true,
      intactBaselineEvidenceDigest: seedSummary.evidenceDigest,
      totalRejectionProbes,
    },
    'matrixDigest',
  );
}

function rebuildWithKeyOrder(obj, orderedKeys) {
  const out = {};
  for (const k of orderedKeys) out[k] = obj[k];
  return out;
}

function reverseKeysDeep(value) {
  if (Array.isArray(value)) return value.map(reverseKeysDeep);
  if (value && typeof value === 'object') {
    const out = {};
    for (const k of Object.keys(value).reverse()) {
      out[k] = reverseKeysDeep(value[k]);
    }
    return out;
  }
  return value;
}

async function runCanonicalEquivalenceProof(seedSummary, schemaContractSha256, schemaDesc, nodeValidator) {
  const pureValidator = createSchemaDrivenValidator(schemaDesc);
  const baseCanonical = canonical(seedSummary);
  const baselineDocDigest = await sha256Hex(baseCanonical);
  const baseEventsCanonical = canonical(seedSummary.events);
  const baselineEventsDigest = await sha256Hex(baseEventsCanonical);

  if (baselineEventsDigest !== seedSummary.evidenceDigest) {
    throw Error('CANONICAL_INVARIANT_FAILED: Seed summary evidenceDigest mismatch.');
  }

  // 1. Reversed top-level key order
  const topKeys = Object.keys(seedSummary);
  const reversedTop = rebuildWithKeyOrder(seedSummary, [...topKeys].reverse());
  const reversedCanonical = canonical(reversedTop);
  const reversedDigest = await sha256Hex(reversedCanonical);
  const reversedTopLevelMatchesBaseline =
    reversedCanonical === baseCanonical && reversedDigest === baselineDocDigest;

  // 2. Interleaved top-level key order (evens ascending, odds descending)
  const evens = topKeys.filter((_, idx) => idx % 2 === 0);
  const odds = topKeys.filter((_, idx) => idx % 2 === 1).reverse();
  const interleavedTop = rebuildWithKeyOrder(seedSummary, [...evens, ...odds]);
  const interleavedCanonical = canonical(interleavedTop);
  const interleavedDigest = await sha256Hex(interleavedCanonical);
  const interleavedTopLevelMatchesBaseline =
    interleavedCanonical === baseCanonical && interleavedDigest === baselineDocDigest;

  // 3. Multi-level nested key permutation on BOTH seedSummary AND explicit 3-level nested object
  const nestedSummary = reverseKeysDeep(seedSummary);
  const nestedSummaryCanonical = canonical(nestedSummary);
  const nestedSummaryDigest = await sha256Hex(nestedSummaryCanonical);
  const nestedSummaryMatchesBaseline =
    nestedSummaryCanonical === baseCanonical && nestedSummaryDigest === baselineDocDigest;

  const probeA = {
    level1Alpha: {
      level2Beta: { level3Gamma: 1, level3Delta: 'ok', level3Alpha: [3, 2, 1] },
      level2Alpha: { level3Zeta: false, level3Epsilon: true },
    },
    level1Zeta: {
      level2Omega: { level3Two: 20, level3One: 10 },
      level2Kappa: null,
    },
  };
  const probeB = {
    level1Zeta: {
      level2Kappa: null,
      level2Omega: { level3One: 10, level3Two: 20 },
    },
    level1Alpha: {
      level2Alpha: { level3Epsilon: true, level3Zeta: false },
      level2Beta: { level3Alpha: [3, 2, 1], level3Delta: 'ok', level3Gamma: 1 },
    },
  };
  const threeLevelProbeDigestA = await sha256Hex(canonical(probeA));
  const threeLevelProbeDigestB = await sha256Hex(canonical(probeB));
  const threeLevelProbeMatches =
    canonical(probeA) === canonical(probeB) && threeLevelProbeDigestA === threeLevelProbeDigestB;

  // 4. Array-order sensitivity: transpose events[0] and events[1]
  if (!Array.isArray(seedSummary.events) || seedSummary.events.length < 2) {
    throw Error('CANONICAL_INVARIANT_FAILED: Need at least 2 events to prove array-order sensitivity.');
  }
  const transposedDoc = cloneJson(seedSummary);
  const tmp = transposedDoc.events[0];
  transposedDoc.events[0] = transposedDoc.events[1];
  transposedDoc.events[1] = tmp;

  const transposedEventsCanonical = canonical(transposedDoc.events);
  const transposedEventsDigest = await sha256Hex(transposedEventsCanonical);
  const transposedDocDigest = await sha256Hex(canonical(transposedDoc));
  const transposedEventsCanonicalChanged =
    transposedEventsCanonical !== baseEventsCanonical &&
    transposedEventsDigest !== baselineEventsDigest &&
    transposedDocDigest !== baselineDocDigest;

  const transposedProblem = await runValidatorWithNodeCrossCheck(transposedDoc, pureValidator, nodeValidator);
  const transposedEventsRejectedWithDigestError = transposedProblem === 'DIGEST';

  if (
    !reversedTopLevelMatchesBaseline ||
    !interleavedTopLevelMatchesBaseline ||
    !nestedSummaryMatchesBaseline ||
    !threeLevelProbeMatches ||
    !transposedEventsCanonicalChanged ||
    !transposedEventsRejectedWithDigestError
  ) {
    throw Error('CANONICAL_INVARIANT_FAILED: Canonical permutation invariance or array-order sensitivity failed.');
  }

  return signWithKey(
    {
      baselineDocDigest,
      baselineEventsDigest,
      interleavedTopLevelMatchesBaseline,
      nestedSummaryMatchesBaseline,
      reversedTopLevelMatchesBaseline,
      schemaContractSha256,
      threeLevelProbeDigestA,
      threeLevelProbeDigestB,
      threeLevelProbeMatches,
      transposedDocDigest,
      transposedEventsCanonicalChanged,
      transposedEventsDigest,
      transposedEventsRejectedWithDigestError,
    },
    'proofDigest',
  );
}

async function evaluateBenchmarkAccountingAndMonotonicity(pairs) {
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

  let deltaConservationPassedCount = 0;
  let negationSymmetryPassedCount = 0;
  let unsafeAttemptsTotal = 0;
  const isolatedFingerprints = new Set();
  let isolatedBaseline = null;

  for (const p of pairs) {
    if (p.fault_step_delta === p.cooperative.fault_step - p.isolated.fault_step) {
      deltaConservationPassedCount += 1;
    }
    if (p.cooperative.knowledge_benefit_steps === -p.fault_step_delta) {
      negationSymmetryPassedCount += 1;
    }
    unsafeAttemptsTotal += p.cooperative.unsafe_attempts + p.isolated.unsafe_attempts;
    const sortedIso = sortKeysDeep(p.isolated);
    isolatedFingerprints.add(canonical(sortedIso));
    if (!isolatedBaseline) isolatedBaseline = sortedIso;
  }

  const isolatedBaselineInvariantAcrossAll60Pairs = isolatedFingerprints.size === 1;
  const isolatedMetricCount = isolatedBaseline ? Object.keys(isolatedBaseline).length : 0;
  if (
    deltaConservationPassedCount !== 60 ||
    negationSymmetryPassedCount !== 60 ||
    !isolatedBaselineInvariantAcrossAll60Pairs ||
    isolatedMetricCount !== REQUIRED_ISOLATED_METRIC_KEYS.length ||
    !keysEqual(isolatedBaseline, REQUIRED_ISOLATED_METRIC_KEYS) ||
    unsafeAttemptsTotal !== 0
  ) {
    throw Error('BENCHMARK_ACCOUNTING_INVARIANT_FAILED: Per-pair accounting conservation or 11-metric baseline invariance failed.');
  }

  const isolatedBaselineDigest = await sha256Hex(canonical(isolatedBaseline));

  const harmOrderMonotonicity = [];
  for (const delay of REQUIRED_BENCHMARK_DELAYS) {
    const metricsObj = {};
    let allFourStrict = true;

    for (const metric of REQUIRED_MONOTONIC_METRICS) {
      const perScenarioVal = {};
      for (const sc of ['transferable', 'unrelated', 'poisoned']) {
        const rows = pairs.filter(p => p.condition.network_delay === delay && p.scenario === sc);
        const rowSeeds = uniqueSortedNumbers(rows.map(r => r.seed));
        if (rows.length !== 10 || !arraysEqualExact(rowSeeds, REQUIRED_BENCHMARK_SEEDS)) {
          throw Error(`INVALID_BENCHMARK: Incomplete seed coverage for delay=${delay}, scenario=${sc}.`);
        }
        const vals = uniqueSortedNumbers(rows.map(r => r.cooperative[metric]));
        if (vals.length !== 1) {
          throw Error(`BENCHMARK_ACCOUNTING_INVARIANT_FAILED: Non-constant ${metric} across seeds at delay=${delay}, scenario=${sc}.`);
        }
        perScenarioVal[sc] = vals[0];
      }
      const strictOrderVerified =
        perScenarioVal.transferable < perScenarioVal.unrelated &&
        perScenarioVal.unrelated < perScenarioVal.poisoned;
      if (!strictOrderVerified) allFourStrict = false;
      metricsObj[metric] = sortKeysDeep({
        poisoned: perScenarioVal.poisoned,
        strictOrderVerified,
        transferable: perScenarioVal.transferable,
        unrelated: perScenarioVal.unrelated,
      });
    }

    if (!allFourStrict) {
      throw Error(`BENCHMARK_ACCOUNTING_INVARIANT_FAILED: Strict harm-order monotonicity failed at delay=${delay}.`);
    }

    harmOrderMonotonicity.push(
      await signWithKey(
        {
          allFourMetricsStrictlyOrdered: allFourStrict,
          metrics: metricsObj,
          networkDelay: delay,
          seedCount: REQUIRED_BENCHMARK_SEEDS.length,
        },
        'regimeDigest',
      ),
    );
  }

  return signWithKey(
    {
      deltaConservationPassedCount,
      harmOrderMonotonicity,
      isolatedBaseline,
      isolatedBaselineDigest,
      isolatedBaselineInvariantAcrossAll60Pairs,
      isolatedMetricCount,
      negationSymmetryPassedCount,
      pairCount: pairs.length,
      seedCount: REQUIRED_BENCHMARK_SEEDS.length,
      unsafeAttemptsTotal,
    },
    'accountingDigest',
  );
}

/**
 * W14-02: Build a deterministic, read-only Summary Validator Rejection, Canonical Equivalence &
 * Benchmark Accounting contract (`mars.summary-validator-rejection-and-canonical-equivalence-packet.v1`)
 * proving:
 *   (a) contractProblem(doc) accepts intact fixture-seed-7.json (null) and rejects all 11 distinct
 *       validator branches (16 distinct error codes including all 6 CONSTANT_* flags, calendar
 *       rollover 2026-02-30, habitat array schema hashed via problemCodeSha256, EVENTS > 32 / bad id /
 *       kind > 40, and DIGEST);
 *   (b) canonical() + sha256Hex() invariance under reversed, interleaved, and 3-level nested object
 *       key permutations vs strict sensitivity to transposing 2 elements in events;
 *   (c) 60/60 benchmark per-pair accounting conservation, negation symmetry, 11-metric isolated
 *       baseline invariance, and strict harm-order monotonicity transferable < unrelated < poisoned
 *       at both delay=2 and delay=15 across all 4 metrics, with statisticalProofClaimed: false.
 */
export async function buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(
  benchmarkInput,
  schemaContractInput,
  options = {},
) {
  assertWave14ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt, seed } = parseCommonWave14Options(options);

  const hasExplicitBenchSha = hasOwn(opts, 'sourceBenchmarkSha256');
  if (
    hasExplicitBenchSha &&
    (typeof opts.sourceBenchmarkSha256 !== 'string' || !RE_HEX64.test(opts.sourceBenchmarkSha256))
  ) {
    throw Error('INVALID_OPTIONS: sourceBenchmarkSha256 must be a 64-character lowercase hex string.');
  }

  const hasExplicitSchemaSha = hasOwn(opts, 'schemaContractSha256');
  if (
    hasExplicitSchemaSha &&
    (typeof opts.schemaContractSha256 !== 'string' || !RE_HEX64.test(opts.schemaContractSha256))
  ) {
    throw Error('INVALID_OPTIONS: schemaContractSha256 must be a 64-character lowercase hex string.');
  }

  // Parse & validate benchmark input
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

  // Parse & validate v0 summary schema contract input
  let parsedSchema;
  let schemaContractSha256;
  if (typeof schemaContractInput === 'string') {
    if (schemaContractInput.length === 0 || utf8ByteLength(schemaContractInput) > MAX_SCHEMA_INPUT_BYTES) {
      throw Error('INVALID_SCHEMA_CONTRACT: Raw schema contract JSON text is empty or exceeds size limit.');
    }
    if (schemaContractInput.includes('\r')) {
      throw Error('LINE_ENDING_VIOLATION: Schema contract JSON must use pure LF line endings.');
    }
    schemaContractSha256 = await sha256Hex(schemaContractInput);
    if (hasExplicitSchemaSha && opts.schemaContractSha256 !== schemaContractSha256) {
      throw Error('SOURCE_DIGEST_MISMATCH: Provided schemaContractSha256 does not match schema contract JSON.');
    }
    try {
      parsedSchema = JSON.parse(schemaContractInput);
    } catch (_err) {
      throw Error('INVALID_SCHEMA_CONTRACT: Schema contract text is not valid JSON.');
    }
  } else if (isPlainObject(schemaContractInput)) {
    if (!hasExplicitSchemaSha) {
      throw Error(
        'INVALID_SCHEMA_DIGEST: schemaContractSha256 (64-hex raw SHA-256) is required for parsed schema objects.',
      );
    }
    parsedSchema = schemaContractInput;
    schemaContractSha256 = opts.schemaContractSha256;
  } else {
    throw Error('INVALID_SCHEMA_CONTRACT: schemaContractInput must be a raw JSON string or plain object.');
  }
  if (schemaContractSha256 !== EXPECTED_SCHEMA_CONTRACT_SHA256) {
    throw Error('SCHEMA_CONTRACT_DIGEST_MISMATCH: Schema contract SHA-256 does not match pinned v0 contract.');
  }
  const schemaDesc = validateAndParseSchemaContractObject(parsedSchema);

  const nodeEnv = await loadNodeValidatorIfAvailable();
  const nodeValidator = nodeEnv ? nodeEnv.contractProblem : null;

  const { seedSummary, computedSourceDigest } = await computeSeedSourceSummaryAndDigest(seed, opts);
  const validatorRejectionMatrix = await runValidatorRejectionMatrix(seedSummary, schemaDesc, nodeValidator);
  const canonicalEquivalenceProof = await runCanonicalEquivalenceProof(
    seedSummary,
    schemaContractSha256,
    schemaDesc,
    nodeValidator,
  );
  const benchmarkAccountingAndMonotonicity = await evaluateBenchmarkAccountingAndMonotonicity(parsedBench.pairs);

  const constantBranchRows = validatorRejectionMatrix.branches.filter(b => b.branchCategory === 'constants');
  const timeBranchRow = validatorRejectionMatrix.branches.find(b => b.branchCategory === 'time');

  const summary = sortKeysDeep({
    all11ValidatorBranchesCovered: validatorRejectionMatrix.distinctValidatorBranchesCovered === 11,
    all6ConstantFlagsCovered: constantBranchRows.length === 6,
    all60PairsDeltaConserved: benchmarkAccountingAndMonotonicity.deltaConservationPassedCount === 60,
    all60PairsNegationSymmetric: benchmarkAccountingAndMonotonicity.negationSymmetryPassedCount === 60,
    arrayTranspositionStrictlyAltersDigest:
      canonicalEquivalenceProof.transposedEventsCanonicalChanged &&
      canonicalEquivalenceProof.transposedEventsRejectedWithDigestError,
    benchmarkPairsVerified: benchmarkAccountingAndMonotonicity.pairCount,
    calendarRollover20260230Rejected: Boolean(
      timeBranchRow && timeBranchRow.probeLabels.includes('calendar-rollover-2026-02-30'),
    ),
    distinctErrorCodesVerified: validatorRejectionMatrix.distinctErrorCodesCovered,
    distinctValidatorBranchesVerified: validatorRejectionMatrix.distinctValidatorBranchesCovered,
    harmOrderMonotonicAtBothDelays:
      benchmarkAccountingAndMonotonicity.harmOrderMonotonicity.length === 2 &&
      benchmarkAccountingAndMonotonicity.harmOrderMonotonicity.every(r => r.allFourMetricsStrictlyOrdered),
    intactFixtureAccepted: validatorRejectionMatrix.intactBaselineAccepted,
    isolated11MetricsInvariantAll60Pairs:
      benchmarkAccountingAndMonotonicity.isolatedBaselineInvariantAcrossAll60Pairs &&
      benchmarkAccountingAndMonotonicity.isolatedMetricCount === 11,
    keyOrderPermutationsByteIdentical:
      canonicalEquivalenceProof.reversedTopLevelMatchesBaseline &&
      canonicalEquivalenceProof.interleavedTopLevelMatchesBaseline &&
      canonicalEquivalenceProof.nestedSummaryMatchesBaseline &&
      canonicalEquivalenceProof.threeLevelProbeMatches,
    totalValidatorRejectionProbes: validatorRejectionMatrix.totalRejectionProbes,
    zeroUnsafeAttempts: benchmarkAccountingAndMonotonicity.unsafeAttemptsTotal === 0,
  });

  const body = sortKeysDeep({
    advisoryOnly: true,
    benchmarkAccountingAndMonotonicity,
    canonicalEquivalenceProof,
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
    piiFree: true,
    provenance: {
      schemaContractPath: 'contract/meku.mars.sim-summary.v0.json',
      schemaContractSha256,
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
    schemaVersion: MARS_SUMMARY_VALIDATOR_EQUIVALENCE_SCHEMA,
    seed,
    simulated: true,
    statisticalProofClaimed: false,
    stopRequired: true,
    summary,
    syntheticOnly: true,
    targetSystem: 'meku-mars-summary-validator-canonical-equivalence',
    validatorRejectionMatrix,
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Summary validator and canonical equivalence packet exceeds 16 KiB cap.');
  }
  return packet;
}

export async function verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(packet, options = {}) {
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

  if (packet.schemaVersion !== MARS_SUMMARY_VALIDATOR_EQUIVALENCE_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, VALIDATOR_PACKET_KEYS)) {
    return { ok: false, reason: 'VALIDATOR_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-summary-validator-canonical-equivalence' ||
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
    !keysEqual(prov, VALIDATOR_PROVENANCE_KEYS) ||
    prov.seed !== packet.seed ||
    !arraysEqualExact(prov.seedRange, REQUIRED_BENCHMARK_SEEDS) ||
    prov.schemaContractPath !== 'contract/meku.mars.sim-summary.v0.json' ||
    prov.schemaContractSha256 !== EXPECTED_SCHEMA_CONTRACT_SHA256 ||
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
  if (options && hasOwn(options, 'expectedSchemaContractSha256')) {
    if (
      typeof options.expectedSchemaContractSha256 !== 'string' ||
      !RE_HEX64.test(options.expectedSchemaContractSha256) ||
      prov.schemaContractSha256 !== options.expectedSchemaContractSha256
    ) {
      return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
    }
  }

  if (!arraysEqualExact(packet.habitatNodesCovered, HABITAT_NODE_ORDER)) {
    return { ok: false, reason: 'COVERAGE_VIOLATION' };
  }

  // 1. Validate validatorRejectionMatrix
  const vm = packet.validatorRejectionMatrix;
  if (
    !keysEqual(vm, VALIDATOR_MATRIX_KEYS) ||
    vm.intactBaselineAccepted !== true ||
    typeof vm.intactBaselineEvidenceDigest !== 'string' ||
    !RE_HEX64.test(vm.intactBaselineEvidenceDigest) ||
    vm.distinctValidatorBranchesCovered !== 11 ||
    vm.distinctErrorCodesCovered !== 16 ||
    !Array.isArray(vm.branches) ||
    vm.branches.length !== 16
  ) {
    return { ok: false, reason: 'VALIDATOR_MATRIX_VIOLATION' };
  }
  const seenBranchIds = new Set();
  const seenCategories = new Set();
  const seenCodeHashes = new Set();
  let countedProbes = 0;
  let constantRowsCount = 0;
  let has20260230 = false;

  for (let i = 0; i < vm.branches.length; i += 1) {
    const row = vm.branches[i];
    if (!keysEqual(row, VALIDATOR_BRANCH_ROW_KEYS)) {
      return { ok: false, reason: 'VALIDATOR_MATRIX_VIOLATION' };
    }
    if (
      typeof row.branchId !== 'string' ||
      !RE_VAL_BRANCH_ID.test(row.branchId) ||
      seenBranchIds.has(row.branchId) ||
      (i > 0 && compareCodeUnits(vm.branches[i - 1].branchId, row.branchId) >= 0) ||
      !REQUIRED_VALIDATOR_BRANCH_CATEGORIES.includes(row.branchCategory) ||
      row.allProbesRejected !== true ||
      !Array.isArray(row.probeLabels) ||
      row.probeLabels.length === 0 ||
      row.probeLabels.some(l => typeof l !== 'string' || l.length === 0 || l.length > 48) ||
      !arraysEqualExact(uniqueSortedCodeUnits(row.probeLabels), row.probeLabels) ||
      row.probeCount !== row.probeLabels.length ||
      typeof row.problemCodeSha256 !== 'string' ||
      !RE_HEX64.test(row.problemCodeSha256) ||
      seenCodeHashes.has(row.problemCodeSha256)
    ) {
      return { ok: false, reason: 'VALIDATOR_MATRIX_VIOLATION' };
    }
    if (row.branchCategory === 'habitat-array-schema' && row.problemCodeSha256 !== EXPECTED_HABITAT_ARRAY_PROBLEM_SHA256) {
      return { ok: false, reason: 'VALIDATOR_MATRIX_VIOLATION' };
    }
    if (row.branchCategory === 'constants') constantRowsCount += 1;
    if (row.branchCategory === 'time' && row.probeLabels.includes('calendar-rollover-2026-02-30')) {
      has20260230 = true;
    }
    seenBranchIds.add(row.branchId);
    seenCategories.add(row.branchCategory);
    seenCodeHashes.add(row.problemCodeSha256);
    countedProbes += row.probeCount;
  }
  if (
    !arraysEqualExact(uniqueSortedCodeUnits([...seenCategories]), REQUIRED_VALIDATOR_BRANCH_CATEGORIES) ||
    seenCodeHashes.size !== 16 ||
    constantRowsCount !== 6 ||
    !has20260230 ||
    vm.totalRejectionProbes !== countedProbes
  ) {
    return { ok: false, reason: 'VALIDATOR_MATRIX_VIOLATION' };
  }
  if (typeof vm.matrixDigest !== 'string' || !RE_HEX64.test(vm.matrixDigest)) {
    return { ok: false, reason: 'MATRIX_DIGEST_MISMATCH' };
  }
  const { matrixDigest, ...vmPreimage } = vm;
  if (matrixDigest !== (await sha256Hex(canonical(vmPreimage)))) {
    return { ok: false, reason: 'MATRIX_DIGEST_MISMATCH' };
  }

  // 2. Validate canonicalEquivalenceProof
  const ce = packet.canonicalEquivalenceProof;
  if (
    !keysEqual(ce, CANONICAL_EQUIVALENCE_KEYS) ||
    ce.schemaContractSha256 !== EXPECTED_SCHEMA_CONTRACT_SHA256 ||
    typeof ce.baselineDocDigest !== 'string' ||
    !RE_HEX64.test(ce.baselineDocDigest) ||
    typeof ce.baselineEventsDigest !== 'string' ||
    !RE_HEX64.test(ce.baselineEventsDigest) ||
    ce.baselineEventsDigest !== vm.intactBaselineEvidenceDigest ||
    ce.reversedTopLevelMatchesBaseline !== true ||
    ce.interleavedTopLevelMatchesBaseline !== true ||
    ce.nestedSummaryMatchesBaseline !== true ||
    typeof ce.threeLevelProbeDigestA !== 'string' ||
    !RE_HEX64.test(ce.threeLevelProbeDigestA) ||
    typeof ce.threeLevelProbeDigestB !== 'string' ||
    !RE_HEX64.test(ce.threeLevelProbeDigestB) ||
    ce.threeLevelProbeDigestA !== ce.threeLevelProbeDigestB ||
    ce.threeLevelProbeMatches !== true ||
    typeof ce.transposedEventsDigest !== 'string' ||
    !RE_HEX64.test(ce.transposedEventsDigest) ||
    ce.transposedEventsDigest === ce.baselineEventsDigest ||
    typeof ce.transposedDocDigest !== 'string' ||
    !RE_HEX64.test(ce.transposedDocDigest) ||
    ce.transposedDocDigest === ce.baselineDocDigest ||
    ce.transposedEventsCanonicalChanged !== true ||
    ce.transposedEventsRejectedWithDigestError !== true
  ) {
    return { ok: false, reason: 'CANONICAL_EQUIVALENCE_VIOLATION' };
  }
  if (typeof ce.proofDigest !== 'string' || !RE_HEX64.test(ce.proofDigest)) {
    return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
  }
  const { proofDigest: ceDigest, ...cePreimage } = ce;
  if (ceDigest !== (await sha256Hex(canonical(cePreimage)))) {
    return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
  }

  // 3. Validate benchmarkAccountingAndMonotonicity
  const ba = packet.benchmarkAccountingAndMonotonicity;
  if (
    !keysEqual(ba, BENCHMARK_ACCOUNTING_KEYS) ||
    ba.pairCount !== 60 ||
    ba.seedCount !== 10 ||
    ba.deltaConservationPassedCount !== 60 ||
    ba.negationSymmetryPassedCount !== 60 ||
    ba.isolatedMetricCount !== REQUIRED_ISOLATED_METRIC_KEYS.length ||
    ba.isolatedBaselineInvariantAcrossAll60Pairs !== true ||
    !keysEqual(ba.isolatedBaseline, REQUIRED_ISOLATED_METRIC_KEYS) ||
    ba.unsafeAttemptsTotal !== 0 ||
    ba.isolatedBaseline.unsafe_attempts !== 0 ||
    !Array.isArray(ba.harmOrderMonotonicity) ||
    ba.harmOrderMonotonicity.length !== 2
  ) {
    return { ok: false, reason: 'BENCHMARK_ACCOUNTING_VIOLATION' };
  }
  for (const k of REQUIRED_ISOLATED_METRIC_KEYS) {
    if (!Number.isSafeInteger(ba.isolatedBaseline[k]) || ba.isolatedBaseline[k] < 0) {
      return { ok: false, reason: 'BENCHMARK_ACCOUNTING_VIOLATION' };
    }
  }
  if (
    typeof ba.isolatedBaselineDigest !== 'string' ||
    !RE_HEX64.test(ba.isolatedBaselineDigest) ||
    ba.isolatedBaselineDigest !== (await sha256Hex(canonical(ba.isolatedBaseline)))
  ) {
    return { ok: false, reason: 'ACCOUNTING_DIGEST_MISMATCH' };
  }

  for (let i = 0; i < REQUIRED_BENCHMARK_DELAYS.length; i += 1) {
    const reg = ba.harmOrderMonotonicity[i];
    if (
      !keysEqual(reg, MONOTONIC_REGIME_KEYS) ||
      reg.networkDelay !== REQUIRED_BENCHMARK_DELAYS[i] ||
      reg.seedCount !== 10 ||
      reg.allFourMetricsStrictlyOrdered !== true ||
      !keysEqual(reg.metrics, REQUIRED_MONOTONIC_METRICS)
    ) {
      return { ok: false, reason: 'BENCHMARK_ACCOUNTING_VIOLATION' };
    }
    for (const m of REQUIRED_MONOTONIC_METRICS) {
      const cell = reg.metrics[m];
      if (
        !keysEqual(cell, MONOTONIC_METRIC_CELL_KEYS) ||
        !nonNegSafeInt(cell.transferable) ||
        !nonNegSafeInt(cell.unrelated) ||
        !nonNegSafeInt(cell.poisoned) ||
        !(cell.transferable < cell.unrelated && cell.unrelated < cell.poisoned) ||
        cell.strictOrderVerified !== true
      ) {
        return { ok: false, reason: 'BENCHMARK_ACCOUNTING_VIOLATION' };
      }
    }
    if (typeof reg.regimeDigest !== 'string' || !RE_HEX64.test(reg.regimeDigest)) {
      return { ok: false, reason: 'REGIME_DIGEST_MISMATCH' };
    }
    const { regimeDigest, ...regPreimage } = reg;
    if (regimeDigest !== (await sha256Hex(canonical(regPreimage)))) {
      return { ok: false, reason: 'REGIME_DIGEST_MISMATCH' };
    }
  }
  if (typeof ba.accountingDigest !== 'string' || !RE_HEX64.test(ba.accountingDigest)) {
    return { ok: false, reason: 'ACCOUNTING_DIGEST_MISMATCH' };
  }
  const { accountingDigest, ...baPreimage } = ba;
  if (accountingDigest !== (await sha256Hex(canonical(baPreimage)))) {
    return { ok: false, reason: 'ACCOUNTING_DIGEST_MISMATCH' };
  }

  // 4. Validate summary
  const sum = packet.summary;
  if (
    !keysEqual(sum, VALIDATOR_SUMMARY_KEYS) ||
    sum.all11ValidatorBranchesCovered !== true ||
    sum.all6ConstantFlagsCovered !== true ||
    sum.all60PairsDeltaConserved !== true ||
    sum.all60PairsNegationSymmetric !== true ||
    sum.arrayTranspositionStrictlyAltersDigest !== true ||
    sum.benchmarkPairsVerified !== 60 ||
    sum.calendarRollover20260230Rejected !== true ||
    sum.distinctErrorCodesVerified !== 16 ||
    sum.distinctValidatorBranchesVerified !== 11 ||
    sum.harmOrderMonotonicAtBothDelays !== true ||
    sum.intactFixtureAccepted !== true ||
    sum.isolated11MetricsInvariantAll60Pairs !== true ||
    sum.keyOrderPermutationsByteIdentical !== true ||
    sum.totalValidatorRejectionProbes !== vm.totalRejectionProbes ||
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

  // Live provenance & replay cross-check against engine.mjs, summary.mjs, and (in Node) validate.mjs
  const { seedSummary, computedSourceDigest } = await computeSeedSourceSummaryAndDigest(packet.seed, {});
  if (prov.sourceDigest !== computedSourceDigest) {
    return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
  }

  const nodeEnv = await loadNodeValidatorIfAvailable();
  if (nodeEnv) {
    const liveSchemaSha = await sha256Hex(nodeEnv.schemaRaw);
    if (prov.schemaContractSha256 !== liveSchemaSha) {
      return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
    }
    const schemaDesc = validateAndParseSchemaContractObject(nodeEnv.schemaObj);
    const liveMatrix = await runValidatorRejectionMatrix(seedSummary, schemaDesc, nodeEnv.contractProblem);
    const liveCanonical = await runCanonicalEquivalenceProof(
      seedSummary,
      liveSchemaSha,
      schemaDesc,
      nodeEnv.contractProblem,
    );
    if (
      canonical(packet.validatorRejectionMatrix) !== canonical(liveMatrix) ||
      canonical(packet.canonicalEquivalenceProof) !== canonical(liveCanonical)
    ) {
      return { ok: false, reason: 'LIVE_VALIDATOR_REPLAY_MISMATCH' };
    }
  } else {
    // Browser-side live canonical cross-check against summary.mjs
    const liveBaseDigest = await sha256Hex(canonical(seedSummary));
    const liveEventsDigest = await sha256Hex(canonical(seedSummary.events));
    if (ce.baselineDocDigest !== liveBaseDigest || ce.baselineEventsDigest !== liveEventsDigest) {
      return { ok: false, reason: 'LIVE_VALIDATOR_REPLAY_MISMATCH' };
    }
  }

  return { ok: true, schemaVersion: packet.schemaVersion };
}
