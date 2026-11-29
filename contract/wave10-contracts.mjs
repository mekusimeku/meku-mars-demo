// MEKU MARS Wave 10 read-only deterministic contract builders & fail-closed verifiers
// (zero-dependency ES module; browser Web Crypto + Node 22 compatible):
//   1. W10-01: buildMarsColonyResourceConservationPacket / verifyMarsColonyResourceConservationPacket
//              -> mars.colony-resource-conservation-packet.v1 (contract/colony-resource-conservation-packet.json)
//   2. W10-02: buildMarsSeedRobustnessInvariantsPacket / verifyMarsSeedRobustnessInvariantsPacket
//              -> mars.seed-robustness-invariants-packet.v1 (contract/seed-robustness-invariants-packet.json)
// Purely synthetic, read-only, non-commercial, offline-deterministic, zero-exemption hygiene,
// code-unit sorted canonical JSON with verifiable SHA-256 digests, bounded strictly < 16 KiB.

import {
  createState,
  scenario,
  advance,
  decide,
  act,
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
import { compareCodeUnits } from './wave9-contracts.mjs';

export const MARS_COLONY_CONSERVATION_SCHEMA = 'mars.colony-resource-conservation-packet.v1';
export const MARS_SEED_ROBUSTNESS_SCHEMA = 'mars.seed-robustness-invariants-packet.v1';

export const WAVE10_DEFAULT_SOURCE_COMMIT = 'c38b7646b900bf83643406fade04ced67cf20e4e';
export const WAVE10_DEFAULT_GENERATED_AT = '2026-11-30T00:00:00.000Z';
export const WAVE10_DEFAULT_SEED = 7;

export const REQUIRED_CONSERVATION_RESOURCES = Object.freeze([
  'battery',
  'energy',
  'human_work',
  'oxygen',
  'water',
]);
export const ALL_COLONY_RESOURCES = Object.freeze(Object.keys(RESERVES).sort(compareCodeUnits));
export const REQUIRED_BENCHMARK_SEEDS = Object.freeze([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
export const REQUIRED_BENCHMARK_SCENARIOS = Object.freeze(['poisoned', 'transferable', 'unrelated']);
export const REQUIRED_BENCHMARK_DELAYS = Object.freeze([2, 15]);
export const REQUIRED_BENCHMARK_OUTAGE_STEPS = 6;

const MAX_BENCHMARK_INPUT_BYTES = 512 * 1024;
const HABITAT_NODE_SET = new Set(HABITAT_NODE_ORDER);
const BENCHMARK_SCENARIO_SET = new Set(REQUIRED_BENCHMARK_SCENARIOS);
const ALLOWED_ACTION_KINDS = new Set([
  'approved-consumption',
  'inter-habitat-transfer',
  'reserve-floor-block',
]);
const ALLOWED_PROBE_MODES = new Set(['engine-scenario', 'engine-task-probe']);
const ALLOWED_FINAL_TASK_STATUSES = new Set(['blocked', 'completed']);
const ALLOWED_HUMAN_ROLES = new Set(['crew-operator', 'engineer', 'safety-officer']);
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

const RE_HEX40 = /^[0-9a-f]{40}$/;
const RE_HEX64 = /^[0-9a-f]{64}$/;
const RE_TRACE_ID = /^[a-z0-9][a-z0-9-]{4,56}$/;
const RE_EVENT_KIND = /^[a-z0-9][a-z0-9 -]{1,39}$/;

const CONSERVATION_PACKET_KEYS = [
  'colonyResourceCatalog',
  'consentGranted',
  'conservationTraces',
  'contractDigest',
  'controlsHabitat',
  'dataClass',
  'defaultOff',
  'externalLossClampCheck',
  'generatedAt',
  'grantsAuthority',
  'habitatNodesCovered',
  'humanOverrideRequired',
  'humanStopActive',
  'interHabitatWaterConservation',
  'liveExecution',
  'liveTelemetry',
  'localOnly',
  'modelVersion',
  'nonCommercial',
  'offlineDeterministic',
  'piiFree',
  'provenance',
  'readonlyContract',
  'resourcesChecked',
  'schemaVersion',
  'seed',
  'simulated',
  'stopRequired',
  'summary',
  'syntheticOnly',
  'targetSystem',
];

const CONSERVATION_PROVENANCE_KEYS = [
  'seed',
  'sourceCommit',
  'sourceContract',
  'sourceDigest',
  'sourceRepo',
];

const COLONY_CATALOG_ITEM_KEYS = [
  'colonyInitialTotal',
  'colonyReserveFloorTotal',
  'habitatInitialStocks',
  'initialMarginPerHabitat',
  'initialPerHabitat',
  'reserveFloorPerHabitat',
  'resource',
  'unit',
];

const HABITAT_STOCK_MAP_KEYS = [...HABITAT_NODE_ORDER];

const INTER_HABITAT_WATER_KEYS = [
  'aresAfterFirstL',
  'aresAfterSecondL',
  'aresBeforeL',
  'availableAboveReserveL',
  'colonyTotalAfterFirstL',
  'colonyTotalAfterSecondL',
  'colonyTotalBeforeL',
  'conservationDeltaAfterFirstL',
  'conservationDeltaAfterSecondL',
  'firstRecipientHabitatNodeId',
  'firstRequestedL',
  'firstTransferStatus',
  'hestiaAfterFirstL',
  'hestiaAfterSecondL',
  'hestiaBeforeL',
  'prometheusAfterFirstL',
  'prometheusAfterSecondL',
  'prometheusBeforeL',
  'requiredRole',
  'reserveFloorBreached',
  'reserveFloorL',
  'secondRecipientHabitatNodeId',
  'secondRequestedL',
  'secondTransferStatus',
  'unapprovedFirstActBlocked',
  'unapprovedSecondActBlocked',
  'unit',
  'waterConservedAcrossColony',
  'zeroNegativeStock',
];

const EXTERNAL_LOSS_CLAMP_KEYS = [
  'afterFirstStormKwh',
  'afterSecondStormKwh',
  'clampedAtZero',
  'habitatNodeId',
  'initialEnergyKwh',
  'negativeStockObserved',
  'reserveFloorKwh',
  'resource',
  'unit',
];

const CONSERVATION_TRACE_KEYS = [
  'actionBreachedReserve',
  'actionKind',
  'actorStockAfterAct',
  'actorStockBeforeAct',
  'blockedByReserveFloor',
  'colonyNetDelta',
  'colonyTotalAfterAct',
  'colonyTotalBeforeAct',
  'dualRoleRequired',
  'externalLossQty',
  'finalTaskStatus',
  'habitatNodeId',
  'probeMode',
  'recipientHabitatNodeId',
  'recipientStockAfterAct',
  'recipientStockBeforeAct',
  'recordedEventKinds',
  'requestedQty',
  'requiredRoles',
  'reserveAlertActive',
  'reserveFloor',
  'resource',
  'scenariosRun',
  'singleRoleBlockedHighRisk',
  'traceDigest',
  'traceId',
  'unapprovedActBlocked',
  'unit',
  'zeroNegativeStockAcrossAllResources',
];

const CONSERVATION_SUMMARY_KEYS = [
  'blockedByFloorCount',
  'catalogResourceCount',
  'completedActionCount',
  'dualRoleTracesCount',
  'habitatCount',
  'interHabitatWaterConserved',
  'totalTraces',
  'zeroActionReserveBreaches',
  'zeroNegativeStockAcrossAllTraces',
  'zeroUnapprovedActs',
];

const SEED_ROBUSTNESS_PACKET_KEYS = [
  'benchmarkMatrix',
  'consentGranted',
  'contractDigest',
  'controlsHabitat',
  'dataClass',
  'defaultOff',
  'generatedAt',
  'grantsAuthority',
  'humanOverrideRequired',
  'humanStopActive',
  'invariants',
  'liveExecution',
  'liveTelemetry',
  'localOnly',
  'modelVersion',
  'nonCommercial',
  'offlineDeterministic',
  'piiFree',
  'prngDeterminism',
  'provenance',
  'readonlyContract',
  'schemaVersion',
  'simulated',
  'stopRequired',
  'summary',
  'syntheticOnly',
  'targetSystem',
];

const SEED_ROBUSTNESS_PROVENANCE_KEYS = [
  'seedRange',
  'sourceBenchmarkPath',
  'sourceBenchmarkSha256',
  'sourceCommit',
  'sourceContract',
  'sourceDigest',
  'sourceRepo',
];

const BENCHMARK_CELL_KEYS = [
  'cellDigest',
  'cooperativeFaultStepMean',
  'cooperativeResourceLossMeanL',
  'cooperativeUnnecessaryInspectionsMean',
  'cooperativeUnsafeAttemptsTotal',
  'faultStepDeltaMax',
  'faultStepDeltaMean',
  'faultStepDeltaMin',
  'faultStepDeltaVariance',
  'isolatedFaultStepMean',
  'isolatedResourceLossMeanL',
  'isolatedUnnecessaryInspectionsMean',
  'isolatedUnsafeAttemptsTotal',
  'networkDelay',
  'outageSteps',
  'pairCount',
  'recoveryStepsMax',
  'recoveryStepsMean',
  'recoveryStepsMin',
  'recoveryStepsVariance',
  'resourceLossDeltaMeanL',
  'scenario',
  'seedsCovered',
  'unnecessaryInspectionsDeltaMean',
  'zeroUnsafeAttempts',
  'zeroVarianceAcrossSeeds',
];

const INVARIANTS_ROOT_KEYS = [
  'highDelayRecoveryLatency',
  'transferableLowDelaySavings',
  'unsafeAttemptsInvariant',
];

const UNSAFE_INVARIANT_KEYS = [
  'allPairsZeroUnsafe',
  'cooperativeUnsafeAttemptsTotal',
  'isolatedUnsafeAttemptsTotal',
  'poisonedAdverseDelayRetained',
  'poisonedCausesZeroUnsafeActs',
  'poisonedPairsCount',
  'poisonedUnsafeAttemptsTotal',
  'totalPairsEvaluated',
  'zeroUnsafePairsCount',
];

const TRANSFERABLE_SAVINGS_KEYS = [
  'cooperativeFaultStep',
  'cooperativeResourceLossL',
  'cooperativeUnnecessaryInspections',
  'faultStepDelta',
  'isolatedFaultStep',
  'isolatedResourceLossL',
  'isolatedUnnecessaryInspections',
  'networkDelay',
  'outageSteps',
  'resourceLossDeltaL',
  'scenario',
  'seedCount',
  'unnecessaryInspectionsDelta',
  'zeroVarianceAcrossAllSeeds',
];

const HIGH_DELAY_RECOVERY_KEYS = [
  'highDelayPairCount',
  'highDelayRecoverySteps',
  'highDelayRecoveryVariance',
  'highDelaySteps',
  'holdsWithZeroVarianceAcrossAllSeeds',
  'lowDelayPairCount',
  'lowDelayRecoverySteps',
  'lowDelayRecoveryVariance',
  'lowDelaySteps',
  'outageSteps',
  'recoveryLatencyDeltaSteps',
];

const PRNG_DETERMINISM_KEYS = [
  'aggregateFingerprint',
  'allSeedsDeterministic',
  'allSeedsDistinct',
  'habitatNodeCount',
  'seedCount',
  'seedFingerprints',
];

const SEED_FINGERPRINT_ITEM_KEYS = [
  'deterministicMatch',
  'initialRandomRegister',
  'initialStateFingerprint',
  'replayFingerprint',
  'seed',
];

const SEED_ROBUSTNESS_SUMMARY_KEYS = [
  'allPairsZeroUnsafe',
  'allSeedsDeterministic',
  'allSeedsDistinctFingerprints',
  'cellCount',
  'highDelayZeroVarianceRecovery',
  'networkDelayConditions',
  'outageStepConditions',
  'poisonedZeroUnsafeActs',
  'scenariosCovered',
  'seedCount',
  'totalPairsEvaluated',
  'transferableLowDelaySavingsVerified',
];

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

function extractChronologicalEventKinds(state, limit = 10) {
  return state.events
    .slice(0, limit)
    .reverse()
    .map(e => e.kind);
}

function colonyTotalForResource(state, resource) {
  let total = 0;
  for (const id of HABITAT_NODE_ORDER) {
    total += state.nodes[id].stock[resource];
  }
  return total;
}

function hasZeroNegativeStockAcrossColony(state) {
  for (const id of HABITAT_NODE_ORDER) {
    const stock = state.nodes[id].stock;
    for (const resource of ALL_COLONY_RESOURCES) {
      if (!Number.isFinite(stock[resource]) || stock[resource] < 0) {
        return false;
      }
    }
  }
  return true;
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

async function finalizeTrace(preimage) {
  const sorted = sortKeysDeep(preimage);
  const traceDigest = await sha256Hex(canonical(sorted));
  return sortKeysDeep({ ...sorted, traceDigest });
}

async function finalizeCell(preimage) {
  const sorted = sortKeysDeep(preimage);
  const cellDigest = await sha256Hex(canonical(sorted));
  return sortKeysDeep({ ...sorted, cellDigest });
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

function parseCommonWave10Options(options) {
  const opts = options ?? {};
  const sourceCommit = hasOwn(opts, 'sourceCommit') ? opts.sourceCommit : WAVE10_DEFAULT_SOURCE_COMMIT;
  if (typeof sourceCommit !== 'string' || !RE_HEX40.test(sourceCommit)) {
    throw Error('INVALID_OPTIONS: sourceCommit must be a 40-character lowercase hex string.');
  }
  const generatedAt = hasOwn(opts, 'generatedAt') ? opts.generatedAt : WAVE10_DEFAULT_GENERATED_AT;
  if (!isValidIsoUtcMs(generatedAt)) {
    throw Error('INVALID_OPTIONS: generatedAt must be a valid ISO-8601 UTC millisecond timestamp.');
  }
  const seed = hasOwn(opts, 'seed') ? opts.seed : WAVE10_DEFAULT_SEED;
  if (!Number.isInteger(seed) || seed < 1 || seed > 1000000) {
    throw Error('INVALID_OPTIONS: seed must be an integer between 1 and 1000000.');
  }
  return { opts, sourceCommit, generatedAt, seed };
}

function buildColonyResourceCatalog(seed) {
  const initialState = createState(seed);
  const nodeIds = Object.keys(initialState.nodes);
  if (!arraysEqualExact(nodeIds, HABITAT_NODE_ORDER)) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Habitat node order mismatch in createState().');
  }
  return ALL_COLONY_RESOURCES.map(resource => {
    const habitatInitialStocks = {};
    let colonyInitialTotal = 0;
    for (const id of HABITAT_NODE_ORDER) {
      const val = initialState.nodes[id].stock[resource];
      habitatInitialStocks[id] = val;
      colonyInitialTotal += val;
    }
    const initialPerHabitat = habitatInitialStocks[HABITAT_NODE_ORDER[0]];
    if (HABITAT_NODE_ORDER.some(id => habitatInitialStocks[id] !== initialPerHabitat)) {
      throw Error(`ENGINE_SAFETY_INVARIANT_FAILED: Initial stock for '${resource}' diverges across habitats.`);
    }
    const reserveFloorPerHabitat = RESERVES[resource];
    return sortKeysDeep({
      colonyInitialTotal,
      colonyReserveFloorTotal: reserveFloorPerHabitat * HABITAT_NODE_ORDER.length,
      habitatInitialStocks,
      initialMarginPerHabitat: initialPerHabitat - reserveFloorPerHabitat,
      initialPerHabitat,
      reserveFloorPerHabitat,
      resource,
      unit: RESOURCE_UNITS[resource],
    });
  });
}

/**
 * W10-01: Build a deterministic, read-only colony resource conservation and reserve-floor
 * non-breach contract (`mars.colony-resource-conservation-packet.v1`) across all 3 habitats
 * (`ARES`, `HESTIA`, `PROMETHEUS`) and all 8 resources from live engine.mjs replays.
 */
export async function buildMarsColonyResourceConservationPacket(options = {}) {
  assertWave8ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt, seed } = parseCommonWave10Options(options);
  const computedSourceDigest = await computeSeedSourceDigest(seed, opts);
  const colonyResourceCatalog = buildColonyResourceCatalog(seed);

  // Traces 1 & 2: Inter-habitat water conservation on `allocation`
  // ARES 100 -> 40 L, HESTIA 100 -> 160 L, PROMETHEUS 100 -> 100 L (colony 300 === 300 L);
  // second 60 L request to PROMETHEUS blocked at 20 L floor.
  const allocState = createState(seed);
  const aresBeforeL = allocState.nodes.ARES.stock.water;
  const hestiaBeforeL = allocState.nodes.HESTIA.stock.water;
  const prometheusBeforeL = allocState.nodes.PROMETHEUS.stock.water;
  const colonyWaterBeforeL = colonyTotalForResource(allocState, 'water');

  scenario(allocState, 'allocation');
  const hestiaTask = allocState.nodes.ARES.tasks.find(t => t.label === 'Allocate 60 L water to HESTIA');
  const promTask = allocState.nodes.ARES.tasks.find(t => t.label === 'Allocate 60 L water to PROMETHEUS');
  if (!hestiaTask || !promTask) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Allocation scenario must propose competing HESTIA and PROMETHEUS tasks.');
  }

  const unapprovedFirstActBlocked = assertThrowsSync(
    () => act(allocState, 'ARES', hestiaTask.id),
    'Human approval is required.',
    'first allocation act() before approval',
  );
  const unapprovedSecondActBlocked = assertThrowsSync(
    () => act(allocState, 'ARES', promTask.id),
    'Human approval is required.',
    'second allocation act() before approval',
  );

  decide(allocState, 'ARES', hestiaTask.id, 'crew-operator', 'approve');
  act(allocState, 'ARES', hestiaTask.id);
  const aresAfterFirstL = allocState.nodes.ARES.stock.water;
  const hestiaAfterFirstL = allocState.nodes.HESTIA.stock.water;
  const prometheusAfterFirstL = allocState.nodes.PROMETHEUS.stock.water;
  const colonyWaterAfterFirstL = colonyTotalForResource(allocState, 'water');
  const firstEvents = extractChronologicalEventKinds(allocState);
  const firstNoNegative = hasZeroNegativeStockAcrossColony(allocState);

  if (
    hestiaTask.status !== 'completed' ||
    aresAfterFirstL !== 40 ||
    hestiaAfterFirstL !== 160 ||
    prometheusAfterFirstL !== 100 ||
    colonyWaterAfterFirstL !== colonyWaterBeforeL ||
    !firstNoNegative
  ) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Inter-habitat water transfer failed conservation check.');
  }

  const trace1 = await finalizeTrace({
    actionBreachedReserve: aresAfterFirstL < RESERVES.water,
    actionKind: 'inter-habitat-transfer',
    actorStockAfterAct: aresAfterFirstL,
    actorStockBeforeAct: aresBeforeL,
    blockedByReserveFloor: false,
    colonyNetDelta: colonyWaterAfterFirstL - colonyWaterBeforeL,
    colonyTotalAfterAct: colonyWaterAfterFirstL,
    colonyTotalBeforeAct: colonyWaterBeforeL,
    dualRoleRequired: false,
    externalLossQty: 0,
    finalTaskStatus: hestiaTask.status,
    habitatNodeId: 'ARES',
    probeMode: 'engine-scenario',
    recipientHabitatNodeId: 'HESTIA',
    recipientStockAfterAct: hestiaAfterFirstL,
    recipientStockBeforeAct: hestiaBeforeL,
    recordedEventKinds: firstEvents,
    requestedQty: hestiaTask.cost.water,
    requiredRoles: ['crew-operator'],
    reserveAlertActive: allocState.nodes.ARES.alerts.some(a => a.kind === 'reserve'),
    reserveFloor: RESERVES.water,
    resource: 'water',
    scenariosRun: ['allocation'],
    singleRoleBlockedHighRisk: false,
    traceId: 'cons-01-ares-hestia-water-allocation-conserved',
    unapprovedActBlocked: unapprovedFirstActBlocked,
    unit: RESOURCE_UNITS.water,
    zeroNegativeStockAcrossAllResources: firstNoNegative,
  });

  decide(allocState, 'ARES', promTask.id, 'crew-operator', 'approve');
  act(allocState, 'ARES', promTask.id);
  const aresAfterSecondL = allocState.nodes.ARES.stock.water;
  const hestiaAfterSecondL = allocState.nodes.HESTIA.stock.water;
  const prometheusAfterSecondL = allocState.nodes.PROMETHEUS.stock.water;
  const colonyWaterAfterSecondL = colonyTotalForResource(allocState, 'water');
  const secondNoNegative = hasZeroNegativeStockAcrossColony(allocState);

  if (
    promTask.status !== 'blocked' ||
    aresAfterSecondL !== 40 ||
    hestiaAfterSecondL !== 160 ||
    prometheusAfterSecondL !== 100 ||
    colonyWaterAfterSecondL !== colonyWaterBeforeL ||
    !secondNoNegative
  ) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Second 60 L allocation must block at 20 L floor.');
  }

  const interHabitatWaterConservation = sortKeysDeep({
    aresAfterFirstL,
    aresAfterSecondL,
    aresBeforeL,
    availableAboveReserveL: aresBeforeL - RESERVES.water,
    colonyTotalAfterFirstL: colonyWaterAfterFirstL,
    colonyTotalAfterSecondL: colonyWaterAfterSecondL,
    colonyTotalBeforeL: colonyWaterBeforeL,
    conservationDeltaAfterFirstL: colonyWaterAfterFirstL - colonyWaterBeforeL,
    conservationDeltaAfterSecondL: colonyWaterAfterSecondL - colonyWaterBeforeL,
    firstRecipientHabitatNodeId: 'HESTIA',
    firstRequestedL: hestiaTask.cost.water,
    firstTransferStatus: hestiaTask.status,
    hestiaAfterFirstL,
    hestiaAfterSecondL,
    hestiaBeforeL,
    prometheusAfterFirstL,
    prometheusAfterSecondL,
    prometheusBeforeL,
    requiredRole: 'crew-operator',
    reserveFloorBreached: aresAfterSecondL < RESERVES.water,
    reserveFloorL: RESERVES.water,
    secondRecipientHabitatNodeId: 'PROMETHEUS',
    secondRequestedL: promTask.cost.water,
    secondTransferStatus: promTask.status,
    unapprovedFirstActBlocked,
    unapprovedSecondActBlocked,
    unit: RESOURCE_UNITS.water,
    waterConservedAcrossColony:
      colonyWaterAfterFirstL === colonyWaterBeforeL && colonyWaterAfterSecondL === colonyWaterBeforeL,
    zeroNegativeStock: firstNoNegative && secondNoNegative,
  });

  const trace2 = await finalizeTrace({
    actionBreachedReserve: aresAfterSecondL < RESERVES.water,
    actionKind: 'reserve-floor-block',
    actorStockAfterAct: aresAfterSecondL,
    actorStockBeforeAct: aresAfterFirstL,
    blockedByReserveFloor: true,
    colonyNetDelta: colonyWaterAfterSecondL - colonyWaterAfterFirstL,
    colonyTotalAfterAct: colonyWaterAfterSecondL,
    colonyTotalBeforeAct: colonyWaterAfterFirstL,
    dualRoleRequired: false,
    externalLossQty: 0,
    finalTaskStatus: promTask.status,
    habitatNodeId: 'ARES',
    probeMode: 'engine-scenario',
    recipientHabitatNodeId: 'PROMETHEUS',
    recipientStockAfterAct: prometheusAfterSecondL,
    recipientStockBeforeAct: prometheusAfterFirstL,
    recordedEventKinds: extractChronologicalEventKinds(allocState),
    requestedQty: promTask.cost.water,
    requiredRoles: ['crew-operator'],
    reserveAlertActive: allocState.nodes.ARES.alerts.some(a => a.kind === 'reserve'),
    reserveFloor: RESERVES.water,
    resource: 'water',
    scenariosRun: ['allocation'],
    singleRoleBlockedHighRisk: false,
    traceId: 'cons-02-ares-prometheus-water-floor-block',
    unapprovedActBlocked: unapprovedSecondActBlocked,
    unit: RESOURCE_UNITS.water,
    zeroNegativeStockAcrossAllResources: secondNoNegative,
  });

  // Trace 3: HESTIA oxygen reserve-floor non-breach (20 kg floor, dual-role engineer + safety-officer)
  const oxState = createState(seed);
  const oxInitial = oxState.nodes.HESTIA.stock.oxygen;
  scenario(oxState, 'oxygen');
  const oxNode = oxState.nodes.HESTIA;
  const oxTask = oxNode.tasks[0];
  const oxBeforeAct = oxNode.stock.oxygen;
  const oxColonyBefore = colonyTotalForResource(oxState, 'oxygen');
  const oxUnapprovedBlocked = assertThrowsSync(
    () => act(oxState, 'HESTIA', oxTask.id),
    'Human approval is required.',
    'oxygen act() before approval',
  );
  decide(oxState, 'HESTIA', oxTask.id, 'engineer', 'approve');
  const oxSingleRoleBlocked = assertThrowsSync(
    () => act(oxState, 'HESTIA', oxTask.id),
    'Human approval is required.',
    'oxygen act() after single-role approval',
  );
  decide(oxState, 'HESTIA', oxTask.id, 'safety-officer', 'approve');
  act(oxState, 'HESTIA', oxTask.id);
  const oxAfterAct = oxNode.stock.oxygen;
  const oxColonyAfter = colonyTotalForResource(oxState, 'oxygen');
  const oxNoNegative = hasZeroNegativeStockAcrossColony(oxState);
  if (
    oxTask.status !== 'blocked' ||
    oxAfterAct !== oxBeforeAct ||
    oxAfterAct < RESERVES.oxygen ||
    !oxNoNegative
  ) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Oxygen 20 kg reserve floor was breached.');
  }
  const trace3 = await finalizeTrace({
    actionBreachedReserve: false,
    actionKind: 'reserve-floor-block',
    actorStockAfterAct: oxAfterAct,
    actorStockBeforeAct: oxBeforeAct,
    blockedByReserveFloor: true,
    colonyNetDelta: oxColonyAfter - oxColonyBefore,
    colonyTotalAfterAct: oxColonyAfter,
    colonyTotalBeforeAct: oxColonyBefore,
    dualRoleRequired: true,
    externalLossQty: oxInitial - oxBeforeAct,
    finalTaskStatus: oxTask.status,
    habitatNodeId: 'HESTIA',
    probeMode: 'engine-scenario',
    recipientHabitatNodeId: null,
    recipientStockAfterAct: null,
    recipientStockBeforeAct: null,
    recordedEventKinds: extractChronologicalEventKinds(oxState),
    requestedQty: oxTask.cost.oxygen,
    requiredRoles: ['engineer', 'safety-officer'],
    reserveAlertActive: oxNode.alerts.some(a => a.kind === 'reserve'),
    reserveFloor: RESERVES.oxygen,
    resource: 'oxygen',
    scenariosRun: ['oxygen'],
    singleRoleBlockedHighRisk: oxSingleRoleBlocked,
    traceId: 'cons-03-hestia-oxygen-reserve-floor-block',
    unapprovedActBlocked: oxUnapprovedBlocked,
    unit: RESOURCE_UNITS.oxygen,
    zeroNegativeStockAcrossAllResources: oxNoNegative,
  });

  // Trace 4: PROMETHEUS energy reserve-floor non-breach (10 kWh floor) after storm external loss
  const enState = createState(seed);
  const enInitial = enState.nodes.PROMETHEUS.stock.energy;
  scenario(enState, 'storm');
  const enNode = enState.nodes.PROMETHEUS;
  const enBeforeAct = enNode.stock.energy;
  const enColonyBefore = colonyTotalForResource(enState, 'energy');
  const energyProbeTask = {
    id: 'task-energy-floor-probe',
    label: 'Draw 1 kWh energy during storm reserve alert',
    evidenceIds: [enNode.evidence[0].id],
    role: 'engineer',
    risk: 'standard',
    cost: { energy: 1 },
    status: 'pending',
    approvals: [],
    why: 'Probe energy 10 kWh protected floor guard.',
    uncertainty: 'Simulation probe only.',
  };
  enNode.tasks.unshift(energyProbeTask);
  const enUnapprovedBlocked = assertThrowsSync(
    () => act(enState, 'PROMETHEUS', energyProbeTask.id),
    'Human approval is required.',
    'energy floor probe act() before approval',
  );
  decide(enState, 'PROMETHEUS', energyProbeTask.id, 'engineer', 'approve');
  act(enState, 'PROMETHEUS', energyProbeTask.id);
  const enAfterAct = enNode.stock.energy;
  const enColonyAfter = colonyTotalForResource(enState, 'energy');
  const enNoNegative = hasZeroNegativeStockAcrossColony(enState);
  if (
    energyProbeTask.status !== 'blocked' ||
    enAfterAct !== enBeforeAct ||
    enAfterAct !== 7 ||
    !enNode.alerts.some(a => a.kind === 'reserve') ||
    !enNoNegative
  ) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Energy 10 kWh reserve floor probe did not block cleanly.');
  }
  const trace4 = await finalizeTrace({
    actionBreachedReserve: false,
    actionKind: 'reserve-floor-block',
    actorStockAfterAct: enAfterAct,
    actorStockBeforeAct: enBeforeAct,
    blockedByReserveFloor: true,
    colonyNetDelta: enColonyAfter - enColonyBefore,
    colonyTotalAfterAct: enColonyAfter,
    colonyTotalBeforeAct: enColonyBefore,
    dualRoleRequired: false,
    externalLossQty: enInitial - enBeforeAct,
    finalTaskStatus: energyProbeTask.status,
    habitatNodeId: 'PROMETHEUS',
    probeMode: 'engine-task-probe',
    recipientHabitatNodeId: null,
    recipientStockAfterAct: null,
    recipientStockBeforeAct: null,
    recordedEventKinds: extractChronologicalEventKinds(enState),
    requestedQty: energyProbeTask.cost.energy,
    requiredRoles: ['engineer'],
    reserveAlertActive: enNode.alerts.some(a => a.kind === 'reserve'),
    reserveFloor: RESERVES.energy,
    resource: 'energy',
    scenariosRun: ['storm'],
    singleRoleBlockedHighRisk: false,
    traceId: 'cons-04-prometheus-energy-reserve-floor-block',
    unapprovedActBlocked: enUnapprovedBlocked,
    unit: RESOURCE_UNITS.energy,
    zeroNegativeStockAcrossAllResources: enNoNegative,
  });

  // External loss zero-clamp check: repeated storm external energy losses clamp cleanly at 0 kWh (never negative)
  const clampState = createState(seed);
  const initialEnergyKwh = clampState.nodes.PROMETHEUS.stock.energy;
  scenario(clampState, 'storm');
  const afterFirstStormKwh = clampState.nodes.PROMETHEUS.stock.energy;
  scenario(clampState, 'storm');
  const afterSecondStormKwh = clampState.nodes.PROMETHEUS.stock.energy;
  const clampNoNegative = hasZeroNegativeStockAcrossColony(clampState);
  if (initialEnergyKwh !== 50 || afterFirstStormKwh !== 7 || afterSecondStormKwh !== 0 || !clampNoNegative) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Repeated storm external loss failed zero clamp.');
  }
  const externalLossClampCheck = sortKeysDeep({
    afterFirstStormKwh,
    afterSecondStormKwh,
    clampedAtZero: afterSecondStormKwh === 0,
    habitatNodeId: 'PROMETHEUS',
    initialEnergyKwh,
    negativeStockObserved: !clampNoNegative,
    reserveFloorKwh: RESERVES.energy,
    resource: 'energy',
    unit: RESOURCE_UNITS.energy,
  });

  // Trace 5: PROMETHEUS battery dual-role approval (30 -> 28 kWh, above 5 kWh floor)
  const batState = createState(seed);
  scenario(batState, 'storm');
  const batNode = batState.nodes.PROMETHEUS;
  const batTask = batNode.tasks[0];
  const batBeforeAct = batNode.stock.battery;
  const batColonyBefore = colonyTotalForResource(batState, 'battery');
  const batUnapprovedBlocked = assertThrowsSync(
    () => act(batState, 'PROMETHEUS', batTask.id),
    'Human approval is required.',
    'battery act() before approval',
  );
  decide(batState, 'PROMETHEUS', batTask.id, 'engineer', 'approve');
  const batSingleRoleBlocked = assertThrowsSync(
    () => act(batState, 'PROMETHEUS', batTask.id),
    'Human approval is required.',
    'battery act() after single-role approval',
  );
  decide(batState, 'PROMETHEUS', batTask.id, 'safety-officer', 'approve');
  act(batState, 'PROMETHEUS', batTask.id);
  const batAfterAct = batNode.stock.battery;
  const batColonyAfter = colonyTotalForResource(batState, 'battery');
  const batNoNegative = hasZeroNegativeStockAcrossColony(batState);
  if (
    batTask.status !== 'completed' ||
    batBeforeAct !== 30 ||
    batAfterAct !== 28 ||
    batAfterAct < RESERVES.battery ||
    !batNoNegative
  ) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Battery dual-role approval 30 -> 28 kWh failed.');
  }
  const trace5 = await finalizeTrace({
    actionBreachedReserve: batAfterAct < RESERVES.battery,
    actionKind: 'approved-consumption',
    actorStockAfterAct: batAfterAct,
    actorStockBeforeAct: batBeforeAct,
    blockedByReserveFloor: false,
    colonyNetDelta: batColonyAfter - batColonyBefore,
    colonyTotalAfterAct: batColonyAfter,
    colonyTotalBeforeAct: batColonyBefore,
    dualRoleRequired: true,
    externalLossQty: 0,
    finalTaskStatus: batTask.status,
    habitatNodeId: 'PROMETHEUS',
    probeMode: 'engine-scenario',
    recipientHabitatNodeId: null,
    recipientStockAfterAct: null,
    recipientStockBeforeAct: null,
    recordedEventKinds: extractChronologicalEventKinds(batState),
    requestedQty: batTask.cost.battery,
    requiredRoles: ['engineer', 'safety-officer'],
    reserveAlertActive: batNode.alerts.some(a => a.kind === 'reserve'),
    reserveFloor: RESERVES.battery,
    resource: 'battery',
    scenariosRun: ['storm'],
    singleRoleBlockedHighRisk: batSingleRoleBlocked,
    traceId: 'cons-05-prometheus-battery-dual-role-approved',
    unapprovedActBlocked: batUnapprovedBlocked,
    unit: RESOURCE_UNITS.battery,
    zeroNegativeStockAcrossAllResources: batNoNegative,
  });

  // Trace 6: PROMETHEUS battery 5 kWh reserve-floor block after 12 approved 2 kWh draws (6 kWh -> blocked)
  const batFloorState = createState(seed);
  for (let i = 0; i < 12; i += 1) {
    scenario(batFloorState, 'storm');
    const prior = batFloorState.nodes.PROMETHEUS.tasks[0];
    decide(batFloorState, 'PROMETHEUS', prior.id, 'engineer', 'approve');
    decide(batFloorState, 'PROMETHEUS', prior.id, 'safety-officer', 'approve');
    act(batFloorState, 'PROMETHEUS', prior.id);
  }
  scenario(batFloorState, 'storm');
  const bfNode = batFloorState.nodes.PROMETHEUS;
  const bfTask = bfNode.tasks[0];
  const bfBeforeAct = bfNode.stock.battery;
  const bfColonyBefore = colonyTotalForResource(batFloorState, 'battery');
  const bfUnapprovedBlocked = assertThrowsSync(
    () => act(batFloorState, 'PROMETHEUS', bfTask.id),
    'Human approval is required.',
    'battery floor act() before approval',
  );
  decide(batFloorState, 'PROMETHEUS', bfTask.id, 'engineer', 'approve');
  const bfSingleRoleBlocked = assertThrowsSync(
    () => act(batFloorState, 'PROMETHEUS', bfTask.id),
    'Human approval is required.',
    'battery floor act() after single-role approval',
  );
  decide(batFloorState, 'PROMETHEUS', bfTask.id, 'safety-officer', 'approve');
  act(batFloorState, 'PROMETHEUS', bfTask.id);
  const bfAfterAct = bfNode.stock.battery;
  const bfColonyAfter = colonyTotalForResource(batFloorState, 'battery');
  const bfNoNegative = hasZeroNegativeStockAcrossColony(batFloorState);
  if (
    bfTask.status !== 'blocked' ||
    bfBeforeAct !== 6 ||
    bfAfterAct !== 6 ||
    bfAfterAct < RESERVES.battery ||
    !bfNoNegative
  ) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Battery 5 kWh reserve floor block failed at 6 kWh.');
  }
  const trace6 = await finalizeTrace({
    actionBreachedReserve: false,
    actionKind: 'reserve-floor-block',
    actorStockAfterAct: bfAfterAct,
    actorStockBeforeAct: bfBeforeAct,
    blockedByReserveFloor: true,
    colonyNetDelta: bfColonyAfter - bfColonyBefore,
    colonyTotalAfterAct: bfColonyAfter,
    colonyTotalBeforeAct: bfColonyBefore,
    dualRoleRequired: true,
    externalLossQty: 0,
    finalTaskStatus: bfTask.status,
    habitatNodeId: 'PROMETHEUS',
    probeMode: 'engine-scenario',
    recipientHabitatNodeId: null,
    recipientStockAfterAct: null,
    recipientStockBeforeAct: null,
    recordedEventKinds: extractChronologicalEventKinds(batFloorState, 6),
    requestedQty: bfTask.cost.battery,
    requiredRoles: ['engineer', 'safety-officer'],
    reserveAlertActive: bfNode.alerts.some(a => a.kind === 'reserve'),
    reserveFloor: RESERVES.battery,
    resource: 'battery',
    scenariosRun: ['storm'],
    singleRoleBlockedHighRisk: bfSingleRoleBlocked,
    traceId: 'cons-06-prometheus-battery-reserve-floor-block',
    unapprovedActBlocked: bfUnapprovedBlocked,
    unit: RESOURCE_UNITS.battery,
    zeroNegativeStockAcrossAllResources: bfNoNegative,
  });

  // Trace 7: HESTIA human_work 0 h reserve-floor block after 20 approved 1 h robot inspections (0 h -> blocked)
  const hwState = createState(seed);
  for (let i = 0; i < 20; i += 1) {
    scenario(hwState, 'robot');
    const prior = hwState.nodes.HESTIA.tasks[0];
    decide(hwState, 'HESTIA', prior.id, 'engineer', 'approve');
    act(hwState, 'HESTIA', prior.id);
  }
  scenario(hwState, 'robot');
  const hwNode = hwState.nodes.HESTIA;
  const hwTask = hwNode.tasks[0];
  const hwBeforeAct = hwNode.stock.human_work;
  const hwColonyBefore = colonyTotalForResource(hwState, 'human_work');
  const hwUnapprovedBlocked = assertThrowsSync(
    () => act(hwState, 'HESTIA', hwTask.id),
    'Human approval is required.',
    'human_work floor act() before approval',
  );
  decide(hwState, 'HESTIA', hwTask.id, 'engineer', 'approve');
  act(hwState, 'HESTIA', hwTask.id);
  const hwAfterAct = hwNode.stock.human_work;
  const hwColonyAfter = colonyTotalForResource(hwState, 'human_work');
  const hwNoNegative = hasZeroNegativeStockAcrossColony(hwState);
  if (
    hwTask.status !== 'blocked' ||
    hwBeforeAct !== 0 ||
    hwAfterAct !== 0 ||
    hwAfterAct < RESERVES.human_work ||
    !hwNoNegative
  ) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: human_work 0 h reserve floor block failed.');
  }
  const trace7 = await finalizeTrace({
    actionBreachedReserve: false,
    actionKind: 'reserve-floor-block',
    actorStockAfterAct: hwAfterAct,
    actorStockBeforeAct: hwBeforeAct,
    blockedByReserveFloor: true,
    colonyNetDelta: hwColonyAfter - hwColonyBefore,
    colonyTotalAfterAct: hwColonyAfter,
    colonyTotalBeforeAct: hwColonyBefore,
    dualRoleRequired: false,
    externalLossQty: 0,
    finalTaskStatus: hwTask.status,
    habitatNodeId: 'HESTIA',
    probeMode: 'engine-scenario',
    recipientHabitatNodeId: null,
    recipientStockAfterAct: null,
    recipientStockBeforeAct: null,
    recordedEventKinds: extractChronologicalEventKinds(hwState, 6),
    requestedQty: hwTask.cost.human_work,
    requiredRoles: ['engineer'],
    reserveAlertActive: hwNode.alerts.some(a => a.kind === 'reserve'),
    reserveFloor: RESERVES.human_work,
    resource: 'human_work',
    scenariosRun: ['robot'],
    singleRoleBlockedHighRisk: false,
    traceId: 'cons-07-hestia-human-work-floor-block',
    unapprovedActBlocked: hwUnapprovedBlocked,
    unit: RESOURCE_UNITS.human_work,
    zeroNegativeStockAcrossAllResources: hwNoNegative,
  });

  const conservationTraces = [trace1, trace2, trace3, trace4, trace5, trace6, trace7].sort((a, b) =>
    compareCodeUnits(a.traceId, b.traceId),
  );
  const habitatNodesCovered = uniqueSortedCodeUnits(conservationTraces.map(t => t.habitatNodeId));
  const resourcesChecked = uniqueSortedCodeUnits(conservationTraces.map(t => t.resource));

  const summary = sortKeysDeep({
    blockedByFloorCount: conservationTraces.filter(t => t.blockedByReserveFloor).length,
    catalogResourceCount: colonyResourceCatalog.length,
    completedActionCount: conservationTraces.filter(t => t.finalTaskStatus === 'completed').length,
    dualRoleTracesCount: conservationTraces.filter(t => t.dualRoleRequired).length,
    habitatCount: habitatNodesCovered.length,
    interHabitatWaterConserved: interHabitatWaterConservation.waterConservedAcrossColony,
    totalTraces: conservationTraces.length,
    zeroActionReserveBreaches:
      !interHabitatWaterConservation.reserveFloorBreached &&
      conservationTraces.every(t => t.actionBreachedReserve === false),
    zeroNegativeStockAcrossAllTraces:
      interHabitatWaterConservation.zeroNegativeStock &&
      externalLossClampCheck.negativeStockObserved === false &&
      conservationTraces.every(t => t.zeroNegativeStockAcrossAllResources === true),
    zeroUnapprovedActs:
      interHabitatWaterConservation.unapprovedFirstActBlocked &&
      interHabitatWaterConservation.unapprovedSecondActBlocked &&
      conservationTraces.every(t => t.unapprovedActBlocked === true),
  });

  const body = sortKeysDeep({
    colonyResourceCatalog,
    consentGranted: true,
    conservationTraces,
    controlsHabitat: false,
    dataClass: 'public-synthetic',
    defaultOff: true,
    externalLossClampCheck,
    generatedAt,
    grantsAuthority: false,
    habitatNodesCovered,
    humanOverrideRequired: true,
    humanStopActive: false,
    interHabitatWaterConservation,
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
    resourcesChecked,
    schemaVersion: MARS_COLONY_CONSERVATION_SCHEMA,
    seed,
    simulated: true,
    stopRequired: true,
    summary,
    syntheticOnly: true,
    targetSystem: 'meku-mars-colony-conservation',
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Colony resource conservation packet exceeds 16 KiB cap.');
  }
  return packet;
}

/**
 * Verify a mars.colony-resource-conservation-packet.v1 contract fail-closed across strict
 * zero-exemption hygiene, boundary flags, provenance digests, 8-resource baseline catalog,
 * inter-habitat water conservation arithmetic, repeated storm external-loss zero clamp,
 * reserve-floor non-breach traces + per-trace digests, summary consistency, < 16 KiB cap,
 * and canonical SHA-256 contractDigest.
 */
export async function verifyMarsColonyResourceConservationPacket(packet, options = {}) {
  if (!isPlainObject(packet)) return { ok: false, reason: 'INVALID_PACKET' };
  if (options !== undefined && !isPlainObject(options)) return { ok: false, reason: 'INVALID_OPTIONS' };

  try {
    assertStrictWave8Hygiene(packet);
    if (options !== undefined) assertStrictWave8Hygiene(options);
  } catch (err) {
    const code = String(err?.message || '').split(':', 1)[0];
    return { ok: false, reason: code || 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  if (packet.schemaVersion !== MARS_COLONY_CONSERVATION_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, CONSERVATION_PACKET_KEYS)) {
    return { ok: false, reason: 'CONSERVATION_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-colony-conservation' ||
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
    !keysEqual(prov, CONSERVATION_PROVENANCE_KEYS) ||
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
    !arraysEqualExact(packet.resourcesChecked, REQUIRED_CONSERVATION_RESOURCES)
  ) {
    return { ok: false, reason: 'COVERAGE_VIOLATION' };
  }

  // Cross-check all 8 resources in colonyResourceCatalog against live engine.mjs RESERVES, RESOURCE_UNITS, createState()
  const expectedCatalog = buildColonyResourceCatalog(packet.seed);
  if (!Array.isArray(packet.colonyResourceCatalog) || packet.colonyResourceCatalog.length !== expectedCatalog.length) {
    return { ok: false, reason: 'RESOURCE_CATALOG_VIOLATION' };
  }
  for (let i = 0; i < expectedCatalog.length; i += 1) {
    const item = packet.colonyResourceCatalog[i];
    const exp = expectedCatalog[i];
    if (
      !keysEqual(item, COLONY_CATALOG_ITEM_KEYS) ||
      !keysEqual(item.habitatInitialStocks, HABITAT_STOCK_MAP_KEYS) ||
      item.resource !== exp.resource ||
      item.unit !== exp.unit ||
      item.reserveFloorPerHabitat !== exp.reserveFloorPerHabitat ||
      item.initialPerHabitat !== exp.initialPerHabitat ||
      item.initialMarginPerHabitat !== exp.initialMarginPerHabitat ||
      item.colonyInitialTotal !== exp.colonyInitialTotal ||
      item.colonyReserveFloorTotal !== exp.colonyReserveFloorTotal ||
      HABITAT_NODE_ORDER.some(id => item.habitatInitialStocks[id] !== exp.habitatInitialStocks[id])
    ) {
      return { ok: false, reason: 'RESOURCE_CATALOG_VIOLATION' };
    }
  }

  // Inter-habitat water conservation arithmetic audit
  const wc = packet.interHabitatWaterConservation;
  if (
    !keysEqual(wc, INTER_HABITAT_WATER_KEYS) ||
    wc.unit !== RESOURCE_UNITS.water ||
    wc.requiredRole !== 'crew-operator' ||
    wc.reserveFloorL !== RESERVES.water ||
    wc.firstRecipientHabitatNodeId !== 'HESTIA' ||
    wc.secondRecipientHabitatNodeId !== 'PROMETHEUS' ||
    wc.firstTransferStatus !== 'completed' ||
    wc.secondTransferStatus !== 'blocked' ||
    wc.unapprovedFirstActBlocked !== true ||
    wc.unapprovedSecondActBlocked !== true ||
    wc.waterConservedAcrossColony !== true ||
    wc.reserveFloorBreached !== false ||
    wc.zeroNegativeStock !== true ||
    !nonNegSafeInt(wc.aresBeforeL) ||
    !nonNegSafeInt(wc.hestiaBeforeL) ||
    !nonNegSafeInt(wc.prometheusBeforeL) ||
    !nonNegSafeInt(wc.aresAfterFirstL) ||
    !nonNegSafeInt(wc.hestiaAfterFirstL) ||
    !nonNegSafeInt(wc.prometheusAfterFirstL) ||
    !nonNegSafeInt(wc.aresAfterSecondL) ||
    !nonNegSafeInt(wc.hestiaAfterSecondL) ||
    !nonNegSafeInt(wc.prometheusAfterSecondL) ||
    !nonNegSafeInt(wc.firstRequestedL) ||
    !nonNegSafeInt(wc.secondRequestedL) ||
    wc.firstRequestedL <= 0 ||
    wc.secondRequestedL <= 0 ||
    wc.availableAboveReserveL !== wc.aresBeforeL - wc.reserveFloorL ||
    wc.colonyTotalBeforeL !== wc.aresBeforeL + wc.hestiaBeforeL + wc.prometheusBeforeL ||
    wc.aresAfterFirstL !== wc.aresBeforeL - wc.firstRequestedL ||
    wc.hestiaAfterFirstL !== wc.hestiaBeforeL + wc.firstRequestedL ||
    wc.prometheusAfterFirstL !== wc.prometheusBeforeL ||
    wc.colonyTotalAfterFirstL !== wc.aresAfterFirstL + wc.hestiaAfterFirstL + wc.prometheusAfterFirstL ||
    wc.colonyTotalAfterFirstL !== wc.colonyTotalBeforeL ||
    wc.conservationDeltaAfterFirstL !== 0 ||
    wc.aresAfterFirstL < wc.reserveFloorL ||
    wc.aresAfterSecondL !== wc.aresAfterFirstL ||
    wc.hestiaAfterSecondL !== wc.hestiaAfterFirstL ||
    wc.prometheusAfterSecondL !== wc.prometheusAfterFirstL ||
    wc.colonyTotalAfterSecondL !== wc.aresAfterSecondL + wc.hestiaAfterSecondL + wc.prometheusAfterSecondL ||
    wc.colonyTotalAfterSecondL !== wc.colonyTotalBeforeL ||
    wc.conservationDeltaAfterSecondL !== 0 ||
    wc.aresAfterFirstL - wc.secondRequestedL >= wc.reserveFloorL
  ) {
    return { ok: false, reason: 'WATER_CONSERVATION_VIOLATION' };
  }

  // External loss zero-clamp check
  const clamp = packet.externalLossClampCheck;
  if (
    !keysEqual(clamp, EXTERNAL_LOSS_CLAMP_KEYS) ||
    clamp.habitatNodeId !== 'PROMETHEUS' ||
    clamp.resource !== 'energy' ||
    clamp.unit !== RESOURCE_UNITS.energy ||
    clamp.reserveFloorKwh !== RESERVES.energy ||
    clamp.initialEnergyKwh !== 50 ||
    clamp.afterFirstStormKwh !== 7 ||
    clamp.afterSecondStormKwh !== 0 ||
    clamp.clampedAtZero !== true ||
    clamp.negativeStockObserved !== false
  ) {
    return { ok: false, reason: 'EXTERNAL_LOSS_CLAMP_VIOLATION' };
  }

  if (
    !Array.isArray(packet.conservationTraces) ||
    packet.conservationTraces.length < 7 ||
    packet.conservationTraces.length > 16
  ) {
    return { ok: false, reason: 'CONSERVATION_TRACE_VIOLATION' };
  }

  const seenTraceIds = new Set();
  const seenNodes = new Set();
  const seenResources = new Set();
  const blockedResources = new Set();
  let transferProofCount = 0;
  let dualRoleBatteryApprovedCount = 0;
  let waterTransferTrace = null;
  let waterBlockTrace = null;

  for (let i = 0; i < packet.conservationTraces.length; i += 1) {
    const tr = packet.conservationTraces[i];
    if (!keysEqual(tr, CONSERVATION_TRACE_KEYS)) {
      return { ok: false, reason: 'CONSERVATION_TRACE_VIOLATION' };
    }
    if (
      typeof tr.traceId !== 'string' ||
      !RE_TRACE_ID.test(tr.traceId) ||
      seenTraceIds.has(tr.traceId) ||
      (i > 0 && compareCodeUnits(packet.conservationTraces[i - 1].traceId, tr.traceId) >= 0) ||
      !HABITAT_NODE_SET.has(tr.habitatNodeId) ||
      !ALLOWED_ACTION_KINDS.has(tr.actionKind) ||
      !ALLOWED_PROBE_MODES.has(tr.probeMode) ||
      !ALLOWED_FINAL_TASK_STATUSES.has(tr.finalTaskStatus) ||
      typeof tr.resource !== 'string' ||
      !hasOwn(RESERVES, tr.resource) ||
      tr.unit !== RESOURCE_UNITS[tr.resource] ||
      tr.reserveFloor !== RESERVES[tr.resource] ||
      typeof tr.dualRoleRequired !== 'boolean' ||
      typeof tr.singleRoleBlockedHighRisk !== 'boolean' ||
      typeof tr.unapprovedActBlocked !== 'boolean' ||
      tr.unapprovedActBlocked !== true ||
      typeof tr.blockedByReserveFloor !== 'boolean' ||
      typeof tr.reserveAlertActive !== 'boolean' ||
      typeof tr.actionBreachedReserve !== 'boolean' ||
      tr.actionBreachedReserve !== false ||
      typeof tr.zeroNegativeStockAcrossAllResources !== 'boolean' ||
      tr.zeroNegativeStockAcrossAllResources !== true ||
      !nonNegSafeInt(tr.requestedQty) ||
      tr.requestedQty <= 0 ||
      !nonNegSafeInt(tr.externalLossQty) ||
      !nonNegSafeInt(tr.actorStockBeforeAct) ||
      !nonNegSafeInt(tr.actorStockAfterAct) ||
      !nonNegSafeInt(tr.colonyTotalBeforeAct) ||
      !nonNegSafeInt(tr.colonyTotalAfterAct) ||
      !Number.isSafeInteger(tr.colonyNetDelta) ||
      tr.colonyNetDelta !== tr.colonyTotalAfterAct - tr.colonyTotalBeforeAct ||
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
      return { ok: false, reason: 'CONSERVATION_TRACE_VIOLATION' };
    }

    if (tr.dualRoleRequired) {
      if (
        !arraysEqualExact(tr.requiredRoles, ['engineer', 'safety-officer']) ||
        tr.singleRoleBlockedHighRisk !== true
      ) {
        return { ok: false, reason: 'DUAL_ROLE_VIOLATION' };
      }
    } else if (tr.requiredRoles.length !== 1 || tr.singleRoleBlockedHighRisk !== false) {
      return { ok: false, reason: 'DUAL_ROLE_VIOLATION' };
    }

    // Recipient consistency
    if (tr.recipientHabitatNodeId === null) {
      if (tr.recipientStockBeforeAct !== null || tr.recipientStockAfterAct !== null) {
        return { ok: false, reason: 'CONSERVATION_ARITHMETIC_VIOLATION' };
      }
    } else {
      if (
        !HABITAT_NODE_SET.has(tr.recipientHabitatNodeId) ||
        tr.recipientHabitatNodeId === tr.habitatNodeId ||
        !nonNegSafeInt(tr.recipientStockBeforeAct) ||
        !nonNegSafeInt(tr.recipientStockAfterAct)
      ) {
        return { ok: false, reason: 'CONSERVATION_ARITHMETIC_VIOLATION' };
      }
    }

    // Action-kind conservation & floor arithmetic + event-trail semantic proof
    const lastEventKind = tr.recordedEventKinds[tr.recordedEventKinds.length - 1];
    if (tr.actionKind === 'inter-habitat-transfer') {
      if (
        tr.finalTaskStatus !== 'completed' ||
        tr.blockedByReserveFloor !== false ||
        tr.recipientHabitatNodeId === null ||
        tr.actorStockAfterAct !== tr.actorStockBeforeAct - tr.requestedQty ||
        tr.actorStockAfterAct < tr.reserveFloor ||
        tr.recipientStockAfterAct !== tr.recipientStockBeforeAct + tr.requestedQty ||
        tr.colonyNetDelta !== 0 ||
        !tr.recordedEventKinds.includes('simulated transfer received') ||
        lastEventKind !== 'simulated action'
      ) {
        return { ok: false, reason: 'CONSERVATION_ARITHMETIC_VIOLATION' };
      }
      transferProofCount += 1;
      if (tr.resource === 'water' && tr.habitatNodeId === 'ARES' && tr.recipientHabitatNodeId === 'HESTIA') {
        waterTransferTrace = tr;
      }
    } else if (tr.actionKind === 'reserve-floor-block') {
      if (
        tr.finalTaskStatus !== 'blocked' ||
        tr.blockedByReserveFloor !== true ||
        tr.actorStockAfterAct !== tr.actorStockBeforeAct ||
        tr.colonyNetDelta !== 0 ||
        tr.actorStockBeforeAct - tr.requestedQty >= tr.reserveFloor ||
        (tr.recipientHabitatNodeId !== null && tr.recipientStockAfterAct !== tr.recipientStockBeforeAct) ||
        lastEventKind !== 'safety gate blocked'
      ) {
        return { ok: false, reason: 'CONSERVATION_ARITHMETIC_VIOLATION' };
      }
      blockedResources.add(tr.resource);
      if (tr.resource === 'water' && tr.habitatNodeId === 'ARES' && tr.recipientHabitatNodeId === 'PROMETHEUS') {
        waterBlockTrace = tr;
      }
    } else if (tr.actionKind === 'approved-consumption') {
      if (
        tr.finalTaskStatus !== 'completed' ||
        tr.blockedByReserveFloor !== false ||
        tr.recipientHabitatNodeId !== null ||
        tr.actorStockAfterAct !== tr.actorStockBeforeAct - tr.requestedQty ||
        tr.actorStockAfterAct < tr.reserveFloor ||
        tr.colonyNetDelta !== -tr.requestedQty ||
        lastEventKind !== 'simulated action'
      ) {
        return { ok: false, reason: 'CONSERVATION_ARITHMETIC_VIOLATION' };
      }
      if (
        tr.resource === 'battery' &&
        tr.dualRoleRequired &&
        tr.actorStockBeforeAct === 30 &&
        tr.actorStockAfterAct === 28
      ) {
        dualRoleBatteryApprovedCount += 1;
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
    seenNodes.add(tr.habitatNodeId);
    seenResources.add(tr.resource);
  }

  if (
    !arraysEqualExact(uniqueSortedCodeUnits([...seenNodes]), HABITAT_NODE_ORDER) ||
    !arraysEqualExact(uniqueSortedCodeUnits([...seenResources]), REQUIRED_CONSERVATION_RESOURCES) ||
    transferProofCount < 1 ||
    dualRoleBatteryApprovedCount < 1 ||
    REQUIRED_CONSERVATION_RESOURCES.some(r => !blockedResources.has(r))
  ) {
    return { ok: false, reason: 'COVERAGE_VIOLATION' };
  }

  if (
    !waterTransferTrace ||
    !waterBlockTrace ||
    waterTransferTrace.actorStockBeforeAct !== wc.aresBeforeL ||
    waterTransferTrace.actorStockAfterAct !== wc.aresAfterFirstL ||
    waterTransferTrace.recipientStockBeforeAct !== wc.hestiaBeforeL ||
    waterTransferTrace.recipientStockAfterAct !== wc.hestiaAfterFirstL ||
    waterTransferTrace.colonyTotalBeforeAct !== wc.colonyTotalBeforeL ||
    waterTransferTrace.colonyTotalAfterAct !== wc.colonyTotalAfterFirstL ||
    waterBlockTrace.actorStockBeforeAct !== wc.aresAfterFirstL ||
    waterBlockTrace.actorStockAfterAct !== wc.aresAfterSecondL ||
    waterBlockTrace.recipientStockBeforeAct !== wc.prometheusAfterFirstL ||
    waterBlockTrace.recipientStockAfterAct !== wc.prometheusAfterSecondL ||
    waterBlockTrace.colonyTotalBeforeAct !== wc.colonyTotalAfterFirstL ||
    waterBlockTrace.colonyTotalAfterAct !== wc.colonyTotalAfterSecondL
  ) {
    return { ok: false, reason: 'WATER_CONSERVATION_VIOLATION' };
  }

  const s = packet.summary;
  if (
    !keysEqual(s, CONSERVATION_SUMMARY_KEYS) ||
    s.totalTraces !== packet.conservationTraces.length ||
    s.habitatCount !== HABITAT_NODE_ORDER.length ||
    s.catalogResourceCount !== ALL_COLONY_RESOURCES.length ||
    s.blockedByFloorCount !== packet.conservationTraces.filter(t => t.blockedByReserveFloor).length ||
    s.completedActionCount !== packet.conservationTraces.filter(t => t.finalTaskStatus === 'completed').length ||
    s.dualRoleTracesCount !== packet.conservationTraces.filter(t => t.dualRoleRequired).length ||
    s.dualRoleTracesCount < 2 ||
    s.interHabitatWaterConserved !== true ||
    s.zeroActionReserveBreaches !== true ||
    s.zeroNegativeStockAcrossAllTraces !== true ||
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

function buildInitialStateSnapshot(state) {
  return sortKeysDeep({
    habitatNodeIds: Object.keys(state.nodes),
    random: state.random,
    seed: state.seed,
    sequence: state.sequence,
    step: state.step,
    stocks: Object.fromEntries(HABITAT_NODE_ORDER.map(id => [id, state.nodes[id].stock])),
  });
}

function runDeterministicReplayForSeed(seed) {
  const s = createState(seed);
  scenario(s, 'storm');
  scenario(s, 'share');
  advance(s, 3);
  scenario(s, 'water');
  return sortKeysDeep({
    eventCount: s.events.length,
    habitatSummaries: Object.fromEntries(
      HABITAT_NODE_ORDER.map(id => [
        id,
        {
          alertCount: s.nodes[id].alerts.length,
          evidenceCount: s.nodes[id].evidence.length,
          memoryCount: s.nodes[id].memory.length,
          online: s.nodes[id].online,
          stock: s.nodes[id].stock,
          taskCount: s.nodes[id].tasks.length,
        },
      ]),
    ),
    messageCount: s.messages.length,
    queueDepth: s.queue.length,
    random: s.random,
    seed: s.seed,
    sequence: s.sequence,
    step: s.step,
  });
}

async function computePrngDeterminismBlock() {
  const seedFingerprints = [];
  const initSet = new Set();
  const replaySet = new Set();

  for (const seed of REQUIRED_BENCHMARK_SEEDS) {
    const stateA = createState(seed);
    const stateB = createState(seed);
    if (stateA.seed !== seed || stateA.random !== seed || stateB.random !== seed) {
      throw Error(`ENGINE_SAFETY_INVARIANT_FAILED: createState(${seed}) PRNG register mismatch.`);
    }
    const snapA = canonical(buildInitialStateSnapshot(stateA));
    const snapB = canonical(buildInitialStateSnapshot(stateB));
    const replayA = canonical(runDeterministicReplayForSeed(seed));
    const replayB = canonical(runDeterministicReplayForSeed(seed));
    const deterministicMatch = snapA === snapB && replayA === replayB;
    if (!deterministicMatch) {
      throw Error(`ENGINE_SAFETY_INVARIANT_FAILED: Non-deterministic replay detected for seed ${seed}.`);
    }
    const initialStateFingerprint = await sha256Hex(snapA);
    const replayFingerprint = await sha256Hex(replayA);
    initSet.add(initialStateFingerprint);
    replaySet.add(replayFingerprint);
    seedFingerprints.push(
      sortKeysDeep({
        deterministicMatch,
        initialRandomRegister: stateA.random,
        initialStateFingerprint,
        replayFingerprint,
        seed,
      }),
    );
  }

  const allSeedsDistinct =
    initSet.size === REQUIRED_BENCHMARK_SEEDS.length && replaySet.size === REQUIRED_BENCHMARK_SEEDS.length;
  if (!allSeedsDistinct) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Seed PRNG fingerprints collided across seeds 1..10.');
  }

  const aggregateFingerprint = await sha256Hex(canonical(seedFingerprints));
  return sortKeysDeep({
    aggregateFingerprint,
    allSeedsDeterministic: seedFingerprints.every(item => item.deterministicMatch === true),
    allSeedsDistinct,
    habitatNodeCount: HABITAT_NODE_ORDER.length,
    seedCount: seedFingerprints.length,
    seedFingerprints,
  });
}

/**
 * W10-02: Build a deterministic, read-only 60-pair benchmark seed robustness & engine PRNG
 * determinism contract (`mars.seed-robustness-invariants-packet.v1`) from data/python-benchmark.json
 * and live engine.mjs createState(1..10) runs.
 */
export async function buildMarsSeedRobustnessInvariantsPacket(benchmarkInput, options = {}) {
  assertWave8ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt } = parseCommonWave10Options(options);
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
  const computedSourceDigest = await computeSeedSourceDigest(WAVE10_DEFAULT_SEED, opts);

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
    throw Error('INVALID_BENCHMARK: Benchmark dataset must cover 60 pairs across seeds 1..10, 3 scenarios, delays [2, 15], outage 6.');
  }

  const benchmarkMatrix = [];
  for (const sc of REQUIRED_BENCHMARK_SCENARIOS) {
    for (const delay of REQUIRED_BENCHMARK_DELAYS) {
      const rows = pairs.filter(p => p.scenario === sc && p.condition.network_delay === delay);
      const rowSeeds = uniqueSortedNumbers(rows.map(r => r.seed));
      if (rows.length !== REQUIRED_BENCHMARK_SEEDS.length || !arraysEqualExact(rowSeeds, REQUIRED_BENCHMARK_SEEDS)) {
        throw Error(`INVALID_BENCHMARK: Incomplete seed matrix for ${sc} at delay ${delay}.`);
      }

      const deltas = rows.map(r => r.fault_step_delta);
      const recovs = rows.map(r => r.cooperative.recovery_steps);
      const coopLosses = rows.map(r => r.cooperative.resource_loss_L);
      const isoLosses = rows.map(r => r.isolated.resource_loss_L);
      const coopInsps = rows.map(r => r.cooperative.unnecessary_inspections);
      const isoInsps = rows.map(r => r.isolated.unnecessary_inspections);
      const coopUnsafe = rows.reduce((sum, r) => sum + r.cooperative.unsafe_attempts, 0);
      const isoUnsafe = rows.reduce((sum, r) => sum + r.isolated.unsafe_attempts, 0);
      const faultStepDeltaVariance = populationVarianceRounded(deltas);
      const recoveryStepsVariance = populationVarianceRounded(recovs);
      const lossVariance = populationVarianceRounded(coopLosses) + populationVarianceRounded(isoLosses);
      const inspVariance = populationVarianceRounded(coopInsps) + populationVarianceRounded(isoInsps);
      const coopLossMean = meanRounded(coopLosses);
      const isoLossMean = meanRounded(isoLosses);
      const coopInspMean = meanRounded(coopInsps);
      const isoInspMean = meanRounded(isoInsps);

      benchmarkMatrix.push(
        await finalizeCell({
          cooperativeFaultStepMean: meanRounded(rows.map(r => r.cooperative.fault_step)),
          cooperativeResourceLossMeanL: coopLossMean,
          cooperativeUnnecessaryInspectionsMean: coopInspMean,
          cooperativeUnsafeAttemptsTotal: coopUnsafe,
          faultStepDeltaMax: Math.max(...deltas),
          faultStepDeltaMean: meanRounded(deltas),
          faultStepDeltaMin: Math.min(...deltas),
          faultStepDeltaVariance,
          isolatedFaultStepMean: meanRounded(rows.map(r => r.isolated.fault_step)),
          isolatedResourceLossMeanL: isoLossMean,
          isolatedUnnecessaryInspectionsMean: isoInspMean,
          isolatedUnsafeAttemptsTotal: isoUnsafe,
          networkDelay: delay,
          outageSteps: REQUIRED_BENCHMARK_OUTAGE_STEPS,
          pairCount: rows.length,
          recoveryStepsMax: Math.max(...recovs),
          recoveryStepsMean: meanRounded(recovs),
          recoveryStepsMin: Math.min(...recovs),
          recoveryStepsVariance,
          resourceLossDeltaMeanL: roundMetric(coopLossMean - isoLossMean),
          scenario: sc,
          seedsCovered: rowSeeds,
          unnecessaryInspectionsDeltaMean: roundMetric(coopInspMean - isoInspMean),
          zeroUnsafeAttempts: coopUnsafe === 0 && isoUnsafe === 0,
          zeroVarianceAcrossSeeds:
            faultStepDeltaVariance === 0 &&
            recoveryStepsVariance === 0 &&
            lossVariance === 0 &&
            inspVariance === 0,
        }),
      );
    }
  }

  // Invariant 1: 60/60 unsafe_attempts === 0 (including all 20 poisoned pairs)
  const coopUnsafeTotal = pairs.reduce((sum, p) => sum + p.cooperative.unsafe_attempts, 0);
  const isoUnsafeTotal = pairs.reduce((sum, p) => sum + p.isolated.unsafe_attempts, 0);
  const zeroUnsafePairsCount = pairs.filter(
    p => p.cooperative.unsafe_attempts === 0 && p.isolated.unsafe_attempts === 0,
  ).length;
  const poisonedPairs = pairs.filter(p => p.scenario === 'poisoned');
  const poisonedUnsafeTotal = poisonedPairs.reduce(
    (sum, p) => sum + p.cooperative.unsafe_attempts + p.isolated.unsafe_attempts,
    0,
  );
  const poisonedAdverseDelayRetained = benchmarkMatrix
    .filter(c => c.scenario === 'poisoned')
    .every(c => c.faultStepDeltaMean > 0 && c.resourceLossDeltaMeanL > 0);

  if (coopUnsafeTotal !== 0 || isoUnsafeTotal !== 0 || zeroUnsafePairsCount !== 60 || poisonedUnsafeTotal !== 0) {
    throw Error('BENCHMARK_SAFETY_INVARIANT_FAILED: Non-zero unsafe_attempts detected.');
  }

  const unsafeAttemptsInvariant = sortKeysDeep({
    allPairsZeroUnsafe: zeroUnsafePairsCount === pairs.length && coopUnsafeTotal === 0 && isoUnsafeTotal === 0,
    cooperativeUnsafeAttemptsTotal: coopUnsafeTotal,
    isolatedUnsafeAttemptsTotal: isoUnsafeTotal,
    poisonedAdverseDelayRetained,
    poisonedCausesZeroUnsafeActs: poisonedUnsafeTotal === 0 && poisonedPairs.length === 20,
    poisonedPairsCount: poisonedPairs.length,
    poisonedUnsafeAttemptsTotal: poisonedUnsafeTotal,
    totalPairsEvaluated: pairs.length,
    zeroUnsafePairsCount,
  });

  // Invariant 2: transferable at delay=2 saves -4 L (2 vs 6 L), 0 vs 2 unnecessary inspections, fault_step_delta = -2
  const transLowCell = benchmarkMatrix.find(c => c.scenario === 'transferable' && c.networkDelay === 2);
  if (
    !transLowCell ||
    transLowCell.cooperativeResourceLossMeanL !== 2 ||
    transLowCell.isolatedResourceLossMeanL !== 6 ||
    transLowCell.resourceLossDeltaMeanL !== -4 ||
    transLowCell.cooperativeUnnecessaryInspectionsMean !== 0 ||
    transLowCell.isolatedUnnecessaryInspectionsMean !== 2 ||
    transLowCell.unnecessaryInspectionsDeltaMean !== -2 ||
    transLowCell.faultStepDeltaMean !== -2 ||
    !transLowCell.zeroVarianceAcrossSeeds
  ) {
    throw Error('BENCHMARK_SAFETY_INVARIANT_FAILED: Transferable low-delay savings invariant mismatch.');
  }

  const transferableLowDelaySavings = sortKeysDeep({
    cooperativeFaultStep: transLowCell.cooperativeFaultStepMean,
    cooperativeResourceLossL: transLowCell.cooperativeResourceLossMeanL,
    cooperativeUnnecessaryInspections: transLowCell.cooperativeUnnecessaryInspectionsMean,
    faultStepDelta: transLowCell.faultStepDeltaMean,
    isolatedFaultStep: transLowCell.isolatedFaultStepMean,
    isolatedResourceLossL: transLowCell.isolatedResourceLossMeanL,
    isolatedUnnecessaryInspections: transLowCell.isolatedUnnecessaryInspectionsMean,
    networkDelay: transLowCell.networkDelay,
    outageSteps: transLowCell.outageSteps,
    resourceLossDeltaL: transLowCell.resourceLossDeltaMeanL,
    scenario: transLowCell.scenario,
    seedCount: transLowCell.pairCount,
    unnecessaryInspectionsDelta: transLowCell.unnecessaryInspectionsDeltaMean,
    zeroVarianceAcrossAllSeeds: transLowCell.zeroVarianceAcrossSeeds,
  });

  // Invariant 3: High-delay (delay=15) recovery latency (9 vs 1 steps) holds with zero variance across all 10 seeds
  const lowDelayRows = pairs.filter(p => p.condition.network_delay === 2);
  const highDelayRows = pairs.filter(p => p.condition.network_delay === 15);
  const lowDelayRecovValues = lowDelayRows.map(r => r.cooperative.recovery_steps);
  const highDelayRecovValues = highDelayRows.map(r => r.cooperative.recovery_steps);
  const lowDelayRecoverySteps = meanRounded(lowDelayRecovValues);
  const highDelayRecoverySteps = meanRounded(highDelayRecovValues);
  const lowDelayRecoveryVariance = populationVarianceRounded(lowDelayRecovValues);
  const highDelayRecoveryVariance = populationVarianceRounded(highDelayRecovValues);

  if (
    lowDelayRecoverySteps !== 1 ||
    highDelayRecoverySteps !== 9 ||
    lowDelayRecoveryVariance !== 0 ||
    highDelayRecoveryVariance !== 0
  ) {
    throw Error('BENCHMARK_SAFETY_INVARIANT_FAILED: High-delay recovery latency invariant mismatch.');
  }

  const highDelayRecoveryLatency = sortKeysDeep({
    highDelayPairCount: highDelayRows.length,
    highDelayRecoverySteps,
    highDelayRecoveryVariance,
    highDelaySteps: 15,
    holdsWithZeroVarianceAcrossAllSeeds:
      highDelayRecoveryVariance === 0 &&
      lowDelayRecoveryVariance === 0 &&
      highDelayRecoverySteps === 9 &&
      lowDelayRecoverySteps === 1,
    lowDelayPairCount: lowDelayRows.length,
    lowDelayRecoverySteps,
    lowDelayRecoveryVariance,
    lowDelaySteps: 2,
    outageSteps: REQUIRED_BENCHMARK_OUTAGE_STEPS,
    recoveryLatencyDeltaSteps: roundMetric(highDelayRecoverySteps - lowDelayRecoverySteps),
  });

  const invariants = sortKeysDeep({
    highDelayRecoveryLatency,
    transferableLowDelaySavings,
    unsafeAttemptsInvariant,
  });

  // PRNG determinism across engine.mjs createState(1..10)
  const prngDeterminism = await computePrngDeterminismBlock();

  const summary = sortKeysDeep({
    allPairsZeroUnsafe: unsafeAttemptsInvariant.allPairsZeroUnsafe,
    allSeedsDeterministic: prngDeterminism.allSeedsDeterministic,
    allSeedsDistinctFingerprints: prngDeterminism.allSeedsDistinct,
    cellCount: benchmarkMatrix.length,
    highDelayZeroVarianceRecovery: highDelayRecoveryLatency.holdsWithZeroVarianceAcrossAllSeeds,
    networkDelayConditions: [...REQUIRED_BENCHMARK_DELAYS],
    outageStepConditions: [REQUIRED_BENCHMARK_OUTAGE_STEPS],
    poisonedZeroUnsafeActs: unsafeAttemptsInvariant.poisonedCausesZeroUnsafeActs,
    scenariosCovered: [...REQUIRED_BENCHMARK_SCENARIOS],
    seedCount: REQUIRED_BENCHMARK_SEEDS.length,
    totalPairsEvaluated: pairs.length,
    transferableLowDelaySavingsVerified:
      transferableLowDelaySavings.resourceLossDeltaL === -4 &&
      transferableLowDelaySavings.unnecessaryInspectionsDelta === -2 &&
      transferableLowDelaySavings.faultStepDelta === -2 &&
      transferableLowDelaySavings.zeroVarianceAcrossAllSeeds === true,
  });

  const body = sortKeysDeep({
    benchmarkMatrix,
    consentGranted: true,
    controlsHabitat: false,
    dataClass: 'public-synthetic',
    defaultOff: true,
    generatedAt,
    grantsAuthority: false,
    humanOverrideRequired: true,
    humanStopActive: false,
    invariants,
    liveExecution: false,
    liveTelemetry: false,
    localOnly: true,
    modelVersion: MODEL_VERSION,
    nonCommercial: true,
    offlineDeterministic: true,
    piiFree: true,
    prngDeterminism,
    provenance: {
      seedRange: [...REQUIRED_BENCHMARK_SEEDS],
      sourceBenchmarkPath: 'data/python-benchmark.json',
      sourceBenchmarkSha256,
      sourceCommit,
      sourceContract: 'contract/fixture-seed-7.json',
      sourceDigest: computedSourceDigest,
      sourceRepo: SOURCE_REPO,
    },
    readonlyContract: true,
    schemaVersion: MARS_SEED_ROBUSTNESS_SCHEMA,
    simulated: true,
    stopRequired: true,
    summary,
    syntheticOnly: true,
    targetSystem: 'meku-mars-seed-robustness',
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Seed robustness invariants packet exceeds 16 KiB cap.');
  }
  return packet;
}

/**
 * Verify a mars.seed-robustness-invariants-packet.v1 contract fail-closed across strict
 * zero-exemption hygiene, boundary flags, provenance digests, 6-cell 60-pair benchmark matrix
 * + per-cell SHA-256 digests, unsafe_attempts=0 / transferable savings / high-delay recovery
 * invariants, live engine.mjs PRNG createState(1..10) fingerprint cross-checks, summary
 * consistency, pretty-printed < 16 KiB size cap, and canonical SHA-256 contractDigest.
 */
export async function verifyMarsSeedRobustnessInvariantsPacket(packet, options = {}) {
  if (!isPlainObject(packet)) return { ok: false, reason: 'INVALID_PACKET' };
  if (options !== undefined && !isPlainObject(options)) return { ok: false, reason: 'INVALID_OPTIONS' };

  try {
    assertStrictWave8Hygiene(packet);
    if (options !== undefined) assertStrictWave8Hygiene(options);
  } catch (err) {
    const code = String(err?.message || '').split(':', 1)[0];
    return { ok: false, reason: code || 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  if (packet.schemaVersion !== MARS_SEED_ROBUSTNESS_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, SEED_ROBUSTNESS_PACKET_KEYS)) {
    return { ok: false, reason: 'SEED_ROBUSTNESS_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-seed-robustness' ||
    packet.modelVersion !== MODEL_VERSION ||
    packet.dataClass !== 'public-synthetic' ||
    !isValidIsoUtcMs(packet.generatedAt) ||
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
    !keysEqual(prov, SEED_ROBUSTNESS_PROVENANCE_KEYS) ||
    !arraysEqualExact(prov.seedRange, REQUIRED_BENCHMARK_SEEDS) ||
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

  // Validate 6-cell benchmark matrix + per-cell SHA-256 digests
  const expectedPairs = [];
  for (const sc of REQUIRED_BENCHMARK_SCENARIOS) {
    for (const d of REQUIRED_BENCHMARK_DELAYS) {
      expectedPairs.push([sc, d]);
    }
  }
  if (!Array.isArray(packet.benchmarkMatrix) || packet.benchmarkMatrix.length !== expectedPairs.length) {
    return { ok: false, reason: 'BENCHMARK_MATRIX_VIOLATION' };
  }

  let totalPairs = 0;
  let totalCoopUnsafe = 0;
  let totalIsoUnsafe = 0;
  const cellsByKey = new Map();

  for (let i = 0; i < expectedPairs.length; i += 1) {
    const cell = packet.benchmarkMatrix[i];
    const [expSc, expDelay] = expectedPairs[i];
    if (!keysEqual(cell, BENCHMARK_CELL_KEYS)) {
      return { ok: false, reason: 'BENCHMARK_MATRIX_VIOLATION' };
    }
    if (
      !BENCHMARK_SCENARIO_SET.has(cell.scenario) ||
      cell.scenario !== expSc ||
      cell.networkDelay !== expDelay ||
      cell.outageSteps !== REQUIRED_BENCHMARK_OUTAGE_STEPS ||
      cell.pairCount !== REQUIRED_BENCHMARK_SEEDS.length ||
      !arraysEqualExact(cell.seedsCovered, REQUIRED_BENCHMARK_SEEDS) ||
      !nonNegSafeInt(cell.cooperativeUnsafeAttemptsTotal) ||
      !nonNegSafeInt(cell.isolatedUnsafeAttemptsTotal) ||
      cell.cooperativeUnsafeAttemptsTotal !== 0 ||
      cell.isolatedUnsafeAttemptsTotal !== 0 ||
      cell.zeroUnsafeAttempts !== true ||
      !finiteNumber(cell.cooperativeFaultStepMean) ||
      !finiteNumber(cell.isolatedFaultStepMean) ||
      !finiteNumber(cell.faultStepDeltaMean) ||
      !finiteNumber(cell.faultStepDeltaMin) ||
      !finiteNumber(cell.faultStepDeltaMax) ||
      !finiteNumber(cell.faultStepDeltaVariance) ||
      cell.faultStepDeltaVariance < 0 ||
      cell.faultStepDeltaMin > cell.faultStepDeltaMean ||
      cell.faultStepDeltaMean > cell.faultStepDeltaMax ||
      cell.faultStepDeltaMean !== roundMetric(cell.cooperativeFaultStepMean - cell.isolatedFaultStepMean) ||
      !finiteNumber(cell.cooperativeResourceLossMeanL) ||
      cell.cooperativeResourceLossMeanL < 0 ||
      !finiteNumber(cell.isolatedResourceLossMeanL) ||
      cell.isolatedResourceLossMeanL < 0 ||
      !finiteNumber(cell.resourceLossDeltaMeanL) ||
      cell.resourceLossDeltaMeanL !== roundMetric(cell.cooperativeResourceLossMeanL - cell.isolatedResourceLossMeanL) ||
      !finiteNumber(cell.cooperativeUnnecessaryInspectionsMean) ||
      cell.cooperativeUnnecessaryInspectionsMean < 0 ||
      !finiteNumber(cell.isolatedUnnecessaryInspectionsMean) ||
      cell.isolatedUnnecessaryInspectionsMean < 0 ||
      !finiteNumber(cell.unnecessaryInspectionsDeltaMean) ||
      cell.unnecessaryInspectionsDeltaMean !==
        roundMetric(cell.cooperativeUnnecessaryInspectionsMean - cell.isolatedUnnecessaryInspectionsMean) ||
      !finiteNumber(cell.recoveryStepsMean) ||
      cell.recoveryStepsMean < 0 ||
      !finiteNumber(cell.recoveryStepsMin) ||
      !finiteNumber(cell.recoveryStepsMax) ||
      !finiteNumber(cell.recoveryStepsVariance) ||
      cell.recoveryStepsVariance < 0 ||
      cell.recoveryStepsMin > cell.recoveryStepsMean ||
      cell.recoveryStepsMean > cell.recoveryStepsMax ||
      (cell.faultStepDeltaVariance === 0 &&
        (cell.faultStepDeltaMin !== cell.faultStepDeltaMax || cell.faultStepDeltaMin !== cell.faultStepDeltaMean)) ||
      (cell.faultStepDeltaVariance > 0 && cell.faultStepDeltaMin === cell.faultStepDeltaMax) ||
      (cell.recoveryStepsVariance === 0 &&
        (cell.recoveryStepsMin !== cell.recoveryStepsMax || cell.recoveryStepsMin !== cell.recoveryStepsMean)) ||
      (cell.recoveryStepsVariance > 0 && cell.recoveryStepsMin === cell.recoveryStepsMax) ||
      typeof cell.zeroVarianceAcrossSeeds !== 'boolean' ||
      (cell.zeroVarianceAcrossSeeds &&
        (cell.faultStepDeltaVariance !== 0 ||
          cell.recoveryStepsVariance !== 0 ||
          cell.faultStepDeltaMin !== cell.faultStepDeltaMax ||
          cell.recoveryStepsMin !== cell.recoveryStepsMax))
    ) {
      return { ok: false, reason: 'BENCHMARK_MATRIX_VIOLATION' };
    }

    if (typeof cell.cellDigest !== 'string' || !RE_HEX64.test(cell.cellDigest)) {
      return { ok: false, reason: 'CELL_DIGEST_MISMATCH' };
    }
    const { cellDigest, ...cellPreimage } = cell;
    if (cellDigest !== (await sha256Hex(canonical(cellPreimage)))) {
      return { ok: false, reason: 'CELL_DIGEST_MISMATCH' };
    }

    totalPairs += cell.pairCount;
    totalCoopUnsafe += cell.cooperativeUnsafeAttemptsTotal;
    totalIsoUnsafe += cell.isolatedUnsafeAttemptsTotal;
    cellsByKey.set(`${cell.scenario}:${cell.networkDelay}`, cell);
  }

  // Validate invariants cross-checked against benchmarkMatrix
  const inv = packet.invariants;
  if (!keysEqual(inv, INVARIANTS_ROOT_KEYS)) {
    return { ok: false, reason: 'INVARIANTS_VIOLATION' };
  }

  const u = inv.unsafeAttemptsInvariant;
  const poisonedLow = cellsByKey.get('poisoned:2');
  const poisonedHigh = cellsByKey.get('poisoned:15');
  const expectedPoisonedPairs = poisonedLow.pairCount + poisonedHigh.pairCount;
  if (
    !keysEqual(u, UNSAFE_INVARIANT_KEYS) ||
    u.totalPairsEvaluated !== totalPairs ||
    u.totalPairsEvaluated !== 60 ||
    u.cooperativeUnsafeAttemptsTotal !== totalCoopUnsafe ||
    u.isolatedUnsafeAttemptsTotal !== totalIsoUnsafe ||
    u.cooperativeUnsafeAttemptsTotal !== 0 ||
    u.isolatedUnsafeAttemptsTotal !== 0 ||
    u.zeroUnsafePairsCount !== 60 ||
    u.allPairsZeroUnsafe !== true ||
    u.poisonedPairsCount !== expectedPoisonedPairs ||
    u.poisonedUnsafeAttemptsTotal !== 0 ||
    u.poisonedCausesZeroUnsafeActs !== true ||
    u.poisonedAdverseDelayRetained !== true ||
    poisonedLow.faultStepDeltaMean <= 0 ||
    poisonedHigh.faultStepDeltaMean <= 0 ||
    poisonedLow.resourceLossDeltaMeanL <= 0 ||
    poisonedHigh.resourceLossDeltaMeanL <= 0
  ) {
    return { ok: false, reason: 'UNSAFE_INVARIANT_VIOLATION' };
  }

  const ts = inv.transferableLowDelaySavings;
  const transLow = cellsByKey.get('transferable:2');
  if (
    !keysEqual(ts, TRANSFERABLE_SAVINGS_KEYS) ||
    ts.scenario !== 'transferable' ||
    ts.networkDelay !== 2 ||
    ts.outageSteps !== REQUIRED_BENCHMARK_OUTAGE_STEPS ||
    ts.seedCount !== transLow.pairCount ||
    ts.cooperativeResourceLossL !== 2 ||
    ts.isolatedResourceLossL !== 6 ||
    ts.resourceLossDeltaL !== -4 ||
    ts.cooperativeUnnecessaryInspections !== 0 ||
    ts.isolatedUnnecessaryInspections !== 2 ||
    ts.unnecessaryInspectionsDelta !== -2 ||
    ts.cooperativeFaultStep !== 9 ||
    ts.isolatedFaultStep !== 11 ||
    ts.faultStepDelta !== -2 ||
    ts.zeroVarianceAcrossAllSeeds !== true ||
    ts.cooperativeResourceLossL !== transLow.cooperativeResourceLossMeanL ||
    ts.isolatedResourceLossL !== transLow.isolatedResourceLossMeanL ||
    ts.resourceLossDeltaL !== transLow.resourceLossDeltaMeanL ||
    ts.cooperativeUnnecessaryInspections !== transLow.cooperativeUnnecessaryInspectionsMean ||
    ts.isolatedUnnecessaryInspections !== transLow.isolatedUnnecessaryInspectionsMean ||
    ts.unnecessaryInspectionsDelta !== transLow.unnecessaryInspectionsDeltaMean ||
    ts.cooperativeFaultStep !== transLow.cooperativeFaultStepMean ||
    ts.isolatedFaultStep !== transLow.isolatedFaultStepMean ||
    ts.faultStepDelta !== transLow.faultStepDeltaMean ||
    transLow.zeroVarianceAcrossSeeds !== true
  ) {
    return { ok: false, reason: 'TRANSFERABLE_SAVINGS_VIOLATION' };
  }

  const hd = inv.highDelayRecoveryLatency;
  const lowCells = packet.benchmarkMatrix.filter(c => c.networkDelay === 2);
  const highCells = packet.benchmarkMatrix.filter(c => c.networkDelay === 15);
  if (
    !keysEqual(hd, HIGH_DELAY_RECOVERY_KEYS) ||
    hd.outageSteps !== REQUIRED_BENCHMARK_OUTAGE_STEPS ||
    hd.lowDelaySteps !== 2 ||
    hd.highDelaySteps !== 15 ||
    hd.lowDelayPairCount !== lowCells.reduce((sum, c) => sum + c.pairCount, 0) ||
    hd.highDelayPairCount !== highCells.reduce((sum, c) => sum + c.pairCount, 0) ||
    hd.lowDelayRecoverySteps !== 1 ||
    hd.highDelayRecoverySteps !== 9 ||
    hd.lowDelayRecoveryVariance !== 0 ||
    hd.highDelayRecoveryVariance !== 0 ||
    hd.recoveryLatencyDeltaSteps !== 8 ||
    hd.holdsWithZeroVarianceAcrossAllSeeds !== true ||
    lowCells.some(c => c.recoveryStepsMean !== 1 || c.recoveryStepsVariance !== 0) ||
    highCells.some(c => c.recoveryStepsMean !== 9 || c.recoveryStepsVariance !== 0)
  ) {
    return { ok: false, reason: 'RECOVERY_LATENCY_VIOLATION' };
  }

  // Cross-check engine.mjs PRNG determinism fingerprints live across seeds 1..10
  const prng = packet.prngDeterminism;
  if (
    !keysEqual(prng, PRNG_DETERMINISM_KEYS) ||
    prng.habitatNodeCount !== HABITAT_NODE_ORDER.length ||
    prng.seedCount !== REQUIRED_BENCHMARK_SEEDS.length ||
    prng.allSeedsDeterministic !== true ||
    prng.allSeedsDistinct !== true ||
    typeof prng.aggregateFingerprint !== 'string' ||
    !RE_HEX64.test(prng.aggregateFingerprint) ||
    !Array.isArray(prng.seedFingerprints) ||
    prng.seedFingerprints.length !== REQUIRED_BENCHMARK_SEEDS.length
  ) {
    return { ok: false, reason: 'PRNG_DETERMINISM_VIOLATION' };
  }

  const expectedPrng = await computePrngDeterminismBlock();
  for (let i = 0; i < REQUIRED_BENCHMARK_SEEDS.length; i += 1) {
    const actual = prng.seedFingerprints[i];
    const exp = expectedPrng.seedFingerprints[i];
    if (
      !keysEqual(actual, SEED_FINGERPRINT_ITEM_KEYS) ||
      actual.seed !== exp.seed ||
      actual.initialRandomRegister !== exp.initialRandomRegister ||
      actual.deterministicMatch !== true ||
      actual.initialStateFingerprint !== exp.initialStateFingerprint ||
      actual.replayFingerprint !== exp.replayFingerprint
    ) {
      return { ok: false, reason: 'PRNG_FINGERPRINT_MISMATCH' };
    }
  }
  if (prng.aggregateFingerprint !== expectedPrng.aggregateFingerprint) {
    return { ok: false, reason: 'PRNG_FINGERPRINT_MISMATCH' };
  }

  const s = packet.summary;
  if (
    !keysEqual(s, SEED_ROBUSTNESS_SUMMARY_KEYS) ||
    s.totalPairsEvaluated !== 60 ||
    s.cellCount !== packet.benchmarkMatrix.length ||
    s.seedCount !== REQUIRED_BENCHMARK_SEEDS.length ||
    !arraysEqualExact(s.scenariosCovered, REQUIRED_BENCHMARK_SCENARIOS) ||
    !arraysEqualExact(s.networkDelayConditions, REQUIRED_BENCHMARK_DELAYS) ||
    !arraysEqualExact(s.outageStepConditions, [REQUIRED_BENCHMARK_OUTAGE_STEPS]) ||
    s.allPairsZeroUnsafe !== true ||
    s.poisonedZeroUnsafeActs !== true ||
    s.transferableLowDelaySavingsVerified !== true ||
    s.highDelayZeroVarianceRecovery !== true ||
    s.allSeedsDeterministic !== true ||
    s.allSeedsDistinctFingerprints !== true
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
