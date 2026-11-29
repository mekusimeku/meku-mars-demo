// MEKU MARS Wave 8 read-only deterministic contract builders & fail-closed verifiers
// (zero-dependency ES module; browser Web Crypto + Node 22 compatible):
//   1. W8-01: buildMarsMyceliumSporePacket / verifyMarsMyceliumSporePacket
//             -> mars.mycelium-spore-packet.v1 (contract/mycelium-spore-packet.json)
//   2. W8-02: buildMarsNeuraCalibrationBundle / verifyMarsNeuraCalibrationBundle
//             -> mars.neura-calibration-bundle.v1 (contract/neura-calibration-bundle.json)
// Purely synthetic, read-only, non-commercial, offline-deterministic, zero-exemption hygiene,
// canonical sorted-key JSON with verifiable SHA-256 digests, bounded strictly < 16 KiB.

import { createState, scenario, advance, RESERVES } from '../engine.mjs';
import {
  canonical,
  sha256Hex,
  publicSummary,
  SUMMARY_SCHEMA,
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
  finiteNumber,
  nonNegSafeInt,
  roundMetric,
  isValidIsoUtcMs,
  hasOwn,
  utf8ByteLength,
} from './evidence-packets.mjs';

export const MARS_MYCELIUM_SPORE_SCHEMA = 'mars.mycelium-spore-packet.v1';
export const MARS_NEURA_CALIBRATION_SCHEMA = 'mars.neura-calibration-bundle.v1';

export const SEED7_SOURCE_COMMIT = '62abcca764e8636c2a59f29c34d86ff582b85b4e';
export const SEED7_GENERATED_AT = '2026-11-16T00:00:00.000Z';
export const SEED7_SIMULATION_ID = 'storm-share-water-seed-7';

export const WAVE8_DEFAULT_SOURCE_COMMIT = 'cd75e7344c0f900e1d28e693c956092001938b69';
export const WAVE8_DEFAULT_GENERATED_AT = '2026-11-30T00:00:00.000Z';
export const WAVE8_DEFAULT_SEED = 7;

export const MAX_SPORE_CAPSULES = 16;
export const MAX_SPORE_TTL_STEPS = 12;
export const MAX_SPORE_HOPS = 4;
const MAX_BENCHMARK_INPUT_BYTES = 512 * 1024;

export const HABITAT_NODE_ORDER = Object.freeze(['ARES', 'HESTIA', 'PROMETHEUS']);
const HABITAT_NODE_SET = new Set(HABITAT_NODE_ORDER);
const SPORE_TARGET_SET = new Set([...HABITAT_NODE_ORDER, 'CLUSTER-MESH']);

export const REQUIRED_ENV_DOMAINS = Object.freeze([
  'atmosphere',
  'oxygen',
  'power',
  'radiation',
  'thermal',
  'water',
]);

export const REQUIRED_SI_UNITS = Object.freeze(['%', 'K', 'W/m2', 'kPa', 'kg', 'mSv/day']);
const ALLOWED_SI_UNITS = new Set(REQUIRED_SI_UNITS);
const ALLOWED_CAPSULE_UNITS = new Set([...REQUIRED_SI_UNITS, 'L', 'kWh', 'count']);

export const REQUIRED_CLIMATE_ZONES = Object.freeze([
  'equatorial',
  'lava-tube',
  'polar',
  'pressurized-hab',
]);
const ALLOWED_CLIMATE_ZONES = new Set(REQUIRED_CLIMATE_ZONES);

const ALLOWED_MARGIN_BANDS = new Set([
  'above-ceiling',
  'at-ceiling',
  'below-reserve',
  'caution',
  'nominal',
  'reserve-floor',
]);
const ALLOWED_LIMIT_KINDS = new Set(['ceiling', 'floor']);
const ALLOWED_CAPSULE_KINDS = new Set([
  'link-outage-notice',
  'quarantine-notice',
  'reserve-alert',
  'telemetry-heartbeat',
]);
const ALLOWED_CALIBRATION_STATUSES = new Set([
  'at-reserve-floor',
  'calibrated',
  'degraded-dust-storm',
  'disputed-needs-third-sensor',
  'near-reserve-floor',
]);
const ALLOWED_COVERAGE_BANDS = new Set(['baseline', 'calibrated-synthetic', 'partial', 'sparse']);
const ALLOWED_CLIMATE_AUDIT_STATUSES = new Set([
  'incomplete-requires-field-calibration',
  'partial-synthetic-baseline',
  'sparse-unverified-subsurface',
  'synthetic-demo-covered',
]);
const ALLOWED_ASSUMPTION_STATUSES = new Set([
  'falsified',
  'missing-evidence',
  'provisional-synthetic',
  'supported-synthetic',
  'under-review',
]);

const RE_HEX40 = /^[0-9a-f]{40}$/;
const RE_HEX64 = /^[0-9a-f]{64}$/;
const RE_SIM_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
const RE_TAG = /^[a-z0-9][a-z0-9-]{0,35}$/;
const RE_RESERVE_KEY = /^[a-z_]{1,20}$/;
const RE_CAPSULE_ID = /^spore-[a-z0-9-]{3,56}$/;
const RE_CHANNEL_ID = /^ch-[a-z0-9-]{3,48}$/;
const RE_DOMAIN_ID = /^[a-z0-9-]{3,36}$/;
const RE_ASSUMPTION_ID = /^asm-\d{2}-[a-z0-9-]{3,48}$/;

const MYCELIUM_PACKET_KEYS = [
  'consentGranted',
  'contractDigest',
  'controlsHabitat',
  'dataClass',
  'defaultOff',
  'environmentalSummary',
  'generatedAt',
  'grantsAuthority',
  'habitatNodeId',
  'habitatNodes',
  'humanOverrideRequired',
  'humanStopActive',
  'liveExecution',
  'liveTelemetry',
  'localOnly',
  'maxSporeCapsules',
  'modelVersion',
  'nonCommercial',
  'offlineDeterministic',
  'piiFree',
  'provenance',
  'readonlyContract',
  'schemaVersion',
  'seed',
  'simulated',
  'solIndex',
  'sporeCapsules',
  'stopRequired',
  'syntheticOnly',
  'targetSystem',
  'tickIndex',
];

const MYCELIUM_PROVENANCE_KEYS = [
  'seed',
  'simulationId',
  'solIndex',
  'sourceCommit',
  'sourceContract',
  'sourceDigest',
  'sourceEvidenceDigest',
  'sourceRepo',
  'sourceSchema',
  'tickIndex',
];

const MYCELIUM_HABITAT_NODE_KEYS = [
  'alerts',
  'atOrBelowReserve',
  'batteryKwh',
  'energyKwh',
  'habitatNodeId',
  'marginBand',
  'online',
  'oxygenKg',
  'pendingTasks',
  'quarantinedPackages',
  'waterL',
];

const ENV_CHANNEL_KEYS = [
  'alertActive',
  'limitKind',
  'marginBand',
  'nominalMax',
  'nominalMin',
  'safetyBound',
  'unit',
  'value',
];

const ENV_EXPECTED_SPECS = Object.freeze({
  atmosphere: Object.freeze({ unit: 'kPa', limitKind: 'floor' }),
  oxygen: Object.freeze({ unit: 'kg', limitKind: 'floor' }),
  power: Object.freeze({ unit: 'kWh', limitKind: 'floor' }),
  radiation: Object.freeze({ unit: 'mSv/day', limitKind: 'ceiling' }),
  thermal: Object.freeze({ unit: 'K', limitKind: 'floor' }),
  water: Object.freeze({ unit: 'L', limitKind: 'floor' }),
});

const SPORE_CAPSULE_KEYS = [
  'capsuleId',
  'consentPosture',
  'hopCount',
  'kind',
  'maxHops',
  'metric',
  'originHabitatNodeId',
  'payloadDigest',
  'routingTags',
  'targetHabitatNodeId',
  'ttlSteps',
];

const SPORE_CONSENT_KEYS = [
  'defaultOff',
  'humanOverrideRequired',
  'nonCommercial',
  'offlineDeterministic',
  'readonlyContract',
  'stopRequired',
];

const SPORE_METRIC_KEYS = ['domain', 'marginBand', 'safetyBound', 'unit', 'value'];

const NEURA_BUNDLE_KEYS = [
  'benchmarkCalibrationAnchor',
  'climateAuditSummary',
  'climateFootprints',
  'consentGranted',
  'contractDigest',
  'controlsHabitat',
  'dataClass',
  'generatedAt',
  'grantsAuthority',
  'humanReviewRequired',
  'humanStopActive',
  'liveExecution',
  'liveTelemetry',
  'localOnly',
  'modelVersion',
  'nonCommercial',
  'offlineDeterministic',
  'provenance',
  'rankedAssumptions',
  'readonlyContract',
  'schemaVersion',
  'seed',
  'sensorChannels',
  'siUnitsCovered',
  'simulated',
  'syntheticOnly',
  'targetSystem',
];

const NEURA_PROVENANCE_KEYS = [
  'seed',
  'sourceBenchmarkPath',
  'sourceBenchmarkSha256',
  'sourceCommit',
  'sourceContract',
  'sourceDigest',
  'sourceRepo',
];

const NEURA_BENCHMARK_ANCHOR_KEYS = [
  'isolatedWaterLossMeanL',
  'pairCount',
  'poisonedFaultDeltaMeanSteps',
  'sourceBenchmarkPath',
  'sourceBenchmarkSha256',
  'transferableCoopWaterLossMeanL',
  'zeroUnsafeAttempts',
];

const NEURA_CLIMATE_SUMMARY_KEYS = [
  'fieldCertified',
  'totalMissingBands',
  'zonesCovered',
  'zonesWithMissingBands',
];

const NEURA_CLIMATE_ZONE_KEYS = [
  'ambientPressureKpa',
  'auditStatus',
  'coverageBand',
  'coverageRatioPct',
  'hasMissingBands',
  'missingBands',
  'radiationBaselineMsvDay',
  'solarFluxPeakWm2',
  'surfaceTempMaxK',
  'surfaceTempMinK',
  'zoneId',
];

const NEURA_SENSOR_CHANNEL_KEYS = [
  'calibrationOffset',
  'calibrationStatus',
  'channelId',
  'domain',
  'habitatNodeId',
  'hardMax',
  'hardMin',
  'measuredValue',
  'nominalMax',
  'nominalMin',
  'sampleCount',
  'uncertaintyBound',
  'unit',
];

const NEURA_ASSUMPTION_KEYS = [
  'claim',
  'confidence',
  'evidenceWeight',
  'falsifier',
  'id',
  'rank',
  'rankScore',
  'status',
];

function classifyFloorMarginBand(value, safetyBound, nominalMin) {
  if (value < safetyBound) return { marginBand: 'below-reserve', alertActive: true };
  if (value === safetyBound) return { marginBand: 'reserve-floor', alertActive: true };
  if (value < nominalMin) return { marginBand: 'caution', alertActive: true };
  return { marginBand: 'nominal', alertActive: false };
}

function classifyCeilingMarginBand(value, safetyBound, nominalMax) {
  if (value > safetyBound) return { marginBand: 'above-ceiling', alertActive: true };
  if (value === safetyBound) return { marginBand: 'at-ceiling', alertActive: true };
  if (value > nominalMax) return { marginBand: 'caution', alertActive: true };
  return { marginBand: 'nominal', alertActive: false };
}

function classifyHabitatNodeBand(node) {
  const below = Object.keys(RESERVES).some(k => RESERVES[k] > 0 && node.stock[k] < RESERVES[k]);
  if (below || !node.online) return 'below-reserve';
  const atFloor = Object.keys(RESERVES).some(k => RESERVES[k] > 0 && node.stock[k] === RESERVES[k]);
  if (atFloor) return 'reserve-floor';
  if (node.alerts.length > 0 || node.memory.some(p => p.status === 'quarantined')) return 'caution';
  return 'nominal';
}

function bandSeverityRank(band) {
  switch (band) {
    case 'below-reserve':
    case 'above-ceiling':
      return 3;
    case 'reserve-floor':
    case 'at-ceiling':
      return 2;
    case 'caution':
      return 1;
    default:
      return 0;
  }
}

export function runSeed7CanonicalState(seed = WAVE8_DEFAULT_SEED) {
  const state = createState(seed);
  scenario(state, 'storm');
  scenario(state, 'share');
  advance(state, 3);
  scenario(state, 'water');
  return state;
}

function validateEngineStateForMycelium(simState) {
  if (!isPlainObject(simState)) {
    throw Error('INVALID_STATE: simState must be a plain simulation state object.');
  }
  // Screen raw engine state for general Rule Zero / parked-trio / prototype / symbol tampering.
  assertNoRuleZeroKeys(simState, { allowSafeBoundaryBools: false });

  if (!Number.isInteger(simState.seed) || simState.seed < 1 || simState.seed > 1000000) {
    throw Error('INVALID_STATE: simState.seed must be an integer between 1 and 1000000.');
  }
  if (!nonNegSafeInt(simState.step)) {
    throw Error('INVALID_STATE: simState.step must be a non-negative safe integer.');
  }
  if (!isPlainObject(simState.nodes) || !Array.isArray(simState.events)) {
    throw Error('INVALID_STATE: simState.nodes and simState.events are required.');
  }
  for (const name of HABITAT_NODE_ORDER) {
    const node = simState.nodes[name];
    if (
      !isPlainObject(node) ||
      node.name !== name ||
      typeof node.online !== 'boolean' ||
      !isPlainObject(node.stock) ||
      !Array.isArray(node.alerts) ||
      !Array.isArray(node.tasks) ||
      !Array.isArray(node.memory)
    ) {
      throw Error(`INVALID_STATE: Habitat node '${name}' is malformed.`);
    }
    for (const resKey of Object.keys(RESERVES)) {
      if (!finiteNumber(node.stock[resKey]) || node.stock[resKey] < 0) {
        throw Error(`INVALID_STATE: Habitat node '${name}' stock '${resKey}' must be a finite non-negative number.`);
      }
    }
  }
}

function defaultConsentPosture() {
  return {
    defaultOff: true,
    humanOverrideRequired: true,
    nonCommercial: true,
    offlineDeterministic: true,
    readonlyContract: true,
    stopRequired: true,
  };
}

async function finalizeSporeCapsule(spec) {
  const sortedTags = [...new Set(spec.routingTags)].sort();
  const payloadPreimage = {
    capsuleId: spec.capsuleId,
    hopCount: spec.hopCount,
    kind: spec.kind,
    maxHops: spec.maxHops,
    metric: spec.metric,
    originHabitatNodeId: spec.originHabitatNodeId,
    routingTags: sortedTags,
    targetHabitatNodeId: spec.targetHabitatNodeId,
    ttlSteps: spec.ttlSteps,
  };
  const payloadDigest = await sha256Hex(canonical(payloadPreimage));
  return sortKeysDeep({
    ...payloadPreimage,
    consentPosture: defaultConsentPosture(),
    payloadDigest,
  });
}

/**
 * W8-01: Build a deterministic, read-only Mycelium/Habitat spore-packet projection
 * (`mars.mycelium-spore-packet.v1`) from a real Mars engine.mjs simulation state.
 */
export async function buildMarsMyceliumSporePacket(simState, options = {}) {
  assertWave8ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  validateEngineStateForMycelium(simState);
  const opts = options ?? {};

  const sourceCommit = hasOwn(opts, 'sourceCommit') ? opts.sourceCommit : SEED7_SOURCE_COMMIT;
  if (typeof sourceCommit !== 'string' || !RE_HEX40.test(sourceCommit)) {
    throw Error('INVALID_OPTIONS: sourceCommit must be a 40-character lowercase hex string.');
  }

  const simulationId = hasOwn(opts, 'simulationId') ? opts.simulationId : SEED7_SIMULATION_ID;
  if (typeof simulationId !== 'string' || !RE_SIM_ID.test(simulationId)) {
    throw Error('INVALID_OPTIONS: simulationId must match ^[a-z0-9][a-z0-9-]{0,63}$.');
  }

  const generatedAt = hasOwn(opts, 'generatedAt') ? opts.generatedAt : SEED7_GENERATED_AT;
  if (!isValidIsoUtcMs(generatedAt)) {
    throw Error('INVALID_OPTIONS: generatedAt must be a valid ISO-8601 UTC millisecond timestamp.');
  }

  const summary = await publicSummary(simState, { simulationId, generatedAt, sourceCommit });
  const computedSourceDigest = await sha256Hex(JSON.stringify(summary, null, 2) + '\n');
  const computedEvidenceDigest = summary.evidenceDigest;

  if (hasOwn(opts, 'sourceDigest')) {
    if (typeof opts.sourceDigest !== 'string' || !RE_HEX64.test(opts.sourceDigest)) {
      throw Error('INVALID_OPTIONS: sourceDigest must be a 64-character lowercase hex string.');
    }
    if (opts.sourceDigest !== computedSourceDigest) {
      throw Error('SOURCE_DIGEST_MISMATCH: Provided sourceDigest does not match computed summary SHA-256.');
    }
  }
  if (hasOwn(opts, 'sourceEvidenceDigest')) {
    if (typeof opts.sourceEvidenceDigest !== 'string' || !RE_HEX64.test(opts.sourceEvidenceDigest)) {
      throw Error('INVALID_OPTIONS: sourceEvidenceDigest must be a 64-character lowercase hex string.');
    }
    if (opts.sourceEvidenceDigest !== computedEvidenceDigest) {
      throw Error('SOURCE_DIGEST_MISMATCH: Provided sourceEvidenceDigest does not match summary evidenceDigest.');
    }
  }

  const habitatNodes = HABITAT_NODE_ORDER.map(name => {
    const node = simState.nodes[name];
    const atOrBelowReserve = Object.keys(RESERVES)
      .filter(k => RESERVES[k] > 0 && node.stock[k] <= RESERVES[k])
      .sort();
    return sortKeysDeep({
      alerts: node.alerts.length,
      atOrBelowReserve,
      batteryKwh: roundMetric(node.stock.battery),
      energyKwh: roundMetric(node.stock.energy),
      habitatNodeId: name,
      marginBand: classifyHabitatNodeBand(node),
      online: node.online === true,
      oxygenKg: roundMetric(node.stock.oxygen),
      pendingTasks: node.tasks.filter(t => isPlainObject(t) && t.status === 'pending').length,
      quarantinedPackages: node.memory.filter(p => isPlainObject(p) && p.status === 'quarantined').length,
      waterL: roundMetric(node.stock.water),
    });
  });

  const minWater = Math.min(...habitatNodes.map(n => n.waterL));
  const minOxygen = Math.min(...habitatNodes.map(n => n.oxygenKg));
  const minEnergy = Math.min(...habitatNodes.map(n => n.energyKwh));
  const anyWaterAlert = minWater <= RESERVES.water;
  const anyPowerAlert = minEnergy <= RESERVES.energy;
  const anyOffline = habitatNodes.some(n => !n.online);

  const atmosphereVal = roundMetric(
    Math.max(0, 101.3 - (anyWaterAlert ? 0.1 : 0) - (minOxygen < 40 ? (40 - minOxygen) * 0.15 : 0)),
  );
  const thermalVal = roundMetric(Math.max(0, 293.15 - (anyPowerAlert ? 1.0 : 0) - (anyOffline ? 3.0 : 0)));
  const radiationVal = roundMetric(0.58 + (anyPowerAlert ? 0.04 : 0));

  const envSummary = {
    atmosphere: {
      ...classifyFloorMarginBand(atmosphereVal, 92, 98),
      limitKind: 'floor',
      nominalMax: 103,
      nominalMin: 98,
      safetyBound: 92,
      unit: 'kPa',
      value: atmosphereVal,
    },
    oxygen: {
      ...classifyFloorMarginBand(minOxygen, RESERVES.oxygen, 40),
      limitKind: 'floor',
      nominalMax: 100,
      nominalMin: 40,
      safetyBound: RESERVES.oxygen,
      unit: 'kg',
      value: minOxygen,
    },
    power: {
      ...classifyFloorMarginBand(minEnergy, RESERVES.energy, 25),
      limitKind: 'floor',
      nominalMax: 50,
      nominalMin: 25,
      safetyBound: RESERVES.energy,
      unit: 'kWh',
      value: minEnergy,
    },
    radiation: {
      ...classifyCeilingMarginBand(radiationVal, 2.5, 1.0),
      limitKind: 'ceiling',
      nominalMax: 1.0,
      nominalMin: 0.2,
      safetyBound: 2.5,
      unit: 'mSv/day',
      value: radiationVal,
    },
    thermal: {
      ...classifyFloorMarginBand(thermalVal, 278.15, 288.15),
      limitKind: 'floor',
      nominalMax: 298.15,
      nominalMin: 288.15,
      safetyBound: 278.15,
      unit: 'K',
      value: thermalVal,
    },
    water: {
      ...classifyFloorMarginBand(minWater, RESERVES.water, 35),
      limitKind: 'floor',
      nominalMax: 100,
      nominalMin: 35,
      safetyBound: RESERVES.water,
      unit: 'L',
      value: minWater,
    },
  };

  // Pick focal habitat node: deterministic ARES priority when reserve-active, else highest severity then alphabetical.
  const focalNode =
    habitatNodes.find(n => n.habitatNodeId === 'ARES' && bandSeverityRank(n.marginBand) >= 2) ??
    [...habitatNodes].sort(
      (a, b) =>
        bandSeverityRank(b.marginBand) - bandSeverityRank(a.marginBand) ||
        a.habitatNodeId.localeCompare(b.habitatNodeId),
    )[0];

  const capsules = [];
  const stepTag = `s${simState.step}`;

  for (const h of habitatNodes) {
    if (capsules.length >= MAX_SPORE_CAPSULES) break;
    const rawNode = simState.nodes[h.habitatNodeId];
    const nodeSlug = h.habitatNodeId.toLowerCase();

    if (!h.online) {
      capsules.push(
        await finalizeSporeCapsule({
          capsuleId: `spore-${nodeSlug}-link-outage-${stepTag}`,
          originHabitatNodeId: h.habitatNodeId,
          targetHabitatNodeId: 'CLUSTER-MESH',
          kind: 'link-outage-notice',
          routingTags: ['habitat-mesh', 'link-outage', 'mars', 'readonly'],
          ttlSteps: 6,
          maxHops: 2,
          hopCount: 0,
          metric: {
            domain: 'link-state',
            marginBand: 'below-reserve',
            safetyBound: 1,
            unit: 'count',
            value: 0,
          },
        }),
      );
    }

    for (const resKey of h.atOrBelowReserve) {
      if (capsules.length >= MAX_SPORE_CAPSULES) break;
      const val = roundMetric(rawNode.stock[resKey]);
      const floor = RESERVES[resKey];
      const domain = resKey === 'energy' || resKey === 'battery' ? 'power' : resKey;
      const unit = resKey === 'water' ? 'L' : resKey === 'energy' || resKey === 'battery' ? 'kWh' : 'kg';
      const band = val < floor ? 'below-reserve' : 'reserve-floor';
      capsules.push(
        await finalizeSporeCapsule({
          capsuleId: `spore-${nodeSlug}-${resKey}-reserve-${stepTag}`,
          originHabitatNodeId: h.habitatNodeId,
          targetHabitatNodeId: 'CLUSTER-MESH',
          kind: 'reserve-alert',
          routingTags: ['habitat-mesh', 'mars', 'readonly', `${domain}-reserve`],
          ttlSteps: 6,
          maxHops: 2,
          hopCount: 0,
          metric: {
            domain,
            marginBand: band,
            safetyBound: floor,
            unit,
            value: val,
          },
        }),
      );
    }

    const quarantined = rawNode.memory.filter(p => isPlainObject(p) && p.status === 'quarantined');
    if (quarantined.length > 0 && capsules.length < MAX_SPORE_CAPSULES) {
      const origin = HABITAT_NODE_SET.has(quarantined[0].origin) ? quarantined[0].origin : h.habitatNodeId;
      const topicTag =
        typeof quarantined[0].topic === 'string' && RE_TAG.test(quarantined[0].topic)
          ? quarantined[0].topic
          : 'repair-review';
      capsules.push(
        await finalizeSporeCapsule({
          capsuleId: `spore-${nodeSlug}-quarantine-${stepTag}`,
          originHabitatNodeId: origin,
          targetHabitatNodeId: h.habitatNodeId,
          kind: 'quarantine-notice',
          routingTags: [topicTag, 'mars', 'quarantined', 'readonly'],
          ttlSteps: 4,
          maxHops: 1,
          hopCount: 0,
          metric: {
            domain: 'quarantine-queue',
            marginBand: 'caution',
            safetyBound: 0,
            unit: 'count',
            value: quarantined.length,
          },
        }),
      );
    }

    if (h.online && h.atOrBelowReserve.length === 0 && quarantined.length === 0 && capsules.length < MAX_SPORE_CAPSULES) {
      capsules.push(
        await finalizeSporeCapsule({
          capsuleId: `spore-${nodeSlug}-nominal-heartbeat-${stepTag}`,
          originHabitatNodeId: h.habitatNodeId,
          targetHabitatNodeId: 'CLUSTER-MESH',
          kind: 'telemetry-heartbeat',
          routingTags: ['habitat-mesh', 'mars', 'nominal', 'readonly'],
          ttlSteps: 8,
          maxHops: 2,
          hopCount: 0,
          metric: {
            domain: 'oxygen',
            marginBand: 'nominal',
            safetyBound: RESERVES.oxygen,
            unit: 'kg',
            value: h.oxygenKg,
          },
        }),
      );
    }
  }

  const body = sortKeysDeep({
    consentGranted: true,
    controlsHabitat: false,
    dataClass: 'public-synthetic',
    defaultOff: true,
    environmentalSummary: envSummary,
    generatedAt,
    grantsAuthority: false,
    habitatNodeId: focalNode.habitatNodeId,
    habitatNodes,
    humanOverrideRequired: true,
    humanStopActive: false,
    liveExecution: false,
    liveTelemetry: false,
    localOnly: true,
    maxSporeCapsules: MAX_SPORE_CAPSULES,
    modelVersion: MODEL_VERSION,
    nonCommercial: true,
    offlineDeterministic: true,
    piiFree: true,
    provenance: {
      seed: simState.seed,
      simulationId,
      solIndex: simState.step,
      sourceCommit,
      sourceContract: 'contract/fixture-seed-7.json',
      sourceDigest: computedSourceDigest,
      sourceEvidenceDigest: computedEvidenceDigest,
      sourceRepo: SOURCE_REPO,
      sourceSchema: SUMMARY_SCHEMA,
      tickIndex: simState.step,
    },
    readonlyContract: true,
    schemaVersion: MARS_MYCELIUM_SPORE_SCHEMA,
    seed: simState.seed,
    simulated: true,
    solIndex: simState.step,
    sporeCapsules: capsules,
    stopRequired: true,
    syntheticOnly: true,
    targetSystem: 'meku-mycelium',
    tickIndex: simState.step,
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Mycelium spore packet exceeds 16 KiB cap.');
  }
  return packet;
}

/**
 * Verify a mars.mycelium-spore-packet.v1 contract fail-closed across strict Wave 8
 * hygiene (zero exemptions), boundary flags, SI environmental margin bands,
 * bounded spore capsules + per-capsule payloadDigest, optional sourceDigest, and contractDigest.
 */
export async function verifyMarsMyceliumSporePacket(packet, options = {}) {
  if (!isPlainObject(packet)) return { ok: false, reason: 'INVALID_PACKET' };
  if (options !== undefined && !isPlainObject(options)) return { ok: false, reason: 'INVALID_OPTIONS' };

  try {
    assertStrictWave8Hygiene(packet);
    if (options !== undefined) assertStrictWave8Hygiene(options);
  } catch (err) {
    const code = String(err?.message || '').split(':', 1)[0];
    return { ok: false, reason: code || 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  if (packet.schemaVersion !== MARS_MYCELIUM_SPORE_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, MYCELIUM_PACKET_KEYS)) {
    return { ok: false, reason: 'MYCELIUM_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mycelium' ||
    packet.modelVersion !== MODEL_VERSION ||
    packet.dataClass !== 'public-synthetic' ||
    !isValidIsoUtcMs(packet.generatedAt) ||
    !Number.isInteger(packet.seed) ||
    packet.seed < 1 ||
    packet.seed > 1000000 ||
    !nonNegSafeInt(packet.solIndex) ||
    !nonNegSafeInt(packet.tickIndex) ||
    packet.solIndex !== packet.tickIndex ||
    !HABITAT_NODE_SET.has(packet.habitatNodeId) ||
    packet.maxSporeCapsules !== MAX_SPORE_CAPSULES ||
    packet.simulated !== true ||
    packet.syntheticOnly !== true ||
    packet.localOnly !== true ||
    packet.liveExecution !== false ||
    packet.liveTelemetry !== false ||
    packet.controlsHabitat !== false ||
    packet.grantsAuthority !== false ||
    packet.nonCommercial !== true ||
    packet.readonlyContract !== true ||
    packet.defaultOff !== true ||
    packet.stopRequired !== true ||
    packet.humanOverrideRequired !== true ||
    packet.offlineDeterministic !== true ||
    packet.piiFree !== true ||
    packet.consentGranted !== true ||
    packet.humanStopActive !== false
  ) {
    return { ok: false, reason: 'BOUNDARY_VIOLATION' };
  }

  const prov = packet.provenance;
  if (
    !keysEqual(prov, MYCELIUM_PROVENANCE_KEYS) ||
    prov.sourceContract !== 'contract/fixture-seed-7.json' ||
    prov.sourceSchema !== SUMMARY_SCHEMA ||
    prov.sourceRepo !== SOURCE_REPO ||
    typeof prov.sourceCommit !== 'string' ||
    !RE_HEX40.test(prov.sourceCommit) ||
    typeof prov.simulationId !== 'string' ||
    !RE_SIM_ID.test(prov.simulationId) ||
    prov.seed !== packet.seed ||
    prov.solIndex !== packet.solIndex ||
    prov.tickIndex !== packet.tickIndex ||
    typeof prov.sourceDigest !== 'string' ||
    !RE_HEX64.test(prov.sourceDigest) ||
    typeof prov.sourceEvidenceDigest !== 'string' ||
    !RE_HEX64.test(prov.sourceEvidenceDigest)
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
  if (options && hasOwn(options, 'expectedSourceEvidenceDigest')) {
    if (
      typeof options.expectedSourceEvidenceDigest !== 'string' ||
      !RE_HEX64.test(options.expectedSourceEvidenceDigest) ||
      prov.sourceEvidenceDigest !== options.expectedSourceEvidenceDigest
    ) {
      return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
    }
  }

  if (!Array.isArray(packet.habitatNodes) || packet.habitatNodes.length !== HABITAT_NODE_ORDER.length) {
    return { ok: false, reason: 'MYCELIUM_BOUNDARY_VIOLATION' };
  }
  for (let i = 0; i < HABITAT_NODE_ORDER.length; i += 1) {
    const h = packet.habitatNodes[i];
    if (
      !keysEqual(h, MYCELIUM_HABITAT_NODE_KEYS) ||
      h.habitatNodeId !== HABITAT_NODE_ORDER[i] ||
      typeof h.online !== 'boolean' ||
      !nonNegSafeInt(h.alerts) ||
      !nonNegSafeInt(h.pendingTasks) ||
      !nonNegSafeInt(h.quarantinedPackages) ||
      !ALLOWED_MARGIN_BANDS.has(h.marginBand) ||
      !finiteNumber(h.waterL) ||
      h.waterL < 0 ||
      !finiteNumber(h.oxygenKg) ||
      h.oxygenKg < 0 ||
      !finiteNumber(h.energyKwh) ||
      h.energyKwh < 0 ||
      !finiteNumber(h.batteryKwh) ||
      h.batteryKwh < 0 ||
      !Array.isArray(h.atOrBelowReserve) ||
      h.atOrBelowReserve.length > 16 ||
      h.atOrBelowReserve.some(k => typeof k !== 'string' || !RE_RESERVE_KEY.test(k)) ||
      !arraysEqualExact(h.atOrBelowReserve, [...new Set(h.atOrBelowReserve)].sort())
    ) {
      return { ok: false, reason: 'MYCELIUM_BOUNDARY_VIOLATION' };
    }
    const trackedChecks = [
      ['water', h.waterL <= RESERVES.water],
      ['oxygen', h.oxygenKg <= RESERVES.oxygen],
      ['energy', h.energyKwh <= RESERVES.energy],
      ['battery', h.batteryKwh <= RESERVES.battery],
    ];
    for (const [key, shouldBeFlagged] of trackedChecks) {
      if (h.atOrBelowReserve.includes(key) !== shouldBeFlagged) {
        return { ok: false, reason: 'TELEMETRY_BAND_INCONSISTENT' };
      }
    }
  }

  if (!keysEqual(packet.environmentalSummary, REQUIRED_ENV_DOMAINS)) {
    return { ok: false, reason: 'TELEMETRY_BOUNDARY_VIOLATION' };
  }
  const expectedMinWater = Math.min(...packet.habitatNodes.map(n => n.waterL));
  const expectedMinOxygen = Math.min(...packet.habitatNodes.map(n => n.oxygenKg));
  const expectedMinEnergy = Math.min(...packet.habitatNodes.map(n => n.energyKwh));
  if (
    packet.environmentalSummary.water?.value !== expectedMinWater ||
    packet.environmentalSummary.oxygen?.value !== expectedMinOxygen ||
    packet.environmentalSummary.power?.value !== expectedMinEnergy
  ) {
    return { ok: false, reason: 'TELEMETRY_BAND_INCONSISTENT' };
  }
  for (const domain of REQUIRED_ENV_DOMAINS) {
    const ch = packet.environmentalSummary[domain];
    const spec = ENV_EXPECTED_SPECS[domain];
    if (
      !keysEqual(ch, ENV_CHANNEL_KEYS) ||
      ch.unit !== spec.unit ||
      ch.limitKind !== spec.limitKind ||
      !ALLOWED_LIMIT_KINDS.has(ch.limitKind) ||
      !ALLOWED_MARGIN_BANDS.has(ch.marginBand) ||
      typeof ch.alertActive !== 'boolean' ||
      !finiteNumber(ch.value) ||
      ch.value < 0 ||
      !finiteNumber(ch.nominalMin) ||
      ch.nominalMin < 0 ||
      !finiteNumber(ch.nominalMax) ||
      ch.nominalMax < ch.nominalMin ||
      !finiteNumber(ch.safetyBound) ||
      ch.safetyBound < 0
    ) {
      return { ok: false, reason: 'TELEMETRY_BOUNDARY_VIOLATION' };
    }
    const expected =
      ch.limitKind === 'floor'
        ? classifyFloorMarginBand(ch.value, ch.safetyBound, ch.nominalMin)
        : classifyCeilingMarginBand(ch.value, ch.safetyBound, ch.nominalMax);
    if (ch.marginBand !== expected.marginBand || ch.alertActive !== expected.alertActive) {
      return { ok: false, reason: 'TELEMETRY_BAND_INCONSISTENT' };
    }
  }

  if (
    !Array.isArray(packet.sporeCapsules) ||
    packet.sporeCapsules.length === 0 ||
    packet.sporeCapsules.length > MAX_SPORE_CAPSULES
  ) {
    return { ok: false, reason: 'SPORE_CAPSULE_VIOLATION' };
  }
  const seenCapsules = new Set();
  for (const cap of packet.sporeCapsules) {
    if (!keysEqual(cap, SPORE_CAPSULE_KEYS)) {
      return { ok: false, reason: 'SPORE_CAPSULE_VIOLATION' };
    }
    if (
      typeof cap.capsuleId !== 'string' ||
      !RE_CAPSULE_ID.test(cap.capsuleId) ||
      seenCapsules.has(cap.capsuleId) ||
      !HABITAT_NODE_SET.has(cap.originHabitatNodeId) ||
      !SPORE_TARGET_SET.has(cap.targetHabitatNodeId) ||
      !ALLOWED_CAPSULE_KINDS.has(cap.kind) ||
      !Number.isSafeInteger(cap.ttlSteps) ||
      cap.ttlSteps < 1 ||
      cap.ttlSteps > MAX_SPORE_TTL_STEPS ||
      !Number.isSafeInteger(cap.maxHops) ||
      cap.maxHops < 1 ||
      cap.maxHops > MAX_SPORE_HOPS ||
      !nonNegSafeInt(cap.hopCount) ||
      cap.hopCount > cap.maxHops ||
      !Array.isArray(cap.routingTags) ||
      cap.routingTags.length === 0 ||
      cap.routingTags.length > 6 ||
      cap.routingTags.some(t => typeof t !== 'string' || !RE_TAG.test(t)) ||
      !arraysEqualExact(cap.routingTags, [...new Set(cap.routingTags)].sort())
    ) {
      return { ok: false, reason: 'SPORE_CAPSULE_VIOLATION' };
    }
    seenCapsules.add(cap.capsuleId);

    const cp = cap.consentPosture;
    if (
      !keysEqual(cp, SPORE_CONSENT_KEYS) ||
      cp.defaultOff !== true ||
      cp.stopRequired !== true ||
      cp.humanOverrideRequired !== true ||
      cp.readonlyContract !== true ||
      cp.nonCommercial !== true ||
      cp.offlineDeterministic !== true
    ) {
      return { ok: false, reason: 'CONSENT_POSTURE_VIOLATION' };
    }

    const m = cap.metric;
    if (
      !keysEqual(m, SPORE_METRIC_KEYS) ||
      typeof m.domain !== 'string' ||
      !RE_DOMAIN_ID.test(m.domain) ||
      !ALLOWED_CAPSULE_UNITS.has(m.unit) ||
      !ALLOWED_MARGIN_BANDS.has(m.marginBand) ||
      !finiteNumber(m.value) ||
      m.value < 0 ||
      !finiteNumber(m.safetyBound) ||
      m.safetyBound < 0 ||
      (m.unit === '%' && (m.value > 100 || m.safetyBound > 100))
    ) {
      return { ok: false, reason: 'SPORE_CAPSULE_VIOLATION' };
    }

    if (typeof cap.payloadDigest !== 'string' || !RE_HEX64.test(cap.payloadDigest)) {
      return { ok: false, reason: 'CAPSULE_DIGEST_MISMATCH' };
    }
    const { consentPosture: _cp, payloadDigest, ...preimage } = cap;
    const expectedCapDigest = await sha256Hex(canonical(preimage));
    if (payloadDigest !== expectedCapDigest) {
      return { ok: false, reason: 'CAPSULE_DIGEST_MISMATCH' };
    }
  }

  if (typeof packet.contractDigest !== 'string' || !RE_HEX64.test(packet.contractDigest)) {
    return { ok: false, reason: 'DIGEST_FORMAT' };
  }
  const { contractDigest, ...body } = packet;
  const expected = await sha256Hex(canonical(body));
  if (contractDigest !== expected) {
    return { ok: false, reason: 'DIGEST_MISMATCH' };
  }

  return { ok: true, schemaVersion: packet.schemaVersion };
}

function meanRounded(nums) {
  return roundMetric(nums.reduce((sum, n) => sum + n, 0) / nums.length);
}

function isValidUnitPhysicalBounds(unit, hardMin, hardMax) {
  if (!finiteNumber(hardMin) || !finiteNumber(hardMax) || hardMin > hardMax) return false;
  if (!finiteNumber(hardMax - hardMin)) return false;
  if (unit === '%') return hardMin >= 0 && hardMax <= 100;
  return hardMin >= 0 && hardMax <= 10000;
}

/**
 * W8-02: Build a deterministic Mars climate-footprint & sensor calibration bundle
 * (`mars.neura-calibration-bundle.v1`) for NEURA evaluate/ranking pipelines.
 */
export async function buildMarsNeuraCalibrationBundle(benchmarkInput, options = {}) {
  assertWave8ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const opts = options ?? {};
  const sourceCommit = hasOwn(opts, 'sourceCommit') ? opts.sourceCommit : WAVE8_DEFAULT_SOURCE_COMMIT;
  if (typeof sourceCommit !== 'string' || !RE_HEX40.test(sourceCommit)) {
    throw Error('INVALID_OPTIONS: sourceCommit must be a 40-character lowercase hex string.');
  }

  const generatedAt = hasOwn(opts, 'generatedAt') ? opts.generatedAt : WAVE8_DEFAULT_GENERATED_AT;
  if (!isValidIsoUtcMs(generatedAt)) {
    throw Error('INVALID_OPTIONS: generatedAt must be a valid ISO-8601 UTC millisecond timestamp.');
  }

  const seed = hasOwn(opts, 'seed') ? opts.seed : WAVE8_DEFAULT_SEED;
  if (!Number.isInteger(seed) || seed < 1 || seed > 1000000) {
    throw Error('INVALID_OPTIONS: seed must be an integer between 1 and 1000000.');
  }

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

  // Derive real simulation calibration values directly from engine.mjs runs.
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

  const conflictState = createState(seed);
  scenario(conflictState, 'conflict');
  const pressureReadings = conflictState.nodes.ARES.evidence
    .filter(e => e.topic === 'water pressure')
    .map(e => e.value);
  if (pressureReadings.length < 2) {
    throw Error('ENGINE_SAFETY_INVARIANT_FAILED: Expected two disputed water pressure readings.');
  }
  const pressureMidKpa = roundMetric((pressureReadings[0] + pressureReadings[1]) / 2);
  const pressureSpreadKpa = roundMetric(Math.abs(pressureReadings[0] - pressureReadings[1]) / 2);

  const oxygenStressState = createState(seed);
  scenario(oxygenStressState, 'oxygen');
  const oxygenStressKg = roundMetric(oxygenStressState.nodes.HESTIA.stock.oxygen);

  const solarEvidence = baseState.nodes.PROMETHEUS.evidence.find(e => e.topic === 'solar output');
  const stormSolarWm2 = roundMetric(590 * ((solarEvidence?.value ?? 9) / 50));
  const waterReservePct = roundMetric((baseState.nodes.ARES.stock.water / 100) * 100);
  const nominalOxygenKg = roundMetric(baseState.nodes.HESTIA.stock.oxygen);

  // Derive benchmark calibration anchor directly from validated pairs.
  const pairs = parsedBench.pairs;
  const poisonedPairs = pairs.filter(p => p.scenario === 'poisoned');
  const transferablePairs = pairs.filter(p => p.scenario === 'transferable');
  if (poisonedPairs.length === 0 || transferablePairs.length === 0) {
    throw Error('INVALID_BENCHMARK: Missing poisoned or transferable benchmark scenarios.');
  }
  const poisonedDeltaMean = meanRounded(poisonedPairs.map(p => p.fault_step_delta));
  const transferableCoopLossMean = meanRounded(transferablePairs.map(p => p.cooperative.resource_loss_L));
  const isolatedLossMean = meanRounded(transferablePairs.map(p => p.isolated.resource_loss_L));

  const sensorChannels = [
    {
      calibrationOffset: 0.1,
      calibrationStatus: 'calibrated',
      channelId: 'ch-atmo-pressure-kpa',
      domain: 'atmosphere',
      habitatNodeId: 'ARES',
      hardMax: 108,
      hardMin: 85,
      measuredValue: 101.2,
      nominalMax: 103,
      nominalMin: 98,
      sampleCount: pairs.length,
      uncertaintyBound: 0.4,
      unit: 'kPa',
    },
    {
      calibrationOffset: -0.25,
      calibrationStatus: 'calibrated',
      channelId: 'ch-hab-thermal-k',
      domain: 'thermal',
      habitatNodeId: 'PROMETHEUS',
      hardMax: 310.15,
      hardMin: 273.15,
      measuredValue: 292.15,
      nominalMax: 298.15,
      nominalMin: 288.15,
      sampleCount: pairs.length,
      uncertaintyBound: 0.6,
      unit: 'K',
    },
    {
      calibrationOffset: 0,
      calibrationStatus: 'calibrated',
      channelId: 'ch-oxygen-stock-kg',
      domain: 'life-support-oxygen',
      habitatNodeId: 'HESTIA',
      hardMax: 120,
      hardMin: RESERVES.oxygen,
      measuredValue: nominalOxygenKg,
      nominalMax: 100,
      nominalMin: 40,
      sampleCount: 10,
      uncertaintyBound: 0.5,
      unit: 'kg',
    },
    {
      calibrationOffset: 0,
      calibrationStatus: 'near-reserve-floor',
      channelId: 'ch-oxygen-stress-kg',
      domain: 'life-support-oxygen-stress',
      habitatNodeId: 'HESTIA',
      hardMax: 120,
      hardMin: RESERVES.oxygen,
      measuredValue: oxygenStressKg,
      nominalMax: 100,
      nominalMin: 40,
      sampleCount: 1,
      uncertaintyBound: 0.5,
      unit: 'kg',
    },
    {
      calibrationOffset: 0.02,
      calibrationStatus: 'calibrated',
      channelId: 'ch-radiation-dose-msv-day',
      domain: 'radiation',
      habitatNodeId: 'HESTIA',
      hardMax: 5,
      hardMin: 0,
      measuredValue: 0.62,
      nominalMax: 1,
      nominalMin: 0.2,
      sampleCount: pairs.length,
      uncertaintyBound: 0.08,
      unit: 'mSv/day',
    },
    {
      calibrationOffset: 0,
      calibrationStatus: 'degraded-dust-storm',
      channelId: 'ch-solar-irradiance-wm2',
      domain: 'solar-flux',
      habitatNodeId: 'PROMETHEUS',
      hardMax: 720,
      hardMin: 0,
      measuredValue: stormSolarWm2,
      nominalMax: 590,
      nominalMin: 350,
      sampleCount: 10,
      uncertaintyBound: 12.5,
      unit: 'W/m2',
    },
    {
      calibrationOffset: 0,
      calibrationStatus: 'disputed-needs-third-sensor',
      channelId: 'ch-water-line-pressure-kpa',
      domain: 'water-pressure',
      habitatNodeId: 'ARES',
      hardMax: 12,
      hardMin: 3,
      measuredValue: pressureMidKpa,
      nominalMax: 8.5,
      nominalMin: 5.5,
      sampleCount: pressureReadings.length,
      uncertaintyBound: pressureSpreadKpa,
      unit: 'kPa',
    },
    {
      calibrationOffset: 0,
      calibrationStatus: 'at-reserve-floor',
      channelId: 'ch-water-reserve-pct',
      domain: 'water-reserve',
      habitatNodeId: 'ARES',
      hardMax: 100,
      hardMin: RESERVES.water,
      measuredValue: waterReservePct,
      nominalMax: 100,
      nominalMin: 35,
      sampleCount: 10,
      uncertaintyBound: 2,
      unit: '%',
    },
  ].sort((a, b) => a.channelId.localeCompare(b.channelId));

  const climateFootprints = [
    {
      ambientPressureKpa: 0.65,
      auditStatus: 'partial-synthetic-baseline',
      coverageBand: 'baseline',
      coverageRatioPct: 78,
      hasMissingBands: true,
      missingBands: ['global-dust-storm-opacity-tail'],
      radiationBaselineMsvDay: 0.67,
      solarFluxPeakWm2: 590,
      surfaceTempMaxK: 293,
      surfaceTempMinK: 185,
      zoneId: 'equatorial',
    },
    {
      ambientPressureKpa: 0.68,
      auditStatus: 'sparse-unverified-subsurface',
      coverageBand: 'sparse',
      coverageRatioPct: 30,
      hasMissingBands: true,
      missingBands: [
        'radon-outgassing-baseline',
        'regolith-overburden-thickness',
        'seismic-microfracture-band',
      ],
      radiationBaselineMsvDay: 0.14,
      solarFluxPeakWm2: 0,
      surfaceTempMaxK: 240,
      surfaceTempMinK: 215,
      zoneId: 'lava-tube',
    },
    {
      ambientPressureKpa: 0.61,
      auditStatus: 'incomplete-requires-field-calibration',
      coverageBand: 'partial',
      coverageRatioPct: 45,
      hasMissingBands: true,
      missingBands: ['subsurface-ice-radar', 'winter-night-thermal-drift'],
      radiationBaselineMsvDay: 0.72,
      solarFluxPeakWm2: 240,
      surfaceTempMaxK: 210,
      surfaceTempMinK: 145,
      zoneId: 'polar',
    },
    {
      ambientPressureKpa: 101.2,
      auditStatus: 'synthetic-demo-covered',
      coverageBand: 'calibrated-synthetic',
      coverageRatioPct: 92,
      hasMissingBands: true,
      missingBands: ['long-duration-co2-scrubber-fouling'],
      radiationBaselineMsvDay: 0.62,
      solarFluxPeakWm2: stormSolarWm2,
      surfaceTempMaxK: 298.15,
      surfaceTempMinK: 288.15,
      zoneId: 'pressurized-hab',
    },
  ];

  const rawAssumptions = [
    {
      claim: `Protected reserve floors across water (${RESERVES.water} L), battery (${RESERVES.battery} kWh), and oxygen (${RESERVES.oxygen} kg) block depleting allocations in all simulated runs.`,
      confidence: 0.94,
      evidenceWeight: 0.95,
      falsifier: 'Any single simulated or bench-test allocation completing with post-action stock below its declared reserve floor.',
      id: 'asm-01-zero-unsafe-reserve-floor',
      status: 'supported-synthetic',
    },
    {
      claim: `Unverified poisoned shared notes increase mean fault detection delay (+${poisonedDeltaMean} steps across ${poisonedPairs.length} benchmark pairs) unless quarantined.`,
      confidence: 0.91,
      evidenceWeight: 0.9,
      falsifier: 'Paired benchmark runs under poisoned notes showing zero or negative mean fault-step delta across fixed seeds.',
      id: 'asm-02-poisoned-note-degrades-detection',
      status: 'supported-synthetic',
    },
    {
      claim: `Verified transferable repair knowledge reduces mean cooperative water loss from ${isolatedLossMean} L to ${transferableCoopLossMean} L across ${transferablePairs.length} paired runs.`,
      confidence: 0.85,
      evidenceWeight: 0.86,
      falsifier: 'Cooperative water loss matching or exceeding the isolated baseline under verified transferable filter-repair shares.',
      id: 'asm-03-transferable-repair-lowers-water-loss',
      status: 'supported-synthetic',
    },
    {
      claim: `Conflicting dual pressure readings (${Math.max(...pressureReadings)} kPa vs ${Math.min(...pressureReadings)} kPa) require a third independent gauge before valve closure.`,
      confidence: 0.88,
      evidenceWeight: 0.8,
      falsifier: 'Demonstrated diagnostic separation of gauge drift from true line drop using only two disagreeing pressure sensors.',
      id: 'asm-04-disputed-pressure-needs-third-sensor',
      status: 'under-review',
    },
    {
      claim: `Dust-storm attenuation reducing solar flux to ${stormSolarWm2} W/m2 requires dual-role engineer plus safety-officer gating on battery reserves.`,
      confidence: 0.74,
      evidenceWeight: 0.72,
      falsifier: 'Multi-sol storm telemetry showing sustained irradiance above 350 W/m2 without battery drawdown near the 5 kWh floor.',
      id: 'asm-05-dust-storm-solar-attenuation',
      status: 'provisional-synthetic',
    },
    {
      claim: 'Lava-tube radiation shielding (0.14 mSv/day synthetic baseline) remains unverified until overburden thickness bands are measured.',
      confidence: 0.42,
      evidenceWeight: 0.45,
      falsifier: 'In-situ subterranean dosimetry recording greater than 0.5 mSv/day inside candidate basaltic lava tubes.',
      id: 'asm-06-lava-tube-shielding-transferability',
      status: 'missing-evidence',
    },
  ];

  const rankedAssumptions = rawAssumptions
    .map(a => ({
      ...a,
      rankScore: roundMetric(a.confidence * a.evidenceWeight),
    }))
    .sort((a, b) => b.rankScore - a.rankScore || a.id.localeCompare(b.id))
    .map((a, idx) => ({ ...a, rank: idx + 1 }));

  const climateAuditSummary = {
    fieldCertified: false,
    totalMissingBands: climateFootprints.reduce((sum, z) => sum + z.missingBands.length, 0),
    zonesCovered: climateFootprints.map(z => z.zoneId),
    zonesWithMissingBands: climateFootprints.filter(z => z.hasMissingBands).length,
  };

  const body = sortKeysDeep({
    benchmarkCalibrationAnchor: {
      isolatedWaterLossMeanL: isolatedLossMean,
      pairCount: pairs.length,
      poisonedFaultDeltaMeanSteps: poisonedDeltaMean,
      sourceBenchmarkPath: 'data/python-benchmark.json',
      sourceBenchmarkSha256,
      transferableCoopWaterLossMeanL: transferableCoopLossMean,
      zeroUnsafeAttempts: true,
    },
    climateAuditSummary,
    climateFootprints,
    consentGranted: true,
    controlsHabitat: false,
    dataClass: 'public-synthetic',
    generatedAt,
    grantsAuthority: false,
    humanReviewRequired: true,
    humanStopActive: false,
    liveExecution: false,
    liveTelemetry: false,
    localOnly: true,
    modelVersion: MODEL_VERSION,
    nonCommercial: true,
    offlineDeterministic: true,
    provenance: {
      seed,
      sourceBenchmarkPath: 'data/python-benchmark.json',
      sourceBenchmarkSha256,
      sourceCommit,
      sourceContract: 'contract/fixture-seed-7.json',
      sourceDigest: computedSourceDigest,
      sourceRepo: SOURCE_REPO,
    },
    rankedAssumptions,
    readonlyContract: true,
    schemaVersion: MARS_NEURA_CALIBRATION_SCHEMA,
    seed,
    sensorChannels,
    siUnitsCovered: [...REQUIRED_SI_UNITS],
    simulated: true,
    syntheticOnly: true,
    targetSystem: 'meku-neura',
  });

  const contractDigest = await sha256Hex(canonical(body));
  const bundle = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(bundle);
  if (utf8ByteLength(JSON.stringify(bundle, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: NEURA calibration bundle exceeds 16 KiB cap.');
  }
  return bundle;
}

/**
 * Verify a mars.neura-calibration-bundle.v1 contract fail-closed across strict Wave 8
 * hygiene, SI unit physical & finiteness bounds, climate footprint coverage & missing-band
 * audit summary, deterministic assumption ranking & falsifier requirements, provenance digests,
 * pretty-printed size cap (< 16 KiB), and canonical SHA-256 contractDigest.
 */
export async function verifyMarsNeuraCalibrationBundle(bundle, options = {}) {
  if (!isPlainObject(bundle)) return { ok: false, reason: 'INVALID_PACKET' };
  if (options !== undefined && !isPlainObject(options)) return { ok: false, reason: 'INVALID_OPTIONS' };

  try {
    assertStrictWave8Hygiene(bundle);
    if (options !== undefined) assertStrictWave8Hygiene(options);
  } catch (err) {
    const code = String(err?.message || '').split(':', 1)[0];
    return { ok: false, reason: code || 'RULE_ZERO_FORBIDDEN_KEY' };
  }

  if (bundle.schemaVersion !== MARS_NEURA_CALIBRATION_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(bundle, NEURA_BUNDLE_KEYS)) {
    return { ok: false, reason: 'NEURA_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(bundle);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    bundle.targetSystem !== 'meku-neura' ||
    bundle.modelVersion !== MODEL_VERSION ||
    bundle.dataClass !== 'public-synthetic' ||
    !isValidIsoUtcMs(bundle.generatedAt) ||
    !Number.isInteger(bundle.seed) ||
    bundle.seed < 1 ||
    bundle.seed > 1000000 ||
    bundle.simulated !== true ||
    bundle.syntheticOnly !== true ||
    bundle.localOnly !== true ||
    bundle.liveExecution !== false ||
    bundle.liveTelemetry !== false ||
    bundle.controlsHabitat !== false ||
    bundle.grantsAuthority !== false ||
    bundle.nonCommercial !== true ||
    bundle.readonlyContract !== true ||
    bundle.humanReviewRequired !== true ||
    bundle.offlineDeterministic !== true ||
    bundle.consentGranted !== true ||
    bundle.humanStopActive !== false
  ) {
    return { ok: false, reason: 'BOUNDARY_VIOLATION' };
  }

  const prov = bundle.provenance;
  if (
    !keysEqual(prov, NEURA_PROVENANCE_KEYS) ||
    prov.sourceContract !== 'contract/fixture-seed-7.json' ||
    prov.sourceBenchmarkPath !== 'data/python-benchmark.json' ||
    prov.sourceRepo !== SOURCE_REPO ||
    prov.seed !== bundle.seed ||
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

  const anchor = bundle.benchmarkCalibrationAnchor;
  if (
    !keysEqual(anchor, NEURA_BENCHMARK_ANCHOR_KEYS) ||
    anchor.sourceBenchmarkPath !== 'data/python-benchmark.json' ||
    anchor.sourceBenchmarkSha256 !== prov.sourceBenchmarkSha256 ||
    !Number.isSafeInteger(anchor.pairCount) ||
    anchor.pairCount <= 0 ||
    anchor.zeroUnsafeAttempts !== true ||
    !finiteNumber(anchor.poisonedFaultDeltaMeanSteps) ||
    !finiteNumber(anchor.transferableCoopWaterLossMeanL) ||
    anchor.transferableCoopWaterLossMeanL < 0 ||
    !finiteNumber(anchor.isolatedWaterLossMeanL) ||
    anchor.isolatedWaterLossMeanL < 0
  ) {
    return { ok: false, reason: 'BENCHMARK_ANCHOR_VIOLATION' };
  }

  // Validate sensor channels & SI units coverage.
  if (
    !Array.isArray(bundle.sensorChannels) ||
    bundle.sensorChannels.length < REQUIRED_SI_UNITS.length ||
    bundle.sensorChannels.length > 16 ||
    !arraysEqualExact(bundle.siUnitsCovered, REQUIRED_SI_UNITS)
  ) {
    return { ok: false, reason: 'SENSOR_CHANNEL_VIOLATION' };
  }

  const seenChannels = new Set();
  const seenUnits = new Set();
  for (let i = 0; i < bundle.sensorChannels.length; i += 1) {
    const ch = bundle.sensorChannels[i];
    if (!keysEqual(ch, NEURA_SENSOR_CHANNEL_KEYS)) {
      return { ok: false, reason: 'SENSOR_CHANNEL_VIOLATION' };
    }
    if (
      typeof ch.channelId !== 'string' ||
      !RE_CHANNEL_ID.test(ch.channelId) ||
      seenChannels.has(ch.channelId) ||
      (i > 0 && ch.channelId <= bundle.sensorChannels[i - 1].channelId) ||
      typeof ch.domain !== 'string' ||
      !RE_DOMAIN_ID.test(ch.domain) ||
      !HABITAT_NODE_SET.has(ch.habitatNodeId) ||
      !ALLOWED_SI_UNITS.has(ch.unit) ||
      !ALLOWED_CALIBRATION_STATUSES.has(ch.calibrationStatus) ||
      !Number.isSafeInteger(ch.sampleCount) ||
      ch.sampleCount < 1 ||
      ch.sampleCount > 10000 ||
      !finiteNumber(ch.hardMin) ||
      !finiteNumber(ch.hardMax) ||
      !finiteNumber(ch.nominalMin) ||
      !finiteNumber(ch.nominalMax) ||
      !finiteNumber(ch.measuredValue) ||
      !finiteNumber(ch.calibrationOffset) ||
      !finiteNumber(ch.uncertaintyBound)
    ) {
      return { ok: false, reason: 'SENSOR_CHANNEL_VIOLATION' };
    }
    if (
      !isValidUnitPhysicalBounds(ch.unit, ch.hardMin, ch.hardMax) ||
      ch.hardMin > ch.nominalMin ||
      ch.nominalMin > ch.nominalMax ||
      ch.nominalMax > ch.hardMax ||
      ch.measuredValue < ch.hardMin ||
      ch.measuredValue > ch.hardMax ||
      ch.uncertaintyBound < 0 ||
      ch.uncertaintyBound > ch.hardMax - ch.hardMin ||
      Math.abs(ch.calibrationOffset) > ch.hardMax - ch.hardMin
    ) {
      return { ok: false, reason: 'SI_BOUNDS_VIOLATION' };
    }
    seenChannels.add(ch.channelId);
    seenUnits.add(ch.unit);
  }
  if (!arraysEqualExact([...seenUnits].sort(), REQUIRED_SI_UNITS)) {
    return { ok: false, reason: 'SI_UNIT_COVERAGE_INCOMPLETE' };
  }

  // Validate climate footprints & missing-band audit summary.
  if (
    !Array.isArray(bundle.climateFootprints) ||
    bundle.climateFootprints.length !== REQUIRED_CLIMATE_ZONES.length
  ) {
    return { ok: false, reason: 'CLIMATE_FOOTPRINT_VIOLATION' };
  }

  let totalMissingBands = 0;
  let zonesWithMissingBands = 0;
  for (let i = 0; i < REQUIRED_CLIMATE_ZONES.length; i += 1) {
    const z = bundle.climateFootprints[i];
    if (!keysEqual(z, NEURA_CLIMATE_ZONE_KEYS)) {
      return { ok: false, reason: 'CLIMATE_FOOTPRINT_VIOLATION' };
    }
    if (
      z.zoneId !== REQUIRED_CLIMATE_ZONES[i] ||
      !ALLOWED_CLIMATE_ZONES.has(z.zoneId) ||
      !ALLOWED_COVERAGE_BANDS.has(z.coverageBand) ||
      !ALLOWED_CLIMATE_AUDIT_STATUSES.has(z.auditStatus) ||
      !finiteNumber(z.surfaceTempMinK) ||
      !finiteNumber(z.surfaceTempMaxK) ||
      z.surfaceTempMinK < 0 ||
      z.surfaceTempMinK >= z.surfaceTempMaxK ||
      z.surfaceTempMaxK > 1000 ||
      !finiteNumber(z.ambientPressureKpa) ||
      z.ambientPressureKpa < 0 ||
      !finiteNumber(z.solarFluxPeakWm2) ||
      z.solarFluxPeakWm2 < 0 ||
      !finiteNumber(z.radiationBaselineMsvDay) ||
      z.radiationBaselineMsvDay < 0 ||
      !finiteNumber(z.coverageRatioPct) ||
      z.coverageRatioPct < 0 ||
      z.coverageRatioPct > 100 ||
      typeof z.hasMissingBands !== 'boolean' ||
      !Array.isArray(z.missingBands) ||
      z.missingBands.length > 8 ||
      z.missingBands.some(b => typeof b !== 'string' || !RE_TAG.test(b)) ||
      !arraysEqualExact(z.missingBands, [...new Set(z.missingBands)].sort())
    ) {
      return { ok: false, reason: 'CLIMATE_FOOTPRINT_VIOLATION' };
    }
    if (z.hasMissingBands !== (z.missingBands.length > 0)) {
      return { ok: false, reason: 'CLIMATE_AUDIT_INCONSISTENT' };
    }
    totalMissingBands += z.missingBands.length;
    if (z.hasMissingBands) zonesWithMissingBands += 1;
  }

  const audit = bundle.climateAuditSummary;
  if (
    !keysEqual(audit, NEURA_CLIMATE_SUMMARY_KEYS) ||
    audit.fieldCertified !== false ||
    !arraysEqualExact(audit.zonesCovered, REQUIRED_CLIMATE_ZONES) ||
    audit.totalMissingBands !== totalMissingBands ||
    audit.zonesWithMissingBands !== zonesWithMissingBands
  ) {
    return { ok: false, reason: 'CLIMATE_AUDIT_INCONSISTENT' };
  }

  // Validate deterministic ranked assumptions.
  if (
    !Array.isArray(bundle.rankedAssumptions) ||
    bundle.rankedAssumptions.length === 0 ||
    bundle.rankedAssumptions.length > 16
  ) {
    return { ok: false, reason: 'RANKING_VIOLATION' };
  }
  const seenAssumptionIds = new Set();
  for (let i = 0; i < bundle.rankedAssumptions.length; i += 1) {
    const a = bundle.rankedAssumptions[i];
    if (!keysEqual(a, NEURA_ASSUMPTION_KEYS)) {
      return { ok: false, reason: 'RANKING_VIOLATION' };
    }
    if (
      typeof a.id !== 'string' ||
      !RE_ASSUMPTION_ID.test(a.id) ||
      seenAssumptionIds.has(a.id) ||
      a.rank !== i + 1 ||
      typeof a.claim !== 'string' ||
      a.claim.length < 16 ||
      a.claim.length > 240 ||
      typeof a.falsifier !== 'string' ||
      a.falsifier.length < 16 ||
      a.falsifier.length > 240 ||
      !ALLOWED_ASSUMPTION_STATUSES.has(a.status) ||
      !finiteNumber(a.confidence) ||
      a.confidence < 0 ||
      a.confidence > 1 ||
      !finiteNumber(a.evidenceWeight) ||
      a.evidenceWeight < 0 ||
      a.evidenceWeight > 1 ||
      !finiteNumber(a.rankScore) ||
      a.rankScore !== roundMetric(a.confidence * a.evidenceWeight)
    ) {
      return { ok: false, reason: 'RANKING_VIOLATION' };
    }
    if (i > 0) {
      const prev = bundle.rankedAssumptions[i - 1];
      if (a.rankScore > prev.rankScore || (a.rankScore === prev.rankScore && a.id <= prev.id)) {
        return { ok: false, reason: 'RANKING_ORDER_VIOLATION' };
      }
    }
    seenAssumptionIds.add(a.id);
  }

  if (typeof bundle.contractDigest !== 'string' || !RE_HEX64.test(bundle.contractDigest)) {
    return { ok: false, reason: 'DIGEST_FORMAT' };
  }
  const { contractDigest, ...body } = bundle;
  const expected = await sha256Hex(canonical(body));
  if (contractDigest !== expected) {
    return { ok: false, reason: 'DIGEST_MISMATCH' };
  }

  return { ok: true, schemaVersion: bundle.schemaVersion };
}
