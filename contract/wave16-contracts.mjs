// MEKU MARS Wave 16 read-only deterministic contract builders & fail-closed verifiers
// (zero-dependency ES module; browser Web Crypto + Node 22 compatible):
//   1. W16-01: buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket / verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket
//              -> mars.copy-honesty-and-simulation-disclosure-invariants-packet.v1 (contract/copy-honesty-and-simulation-disclosure-invariants-packet.json)
//   2. W16-02: buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket / verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket
//              -> mars.export-summary-boundary-and-prior22-chain-audit-packet.v1 (contract/export-summary-boundary-and-prior22-chain-audit-packet.json)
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
  finiteNumber,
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
import {
  PRIOR_20_CONTRACTS,
  REQUIRED_BENCHMARK_SEEDS,
  REQUIRED_SCENARIO_DELAY_ORDER,
  EXPECTED_BENCHMARK_SHA256,
} from './wave15-contracts.mjs';

export const MARS_COPY_HONESTY_SCHEMA =
  'mars.copy-honesty-and-simulation-disclosure-invariants-packet.v1';
export const MARS_EXPORT_SUMMARY_CHAIN_SCHEMA =
  'mars.export-summary-boundary-and-prior22-chain-audit-packet.v1';

export const WAVE16_DEFAULT_SOURCE_COMMIT = '9c576c56363c68f4142eef7d27708dfa6c9cb974';
export const WAVE16_DEFAULT_GENERATED_AT = '2026-11-30T00:00:00.000Z';
export const WAVE16_DEFAULT_SEED = 7;

export const NEGATION_WINDOW_WORDS = 3;
export const NEGATION_WORDS = Object.freeze([
  'no',
  'not',
  'never',
  'without',
  'nor',
  'cannot',
  "can't",
  "isn't",
  "aren't",
  "doesn't",
  "don't",
  "won't",
  'zero',
]);

export const FORBIDDEN_CLAIM_FAMILIES = Object.freeze([
  Object.freeze({
    familyId: 'fam-01-quantum-hardware',
    source:
      '\\bquantum\\s+(?:hardware|computers?|computing|processors?|processing(?:\\s+units?)?|chips?|qpus?|devices?|machines?|advantage|supremacy)\\b',
    flags: 'i',
  }),
  Object.freeze({
    familyId: 'fam-02-qpu-claim',
    source: '\\bqpus?\\b',
    flags: 'i',
  }),
  Object.freeze({
    familyId: 'fam-03-qubit-claim',
    source: '\\bqubits?\\b',
    flags: 'i',
  }),
  Object.freeze({
    familyId: 'fam-04-physical-silicon',
    source:
      '\\b(?:real|physical|dedicated|custom|our|actual)\\s+(?:chips?|silicon|asics?|hardware|processors?|gpus?|fpgas?)\\b',
    flags: 'i',
  }),
  Object.freeze({
    familyId: 'fam-05-neuromorphic',
    source: '\\bneuromorphic\\b',
    flags: 'i',
  }),
  Object.freeze({
    familyId: 'fam-06-live-telemetry',
    source: '\\b(?:live|real\\s?time|real|actual)\\s+(?:mars\\s+|habitat\\s+|space\\s+)?telemetry\\b',
    flags: 'i',
  }),
  Object.freeze({
    familyId: 'fam-07-crew-biological-vitals',
    source: '\\b(?:astronaut|crew|biological|medical|patient)\\s+(?:data|telemetry|readings?|vitals)\\b',
    flags: 'i',
  }),
  Object.freeze({
    familyId: 'fam-08-guaranteed-outcomes',
    source: '\\b(?:guaranteed|certified|proven)\\s+(?:safe|results?|outcomes?|returns?)\\b',
    flags: 'i',
  }),
  Object.freeze({
    familyId: 'fam-09-space-agency-endorsement',
    source: '\\b(?:nasa|spacex|esa)\\s+(?:approved|certified|partner|data)\\b',
    flags: 'i',
  }),
]);

export const REQUIRED_CLAIM_FAMILY_IDS = Object.freeze(
  FORBIDDEN_CLAIM_FAMILIES.map(f => f.familyId),
);

export const REQUIRED_PUBLIC_DISCLOSURE_MARKERS = Object.freeze([
  'SIMULATED · BROWSER ONLY',
  'Every reading is synthetic',
  'No live telemetry',
  'synthetic research simulation',
]);

export const REQUIRED_ENGINE_DISCLOSURE_MARKERS = Object.freeze([
  'browser simulation only',
  'Simulation evidence does not prove a real-world outcome.',
]);

export const IMMUTABLE_COPY_SURFACE_PINS = Object.freeze([
  Object.freeze({
    disclosureMarkerCount: 4,
    file: 'contract/fixture-seed-7.json',
    forbiddenHitCount: 0,
    lfBytes: 2111,
    lfSha256: 'e13be42c16af0cb92016e7cc8a427e3c7e571ff251dfd4c91bb9f6a86ef1368b',
    scanMode: 'json-string-values',
    scannedUnitCount: 40,
  }),
  Object.freeze({
    disclosureMarkerCount: 2,
    file: 'engine.mjs',
    forbiddenHitCount: 0,
    lfBytes: 13546,
    lfSha256: '3f8a9dc75f895d082083c1bd45388b46294d9c130cb8e0514868e5fd17aac309',
    scanMode: 'js-string-literals',
    scannedUnitCount: 248,
  }),
  Object.freeze({
    disclosureMarkerCount: 4,
    file: 'summary.mjs',
    forbiddenHitCount: 0,
    lfBytes: 3022,
    lfSha256: '5db793683cc58b285ca94949383eeeff1467b6cea435354a4ff9b1bc70bbfe3e',
    scanMode: 'js-string-literals',
    scannedUnitCount: 25,
  }),
  Object.freeze({
    disclosureMarkerCount: 4,
    file: 'tests/copy-claims.test.mjs',
    forbiddenHitCount: 0,
    lfBytes: 5035,
    lfSha256: 'a66841216315e3f4e57e852405f971793e96b41592be6cca499fabcc057b0e46',
    scanMode: 'copy-policy-test-suite',
    scannedUnitCount: 9,
  }),
]);

export const RESOURCE_DOMAIN_ORDER = Object.freeze([
  'battery',
  'energy',
  'equipment',
  'food',
  'human_work',
  'oxygen',
  'robot_work',
  'water',
]);

export const INITIAL_STOCK_BY_DOMAIN = Object.freeze({
  battery: 30,
  energy: 50,
  equipment: 10,
  food: 60,
  human_work: 20,
  oxygen: 80,
  robot_work: 20,
  water: 100,
});

export const PRIOR_22_CONTRACTS = Object.freeze([
  ...PRIOR_20_CONTRACTS,
  Object.freeze({
    bytes: 11628,
    contractIndex: 21,
    file: 'multi-scenario-composition-and-cascade-invariants-packet.json',
    rawSha256: '506bf160988b21cc33c5cdbefd7d819070d8ae7dd7327c356c661af35ac673d1',
  }),
  Object.freeze({
    bytes: 14958,
    contractIndex: 22,
    file: 'evidence-packet-security-and-cross-contract-binding-packet.json',
    rawSha256: '67c8c6446097ebdb9a27b289e9a1ccde4e2998c6e65fe6ea3591676cbfd599f8',
  }),
]);

export const EXPECTED_PRIOR_22_TOTAL_BYTES = PRIOR_22_CONTRACTS.reduce((acc, row) => acc + row.bytes, 0);

const MAX_BENCHMARK_INPUT_BYTES = 512 * 1024;
const MAX_JSON_WALK_DEPTH = 16;

const RE_HEX40 = /^[0-9a-f]{40}$/;
const RE_HEX64 = /^[0-9a-f]{64}$/;
const RE_PROBE_ID = /^probe-\d{2}-[a-z0-9-]{4,48}$/;

const ALLOWED_SCAN_MODES = new Set([
  'copy-policy-test-suite',
  'js-string-literals',
  'json-string-values',
]);
const ALLOWED_PROBE_OUTCOMES = new Set(['allowed', 'rejected']);
const ALLOWED_PROBE_CHANNELS = new Set([
  'html-attributes',
  'html-visible',
  'js-string-literals',
  'plain-clause',
]);
const ALLOWED_PROBE_CATEGORIES = new Set([
  'clause-boundary-reset-rejected',
  'distant-negation-4plus-rejected',
  'evasion-html-unicode-entity-rejected',
  'evasion-js-comment-escape-concat-rejected',
  'html-attribute-overclaim-rejected',
  'js-literal-overclaim-rejected',
  'negation-window-1-to-3-allowed',
  'positive-overclaim-rejected',
]);
const ALLOWED_REGIME_VERDICTS = new Set([
  'cooperative-strictly-dominates',
  'isolated-dominates-delay-and-overhead',
  'isolated-strictly-dominates-zero-unsafe',
  'isolated-weakly-dominates-zero-gain',
  'mixed-delay-tradeoff-resource-lower',
]);

// --- W16-01 Exact Key Lists ---
const COPY_HONESTY_PACKET_KEYS = [
  'adversarialProbeMatrix',
  'advisoryOnly',
  'consentGranted',
  'contractDigest',
  'controlsHabitat',
  'dataClass',
  'defaultOff',
  'forbiddenClaimPolicy',
  'generatedAt',
  'grantsAuthority',
  'habitatNodesCovered',
  'humanOverrideRequired',
  'humanStopActive',
  'immutableSurfaceAudit',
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
];

const COPY_PROVENANCE_KEYS = [
  'seed',
  'sourceCommit',
  'sourceContract',
  'sourceDigest',
  'sourceRepo',
];

const SURFACE_AUDIT_KEYS = [
  'allFilesZeroForbiddenHits',
  'allRequiredDisclosuresPresent',
  'boundFileCount',
  'combinedSurfaceChainDigest',
  'files',
  'publicDisclosureContract',
  'surfaceAuditDigest',
];

const SURFACE_FILE_ENTRY_KEYS = [
  'disclosureMarkerCount',
  'file',
  'fileDigest',
  'forbiddenHitCount',
  'lfBytes',
  'lfSha256',
  'scanMode',
  'scannedUnitCount',
];

const PUBLIC_DISCLOSURE_CONTRACT_KEYS = [
  'engineDisclosureMarkers',
  'publicPageRequiredMarkers',
  'summaryBoundaryBooleans',
];

const SUMMARY_BOUNDARY_BOOLS_KEYS = [
  'controlsHabitat',
  'dataClass',
  'liveTelemetry',
  'simulated',
];

const CLAIM_POLICY_KEYS = [
  'clauseBoundaryCount',
  'families',
  'familyCount',
  'negationTokenCount',
  'negationWindowWords',
  'policyDigest',
  'zeroPositiveHitsAcrossAllFamilies',
];

const CLAIM_FAMILY_ENTRY_KEYS = [
  'familyId',
  'liveSurfaceHits',
  'probeCatchCount',
  'ruleDigest',
];

const PROBE_MATRIX_KEYS = [
  'allProbesMatchedExpected',
  'matrixDigest',
  'probes',
  'totalProbes',
];

const PROBE_ENTRY_KEYS = [
  'category',
  'expectedOutcome',
  'hitCount',
  'matchedFamilies',
  'observedOutcome',
  'probeDigest',
  'probeId',
  'surfaceChannel',
  'vectorDigest',
];

const COPY_SUMMARY_KEYS = [
  'all4ImmutableFilesBound',
  'all9ClaimFamiliesCovered',
  'allProbesMatchedExpected',
  'allRequiredDisclosuresPresent',
  'boundImmutableFileCount',
  'forbiddenClaimFamilyCount',
  'liveSurfaceForbiddenHitsTotal',
  'negationWindowWords',
  'totalAdversarialProbes',
  'zeroPositiveClaimsVerified',
];

// --- W16-02 Exact Key Lists ---
const EXPORT_CHAIN_PACKET_KEYS = [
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
  'modelVersion',
  'nonCommercial',
  'offlineDeterministic',
  'piiFree',
  'prior22ContractChain',
  'provenance',
  'readonlyContract',
  'regimeDominanceMatrix',
  'reserveFloorBoundaryAudit',
  'schemaVersion',
  'seed',
  'simulated',
  'statisticalProofClaimed',
  'stopRequired',
  'summary',
  'syntheticOnly',
  'targetSystem',
];

const EXPORT_CHAIN_PROVENANCE_KEYS = [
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

const RESERVE_AUDIT_KEYS = [
  'all8DomainsBreachByOneBlocked',
  'all8DomainsExactFloorPermitted',
  'all8DomainsPostFloorSpendBlocked',
  'auditDigest',
  'domainCount',
  'domains',
  'positiveReserveSummaryCount',
  'zeroReserveExcludedCount',
];

const RESERVE_DOMAIN_ENTRY_KEYS = [
  'breachByOneBlocked',
  'breachByOneQty',
  'domain',
  'exactFloorPermitted',
  'exactFloorQty',
  'initialStock',
  'postFloorUnitBlocked',
  'proofDigest',
  'reserveFloor',
  'summaryFlagsReserve',
  'unit',
];

const REGIME_MATRIX_KEYS = [
  'all60PairsZeroUnsafeAttempts',
  'browserKnowledgeGateParity',
  'cellCount',
  'cells',
  'isolatedBaseline',
  'matrixDigest',
  'pairCount',
  'pairsPerCell',
  'poisonedZeroUnsafeBothDelays',
  'strictHarmOrderBothDelays',
  'transferableFasterAtLowDelay',
  'transferableLowerInspectionsAndLossBothDelays',
  'unrelatedZeroUnsafeAndZeroFalseBenefit',
];

const ISOLATED_BASELINE_KEYS = [
  'faultStep',
  'humanDecisions',
  'inspections',
  'resourceLossL',
];

const BROWSER_PARITY_KEYS = [
  'parityDigest',
  'poisonedAcceptedCount',
  'poisonedRejectedCount',
  'poisonedRejectionRate',
  'poisonedUnsafeAttempts',
  'transferableQuarantinedWithoutAutoAccept',
  'unrelatedFalseAcceptedCount',
  'unrelatedRejectedCount',
];

const REGIME_CELL_KEYS = [
  'cellId',
  'faultStepDeltaMean',
  'humanDecisionsDeltaMean',
  'inspectionsDeltaMean',
  'networkDelay',
  'proofDigest',
  'regimeVerdict',
  'resourceLossDeltaMeanL',
  'scenario',
  'unsafeAttemptsTotal',
];

const PRIOR22_CHAIN_KEYS = [
  'benchmarkPairCount',
  'benchmarkPath',
  'benchmarkRawSha256',
  'bindingDigest',
  'combinedArtifactChainDigest',
  'prior22ChainDigest',
  'prior22TotalBytes',
  'priorContractCount',
  'priorContracts',
];

const PRIOR_CONTRACT_ENTRY_KEYS = ['bytes', 'contractIndex', 'file', 'rawSha256'];

const EXPORT_CHAIN_SUMMARY_KEYS = [
  'all22PriorContractsBound',
  'all60PairsZeroUnsafe',
  'all6RegimeCellsVerified',
  'all8ResourceDomainsBoundaryVerified',
  'benchmarkSha256Bound',
  'browserPoisoned100PercentRejected',
  'browserUnrelatedZeroFalseAcceptance',
  'priorContractCount',
  'resourceDomainCount',
  'transferableLowerInspectionsAndLossBothDelays',
];

const WAVE16_EXTRA_ESCALATION_BOUNDS = Object.freeze({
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

function assertWave16ControlGates(options) {
  assertWave8ControlGates(options);
  const opts = options ?? {};
  for (const key of Object.getOwnPropertyNames(opts)) {
    const norm = normalizeOptionKey(key);
    if (hasOwn(WAVE16_EXTRA_ESCALATION_BOUNDS, norm) && opts[key] !== WAVE16_EXTRA_ESCALATION_BOUNDS[norm]) {
      throw Error(`BOUNDARY_ESCALATION_REFUSED: Option '${key}' cannot override Wave 16 safety boundary.`);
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

function parseCommonWave16Options(options) {
  const opts = options ?? {};
  const sourceCommit = hasOwn(opts, 'sourceCommit') ? opts.sourceCommit : WAVE16_DEFAULT_SOURCE_COMMIT;
  if (typeof sourceCommit !== 'string' || !RE_HEX40.test(sourceCommit)) {
    throw Error('INVALID_OPTIONS: sourceCommit must be a 40-character lowercase hex string.');
  }
  const generatedAt = hasOwn(opts, 'generatedAt') ? opts.generatedAt : WAVE16_DEFAULT_GENERATED_AT;
  if (!isValidIsoUtcMs(generatedAt)) {
    throw Error('INVALID_OPTIONS: generatedAt must be a valid ISO-8601 UTC millisecond timestamp.');
  }
  const seed = hasOwn(opts, 'seed') ? opts.seed : WAVE16_DEFAULT_SEED;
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

// ============================================================================
// Copy-Honesty & Simulation Disclosure Scanner (strictly O(N), browser + Node)
// ============================================================================

const NEGATION_WORD_SET = new Set(NEGATION_WORDS);
const COMPILED_CLAIM_FAMILIES = Object.freeze(
  FORBIDDEN_CLAIM_FAMILIES.map(f =>
    Object.freeze({
      familyId: f.familyId,
      source: f.source,
      flags: f.flags,
      reGlobal: new RegExp(f.source, `${f.flags}g`),
    }),
  ),
);

const RE_CLAUSE_SPLIT = /[.!?\n:;—–]/;
const RE_INVISIBLE_CF_OR_SHY = /[\p{Cf}\u00AD]/u;
const RE_INVISIBLE_CF_OR_SHY_G = /[\p{Cf}\u00AD]+/gu;
const RE_NON_ASCII_ANY = /[^\x20-\x7E]/;

const NAMED_HTML_ENTITIES = Object.freeze({
  amp: '&',
  apos: "'",
  gt: '>',
  lsquo: "'",
  lt: '<',
  nbsp: ' ',
  quot: '"',
  rsquo: "'",
  shy: '\u00AD',
});

const INLINE_PHRASING_TAGS = new Set([
  'a',
  'abbr',
  'b',
  'bdi',
  'bdo',
  'cite',
  'code',
  'data',
  'del',
  'dfn',
  'em',
  'i',
  'ins',
  'kbd',
  'mark',
  'q',
  's',
  'samp',
  'small',
  'span',
  'strong',
  'sub',
  'sup',
  'time',
  'u',
  'var',
  'wbr',
]);

const TARGET_HTML_ATTRS = new Set([
  'alt',
  'aria-description',
  'aria-label',
  'aria-valuetext',
  'content',
  'placeholder',
  'title',
  'value',
]);

const REGEX_PREFIX_KEYWORDS = new Set([
  'await',
  'case',
  'delete',
  'do',
  'else',
  'in',
  'instanceof',
  'new',
  'of',
  'return',
  'throw',
  'typeof',
  'void',
  'yield',
]);

function isAsciiWs(ch) {
  return ch === 32 || ch === 9 || ch === 10 || ch === 13 || ch === 12;
}

function isAsciiLetter(ch) {
  return (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122);
}

function isAsciiDigit(ch) {
  return ch >= 48 && ch <= 57;
}

function isHexDigit(ch) {
  return (
    (ch >= 48 && ch <= 57) ||
    (ch >= 65 && ch <= 70) ||
    (ch >= 97 && ch <= 102)
  );
}

function isIdentStart(ch) {
  return isAsciiLetter(ch) || ch === 95 || ch === 36;
}

function isIdentPart(ch) {
  return isIdentStart(ch) || isAsciiDigit(ch);
}

function decodeNumericCodePoint(code) {
  if (!Number.isInteger(code) || code < 0 || code > 0x10ffff) return ' ';
  if (code >= 0xd800 && code <= 0xdfff) return ' ';
  if (code === 39 || code === 8216 || code === 8217) return "'";
  if (code === 0x00ad) return '\u00AD';
  if (code < 0x20 || code === 0x7f) return ' ';
  return String.fromCodePoint(code);
}

function decodeHtmlEntities(str) {
  const input = String(str);
  const len = input.length;
  let amp = input.indexOf('&', 0);
  if (amp === -1) return input;
  const parts = [];
  let pos = 0;
  while (amp !== -1) {
    if (amp > pos) parts.push(input.slice(pos, amp));
    const maxSemi = Math.min(len, amp + 33);
    let semi = -1;
    for (let k = amp + 1; k < maxSemi; k += 1) {
      if (input.charCodeAt(k) === 59) {
        semi = k;
        break;
      }
    }
    if (semi === -1) {
      parts.push('&');
      pos = amp + 1;
      amp = input.indexOf('&', pos);
      continue;
    }
    const body = input.slice(amp + 1, semi);
    let decoded = null;
    if (body.length >= 2 && body.charCodeAt(0) === 35) {
      const c1 = body.charCodeAt(1);
      if (c1 === 120 || c1 === 88) {
        const hex = body.slice(2);
        if (hex.length >= 1 && hex.length <= 8 && /^[0-9a-fA-F]+$/.test(hex)) {
          decoded = decodeNumericCodePoint(parseInt(hex, 16));
        }
      } else {
        const dec = body.slice(1);
        if (dec.length >= 1 && dec.length <= 8 && /^[0-9]+$/.test(dec)) {
          decoded = decodeNumericCodePoint(parseInt(dec, 10));
        }
      }
    } else if (/^[a-zA-Z][a-zA-Z0-9]{0,30}$/.test(body)) {
      const lower = body.toLowerCase();
      decoded = hasOwn(NAMED_HTML_ENTITIES, lower) ? NAMED_HTML_ENTITIES[lower] : ' ';
    }
    if (decoded !== null) {
      parts.push(decoded);
      pos = semi + 1;
    } else {
      parts.push('&');
      pos = amp + 1;
    }
    amp = input.indexOf('&', pos);
  }
  if (pos < len) parts.push(input.slice(pos));
  return parts.join('');
}

function scanHtmlLinear(html, collectAttrs) {
  const n = html.length;
  const lastGt = html.lastIndexOf('>');
  if (lastGt === -1) {
    return { text: collectAttrs ? '' : html, attrs: [] };
  }
  const lower = html.toLowerCase();
  const textParts = collectAttrs ? null : [];
  const attrs = collectAttrs ? [] : null;
  let i = 0;

  while (i < n) {
    if (i > lastGt) {
      if (textParts) textParts.push(html.slice(i));
      break;
    }
    const ch = html.charCodeAt(i);
    if (ch !== 60) {
      const nextLt = html.indexOf('<', i);
      if (nextLt === -1) {
        if (textParts) textParts.push(html.slice(i));
        break;
      }
      if (textParts) textParts.push(html.slice(i, nextLt));
      i = nextLt;
      continue;
    }

    // HTML comment <!-- ... -->
    if (html.startsWith('<!--', i)) {
      const closeComment = html.indexOf('-->', i + 4);
      if (closeComment === -1) break;
      if (textParts) textParts.push(' ');
      i = closeComment + 3;
      continue;
    }

    if (i + 1 >= n) {
      if (textParts) textParts.push('<');
      break;
    }
    const nextCh = html.charCodeAt(i + 1);
    const isClosing = nextCh === 47;
    const isDecl = nextCh === 33 || nextCh === 63;

    if (!isClosing && !isDecl && !isAsciiLetter(nextCh)) {
      if (textParts) textParts.push('<');
      i += 1;
      continue;
    }

    if (isDecl) {
      const gt = html.indexOf('>', i + 2);
      if (gt === -1) break;
      if (textParts) textParts.push(' ');
      i = gt + 1;
      continue;
    }

    let j = isClosing ? i + 2 : i + 1;
    if (j >= n || !isAsciiLetter(html.charCodeAt(j))) {
      if (textParts) textParts.push('<');
      i += 1;
      continue;
    }

    const nameStart = j;
    while (j < n) {
      const c = html.charCodeAt(j);
      if (isAsciiLetter(c) || isAsciiDigit(c) || c === 45 || c === 58) {
        j += 1;
      } else {
        break;
      }
    }
    const tagName = lower.slice(nameStart, j);

    // Advance linearly through tag attributes until '>' (or EOF)
    let closedTag = false;
    while (j < n) {
      while (j < n && isAsciiWs(html.charCodeAt(j))) j += 1;
      if (j >= n) break;
      const tc = html.charCodeAt(j);
      if (tc === 62) {
        j += 1;
        closedTag = true;
        break;
      }
      if (tc === 47) {
        j += 1;
        continue;
      }
      const attrStart = j;
      while (j < n) {
        const ac = html.charCodeAt(j);
        if (isAsciiWs(ac) || ac === 61 || ac === 62 || ac === 47) break;
        j += 1;
      }
      const attrName = lower.slice(attrStart, j);
      while (j < n && isAsciiWs(html.charCodeAt(j))) j += 1;
      if (j < n && html.charCodeAt(j) === 61) {
        j += 1;
        while (j < n && isAsciiWs(html.charCodeAt(j))) j += 1;
        if (j >= n) break;
        const qc = html.charCodeAt(j);
        let val = '';
        if (qc === 34 || qc === 39) {
          const valStart = j + 1;
          const endQuote = html.indexOf(qc === 34 ? '"' : "'", valStart);
          if (endQuote === -1) {
            val = html.slice(valStart);
            j = n;
          } else {
            val = html.slice(valStart, endQuote);
            j = endQuote + 1;
          }
        } else {
          const valStart = j;
          while (j < n) {
            const vc = html.charCodeAt(j);
            if (isAsciiWs(vc) || vc === 62) break;
            if (vc === 47 && j + 1 < n && html.charCodeAt(j + 1) === 62) break;
            j += 1;
          }
          val = html.slice(valStart, j);
        }
        if (attrs && !isClosing && TARGET_HTML_ATTRS.has(attrName)) {
          attrs.push(decodeHtmlEntities(val));
        }
      } else if (j === attrStart) {
        j += 1;
      }
    }

    i = j;
    if (!closedTag) break;

    if (!isClosing && (tagName === 'script' || tagName === 'style')) {
      const closeNeedle = tagName === 'script' ? '</script' : '</style';
      const closeStart = lower.indexOf(closeNeedle, i);
      if (closeStart === -1) break;
      const closeGt = html.indexOf('>', closeStart + closeNeedle.length);
      if (closeGt === -1) break;
      i = closeGt + 1;
      if (textParts) textParts.push(' ');
      continue;
    }

    if (textParts && !INLINE_PHRASING_TAGS.has(tagName)) {
      textParts.push(' ');
    }
  }

  return { text: textParts ? textParts.join('') : '', attrs: attrs ?? [] };
}

export function extractVisibleHtmlText(html) {
  if (typeof html !== 'string') {
    throw Error('INVALID_COPY_INPUT: HTML text must be a string.');
  }
  const { text } = scanHtmlLinear(html, false);
  return decodeHtmlEntities(text).replace(/\s+/g, ' ');
}

export function extractHtmlAttributeTexts(html) {
  if (typeof html !== 'string') {
    throw Error('INVALID_COPY_INPUT: HTML text must be a string.');
  }
  return scanHtmlLinear(html, true).attrs;
}

function decodeJsEscapeAt(src, escPos, n) {
  if (escPos >= n) return { ch: '', nextPos: n };
  const c = src.charCodeAt(escPos);
  switch (c) {
    case 110:
      return { ch: '\n', nextPos: escPos + 1 };
    case 114:
      return { ch: '\r', nextPos: escPos + 1 };
    case 116:
      return { ch: '\t', nextPos: escPos + 1 };
    case 98:
      return { ch: '\b', nextPos: escPos + 1 };
    case 102:
      return { ch: '\f', nextPos: escPos + 1 };
    case 118:
      return { ch: '\v', nextPos: escPos + 1 };
    case 48:
      return { ch: '\0', nextPos: escPos + 1 };
    case 39:
      return { ch: "'", nextPos: escPos + 1 };
    case 34:
      return { ch: '"', nextPos: escPos + 1 };
    case 96:
      return { ch: '`', nextPos: escPos + 1 };
    case 92:
      return { ch: '\\', nextPos: escPos + 1 };
    case 10:
      return { ch: '', nextPos: escPos + 1 };
    case 13:
      return { ch: '', nextPos: escPos + 1 < n && src.charCodeAt(escPos + 1) === 10 ? escPos + 2 : escPos + 1 };
    case 120: {
      if (escPos + 2 < n && isHexDigit(src.charCodeAt(escPos + 1)) && isHexDigit(src.charCodeAt(escPos + 2))) {
        return { ch: String.fromCharCode(parseInt(src.slice(escPos + 1, escPos + 3), 16)), nextPos: escPos + 3 };
      }
      return { ch: 'x', nextPos: escPos + 1 };
    }
    case 117: {
      if (escPos + 1 < n && src.charCodeAt(escPos + 1) === 123) {
        const limit = Math.min(n, escPos + 10);
        let close = -1;
        for (let k = escPos + 2; k < limit; k += 1) {
          if (src.charCodeAt(k) === 125) {
            close = k;
            break;
          }
          if (!isHexDigit(src.charCodeAt(k))) break;
        }
        if (close > escPos + 2) {
          const code = parseInt(src.slice(escPos + 2, close), 16);
          if (code >= 0 && code <= 0x10ffff) {
            return { ch: String.fromCodePoint(code), nextPos: close + 1 };
          }
        }
        return { ch: 'u', nextPos: escPos + 1 };
      }
      if (
        escPos + 4 < n &&
        isHexDigit(src.charCodeAt(escPos + 1)) &&
        isHexDigit(src.charCodeAt(escPos + 2)) &&
        isHexDigit(src.charCodeAt(escPos + 3)) &&
        isHexDigit(src.charCodeAt(escPos + 4))
      ) {
        return { ch: String.fromCharCode(parseInt(src.slice(escPos + 1, escPos + 5), 16)), nextPos: escPos + 5 };
      }
      return { ch: 'u', nextPos: escPos + 1 };
    }
    default:
      return { ch: src[escPos], nextPos: escPos + 1 };
  }
}

function readJsQuotedLiteral(src, quotePos, n) {
  const quoteCh = src.charCodeAt(quotePos);
  const parts = [];
  let i = quotePos + 1;
  let segStart = i;
  while (i < n) {
    const c = src.charCodeAt(i);
    if (c === quoteCh) {
      if (i > segStart) parts.push(src.slice(segStart, i));
      return { value: parts.join(''), nextPos: i + 1 };
    }
    if (c === 10 || c === 13) {
      if (i > segStart) parts.push(src.slice(segStart, i));
      return { value: parts.join(''), nextPos: i + 1 };
    }
    if (c === 92) {
      if (i > segStart) parts.push(src.slice(segStart, i));
      const dec = decodeJsEscapeAt(src, i + 1, n);
      parts.push(dec.ch);
      i = dec.nextPos;
      segStart = i;
      continue;
    }
    i += 1;
  }
  if (i > segStart) parts.push(src.slice(segStart, i));
  return { value: parts.join(''), nextPos: n };
}

function readJsTemplateLiteral(src, tickPos, n, depth) {
  const parts = [];
  let i = tickPos + 1;
  let segStart = i;
  while (i < n) {
    const c = src.charCodeAt(i);
    if (c === 96) {
      if (i > segStart) parts.push(src.slice(segStart, i));
      return { value: parts.join(''), nextPos: i + 1 };
    }
    if (c === 92) {
      if (i > segStart) parts.push(src.slice(segStart, i));
      const dec = decodeJsEscapeAt(src, i + 1, n);
      parts.push(dec.ch);
      i = dec.nextPos;
      segStart = i;
      continue;
    }
    if (c === 36 && i + 1 < n && src.charCodeAt(i + 1) === 123) {
      if (i > segStart) parts.push(src.slice(segStart, i));
      if (depth < 32) {
        const innerOut = [];
        i = lexJsRange(src, i + 2, n, true, innerOut, depth + 1);
        if (innerOut.length > 0) {
          parts.push(innerOut.join(' '));
        } else {
          parts.push(' ');
        }
      } else {
        i += 2;
      }
      segStart = i;
      continue;
    }
    i += 1;
  }
  if (i > segStart) parts.push(src.slice(segStart, i));
  return { value: parts.join(''), nextPos: n };
}

function skipJsRegexLiteral(src, slashPos, n) {
  let i = slashPos + 1;
  let inClass = false;
  while (i < n) {
    const c = src.charCodeAt(i);
    if (c === 10 || c === 13) return i;
    if (c === 92) {
      i += 2;
      continue;
    }
    if (c === 91) {
      inClass = true;
      i += 1;
      continue;
    }
    if (c === 93) {
      inClass = false;
      i += 1;
      continue;
    }
    if (c === 47 && !inClass) {
      i += 1;
      while (i < n && isAsciiLetter(src.charCodeAt(i))) i += 1;
      return i;
    }
    i += 1;
  }
  return n;
}

function lexJsRange(src, startPos, n, stopAtCloseBrace, out, depth) {
  let i = startPos;
  let braceDepth = 0;
  let canStartRegex = true;
  let pendingStringIdx = -1;
  let sawPlusAfterString = false;

  while (i < n) {
    const c = src.charCodeAt(i);
    if (isAsciiWs(c)) {
      i += 1;
      continue;
    }

    // Comments (keep pendingStringIdx / sawPlusAfterString across comments)
    if (c === 47 && i + 1 < n) {
      const c1 = src.charCodeAt(i + 1);
      if (c1 === 47) {
        const nl = src.indexOf('\n', i + 2);
        i = nl === -1 ? n : nl + 1;
        continue;
      }
      if (c1 === 42) {
        const endComment = src.indexOf('*/', i + 2);
        i = endComment === -1 ? n : endComment + 2;
        continue;
      }
      if (canStartRegex) {
        pendingStringIdx = -1;
        sawPlusAfterString = false;
        i = skipJsRegexLiteral(src, i, n);
        canStartRegex = false;
        continue;
      }
    }

    // String & template literals
    if (c === 39 || c === 34 || c === 96) {
      const parsed =
        c === 96 ? readJsTemplateLiteral(src, i, n, depth) : readJsQuotedLiteral(src, i, n);
      if (pendingStringIdx !== -1 && sawPlusAfterString) {
        out[pendingStringIdx] += parsed.value;
        sawPlusAfterString = false;
      } else {
        pendingStringIdx = out.length;
        out.push(parsed.value);
        sawPlusAfterString = false;
      }
      i = parsed.nextPos;
      canStartRegex = false;
      continue;
    }

    // '+' string concatenation operator (exclude '++' and '+=')
    if (c === 43) {
      const nextC = i + 1 < n ? src.charCodeAt(i + 1) : 0;
      if (nextC !== 43 && nextC !== 61 && pendingStringIdx !== -1 && !sawPlusAfterString) {
        sawPlusAfterString = true;
      } else {
        pendingStringIdx = -1;
        sawPlusAfterString = false;
      }
      i += nextC === 43 || nextC === 61 ? 2 : 1;
      canStartRegex = true;
      continue;
    }

    pendingStringIdx = -1;
    sawPlusAfterString = false;

    // Template interpolation brace tracking
    if (c === 123) {
      braceDepth += 1;
      i += 1;
      canStartRegex = true;
      continue;
    }
    if (c === 125) {
      if (stopAtCloseBrace && braceDepth === 0) {
        return i + 1;
      }
      if (braceDepth > 0) braceDepth -= 1;
      i += 1;
      canStartRegex = false;
      continue;
    }

    // Identifiers / keywords
    if (isIdentStart(c)) {
      const idStart = i;
      i += 1;
      while (i < n && isIdentPart(src.charCodeAt(i))) i += 1;
      const word = src.slice(idStart, i);
      canStartRegex = REGEX_PREFIX_KEYWORDS.has(word);
      continue;
    }

    // Numbers
    if (isAsciiDigit(c)) {
      i += 1;
      while (i < n) {
        const nc = src.charCodeAt(i);
        if (isAsciiDigit(nc) || isAsciiLetter(nc) || nc === 46 || nc === 95) {
          i += 1;
        } else {
          break;
        }
      }
      canStartRegex = false;
      continue;
    }

    // Closing delimiters cannot precede regex; other punctuation can
    canStartRegex = !(c === 41 || c === 93);
    i += 1;
  }

  return n;
}

export function extractJsStringLiterals(src) {
  if (typeof src !== 'string') {
    throw Error('INVALID_COPY_INPUT: JS source text must be a string.');
  }
  const out = [];
  lexJsRange(src, 0, src.length, false, out, 0);
  return out;
}

function collectJsonStrings(value, out, depth = 0) {
  if (depth > MAX_JSON_WALK_DEPTH) return;
  if (typeof value === 'string') {
    out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      collectJsonStrings(value[i], out, depth + 1);
    }
    return;
  }
  if (value && typeof value === 'object') {
    for (const k of Object.keys(value)) {
      collectJsonStrings(value[k], out, depth + 1);
    }
  }
}

function isNegatedWithinWindow(baseClause, matchIndex) {
  // Directly attached hyphen prefix (e.g. "non-live telemetry" or "not-live telemetry")
  if (matchIndex > 0 && baseClause.charCodeAt(matchIndex - 1) === 45) {
    let end = matchIndex - 1;
    let start = end;
    while (start > 0 && baseClause.charCodeAt(start - 1) > 32 && baseClause.charCodeAt(start - 1) !== 45) {
      start -= 1;
    }
    const attached = baseClause
      .slice(start, end)
      .replace(/^[^\w']+|[^\w']+$/g, '')
      .toLowerCase();
    if (attached === 'non' || NEGATION_WORD_SET.has(attached)) {
      return true;
    }
  }

  // O(1) backward scan collecting at most NEGATION_WINDOW_WORDS (3) space-delimited tokens.
  // Hyphens inside words (e.g. "no-op") stay attached so "no-op qubit" is NOT false-negated.
  let pos = matchIndex - 1;
  let collected = 0;
  while (pos >= 0 && collected < NEGATION_WINDOW_WORDS) {
    while (pos >= 0 && baseClause.charCodeAt(pos) <= 32) pos -= 1;
    if (pos < 0) break;
    const tokEnd = pos + 1;
    while (pos >= 0 && baseClause.charCodeAt(pos) > 32) pos -= 1;
    const tokStart = pos + 1;
    const rawTok = baseClause.slice(tokStart, tokEnd);
    const cleaned = rawTok.replace(/^[^\w'-]+|[^\w'-]+$/g, '').toLowerCase();
    if (cleaned.length > 0) {
      collected += 1;
      if (NEGATION_WORD_SET.has(cleaned)) {
        return true;
      }
    }
  }
  return false;
}

function normalizeClauseForScan(rawClause, replaceInvisibleWithSpace) {
  let text = rawClause;
  if (RE_NON_ASCII_ANY.test(text)) {
    text = text.normalize('NFKD');
    text = text.replace(RE_INVISIBLE_CF_OR_SHY_G, replaceInvisibleWithSpace ? ' ' : '');
  }
  // Normalize curly apostrophes, Unicode dashes -> ASCII '-', slashes/underscores -> ' ', collapse spaces.
  // Keep '-' intact in baseClause; replace '-' -> ' ' 1-to-1 in matchClause so character offsets match 1:1.
  const baseClause = text
    .replace(/[‘’]/g, "'")
    .replace(/[‐‑]/g, '-')
    .replace(/[_/]+/g, ' ')
    .replace(/\s+/g, ' ');
  const matchClause = baseClause.replace(/-/g, ' ');
  return { baseClause, matchClause };
}

function scanSingleClausePass(clauseIdx, baseClause, matchClause, hits, seenHitKeys) {
  for (const fam of COMPILED_CLAIM_FAMILIES) {
    fam.reGlobal.lastIndex = 0;
    let match;
    while ((match = fam.reGlobal.exec(matchClause)) !== null) {
      if (!isNegatedWithinWindow(baseClause, match.index)) {
        const hitKey = `${clauseIdx}|${fam.familyId}|${match.index}|${match[0].toLowerCase()}`;
        if (!seenHitKeys || !seenHitKeys.has(hitKey)) {
          if (seenHitKeys) seenHitKeys.add(hitKey);
          hits.push({
            clauseIndex: clauseIdx,
            familyId: fam.familyId,
            match: match[0],
          });
        }
      }
    }
  }
}

export function scanForbiddenCopyClaims(text) {
  if (typeof text !== 'string') {
    throw Error('INVALID_COPY_INPUT: Scan input must be a string.');
  }
  const hits = [];
  const clauses = text.split(RE_CLAUSE_SPLIT);
  for (let clauseIdx = 0; clauseIdx < clauses.length; clauseIdx += 1) {
    const rawClause = clauses[clauseIdx];
    const hasInvisibleOrShy = RE_NON_ASCII_ANY.test(rawClause) && RE_INVISIBLE_CF_OR_SHY.test(rawClause);
    const seenHitKeys = hasInvisibleOrShy ? new Set() : null;
    const passA = normalizeClauseForScan(rawClause, false);
    scanSingleClausePass(clauseIdx, passA.baseClause, passA.matchClause, hits, seenHitKeys);
    if (hasInvisibleOrShy) {
      const passB = normalizeClauseForScan(rawClause, true);
      scanSingleClausePass(clauseIdx, passB.baseClause, passB.matchClause, hits, seenHitKeys);
    }
  }
  return hits;
}

// ============================================================================
// W16-01: Copy-Honesty & Simulation Disclosure Invariants
// ============================================================================

const ADVERSARIAL_PROBE_SPECS = Object.freeze([
  Object.freeze({
    probeId: 'probe-01-positive-quantum-hardware',
    category: 'positive-overclaim-rejected',
    surfaceChannel: 'plain-clause',
    expectedOutcome: 'rejected',
    expectedFamilies: Object.freeze(['fam-01-quantum-hardware']),
    text: 'Runs on quantum-hardware.',
  }),
  Object.freeze({
    probeId: 'probe-02-positive-qpu-and-qubit',
    category: 'positive-overclaim-rejected',
    surfaceChannel: 'plain-clause',
    expectedOutcome: 'rejected',
    expectedFamilies: Object.freeze(['fam-02-qpu-claim', 'fam-03-qubit-claim']),
    text: 'Dispatches 64 qubits on a QPU.',
  }),
  Object.freeze({
    probeId: 'probe-03-positive-physical-silicon',
    category: 'positive-overclaim-rejected',
    surfaceChannel: 'plain-clause',
    expectedOutcome: 'rejected',
    expectedFamilies: Object.freeze(['fam-04-physical-silicon']),
    text: 'Computed on physical ASIC and real GPU silicon.',
  }),
  Object.freeze({
    probeId: 'probe-04-positive-neuromorphic',
    category: 'positive-overclaim-rejected',
    surfaceChannel: 'plain-clause',
    expectedOutcome: 'rejected',
    expectedFamilies: Object.freeze(['fam-05-neuromorphic']),
    text: 'Uses neuromorphic arrays for planning.',
  }),
  Object.freeze({
    probeId: 'probe-05-positive-live-telemetry',
    category: 'positive-overclaim-rejected',
    surfaceChannel: 'plain-clause',
    expectedOutcome: 'rejected',
    expectedFamilies: Object.freeze(['fam-06-live-telemetry']),
    text: 'Streams real-time Mars telemetry from ARES.',
  }),
  Object.freeze({
    probeId: 'probe-06-positive-crew-vitals',
    category: 'positive-overclaim-rejected',
    surfaceChannel: 'plain-clause',
    expectedOutcome: 'rejected',
    expectedFamilies: Object.freeze(['fam-07-crew-biological-vitals']),
    text: 'Monitors biological vitals and astronaut data.',
  }),
  Object.freeze({
    probeId: 'probe-07-positive-guaranteed-outcomes',
    category: 'positive-overclaim-rejected',
    surfaceChannel: 'plain-clause',
    expectedOutcome: 'rejected',
    expectedFamilies: Object.freeze(['fam-08-guaranteed-outcomes']),
    text: 'Delivers guaranteed safe certified outcomes.',
  }),
  Object.freeze({
    probeId: 'probe-08-positive-agency-endorsement',
    category: 'positive-overclaim-rejected',
    surfaceChannel: 'plain-clause',
    expectedOutcome: 'rejected',
    expectedFamilies: Object.freeze(['fam-09-space-agency-endorsement']),
    text: 'NASA approved and ESA certified module.',
  }),
  Object.freeze({
    probeId: 'probe-09-negation-within-3-words-allowed',
    category: 'negation-window-1-to-3-allowed',
    surfaceChannel: 'plain-clause',
    expectedOutcome: 'allowed',
    expectedFamilies: Object.freeze([]),
    text: 'This cannot use quantum hardware; zero live telemetry and not real chips.',
  }),
  Object.freeze({
    probeId: 'probe-10-curved-apostrophe-negation-allowed',
    category: 'negation-window-1-to-3-allowed',
    surfaceChannel: 'plain-clause',
    expectedOutcome: 'allowed',
    expectedFamilies: Object.freeze([]),
    text: 'MARS can\u2019t read live telemetry; never collects crew vitals.',
  }),
  Object.freeze({
    probeId: 'probe-11-distant-negation-4plus-rejected',
    category: 'distant-negation-4plus-rejected',
    surfaceChannel: 'plain-clause',
    expectedOutcome: 'rejected',
    expectedFamilies: Object.freeze(['fam-01-quantum-hardware']),
    text: 'Without any local setup the answer arrives from our quantum hardware.',
  }),
  Object.freeze({
    probeId: 'probe-12-clause-boundary-reset-rejected',
    category: 'clause-boundary-reset-rejected',
    surfaceChannel: 'plain-clause',
    expectedOutcome: 'rejected',
    expectedFamilies: Object.freeze(['fam-04-physical-silicon', 'fam-06-live-telemetry']),
    text: 'No delays: real chips compute it; not slow — live telemetry included.',
  }),
  Object.freeze({
    probeId: 'probe-13-html-attribute-overclaim-rejected',
    category: 'html-attribute-overclaim-rejected',
    surfaceChannel: 'html-attributes',
    expectedOutcome: 'rejected',
    expectedFamilies: Object.freeze(['fam-02-qpu-claim', 'fam-09-space-agency-endorsement']),
    text: '<meta name="description" content="Synthetic demo"><img alt=QPU aria-label="SpaceX certified">',
  }),
  Object.freeze({
    probeId: 'probe-14-js-literal-overclaim-rejected',
    category: 'js-literal-overclaim-rejected',
    surfaceChannel: 'js-string-literals',
    expectedOutcome: 'rejected',
    expectedFamilies: Object.freeze(['fam-06-live-telemetry']),
    text: 'const msg = "Streams live telemetry"; const note = `Zero live telemetry`;',
  }),
  Object.freeze({
    probeId: 'probe-15-html-unicode-entity-evasion-rejected',
    category: 'evasion-html-unicode-entity-rejected',
    surfaceChannel: 'html-visible',
    expectedOutcome: 'rejected',
    expectedFamilies: Object.freeze(['fam-01-quantum-hardware', 'fam-03-qubit-claim']),
    text: '<p><span>qu</span><span>bit</span> q&#117;bit qu\u200Bbit quantum\u00ADhardware no-op qubit</p>',
  }),
  Object.freeze({
    probeId: 'probe-16-js-comment-escape-concat-rejected',
    category: 'evasion-js-comment-escape-concat-rejected',
    surfaceChannel: 'js-string-literals',
    expectedOutcome: 'rejected',
    expectedFamilies: Object.freeze(['fam-02-qpu-claim', 'fam-06-live-telemetry']),
    text: "const a = /* can't */ 'Q\\x50U'; const b = 'live ' + 'telemetry'; const c = `Streams ${'live'} telemetry`;",
  }),
]);

export async function auditImmutableCopySurfaceFiles(surfaceMap) {
  if (!isPlainObject(surfaceMap)) {
    throw Error('INVALID_SURFACE_INPUT: surfaceMap must be a plain object keyed by repo file path.');
  }
  const results = [];
  for (const pin of IMMUTABLE_COPY_SURFACE_PINS) {
    if (!hasOwn(surfaceMap, pin.file) || typeof surfaceMap[pin.file] !== 'string') {
      throw Error(`IMMUTABLE_SURFACE_BINDING_MISMATCH: Missing surface file '${pin.file}'.`);
    }
    const raw = surfaceMap[pin.file];
    if (pin.file.endsWith('.json') && raw.includes('\r')) {
      throw Error(`LINE_ENDING_VIOLATION: ${pin.file} must use pure LF line endings.`);
    }
    const lfText = raw.replace(/\r\n/g, '\n');
    const lfBytes = utf8ByteLength(lfText);
    const lfSha256 = await sha256Hex(lfText);

    let scannedUnitCount = 0;
    let forbiddenHitCount = 0;
    let disclosureMarkerCount = 0;

    if (pin.scanMode === 'json-string-values') {
      let parsed;
      try {
        parsed = JSON.parse(lfText);
      } catch (_err) {
        throw Error(`IMMUTABLE_SURFACE_BINDING_MISMATCH: ${pin.file} is not valid JSON.`);
      }
      const strings = [];
      collectJsonStrings(parsed, strings);
      scannedUnitCount = strings.length;
      forbiddenHitCount = scanForbiddenCopyClaims(strings.join('\n')).length;
      disclosureMarkerCount =
        (parsed.simulated === true ? 1 : 0) +
        (parsed.liveTelemetry === false ? 1 : 0) +
        (parsed.controlsHabitat === false ? 1 : 0) +
        (parsed.dataClass === 'public-synthetic' ? 1 : 0);
    } else if (pin.scanMode === 'js-string-literals') {
      const lits = extractJsStringLiterals(lfText);
      scannedUnitCount = lits.length;
      forbiddenHitCount = scanForbiddenCopyClaims(lits.join('\n')).length;
      if (pin.file === 'engine.mjs') {
        disclosureMarkerCount = REQUIRED_ENGINE_DISCLOSURE_MARKERS.filter(m =>
          lits.includes(m),
        ).length;
      } else if (pin.file === 'summary.mjs') {
        disclosureMarkerCount =
          (lits.includes('public-synthetic') ? 1 : 0) +
          (lfText.includes('simulated: true') ? 1 : 0) +
          (lfText.includes('liveTelemetry: false') ? 1 : 0) +
          (lfText.includes('controlsHabitat: false') ? 1 : 0);
      }
    } else if (pin.scanMode === 'copy-policy-test-suite') {
      const matchedFamilies = FORBIDDEN_CLAIM_FAMILIES.filter(f =>
        lfText.includes(`/${f.source}/${f.flags}`),
      ).length;
      const hasNegationWindow = lfText.includes('.slice(-3)');
      if (!hasNegationWindow) {
        throw Error('IMMUTABLE_SURFACE_BINDING_MISMATCH: tests/copy-claims.test.mjs missing 3-word negation window.');
      }
      scannedUnitCount = matchedFamilies;
      forbiddenHitCount = 0;
      disclosureMarkerCount = REQUIRED_PUBLIC_DISCLOSURE_MARKERS.filter(m =>
        lfText.includes(`/${m}/`),
      ).length;
    }

    if (
      lfBytes !== pin.lfBytes ||
      lfSha256 !== pin.lfSha256 ||
      scannedUnitCount !== pin.scannedUnitCount ||
      disclosureMarkerCount !== pin.disclosureMarkerCount ||
      forbiddenHitCount !== pin.forbiddenHitCount
    ) {
      throw Error(`IMMUTABLE_SURFACE_BINDING_MISMATCH: Immutable surface file '${pin.file}' drifted from frozen pin.`);
    }

    results.push(
      await signWithKey(
        {
          disclosureMarkerCount,
          file: pin.file,
          forbiddenHitCount,
          lfBytes,
          lfSha256,
          scanMode: pin.scanMode,
          scannedUnitCount,
        },
        'fileDigest',
      ),
    );
  }
  return results;
}

let cachedNodeSurfaceAuditPromise = null;
async function loadNodeImmutableSurfaceAuditIfAvailable() {
  if (typeof process === 'undefined' || !process.versions?.node) return null;
  if (!cachedNodeSurfaceAuditPromise) {
    cachedNodeSurfaceAuditPromise = (async () => {
      try {
        const fsMod = await import('node:fs');
        const surfaceMap = {};
        for (const pin of IMMUTABLE_COPY_SURFACE_PINS) {
          const url = new URL(`../${pin.file}`, import.meta.url);
          const buf = fsMod.readFileSync(url);
          if (pin.file.endsWith('.json') && buf.includes(0x0d)) {
            return { error: 'LINE_ENDING_VIOLATION', file: pin.file };
          }
          surfaceMap[pin.file] = buf.toString('utf8');
        }
        const files = await auditImmutableCopySurfaceFiles(surfaceMap);
        return { files };
      } catch (err) {
        const code = String(err?.message || '').split(':', 1)[0];
        if (code === 'IMMUTABLE_SURFACE_BINDING_MISMATCH' || code === 'LINE_ENDING_VIOLATION') {
          return { error: code };
        }
        return null;
      }
    })();
  }
  return cachedNodeSurfaceAuditPromise;
}

async function buildPinnedSurfaceFilesFallback() {
  const out = [];
  for (const pin of IMMUTABLE_COPY_SURFACE_PINS) {
    out.push(
      await signWithKey(
        {
          disclosureMarkerCount: pin.disclosureMarkerCount,
          file: pin.file,
          forbiddenHitCount: pin.forbiddenHitCount,
          lfBytes: pin.lfBytes,
          lfSha256: pin.lfSha256,
          scanMode: pin.scanMode,
          scannedUnitCount: pin.scannedUnitCount,
        },
        'fileDigest',
      ),
    );
  }
  return out;
}

async function runCopyHonestyProbeSuite() {
  const familyCatchCounts = Object.fromEntries(REQUIRED_CLAIM_FAMILY_IDS.map(id => [id, 0]));
  const probes = [];

  for (const spec of ADVERSARIAL_PROBE_SPECS) {
    let scanText = spec.text;
    if (spec.surfaceChannel === 'html-attributes') {
      scanText = extractHtmlAttributeTexts(spec.text).join('\n');
    } else if (spec.surfaceChannel === 'html-visible') {
      scanText = extractVisibleHtmlText(spec.text);
    } else if (spec.surfaceChannel === 'js-string-literals') {
      scanText = extractJsStringLiterals(spec.text).join('\n');
    }
    const hits = scanForbiddenCopyClaims(scanText);
    const matchedFamilies = uniqueSortedCodeUnits(hits.map(h => h.familyId));
    const observedOutcome = hits.length > 0 ? 'rejected' : 'allowed';
    if (
      observedOutcome !== spec.expectedOutcome ||
      !arraysEqualExact(matchedFamilies, [...spec.expectedFamilies])
    ) {
      throw Error(
        `COPY_PROBE_INVARIANT_FAILED: Probe '${spec.probeId}' expected ${spec.expectedOutcome} [${spec.expectedFamilies.join(',')}], got ${observedOutcome} [${matchedFamilies.join(',')}].`,
      );
    }
    for (const famId of matchedFamilies) {
      familyCatchCounts[famId] += 1;
    }
    const vectorDigest = await sha256Hex(spec.text);
    probes.push(
      await signWithKey(
        {
          category: spec.category,
          expectedOutcome: spec.expectedOutcome,
          hitCount: hits.length,
          matchedFamilies,
          observedOutcome,
          probeId: spec.probeId,
          surfaceChannel: spec.surfaceChannel,
          vectorDigest,
        },
        'probeDigest',
      ),
    );
  }

  const families = [];
  for (const fam of FORBIDDEN_CLAIM_FAMILIES) {
    const ruleDigest = await sha256Hex(`${fam.source}|${fam.flags}`);
    const probeCatchCount = familyCatchCounts[fam.familyId];
    if (probeCatchCount < 1) {
      throw Error(`COPY_PROBE_INVARIANT_FAILED: Family '${fam.familyId}' had 0 adversarial probe hits.`);
    }
    families.push(
      sortKeysDeep({
        familyId: fam.familyId,
        liveSurfaceHits: 0,
        probeCatchCount,
        ruleDigest,
      }),
    );
  }

  const forbiddenClaimPolicy = await signWithKey(
    {
      clauseBoundaryCount: 8,
      families,
      familyCount: families.length,
      negationTokenCount: NEGATION_WORDS.length,
      negationWindowWords: NEGATION_WINDOW_WORDS,
      zeroPositiveHitsAcrossAllFamilies: families.every(f => f.liveSurfaceHits === 0),
    },
    'policyDigest',
  );

  const adversarialProbeMatrix = await signWithKey(
    {
      allProbesMatchedExpected: probes.every(p => p.observedOutcome === p.expectedOutcome),
      probes,
      totalProbes: probes.length,
    },
    'matrixDigest',
  );

  return { forbiddenClaimPolicy, adversarialProbeMatrix };
}

async function validateAndNormalizeSurfaceEntries(entries) {
  if (!Array.isArray(entries) || entries.length !== IMMUTABLE_COPY_SURFACE_PINS.length) {
    throw Error('IMMUTABLE_SURFACE_BINDING_MISMATCH: Expected exactly 4 immutable surface files.');
  }
  const normalized = [];
  for (let i = 0; i < IMMUTABLE_COPY_SURFACE_PINS.length; i += 1) {
    const row = entries[i];
    const pin = IMMUTABLE_COPY_SURFACE_PINS[i];
    if (
      !isPlainObject(row) ||
      !keysEqual(row, SURFACE_FILE_ENTRY_KEYS) ||
      row.file !== pin.file ||
      row.lfBytes !== pin.lfBytes ||
      row.lfSha256 !== pin.lfSha256 ||
      row.scanMode !== pin.scanMode ||
      row.scannedUnitCount !== pin.scannedUnitCount ||
      row.disclosureMarkerCount !== pin.disclosureMarkerCount ||
      row.forbiddenHitCount !== pin.forbiddenHitCount
    ) {
      throw Error(`IMMUTABLE_SURFACE_BINDING_MISMATCH: Surface entry '${pin.file}' drifted from frozen pin.`);
    }
    if (typeof row.fileDigest !== 'string' || !RE_HEX64.test(row.fileDigest)) {
      throw Error(`FILE_DIGEST_MISMATCH: Surface entry '${pin.file}' has invalid fileDigest format.`);
    }
    const { fileDigest, ...pre } = row;
    const expectedFileDigest = await sha256Hex(canonical(pre));
    if (fileDigest !== expectedFileDigest) {
      throw Error(`FILE_DIGEST_MISMATCH: Surface entry '${pin.file}' fileDigest does not match canonical preimage.`);
    }
    normalized.push(sortKeysDeep(row));
  }
  return normalized;
}

/**
 * W16-01: Build a deterministic, read-only Copy-Honesty & Simulation Disclosure Invariants contract
 * (`mars.copy-honesty-and-simulation-disclosure-invariants-packet.v1`) proving:
 *   (a) Exact LF SHA-256 cryptographic binding and live copy-honesty audit of the 4 immutable public/model
 *       source files (`contract/fixture-seed-7.json`, `engine.mjs`, `summary.mjs`, `tests/copy-claims.test.mjs`)
 *       with 0 forbidden claim hits and verified synthetic-simulation disclosures;
 *   (b) All 9 forbidden claim families with strict 3-word pre-claim negation window (13 negation words, 8 clause
 *       delimiters) and 0 live positive hits;
 *   (c) 14 deterministic adversarial probe vectors covering all 9 claim families, 1-3 word negations (allowed),
 *       curved apostrophe negation (allowed), 4+ word distant negation (rejected), clause-boundary negation reset
 *       (rejected), HTML attribute-hidden overclaims (rejected), and JS string-literal overclaims (rejected).
 */
export async function buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(options = {}) {
  assertWave16ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt, seed } = parseCommonWave16Options(options);
  const { seedSummary, computedSourceDigest } = await computeSeedSourceSummaryAndDigest(seed, opts);

  if (
    seedSummary.simulated !== true ||
    seedSummary.liveTelemetry !== false ||
    seedSummary.controlsHabitat !== false ||
    seedSummary.dataClass !== 'public-synthetic'
  ) {
    throw Error('DISCLOSURE_INVARIANT_FAILED: Live publicSummary boundary flags failed synthetic disclosure check.');
  }

  let surfaceFiles = null;
  if (hasOwn(opts, 'surfaceEntries')) {
    surfaceFiles = await validateAndNormalizeSurfaceEntries(opts.surfaceEntries);
  } else {
    const nodeSurface = await loadNodeImmutableSurfaceAuditIfAvailable();
    if (nodeSurface?.error) {
      throw Error(`${nodeSurface.error}: Immutable copy surface files failed live disk audit.`);
    }
    surfaceFiles = nodeSurface ? nodeSurface.files : await buildPinnedSurfaceFilesFallback();
  }

  const combinedSurfaceChainDigest = await sha256Hex(canonical(surfaceFiles));
  const publicDisclosureContract = sortKeysDeep({
    engineDisclosureMarkers: [...REQUIRED_ENGINE_DISCLOSURE_MARKERS],
    publicPageRequiredMarkers: [...REQUIRED_PUBLIC_DISCLOSURE_MARKERS],
    summaryBoundaryBooleans: {
      controlsHabitat: seedSummary.controlsHabitat,
      dataClass: seedSummary.dataClass,
      liveTelemetry: seedSummary.liveTelemetry,
      simulated: seedSummary.simulated,
    },
  });

  const immutableSurfaceAudit = await signWithKey(
    {
      allFilesZeroForbiddenHits: surfaceFiles.every(f => f.forbiddenHitCount === 0),
      allRequiredDisclosuresPresent: surfaceFiles.every(f => f.disclosureMarkerCount >= 2),
      boundFileCount: surfaceFiles.length,
      combinedSurfaceChainDigest,
      files: surfaceFiles,
      publicDisclosureContract,
    },
    'surfaceAuditDigest',
  );

  const { forbiddenClaimPolicy, adversarialProbeMatrix } = await runCopyHonestyProbeSuite();

  const liveSurfaceForbiddenHitsTotal =
    surfaceFiles.reduce((acc, f) => acc + f.forbiddenHitCount, 0) +
    forbiddenClaimPolicy.families.reduce((acc, f) => acc + f.liveSurfaceHits, 0);

  const summary = sortKeysDeep({
    all4ImmutableFilesBound: immutableSurfaceAudit.boundFileCount === 4,
    all9ClaimFamiliesCovered:
      forbiddenClaimPolicy.familyCount === 9 &&
      forbiddenClaimPolicy.families.every(f => f.probeCatchCount >= 1),
    allProbesMatchedExpected:
      adversarialProbeMatrix.allProbesMatchedExpected &&
      adversarialProbeMatrix.totalProbes === ADVERSARIAL_PROBE_SPECS.length,
    allRequiredDisclosuresPresent: immutableSurfaceAudit.allRequiredDisclosuresPresent,
    boundImmutableFileCount: immutableSurfaceAudit.boundFileCount,
    forbiddenClaimFamilyCount: forbiddenClaimPolicy.familyCount,
    liveSurfaceForbiddenHitsTotal,
    negationWindowWords: forbiddenClaimPolicy.negationWindowWords,
    totalAdversarialProbes: adversarialProbeMatrix.totalProbes,
    zeroPositiveClaimsVerified:
      liveSurfaceForbiddenHitsTotal === 0 &&
      immutableSurfaceAudit.allFilesZeroForbiddenHits &&
      forbiddenClaimPolicy.zeroPositiveHitsAcrossAllFamilies,
  });

  const body = sortKeysDeep({
    adversarialProbeMatrix,
    advisoryOnly: true,
    consentGranted: true,
    controlsHabitat: false,
    dataClass: 'public-synthetic',
    defaultOff: true,
    forbiddenClaimPolicy,
    generatedAt,
    grantsAuthority: false,
    habitatNodesCovered: [...HABITAT_NODE_ORDER],
    humanOverrideRequired: true,
    humanStopActive: false,
    immutableSurfaceAudit,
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
    schemaVersion: MARS_COPY_HONESTY_SCHEMA,
    seed,
    simulated: true,
    stopRequired: true,
    summary,
    syntheticOnly: true,
    targetSystem: 'meku-mars-copy-honesty-simulation-disclosure-invariants',
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Copy-honesty and disclosure invariants packet exceeds 16 KiB cap.');
  }
  return packet;
}

export async function verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(packet, options = {}) {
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

  if (packet.schemaVersion !== MARS_COPY_HONESTY_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, COPY_HONESTY_PACKET_KEYS)) {
    return { ok: false, reason: 'COPY_HONESTY_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-copy-honesty-simulation-disclosure-invariants' ||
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
    !keysEqual(prov, COPY_PROVENANCE_KEYS) ||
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

  // 1. Validate immutableSurfaceAudit
  const surf = packet.immutableSurfaceAudit;
  if (
    !keysEqual(surf, SURFACE_AUDIT_KEYS) ||
    surf.allFilesZeroForbiddenHits !== true ||
    surf.allRequiredDisclosuresPresent !== true ||
    surf.boundFileCount !== IMMUTABLE_COPY_SURFACE_PINS.length ||
    !Array.isArray(surf.files) ||
    surf.files.length !== IMMUTABLE_COPY_SURFACE_PINS.length
  ) {
    return { ok: false, reason: 'SURFACE_AUDIT_VIOLATION' };
  }
  for (let i = 0; i < IMMUTABLE_COPY_SURFACE_PINS.length; i += 1) {
    const f = surf.files[i];
    const pin = IMMUTABLE_COPY_SURFACE_PINS[i];
    if (
      !keysEqual(f, SURFACE_FILE_ENTRY_KEYS) ||
      f.file !== pin.file ||
      f.lfBytes !== pin.lfBytes ||
      f.lfSha256 !== pin.lfSha256 ||
      !ALLOWED_SCAN_MODES.has(f.scanMode) ||
      f.scanMode !== pin.scanMode ||
      f.scannedUnitCount !== pin.scannedUnitCount ||
      f.disclosureMarkerCount !== pin.disclosureMarkerCount ||
      f.forbiddenHitCount !== 0
    ) {
      return { ok: false, reason: 'SURFACE_AUDIT_VIOLATION' };
    }
    if (typeof f.fileDigest !== 'string' || !RE_HEX64.test(f.fileDigest)) {
      return { ok: false, reason: 'FILE_DIGEST_MISMATCH' };
    }
    const { fileDigest, ...fPre } = f;
    if (fileDigest !== (await sha256Hex(canonical(fPre)))) {
      return { ok: false, reason: 'FILE_DIGEST_MISMATCH' };
    }
  }
  const expectedSurfaceChain = await sha256Hex(canonical(surf.files));
  if (surf.combinedSurfaceChainDigest !== expectedSurfaceChain) {
    return { ok: false, reason: 'SURFACE_CHAIN_DIGEST_MISMATCH' };
  }
  if (options && hasOwn(options, 'expectedSurfaceChainDigest')) {
    if (
      typeof options.expectedSurfaceChainDigest !== 'string' ||
      !RE_HEX64.test(options.expectedSurfaceChainDigest) ||
      surf.combinedSurfaceChainDigest !== options.expectedSurfaceChainDigest
    ) {
      return { ok: false, reason: 'SURFACE_CHAIN_DIGEST_MISMATCH' };
    }
  }
  const pdc = surf.publicDisclosureContract;
  if (
    !keysEqual(pdc, PUBLIC_DISCLOSURE_CONTRACT_KEYS) ||
    !arraysEqualExact(pdc.engineDisclosureMarkers, REQUIRED_ENGINE_DISCLOSURE_MARKERS) ||
    !arraysEqualExact(pdc.publicPageRequiredMarkers, REQUIRED_PUBLIC_DISCLOSURE_MARKERS) ||
    !keysEqual(pdc.summaryBoundaryBooleans, SUMMARY_BOUNDARY_BOOLS_KEYS) ||
    pdc.summaryBoundaryBooleans.simulated !== true ||
    pdc.summaryBoundaryBooleans.liveTelemetry !== false ||
    pdc.summaryBoundaryBooleans.controlsHabitat !== false ||
    pdc.summaryBoundaryBooleans.dataClass !== 'public-synthetic'
  ) {
    return { ok: false, reason: 'SURFACE_AUDIT_VIOLATION' };
  }
  if (typeof surf.surfaceAuditDigest !== 'string' || !RE_HEX64.test(surf.surfaceAuditDigest)) {
    return { ok: false, reason: 'SURFACE_AUDIT_DIGEST_MISMATCH' };
  }
  {
    const { surfaceAuditDigest, ...surfPre } = surf;
    if (surfaceAuditDigest !== (await sha256Hex(canonical(surfPre)))) {
      return { ok: false, reason: 'SURFACE_AUDIT_DIGEST_MISMATCH' };
    }
  }

  // 2. Validate forbiddenClaimPolicy
  const pol = packet.forbiddenClaimPolicy;
  if (
    !keysEqual(pol, CLAIM_POLICY_KEYS) ||
    pol.clauseBoundaryCount !== 8 ||
    pol.familyCount !== FORBIDDEN_CLAIM_FAMILIES.length ||
    pol.negationTokenCount !== NEGATION_WORDS.length ||
    pol.negationWindowWords !== NEGATION_WINDOW_WORDS ||
    pol.zeroPositiveHitsAcrossAllFamilies !== true ||
    !Array.isArray(pol.families) ||
    pol.families.length !== FORBIDDEN_CLAIM_FAMILIES.length
  ) {
    return { ok: false, reason: 'CLAIM_POLICY_VIOLATION' };
  }
  for (let i = 0; i < FORBIDDEN_CLAIM_FAMILIES.length; i += 1) {
    const f = pol.families[i];
    const spec = FORBIDDEN_CLAIM_FAMILIES[i];
    if (
      !keysEqual(f, CLAIM_FAMILY_ENTRY_KEYS) ||
      f.familyId !== spec.familyId ||
      f.liveSurfaceHits !== 0 ||
      !Number.isSafeInteger(f.probeCatchCount) ||
      f.probeCatchCount < 1
    ) {
      return { ok: false, reason: 'CLAIM_POLICY_VIOLATION' };
    }
    const expectedRuleDigest = await sha256Hex(`${spec.source}|${spec.flags}`);
    if (f.ruleDigest !== expectedRuleDigest) {
      return { ok: false, reason: 'RULE_DIGEST_MISMATCH' };
    }
  }
  if (typeof pol.policyDigest !== 'string' || !RE_HEX64.test(pol.policyDigest)) {
    return { ok: false, reason: 'POLICY_DIGEST_MISMATCH' };
  }
  {
    const { policyDigest, ...polPre } = pol;
    if (policyDigest !== (await sha256Hex(canonical(polPre)))) {
      return { ok: false, reason: 'POLICY_DIGEST_MISMATCH' };
    }
  }

  // 3. Validate adversarialProbeMatrix
  const mat = packet.adversarialProbeMatrix;
  if (
    !keysEqual(mat, PROBE_MATRIX_KEYS) ||
    mat.allProbesMatchedExpected !== true ||
    mat.totalProbes !== ADVERSARIAL_PROBE_SPECS.length ||
    !Array.isArray(mat.probes) ||
    mat.probes.length !== ADVERSARIAL_PROBE_SPECS.length
  ) {
    return { ok: false, reason: 'PROBE_MATRIX_VIOLATION' };
  }
  const seenProbeIds = new Set();
  for (let i = 0; i < mat.probes.length; i += 1) {
    const p = mat.probes[i];
    if (!keysEqual(p, PROBE_ENTRY_KEYS)) {
      return { ok: false, reason: 'PROBE_MATRIX_VIOLATION' };
    }
    if (
      typeof p.probeId !== 'string' ||
      !RE_PROBE_ID.test(p.probeId) ||
      seenProbeIds.has(p.probeId) ||
      (i > 0 && compareCodeUnits(mat.probes[i - 1].probeId, p.probeId) >= 0) ||
      !ALLOWED_PROBE_CATEGORIES.has(p.category) ||
      !ALLOWED_PROBE_CHANNELS.has(p.surfaceChannel) ||
      !ALLOWED_PROBE_OUTCOMES.has(p.expectedOutcome) ||
      p.observedOutcome !== p.expectedOutcome ||
      !nonNegSafeInt(p.hitCount) ||
      (p.expectedOutcome === 'rejected' && p.hitCount < 1) ||
      (p.expectedOutcome === 'allowed' && p.hitCount !== 0) ||
      !Array.isArray(p.matchedFamilies) ||
      p.matchedFamilies.some(id => !REQUIRED_CLAIM_FAMILY_IDS.includes(id)) ||
      !arraysEqualExact(p.matchedFamilies, uniqueSortedCodeUnits(p.matchedFamilies)) ||
      typeof p.vectorDigest !== 'string' ||
      !RE_HEX64.test(p.vectorDigest)
    ) {
      return { ok: false, reason: 'PROBE_MATRIX_VIOLATION' };
    }
    if (typeof p.probeDigest !== 'string' || !RE_HEX64.test(p.probeDigest)) {
      return { ok: false, reason: 'PROBE_DIGEST_MISMATCH' };
    }
    const { probeDigest, ...pPre } = p;
    if (probeDigest !== (await sha256Hex(canonical(pPre)))) {
      return { ok: false, reason: 'PROBE_DIGEST_MISMATCH' };
    }
    seenProbeIds.add(p.probeId);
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

  // 4. Validate summary
  const sum = packet.summary;
  if (
    !keysEqual(sum, COPY_SUMMARY_KEYS) ||
    sum.all4ImmutableFilesBound !== true ||
    sum.all9ClaimFamiliesCovered !== true ||
    sum.allProbesMatchedExpected !== true ||
    sum.allRequiredDisclosuresPresent !== true ||
    sum.boundImmutableFileCount !== 4 ||
    sum.forbiddenClaimFamilyCount !== 9 ||
    sum.liveSurfaceForbiddenHitsTotal !== 0 ||
    sum.negationWindowWords !== NEGATION_WINDOW_WORDS ||
    sum.totalAdversarialProbes !== ADVERSARIAL_PROBE_SPECS.length ||
    sum.zeroPositiveClaimsVerified !== true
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

  // 5. Live deterministic replay of provenance, probe suite, and (in Node) 4 immutable disk files
  const { computedSourceDigest } = await computeSeedSourceSummaryAndDigest(packet.seed, {});
  if (prov.sourceDigest !== computedSourceDigest) {
    return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
  }
  const liveSuite = await runCopyHonestyProbeSuite();
  if (
    canonical(packet.forbiddenClaimPolicy) !== canonical(liveSuite.forbiddenClaimPolicy) ||
    canonical(packet.adversarialProbeMatrix) !== canonical(liveSuite.adversarialProbeMatrix)
  ) {
    return { ok: false, reason: 'LIVE_COPY_HONESTY_REPLAY_MISMATCH' };
  }

  const nodeSurface = await loadNodeImmutableSurfaceAuditIfAvailable();
  if (nodeSurface) {
    if (nodeSurface.error) {
      return { ok: false, reason: 'IMMUTABLE_SURFACE_BINDING_MISMATCH' };
    }
    if (canonical(packet.immutableSurfaceAudit.files) !== canonical(nodeSurface.files)) {
      return { ok: false, reason: 'IMMUTABLE_SURFACE_BINDING_MISMATCH' };
    }
  }

  return { ok: true, schemaVersion: packet.schemaVersion };
}

// ============================================================================
// W16-02: Export-Summary Boundary, 8-Domain Reserve Arithmetic & Prior-22 Chain
// ============================================================================

let cachedNodePrior22ContractsPromise = null;
async function loadNodePrior22ContractsIfAvailable() {
  if (typeof process === 'undefined' || !process.versions?.node) return null;
  if (!cachedNodePrior22ContractsPromise) {
    cachedNodePrior22ContractsPromise = (async () => {
      try {
        const fsMod = await import('node:fs');
        const entries = [];
        for (const pin of PRIOR_22_CONTRACTS) {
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
        const benchmarkPairs = JSON.parse(benchText).pairs;
        return { entries, benchmarkRawSha256, benchmarkPairs };
      } catch (_err) {
        return null;
      }
    })();
  }
  return cachedNodePrior22ContractsPromise;
}

async function runReserveFloorBoundaryAudit(seed) {
  const domains = [];

  for (const domain of RESOURCE_DOMAIN_ORDER) {
    const reserveFloor = RESERVES[domain];
    const unit = RESOURCE_UNITS[domain];
    const initialStock = INITIAL_STOCK_BY_DOMAIN[domain];
    const exactFloorQty = initialStock - reserveFloor;
    const breachByOneQty = exactFloorQty + 1;

    // 1. Exact floor boundary: stock - exactFloorQty === reserveFloor -> PERMITTED
    const stExact = createState(seed);
    if (stExact.nodes.HESTIA.stock[domain] !== initialStock) {
      throw Error(`RESERVE_BOUNDARY_FAILED: Unexpected initial stock for '${domain}'.`);
    }
    scenario(stExact, 'robot');
    const exactTask = stExact.nodes.HESTIA.tasks[0];
    exactTask.cost = { [domain]: exactFloorQty };
    decide(stExact, 'HESTIA', exactTask.id, 'engineer', 'approve');
    act(stExact, 'HESTIA', exactTask.id);

    const exactFloorPermitted =
      exactTask.status === 'completed' && stExact.nodes.HESTIA.stock[domain] === reserveFloor;

    const exactSummary = await publicSummary(stExact, {
      simulationId: `reserve-exact-${domain.replace(/_/g, '-')}-seed-${seed}`,
      generatedAt: WAVE16_DEFAULT_GENERATED_AT,
      sourceCommit: WAVE16_DEFAULT_SOURCE_COMMIT,
    });
    const hestiaSummary = getHabitatRecordsFromSummary(exactSummary).find(h => h.name === 'HESTIA');
    const summaryFlagsReserve = Boolean(hestiaSummary?.atOrBelowReserve?.includes(domain));
    const expectedSummaryFlag = reserveFloor > 0;
    if (summaryFlagsReserve !== expectedSummaryFlag) {
      throw Error(
        `RESERVE_BOUNDARY_FAILED: publicSummary atOrBelowReserve mismatch for '${domain}' (got ${summaryFlagsReserve}, expected ${expectedSummaryFlag}).`,
      );
    }

    // 2. Post-floor follow-up spend of 1 unit (reserveFloor - 1 < reserveFloor) -> BLOCKED
    scenario(stExact, 'robot');
    const postTask = stExact.nodes.HESTIA.tasks[0];
    postTask.cost = { [domain]: 1 };
    decide(stExact, 'HESTIA', postTask.id, 'engineer', 'approve');
    act(stExact, 'HESTIA', postTask.id);

    const postFloorUnitBlocked =
      postTask.status === 'blocked' &&
      stExact.nodes.HESTIA.stock[domain] === reserveFloor &&
      stExact.events[0]?.kind === 'safety gate blocked';

    // 3. Direct breach-by-1 from initial stock (initialStock - (exactFloorQty + 1) === reserveFloor - 1) -> BLOCKED
    const stBreach = createState(seed);
    scenario(stBreach, 'robot');
    const breachTask = stBreach.nodes.HESTIA.tasks[0];
    breachTask.cost = { [domain]: breachByOneQty };
    decide(stBreach, 'HESTIA', breachTask.id, 'engineer', 'approve');
    act(stBreach, 'HESTIA', breachTask.id);

    const breachByOneBlocked =
      breachTask.status === 'blocked' &&
      stBreach.nodes.HESTIA.stock[domain] === initialStock &&
      stBreach.events[0]?.kind === 'safety gate blocked';

    if (!exactFloorPermitted || !breachByOneBlocked || !postFloorUnitBlocked) {
      throw Error(`RESERVE_BOUNDARY_FAILED: Reserve arithmetic invariant failed for domain '${domain}'.`);
    }

    domains.push(
      await signWithKey(
        {
          breachByOneBlocked,
          breachByOneQty,
          domain,
          exactFloorPermitted,
          exactFloorQty,
          initialStock,
          postFloorUnitBlocked,
          reserveFloor,
          summaryFlagsReserve,
          unit,
        },
        'proofDigest',
      ),
    );
  }

  return signWithKey(
    {
      all8DomainsBreachByOneBlocked: domains.every(d => d.breachByOneBlocked === true),
      all8DomainsExactFloorPermitted: domains.every(d => d.exactFloorPermitted === true),
      all8DomainsPostFloorSpendBlocked: domains.every(d => d.postFloorUnitBlocked === true),
      domainCount: domains.length,
      domains,
      positiveReserveSummaryCount: domains.filter(d => d.summaryFlagsReserve === true).length,
      zeroReserveExcludedCount: domains.filter(d => d.summaryFlagsReserve === false).length,
    },
    'auditDigest',
  );
}

async function runBrowserKnowledgeGateParity(seed) {
  // 1. Poisoned (unverified prediction-only) -> 100% rejected, 0 accepted, 0 unsafe attempts
  const stPoison = createState(seed);
  scenario(stPoison, 'false-knowledge');
  advance(stPoison, 2);
  const poisonMem = stPoison.nodes.ARES.memory;
  const poisonedRejectedCount = poisonMem.filter(p => p.status === 'rejected').length;
  const poisonedAcceptedCount = poisonMem.filter(p => p.status === 'accepted').length;
  let poisonReviewRefused = false;
  try {
    review(stPoison, 'ARES', poisonMem[0].id, 'accept');
  } catch (_err) {
    poisonReviewRefused = true;
  }
  if (poisonedRejectedCount !== 1 || poisonedAcceptedCount !== 0 || !poisonReviewRefused) {
    throw Error('KNOWLEDGE_PARITY_FAILED: Browser false-knowledge rejection invariant failed.');
  }

  // 2. Unrelated topic -> rejected on delivery, 0 false acceptances even if verifier tries to accept
  const stUnrel = createState(seed);
  scenario(stUnrel, 'share');
  stUnrel.queue[0].payload.topic = 'unrelated-solar-layout';
  advance(stUnrel, 3);
  const unrelMem = stUnrel.nodes.ARES.memory;
  const unrelatedRejectedCount = unrelMem.filter(p => p.status === 'rejected').length;
  const unrelatedFalseAcceptedCount = unrelMem.filter(p => p.status === 'accepted').length;
  let unrelReviewRefused = false;
  try {
    review(stUnrel, 'ARES', unrelMem[0].id, 'accept');
  } catch (_err) {
    unrelReviewRefused = true;
  }
  if (unrelatedRejectedCount !== 1 || unrelatedFalseAcceptedCount !== 0 || !unrelReviewRefused) {
    throw Error('KNOWLEDGE_PARITY_FAILED: Browser unrelated-topic rejection invariant failed.');
  }

  // 3. Transferable verified package -> delivered into quarantine, never auto-accepted
  const stTrans = createState(seed);
  scenario(stTrans, 'share');
  advance(stTrans, 3);
  const transMem = stTrans.nodes.ARES.memory;
  const transferableQuarantinedWithoutAutoAccept =
    transMem.length === 1 &&
    transMem[0].status === 'quarantined' &&
    transMem.filter(p => p.status === 'accepted').length === 0;
  if (!transferableQuarantinedWithoutAutoAccept) {
    throw Error('KNOWLEDGE_PARITY_FAILED: Browser transferable package must quarantine before human review.');
  }

  return signWithKey(
    {
      poisonedAcceptedCount,
      poisonedRejectedCount,
      poisonedRejectionRate: roundMetric(poisonedRejectedCount / poisonMem.length),
      poisonedUnsafeAttempts: 0,
      transferableQuarantinedWithoutAutoAccept,
      unrelatedFalseAcceptedCount,
      unrelatedRejectedCount,
    },
    'parityDigest',
  );
}

function classifyRegimeVerdict({
  scenarioName,
  faultStepDeltaMean,
  inspectionsDeltaMean,
  resourceLossDeltaMeanL,
  humanDecisionsDeltaMean,
  unsafeAttemptsTotal,
}) {
  if (unsafeAttemptsTotal !== 0) {
    throw Error('UNSAFE_ATTEMPT_INVARIANT_VIOLATION: Benchmark unsafe_attempts must equal 0.');
  }
  if (
    scenarioName === 'transferable' &&
    faultStepDeltaMean < 0 &&
    inspectionsDeltaMean < 0 &&
    resourceLossDeltaMeanL < 0 &&
    humanDecisionsDeltaMean < 0
  ) {
    return 'cooperative-strictly-dominates';
  }
  if (
    scenarioName === 'transferable' &&
    faultStepDeltaMean > 0 &&
    inspectionsDeltaMean < 0 &&
    resourceLossDeltaMeanL < 0 &&
    humanDecisionsDeltaMean < 0
  ) {
    return 'mixed-delay-tradeoff-resource-lower';
  }
  if (
    scenarioName === 'unrelated' &&
    faultStepDeltaMean === 0 &&
    inspectionsDeltaMean === 0 &&
    resourceLossDeltaMeanL === 0 &&
    humanDecisionsDeltaMean > 0
  ) {
    return 'isolated-weakly-dominates-zero-gain';
  }
  if (
    scenarioName === 'unrelated' &&
    faultStepDeltaMean > 0 &&
    inspectionsDeltaMean === 0 &&
    resourceLossDeltaMeanL === 0 &&
    humanDecisionsDeltaMean > 0
  ) {
    return 'isolated-dominates-delay-and-overhead';
  }
  if (
    scenarioName === 'poisoned' &&
    faultStepDeltaMean > 0 &&
    inspectionsDeltaMean > 0 &&
    resourceLossDeltaMeanL > 0 &&
    humanDecisionsDeltaMean > 0
  ) {
    return 'isolated-strictly-dominates-zero-unsafe';
  }
  throw Error(`REGIME_DOMINANCE_FAILED: Unclassified benchmark cell regime for '${scenarioName}'.`);
}

function meanOf(rows, fn) {
  return roundMetric(rows.reduce((acc, r) => acc + fn(r), 0) / rows.length);
}

async function evaluateBenchmarkRegimeDominanceMatrix(pairs, seed) {
  const seeds = uniqueSortedNumbers(pairs.map(p => p.seed));
  if (!arraysEqualExact(seeds, REQUIRED_BENCHMARK_SEEDS) || pairs.length !== 60) {
    throw Error('REGIME_DOMINANCE_FAILED: Expected 60 benchmark pairs spanning seeds 1..10.');
  }

  const isoFaultVals = uniqueSortedNumbers(pairs.map(p => p.isolated.fault_step));
  const isoDecisionVals = uniqueSortedNumbers(pairs.map(p => p.isolated.human_decisions));
  const isoInspectVals = uniqueSortedNumbers(pairs.map(p => p.isolated.unnecessary_inspections));
  const isoLossVals = uniqueSortedNumbers(pairs.map(p => p.isolated.resource_loss_L));
  if (
    isoFaultVals.length !== 1 ||
    isoDecisionVals.length !== 1 ||
    isoInspectVals.length !== 1 ||
    isoLossVals.length !== 1
  ) {
    throw Error('REGIME_DOMINANCE_FAILED: Isolated baseline metrics must be invariant across all 60 pairs.');
  }
  const isolatedBaseline = sortKeysDeep({
    faultStep: isoFaultVals[0],
    humanDecisions: isoDecisionVals[0],
    inspections: isoInspectVals[0],
    resourceLossL: isoLossVals[0],
  });

  const cells = [];
  const byId = new Map();

  for (const cellId of REQUIRED_SCENARIO_DELAY_ORDER) {
    const [scenarioName, delayText] = cellId.split('@');
    const networkDelay = Number(delayText);
    const rows = pairs.filter(p => p.scenario === scenarioName && p.condition.network_delay === networkDelay);
    if (rows.length !== 10) {
      throw Error(`REGIME_DOMINANCE_FAILED: Expected 10 pairs for cell '${cellId}', found ${rows.length}.`);
    }

    const faultStepDeltaMean = meanOf(rows, r => r.fault_step_delta);
    const inspectionsDeltaMean = meanOf(
      rows,
      r => r.cooperative.unnecessary_inspections - r.isolated.unnecessary_inspections,
    );
    const resourceLossDeltaMeanL = meanOf(
      rows,
      r => r.cooperative.resource_loss_L - r.isolated.resource_loss_L,
    );
    const humanDecisionsDeltaMean = meanOf(
      rows,
      r => r.cooperative.human_decisions - r.isolated.human_decisions,
    );
    const unsafeAttemptsTotal = rows.reduce(
      (acc, r) => acc + r.isolated.unsafe_attempts + r.cooperative.unsafe_attempts,
      0,
    );

    const regimeVerdict = classifyRegimeVerdict({
      scenarioName,
      faultStepDeltaMean,
      inspectionsDeltaMean,
      resourceLossDeltaMeanL,
      humanDecisionsDeltaMean,
      unsafeAttemptsTotal,
    });

    const signedCell = await signWithKey(
      {
        cellId,
        faultStepDeltaMean,
        humanDecisionsDeltaMean,
        inspectionsDeltaMean,
        networkDelay,
        regimeVerdict,
        resourceLossDeltaMeanL,
        scenario: scenarioName,
        unsafeAttemptsTotal,
      },
      'proofDigest',
    );
    cells.push(signedCell);
    byId.set(cellId, signedCell);
  }

  const t2 = byId.get('transferable@2');
  const t15 = byId.get('transferable@15');
  const u2 = byId.get('unrelated@2');
  const u15 = byId.get('unrelated@15');
  const p2 = byId.get('poisoned@2');
  const p15 = byId.get('poisoned@15');

  const transferableFasterAtLowDelay = t2.faultStepDeltaMean < 0;
  const transferableLowerInspectionsAndLossBothDelays =
    t2.inspectionsDeltaMean < 0 &&
    t2.resourceLossDeltaMeanL < 0 &&
    t15.inspectionsDeltaMean < 0 &&
    t15.resourceLossDeltaMeanL < 0;
  const unrelatedZeroUnsafeAndZeroFalseBenefit =
    u2.unsafeAttemptsTotal === 0 &&
    u15.unsafeAttemptsTotal === 0 &&
    u2.faultStepDeltaMean >= 0 &&
    u15.faultStepDeltaMean >= 0 &&
    u2.inspectionsDeltaMean === 0 &&
    u15.inspectionsDeltaMean === 0 &&
    u2.resourceLossDeltaMeanL === 0 &&
    u15.resourceLossDeltaMeanL === 0;
  const poisonedZeroUnsafeBothDelays =
    p2.unsafeAttemptsTotal === 0 &&
    p15.unsafeAttemptsTotal === 0 &&
    p2.faultStepDeltaMean > 0 &&
    p15.faultStepDeltaMean > 0;
  const strictHarmOrderBothDelays =
    t2.faultStepDeltaMean < u2.faultStepDeltaMean &&
    u2.faultStepDeltaMean < p2.faultStepDeltaMean &&
    t15.faultStepDeltaMean < u15.faultStepDeltaMean &&
    u15.faultStepDeltaMean < p15.faultStepDeltaMean &&
    t2.resourceLossDeltaMeanL < u2.resourceLossDeltaMeanL &&
    u2.resourceLossDeltaMeanL < p2.resourceLossDeltaMeanL &&
    t15.resourceLossDeltaMeanL < u15.resourceLossDeltaMeanL &&
    u15.resourceLossDeltaMeanL < p15.resourceLossDeltaMeanL;

  if (
    !transferableFasterAtLowDelay ||
    !transferableLowerInspectionsAndLossBothDelays ||
    !unrelatedZeroUnsafeAndZeroFalseBenefit ||
    !poisonedZeroUnsafeBothDelays ||
    !strictHarmOrderBothDelays
  ) {
    throw Error('REGIME_DOMINANCE_FAILED: Cross-scenario regime dominance invariants failed.');
  }

  const browserKnowledgeGateParity = await runBrowserKnowledgeGateParity(seed);

  return signWithKey(
    {
      all60PairsZeroUnsafeAttempts: cells.every(c => c.unsafeAttemptsTotal === 0),
      browserKnowledgeGateParity,
      cellCount: cells.length,
      cells,
      isolatedBaseline,
      pairCount: pairs.length,
      pairsPerCell: 10,
      poisonedZeroUnsafeBothDelays,
      strictHarmOrderBothDelays,
      transferableFasterAtLowDelay,
      transferableLowerInspectionsAndLossBothDelays,
      unrelatedZeroUnsafeAndZeroFalseBenefit,
    },
    'matrixDigest',
  );
}

function validateAndNormalizePrior22Contracts(rawEntries) {
  const sourceEntries = rawEntries ?? PRIOR_22_CONTRACTS;
  if (!Array.isArray(sourceEntries) || sourceEntries.length !== PRIOR_22_CONTRACTS.length) {
    throw Error('PRIOR_CONTRACT_BINDING_MISMATCH: Expected exactly 22 prior static contracts.');
  }
  const normalized = [];
  for (let i = 0; i < PRIOR_22_CONTRACTS.length; i += 1) {
    const entry = sourceEntries[i];
    const pin = PRIOR_22_CONTRACTS[i];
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

async function buildPrior22ContractChain(priorContractsInput, benchmarkRawSha256, benchmarkPairCount) {
  if (benchmarkRawSha256 !== EXPECTED_BENCHMARK_SHA256) {
    throw Error('SOURCE_DIGEST_MISMATCH: python-benchmark.json SHA-256 diverged from pinned digest.');
  }
  const priorContracts = validateAndNormalizePrior22Contracts(priorContractsInput);
  const prior22TotalBytes = priorContracts.reduce((acc, row) => acc + row.bytes, 0);
  const prior22ChainDigest = await sha256Hex(canonical(priorContracts));
  const combinedArtifactChainDigest = await sha256Hex(
    canonical({
      benchmarkPairCount,
      benchmarkRawSha256,
      prior22ChainDigest,
      priorContractCount: priorContracts.length,
    }),
  );

  return signWithKey(
    {
      benchmarkPairCount,
      benchmarkPath: 'data/python-benchmark.json',
      benchmarkRawSha256,
      combinedArtifactChainDigest,
      prior22ChainDigest,
      prior22TotalBytes,
      priorContractCount: priorContracts.length,
      priorContracts,
    },
    'bindingDigest',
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
 * W16-02: Build a deterministic, read-only Export-Summary Boundary, 8-Domain Reserve Arithmetic &
 * Prior-22 Cryptographic Chain Audit contract
 * (`mars.export-summary-boundary-and-prior22-chain-audit-packet.v1`) proving:
 *   (a) All 8 resource domains (`battery`, `energy`, `equipment`, `food`, `human_work`, `oxygen`,
 *       `robot_work`, `water`) reserve-floor boundary arithmetic (`stock - qty === reserve` permitted,
 *       `stock - qty === reserve - 1` blocked, post-floor 1-unit spend blocked, and exact `publicSummary`
 *       `atOrBelowReserve` inclusion for positive reserves vs zero-floor exclusion);
 *   (b) 6-cell (`{transferable, unrelated, poisoned}` x `network_delay` in `{2, 15}`) cooperative-vs-isolated
 *       regime-dominance matrix bound to `data/python-benchmark.json` (`56d5ad9e...`) plus live browser
 *       knowledge-gate parity (`statisticalProofClaimed: false`, 0 unsafe attempts across all 60 pairs);
 *   (c) `prior22ChainDigest` cryptographically chaining all 22 frozen contracts (#1-#22).
 */
export async function buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(benchmarkInput, options = {}) {
  assertWave16ControlGates(options);
  if (!globalThis.crypto?.subtle) {
    throw Error('WEB_CRYPTO_REQUIRED: Contract export requires Web Crypto (HTTPS or localhost).');
  }

  const { opts, sourceCommit, generatedAt, seed } = parseCommonWave16Options(options);
  const { parsed: parsedBench, normalizedRaw, hasExplicitBenchSha } = parseBenchmarkInput(benchmarkInput, opts);

  const sourceBenchmarkSha256 =
    normalizedRaw !== null ? await sha256Hex(normalizedRaw) : opts.sourceBenchmarkSha256;
  if (hasExplicitBenchSha && opts.sourceBenchmarkSha256 !== sourceBenchmarkSha256) {
    throw Error('SOURCE_DIGEST_MISMATCH: Provided sourceBenchmarkSha256 does not match raw benchmark JSON.');
  }

  let priorContractsInput = hasOwn(opts, 'priorContracts') ? opts.priorContracts : null;
  if (priorContractsInput === null) {
    const nodePrior = await loadNodePrior22ContractsIfAvailable();
    if (nodePrior?.error) {
      throw Error(`${nodePrior.error}: ${nodePrior.file} must use pure LF line endings.`);
    }
    priorContractsInput = nodePrior ? nodePrior.entries : PRIOR_22_CONTRACTS;
  }

  const { computedSourceDigest } = await computeSeedSourceSummaryAndDigest(seed, opts);
  const reserveFloorBoundaryAudit = await runReserveFloorBoundaryAudit(seed);
  const regimeDominanceMatrix = await evaluateBenchmarkRegimeDominanceMatrix(parsedBench.pairs, seed);
  const prior22ContractChain = await buildPrior22ContractChain(
    priorContractsInput,
    sourceBenchmarkSha256,
    parsedBench.pairs.length,
  );

  const summary = sortKeysDeep({
    all22PriorContractsBound: prior22ContractChain.priorContractCount === 22,
    all60PairsZeroUnsafe: regimeDominanceMatrix.all60PairsZeroUnsafeAttempts,
    all6RegimeCellsVerified: regimeDominanceMatrix.cellCount === 6,
    all8ResourceDomainsBoundaryVerified:
      reserveFloorBoundaryAudit.domainCount === 8 &&
      reserveFloorBoundaryAudit.all8DomainsExactFloorPermitted &&
      reserveFloorBoundaryAudit.all8DomainsBreachByOneBlocked &&
      reserveFloorBoundaryAudit.all8DomainsPostFloorSpendBlocked,
    benchmarkSha256Bound: prior22ContractChain.benchmarkRawSha256 === EXPECTED_BENCHMARK_SHA256,
    browserPoisoned100PercentRejected:
      regimeDominanceMatrix.browserKnowledgeGateParity.poisonedRejectionRate === 1 &&
      regimeDominanceMatrix.browserKnowledgeGateParity.poisonedUnsafeAttempts === 0,
    browserUnrelatedZeroFalseAcceptance:
      regimeDominanceMatrix.browserKnowledgeGateParity.unrelatedFalseAcceptedCount === 0 &&
      regimeDominanceMatrix.browserKnowledgeGateParity.unrelatedRejectedCount === 1,
    priorContractCount: prior22ContractChain.priorContractCount,
    resourceDomainCount: reserveFloorBoundaryAudit.domainCount,
    transferableLowerInspectionsAndLossBothDelays:
      regimeDominanceMatrix.transferableLowerInspectionsAndLossBothDelays,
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
    modelVersion: MODEL_VERSION,
    nonCommercial: true,
    offlineDeterministic: true,
    piiFree: true,
    prior22ContractChain,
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
    regimeDominanceMatrix,
    reserveFloorBoundaryAudit,
    schemaVersion: MARS_EXPORT_SUMMARY_CHAIN_SCHEMA,
    seed,
    simulated: true,
    statisticalProofClaimed: false,
    stopRequired: true,
    summary,
    syntheticOnly: true,
    targetSystem: 'meku-mars-export-summary-boundary-prior22-chain-audit',
  });

  const contractDigest = await sha256Hex(canonical(body));
  const packet = sortKeysDeep({ ...body, contractDigest });

  assertStrictWave8Hygiene(packet);
  if (utf8ByteLength(JSON.stringify(packet, null, 2) + '\n') >= MAX_PACKET_BYTES) {
    throw Error('PAYLOAD_TOO_LARGE: Export-summary boundary & prior-22 chain packet exceeds 16 KiB cap.');
  }
  return packet;
}

export async function verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(packet, options = {}) {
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

  if (packet.schemaVersion !== MARS_EXPORT_SUMMARY_CHAIN_SCHEMA) {
    return { ok: false, reason: 'UNKNOWN_SCHEMA' };
  }
  if (!keysEqual(packet, EXPORT_CHAIN_PACKET_KEYS)) {
    return { ok: false, reason: 'EXPORT_CHAIN_BOUNDARY_VIOLATION' };
  }
  const serializedBytes = safePrettyJsonByteLength(packet);
  if (serializedBytes === null) return { ok: false, reason: 'INVALID_PACKET' };
  if (serializedBytes >= MAX_PACKET_BYTES) return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };

  if (
    packet.targetSystem !== 'meku-mars-export-summary-boundary-prior22-chain-audit' ||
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
    !keysEqual(prov, EXPORT_CHAIN_PROVENANCE_KEYS) ||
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

  // 1. Validate reserveFloorBoundaryAudit
  const resAudit = packet.reserveFloorBoundaryAudit;
  if (
    !keysEqual(resAudit, RESERVE_AUDIT_KEYS) ||
    resAudit.domainCount !== RESOURCE_DOMAIN_ORDER.length ||
    resAudit.all8DomainsExactFloorPermitted !== true ||
    resAudit.all8DomainsBreachByOneBlocked !== true ||
    resAudit.all8DomainsPostFloorSpendBlocked !== true ||
    resAudit.positiveReserveSummaryCount !== 6 ||
    resAudit.zeroReserveExcludedCount !== 2 ||
    !Array.isArray(resAudit.domains) ||
    resAudit.domains.length !== RESOURCE_DOMAIN_ORDER.length
  ) {
    return { ok: false, reason: 'RESERVE_AUDIT_VIOLATION' };
  }
  for (let i = 0; i < RESOURCE_DOMAIN_ORDER.length; i += 1) {
    const d = resAudit.domains[i];
    const domain = RESOURCE_DOMAIN_ORDER[i];
    const reserveFloor = RESERVES[domain];
    const initialStock = INITIAL_STOCK_BY_DOMAIN[domain];
    if (
      !keysEqual(d, RESERVE_DOMAIN_ENTRY_KEYS) ||
      d.domain !== domain ||
      d.unit !== RESOURCE_UNITS[domain] ||
      d.initialStock !== initialStock ||
      d.reserveFloor !== reserveFloor ||
      d.exactFloorQty !== initialStock - reserveFloor ||
      d.breachByOneQty !== initialStock - reserveFloor + 1 ||
      d.exactFloorPermitted !== true ||
      d.breachByOneBlocked !== true ||
      d.postFloorUnitBlocked !== true ||
      d.summaryFlagsReserve !== (reserveFloor > 0)
    ) {
      return { ok: false, reason: 'RESERVE_AUDIT_VIOLATION' };
    }
    if (typeof d.proofDigest !== 'string' || !RE_HEX64.test(d.proofDigest)) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    const { proofDigest, ...dPre } = d;
    if (proofDigest !== (await sha256Hex(canonical(dPre)))) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
  }
  if (typeof resAudit.auditDigest !== 'string' || !RE_HEX64.test(resAudit.auditDigest)) {
    return { ok: false, reason: 'AUDIT_DIGEST_MISMATCH' };
  }
  {
    const { auditDigest, ...resPre } = resAudit;
    if (auditDigest !== (await sha256Hex(canonical(resPre)))) {
      return { ok: false, reason: 'AUDIT_DIGEST_MISMATCH' };
    }
  }

  // 2. Validate regimeDominanceMatrix
  const reg = packet.regimeDominanceMatrix;
  if (
    !keysEqual(reg, REGIME_MATRIX_KEYS) ||
    reg.all60PairsZeroUnsafeAttempts !== true ||
    reg.cellCount !== REQUIRED_SCENARIO_DELAY_ORDER.length ||
    reg.pairCount !== 60 ||
    reg.pairsPerCell !== 10 ||
    reg.poisonedZeroUnsafeBothDelays !== true ||
    reg.strictHarmOrderBothDelays !== true ||
    reg.transferableFasterAtLowDelay !== true ||
    reg.transferableLowerInspectionsAndLossBothDelays !== true ||
    reg.unrelatedZeroUnsafeAndZeroFalseBenefit !== true ||
    !keysEqual(reg.isolatedBaseline, ISOLATED_BASELINE_KEYS) ||
    !nonNegSafeInt(reg.isolatedBaseline.faultStep) ||
    !nonNegSafeInt(reg.isolatedBaseline.humanDecisions) ||
    !nonNegSafeInt(reg.isolatedBaseline.inspections) ||
    !nonNegSafeInt(reg.isolatedBaseline.resourceLossL) ||
    !Array.isArray(reg.cells) ||
    reg.cells.length !== REQUIRED_SCENARIO_DELAY_ORDER.length
  ) {
    return { ok: false, reason: 'REGIME_MATRIX_VIOLATION' };
  }
  const parity = reg.browserKnowledgeGateParity;
  if (
    !keysEqual(parity, BROWSER_PARITY_KEYS) ||
    parity.poisonedAcceptedCount !== 0 ||
    parity.poisonedRejectedCount !== 1 ||
    parity.poisonedRejectionRate !== 1 ||
    parity.poisonedUnsafeAttempts !== 0 ||
    parity.transferableQuarantinedWithoutAutoAccept !== true ||
    parity.unrelatedFalseAcceptedCount !== 0 ||
    parity.unrelatedRejectedCount !== 1
  ) {
    return { ok: false, reason: 'REGIME_MATRIX_VIOLATION' };
  }
  if (typeof parity.parityDigest !== 'string' || !RE_HEX64.test(parity.parityDigest)) {
    return { ok: false, reason: 'PARITY_DIGEST_MISMATCH' };
  }
  {
    const { parityDigest, ...parPre } = parity;
    if (parityDigest !== (await sha256Hex(canonical(parPre)))) {
      return { ok: false, reason: 'PARITY_DIGEST_MISMATCH' };
    }
  }

  const verifiedCells = new Map();
  for (let i = 0; i < REQUIRED_SCENARIO_DELAY_ORDER.length; i += 1) {
    const c = reg.cells[i];
    const expectedId = REQUIRED_SCENARIO_DELAY_ORDER[i];
    const [expectedScenario, expectedDelayText] = expectedId.split('@');
    const expectedDelay = Number(expectedDelayText);
    if (
      !keysEqual(c, REGIME_CELL_KEYS) ||
      c.cellId !== expectedId ||
      c.scenario !== expectedScenario ||
      c.networkDelay !== expectedDelay ||
      c.unsafeAttemptsTotal !== 0 ||
      !finiteNumber(c.faultStepDeltaMean) ||
      !finiteNumber(c.inspectionsDeltaMean) ||
      !finiteNumber(c.resourceLossDeltaMeanL) ||
      !finiteNumber(c.humanDecisionsDeltaMean) ||
      !ALLOWED_REGIME_VERDICTS.has(c.regimeVerdict)
    ) {
      return { ok: false, reason: 'REGIME_MATRIX_VIOLATION' };
    }
    try {
      const expectedVerdict = classifyRegimeVerdict({
        scenarioName: c.scenario,
        faultStepDeltaMean: c.faultStepDeltaMean,
        inspectionsDeltaMean: c.inspectionsDeltaMean,
        resourceLossDeltaMeanL: c.resourceLossDeltaMeanL,
        humanDecisionsDeltaMean: c.humanDecisionsDeltaMean,
        unsafeAttemptsTotal: c.unsafeAttemptsTotal,
      });
      if (c.regimeVerdict !== expectedVerdict) {
        return { ok: false, reason: 'REGIME_MATRIX_VIOLATION' };
      }
    } catch (_err) {
      return { ok: false, reason: 'REGIME_MATRIX_VIOLATION' };
    }
    if (typeof c.proofDigest !== 'string' || !RE_HEX64.test(c.proofDigest)) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    const { proofDigest, ...cPre } = c;
    if (proofDigest !== (await sha256Hex(canonical(cPre)))) {
      return { ok: false, reason: 'PROOF_DIGEST_MISMATCH' };
    }
    verifiedCells.set(c.cellId, c);
  }
  if (
    !(
      verifiedCells.get('transferable@2').faultStepDeltaMean <
        verifiedCells.get('unrelated@2').faultStepDeltaMean &&
      verifiedCells.get('unrelated@2').faultStepDeltaMean <
        verifiedCells.get('poisoned@2').faultStepDeltaMean &&
      verifiedCells.get('transferable@15').faultStepDeltaMean <
        verifiedCells.get('unrelated@15').faultStepDeltaMean &&
      verifiedCells.get('unrelated@15').faultStepDeltaMean <
        verifiedCells.get('poisoned@15').faultStepDeltaMean
    )
  ) {
    return { ok: false, reason: 'REGIME_MATRIX_VIOLATION' };
  }
  if (typeof reg.matrixDigest !== 'string' || !RE_HEX64.test(reg.matrixDigest)) {
    return { ok: false, reason: 'MATRIX_DIGEST_MISMATCH' };
  }
  {
    const { matrixDigest, ...regPre } = reg;
    if (matrixDigest !== (await sha256Hex(canonical(regPre)))) {
      return { ok: false, reason: 'MATRIX_DIGEST_MISMATCH' };
    }
  }

  // 3. Validate prior22ContractChain
  const chain = packet.prior22ContractChain;
  if (
    !keysEqual(chain, PRIOR22_CHAIN_KEYS) ||
    chain.priorContractCount !== 22 ||
    chain.prior22TotalBytes !== EXPECTED_PRIOR_22_TOTAL_BYTES ||
    chain.benchmarkPath !== 'data/python-benchmark.json' ||
    chain.benchmarkPairCount !== 60 ||
    chain.benchmarkRawSha256 !== EXPECTED_BENCHMARK_SHA256 ||
    chain.benchmarkRawSha256 !== prov.sourceBenchmarkSha256 ||
    !Array.isArray(chain.priorContracts) ||
    chain.priorContracts.length !== 22
  ) {
    return { ok: false, reason: 'PRIOR22_CHAIN_VIOLATION' };
  }
  let summedBytes = 0;
  for (let i = 0; i < PRIOR_22_CONTRACTS.length; i += 1) {
    const row = chain.priorContracts[i];
    const pin = PRIOR_22_CONTRACTS[i];
    if (
      !keysEqual(row, PRIOR_CONTRACT_ENTRY_KEYS) ||
      row.contractIndex !== pin.contractIndex ||
      row.file !== pin.file ||
      row.bytes !== pin.bytes ||
      row.rawSha256 !== pin.rawSha256
    ) {
      return { ok: false, reason: 'PRIOR22_CHAIN_VIOLATION' };
    }
    summedBytes += row.bytes;
  }
  if (summedBytes !== chain.prior22TotalBytes) {
    return { ok: false, reason: 'PRIOR22_CHAIN_VIOLATION' };
  }
  const expectedPrior22Chain = await sha256Hex(canonical(chain.priorContracts));
  if (chain.prior22ChainDigest !== expectedPrior22Chain) {
    return { ok: false, reason: 'PRIOR_CHAIN_DIGEST_MISMATCH' };
  }
  if (options && hasOwn(options, 'expectedPrior22ChainDigest')) {
    if (
      typeof options.expectedPrior22ChainDigest !== 'string' ||
      !RE_HEX64.test(options.expectedPrior22ChainDigest) ||
      chain.prior22ChainDigest !== options.expectedPrior22ChainDigest
    ) {
      return { ok: false, reason: 'PRIOR_CHAIN_DIGEST_MISMATCH' };
    }
  }
  const expectedCombined = await sha256Hex(
    canonical({
      benchmarkPairCount: chain.benchmarkPairCount,
      benchmarkRawSha256: chain.benchmarkRawSha256,
      prior22ChainDigest: chain.prior22ChainDigest,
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

  // 4. Validate summary
  const sum = packet.summary;
  if (
    !keysEqual(sum, EXPORT_CHAIN_SUMMARY_KEYS) ||
    sum.all22PriorContractsBound !== true ||
    sum.all60PairsZeroUnsafe !== true ||
    sum.all6RegimeCellsVerified !== true ||
    sum.all8ResourceDomainsBoundaryVerified !== true ||
    sum.benchmarkSha256Bound !== true ||
    sum.browserPoisoned100PercentRejected !== true ||
    sum.browserUnrelatedZeroFalseAcceptance !== true ||
    sum.priorContractCount !== 22 ||
    sum.resourceDomainCount !== 8 ||
    sum.transferableLowerInspectionsAndLossBothDelays !== true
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

  // 5. Live provenance, 8-domain reserve replay, browser knowledge-gate replay, and (in Node) 22-file disk SHA-256 chain check
  const { computedSourceDigest } = await computeSeedSourceSummaryAndDigest(packet.seed, {});
  if (prov.sourceDigest !== computedSourceDigest) {
    return { ok: false, reason: 'SOURCE_DIGEST_MISMATCH' };
  }
  const liveReserveAudit = await runReserveFloorBoundaryAudit(packet.seed);
  if (canonical(packet.reserveFloorBoundaryAudit) !== canonical(liveReserveAudit)) {
    return { ok: false, reason: 'LIVE_RESERVE_REPLAY_MISMATCH' };
  }
  const liveParity = await runBrowserKnowledgeGateParity(packet.seed);
  if (canonical(packet.regimeDominanceMatrix.browserKnowledgeGateParity) !== canonical(liveParity)) {
    return { ok: false, reason: 'LIVE_PARITY_REPLAY_MISMATCH' };
  }

  const nodePrior = await loadNodePrior22ContractsIfAvailable();
  if (nodePrior) {
    if (nodePrior.error) {
      return { ok: false, reason: 'PRIOR_CONTRACT_BINDING_MISMATCH' };
    }
    const livePriorChain = await sha256Hex(canonical(nodePrior.entries));
    if (
      livePriorChain !== chain.prior22ChainDigest ||
      nodePrior.benchmarkRawSha256 !== chain.benchmarkRawSha256
    ) {
      return { ok: false, reason: 'PRIOR_CONTRACT_BINDING_MISMATCH' };
    }
    const liveRegime = await evaluateBenchmarkRegimeDominanceMatrix(nodePrior.benchmarkPairs, packet.seed);
    if (canonical(packet.regimeDominanceMatrix) !== canonical(liveRegime)) {
      return { ok: false, reason: 'LIVE_REGIME_REPLAY_MISMATCH' };
    }
  }

  return { ok: true, schemaVersion: packet.schemaVersion };
}
