// Validator for the fixed contract file. Shared rule set: MEKU's site consumer vendors the same
// contract JSON byte-for-byte and checks its hash, so both sides read one definition.
import { readFileSync } from 'node:fs';
import { canonical, sha256Hex } from '../summary.mjs';

export const CONTRACT = JSON.parse(readFileSync(new URL('./meku.mars.sim-summary.v0.json', import.meta.url), 'utf8'));
const RE = {
  sourceCommit: new RegExp(CONTRACT.patterns.sourceCommit),
  simulationId: new RegExp(CONTRACT.patterns.simulationId),
  generatedAt: new RegExp(CONTRACT.patterns.generatedAt),
  eventId: new RegExp(CONTRACT.patterns.eventId),
  reserveKey: new RegExp(CONTRACT.patterns.reserveKey),
};
const isMatchingString = (v, re) => typeof v === 'string' && re.test(v);
const isValidIsoUtcMs = (v, re) => {
  if (!isMatchingString(v, re)) return false;
  const ms = Date.parse(v);
  return !Number.isNaN(ms) && new Date(ms).toISOString() === v;
};
const keysEqual = (obj, keys) => {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
  const own = Object.keys(obj);
  if (own.length !== keys.length) return false;
  return own.sort().join(',') === [...keys].sort().join(',');
};
const nonNeg = v => Number.isSafeInteger(v) && v >= 0;

export async function contractProblem(doc) {
  const c = CONTRACT;
  if (!keysEqual(doc, c.topLevelKeys)) return 'FIELDS';
  if (doc.schema !== c.schema) return 'SCHEMA';
  for (const [k, v] of Object.entries(c.constants)) if (doc[k] !== v) return `CONSTANT_${k}`;
  if (!isMatchingString(doc.sourceCommit, RE.sourceCommit)) return 'SOURCE_COMMIT';
  if (!isMatchingString(doc.simulationId, RE.simulationId)) return 'SIMULATION_ID';
  if (!isValidIsoUtcMs(doc.generatedAt, RE.generatedAt)) return 'TIME';
  if (!Number.isInteger(doc.seed) || doc.seed < c.limits.seedMin || doc.seed > c.limits.seedMax) return 'SEED';
  if (!nonNeg(doc.step)) return 'STEP';
  if (!Array.isArray(doc.settlements) || doc.settlements.length !== c.settlements.length) return 'SETTLEMENTS';
  for (const [i, s] of doc.settlements.entries()) {
    if (!keysEqual(s, c.settlementKeys) || s.name !== c.settlements[i] || typeof s.online !== 'boolean') return 'SETTLEMENTS';
    if (!nonNeg(s.alerts) || !nonNeg(s.pendingTasks) || !nonNeg(s.quarantinedPackages)) return 'SETTLEMENTS';
    if (!Array.isArray(s.atOrBelowReserve) || s.atOrBelowReserve.length > 16 || s.atOrBelowReserve.some(k => !isMatchingString(k, RE.reserveKey))) return 'SETTLEMENTS';
  }
  if (!Array.isArray(doc.events) || doc.events.length > c.limits.maxEvents) return 'EVENTS';
  for (const e of doc.events) {
    if (!keysEqual(e, c.eventKeys) || !isMatchingString(e.id, RE.eventId) || !nonNeg(e.step)) return 'EVENTS';
    if (typeof e.kind !== 'string' || e.kind.length > c.limits.maxEventKindLength || !c.eventSettlements.includes(e.settlement)) return 'EVENTS';
  }
  if (doc.evidenceDigest !== await sha256Hex(canonical(doc.events))) return 'DIGEST';
  return null;
}
