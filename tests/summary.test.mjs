import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createState, scenario, advance } from '../engine.mjs';
import { publicSummary, canonical, sha256Hex, SUMMARY_SCHEMA, MAX_EVENTS } from '../summary.mjs';
import { contractProblem } from '../contract/validate.mjs';

const META = { simulationId: 'storm-share-seed-7', generatedAt: '2026-11-16T00:00:00.000Z', sourceCommit: '62abcca764e8636c2a59f29c34d86ff582b85b4e' };
function run(seed = 7) { const s = createState(seed); scenario(s, 'storm'); scenario(s, 'share'); advance(s, 3); scenario(s, 'water'); return s; }

test('summary has exactly the v0 fields, is synthetic and cannot control anything', async () => {
  const sum = await publicSummary(run(), META);
  assert.deepEqual(Object.keys(sum).sort(), ['controlsHabitat','dataClass','evidenceDigest','events','generatedAt','liveTelemetry','modelVersion','schema','seed','settlements','simulated','simulationId','sourceCommit','sourceRepo','step'].sort());
  assert.equal(sum.schema, SUMMARY_SCHEMA);
  assert.equal(sum.simulated, true);
  assert.equal(sum.liveTelemetry, false);
  assert.equal(sum.controlsHabitat, false);
  assert.deepEqual(sum.settlements.map(s => s.name), ['ARES', 'HESTIA', 'PROMETHEUS']);
  assert.ok(sum.events.length <= MAX_EVENTS);
  assert.equal(sum.evidenceDigest, await sha256Hex(canonical(sum.events)));
});

test('same seed and steps give the same summary; event text is not exported', async () => {
  const a = await publicSummary(run(7), META), b = await publicSummary(run(7), META);
  assert.deepEqual(a, b);
  assert.doesNotMatch(JSON.stringify(a), /detail|Inspect greenhouse|kWh/);
});

test('reserve and quarantine states are reported, not hidden', async () => {
  const sum = await publicSummary(run(), META);
  const ares = sum.settlements.find(s => s.name === 'ARES');
  assert.deepEqual(ares.atOrBelowReserve, ['water']);
  assert.equal(ares.quarantinedPackages, 1);
  assert.ok(sum.settlements.find(s => s.name === 'PROMETHEUS').pendingTasks >= 1);
});

test('bad metadata is refused', async () => {
  await assert.rejects(publicSummary(run(), { ...META, sourceCommit: 'main' }), /commit/);
  await assert.rejects(publicSummary(run(), { ...META, generatedAt: 'now' }), /time/);
  await assert.rejects(publicSummary(run(), { ...META, simulationId: 'Bad Id' }), /simulation id/);
});

test('live UI imports publicSummary from ./summary.mjs and links contract files', async () => {
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.match(appSrc, /import\s*\{[^}]*\bpublicSummary\b[^}]*\}\s*from\s*['"]\.\/summary\.mjs['"]/);
  assert.match(appSrc, /\bpublicSummary\s*\(/);
  assert.match(appSrc, /summary-json[\s\S]*\.textContent\s*=/);
  assert.doesNotMatch(appSrc, /summary-json[\s\S]{0,120}\.innerHTML/);
  assert.match(html, /data-action="export-summary"/);
  assert.match(html, /data-action="copy-summary"/);
  assert.match(html, /<pre\b[^>]*\bid="summary-json"/);
  assert.match(html, /href="\.\/contract\/meku\.mars\.sim-summary\.v0\.json"/);
  assert.match(html, /href="\.\/contract\/fixture-seed-7\.json"/);
  assert.match(html, /href="https:\/\/meku\.farm\/"/);
  const commitMatch = appSrc.match(/SOURCE_COMMIT\s*=\s*'([0-9a-f]{40})'/);
  assert.ok(commitMatch, 'app.mjs defines a 40-hex SOURCE_COMMIT');
  const s = createState(1);
  scenario(s, 'storm');
  advance(s, 2);
  const exported = await publicSummary(s, {
    simulationId: `browser-seed-${s.seed}-step-${s.step}`,
    generatedAt: new Date().toISOString(),
    sourceCommit: commitMatch[1],
  });
  assert.equal(await contractProblem(exported), null);
});

test('summary export and clipboard fallback guard Web Crypto, async races, and DOM cleanup', () => {
  const appSrc = fs.readFileSync(new URL('../app.mjs', import.meta.url), 'utf8');
  const exportFn = appSrc.match(/async function exportSummary\(\)\{[\s\S]*?\n\}/)?.[0] ?? '';
  const copyFn = appSrc.match(/async function copySummary\(\)\{[\s\S]*?\n\}/)?.[0] ?? '';
  assert.ok(exportFn, 'exportSummary defined');
  assert.ok(copyFn, 'copySummary defined');
  assert.match(exportFn, /globalThis\.crypto\?\.subtle/);
  assert.match(exportFn, /Summary export requires Web Crypto \(HTTPS or localhost\)\./);
  assert.match(exportFn, /catch\(err\)[\s\S]*resetSummaryDom\(/);
  assert.match(copyFn, /const\s+seq\s*=\s*summarySeq\s*,\s*text\s*=\s*lastSummaryJson/);
  assert.match(copyFn, /await\s+navigator\.clipboard\.writeText\(text\);\s*if\s*\(seq\s*!==\s*summarySeq\)\s*return;/);
  assert.match(copyFn, /catch\(_err\)\s*\{\s*if\s*\(seq\s*!==\s*summarySeq\)\s*return;\s*\}/);
  assert.match(copyFn, /finally\s*\{[\s\S]*removeChild\(ta\)[\s\S]*restoreSel\.addRange[\s\S]*prevFocus\.focus/);
  assert.match(copyFn, /const\s+sel\s*=\s*window\.getSelection\(\);\s*if\s*\(sel\)\s*\{/);
});
