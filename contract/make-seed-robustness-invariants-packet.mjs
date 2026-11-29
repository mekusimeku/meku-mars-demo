// Regenerates contract/seed-robustness-invariants-packet.json from engine.mjs, data/python-benchmark.json, and wave10-contracts.mjs.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { sha256Hex } from '../summary.mjs';
import {
  WAVE10_DEFAULT_SOURCE_COMMIT,
  WAVE10_DEFAULT_GENERATED_AT,
  WAVE10_DEFAULT_SEED,
  buildMarsSeedRobustnessInvariantsPacket,
} from './wave10-contracts.mjs';

export async function makeSeedRobustnessInvariantsPacket() {
  const fixtureRaw = readFileSync(new URL('./fixture-seed-7.json', import.meta.url), 'utf8');
  if (fixtureRaw.includes('\r')) {
    throw Error('LINE_ENDING_VIOLATION: contract/fixture-seed-7.json must use LF line endings.');
  }
  const sourceDigest = await sha256Hex(fixtureRaw);
  const benchmarkRaw = readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
  return buildMarsSeedRobustnessInvariantsPacket(benchmarkRaw, {
    consentGranted: true,
    humanStopActive: false,
    sourceCommit: WAVE10_DEFAULT_SOURCE_COMMIT,
    generatedAt: WAVE10_DEFAULT_GENERATED_AT,
    seed: WAVE10_DEFAULT_SEED,
    sourceDigest,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(JSON.stringify(await makeSeedRobustnessInvariantsPacket(), null, 2) + '\n');
}
