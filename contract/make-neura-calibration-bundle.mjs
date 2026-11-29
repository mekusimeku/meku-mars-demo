// Regenerates contract/neura-calibration-bundle.json from engine.mjs, data/python-benchmark.json, and wave8-contracts.mjs.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { sha256Hex } from '../summary.mjs';
import {
  WAVE8_DEFAULT_SOURCE_COMMIT,
  WAVE8_DEFAULT_GENERATED_AT,
  WAVE8_DEFAULT_SEED,
  buildMarsNeuraCalibrationBundle,
} from './wave8-contracts.mjs';

export async function makeNeuraCalibrationBundle() {
  const fixtureRaw = readFileSync(new URL('./fixture-seed-7.json', import.meta.url), 'utf8');
  if (fixtureRaw.includes('\r')) {
    throw Error('LINE_ENDING_VIOLATION: contract/fixture-seed-7.json must use LF line endings.');
  }
  const sourceDigest = await sha256Hex(fixtureRaw);
  const benchmarkRaw = readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
  return buildMarsNeuraCalibrationBundle(benchmarkRaw, {
    consentGranted: true,
    humanStopActive: false,
    sourceCommit: WAVE8_DEFAULT_SOURCE_COMMIT,
    generatedAt: WAVE8_DEFAULT_GENERATED_AT,
    seed: WAVE8_DEFAULT_SEED,
    sourceDigest,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(JSON.stringify(await makeNeuraCalibrationBundle(), null, 2) + '\n');
}
