// Regenerates contract/queue-scheduling-and-delay-horizon-packet.json from engine.mjs, summary.mjs, data/python-benchmark.json, and wave13-contracts.mjs.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { sha256Hex } from '../summary.mjs';
import {
  WAVE13_DEFAULT_SOURCE_COMMIT,
  WAVE13_DEFAULT_GENERATED_AT,
  WAVE13_DEFAULT_SEED,
  buildMarsQueueSchedulingAndDelayHorizonPacket,
} from './wave13-contracts.mjs';

export async function makeQueueSchedulingAndDelayHorizonPacket() {
  const fixtureRaw = readFileSync(new URL('./fixture-seed-7.json', import.meta.url), 'utf8');
  if (fixtureRaw.includes('\r')) {
    throw Error('LINE_ENDING_VIOLATION: contract/fixture-seed-7.json must use LF line endings.');
  }
  const sourceDigest = await sha256Hex(fixtureRaw);
  const benchmarkRaw = readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
  return buildMarsQueueSchedulingAndDelayHorizonPacket(benchmarkRaw, {
    consentGranted: true,
    humanStopActive: false,
    sourceCommit: WAVE13_DEFAULT_SOURCE_COMMIT,
    generatedAt: WAVE13_DEFAULT_GENERATED_AT,
    seed: WAVE13_DEFAULT_SEED,
    sourceDigest,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(JSON.stringify(await makeQueueSchedulingAndDelayHorizonPacket(), null, 2) + '\n');
}
