// Regenerates contract/human-intent-recommendation-packet.json from engine.mjs and wave9-contracts.mjs.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { sha256Hex } from '../summary.mjs';
import {
  WAVE9_DEFAULT_SOURCE_COMMIT,
  WAVE9_DEFAULT_GENERATED_AT,
  WAVE9_DEFAULT_SEED,
  buildMarsHumanIntentRecommendationPacket,
} from './wave9-contracts.mjs';

export async function makeHumanIntentRecommendationPacket() {
  const fixtureRaw = readFileSync(new URL('./fixture-seed-7.json', import.meta.url), 'utf8');
  if (fixtureRaw.includes('\r')) {
    throw Error('LINE_ENDING_VIOLATION: contract/fixture-seed-7.json must use LF line endings.');
  }
  const sourceDigest = await sha256Hex(fixtureRaw);
  return buildMarsHumanIntentRecommendationPacket({
    consentGranted: true,
    humanStopActive: false,
    sourceCommit: WAVE9_DEFAULT_SOURCE_COMMIT,
    generatedAt: WAVE9_DEFAULT_GENERATED_AT,
    seed: WAVE9_DEFAULT_SEED,
    sourceDigest,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(JSON.stringify(await makeHumanIntentRecommendationPacket(), null, 2) + '\n');
}
