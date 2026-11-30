// Regenerates contract/multi-scenario-composition-and-cascade-invariants-packet.json from engine.mjs, summary.mjs, and wave15-contracts.mjs.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { sha256Hex } from '../summary.mjs';
import {
  WAVE15_DEFAULT_SOURCE_COMMIT,
  WAVE15_DEFAULT_GENERATED_AT,
  WAVE15_DEFAULT_SEED,
  buildMarsMultiScenarioCompositionAndCascadeInvariantsPacket,
} from './wave15-contracts.mjs';

export async function makeMultiScenarioCompositionAndCascadeInvariantsPacket() {
  const fixtureRaw = readFileSync(new URL('./fixture-seed-7.json', import.meta.url), 'utf8');
  if (fixtureRaw.includes('\r')) {
    throw Error('LINE_ENDING_VIOLATION: contract/fixture-seed-7.json must use LF line endings.');
  }
  const sourceDigest = await sha256Hex(fixtureRaw);
  return buildMarsMultiScenarioCompositionAndCascadeInvariantsPacket({
    consentGranted: true,
    humanStopActive: false,
    sourceCommit: WAVE15_DEFAULT_SOURCE_COMMIT,
    generatedAt: WAVE15_DEFAULT_GENERATED_AT,
    seed: WAVE15_DEFAULT_SEED,
    sourceDigest,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(
    JSON.stringify(await makeMultiScenarioCompositionAndCascadeInvariantsPacket(), null, 2) + '\n',
  );
}
