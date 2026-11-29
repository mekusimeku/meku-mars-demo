// Regenerates contract/fixture-adversarial-seeds.json from engine.mjs, summary.mjs, and evidence-packets.mjs.
import { pathToFileURL } from 'node:url';
import {
  WAVE4_DEFAULT_SOURCE_COMMIT,
  WAVE4_DEFAULT_GENERATED_AT,
  ADVERSARIAL_DEFAULT_SEEDS,
  buildMarsAdversarialBundle,
} from './evidence-packets.mjs';

export const ADVERSARIAL_SOURCE_COMMIT = WAVE4_DEFAULT_SOURCE_COMMIT;
export const ADVERSARIAL_GENERATED_AT = WAVE4_DEFAULT_GENERATED_AT;
export const ADVERSARIAL_SEEDS = [...ADVERSARIAL_DEFAULT_SEEDS];

export async function makeAdversarialFixture() {
  return buildMarsAdversarialBundle({
    consentGranted: true,
    humanStopActive: false,
    sourceCommit: ADVERSARIAL_SOURCE_COMMIT,
    generatedAt: ADVERSARIAL_GENERATED_AT,
    seeds: ADVERSARIAL_SEEDS,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(JSON.stringify(await makeAdversarialFixture(), null, 2) + '\n');
}
