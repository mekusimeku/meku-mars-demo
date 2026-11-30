// Regenerates contract/habitat-isolation-and-projection-redaction-packet.json from engine.mjs, summary.mjs, and wave14-contracts.mjs.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { sha256Hex } from '../summary.mjs';
import {
  WAVE14_DEFAULT_SOURCE_COMMIT,
  WAVE14_DEFAULT_GENERATED_AT,
  WAVE14_DEFAULT_SEED,
  buildMarsHabitatIsolationAndProjectionRedactionPacket,
} from './wave14-contracts.mjs';

export async function makeHabitatIsolationAndProjectionRedactionPacket() {
  const fixtureRaw = readFileSync(new URL('./fixture-seed-7.json', import.meta.url), 'utf8');
  if (fixtureRaw.includes('\r')) {
    throw Error('LINE_ENDING_VIOLATION: contract/fixture-seed-7.json must use LF line endings.');
  }
  const sourceDigest = await sha256Hex(fixtureRaw);
  return buildMarsHabitatIsolationAndProjectionRedactionPacket({
    consentGranted: true,
    humanStopActive: false,
    sourceCommit: WAVE14_DEFAULT_SOURCE_COMMIT,
    generatedAt: WAVE14_DEFAULT_GENERATED_AT,
    seed: WAVE14_DEFAULT_SEED,
    sourceDigest,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(JSON.stringify(await makeHabitatIsolationAndProjectionRedactionPacket(), null, 2) + '\n');
}
