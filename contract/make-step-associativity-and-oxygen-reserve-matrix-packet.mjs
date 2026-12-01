// Regenerates contract/step-associativity-and-oxygen-reserve-matrix-packet.json from engine.mjs, summary.mjs, contract/fixture-seed-7.json, and wave17-contracts.mjs.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { sha256Hex } from '../summary.mjs';
import {
  WAVE17_DEFAULT_SOURCE_COMMIT,
  WAVE17_DEFAULT_GENERATED_AT,
  WAVE17_DEFAULT_SEED,
  buildMarsStepAssociativityAndOxygenReserveMatrixPacket,
} from './wave17-contracts.mjs';

export async function makeStepAssociativityAndOxygenReserveMatrixPacket() {
  const fixtureRaw = readFileSync(new URL('./fixture-seed-7.json', import.meta.url), 'utf8');
  if (fixtureRaw.includes('\r')) {
    throw Error('LINE_ENDING_VIOLATION: contract/fixture-seed-7.json must use LF line endings.');
  }
  const sourceDigest = await sha256Hex(fixtureRaw);

  return buildMarsStepAssociativityAndOxygenReserveMatrixPacket({
    consentGranted: true,
    humanStopActive: false,
    sourceCommit: WAVE17_DEFAULT_SOURCE_COMMIT,
    generatedAt: WAVE17_DEFAULT_GENERATED_AT,
    seed: WAVE17_DEFAULT_SEED,
    sourceDigest,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(
    JSON.stringify(await makeStepAssociativityAndOxygenReserveMatrixPacket(), null, 2) + '\n',
  );
}
