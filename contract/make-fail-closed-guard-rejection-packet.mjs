// Regenerates contract/fail-closed-guard-rejection-packet.json from engine.mjs, summary.mjs, and wave11-contracts.mjs.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { sha256Hex } from '../summary.mjs';
import {
  WAVE11_DEFAULT_SOURCE_COMMIT,
  WAVE11_DEFAULT_GENERATED_AT,
  WAVE11_DEFAULT_SEED,
  buildMarsFailClosedGuardRejectionPacket,
} from './wave11-contracts.mjs';

export async function makeFailClosedGuardRejectionPacket() {
  const fixtureRaw = readFileSync(new URL('./fixture-seed-7.json', import.meta.url), 'utf8');
  if (fixtureRaw.includes('\r')) {
    throw Error('LINE_ENDING_VIOLATION: contract/fixture-seed-7.json must use LF line endings.');
  }
  const sourceDigest = await sha256Hex(fixtureRaw);
  return buildMarsFailClosedGuardRejectionPacket({
    consentGranted: true,
    humanStopActive: false,
    sourceCommit: WAVE11_DEFAULT_SOURCE_COMMIT,
    generatedAt: WAVE11_DEFAULT_GENERATED_AT,
    seed: WAVE11_DEFAULT_SEED,
    sourceDigest,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(JSON.stringify(await makeFailClosedGuardRejectionPacket(), null, 2) + '\n');
}
