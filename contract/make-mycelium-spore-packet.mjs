// Regenerates contract/mycelium-spore-packet.json from engine.mjs, contract/fixture-seed-7.json, and wave8-contracts.mjs.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { sha256Hex } from '../summary.mjs';
import {
  SEED7_SOURCE_COMMIT,
  SEED7_GENERATED_AT,
  SEED7_SIMULATION_ID,
  runSeed7CanonicalState,
  buildMarsMyceliumSporePacket,
} from './wave8-contracts.mjs';

export async function makeMyceliumSporePacket() {
  const rawText = readFileSync(new URL('./fixture-seed-7.json', import.meta.url), 'utf8');
  if (rawText.includes('\r')) {
    throw Error('LINE_ENDING_VIOLATION: contract/fixture-seed-7.json must use LF line endings.');
  }
  const sourceDigest = await sha256Hex(rawText);
  const fixture = JSON.parse(rawText);
  const state = runSeed7CanonicalState(fixture.seed);
  return buildMarsMyceliumSporePacket(state, {
    consentGranted: true,
    humanStopActive: false,
    sourceCommit: SEED7_SOURCE_COMMIT,
    generatedAt: SEED7_GENERATED_AT,
    simulationId: SEED7_SIMULATION_ID,
    sourceDigest,
    sourceEvidenceDigest: fixture.evidenceDigest,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(JSON.stringify(await makeMyceliumSporePacket(), null, 2) + '\n');
}
