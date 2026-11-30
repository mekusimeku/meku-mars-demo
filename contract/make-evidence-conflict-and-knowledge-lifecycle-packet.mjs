// Regenerates contract/evidence-conflict-and-knowledge-lifecycle-packet.json from engine.mjs, data/python-benchmark.json, and wave12-contracts.mjs.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { sha256Hex } from '../summary.mjs';
import {
  WAVE12_DEFAULT_SOURCE_COMMIT,
  WAVE12_DEFAULT_GENERATED_AT,
  WAVE12_DEFAULT_SEED,
  buildMarsEvidenceConflictAndKnowledgeLifecyclePacket,
} from './wave12-contracts.mjs';

export async function makeEvidenceConflictAndKnowledgeLifecyclePacket() {
  const fixtureRaw = readFileSync(new URL('./fixture-seed-7.json', import.meta.url), 'utf8');
  if (fixtureRaw.includes('\r')) {
    throw Error('LINE_ENDING_VIOLATION: contract/fixture-seed-7.json must use LF line endings.');
  }
  const sourceDigest = await sha256Hex(fixtureRaw);
  const benchmarkRaw = readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
  return buildMarsEvidenceConflictAndKnowledgeLifecyclePacket(benchmarkRaw, {
    consentGranted: true,
    humanStopActive: false,
    sourceCommit: WAVE12_DEFAULT_SOURCE_COMMIT,
    generatedAt: WAVE12_DEFAULT_GENERATED_AT,
    seed: WAVE12_DEFAULT_SEED,
    sourceDigest,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(JSON.stringify(await makeEvidenceConflictAndKnowledgeLifecyclePacket(), null, 2) + '\n');
}
