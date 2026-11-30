// Regenerates contract/summary-validator-rejection-and-canonical-equivalence-packet.json from engine.mjs, summary.mjs, validate.mjs, meku.mars.sim-summary.v0.json, data/python-benchmark.json, and wave14-contracts.mjs.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { sha256Hex } from '../summary.mjs';
import {
  WAVE14_DEFAULT_SOURCE_COMMIT,
  WAVE14_DEFAULT_GENERATED_AT,
  WAVE14_DEFAULT_SEED,
  buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket,
} from './wave14-contracts.mjs';

export async function makeSummaryValidatorRejectionAndCanonicalEquivalencePacket() {
  const fixtureRaw = readFileSync(new URL('./fixture-seed-7.json', import.meta.url), 'utf8');
  if (fixtureRaw.includes('\r')) {
    throw Error('LINE_ENDING_VIOLATION: contract/fixture-seed-7.json must use LF line endings.');
  }
  const sourceDigest = await sha256Hex(fixtureRaw);

  const schemaContractRaw = readFileSync(new URL('./meku.mars.sim-summary.v0.json', import.meta.url), 'utf8');
  if (schemaContractRaw.includes('\r')) {
    throw Error('LINE_ENDING_VIOLATION: contract/meku.mars.sim-summary.v0.json must use LF line endings.');
  }
  const schemaContractSha256 = await sha256Hex(schemaContractRaw);

  const benchmarkRaw = readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
  return buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(benchmarkRaw, schemaContractRaw, {
    consentGranted: true,
    humanStopActive: false,
    sourceCommit: WAVE14_DEFAULT_SOURCE_COMMIT,
    generatedAt: WAVE14_DEFAULT_GENERATED_AT,
    seed: WAVE14_DEFAULT_SEED,
    sourceDigest,
    schemaContractSha256,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(
    JSON.stringify(await makeSummaryValidatorRejectionAndCanonicalEquivalencePacket(), null, 2) + '\n',
  );
}
