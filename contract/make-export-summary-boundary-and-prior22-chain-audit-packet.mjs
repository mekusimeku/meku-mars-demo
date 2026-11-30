// Regenerates contract/export-summary-boundary-and-prior22-chain-audit-packet.json from engine.mjs, summary.mjs, all 22 prior static contracts, data/python-benchmark.json, and wave16-contracts.mjs.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { sha256Hex } from '../summary.mjs';
import {
  WAVE16_DEFAULT_SOURCE_COMMIT,
  WAVE16_DEFAULT_GENERATED_AT,
  WAVE16_DEFAULT_SEED,
  PRIOR_22_CONTRACTS,
  buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket,
} from './wave16-contracts.mjs';

export async function makeExportSummaryBoundaryAndPrior22ChainAuditPacket() {
  const fixtureRaw = readFileSync(new URL('./fixture-seed-7.json', import.meta.url), 'utf8');
  if (fixtureRaw.includes('\r')) {
    throw Error('LINE_ENDING_VIOLATION: contract/fixture-seed-7.json must use LF line endings.');
  }
  const sourceDigest = await sha256Hex(fixtureRaw);

  const priorContracts = [];
  for (const pin of PRIOR_22_CONTRACTS) {
    const buf = readFileSync(new URL(`./${pin.file}`, import.meta.url));
    if (buf.includes(0x0d)) {
      throw Error(`LINE_ENDING_VIOLATION: contract/${pin.file} must use LF line endings.`);
    }
    priorContracts.push({
      bytes: buf.byteLength,
      contractIndex: pin.contractIndex,
      file: pin.file,
      rawSha256: await sha256Hex(buf.toString('utf8')),
    });
  }

  const benchmarkRaw = readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
  return buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(benchmarkRaw, {
    consentGranted: true,
    humanStopActive: false,
    sourceCommit: WAVE16_DEFAULT_SOURCE_COMMIT,
    generatedAt: WAVE16_DEFAULT_GENERATED_AT,
    seed: WAVE16_DEFAULT_SEED,
    sourceDigest,
    priorContracts,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(
    JSON.stringify(await makeExportSummaryBoundaryAndPrior22ChainAuditPacket(), null, 2) + '\n',
  );
}
