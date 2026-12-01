// Regenerates contract/message-seen-replay-and-prior24-chain-audit-packet.json from engine.mjs, summary.mjs, all 24 prior static contracts, data/python-benchmark.json, and wave17-contracts.mjs.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { sha256Hex } from '../summary.mjs';
import {
  WAVE17_DEFAULT_SOURCE_COMMIT,
  WAVE17_DEFAULT_GENERATED_AT,
  WAVE17_DEFAULT_SEED,
  PRIOR_24_CONTRACTS,
  buildMarsMessageSeenReplayAndPrior24ChainAuditPacket,
} from './wave17-contracts.mjs';

export async function makeMessageSeenReplayAndPrior24ChainAuditPacket() {
  const fixtureRaw = readFileSync(new URL('./fixture-seed-7.json', import.meta.url), 'utf8');
  if (fixtureRaw.includes('\r')) {
    throw Error('LINE_ENDING_VIOLATION: contract/fixture-seed-7.json must use LF line endings.');
  }
  const sourceDigest = await sha256Hex(fixtureRaw);

  const priorContracts = [];
  for (const pin of PRIOR_24_CONTRACTS) {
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
  return buildMarsMessageSeenReplayAndPrior24ChainAuditPacket(benchmarkRaw, {
    consentGranted: true,
    humanStopActive: false,
    sourceCommit: WAVE17_DEFAULT_SOURCE_COMMIT,
    generatedAt: WAVE17_DEFAULT_GENERATED_AT,
    seed: WAVE17_DEFAULT_SEED,
    sourceDigest,
    priorContracts,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(
    JSON.stringify(await makeMessageSeenReplayAndPrior24ChainAuditPacket(), null, 2) + '\n',
  );
}
