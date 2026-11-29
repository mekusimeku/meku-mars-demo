// Regenerates contract/benchmark-summary.json from data/python-benchmark.json and evidence-packets.mjs.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import {
  WAVE4_DEFAULT_SOURCE_COMMIT,
  WAVE4_DEFAULT_GENERATED_AT,
  buildMarsBenchmarkSummaryPacket,
} from './evidence-packets.mjs';

export const BENCHMARK_SOURCE_COMMIT = WAVE4_DEFAULT_SOURCE_COMMIT;
export const BENCHMARK_GENERATED_AT = WAVE4_DEFAULT_GENERATED_AT;

export async function makeBenchmarkSummary() {
  const rawText = readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8');
  return buildMarsBenchmarkSummaryPacket(rawText, {
    consentGranted: true,
    humanStopActive: false,
    sourceCommit: BENCHMARK_SOURCE_COMMIT,
    generatedAt: BENCHMARK_GENERATED_AT,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(JSON.stringify(await makeBenchmarkSummary(), null, 2) + '\n');
}
