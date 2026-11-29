// Regenerates contract/decision-trace-matrix.json from engine.mjs and evidence-packets.mjs.
import { pathToFileURL } from 'node:url';
import {
  WAVE6_DEFAULT_SOURCE_COMMIT,
  WAVE6_DEFAULT_GENERATED_AT,
  DECISION_MATRIX_DEFAULT_SEED,
  buildMarsDecisionTraceMatrix,
} from './evidence-packets.mjs';

export const DECISION_MATRIX_SOURCE_COMMIT = WAVE6_DEFAULT_SOURCE_COMMIT;
export const DECISION_MATRIX_GENERATED_AT = WAVE6_DEFAULT_GENERATED_AT;
export const DECISION_MATRIX_SEED = DECISION_MATRIX_DEFAULT_SEED;

export async function makeDecisionTraceMatrix() {
  return buildMarsDecisionTraceMatrix({
    consentGranted: true,
    humanStopActive: false,
    sourceCommit: DECISION_MATRIX_SOURCE_COMMIT,
    generatedAt: DECISION_MATRIX_GENERATED_AT,
    seed: DECISION_MATRIX_SEED,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(JSON.stringify(await makeDecisionTraceMatrix(), null, 2) + '\n');
}
