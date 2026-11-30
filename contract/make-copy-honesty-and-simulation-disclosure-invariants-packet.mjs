// Regenerates contract/copy-honesty-and-simulation-disclosure-invariants-packet.json from engine.mjs, summary.mjs, tests/copy-claims.test.mjs, contract/fixture-seed-7.json, and wave16-contracts.mjs.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { sha256Hex } from '../summary.mjs';
import {
  WAVE16_DEFAULT_SOURCE_COMMIT,
  WAVE16_DEFAULT_GENERATED_AT,
  WAVE16_DEFAULT_SEED,
  IMMUTABLE_COPY_SURFACE_PINS,
  auditImmutableCopySurfaceFiles,
  buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket,
} from './wave16-contracts.mjs';

export async function makeCopyHonestyAndSimulationDisclosureInvariantsPacket() {
  const fixtureRaw = readFileSync(new URL('./fixture-seed-7.json', import.meta.url), 'utf8');
  if (fixtureRaw.includes('\r')) {
    throw Error('LINE_ENDING_VIOLATION: contract/fixture-seed-7.json must use LF line endings.');
  }
  const sourceDigest = await sha256Hex(fixtureRaw);

  const surfaceMap = {};
  for (const pin of IMMUTABLE_COPY_SURFACE_PINS) {
    const buf = readFileSync(new URL(`../${pin.file}`, import.meta.url));
    if (pin.file.endsWith('.json') && buf.includes(0x0d)) {
      throw Error(`LINE_ENDING_VIOLATION: ${pin.file} must use LF line endings.`);
    }
    surfaceMap[pin.file] = buf.toString('utf8');
  }
  const surfaceEntries = await auditImmutableCopySurfaceFiles(surfaceMap);

  return buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket({
    consentGranted: true,
    humanStopActive: false,
    sourceCommit: WAVE16_DEFAULT_SOURCE_COMMIT,
    generatedAt: WAVE16_DEFAULT_GENERATED_AT,
    seed: WAVE16_DEFAULT_SEED,
    sourceDigest,
    surfaceEntries,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(
    JSON.stringify(await makeCopyHonestyAndSimulationDisclosureInvariantsPacket(), null, 2) + '\n',
  );
}
