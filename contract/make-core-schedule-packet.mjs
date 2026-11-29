// Regenerates contract/core-schedule-packet.json from contract/fixture-seed-7.json and evidence-packets.mjs.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { sha256Hex } from '../summary.mjs';
import { buildMarsCoreSchedulePacket } from './evidence-packets.mjs';

export async function makeCoreSchedulePacket() {
  const rawText = readFileSync(new URL('./fixture-seed-7.json', import.meta.url), 'utf8');
  if (rawText.includes('\r')) {
    throw Error('LINE_ENDING_VIOLATION: contract/fixture-seed-7.json must use LF line endings.');
  }
  const sourceDigest = await sha256Hex(rawText);
  const fixture = JSON.parse(rawText);
  return buildMarsCoreSchedulePacket(fixture, {
    consentGranted: true,
    humanStopActive: false,
    sourceDigest,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(JSON.stringify(await makeCoreSchedulePacket(), null, 2) + '\n');
}
