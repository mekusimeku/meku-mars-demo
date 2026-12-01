// Read-only verifier CLI for all 26 static JSON contracts under contract/.
// Checks pure LF line endings, < 16 KiB size caps, exact prior-wave byte/SHA-256 immutability,
// byte-for-byte generator reproducibility, and fail-closed schema/digest verification.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { canonical, sha256Hex } from '../summary.mjs';
import { contractProblem } from './validate.mjs';
import { makeFixture } from './make-fixture.mjs';
import { makeAdversarialFixture } from './make-adversarial-fixture.mjs';
import { makeBenchmarkSummary } from './make-benchmark-summary.mjs';
import { makeCoreSchedulePacket } from './make-core-schedule-packet.mjs';
import { makePowEvidencePacket } from './make-pow-evidence-packet.mjs';
import { makeDecisionTraceMatrix } from './make-decision-trace-matrix.mjs';
import { makeMyceliumSporePacket } from './make-mycelium-spore-packet.mjs';
import { makeNeuraCalibrationBundle } from './make-neura-calibration-bundle.mjs';
import { makeBlackoutReplayPacket } from './make-blackout-replay-packet.mjs';
import { makeHumanIntentRecommendationPacket } from './make-human-intent-recommendation-packet.mjs';
import { makeColonyResourceConservationPacket } from './make-colony-resource-conservation-packet.mjs';
import { makeSeedRobustnessInvariantsPacket } from './make-seed-robustness-invariants-packet.mjs';
import { makeFailClosedGuardRejectionPacket } from './make-fail-closed-guard-rejection-packet.mjs';
import { makeCooperativeCostEfficiencyPacket } from './make-cooperative-cost-efficiency-packet.mjs';
import { makeEventLedgerWindowAndSequencePacket } from './make-event-ledger-window-and-sequence-packet.mjs';
import { makeEvidenceConflictAndKnowledgeLifecyclePacket } from './make-evidence-conflict-and-knowledge-lifecycle-packet.mjs';
import { makeTaskApprovalAuthorityAndStateMachinePacket } from './make-task-approval-authority-and-state-machine-packet.mjs';
import { makeQueueSchedulingAndDelayHorizonPacket } from './make-queue-scheduling-and-delay-horizon-packet.mjs';
import { makeHabitatIsolationAndProjectionRedactionPacket } from './make-habitat-isolation-and-projection-redaction-packet.mjs';
import { makeSummaryValidatorRejectionAndCanonicalEquivalencePacket } from './make-summary-validator-rejection-and-canonical-equivalence-packet.mjs';
import { makeMultiScenarioCompositionAndCascadeInvariantsPacket } from './make-multi-scenario-composition-and-cascade-invariants-packet.mjs';
import { makeEvidencePacketSecurityAndCrossContractBindingPacket } from './make-evidence-packet-security-and-cross-contract-binding-packet.mjs';
import { makeCopyHonestyAndSimulationDisclosureInvariantsPacket } from './make-copy-honesty-and-simulation-disclosure-invariants-packet.mjs';
import { makeExportSummaryBoundaryAndPrior22ChainAuditPacket } from './make-export-summary-boundary-and-prior22-chain-audit-packet.mjs';
import { makeStepAssociativityAndOxygenReserveMatrixPacket } from './make-step-associativity-and-oxygen-reserve-matrix-packet.mjs';
import { makeMessageSeenReplayAndPrior24ChainAuditPacket } from './make-message-seen-replay-and-prior24-chain-audit-packet.mjs';
import {
  MAX_PACKET_BYTES,
  verifyEvidencePacket,
  verifyMarsAdversarialBundle,
  verifyMarsBenchmarkSummaryPacket,
  verifyMarsDecisionTraceMatrix,
} from './evidence-packets.mjs';
import {
  verifyMarsMyceliumSporePacket,
  verifyMarsNeuraCalibrationBundle,
} from './wave8-contracts.mjs';
import {
  verifyMarsBlackoutReplayPacket,
  verifyMarsHumanIntentRecommendationPacket,
} from './wave9-contracts.mjs';
import {
  verifyMarsColonyResourceConservationPacket,
  verifyMarsSeedRobustnessInvariantsPacket,
} from './wave10-contracts.mjs';
import {
  verifyMarsFailClosedGuardRejectionPacket,
  verifyMarsCooperativeCostEfficiencyPacket,
} from './wave11-contracts.mjs';
import {
  verifyMarsEventLedgerWindowAndSequencePacket,
  verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket,
} from './wave12-contracts.mjs';
import {
  verifyMarsTaskApprovalAuthorityAndStateMachinePacket,
  verifyMarsQueueSchedulingAndDelayHorizonPacket,
} from './wave13-contracts.mjs';
import {
  verifyMarsHabitatIsolationAndProjectionRedactionPacket,
  verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket,
} from './wave14-contracts.mjs';
import {
  verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket,
  verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket,
} from './wave15-contracts.mjs';
import {
  verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket,
  verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket,
} from './wave16-contracts.mjs';
import {
  verifyMarsStepAssociativityAndOxygenReserveMatrixPacket,
  verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket,
} from './wave17-contracts.mjs';

export const IMMUTABLE_PRIOR_CONTRACTS = Object.freeze({
  'fixture-seed-7.json': {
    bytes: 2111,
    sha256: 'e13be42c16af0cb92016e7cc8a427e3c7e571ff251dfd4c91bb9f6a86ef1368b',
  },
  'fixture-adversarial-seeds.json': {
    bytes: 8395,
    sha256: '4a48cece5f4a89c1b706c08410c87f3fc76db79ea4515ed813487d9424545181',
  },
  'benchmark-summary.json': {
    bytes: 8679,
    sha256: '1305de9b575ec4af91a855342d45b582e3c716d2b896e50a3393d1b32df93d61',
  },
  'core-schedule-packet.json': {
    bytes: 4491,
    sha256: 'a93a7c48132fe6ff578e06c4f1d1fc04a78625f236f89ad38b93ad5c816b92d0',
  },
  'pow-evidence-packet.json': {
    bytes: 2852,
    sha256: '9538a894fb10f95cb92bf0092cb9e39fb97c88dc62bb5e3d104eb03940629266',
  },
  'decision-trace-matrix.json': {
    bytes: 14295,
    sha256: 'afdc9f6410cc724509ed98b1d45725baecd1b944e115a6d9db6f5c994effdfd4',
  },
  'mycelium-spore-packet.json': {
    bytes: 7107,
    sha256: '5ea614e4ecea5e7168bef29d4b423d99ee546bcd15a7fe52933349a115f89b3a',
  },
  'neura-calibration-bundle.json': {
    bytes: 9771,
    sha256: '564cca7e1d4d25c7e8a350296d26f1d2eefa80dbb4f8602098355bde70f80e6b',
  },
  'blackout-replay-packet.json': {
    bytes: 9523,
    sha256: '70b495bf359e749a005502d844ff5e4cb596d3f4765388735aa0939819464ddb',
  },
  'human-intent-recommendation-packet.json': {
    bytes: 12126,
    sha256: 'b7e3c23fa63d2d4dfbee4b49a7d8a3b79069b3129fb6dec04187295c33537ebf',
  },
  'colony-resource-conservation-packet.json': {
    bytes: 14923,
    sha256: '786f8908c9d4d6e634ddc5b6ed136b0a0b01a11bc805dceee1f75cc640be1a96',
  },
  'seed-robustness-invariants-packet.json': {
    bytes: 12988,
    sha256: '6adb132ae2fe62e923fcc1207fbb1b080be37b7c6f562e158827d612ea1f2d11',
  },
  'fail-closed-guard-rejection-packet.json': {
    bytes: 13602,
    sha256: 'bd262f5d6a30464442491e76f6bc86eac7bf5f196f89c685343f6aa20cc58f97',
  },
  'cooperative-cost-efficiency-packet.json': {
    bytes: 11476,
    sha256: '9e4bd8e6cfcb32fee5a2e967117a2e3707e17e3393b108ad3a866086fcab8ede',
  },
  'event-ledger-window-and-sequence-packet.json': {
    bytes: 7400,
    sha256: 'b1273ae5f343b4a3d954c78d5372ab88a7e9322b2537d2ebe53d2c2b3195f4c6',
  },
  'evidence-conflict-and-knowledge-lifecycle-packet.json': {
    bytes: 14429,
    sha256: 'cbcc4b41a980794b373a1642601a56d85dd7477fd2d67ee727a83d6f11370d7a',
  },
  'task-approval-authority-and-state-machine-packet.json': {
    bytes: 11209,
    sha256: '914262a1b6f9c8974fb766480e1d2ba414d1430846e871d125a433ff55d82ec0',
  },
  'queue-scheduling-and-delay-horizon-packet.json': {
    bytes: 9485,
    sha256: '733a014a92a7c9849d823363cda712524151117502f33b13741c059e1dd11b3c',
  },
  'habitat-isolation-and-projection-redaction-packet.json': {
    bytes: 12644,
    sha256: 'a188c73b595ee36565943336efa69442603316898e6ac286e756eb838ff766de',
  },
  'summary-validator-rejection-and-canonical-equivalence-packet.json': {
    bytes: 12308,
    sha256: '4f8a08e5c782bfe32f5104c40f26f6393ba6c37ea2590d68f66ed374767d663a',
  },
  'multi-scenario-composition-and-cascade-invariants-packet.json': {
    bytes: 11628,
    sha256: '506bf160988b21cc33c5cdbefd7d819070d8ae7dd7327c356c661af35ac673d1',
  },
  'evidence-packet-security-and-cross-contract-binding-packet.json': {
    bytes: 14958,
    sha256: '67c8c6446097ebdb9a27b289e9a1ccde4e2998c6e65fe6ea3591676cbfd599f8',
  },
  'copy-honesty-and-simulation-disclosure-invariants-packet.json': {
    bytes: 15117,
    sha256: 'd94107461568b446b543dc180e79971e15ece52cca0bf13fbc9977c71242ae0a',
  },
  'export-summary-boundary-and-prior22-chain-audit-packet.json': {
    bytes: 14895,
    sha256: '81157b4215ccae224b5511204a63b107296a903aee8aae1fba5fada7a9ba5b0a',
  },
});

function sha256Buffer(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

export async function verifyAllContracts() {
  const pythonBenchLf = readFileSync(new URL('../data/python-benchmark.json', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const pythonBenchSha256 = createHash('sha256').update(pythonBenchLf, 'utf8').digest('hex');

  const seed7Buf = readFileSync(new URL('./fixture-seed-7.json', import.meta.url));
  const seed7Sha256 = sha256Buffer(seed7Buf);
  const seed7Obj = JSON.parse(seed7Buf.toString('utf8'));

  const schemaContractBuf = readFileSync(new URL('./meku.mars.sim-summary.v0.json', import.meta.url));
  const schemaContractSha256 = sha256Buffer(schemaContractBuf);

  const allPriorEntries = Object.entries(IMMUTABLE_PRIOR_CONTRACTS).map(([file, pin], idx) => ({
    bytes: pin.bytes,
    contractIndex: idx + 1,
    file,
    rawSha256: pin.sha256,
  }));
  const prior20ChainDigest = await sha256Hex(canonical(allPriorEntries.slice(0, 20)));
  const prior22ChainDigest = await sha256Hex(canonical(allPriorEntries.slice(0, 22)));
  const prior24ChainDigest = await sha256Hex(canonical(allPriorEntries.slice(0, 24)));

  const specs = [
    {
      file: 'fixture-seed-7.json',
      generate: makeFixture,
      verify: async doc => {
        const problem = await contractProblem(doc);
        return problem === null ? { ok: true, schema: doc.schema } : { ok: false, reason: problem };
      },
    },
    {
      file: 'fixture-adversarial-seeds.json',
      generate: makeAdversarialFixture,
      verify: async doc => verifyMarsAdversarialBundle(doc),
    },
    {
      file: 'benchmark-summary.json',
      generate: makeBenchmarkSummary,
      verify: async doc => verifyMarsBenchmarkSummaryPacket(doc, { expectedSourceSha256: pythonBenchSha256 }),
    },
    {
      file: 'core-schedule-packet.json',
      generate: makeCoreSchedulePacket,
      verify: async doc => verifyEvidencePacket(doc, { expectedSourceDigest: seed7Sha256 }),
    },
    {
      file: 'pow-evidence-packet.json',
      generate: makePowEvidencePacket,
      verify: async doc => verifyEvidencePacket(doc, { expectedSourceDigest: seed7Sha256 }),
    },
    {
      file: 'decision-trace-matrix.json',
      generate: makeDecisionTraceMatrix,
      verify: async doc => verifyMarsDecisionTraceMatrix(doc),
    },
    {
      file: 'mycelium-spore-packet.json',
      generate: makeMyceliumSporePacket,
      verify: async doc =>
        verifyMarsMyceliumSporePacket(doc, {
          expectedSourceDigest: seed7Sha256,
          expectedSourceEvidenceDigest: seed7Obj.evidenceDigest,
        }),
    },
    {
      file: 'neura-calibration-bundle.json',
      generate: makeNeuraCalibrationBundle,
      verify: async doc =>
        verifyMarsNeuraCalibrationBundle(doc, {
          expectedSourceDigest: seed7Sha256,
          expectedBenchmarkSha256: pythonBenchSha256,
        }),
    },
    {
      file: 'blackout-replay-packet.json',
      generate: makeBlackoutReplayPacket,
      verify: async doc =>
        verifyMarsBlackoutReplayPacket(doc, {
          expectedSourceDigest: seed7Sha256,
          expectedBenchmarkSha256: pythonBenchSha256,
        }),
    },
    {
      file: 'human-intent-recommendation-packet.json',
      generate: makeHumanIntentRecommendationPacket,
      verify: async doc =>
        verifyMarsHumanIntentRecommendationPacket(doc, {
          expectedSourceDigest: seed7Sha256,
        }),
    },
    {
      file: 'colony-resource-conservation-packet.json',
      generate: makeColonyResourceConservationPacket,
      verify: async doc =>
        verifyMarsColonyResourceConservationPacket(doc, {
          expectedSourceDigest: seed7Sha256,
        }),
    },
    {
      file: 'seed-robustness-invariants-packet.json',
      generate: makeSeedRobustnessInvariantsPacket,
      verify: async doc =>
        verifyMarsSeedRobustnessInvariantsPacket(doc, {
          expectedSourceDigest: seed7Sha256,
          expectedBenchmarkSha256: pythonBenchSha256,
        }),
    },
    {
      file: 'fail-closed-guard-rejection-packet.json',
      generate: makeFailClosedGuardRejectionPacket,
      verify: async doc =>
        verifyMarsFailClosedGuardRejectionPacket(doc, {
          expectedSourceDigest: seed7Sha256,
        }),
    },
    {
      file: 'cooperative-cost-efficiency-packet.json',
      generate: makeCooperativeCostEfficiencyPacket,
      verify: async doc =>
        verifyMarsCooperativeCostEfficiencyPacket(doc, {
          expectedSourceDigest: seed7Sha256,
          expectedBenchmarkSha256: pythonBenchSha256,
        }),
    },
    {
      file: 'event-ledger-window-and-sequence-packet.json',
      generate: makeEventLedgerWindowAndSequencePacket,
      verify: async doc =>
        verifyMarsEventLedgerWindowAndSequencePacket(doc, {
          expectedSourceDigest: seed7Sha256,
        }),
    },
    {
      file: 'evidence-conflict-and-knowledge-lifecycle-packet.json',
      generate: makeEvidenceConflictAndKnowledgeLifecyclePacket,
      verify: async doc =>
        verifyMarsEvidenceConflictAndKnowledgeLifecyclePacket(doc, {
          expectedSourceDigest: seed7Sha256,
          expectedBenchmarkSha256: pythonBenchSha256,
        }),
    },
    {
      file: 'task-approval-authority-and-state-machine-packet.json',
      generate: makeTaskApprovalAuthorityAndStateMachinePacket,
      verify: async doc =>
        verifyMarsTaskApprovalAuthorityAndStateMachinePacket(doc, {
          expectedSourceDigest: seed7Sha256,
        }),
    },
    {
      file: 'queue-scheduling-and-delay-horizon-packet.json',
      generate: makeQueueSchedulingAndDelayHorizonPacket,
      verify: async doc =>
        verifyMarsQueueSchedulingAndDelayHorizonPacket(doc, {
          expectedSourceDigest: seed7Sha256,
          expectedBenchmarkSha256: pythonBenchSha256,
        }),
    },
    {
      file: 'habitat-isolation-and-projection-redaction-packet.json',
      generate: makeHabitatIsolationAndProjectionRedactionPacket,
      verify: async doc =>
        verifyMarsHabitatIsolationAndProjectionRedactionPacket(doc, {
          expectedSourceDigest: seed7Sha256,
        }),
    },
    {
      file: 'summary-validator-rejection-and-canonical-equivalence-packet.json',
      generate: makeSummaryValidatorRejectionAndCanonicalEquivalencePacket,
      verify: async doc =>
        verifyMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(doc, {
          expectedSourceDigest: seed7Sha256,
          expectedBenchmarkSha256: pythonBenchSha256,
          expectedSchemaContractSha256: schemaContractSha256,
        }),
    },
    {
      file: 'multi-scenario-composition-and-cascade-invariants-packet.json',
      generate: makeMultiScenarioCompositionAndCascadeInvariantsPacket,
      verify: async doc =>
        verifyMarsMultiScenarioCompositionAndCascadeInvariantsPacket(doc, {
          expectedSourceDigest: seed7Sha256,
        }),
    },
    {
      file: 'evidence-packet-security-and-cross-contract-binding-packet.json',
      generate: makeEvidencePacketSecurityAndCrossContractBindingPacket,
      verify: async doc =>
        verifyMarsEvidencePacketSecurityAndCrossContractBindingPacket(doc, {
          expectedSourceDigest: seed7Sha256,
          expectedBenchmarkSha256: pythonBenchSha256,
          expectedPrior20ChainDigest: prior20ChainDigest,
        }),
    },
    {
      file: 'copy-honesty-and-simulation-disclosure-invariants-packet.json',
      generate: makeCopyHonestyAndSimulationDisclosureInvariantsPacket,
      verify: async doc =>
        verifyMarsCopyHonestyAndSimulationDisclosureInvariantsPacket(doc, {
          expectedSourceDigest: seed7Sha256,
        }),
    },
    {
      file: 'export-summary-boundary-and-prior22-chain-audit-packet.json',
      generate: makeExportSummaryBoundaryAndPrior22ChainAuditPacket,
      verify: async doc =>
        verifyMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(doc, {
          expectedSourceDigest: seed7Sha256,
          expectedBenchmarkSha256: pythonBenchSha256,
          expectedPrior22ChainDigest: prior22ChainDigest,
        }),
    },
    {
      file: 'step-associativity-and-oxygen-reserve-matrix-packet.json',
      generate: makeStepAssociativityAndOxygenReserveMatrixPacket,
      verify: async doc =>
        verifyMarsStepAssociativityAndOxygenReserveMatrixPacket(doc, {
          expectedSourceDigest: seed7Sha256,
        }),
    },
    {
      file: 'message-seen-replay-and-prior24-chain-audit-packet.json',
      generate: makeMessageSeenReplayAndPrior24ChainAuditPacket,
      verify: async doc =>
        verifyMarsMessageSeenReplayAndPrior24ChainAuditPacket(doc, {
          expectedSourceDigest: seed7Sha256,
          expectedBenchmarkSha256: pythonBenchSha256,
          expectedPrior24ChainDigest: prior24ChainDigest,
        }),
    },
  ];

  const results = [];
  const failures = [];

  for (const spec of specs) {
    const fileUrl = new URL(`./${spec.file}`, import.meta.url);
    const rawBuf = readFileSync(fileUrl);
    const rawText = rawBuf.toString('utf8');
    const bytes = rawBuf.byteLength;
    const sha256 = sha256Buffer(rawBuf);
    const lfOnly = !rawBuf.includes(0x0d);
    const underCap = bytes > 0 && bytes < MAX_PACKET_BYTES;

    let doc;
    try {
      doc = JSON.parse(rawText);
    } catch (_err) {
      failures.push(`${spec.file}: INVALID_JSON`);
      continue;
    }

    const expectedText = JSON.stringify(await spec.generate(), null, 2) + '\n';
    const reproducible = rawText === expectedText;
    const verification = await spec.verify(doc);
    const priorPin = IMMUTABLE_PRIOR_CONTRACTS[spec.file] ?? null;
    const immutableOk = priorPin ? bytes === priorPin.bytes && sha256 === priorPin.sha256 : true;

    if (!lfOnly) failures.push(`${spec.file}: CRLF_DETECTED`);
    if (!underCap) failures.push(`${spec.file}: SIZE_CAP_EXCEEDED (${bytes} >= ${MAX_PACKET_BYTES})`);
    if (!reproducible) failures.push(`${spec.file}: NOT_REPRODUCIBLE`);
    if (!verification.ok) failures.push(`${spec.file}: VERIFY_FAILED (${verification.reason})`);
    if (!immutableOk) failures.push(`${spec.file}: IMMUTABLE_PRIOR_CONTRACT_DRIFT`);

    results.push({
      file: `contract/${spec.file}`,
      schema: doc.schemaVersion ?? doc.schema,
      bytes,
      sha256,
      lfOnly,
      underCap,
      reproducible,
      immutableOk,
      verifyOk: verification.ok,
      digest:
        doc.contractDigest ??
        doc.packetDigest ??
        doc.matrixDigest ??
        doc.bundleDigest ??
        doc.evidenceDigest ??
        null,
    });
  }

  return { ok: failures.length === 0, contractCount: results.length, failures, results };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const report = await verifyAllContracts();
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  if (!report.ok) {
    process.stderr.write(`Contract verification failed:\n- ${report.failures.join('\n- ')}\n`);
    process.exit(1);
  }
}
