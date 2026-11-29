# MEKU MARS Genesis — public browser demo

This GitHub Pages site is a **browser-only, synthetic research simulation**. No Python server, account, database, private key, wallet, paid API, or live equipment is used. `engine.mjs` runs the interactive scenarios. `data/python-benchmark.json` contains 60 precomputed paired results from the separate Genesis Python core: ten fixed seeds, three knowledge scenarios, and two delivery delays. The published data includes both helpful and harmful cooperation cases.

Run locally with any static server, for example `python3 -m http.server 8000` from this folder, then open `http://127.0.0.1:8000/`.

Test with `node --test tests/*.test.mjs`. This is not live Mars telemetry, safety certification, or a deployment of the private Python core. Refreshing resets the interactive session. Browser sender labels are teaching examples, not Ed25519 identities. The core's protected keys and databases are never copied here.

The website's custom domain is `mars.meku.farm`. `CNAME` and `.nojekyll` are checked in for GitHub Pages. No DNS changes are performed by this repository.

Copyright 2026 MEKU SI. Source released under the MIT License in `LICENSE`.

## Read-only summary for MEKU (contract v0)

`summary.mjs` exports `meku.mars.sim-summary.v0`, approved by the founder on 2026-11-16 for local, read-only, synthetic integration only — not live telemetry, hardware control, real-world actions or production deployment. The fixed contract is `contract/meku.mars.sim-summary.v0.json`; `contract/fixture-seed-7.json` is regenerated from the engine in CI. The evidence digest proves the events list is consistent with it, not who produced it. CI: `.github/workflows/tests.yml` runs every test offline.

`contract/evidence-packets.mjs` adds zero-dependency Web Crypto SHA-256 wrappers and static contract producers (`meku.mars-pow-evidence-packet.v0` in `contract/pow-evidence-packet.json` for unpaid POW-001 evidence bound to `contract/fixture-seed-7.json`, `meku.mars-core-schedule-packet.v0` in `contract/core-schedule-packet.json` for CORE static-lab bounded dedup/schedule inspection, `meku.mars.adversarial-fixture-bundle.v0` in `contract/fixture-adversarial-seeds.json` across seeds `[7, 13, 42]`, `meku.mars.benchmark-telemetry.v0` in `contract/benchmark-summary.json` summarizing `data/python-benchmark.json`, and `meku.mars.decision-trace-matrix.v0` in `contract/decision-trace-matrix.json` proving human-approval gating, reserve-floor refusal across water/power/oxygen, and false-knowledge quarantine/rejection). Run `node contract/verify-contracts.mjs` to verify all eight static contracts offline. All require explicit human consent, enforce STOP supremacy, reject tampered digests and forbidden boundary keys/values, remain bounded under 16 KiB, and are strictly synthetic, non-commercial, and local-only (no live telemetry, no habitat control).

`contract/wave8-contracts.mjs` adds two Wave 8 canonical sorted-key static contracts derived directly from `engine.mjs` and `data/python-benchmark.json`: `mars.mycelium-spore-packet.v1` in `contract/mycelium-spore-packet.json` (deterministic habitat node telemetry across atmosphere/oxygen/water/thermal/power/radiation SI margin bands and bounded non-PII spore capsules with default-off, STOP-required, human-override posture) and `mars.neura-calibration-bundle.v1` in `contract/neura-calibration-bundle.json` (bounded SI-unit sensor channels across `kPa`, `K`, `W/m2`, `mSv/day`, `%`, and `kg`, Mars climate footprints with explicit missing-band audit flags, and deterministic ranked assumptions with falsifiers). Both Wave 8 contracts are strictly `nonCommercial: true`, `readonlyContract: true`, `offlineDeterministic: true`, pure LF, under 16 KiB, and verified by SHA-256 `contractDigest`.
