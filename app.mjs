import {createState,scenario,advance,decide,act,review,recommend,RESOURCE_UNITS,RESERVES,SETTLEMENTS} from './engine.mjs';
import { publicSummary } from './summary.mjs';
import { buildMarsPowEvidencePacket, buildMarsCoreSchedulePacket, buildMarsAdversarialBundle, buildMarsBenchmarkSummaryPacket, buildMarsDecisionTraceMatrix } from './contract/evidence-packets.mjs';
import { buildMarsMyceliumSporePacket, buildMarsNeuraCalibrationBundle } from './contract/wave8-contracts.mjs';
import { buildMarsBlackoutReplayPacket, buildMarsHumanIntentRecommendationPacket } from './contract/wave9-contracts.mjs';
import { buildMarsColonyResourceConservationPacket, buildMarsSeedRobustnessInvariantsPacket } from './contract/wave10-contracts.mjs';
import { buildMarsFailClosedGuardRejectionPacket, buildMarsCooperativeCostEfficiencyPacket } from './contract/wave11-contracts.mjs';
import { buildMarsEventLedgerWindowAndSequencePacket, buildMarsEvidenceConflictAndKnowledgeLifecyclePacket } from './contract/wave12-contracts.mjs';
import { buildMarsTaskApprovalAuthorityAndStateMachinePacket, buildMarsQueueSchedulingAndDelayHorizonPacket } from './contract/wave13-contracts.mjs';
import { buildMarsHabitatIsolationAndProjectionRedactionPacket, buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket } from './contract/wave14-contracts.mjs';
import { buildMarsMultiScenarioCompositionAndCascadeInvariantsPacket, buildMarsEvidencePacketSecurityAndCrossContractBindingPacket } from './contract/wave15-contracts.mjs';
import { buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket, buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket } from './contract/wave16-contracts.mjs';
import { buildMarsStepAssociativityAndOxygenReserveMatrixPacket, buildMarsMessageSeenReplayAndPrior24ChainAuditPacket } from './contract/wave17-contracts.mjs';
const $=id=>document.getElementById(id);
const esc=value=>String(value??'unknown').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const SOURCE_COMMIT='674b037e3680eec2b7b85c577edb7f2822bce5c3';
let state=createState(1),selected='ARES',timer=null,lastSummaryJson='',summarySeq=0,benchmarkRawText='',schemaContractRawText='';
const scenarioList=[['water','Greenhouse water shortage'],['conflict','Conflicting sensors'],['storm','Dust storm power loss'],['robot','Robot inspection request'],['refusal','Human refusal'],['blackout','Communication blackout'],['reconnect','Reconnect the network'],['share','Share tested repair'],['false-knowledge','False knowledge package'],['allocation','Competing water requests'],['duplicate','Replay a message']];
const status=(text,error=false)=>{$('status').textContent=text;$('status').style.color=error?'#a33d26':'#566367';};
function stop(){state.running=false;clearInterval(timer);timer=null;}
function tick(){try{advance(state);render();}catch(e){stop();status(e.message,true);}}
function begin(){if(timer)return;state.running=true;timer=setInterval(tick,1000);render();}
const badge=(value)=>`<span class="status-tag ${['blocked','refused','rejected','disputed','quarantined'].includes(value)?'warn':['accepted','completed','verified'].includes(value)?'good':''}">${esc(value)}</span>`;
function renderNetwork(){
  $('network').innerHTML=SETTLEMENTS.map(name=>{const n=state.nodes[name],pending=n.tasks.filter(t=>t.status==='pending').length;return `<button type="button" class="node-card ${name===selected?'active':''}" data-select="${name}" aria-pressed="${name===selected}"><div class="node-top"><strong>${name}</strong><span class="status-tag"><span class="dot ${n.online?'':'off'}"></span>${n.online?'LINK READY':'BLACKOUT'}</span></div><p>${n.focus}</p><div class="node-metrics"><span><b>${n.stock.water}</b>Water L</span><span><b>${n.stock.energy}</b>Power kWh</span><span><b>${pending}</b>Tasks pending</span></div></button>`;}).join('');
  $('tabs').innerHTML=SETTLEMENTS.map(n=>`<button type="button" data-select="${n}" class="${n===selected?'active':''}" aria-pressed="${n===selected}">${n}</button>`).join('');
}
function renderResources(node){
  $('resources').innerHTML=Object.entries(node.stock).map(([kind,value])=>{const initial={water:100,oxygen:80,food:60,energy:50,battery:30,equipment:10,human_work:20,robot_work:20}[kind];const low=value<=RESERVES[kind];return `<div class="resource-item"><div class="resource-line"><span>${esc(kind.replaceAll('_',' '))}</span><span>${esc(value)} <small>${RESOURCE_UNITS[kind]}</small></span></div><div class="track" role="progressbar" aria-label="${esc(kind)} stock relative to initial amount" aria-valuenow="${Math.min(value,initial)}" aria-valuemin="0" aria-valuemax="${initial}"><div class="fill ${low?'low':''}" style="width:${Math.min(100,value/initial*100)}%"></div></div><small>Protected floor ${RESERVES[kind]} ${RESOURCE_UNITS[kind]}</small></div>`;}).join('');
}
function renderIntelligence(node){const r=recommend(node);$('recommendation').innerHTML=`<div class="insight"><strong>${esc(r.action)}</strong><p>${esc(r.why)}</p><small>Useful next measurement: ${esc(r.measurement)}</small></div>`;$('alerts').innerHTML=node.alerts.map(a=>`<div class="alert"><b>${esc(a.text)}</b><br>${esc(a.why)}</div>`).join('')||'<p class="fineprint">No unresolved alert in this browser state.</p>';}
function taskHtml(t){const decided=new Set(t.approvals.map(a=>a.role));const next=!decided.has(t.role)?t.role:t.risk==='high'&&!decided.has('safety-officer')?'safety-officer':null;const evidence=t.evidenceIds.map(id=>state.nodes[selected].evidence.find(e=>e.id===id));return `<article class="entry"><div class="entry-top"><h4>${esc(t.label)}</h4>${badge(t.status)}</div><p>${esc(t.why)}</p><p><b>Uncertainty:</b> ${esc(t.uncertainty)}</p><div class="meta">Evidence: ${esc(evidence.map(e=>e?`${e.id} (${e.status})`:id+' missing').join(', '))} · Required: ${esc(t.role)}${t.risk==='high'?' + safety officer':''}</div><div class="meta">Decisions: ${esc(t.approvals.map(a=>`${a.role} ${a.decision} at step ${a.step}`).join('; ')||'none')}</div>${t.status==='pending'&&next?`<div class="entry-actions"><button data-decision="approve" data-task="${t.id}" data-role="${next}">Approve as ${next}</button><button class="refuse" data-decision="refuse" data-task="${t.id}" data-role="${next}">Refuse</button></div>`:t.status==='approved'?`<div class="entry-actions"><button class="primary" data-act="${t.id}">Run simulated action</button></div>`:''}</article>`;}
function evidenceHtml(e){return `<article class="entry"><div class="entry-top"><h4>${esc(e.topic)} · ${esc(e.value)} ${esc(e.unit)}</h4>${badge(e.status)}</div><p>${esc(e.source)} · ${esc(e.settlement)} · step ${e.step} · ${e.simulated?'synthetic':'source unknown'}</p><div class="meta">Uncertainty: ${esc(e.uncertainty)} · Conflicts: ${esc(e.conflicts.join(', ')||'none')} · Supports: ${esc(e.supports.join(', ')||'none')} · ID ${esc(e.id)}</div></article>`;}
function memoryHtml(p){return `<article class="entry"><div class="entry-top"><h4>${esc(p.topic)} · ${esc(p.method)}</h4>${badge(p.status)}</div><p>${esc(p.reason)}</p><div class="meta">Origin ${esc(p.origin)} · version ${esc(p.version)} · ${esc(p.verification)} · evidence ${esc(p.evidenceIds.join(', ')||'none')}</div>${p.status==='quarantined'?`<div class="entry-actions"><button data-review="accept" data-package="${esc(p.id)}">Accept as verifier</button><button class="refuse" data-review="reject" data-package="${esc(p.id)}">Reject</button></div>`:''}</article>`;}
function renderDetails(){const n=state.nodes[selected];$('selected-title').textContent=selected;$('selected-focus').textContent=n.focus;$('step').textContent=state.step;$('run-state').textContent=state.running?'RUNNING':'PAUSED';renderResources(n);renderIntelligence(n);$('tasks').innerHTML=n.tasks.map(taskHtml).join('')||'<p class="fineprint">No tasks yet. Trigger an incident above to create one.</p>';$('evidence').innerHTML=n.evidence.map(evidenceHtml).join('')||'<p class="fineprint">No observations yet. Synthetic evidence appears after an incident.</p>';$('memory').innerHTML=n.memory.map(memoryHtml).join('')||'<p class="fineprint">No knowledge received. Try “Share tested repair,” then advance three steps.</p>';$('messages').innerHTML=state.messages.filter(m=>m.from===selected||m.to===selected).slice(0,12).map(m=>`<div class="entry"><div class="entry-top"><h4>${esc(m.from)} → ${esc(m.to)}</h4>${badge(m.status)}</div><p>${esc(m.kind)} · created step ${m.created} · due step ${m.due}</p><div class="meta">${esc(m.reason||'Sender is a simulation label, not a cryptographic identity in this browser demo.')} · ID ${esc(m.id)}</div></div>`).join('')||'<p class="fineprint">No messages yet. Choose a sharing or blackout scenario.</p>';$('history').innerHTML=state.events.slice(0,16).map(e=>`<div class="history-item"><strong>STEP ${e.step} · ${esc(e.settlement)} · ${esc(e.kind)}</strong><p>${esc(e.detail)}</p></div>`).join('')||'<p class="fineprint">The event record begins when you run a scenario.</p>';}
function render(){renderNetwork();renderDetails();}
$('scenarios').innerHTML=scenarioList.map(([id,label],i)=>`<button type="button" data-scenario="${id}"><b>${String(i+1).padStart(2,'0')}</b> ${label}</button>`).join('');
function resetSummaryDom(message){lastSummaryJson='';const pre=$('summary-json'),copyBtn=$('copy-summary'),note=$('summary-status');if(pre){pre.textContent='';pre.hidden=true;}if(copyBtn)copyBtn.disabled=true;if(note)note.textContent=message;}
function clearSummaryPreview(){summarySeq++;resetSummaryDom('Click export to generate the current browser snapshot.');}
async function exportSummary(){
  const seq=++summarySeq,pre=$('summary-json'),copyBtn=$('copy-summary'),note=$('summary-status');
  const formatEl=$('export-format');
  const format=formatEl?formatEl.value:'summary';
  const consentGranted=$('export-consent')?.checked===true;
  try{
    if(format!=='summary'&&format!=='pow'&&format!=='core'&&format!=='adversarial'&&format!=='benchmark'&&format!=='decision-matrix'&&format!=='mycelium-spore'&&format!=='neura-calibration'&&format!=='blackout-replay'&&format!=='human-intent-recommendation'&&format!=='colony-conservation'&&format!=='seed-robustness'&&format!=='fail-closed-guards'&&format!=='cooperative-cost-efficiency'&&format!=='event-ledger-window'&&format!=='evidence-conflict-lifecycle'&&format!=='task-approval-authority'&&format!=='queue-scheduling-delay'&&format!=='habitat-isolation-redaction'&&format!=='summary-validator-equivalence'&&format!=='multi-scenario-cascade'&&format!=='evidence-security-binding'&&format!=='copy-honesty-disclosure'&&format!=='export-summary-prior22-chain'&&format!=='step-associativity-oxygen'&&format!=='message-replay-prior24-chain')throw Error(`Unsupported export format: ${format||'empty'}.`);
    if(!globalThis.crypto?.subtle)throw Error('Summary export requires Web Crypto (HTTPS or localhost).');
    let exported,summaryLine;
    if(format==='adversarial'){
      exported=await buildMarsAdversarialBundle({consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString()});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schema} · ${exported.entries.length} seeds (${exported.seeds.join(', ')}) · unpaidOnly: true · pocketAccessed: false · sha256 ${exported.bundleDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='benchmark'){
      let raw=benchmarkRawText;
      if(!raw){
        const res=await fetch('./data/python-benchmark.json');
        if(seq!==summarySeq)return;
        if(!res.ok)throw Error(`Benchmark file HTTP ${res.status}`);
        raw=await res.text();
        if(seq!==summarySeq)return;
        benchmarkRawText=raw;
      }
      exported=await buildMarsBenchmarkSummaryPacket(raw,{consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString()});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schema} · ${exported.pairCount} paired runs · localOnly: true · liveExecution: false · pocketAccessed: false · sha256 ${exported.packetDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='decision-matrix'){
      exported=await buildMarsDecisionTraceMatrix({consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString()});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schema} · ${exported.summary.totalCases} safety traces · simulated: true · controlsHabitat: false · grantsAuthority: false · sha256 ${exported.matrixDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='mycelium-spore'){
      exported=await buildMarsMyceliumSporePacket(state,{consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),simulationId:`browser-seed-${state.seed}-step-${state.step}`});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · sol ${exported.solIndex} · ${exported.sporeCapsules.length} spore capsules · nonCommercial: true · readonlyContract: true · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='neura-calibration'){
      let raw=benchmarkRawText;
      if(!raw){
        const res=await fetch('./data/python-benchmark.json');
        if(seq!==summarySeq)return;
        if(!res.ok)throw Error(`Benchmark file HTTP ${res.status}`);
        raw=await res.text();
        if(seq!==summarySeq)return;
        benchmarkRawText=raw;
      }
      exported=await buildMarsNeuraCalibrationBundle(raw,{consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),seed:state.seed});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.sensorChannels.length} SI channels · ${exported.rankedAssumptions.length} ranked assumptions · nonCommercial: true · readonlyContract: true · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='blackout-replay'){
      let raw=benchmarkRawText;
      if(!raw){
        const res=await fetch('./data/python-benchmark.json');
        if(seq!==summarySeq)return;
        if(!res.ok)throw Error(`Benchmark file HTTP ${res.status}`);
        raw=await res.text();
        if(seq!==summarySeq)return;
        benchmarkRawText=raw;
      }
      exported=await buildMarsBlackoutReplayPacket(raw,{consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),seed:state.seed});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.replayTraces.length} replay guards · nonCommercial: true · readonlyContract: true · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='human-intent-recommendation'){
      exported=await buildMarsHumanIntentRecommendationPacket({consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),seed:state.seed});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.recommendationTraces.length} advisory traces · advisoryOnly: true · humanOverrideRequired: true · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='colony-conservation'){
      exported=await buildMarsColonyResourceConservationPacket({consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),seed:state.seed});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.colonyResourceCatalog.length} resources · ${exported.conservationTraces.length} conservation traces · nonCommercial: true · readonlyContract: true · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='seed-robustness'){
      let raw=benchmarkRawText;
      if(!raw){
        const res=await fetch('./data/python-benchmark.json');
        if(seq!==summarySeq)return;
        if(!res.ok)throw Error(`Benchmark file HTTP ${res.status}`);
        raw=await res.text();
        if(seq!==summarySeq)return;
        benchmarkRawText=raw;
      }
      exported=await buildMarsSeedRobustnessInvariantsPacket(raw,{consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString()});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.summary.totalPairsEvaluated} pairs · ${exported.prngDeterminism.seedCount} seeds · nonCommercial: true · readonlyContract: true · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='fail-closed-guards'){
      exported=await buildMarsFailClosedGuardRejectionPacket({consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),seed:state.seed});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.summary.totalGuards} fail-closed guards · zeroSilentStateMutations: true · nonCommercial: true · readonlyContract: true · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='cooperative-cost-efficiency'){
      let raw=benchmarkRawText;
      if(!raw){
        const res=await fetch('./data/python-benchmark.json');
        if(seq!==summarySeq)return;
        if(!res.ok)throw Error(`Benchmark file HTTP ${res.status}`);
        raw=await res.text();
        if(seq!==summarySeq)return;
        benchmarkRawText=raw;
      }
      exported=await buildMarsCooperativeCostEfficiencyPacket(raw,{consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString()});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.summary.totalPairsEvaluated} pairs · ${exported.tradeOffMatrix.length} trade-off cells · advisoryOnly: true · statisticalProofClaimed: false · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='event-ledger-window'){
      exported=await buildMarsEventLedgerWindowAndSequencePacket({consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),seed:state.seed});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.windowTrajectories.length} window regimes · maxEventsWindow: ${exported.maxEventsWindow} · zeroIdCollisions: true · nonCommercial: true · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='evidence-conflict-lifecycle'){
      let raw=benchmarkRawText;
      if(!raw){
        const res=await fetch('./data/python-benchmark.json');
        if(seq!==summarySeq)return;
        if(!res.ok)throw Error(`Benchmark file HTTP ${res.status}`);
        raw=await res.text();
        if(seq!==summarySeq)return;
        benchmarkRawText=raw;
      }
      exported=await buildMarsEvidenceConflictAndKnowledgeLifecyclePacket(raw,{consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),seed:state.seed});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.evidenceConflictProofs.length} conflict proofs · ${exported.knowledgeLifecycleTraces.length} lifecycle traces · advisoryOnly: true · statisticalProofClaimed: false · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='task-approval-authority'){
      exported=await buildMarsTaskApprovalAuthorityAndStateMachinePacket({consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),seed:state.seed});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.dualRoleCommutativity.length} commutativity proofs · ${exported.mixedVetoSupremacy.length} veto traces · ${exported.terminalStateIrreversibility.length} terminal proofs · advisoryOnly: true · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='queue-scheduling-delay'){
      let raw=benchmarkRawText;
      if(!raw){
        const res=await fetch('./data/python-benchmark.json');
        if(seq!==summarySeq)return;
        if(!res.ok)throw Error(`Benchmark file HTTP ${res.status}`);
        raw=await res.text();
        if(seq!==summarySeq)return;
        benchmarkRawText=raw;
      }
      exported=await buildMarsQueueSchedulingAndDelayHorizonPacket(raw,{consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),seed:state.seed});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.granularityEquivalenceProofs.length} granularity proofs · ${exported.benchmarkDelayHorizonLaw.pairCount} paired runs · advisoryOnly: true · statisticalProofClaimed: false · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='habitat-isolation-redaction'){
      exported=await buildMarsHabitatIsolationAndProjectionRedactionPacket({consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),seed:state.seed});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.crossHabitatIsolationMatrix.length} isolation proofs · ${exported.publicSummaryRedactionAudit.presentInInternalStateCount} internal fields stripped · advisoryOnly: true · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='summary-validator-equivalence'){
      let raw=benchmarkRawText;
      if(!raw){
        const res=await fetch('./data/python-benchmark.json');
        if(seq!==summarySeq)return;
        if(!res.ok)throw Error(`Benchmark file HTTP ${res.status}`);
        raw=await res.text();
        if(seq!==summarySeq)return;
        benchmarkRawText=raw;
      }
      let schemaRaw=schemaContractRawText;
      if(!schemaRaw){
        const sres=await fetch('./contract/meku.mars.sim-summary.v0.json');
        if(seq!==summarySeq)return;
        if(!sres.ok)throw Error(`Schema file HTTP ${sres.status}`);
        schemaRaw=await sres.text();
        if(seq!==summarySeq)return;
        schemaContractRawText=schemaRaw;
      }
      exported=await buildMarsSummaryValidatorRejectionAndCanonicalEquivalencePacket(raw,schemaRaw,{consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),seed:state.seed});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.validatorRejectionMatrix.distinctValidatorBranchesCovered} validator branches · ${exported.benchmarkAccountingAndMonotonicity.pairCount} paired runs · advisoryOnly: true · statisticalProofClaimed: false · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='multi-scenario-cascade'){
      exported=await buildMarsMultiScenarioCompositionAndCascadeInvariantsPacket({consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),seed:state.seed});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.alertPrecedenceLattice.totalCases} precedence cases · ${exported.outageSpanningCascadeTraces.cascadeCount} cascade traces · advisoryOnly: true · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='evidence-security-binding'){
      let raw=benchmarkRawText;
      if(!raw){
        const res=await fetch('./data/python-benchmark.json');
        if(seq!==summarySeq)return;
        if(!res.ok)throw Error(`Benchmark file HTTP ${res.status}`);
        raw=await res.text();
        if(seq!==summarySeq)return;
        benchmarkRawText=raw;
      }
      exported=await buildMarsEvidencePacketSecurityAndCrossContractBindingPacket(raw,{consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),seed:state.seed});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.controlGateAndPrototypePollutionMatrix.totalVectors} security vectors · ${exported.crossPacketCryptographicBinding.priorContractCount} bound contracts · statisticalProofClaimed: false · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='copy-honesty-disclosure'){
      exported=await buildMarsCopyHonestyAndSimulationDisclosureInvariantsPacket({consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),seed:state.seed});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.forbiddenClaimPolicy.familyCount} claim families · ${exported.adversarialProbeMatrix.totalProbes} adversarial probes · ${exported.immutableSurfaceAudit.boundFileCount} immutable files bound · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='export-summary-prior22-chain'){
      let raw=benchmarkRawText;
      if(!raw){
        const res=await fetch('./data/python-benchmark.json');
        if(seq!==summarySeq)return;
        if(!res.ok)throw Error(`Benchmark file HTTP ${res.status}`);
        raw=await res.text();
        if(seq!==summarySeq)return;
        benchmarkRawText=raw;
      }
      exported=await buildMarsExportSummaryBoundaryAndPrior22ChainAuditPacket(raw,{consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),seed:state.seed});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.reserveFloorBoundaryAudit.domainCount} reserve domains · ${exported.regimeDominanceMatrix.cellCount} regime cells · ${exported.prior22ContractChain.priorContractCount} bound contracts · statisticalProofClaimed: false · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='step-associativity-oxygen'){
      exported=await buildMarsStepAssociativityAndOxygenReserveMatrixPacket({consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),seed:state.seed});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.stepAssociativityMatrix.caseCount} associativity proofs · ${exported.stepAssociativityMatrix.invalidStepCount} invalid-step guards · ${exported.all12ScenarioTransitionMatrix.scenarioCount} scenario deltas · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else if(format==='message-replay-prior24-chain'){
      let raw=benchmarkRawText;
      if(!raw){
        const res=await fetch('./data/python-benchmark.json');
        if(seq!==summarySeq)return;
        if(!res.ok)throw Error(`Benchmark file HTTP ${res.status}`);
        raw=await res.text();
        if(seq!==summarySeq)return;
        benchmarkRawText=raw;
      }
      exported=await buildMarsMessageSeenReplayAndPrior24ChainAuditPacket(raw,{consentGranted,humanStopActive:false,sourceCommit:SOURCE_COMMIT,generatedAt:new Date().toISOString(),seed:state.seed});
      if(seq!==summarySeq)return;
      summaryLine=`Exported ${exported.schemaVersion} · ${exported.messageSeenReplayAndRejectionMatrix.rejectionCaseCount} replay rejections · ${exported.messageSeenReplayAndRejectionMatrix.shadowingCaseCount} shadowing traces · ${exported.prior24ContractChain.priorContractCount} bound contracts · statisticalProofClaimed: false · sha256 ${exported.contractDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
    }else{
      const doc=await publicSummary(state,{simulationId:`browser-seed-${state.seed}-step-${state.step}`,generatedAt:new Date().toISOString(),sourceCommit:SOURCE_COMMIT});
      if(seq!==summarySeq)return;
      if(doc.schema!=='meku.mars.sim-summary.v0'||doc.simulated!==true||doc.liveTelemetry!==false||doc.controlsHabitat!==false||!/^[0-9a-f]{64}$/.test(doc.evidenceDigest))throw Error('Invalid simulated summary payload.');
      exported=doc;
      summaryLine=`Exported ${doc.schema} · step ${doc.step} · ${doc.events.length} events · sha256 ${doc.evidenceDigest.slice(0,12)}… (simulated: true, liveTelemetry: false, controlsHabitat: false).`;
      if(format==='pow'){
        exported=await buildMarsPowEvidencePacket(doc,{consentGranted,humanStopActive:false});
        if(seq!==summarySeq)return;
        summaryLine=`Exported ${exported.schema} · step ${exported.step} · unpaidOnly: true · nonCommercial: true · liveWorkOrderDispatched: false · sha256 ${exported.packetDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
      }else if(format==='core'){
        exported=await buildMarsCoreSchedulePacket(doc,{consentGranted,humanStopActive:false});
        if(seq!==summarySeq)return;
        summaryLine=`Exported ${exported.schema} · step ${exported.step} · ${exported.scheduleItems.length} schedule items · localOnly: true · liveExecution: false · sha256 ${exported.packetDigest.slice(0,12)}… (synthetic only, no live telemetry).`;
      }
    }
    lastSummaryJson=JSON.stringify(exported,null,2);
    if(pre){pre.textContent=lastSummaryJson;pre.hidden=false;}
    if(copyBtn)copyBtn.disabled=false;
    if(note)note.textContent=summaryLine;
    status(`Simulated ${exported.schemaVersion||exported.schema} exported (read-only).`);
  }catch(err){
    if(seq!==summarySeq)return;
    const msg=err?.message||'Unknown export error.';
    resetSummaryDom(msg.startsWith('Summary export requires')?msg:'Summary export failed: '+msg);
    status(msg,true);
  }
}
async function copySummary(){
  const seq=summarySeq,text=lastSummaryJson,note=$('summary-status'),pre=$('summary-json');
  if(!text){if(note)note.textContent='Export the simulated summary JSON first.';return;}
  try{
    if(navigator.clipboard&&typeof navigator.clipboard.writeText==='function'){
      await navigator.clipboard.writeText(text);
      if(seq!==summarySeq)return;
      if(note)note.textContent='Copied simulated summary JSON to clipboard.';
      status('Simulated summary JSON copied.');
      return;
    }
  }catch(_err){
    if(seq!==summarySeq)return;
  }
  if(seq!==summarySeq)return;
  let ta=null,prevFocus=null,prevRanges=[];
  try{
    prevFocus=document.activeElement;
    const prevSel=window.getSelection&&window.getSelection();
    if(prevSel&&prevSel.rangeCount){
      for(let i=0;i<prevSel.rangeCount;i++)prevRanges.push(prevSel.getRangeAt(i).cloneRange());
    }
    ta=document.createElement('textarea');
    ta.value=text;
    ta.setAttribute('readonly','');
    ta.style.position='fixed';
    ta.style.top='0';
    ta.style.left='0';
    ta.style.opacity='0';
    document.body.appendChild(ta);
    ta.focus({preventScroll:true});
    ta.select();
    const ok=typeof document.execCommand==='function'&&document.execCommand('copy');
    if(ok){
      if(seq!==summarySeq)return;
      if(note)note.textContent='Copied simulated summary JSON to clipboard.';
      status('Simulated summary JSON copied.');
      return;
    }
  }catch(_err){
  }finally{
    if(ta&&ta.parentNode)ta.parentNode.removeChild(ta);
    try{
      const restoreSel=window.getSelection&&window.getSelection();
      if(restoreSel){
        restoreSel.removeAllRanges();
        for(const r of prevRanges)restoreSel.addRange(r);
      }
      if(prevFocus&&typeof prevFocus.focus==='function'&&prevFocus.isConnected!==false)prevFocus.focus({preventScroll:true});
    }catch(_restoreErr){}
  }
  if(seq!==summarySeq)return;
  let selectedForCopy=false;
  try{
    if(pre&&window.getSelection&&document.createRange){
      const sel=window.getSelection();
      if(sel){
        const range=document.createRange();
        range.selectNodeContents(pre);
        sel.removeAllRanges();
        sel.addRange(range);
        selectedForCopy=true;
      }
    }
  }catch(_err){}
  if(note)note.textContent=selectedForCopy?'Clipboard unavailable; JSON text selected for manual copy.':'Clipboard unavailable; copy JSON manually from the preview box.';
}
document.addEventListener('change',e=>{if(e.target?.id==='export-format'||e.target?.id==='export-consent')clearSummaryPreview();});
document.addEventListener('click',e=>{const el=e.target.closest('button');if(!el)return;try{if(el.dataset.select){selected=el.dataset.select;render();return;}if(el.dataset.action){if(el.dataset.action==='export-summary'){exportSummary();return;}if(el.dataset.action==='copy-summary'){copySummary();return;}switch(el.dataset.action){case 'start':begin();break;case 'pause':stop();render();break;case 'advance':tick();break;case 'reset':stop();state=createState(1);selected='ARES';clearSummaryPreview();render();break;}status(`${el.dataset.action} recorded in browser simulation.`);return;}if(el.dataset.scenario){scenario(state,el.dataset.scenario);render();status(`Scenario: ${scenarioList.find(x=>x[0]===el.dataset.scenario)[1]}. Inspect the records below.`);return;}if(el.dataset.decision){decide(state,selected,el.dataset.task,el.dataset.role,el.dataset.decision);render();status(`Simulated ${el.dataset.role} ${el.dataset.decision} recorded.`);return;}if(el.dataset.act){act(state,selected,el.dataset.act);render();status('Safety gate and simulated outcome recorded.');return;}if(el.dataset.review){review(state,selected,el.dataset.package,el.dataset.review);render();status('Simulated verifier decision recorded.');}}catch(err){status(err.message,true);}});
async function loadBenchmark(){try{const response=await fetch('./data/python-benchmark.json');if(!response.ok)throw Error(`Benchmark file HTTP ${response.status}`);benchmarkRawText=await response.text();const data=JSON.parse(benchmarkRawText);const names=[['transferable','Useful shared repair'],['unrelated','Unrelated knowledge'],['poisoned','Misleading signed note']];const delays=[...new Set(data.pairs.map(p=>p.condition.network_delay))].sort((a,b)=>a-b);const average=(rows,fn)=>rows.reduce((n,p)=>n+fn(p),0)/rows.length;$('experiment-cards').innerHTML=names.map(([key,label])=>{const rows=data.pairs.filter(p=>p.scenario===key&&p.condition.network_delay===delays[0]);const avg=average(rows,p=>p.fault_step_delta);return `<div class="experiment-card"><h3>${esc(label)}</h3><div class="big ${avg<0?'good':avg>0?'bad':''}">${avg>0?'+':''}${avg.toFixed(1)}</div><p>Mean detection-step change versus isolation, ${esc(rows.length)} fixed seeds at ${esc(delays[0])}-step message delay. ${avg<0?'Faster':avg>0?'Slower':'No difference'} in this scripted case. Longer delays appear below.</p></div>`;}).join('');$('benchmark-table').querySelector('tbody').innerHTML=names.flatMap(([key,label])=>delays.map(delay=>{const rows=data.pairs.filter(p=>p.scenario===key&&p.condition.network_delay===delay);const avg=fn=>average(rows,fn).toFixed(1);const delta=Number(avg(p=>p.fault_step_delta));return `<tr><td>${esc(label)} · delay ${esc(delay)}</td><td>${avg(p=>p.isolated.fault_step)}</td><td>${avg(p=>p.cooperative.fault_step)}</td><td class="${delta<0?'good':delta>0?'bad':''}">${delta>0?'+':''}${delta.toFixed(1)}</td><td>${avg(p=>p.cooperative.messages_sent)}</td></tr>`;})).join('');$('benchmark-source').textContent=`Source: ${data.source.method}, commit ${data.source.commit}. ${data.pairs.length} paired runs; results are precomputed Python simulation data, not live telemetry or statistical proof.`;}catch(err){$('experiment-cards').textContent='Benchmark data unavailable: '+err.message;}}
render();loadBenchmark();
