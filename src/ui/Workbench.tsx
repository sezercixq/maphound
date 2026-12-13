import { useEffect } from 'preact/hooks';
import { buildStandaloneHtmlReport } from '@/engine/export';
import { type PlaybookId, SECURITY_PLAYBOOKS } from '@/engine/workspace';
import { TopologyGraph } from '@/entrypoints/workbench/TopologyGraph';
import { AttackGraphView } from './components/AttackGraphView';
import { CodeHintsView } from './components/CodeHints';
import { CodeViewer } from './components/CodeViewer';
import { EndpointsView } from './components/Endpoints';
import { FindingList } from './components/Findings';
import { RepeaterView } from './components/RepeaterView';
import { SecurityAuditView } from './components/SecurityAudit';
import { downloadSourcesZip, saveBlob } from './export-client';
import { type MessageKey, t } from './i18n';
import {
  activePlaybook,
  setPlaybook,
  setWorkspaceMode,
  site,
  sites,
  startState,
  useManualOrigin,
  view,
  workspaceMeta,
  workspaceMode,
} from './state';

const PLAYBOOK_LABELS: Record<PlaybookId, MessageKey> = {
  all: 'playbookAll',
  'bug-bounty': 'playbookBugBounty',
  'ctf-lab': 'playbookCtfLab',
  enterprise: 'playbookEnterprise',
};

export function Workbench() {
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const initialOrigin = params.get('origin');
    if (initialOrigin) useManualOrigin(initialOrigin);
    return startState();
  }, []);

  const enabled = site.value;
  const model = view.value;

  const exportHtml = () => {
    if (!enabled) return;
    const html = buildStandaloneHtmlReport({
      origin: enabled.origin,
      generator: 'MapHound 1.0.0',
      exportedAt: new Date().toISOString(),
      findings: model.findings,
      sinks: model.intel.sinks,
      endpoints: model.intel.endpoints,
      audits: model.audits,
      attackGraph: model.attackGraph,
    });
    saveBlob(new Blob([html], { type: 'text/html' }), 'REPORT.html');
  };

  return (
    <div class="min-h-screen bg-[#0b0d11] text-zinc-100" data-testid="workbench-root">
      <header class="sticky top-0 z-20 border-b border-white/[0.06] bg-[#0b0d11]/95 px-6 py-3 backdrop-blur">
        <div class="mx-auto flex max-w-7xl flex-wrap items-center gap-3">
          <div class="flex items-center gap-2">
            <span class="rounded bg-emerald-500/15 px-2 py-0.5 font-mono text-[11px] font-bold text-emerald-300">
              v1.3.1
            </span>
            <h1 class="text-[16px] font-semibold tracking-tight text-zinc-100">
              MapHound Security Workbench
            </h1>
          </div>

          <select
            data-testid="workbench-site-select"
            value={enabled?.origin ?? ''}
            onChange={(e) => {
              if (e.currentTarget.value) useManualOrigin(e.currentTarget.value);
            }}
            class="rounded-md border border-white/[0.08] bg-black/40 px-2.5 py-1 font-mono text-[12px] text-zinc-200 outline-none"
          >
            {sites.value.length === 0 && <option value="">No enabled sites</option>}
            {sites.value.map((s) => (
              <option key={s.origin} value={s.origin} class="bg-zinc-950">
                {s.origin}
              </option>
            ))}
          </select>

          {enabled && (
            <div class="flex items-center gap-1 rounded-md border border-white/[0.08] bg-white/[0.02] p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setWorkspaceMode('page')}
                class={`rounded px-2 py-0.5 ${workspaceMode.value === 'page' ? 'bg-emerald-500/20 text-emerald-300' : 'text-zinc-400'}`}
              >
                {t('workspaceActivePage')}
              </button>
              <button
                type="button"
                onClick={() => setWorkspaceMode('workspace')}
                class={`rounded px-2 py-0.5 ${workspaceMode.value === 'workspace' ? 'bg-emerald-500/20 text-emerald-300' : 'text-zinc-400'}`}
              >
                {t(
                  'workspaceUnifiedLabel',
                  workspaceMeta.value.domain || enabled.origin,
                  workspaceMeta.value.pageCount || 1,
                )}
              </button>
            </div>
          )}

          <div class="flex items-center gap-1 rounded-md border border-white/[0.08] bg-white/[0.02] p-0.5 text-[11px]">
            {SECURITY_PLAYBOOKS.map((pb) => (
              <button
                key={pb.id}
                type="button"
                data-testid={`workbench-playbook-${pb.id}`}
                onClick={() => setPlaybook(pb.id)}
                class={`rounded px-2 py-0.5 ${activePlaybook.value === pb.id ? 'bg-emerald-500/20 text-emerald-300' : 'text-zinc-400 hover:text-zinc-200'}`}
              >
                {t(PLAYBOOK_LABELS[pb.id])}
              </button>
            ))}
          </div>

          {enabled && (
            <div class="ml-auto flex items-center gap-2">
              <button
                type="button"
                data-testid="workbench-export-wordlist"
                onClick={() =>
                  saveBlob(
                    new Blob([model.wordlist.text], { type: 'text/plain;charset=utf-8' }),
                    'TARGET_WORDLIST.txt',
                  )
                }
                class="rounded-md border border-white/[0.1] bg-white/[0.04] px-2.5 py-1 text-[11px] font-medium text-zinc-200 hover:bg-white/[0.1]"
              >
                {t('exportWordlistBtn')}
              </button>
              <button
                type="button"
                data-testid="workbench-export-html"
                onClick={exportHtml}
                class="rounded-md border border-emerald-500/30 bg-emerald-500/15 px-3 py-1 text-[11.5px] font-medium text-emerald-300 hover:bg-emerald-500/25"
              >
                {t('exportHtmlReportBtn')}
              </button>
              <button
                type="button"
                onClick={() =>
                  void downloadSourcesZip(
                    enabled.origin,
                    () => {},
                    false,
                    workspaceMode.value === 'workspace',
                  )
                }
                disabled={!model.stats.exportable}
                class="rounded-md bg-emerald-500 px-3 py-1 text-[11.5px] font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-40"
              >
                {t('downloadZip')}
              </button>
            </div>
          )}
        </div>
      </header>

      <main class="mx-auto max-w-7xl p-6">
        {!enabled ? (
          <p class="text-[13px] text-zinc-400">
            Enable a site in the MapHound side panel to inspect it in the full-page Security
            Workbench.
          </p>
        ) : (
          <div class="space-y-6">
            <TopologyGraph
              input={{
                origin: enabled.origin,
                scripts: model.rawScripts,
                endpoints: model.intel.endpoints,
                osint: model.intel.osint ?? [],
                findings: model.findings,
                sinks: model.intel.sinks,
                attackGraph: model.attackGraph,
                runtimeApi: model.runtimeApi,
                runtimeWs: model.runtimeWs,
              }}
            />
            <div class="grid gap-6 lg:grid-cols-2">
              <div class="space-y-6">
                <AttackGraphView graph={model.attackGraph} origin={enabled.origin} />
                <FindingList
                  findings={model.findings}
                  counts={model.findingCounts}
                  scanning={model.scanning}
                  origin={enabled.origin}
                  triageRecords={model.triageRecords}
                  triageById={model.triageById}
                />
                <EndpointsView
                  intel={model.intel}
                  runtimeApi={model.runtimeApi}
                  injectionCandidates={model.injectionCandidates}
                  origin={enabled.origin}
                />
              </div>

              <div class="space-y-6">
                <RepeaterView
                  origin={enabled.origin}
                  endpoints={model.intel.endpoints}
                  routes={model.intel.routes}
                  runtimeApi={model.runtimeApi}
                  discovery={enabled.discovery}
                  injectionCandidates={model.injectionCandidates}
                  wordlistPaths={model.wordlist.paths}
                  programScope={enabled.settings.programScope}
                />
                <CodeHintsView
                  sinks={model.intel.sinks}
                  pages={model.pages}
                  runtimeDom={model.runtimeDom}
                  runtimeWs={model.runtimeWs}
                  runtimeGuard={Boolean(enabled.settings.runtimeGuard)}
                  origin={enabled.origin}
                  triageRecords={model.triageRecords}
                  triageById={model.triageById}
                />
                <SecurityAuditView
                  audits={model.audits}
                  findings={model.auditFindings}
                  counts={model.auditCounts}
                  stackHints={model.stackHints}
                  safeChecks={enabled.safeChecks}
                  origin={enabled.origin}
                  secretFindings={model.findings}
                  sinks={model.intel.sinks}
                  endpoints={model.intel.endpoints}
                  runtimeApi={model.runtimeApi}
                  csrfCandidates={model.csrfCandidates}
                  localLlm={enabled.settings.localLlm}
                  triageRecords={model.triageRecords}
                  triageById={model.triageById}
                />
              </div>
            </div>
          </div>
        )}
      </main>
      <CodeViewer />
    </div>
  );
}
