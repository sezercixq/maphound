import { useSignal } from '@preact/signals';
import { useEffect } from 'preact/hooks';
import { browser } from 'wxt/browser';
import { getPlaybook, type PlaybookId, SECURITY_PLAYBOOKS } from '@/engine/workspace';
import { ArchitectureView } from './components/Architecture';
import { AttackGraphView } from './components/AttackGraphView';
import { CodeHintsView } from './components/CodeHints';
import { CodeViewer } from './components/CodeViewer';
import { CustomRulesView } from './components/CustomRules';
import { DiffView } from './components/DiffView';
import { EndpointsView } from './components/Endpoints';
import { FindingList } from './components/Findings';
import { MapList, ScriptList } from './components/Lists';
import { OsintView } from './components/OsintView';
import { RepeaterView } from './components/RepeaterView';
import { SecurityAuditView } from './components/SecurityAudit';
import { SiteCard } from './components/SiteCard';
import { SourceSearchView } from './components/SourceSearch';
import { ThirdPartyOrigins } from './components/ThirdParty';
import { downloadSourcesZip } from './export-client';
import { type MessageKey, t } from './i18n';
import {
  activePlaybook,
  highConfidenceOnly,
  setPlaybook,
  setWorkspaceMode,
  site,
  startState,
  view,
  workspaceMeta,
  workspaceMode,
} from './state';
import type { Stats } from './view-model';

type TabId =
  | 'overview'
  | 'attack-graph'
  | 'endpoints'
  | 'hints'
  | 'architecture'
  | 'osint'
  | 'audit'
  | 'diff'
  | 'rules'
  | 'search';

const PLAYBOOK_LABELS: Record<PlaybookId, MessageKey> = {
  all: 'playbookAll',
  'bug-bounty': 'playbookBugBounty',
  'ctf-lab': 'playbookCtfLab',
  enterprise: 'playbookEnterprise',
};

function Logo() {
  return (
    <svg
      viewBox="0 0 24 24"
      class="size-6 text-emerald-400"
      fill="none"
      stroke="currentColor"
      stroke-width="1.8"
      aria-hidden="true"
    >
      <path
        d="M4 7l4-3 4 3 4-3 4 3v13l-4-3-4 3-4-3-4 3z"
        stroke-linejoin="round"
        class="text-zinc-600"
        stroke="currentColor"
      />
      <circle cx="12" cy="11.5" r="3.2" />
      <path d="M14.4 13.9L17 16.5" stroke-linecap="round" />
    </svg>
  );
}

function StatsRow({ stats }: { stats: Stats }) {
  const tiles: [string, number, string][] = [
    [t('statScripts'), stats.scripts, 'stat-scripts'],
    [t('statMaps'), stats.maps, 'stat-maps'],
    [t('statFiles'), stats.files, 'stat-files'],
    [t('statThirdParty'), stats.thirdParty, 'stat-third-party'],
  ];
  return (
    <div class="grid grid-cols-4 gap-1.5">
      {tiles.map(([label, value, id]) => (
        <div key={id} class="rounded-md border border-white/[0.06] bg-white/[0.02] px-2 py-1.5">
          <p class="font-mono text-[15px] leading-5 text-zinc-100 tabular-nums" data-testid={id}>
            {value}
          </p>
          <p class="truncate text-[10px] tracking-wide text-zinc-500 uppercase">{label}</p>
        </div>
      ))}
    </div>
  );
}

type ExportState =
  | { kind: 'idle' }
  | { kind: 'busy'; done: number; total: number }
  | { kind: 'done'; files: number }
  | { kind: 'error'; message: string };

function ExportBar({
  origin,
  exportable,
  isWorkspace,
}: {
  origin: string;
  exportable: boolean;
  isWorkspace: boolean;
}) {
  const state = useSignal<ExportState>({ kind: 'idle' });
  const includeSecrets = useSignal(false);
  const current = state.value;
  const run = async () => {
    state.value = { kind: 'busy', done: 0, total: 0 };
    try {
      const outcome = await downloadSourcesZip(
        origin,
        (done, total) => {
          state.value = { kind: 'busy', done, total };
        },
        includeSecrets.value,
        isWorkspace,
      );
      state.value = { kind: 'done', files: outcome.files };
    } catch (error) {
      state.value = {
        kind: 'error',
        message: error instanceof Error ? error.message : String(error),
      };
    }
  };
  return (
    <div class="sticky bottom-0 -mx-3 border-t border-white/[0.06] bg-[#0b0d11]/95 px-3 py-3 backdrop-blur">
      <label class="mb-2 flex cursor-pointer items-start gap-2 text-[11px] text-zinc-400">
        <input
          type="checkbox"
          data-testid="include-secrets"
          class="mt-0.5 accent-red-500"
          checked={includeSecrets.value}
          onChange={(event) => {
            includeSecrets.value = event.currentTarget.checked;
          }}
        />
        <span>
          {t('includeSecrets')}
          {includeSecrets.value && (
            <span class="block text-red-300">{t('includeSecretsWarning')}</span>
          )}
        </span>
      </label>
      <button
        type="button"
        data-testid="download-zip"
        disabled={!exportable || current.kind === 'busy'}
        onClick={() => void run()}
        class="flex w-full items-center justify-center gap-2 rounded-md bg-emerald-500 px-3 py-2 font-semibold text-zinc-950 transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:bg-zinc-800 disabled:text-zinc-500"
      >
        <svg viewBox="0 0 20 20" class="size-4" fill="currentColor" aria-hidden="true">
          <path d="M10 3a1 1 0 011 1v7.59l2.3-2.3a1 1 0 111.4 1.42l-4 4a1 1 0 01-1.4 0l-4-4a1 1 0 111.4-1.42L9 11.6V4a1 1 0 011-1zM4 15a1 1 0 011 1v1h10v-1a1 1 0 112 0v2a1 1 0 01-1 1H4a1 1 0 01-1-1v-2a1 1 0 011-1z" />
        </svg>
        {current.kind === 'busy' && current.total > 0
          ? t('downloadPreparing', current.done, current.total)
          : t('downloadZip')}
      </button>
      <p class="mt-1.5 text-center text-[11px] text-zinc-500" data-testid="download-status">
        {!exportable && current.kind === 'idle' && t('downloadNothing')}
        {current.kind === 'done' && (
          <span class="text-emerald-300">{t('downloadDone', current.files)}</span>
        )}
        {current.kind === 'error' && (
          <span class="text-red-300">{t('downloadFailed', current.message)}</span>
        )}
      </p>
    </div>
  );
}

function TabBar({
  active,
  onSelect,
  chainCount,
  endpointCount,
  hintCount,
  osintCount,
  auditCount,
  diffCount,
  rulesCount,
  recommendedTabs,
}: {
  active: TabId;
  onSelect: (tab: TabId) => void;
  chainCount: number;
  endpointCount: number;
  hintCount: number;
  osintCount: number;
  auditCount: number;
  diffCount: number;
  rulesCount: number;
  recommendedTabs: readonly string[];
}) {
  const tabs: { id: TabId; label: MessageKey; count?: number; isDiff?: boolean }[] = [
    { id: 'overview', label: 'tabOverview' },
    { id: 'attack-graph', label: 'tabAttackGraph', count: chainCount },
    { id: 'endpoints', label: 'tabEndpoints', count: endpointCount },
    { id: 'hints', label: 'tabHints', count: hintCount },
    { id: 'architecture', label: 'tabArchitecture' },
    { id: 'osint', label: 'tabOsint', count: osintCount },
    { id: 'audit', label: 'tabAudit', count: auditCount },
    { id: 'diff', label: 'tabDiff', count: diffCount, isDiff: true },
    { id: 'rules', label: 'tabRules', count: rulesCount },
    { id: 'search', label: 'tabSearch' },
  ];
  return (
    <div
      role="tablist"
      data-testid="panel-tabs"
      class="flex flex-wrap gap-1 rounded-lg border border-white/[0.06] bg-white/[0.02] p-1"
    >
      {tabs.map((tab) => {
        const selected = active === tab.id;
        const dimmed = recommendedTabs.length > 0 && !recommendedTabs.includes(tab.id);
        return (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={selected}
            data-testid={`tab-${tab.id}`}
            onClick={() => onSelect(tab.id)}
            class={`flex flex-1 basis-[calc(25%-4px)] items-center justify-center gap-1 rounded-md px-1.5 py-1 text-[11px] font-medium transition-colors ${
              selected
                ? 'bg-emerald-500/15 text-emerald-300'
                : dimmed
                  ? 'text-zinc-600 hover:bg-white/[0.04] hover:text-zinc-300'
                  : 'text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200'
            }`}
          >
            <span class="truncate">{t(tab.label)}</span>
            {tab.count !== undefined && tab.count > 0 && (
              <span
                data-testid={tab.isDiff ? 'diff-badge' : undefined}
                class={`rounded px-1 font-mono text-[9px] tabular-nums ${
                  tab.isDiff
                    ? 'bg-amber-400/20 text-amber-200'
                    : selected
                      ? 'bg-emerald-500/20 text-emerald-200'
                      : 'bg-zinc-800 text-zinc-400'
                }`}
              >
                {tab.isDiff ? `+${tab.count}` : tab.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export function App() {
  useEffect(() => startState(), []);
  const activeTab = useSignal<TabId>('overview');
  const enabled = site.value;
  const model = view.value;
  return (
    <div class="flex min-h-screen flex-col gap-4 px-3 pt-3">
      <header class="flex items-center gap-2.5">
        <Logo />
        <div class="min-w-0 flex-1">
          <h1 class="text-[15px] leading-5 font-semibold tracking-tight text-zinc-100">MapHound</h1>
          <p class="text-[11px] text-zinc-500">{t('tagline')}</p>
        </div>
        {enabled && (
          <button
            type="button"
            data-testid="open-workbench"
            onClick={() => {
              const url = browser.runtime.getURL(
                `/workbench.html?origin=${encodeURIComponent(enabled.origin)}`,
              );
              void browser.tabs.create({ url });
            }}
            class="shrink-0 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 text-[10.5px] font-medium text-emerald-300 hover:bg-emerald-500/20"
          >
            {t('openWorkbenchBtn')}
          </button>
        )}
      </header>
      <SiteCard />
      {enabled && (
        <>
          <div
            data-testid="workspace-switcher"
            class="flex items-center gap-1 rounded-lg border border-white/[0.06] bg-white/[0.02] p-1 text-[11px]"
          >
            <button
              type="button"
              data-testid="workspace-mode-page"
              onClick={() => setWorkspaceMode('page')}
              class={`flex-1 rounded-md px-2 py-1 font-medium transition-colors ${
                workspaceMode.value === 'page'
                  ? 'bg-emerald-500/15 text-emerald-300'
                  : 'text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200'
              }`}
            >
              {t('workspaceActivePage')}
            </button>
            <button
              type="button"
              data-testid="workspace-mode-target"
              onClick={() => setWorkspaceMode('workspace')}
              class={`flex-1 truncate rounded-md px-2 py-1 font-medium transition-colors ${
                workspaceMode.value === 'workspace'
                  ? 'bg-emerald-500/15 text-emerald-300'
                  : 'text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200'
              }`}
            >
              {t(
                'workspaceUnifiedLabel',
                workspaceMeta.value.domain || enabled.origin,
                workspaceMeta.value.pageCount || 1,
              )}
            </button>
          </div>
          <div
            data-testid="playbook-bar"
            class="flex flex-wrap gap-1 rounded-lg border border-white/[0.06] bg-white/[0.02] p-1 text-[10px]"
          >
            {SECURITY_PLAYBOOKS.map((pb) => (
              <button
                key={pb.id}
                type="button"
                data-testid={`playbook-${pb.id}`}
                onClick={() => {
                  setPlaybook(pb.id);
                  activeTab.value = pb.defaultTab as TabId;
                }}
                class={`flex-1 rounded px-1.5 py-0.5 font-medium transition-colors ${
                  activePlaybook.value === pb.id
                    ? 'bg-emerald-500/20 text-emerald-300'
                    : 'text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-200'
                }`}
              >
                {t(PLAYBOOK_LABELS[pb.id])}
              </button>
            ))}
          </div>
          <div class="flex items-center justify-between gap-2 px-0.5">
            <label class="flex cursor-pointer items-center gap-1.5 text-[10.5px] text-zinc-400 hover:text-zinc-200">
              <input
                type="checkbox"
                data-testid="high-confidence-toggle"
                checked={highConfidenceOnly.value}
                onChange={(e) => {
                  highConfidenceOnly.value = e.currentTarget.checked;
                }}
                class="accent-emerald-500"
              />
              {t('highConfidenceFilter')}
            </label>
          </div>
          <StatsRow stats={model.stats} />
          <TabBar
            active={activeTab.value}
            onSelect={(tab) => {
              activeTab.value = tab;
            }}
            chainCount={model.attackGraph.chains.length}
            endpointCount={model.endpointCount}
            hintCount={model.hintCount}
            osintCount={model.osintCount}
            auditCount={model.auditCount}
            diffCount={model.diff?.hasChanges ? model.diff.totalChanges : 0}
            rulesCount={model.customRules.filter((r) => r.enabled).length}
            recommendedTabs={getPlaybook(activePlaybook.value).recommendedTabs}
          />
          {activeTab.value === 'attack-graph' && (
            <div class="space-y-4">
              <AttackGraphView graph={model.attackGraph} origin={enabled.origin} />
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
            </div>
          )}
          {activeTab.value === 'overview' && (
            <>
              <FindingList
                findings={model.findings}
                counts={model.findingCounts}
                scanning={model.scanning}
                origin={enabled.origin}
                triageRecords={model.triageRecords}
                triageById={model.triageById}
              />
              <ThirdPartyOrigins
                siteOrigin={enabled.origin}
                groups={model.thirdParty}
                allowed={model.allowedOrigins}
              />
              <ScriptList rows={model.scripts} />
              <MapList rows={model.maps} />
            </>
          )}
          {activeTab.value === 'endpoints' && (
            <EndpointsView
              intel={model.intel}
              runtimeApi={model.runtimeApi}
              injectionCandidates={model.injectionCandidates}
              onOpenRepeater={() => {
                activeTab.value = 'attack-graph';
              }}
              origin={enabled.origin}
            />
          )}
          {activeTab.value === 'hints' && (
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
          )}
          {activeTab.value === 'architecture' && (
            <ArchitectureView graph={model.architecture} origin={enabled.origin} />
          )}
          {activeTab.value === 'osint' && (
            <OsintView
              hits={model.intel.osint ?? []}
              discovery={enabled.discovery}
              origin={enabled.origin}
            />
          )}
          {activeTab.value === 'audit' && (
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
          )}
          {activeTab.value === 'diff' && (
            <DiffView snapshots={model.snapshots} diff={model.diff} origin={enabled.origin} />
          )}
          {activeTab.value === 'rules' && <CustomRulesView rules={model.customRules} />}
          {activeTab.value === 'search' && (
            <SourceSearchView origin={enabled.origin} hasMaps={model.stats.files > 0} />
          )}
          <div class="flex-1" />
          <ExportBar
            origin={enabled.origin}
            exportable={model.stats.exportable}
            isWorkspace={workspaceMode.value === 'workspace'}
          />
        </>
      )}
      <CodeViewer />
    </div>
  );
}
