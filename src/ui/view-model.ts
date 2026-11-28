import type {
  AuditRecord,
  FindingRecord,
  JobRecord,
  MapRecord,
  PageIntelRecord,
  ScriptIntelRecord,
  ScriptRecord,
  Severity,
  SiteRecord,
  ThirdPartyKind,
} from '@/core/db';
import { isRelatedDomain } from '@/core/scope';
import {
  AUDIT_SEVERITY_ORDER,
  type AuditFinding,
  auditCsrfCandidates,
  auditOAuthRuntimeDom,
  type CsrfCandidate,
  extractStackHints,
  type StackHint,
} from '@/engine/audit';
import { diffSnapshots, type SiteSnapshotRecord, type SnapshotDiff } from '@/engine/diff';
import { buildTargetWordlist, type TargetWordlistResult } from '@/engine/export';
import {
  type ArchitectureGraph,
  type AttackGraphResult,
  buildArchitectureGraph,
  buildAttackGraph,
  extractInjectionSurface,
  type InjectionParamCandidate,
  mergeScriptIntel,
  type ScriptIntel,
} from '@/engine/intel';
import type { CustomRuleRecord } from '@/engine/rules';
import {
  type ObservedApiEvent,
  type ObservedWsEvent,
  observedEventsToEndpoints,
  type RuntimeDomEvent,
} from '@/engine/runtime';
import type { TriageRecord } from '@/engine/workspace';
import { combineSiteIntel } from '@/engine/zip/endpoints-report';
import { countBySeverity, sortFindings } from '@/engine/zip/findings-report';
import { fileName, hostOf } from './format';

export interface ScriptRow {
  job: JobRecord;
  name: string;
  host: string;
  size: number | null;
  thirdParty: boolean;
  /** Map jobs this script referenced. */
  maps: JobRecord[];
}

export interface MapRow {
  job: JobRecord;
  name: string;
  host: string;
  record: MapRecord | null;
}

/** Not-scanned scripts and maps of one third-party origin. */
export interface ThirdPartyGroup {
  origin: string;
  host: string;
  scripts: number;
  maps: number;
  kind: ThirdPartyKind;
  /** Same brand under another registrable domain (`airbnb.com` for `airbnb.com.tr`). */
  related: boolean;
}

/** An extra origin the user allowed for the site, with how many scripts came from it. */
export interface AllowedOrigin {
  origin: string;
  host: string;
  scripts: number;
}

export interface Stats {
  scripts: number;
  thirdParty: number;
  maps: number;
  files: number;
  /** Whether there is anything with content to put in a ZIP. */
  exportable: boolean;
}

export interface ViewModel {
  scripts: ScriptRow[];
  rawScripts: ScriptRecord[];
  maps: MapRow[];
  /** Most severe first. */
  findings: FindingRecord[];
  findingCounts: Record<Severity, number>;
  /** Extracted endpoints, routes, developer notes and static code sinks. */
  intel: ScriptIntel;
  /** Module dependency graph, SDKs and API data flows. */
  architecture: ArchitectureGraph;
  /** Correlated multi-step Attack Chains across all analysis layers. */
  attackGraph: AttackGraphResult;
  /** SSRF, Open Redirect, Host Header & IDOR parameter candidates. */
  injectionCandidates: InjectionParamCandidate[];
  /** Live state-changing endpoints lacking CSRF protection alongside weak SameSite cookies. */
  csrfCandidates: CsrfCandidate[];
  /** Target-contextual path vocabulary (`TARGET_WORDLIST.txt`). */
  wordlist: TargetWordlistResult;
  /** Parsed Next.js `__NEXT_DATA__` summaries per visited page. */
  pages: PageIntelRecord[];
  /** HTTP header, cookie and Web Storage audits per visited page. */
  audits: AuditRecord[];
  auditFindings: AuditFinding[];
  auditCounts: Record<Severity, number>;
  /** Passive server, runtime, cloud, database & build-OS hints. */
  stackHints: StackHint[];
  /** Version snapshots and latest diff. */
  snapshots: SiteSnapshotRecord[];
  diff: SnapshotDiff | null;
  /** Passive runtime API, opt-in DOM Guard & WebSocket events. */
  runtimeApi: ObservedApiEvent[];
  runtimeDom: RuntimeDomEvent[];
  runtimeWs: ObservedWsEvent[];
  /** User-defined custom regex rules (ReDoS-validated). */
  customRules: CustomRuleRecord[];
  /** Persistent Bug Bounty triage statuses & notes keyed by finding ID. */
  triageRecords: TriageRecord[];
  triageById: Map<string, TriageRecord>;
  endpointCount: number;
  hintCount: number;
  osintCount: number;
  auditCount: number;
  /** Scripts still waiting to be downloaded or scanned. */
  scanning: boolean;
  /** Related domains first, then by script count. */
  thirdParty: ThirdPartyGroup[];
  allowedOrigins: AllowedOrigin[];
  stats: Stats;
}

/** Turn raw IndexedDB records of one site into rows for the side panel. Pure. */
export function buildViewModel(
  jobs: readonly JobRecord[],
  scripts: readonly ScriptRecord[],
  maps: readonly MapRecord[],
  findings: readonly FindingRecord[] = [],
  site: Pick<SiteRecord, 'origin' | 'extraOrigins' | 'safeChecks' | 'discovery'> | null = null,
  intelRecords: readonly ScriptIntelRecord[] = [],
  pages: readonly PageIntelRecord[] = [],
  audits: readonly AuditRecord[] = [],
  snapshots: readonly SiteSnapshotRecord[] = [],
  runtimeApi: readonly ObservedApiEvent[] = [],
  runtimeDom: readonly RuntimeDomEvent[] = [],
  runtimeWs: readonly ObservedWsEvent[] = [],
  customRules: readonly CustomRuleRecord[] = [],
  triageRecords: readonly TriageRecord[] = [],
): ViewModel {
  const scriptByHash = new Map(scripts.map((s) => [s.hash, s]));
  const mapById = new Map(maps.map((m) => [m.id, m]));
  const mapJobsByParent = new Map<string, JobRecord[]>();
  for (const job of jobs) {
    if (job.kind !== 'map' || !job.parentHash) continue;
    const list = mapJobsByParent.get(job.parentHash) ?? [];
    list.push(job);
    mapJobsByParent.set(job.parentHash, list);
  }

  const byCreation = (a: JobRecord, b: JobRecord) =>
    a.createdAt - b.createdAt || a.url.localeCompare(b.url);
  const scriptRows: ScriptRow[] = jobs
    .filter((job) => job.kind === 'script')
    .map((job) => ({
      job,
      name: fileName(job.url),
      host: hostOf(job.url),
      size: job.hash ? (scriptByHash.get(job.hash)?.size ?? null) : null,
      thirdParty: job.skipReason === 'third-party',
      maps: job.hash ? (mapJobsByParent.get(job.hash) ?? []) : [],
    }))
    .sort((a, b) => Number(a.thirdParty) - Number(b.thirdParty) || byCreation(a.job, b.job));

  const mapRows: MapRow[] = jobs
    .filter((job) => job.kind === 'map')
    .sort(byCreation)
    .map((job) => ({
      job,
      name: fileName(job.url),
      host: hostOf(job.url),
      record: mapById.get(job.id) ?? null,
    }));

  const siteHost = site ? hostOf(site.origin) : '';
  const groups = new Map<string, ThirdPartyGroup>();
  for (const job of jobs) {
    if (job.state !== 'skipped' || job.skipReason !== 'third-party') continue;
    let origin: string;
    try {
      origin = new URL(job.url).origin;
    } catch {
      continue;
    }
    const host = hostOf(job.url);
    const group = groups.get(origin) ?? {
      origin,
      host,
      scripts: 0,
      maps: 0,
      kind: job.thirdParty ?? 'other',
      related:
        siteHost !== '' &&
        isRelatedDomain(new URL(site?.origin ?? origin).hostname, new URL(origin).hostname),
    };
    if (job.kind === 'script') group.scripts++;
    else group.maps++;
    groups.set(origin, group);
  }
  const thirdParty = [...groups.values()].sort(
    (a, b) =>
      Number(b.related) - Number(a.related) ||
      b.scripts - a.scripts ||
      a.host.localeCompare(b.host),
  );
  const allowedOrigins: AllowedOrigin[] = (site?.extraOrigins ?? []).map((origin) => ({
    origin,
    host: hostOf(origin),
    scripts: jobs.filter((job) => job.kind === 'script' && job.url.startsWith(`${origin}/`)).length,
  }));

  const files = maps.reduce((sum, map) => sum + map.withContent, 0);
  const staticIntel = combineSiteIntel(intelRecords, pages);
  const liveEndpoints = observedEventsToEndpoints(runtimeApi);
  const intel =
    liveEndpoints.length > 0
      ? mergeScriptIntel([
          staticIntel,
          { endpoints: liveEndpoints, routes: [], comments: [], sinks: [], truncated: false },
        ])
      : staticIntel;
  const architecture = buildArchitectureGraph(intel.modules ?? []);
  const sortedPages = [...pages].sort((a, b) => a.pageUrl.localeCompare(b.pageUrl));
  const sortedAudits = [...audits].sort((a, b) => a.pageUrl.localeCompare(b.pageUrl));
  const auditFindingsMap = new Map<string, AuditFinding>();
  for (const audit of sortedAudits) {
    for (const f of audit.findings) {
      if (!auditFindingsMap.has(f.id)) auditFindingsMap.set(f.id, f);
    }
  }
  for (const f of auditOAuthRuntimeDom(runtimeDom)) {
    if (!auditFindingsMap.has(f.id)) auditFindingsMap.set(f.id, f);
  }
  const csrfAudit = auditCsrfCandidates(runtimeApi, sortedAudits);
  for (const f of csrfAudit.findings) {
    if (!auditFindingsMap.has(f.id)) auditFindingsMap.set(f.id, f);
  }
  const injectionCandidates = extractInjectionSurface({
    endpoints: intel.endpoints,
    routes: intel.routes,
    runtimeApi,
  });
  const wordlist = buildTargetWordlist({
    origin: site?.origin ?? '',
    endpoints: intel.endpoints,
    routes: intel.routes,
    audits: sortedAudits,
    discovery: site?.discovery,
  });
  const auditFindings = [...auditFindingsMap.values()].sort(
    (a, b) =>
      AUDIT_SEVERITY_ORDER[b.severity] - AUDIT_SEVERITY_ORDER[a.severity] ||
      a.category.localeCompare(b.category) ||
      a.subject.localeCompare(b.subject),
  );
  const auditCounts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of auditFindings) auditCounts[f.severity]++;

  const sortedSnapshots = [...snapshots].sort((a, b) => a.createdAt - b.createdAt);
  const diff =
    sortedSnapshots.length >= 2
      ? diffSnapshots(
          sortedSnapshots[sortedSnapshots.length - 2]!,
          sortedSnapshots[sortedSnapshots.length - 1]!,
        )
      : null;

  const endpointCount = intel.endpoints.length + intel.routes.length;
  const hintCount =
    intel.sinks.length + sortedPages.reduce((sum, p) => sum + p.nextData.sensitive.length, 0);
  const osintCount = intel.osint?.length ?? 0;
  const stackHints = extractStackHints({ audits: sortedAudits, intel, architecture });
  const attackGraph = buildAttackGraph({
    origin: site?.origin ?? '',
    findings,
    sinks: intel.sinks,
    endpoints: intel.endpoints,
    audits: sortedAudits,
    safeChecks: site?.safeChecks,
    runtimeApi,
    runtimeWs,
  });
  return {
    scripts: scriptRows,
    rawScripts: [...scripts],
    maps: mapRows,
    findings: sortFindings(findings),
    findingCounts: countBySeverity(findings),
    intel,
    architecture,
    attackGraph,
    injectionCandidates,
    csrfCandidates: csrfAudit.candidates,
    wordlist,
    pages: sortedPages,
    audits: sortedAudits,
    auditFindings,
    auditCounts,
    stackHints,
    snapshots: sortedSnapshots,
    diff,
    runtimeApi: [...runtimeApi].sort((a, b) => b.lastSeen - a.lastSeen),
    runtimeDom: [...runtimeDom].sort((a, b) => b.lastSeen - a.lastSeen),
    runtimeWs: [...runtimeWs].sort((a, b) => b.lastSeen - a.lastSeen),
    customRules: [...customRules].sort((a, b) => b.createdAt - a.createdAt),
    triageRecords: [...triageRecords].sort((a, b) => b.updatedAt - a.updatedAt),
    triageById: new Map(triageRecords.map((r) => [r.id, r])),
    endpointCount,
    hintCount,
    osintCount,
    auditCount: auditFindings.length,
    thirdParty,
    allowedOrigins,
    scanning: jobs.some(
      (job) =>
        job.kind === 'script' &&
        (job.state === 'queued' ||
          job.state === 'fetching' ||
          job.state === 'fetched' ||
          job.state === 'scanning'),
    ),
    stats: {
      scripts: scriptRows.filter((row) => !row.thirdParty).length,
      thirdParty: scriptRows.filter((row) => row.thirdParty).length,
      maps: maps.length,
      files,
      exportable: files > 0,
    },
  };
}
