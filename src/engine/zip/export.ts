import { Zip, ZipDeflate } from 'fflate';
import type {
  AuditRecord,
  FindingRecord,
  JobRecord,
  MapRecord,
  PageIntelRecord,
  ScriptIntelRecord,
  ScriptRecord,
  SiteRecord,
} from '@/core/db';
import {
  auditMarkdown,
  discoveryMarkdownLines,
  extractStackHints,
  stackHintsMarkdownLines,
} from '@/engine/audit';
import { diffMarkdown, diffSnapshots, type SiteSnapshotRecord } from '@/engine/diff';
import {
  buildAiContextBundle,
  buildNucleiTemplateYaml,
  buildStandaloneHtmlReport,
  buildTargetWordlist,
  buildTopologySvg,
  openApiJson,
  sarifJson,
  sessionHarJson,
} from '@/engine/export';
import {
  architectureMarkdown,
  buildArchitectureGraph,
  buildAttackGraph,
  osintMarkdown,
} from '@/engine/intel';
import type { ObservedApiEvent, RuntimeDomEvent } from '@/engine/runtime';
import { parseSourceMap, rebuildSourceTree } from '@/engine/sourcemap';
import { PathAllocator, sanitizeSegment } from '@/engine/sourcemap/sanitize-path';
import { generateTriageReportMarkdown, type TriageRecord } from '@/engine/workspace';
import { combineSiteIntel, endpointsMarkdown } from './endpoints-report';
import { countBySeverity, findingsJson, findingsMarkdown } from './findings-report';

export interface ExportSource {
  site: Pick<SiteRecord, 'origin' | 'scope' | 'discovery'>;
  maps: readonly MapRecord[];
  scripts: readonly ScriptRecord[];
  jobs: readonly JobRecord[];
  findings?: readonly FindingRecord[];
  intel?: readonly ScriptIntelRecord[];
  pages?: readonly PageIntelRecord[];
  audits?: readonly AuditRecord[];
  snapshots?: readonly SiteSnapshotRecord[];
  runtimeApi?: readonly ObservedApiEvent[];
  runtimeDom?: readonly RuntimeDomEvent[];
  triage?: readonly TriageRecord[];
  workspace?: { domain: string; origins: string[]; visitedPages: string[] };
  readBlob(hash: string): Promise<Blob | undefined>;
}

export interface ExportProgress {
  done: number;
  total: number;
  /** Map currently being packed. */
  url?: string;
}

export interface ExportOptions {
  /** e.g. `MapHound 0.1.0`, recorded in manifest.json. */
  generator: string;
  now?: Date;
  /** Receives the ZIP as it is produced; `final` marks the last chunk. */
  onData(chunk: Uint8Array, final: boolean): void;
  onProgress?(progress: ExportProgress): void;
  signal?: AbortSignal;
  level?: 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9;
  /** Put raw secret values into findings.json (off by default). */
  includeSecrets?: boolean;
}

export interface ExportStats {
  maps: number;
  files: number;
  bytes: number;
  skippedMaps: number;
  findings: number;
}

interface ManifestMap {
  url: string;
  sha256: string;
  via?: string;
  folder: string | null;
  files: number;
  filesWithContent: number;
  vendorFiles: number;
  missingContent: string[];
  partial: boolean;
  partialReasons: string[];
  error?: string;
}

/** `maphound-example.com-2026-11-20.zip` */
export function exportFileName(origin: string, now: Date = new Date()): string {
  const host = sanitizeSegment(new URL(origin).host) || 'site';
  return `maphound-${host}-${now.toISOString().slice(0, 10)}.zip`;
}

function scriptUrlFor(map: MapRecord, scripts: Map<string, ScriptRecord>): string {
  const url = scripts.get(map.scriptHash)?.urls[0];
  return url ?? map.url.replace(/#inline-map$/, '');
}

/** `source/<host>/<script>` folder for a map, unique within the archive. */
function folderFor(scriptUrl: string, folders: PathAllocator): string {
  let host = 'unknown-host';
  let name = 'script';
  try {
    const url = new URL(scriptUrl);
    host = sanitizeSegment(url.host) || host;
    name = sanitizeSegment(url.pathname.split('/').filter(Boolean).pop() ?? '') || 'index';
  } catch {
    // keep defaults
  }
  return folders.allocate(`${host}/${name}`);
}

/**
 * Stream a ZIP of every rebuilt source tree of a site:
 *
 *     manifest.json
 *     FINDINGS.md                         report, secrets always masked
 *     findings.json                       machine-readable, raw values only if opted in
 *     source/<host>/<script>/src/...      first-party files
 *     source/<host>/<script>/_vendor/...  node_modules and ignoreList files
 *
 * Contents come from the map blobs in IndexedDB and are rebuilt with the same deterministic
 * code that produced the stored index. Every entry name is built from sanitized segments.
 */
export async function exportSourceZip(
  source: ExportSource,
  options: ExportOptions,
): Promise<ExportStats> {
  const now = options.now ?? new Date();
  const level = options.level ?? 6;
  const scripts = new Map(source.scripts.map((script) => [script.hash, script]));
  const maps = [...source.maps].sort((a, b) => a.url.localeCompare(b.url));
  const folders = new PathAllocator();
  const stats: ExportStats = {
    maps: 0,
    files: 0,
    bytes: 0,
    skippedMaps: 0,
    findings: source.findings?.length ?? 0,
  };
  const encoder = new TextEncoder();

  let failure: Error | null = null;
  let finished!: () => void;
  const done = new Promise<void>((resolve) => {
    finished = resolve;
  });
  const zip = new Zip((error, chunk, final) => {
    if (error) {
      failure = error;
      finished();
      return;
    }
    options.onData(chunk, final);
    if (final) finished();
  });
  const add = (name: string, data: Uint8Array) => {
    const entry = new ZipDeflate(name, { level });
    entry.mtime = now;
    zip.add(entry);
    entry.push(data, true);
  };

  const manifestMaps: ManifestMap[] = [];
  const manifestScripts = new Map<
    string,
    { url: string; urls: string[]; sha256: string; size: number; maps: ManifestMap[] }
  >();

  for (const [index, map] of maps.entries()) {
    if (options.signal?.aborted) throw options.signal.reason ?? new Error('export aborted');
    options.onProgress?.({ done: index, total: maps.length, url: map.url });
    const entry: ManifestMap = {
      url: map.url,
      sha256: map.hash,
      via: map.via,
      folder: null,
      files: 0,
      filesWithContent: 0,
      vendorFiles: 0,
      missingContent: [],
      partial: map.partial,
      partialReasons: map.partialReasons,
    };
    manifestMaps.push(entry);

    const scriptUrl = scriptUrlFor(map, scripts);
    const script = scripts.get(map.scriptHash);
    const scriptEntry = manifestScripts.get(map.scriptHash) ?? {
      url: scriptUrl,
      urls: script?.urls ?? [scriptUrl],
      sha256: map.scriptHash,
      size: script?.size ?? 0,
      maps: [],
    };
    scriptEntry.maps.push(entry);
    manifestScripts.set(map.scriptHash, scriptEntry);

    const blob = await source.readBlob(map.hash);
    if (!blob) {
      entry.error = 'map blob missing';
      stats.skippedMaps++;
      continue;
    }
    let rebuilt: ReturnType<typeof rebuildSourceTree>;
    try {
      rebuilt = rebuildSourceTree(parseSourceMap(await blob.text()), { includeContent: true });
    } catch (error) {
      entry.error = error instanceof Error ? error.message : String(error);
      stats.skippedMaps++;
      continue;
    }
    if (rebuilt.withContent === 0) {
      entry.files = rebuilt.files.length;
      entry.missingContent = rebuilt.files.map((file) => file.path);
      continue;
    }

    const folder = folderFor(scriptUrl, folders);
    entry.folder = `source/${folder}`;
    entry.files = rebuilt.files.length;
    entry.vendorFiles = rebuilt.vendorCount;
    entry.partial = rebuilt.partial;
    entry.partialReasons = rebuilt.partialReasons;
    for (const file of rebuilt.files) {
      if (file.content === undefined) {
        entry.missingContent.push(file.path);
        continue;
      }
      const data = encoder.encode(file.content);
      add(`source/${folder}/${file.path}`, data);
      entry.filesWithContent++;
      stats.files++;
      stats.bytes += data.byteLength;
    }
    stats.maps++;
  }
  options.onProgress?.({ done: maps.length, total: maps.length });

  const notScanned = source.jobs
    .filter((job) => job.state === 'skipped' || job.state === 'failed')
    .map((job) => ({
      url: job.url,
      kind: job.kind,
      reason: job.state === 'failed' ? `failed: ${job.error ?? 'unknown error'}` : job.skipReason,
      ...(job.thirdParty ? { thirdParty: job.thirdParty } : {}),
    }));

  const mergedIntel = combineSiteIntel(source.intel ?? [], source.pages ?? []);
  const archGraph = buildArchitectureGraph(mergedIntel.modules ?? []);
  const stackHints = extractStackHints({
    audits: source.audits ?? [],
    intel: mergedIntel,
    architecture: archGraph,
  });
  const stackMdLines = stackHintsMarkdownLines(stackHints);
  const discoveryMdLines = discoveryMarkdownLines(source.site.discovery);
  const sortedSnapshots = [...(source.snapshots ?? [])].sort((a, b) => a.createdAt - b.createdAt);
  const latestDiff =
    sortedSnapshots.length >= 2
      ? diffSnapshots(
          sortedSnapshots[sortedSnapshots.length - 2]!,
          sortedSnapshots[sortedSnapshots.length - 1]!,
        )
      : null;
  const allAuditFindings = (source.audits ?? []).flatMap((a) => a.findings);
  const auditFindingsCount = allAuditFindings.length;
  const confirmedTriage = (source.triage ?? []).filter((r) => r.status === 'confirmed');

  const manifest = {
    generator: options.generator,
    exportedAt: now.toISOString(),
    site: { origin: source.site.origin, scope: source.site.scope },
    ...(source.workspace ? { workspace: source.workspace } : {}),
    summary: {
      scripts: manifestScripts.size,
      maps: maps.length,
      mapsExported: stats.maps,
      files: stats.files,
      bytes: stats.bytes,
      findings: { total: stats.findings, bySeverity: countBySeverity(source.findings ?? []) },
      endpoints: mergedIntel.endpoints.length,
      routes: mergedIntel.routes.length,
      sinks: mergedIntel.sinks.length,
      modules: archGraph.nodes.length,
      osint: mergedIntel.osint?.length ?? 0,
      auditFindings: auditFindingsCount,
      confirmedTriage: confirmedTriage.length,
      snapshots: sortedSnapshots.length,
      hasDiff: Boolean(latestDiff?.hasChanges),
    },
    scripts: [...manifestScripts.values()],
    notScanned,
    rawSecretsIncluded: options.includeSecrets ?? false,
    note: 'Rebuilt from publicly served source maps. Reports: FINDINGS.md, findings.json, results.sarif, openapi.json, ENDPOINTS.md, ARCHITECTURE.md, OSINT.md, AUDIT.md, TRIAGE_REPORT.md (when confirmed findings exist), and DIFF.md (when snapshot changes exist).',
  };
  const report = {
    origin: source.site.origin,
    generator: options.generator,
    exportedAt: now.toISOString(),
    includeSecrets: options.includeSecrets ?? false,
  };
  const toolVersion = options.generator.replace(/^MapHound\s*/i, '').trim() || '0.4.0';
  add('FINDINGS.md', encoder.encode(findingsMarkdown(source.findings ?? [], report)));
  add('findings.json', encoder.encode(findingsJson(source.findings ?? [], report)));
  add(
    'ENDPOINTS.md',
    encoder.encode(endpointsMarkdown(mergedIntel, source.pages ?? [], report, discoveryMdLines)),
  );
  add('ARCHITECTURE.md', encoder.encode(architectureMarkdown(archGraph, report)));
  add(
    'OSINT.md',
    encoder.encode(
      osintMarkdown(mergedIntel.osint ?? [], report, [...stackMdLines, ...discoveryMdLines]),
    ),
  );
  add('AUDIT.md', encoder.encode(auditMarkdown(source.audits ?? [], report, stackHints)));
  add(
    'openapi.json',
    encoder.encode(
      openApiJson({
        origin: source.site.origin,
        endpoints: mergedIntel.endpoints,
        observedApi: source.runtimeApi,
        version: toolVersion,
      }),
    ),
  );
  add(
    'results.sarif',
    encoder.encode(
      sarifJson({
        findings: source.findings ?? [],
        sinks: mergedIntel.sinks,
        auditFindings: allAuditFindings,
        origin: source.site.origin,
        version: toolVersion,
      }),
    ),
  );
  add(
    'CONTEXT_BUNDLE.md',
    encoder.encode(
      buildAiContextBundle({
        origin: source.site.origin,
        generator: options.generator,
        exportedAt: now.toISOString(),
        findings: source.findings ?? [],
        sinks: mergedIntel.sinks,
        audits: source.audits ?? [],
      }),
    ),
  );
  add(
    'nuclei-template.yaml',
    encoder.encode(
      buildNucleiTemplateYaml({
        origin: source.site.origin,
        endpoints: mergedIntel.endpoints,
        audits: source.audits ?? [],
        confirmedTriage,
        generator: options.generator,
      }),
    ),
  );
  add(
    'session.har',
    encoder.encode(
      sessionHarJson({
        origin: source.site.origin,
        endpoints: mergedIntel.endpoints,
        observedApi: source.runtimeApi,
        version: toolVersion,
        exportedAt: now.toISOString(),
      }),
    ),
  );
  const attackGraph = buildAttackGraph({
    origin: source.site.origin,
    findings: source.findings ?? [],
    sinks: mergedIntel.sinks,
    endpoints: mergedIntel.endpoints,
    audits: source.audits ?? [],
    runtimeApi: source.runtimeApi,
  });
  add(
    'REPORT.html',
    encoder.encode(
      buildStandaloneHtmlReport({
        origin: source.site.origin,
        generator: options.generator,
        exportedAt: now.toISOString(),
        findings: source.findings ?? [],
        sinks: mergedIntel.sinks,
        endpoints: mergedIntel.endpoints,
        audits: source.audits ?? [],
        attackGraph,
      }),
    ),
  );
  const wordlist = buildTargetWordlist({
    origin: source.site.origin,
    endpoints: mergedIntel.endpoints,
    routes: mergedIntel.routes,
    audits: source.audits ?? [],
    discovery: source.site.discovery,
  });
  add('TARGET_WORDLIST.txt', encoder.encode(wordlist.text));
  add(
    'TOPOLOGY.svg',
    encoder.encode(
      buildTopologySvg({
        origin: source.site.origin,
        scripts: source.scripts,
        endpoints: mergedIntel.endpoints,
        osint: mergedIntel.osint ?? [],
        findings: source.findings ?? [],
        sinks: mergedIntel.sinks,
        attackGraph,
        runtimeApi: source.runtimeApi,
      }),
    ),
  );
  if (confirmedTriage.length > 0) {
    add(
      'TRIAGE_REPORT.md',
      encoder.encode(
        generateTriageReportMarkdown(confirmedTriage, {
          target: source.workspace ? `*.${source.workspace.domain}` : source.site.origin,
          generator: options.generator,
          exportedAt: now.toISOString(),
        }),
      ),
    );
  }
  if (latestDiff?.hasChanges) {
    add('DIFF.md', encoder.encode(diffMarkdown(latestDiff, report)));
  }
  add('manifest.json', encoder.encode(`${JSON.stringify(manifest, null, 2)}\n`));
  zip.end();
  await done;
  if (failure) throw failure;
  return stats;
}
