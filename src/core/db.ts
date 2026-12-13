import { type DBSchema, type IDBPDatabase, openDB } from 'idb';
import type {
  AuditFinding,
  DiscoveryFilesRecord,
  HeaderMatrixEntry,
  HtmlAuditSummary,
  RawHeaderEntry,
  WorkerWasmAuditSummary,
} from '@/engine/audit';
import type { SiteSnapshotRecord } from '@/engine/diff';
import type { LocalLlmConfig } from '@/engine/export';
import type {
  CommentHit,
  EndpointHit,
  ModuleSummary,
  NextDataSummary,
  OsintHit,
  RouteHit,
  SinkHit,
} from '@/engine/intel';
import type { CustomRuleRecord } from '@/engine/rules';
import type { ObservedApiEvent, ObservedWsEvent, RuntimeDomEvent } from '@/engine/runtime';
import type { SafeCheckReport } from '@/engine/verify';
import type { TriageRecord, TriageStatus } from '@/engine/workspace';

export const DB_NAME = 'maphound';
/** v7: `runtimeWs` store for passive WebSocket frame observation under Runtime Guard. */
export const DB_VERSION = 7;

export type Scope = 'origin' | 'subdomains';
export type JobState =
  | 'queued'
  | 'fetching'
  | 'fetched'
  | 'scanning'
  | 'done'
  | 'failed'
  /** Deliberately not fetched or not usable; see `skipReason`. Terminal. */
  | 'skipped';
export type JobKind = 'script' | 'map';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Confidence = 'verified-format' | 'high' | 'medium' | 'low';
export type ThirdPartyKind = 'cdn' | 'analytics' | 'other';
export type SkipReason =
  /** Outside the site's scope: shown in the UI as "third party (not scanned)". */
  | 'third-party'
  | 'too-large'
  /** A `<script>.map` probe that returned 404/410. */
  | 'not-found'
  /** The response did not look like a source map. */
  | 'not-a-map'
  | 'unsupported-url'
  | 'site-disabled';

export interface SiteSettings {
  /** Probe `<script>.map` even when no sourceMappingURL is declared. Off by default. */
  aggressiveMapProbing: boolean;
  /** Send cookies when fetching same-origin assets. Off by default. */
  useCredentials: boolean;
  /** Opt-in Runtime Guard for live postMessage, DOM sink & WebSocket monitoring. Off by default. */
  runtimeGuard?: boolean;
  /** Pasted bug bounty program scope, one entry per line (ScopeGuard). */
  programScope?: string;
  /** Opt-in Local LLM bridge (strictly 127.0.0.1 / localhost). Off by default. */
  localLlm?: LocalLlmConfig;
}

export interface SiteRecord {
  origin: string;
  scope: Scope;
  enabledAt: number;
  settings: SiteSettings;
  /**
   * Further origins the user allowed for this site (CDNs, sibling domains such as
   * `airbnb.com` for `airbnb.com.tr`). Scripts and maps there are fetched and scanned.
   */
  extraOrigins?: string[];
  /** Standard discovery files (`robots.txt` / `sitemap.xml`), populated only when requested by the user. */
  discovery?: DiscoveryFilesRecord;
  /** User-triggered non-destructive verification checks (CORS, GraphQL introspection, .well-known). */
  safeChecks?: SafeCheckReport;
}

export interface ScriptRecord {
  hash: string;
  urls: string[];
  origin: string;
  size: number;
  sourceMapRef: string | null;
  status: 'fetched' | 'scanned' | 'skipped' | 'error';
  lastAccess: number;
}

export interface BlobRecord {
  hash: string;
  kind: 'script' | 'map';
  blob: Blob;
  size: number;
  lastAccess: number;
}

export interface MapFileEntry {
  path: string;
  size: number;
  vendor: boolean;
  /** Why the file has no content in the export, if it has none. */
  omitted?: 'no-content' | 'too-large' | 'total-limit';
}

/** Result of analysing one fetched source map. File contents stay in the map blob. */
export interface MapRecord {
  /** Id of the map job. */
  id: string;
  /** SHA-256 of the map blob. */
  hash: string;
  scriptHash: string;
  origin: string;
  url: string;
  via?: JobRecord['via'];
  indexed: boolean;
  sourceCount: number;
  fileCount: number;
  withContent: number;
  missingContent: number;
  vendorCount: number;
  totalBytes: number;
  hasSourcesContent: boolean;
  partial: boolean;
  partialReasons: string[];
  warnings: string[];
  files: MapFileEntry[];
  createdAt: number;
}

export interface FindingLocation {
  /** Rebuilt source path (`src/...`, `_vendor/...`) or the bundle's file name. */
  file: string;
  /** 1-based. */
  line: number;
  /** 0-based. */
  column: number;
  /**
   * `source`: found in sourcesContent. `bundle-mapped`: found in the bundle and mapped back
   * through the source map. `bundle`: found in the bundle, no mapping.
   */
  kind: 'source' | 'bundle-mapped' | 'bundle';
  scriptUrl: string;
  mapUrl?: string;
  bundleLine?: number;
  bundleColumn?: number;
}

/** One secret found by one rule on one site, with every place it was seen. */
export interface FindingRecord {
  /** `${origin}|${ruleId}|${secretHash}` */
  id: string;
  ruleId: string;
  ruleName: string;
  severity: Severity;
  confidence: Confidence;
  origin: string;
  /** Script in which it was first seen. */
  scriptHash: string;
  /** Primary location (the most precise one). */
  file: string;
  line: number;
  column: number;
  locationKind: FindingLocation['kind'];
  /** Masked preview, e.g. `AKIA…XY12`. */
  preview: string;
  /** The line around the first match, secret masked. */
  snippet: string;
  secretHash: string;
  /** Raw value. Stays in this browser; exported only when the user opts in. */
  secret: string;
  occurrences: number;
  locations: FindingLocation[];
  references: string[];
  createdAt: number;
  updatedAt: number;
}

/** Attack surface and static code hints extracted from one script and its source maps. */
export interface ScriptIntelRecord {
  /** `${origin}|${scriptHash}` */
  id: string;
  origin: string;
  scriptHash: string;
  scriptUrl: string;
  endpoints: EndpointHit[];
  routes: RouteHit[];
  comments: CommentHit[];
  sinks: SinkHit[];
  modules?: ModuleSummary[];
  osint?: OsintHit[];
  truncated: boolean;
  updatedAt: number;
}

/** Parsed Next.js hydration metadata from one visited page of an enabled site. */
export interface PageIntelRecord {
  /** `${origin}|${pathname}` */
  id: string;
  origin: string;
  pageUrl: string;
  nextData: NextDataSummary;
  updatedAt: number;
}

/** HTTP header, cookie and Web Storage security audit for one visited page. */
export interface AuditRecord {
  /** `${origin}|${pathname}` */
  id: string;
  origin: string;
  pageUrl: string;
  headers: Record<string, string | null>;
  /** All captured HTTP response headers on the document response (excluding Set-Cookie). */
  rawHeaders?: RawHeaderEntry[];
  matrix: HeaderMatrixEntry[];
  findings: AuditFinding[];
  /** Deduplicated cookie names only (never values), for passive backend stack hints. */
  cookieNames?: string[];
  /** Flagged HTML DOM comments and metadata tags from the page. */
  htmlAudit?: HtmlAuditSummary;
  /** Service Worker, Web Worker, Cache Storage & WebAssembly surface inspection summary. */
  workerWasm?: WorkerWasmAuditSummary;
  storageKeysChecked: number;
  cookiesChecked: number;
  updatedAt: number;
}

export interface JobRecord {
  id: string;
  kind: JobKind;
  url: string;
  origin: string;
  hash?: string;
  state: JobState;
  attempts: number;
  /**
   * While `fetching`/`scanning`: epoch ms until which a worker owns this job; expired leases
   * return to `queued`. While `queued`: earliest time it may run again (retry backoff).
   */
  leasedUntil: number;
  error?: string;
  skipReason?: SkipReason;
  /** Set for `skipReason: 'third-party'`. */
  thirdParty?: ThirdPartyKind;
  /** For map jobs: hash of the script that referenced this map. */
  parentHash?: string;
  /** How a map job was discovered. */
  via?: 'header' | 'comment' | 'data-uri' | 'probe';
  /** Page on which a script job was discovered. */
  pageUrl?: string;
  createdAt: number;
  updatedAt: number;
}

export interface MaphoundDB extends DBSchema {
  sites: { key: string; value: SiteRecord };
  scripts: {
    key: string;
    value: ScriptRecord;
    indexes: { 'by-origin': string; 'by-lastAccess': number };
  };
  blobs: {
    key: string;
    value: BlobRecord;
    indexes: { 'by-lastAccess': number };
  };
  maps: {
    key: string;
    value: MapRecord;
    indexes: { 'by-origin': string; 'by-scriptHash': string; 'by-hash': string };
  };
  findings: {
    key: string;
    value: FindingRecord;
    indexes: { 'by-origin': string; 'by-scriptHash': string; 'by-secretHash': string };
  };
  intel: {
    key: string;
    value: ScriptIntelRecord;
    indexes: { 'by-origin': string; 'by-scriptHash': string };
  };
  pages: {
    key: string;
    value: PageIntelRecord;
    indexes: { 'by-origin': string };
  };
  audits: {
    key: string;
    value: AuditRecord;
    indexes: { 'by-origin': string };
  };
  snapshots: {
    key: string;
    value: SiteSnapshotRecord;
    indexes: { 'by-origin': string };
  };
  customRules: {
    key: string;
    value: CustomRuleRecord;
  };
  runtimeApi: {
    key: string;
    value: ObservedApiEvent;
    indexes: { 'by-origin': string };
  };
  runtimeDom: {
    key: string;
    value: RuntimeDomEvent;
    indexes: { 'by-origin': string };
  };
  runtimeWs: {
    key: string;
    value: ObservedWsEvent;
    indexes: { 'by-origin': string };
  };
  triage: {
    key: string;
    value: TriageRecord;
    indexes: { 'by-origin': string; 'by-domain': string; 'by-status': TriageStatus };
  };
  jobs: {
    key: string;
    value: JobRecord;
    indexes: { 'by-state': JobState; 'by-origin': string };
  };
}

export type StoreName = keyof MaphoundDB;
export type MaphoundHandle = IDBPDatabase<MaphoundDB>;

export function openMaphoundDb(name: string = DB_NAME): Promise<MaphoundHandle> {
  return openDB<MaphoundDB>(name, DB_VERSION, {
    upgrade(db, oldVersion) {
      if (oldVersion < 1) {
        db.createObjectStore('sites', { keyPath: 'origin' });

        const scripts = db.createObjectStore('scripts', { keyPath: 'hash' });
        scripts.createIndex('by-origin', 'origin');
        scripts.createIndex('by-lastAccess', 'lastAccess');

        const blobs = db.createObjectStore('blobs', { keyPath: 'hash' });
        blobs.createIndex('by-lastAccess', 'lastAccess');

        const findings = db.createObjectStore('findings', { keyPath: 'id' });
        findings.createIndex('by-origin', 'origin');
        findings.createIndex('by-scriptHash', 'scriptHash');
        findings.createIndex('by-secretHash', 'secretHash');

        const jobs = db.createObjectStore('jobs', { keyPath: 'id' });
        jobs.createIndex('by-state', 'state');
        jobs.createIndex('by-origin', 'origin');
      }
      if (oldVersion < 2) {
        // v1 `maps` was keyed by map hash and never written; recreate it keyed by job id.
        if (db.objectStoreNames.contains('maps')) db.deleteObjectStore('maps');
        const maps = db.createObjectStore('maps', { keyPath: 'id' });
        maps.createIndex('by-origin', 'origin');
        maps.createIndex('by-scriptHash', 'scriptHash');
        maps.createIndex('by-hash', 'hash');
      }
      if (oldVersion < 3) {
        const intel = db.createObjectStore('intel', { keyPath: 'id' });
        intel.createIndex('by-origin', 'origin');
        intel.createIndex('by-scriptHash', 'scriptHash');

        const pages = db.createObjectStore('pages', { keyPath: 'id' });
        pages.createIndex('by-origin', 'origin');
      }
      if (oldVersion < 4) {
        const audits = db.createObjectStore('audits', { keyPath: 'id' });
        audits.createIndex('by-origin', 'origin');

        const snapshots = db.createObjectStore('snapshots', { keyPath: 'id' });
        snapshots.createIndex('by-origin', 'origin');
      }
      if (oldVersion < 5) {
        db.createObjectStore('customRules', { keyPath: 'id' });

        const runtimeApi = db.createObjectStore('runtimeApi', { keyPath: 'id' });
        runtimeApi.createIndex('by-origin', 'origin');

        const runtimeDom = db.createObjectStore('runtimeDom', { keyPath: 'id' });
        runtimeDom.createIndex('by-origin', 'origin');
      }
      if (oldVersion < 6) {
        const triage = db.createObjectStore('triage', { keyPath: 'id' });
        triage.createIndex('by-origin', 'origin');
        triage.createIndex('by-domain', 'domain');
        triage.createIndex('by-status', 'status');
      }
      if (oldVersion < 7) {
        const runtimeWs = db.createObjectStore('runtimeWs', { keyPath: 'id' });
        runtimeWs.createIndex('by-origin', 'origin');
      }
    },
  });
}

let shared: Promise<MaphoundHandle> | undefined;

/** Shared connection for the default database. Each extension context has its own. */
export function getDb(): Promise<MaphoundHandle> {
  shared ??= openMaphoundDb();
  return shared;
}
