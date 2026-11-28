import type { AuditRecord } from '@/core/db';
import type { DiscoveryFilesRecord } from '@/engine/audit';
import type { EndpointHit, RouteHit } from '@/engine/intel';

export interface TargetWordlistResult {
  /** Deduplicated path segments & normalized paths derived from target assets. */
  paths: string[];
  /** Extracted version/environment tokens (e.g. `v1`, `v2`, `internal`, `staging`, `beta`). */
  keywords: string[];
  /** Plain newline-delimited `TARGET_WORDLIST.txt` content. */
  text: string;
}

const ENV_KEYWORD_RE =
  /\b(v[1-9]\d*|api|internal|admin|staging|stage|beta|alpha|dev|debug|graphql|auth|oauth|sso|billing|checkout|export|webhook|metrics|health|status|config|users|orders|accounts)\b/gi;

const COMMENT_PATH_RE = /\/[a-z0-9][a-z0-9._-]{1,40}(?:\/[a-z0-9._-]{1,40}){0,4}/gi;

const ASSET_EXT_RE = /\.(?:png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|css|map|mp4|webm)$/i;

/**
 * Derive a target-contextual path & segment inventory (`TARGET_WORDLIST.txt`) purely from
 * passively collected JS endpoints, frontend routes, HTML comments, `robots.txt` and `sitemap.xml`.
 * Feeds directly into the Mini Repeater Combobox and ZIP archive.
 */
export function buildTargetWordlist(input: {
  origin: string;
  endpoints: readonly EndpointHit[];
  routes?: readonly RouteHit[];
  audits?: readonly AuditRecord[];
  discovery?: DiscoveryFilesRecord;
}): TargetWordlistResult {
  const pathSet = new Set<string>();
  const segmentSet = new Set<string>();
  const keywordSet = new Set<string>();

  const ingestPath = (raw: string) => {
    let p = raw.trim();
    if (!p) return;
    if (/^https?:\/\//i.test(p)) {
      try {
        p = new URL(p).pathname;
      } catch {
        return;
      }
    }
    p = p.split(/[?#]/)[0] ?? '';
    if (!p.startsWith('/') || p.length < 2 || p.length > 160) return;
    if (ASSET_EXT_RE.test(p)) return;
    const clean = p.replace(/\{[^}]+\}/g, '1').replace(/:[A-Za-z0-9_]+/g, '1');
    pathSet.add(clean);

    for (const seg of clean.split('/').filter(Boolean)) {
      if (
        seg.length >= 2 &&
        seg.length <= 40 &&
        /^[a-z0-9._-]+$/i.test(seg) &&
        !/^\d+$/.test(seg)
      ) {
        segmentSet.add(seg.toLowerCase());
      }
    }
    for (const m of clean.matchAll(ENV_KEYWORD_RE)) {
      keywordSet.add(m[0].toLowerCase());
    }
  };

  for (const ep of input.endpoints) ingestPath(ep.value);
  for (const rt of input.routes ?? []) ingestPath(rt.path);
  for (const p of input.discovery?.robots.disallow ?? []) ingestPath(p);
  for (const p of input.discovery?.robots.allow ?? []) ingestPath(p);
  for (const u of input.discovery?.sitemap.urls ?? []) ingestPath(u);

  for (const audit of input.audits ?? []) {
    for (const c of audit.htmlAudit?.comments ?? []) {
      for (const m of c.text.matchAll(COMMENT_PATH_RE)) {
        ingestPath(m[0]);
      }
      for (const m of c.text.matchAll(ENV_KEYWORD_RE)) {
        keywordSet.add(m[0].toLowerCase());
      }
    }
  }

  // Synthesize high-signal prefix combinations from observed environment/version keywords & segments
  const versionPrefixes = [...keywordSet].filter((k) =>
    /^v\d+$|^internal$|^staging$|^beta$/i.test(k),
  );
  const resourceSegments = [...segmentSet].filter((s) => !/^v\d+$|^api$/i.test(s)).slice(0, 20);

  for (const prefix of versionPrefixes.slice(0, 6)) {
    for (const seg of resourceSegments.slice(0, 8)) {
      if (pathSet.size >= 250) break;
      pathSet.add(`/${prefix}/${seg}`);
      if (/^v\d+$/i.test(prefix)) pathSet.add(`/api/${prefix}/${seg}`);
    }
  }

  const paths = [...pathSet].sort().slice(0, 300);
  const keywords = [...keywordSet].sort();
  const lines = [
    `# MapHound Target Wordlist — ${input.origin}`,
    `# Derived 100% locally from passively collected JS sources, HTML comments, robots.txt & sitemap.xml`,
    `# Keywords: ${keywords.join(', ') || 'none'}`,
    '',
    ...paths,
    '',
  ];

  return {
    paths,
    keywords,
    text: lines.join('\n'),
  };
}
