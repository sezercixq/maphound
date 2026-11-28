import type { FindingRecord } from '@/core/db';
import type { AuditFinding } from '@/engine/audit';
import type { SinkHit } from '@/engine/intel';

export type ConfidenceTier = 'high' | 'medium' | 'low';

/** Normalize a secret finding's confidence into `high | medium | low`. */
export function secretConfidenceTier(finding: Pick<FindingRecord, 'confidence'>): ConfidenceTier {
  if (finding.confidence === 'verified-format' || finding.confidence === 'high') return 'high';
  return finding.confidence;
}

/** Evidence-depth confidence scoring for static code hints & taint sinks. */
export function sinkConfidenceTier(sink: SinkHit): ConfidenceTier {
  if (sink.vendorInternal || sink.level === 'info') return 'low';
  if (sink.category === 'taint-flow' && sink.trace) return 'high';
  if (
    sink.level === 'high' &&
    (sink.category === 'oauth' || sink.category === 'supply-chain' || sink.category === 'dom-xss')
  ) {
    return 'high';
  }
  if (sink.level === 'high' || sink.level === 'medium') return 'medium';
  return 'low';
}

/** Evidence-depth confidence scoring for HTTP/cookie/storage/OAuth/SRI/CSRF audit findings. */
export function auditConfidenceTier(finding: AuditFinding): ConfidenceTier {
  if (finding.confidence) return finding.confidence;
  if (finding.ruleId === 'cookie-waf-analytics' || finding.severity === 'info') return 'low';
  if (
    finding.severity === 'critical' ||
    finding.severity === 'high' ||
    finding.ruleId === 'supply-chain.missing-sri' ||
    finding.ruleId === 'oauth.fragment-token-leak' ||
    finding.ruleId === 'csrf-verified-candidate'
  ) {
    return 'high';
  }
  if (finding.severity === 'medium') return 'medium';
  return 'low';
}
