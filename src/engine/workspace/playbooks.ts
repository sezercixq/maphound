export type PlaybookId = 'all' | 'bug-bounty' | 'ctf-lab' | 'enterprise';

export interface SecurityPlaybook {
  id: PlaybookId;
  /** Default tab to focus when this playbook is activated. */
  defaultTab: string;
  /** Highlighted tabs relevant to this playbook. */
  recommendedTabs: readonly string[];
  /** Audit categories prioritized by this playbook. */
  priorityAuditCategories: readonly string[];
  /** Sink categories prioritized by this playbook. */
  prioritySinkCategories: readonly string[];
}

export const SECURITY_PLAYBOOKS: readonly SecurityPlaybook[] = [
  {
    id: 'all',
    defaultTab: 'overview',
    recommendedTabs: [
      'overview',
      'attack-graph',
      'endpoints',
      'hints',
      'architecture',
      'osint',
      'audit',
      'diff',
      'rules',
      'search',
    ],
    priorityAuditCategories: [
      'headers',
      'cookie',
      'storage',
      'supply-chain',
      'oauth',
      'worker-wasm',
    ],
    prioritySinkCategories: [
      'taint-flow',
      'dom-xss',
      'code-injection',
      'messaging',
      'redirect',
      'authz-idor',
      'crypto',
      'supply-chain',
      'oauth',
      'worker-wasm',
      'framework',
    ],
  },
  {
    id: 'bug-bounty',
    defaultTab: 'attack-graph',
    recommendedTabs: ['attack-graph', 'overview', 'endpoints', 'hints', 'audit'],
    priorityAuditCategories: ['oauth', 'storage', 'cookie', 'headers'],
    prioritySinkCategories: [
      'taint-flow',
      'authz-idor',
      'oauth',
      'dom-xss',
      'messaging',
      'redirect',
    ],
  },
  {
    id: 'ctf-lab',
    defaultTab: 'audit',
    recommendedTabs: ['audit', 'overview', 'osint', 'rules', 'search', 'hints'],
    priorityAuditCategories: ['headers', 'worker-wasm', 'storage'],
    prioritySinkCategories: ['worker-wasm', 'crypto', 'code-injection', 'dom-xss'],
  },
  {
    id: 'enterprise',
    defaultTab: 'audit',
    recommendedTabs: ['audit', 'attack-graph', 'architecture', 'diff', 'overview'],
    priorityAuditCategories: ['headers', 'supply-chain', 'cookie', 'oauth'],
    prioritySinkCategories: ['supply-chain', 'crypto', 'taint-flow'],
  },
];

export function getPlaybook(id: PlaybookId): SecurityPlaybook {
  return SECURITY_PLAYBOOKS.find((p) => p.id === id) ?? SECURITY_PLAYBOOKS[0]!;
}
