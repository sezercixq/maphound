/** ScopeGuard: check a host against a pasted bug bounty program scope. */

export type ScopeVerdict = 'unset' | 'in' | 'out';

/**
 * One entry per line (commas work too): `example.com`, `*.example.com` (subdomains only, the
 * usual program convention), a full URL, or `!host` to exclude. Exclusions always win.
 */
export function checkProgramScope(scope: string | undefined, url: string): ScopeVerdict {
  const entries = (scope ?? '')
    .split(/[\n,]/)
    .map((line) => line.trim().toLowerCase())
    .filter((line) => line && !line.startsWith('#'));
  if (entries.length === 0) return 'unset';

  let host: string;
  try {
    host = new URL(url).hostname;
  } catch {
    return 'out';
  }
  const matches = (entry: string): boolean => {
    const pattern = entry
      .replace(/^[a-z]+:\/\//, '')
      .split('/')[0]!
      .replace(/:\d+$/, '');
    return pattern.startsWith('*.') ? host.endsWith(pattern.slice(1)) : host === pattern;
  };

  if (entries.some((e) => e.startsWith('!') && matches(e.slice(1)))) return 'out';
  return entries.some((e) => !e.startsWith('!') && matches(e)) ? 'in' : 'out';
}
