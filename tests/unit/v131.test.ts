import { describe, expect, it } from 'vitest';
import {
  applySecondSessionToken,
  buildCookieOverrideRule,
  stripCookieHeader,
} from '@/engine/verify';

describe('AuthZ Replayer: session-cookie support (v1.3.1)', () => {
  it('treats a "Cookie: ..." value as a raw Cookie header, not a bearer token', () => {
    const headers = applySecondSessionToken(
      { Authorization: 'Bearer user1' },
      'Cookie: sessionid=abc123; other=xyz',
    );
    expect(headers.Cookie).toBe('sessionid=abc123; other=xyz');
    expect(headers.Authorization).toBeUndefined();
  });

  it('is case-insensitive on the "Cookie:" prefix and trims surrounding whitespace', () => {
    const headers = applySecondSessionToken({}, '  cookie:   session=1  ');
    expect(headers.Cookie).toBe('session=1');
  });

  it('still treats a plain value as a bearer token (unchanged behavior)', () => {
    const headers = applySecondSessionToken({ Authorization: 'Bearer user1' }, 'user2-token');
    expect(headers.Authorization).toBe('Bearer user2-token');
    expect(headers.Cookie).toBeUndefined();
  });

  it('builds a declarativeNetRequest rule anchored to the exact URL only', () => {
    const rule = buildCookieOverrideRule(
      'https://target.test/api/v1/profile?id=2',
      'sessionid=abc123',
      800_001,
    );
    expect(rule.id).toBe(800_001);
    expect(rule.condition.urlFilter).toBe('|https://target.test/api/v1/profile?id=2|');
    expect(rule.condition.resourceTypes).toEqual(['xmlhttprequest']);
    expect(rule.action.requestHeaders[0]).toEqual({
      header: 'Cookie',
      operation: 'set',
      value: 'sessionid=abc123',
    });
  });

  it('strips any Cookie header before the real fetch (the DNR rule supplies it instead)', () => {
    const headers = stripCookieHeader({ Cookie: 'a=1', cookie: 'b=2', Accept: 'application/json' });
    expect(headers).toEqual({ Accept: 'application/json' });
  });
});
