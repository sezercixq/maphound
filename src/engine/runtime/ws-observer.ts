import { maskAuditValue } from '@/engine/audit/storage';

export const MAX_OBSERVED_WS_EVENTS = 150;

export type WsProtocolKind = 'json-rpc' | 'socket.io' | 'graphql-ws' | 'raw';
export type WsDirection = 'send' | 'receive' | 'open';

export interface ObservedWsEvent {
  /** Stable dedupe key: `${origin}|${url}|${protocol}|${action}` */
  id: string;
  origin: string;
  url: string;
  subprotocols: string[];
  protocol: WsProtocolKind;
  direction: WsDirection;
  action: string;
  channels: string[];
  /** Masked token preview if an auth token was observed in the frame. */
  tokenPreview?: string;
  /** True when a sensitive command/action was observed without an auth/token field. */
  unauthenticatedRisk: boolean;
  count: number;
  lastSeen: number;
}

export interface ParsedWsFrame {
  protocol: WsProtocolKind;
  action: string;
  channels: string[];
  tokenPreview?: string;
  unauthenticatedRisk: boolean;
}

const SENSITIVE_ACTION_RE =
  /(?:admin|delete|remove|transfer|withdraw|impersonate|grant|revoke|role|exec|eval|updateUser|setPassword|exportAll)/i;

const TOKEN_KEY_RE = /(?:token|jwt|auth|secret|apiKey|session|bearer)/i;
const CHANNEL_KEY_RE = /^(?:channel|room|roomId|topic|subscription|stream|namespace)$/i;

function scanObjectForMeta(obj: Record<string, unknown>): {
  channels: string[];
  tokenPreview?: string;
  hasAuthField: boolean;
} {
  const channels: string[] = [];
  let tokenPreview: string | undefined;
  let hasAuthField = false;

  const visit = (node: unknown, depth: number) => {
    if (depth > 3 || !node || typeof node !== 'object') return;
    for (const [k, v] of Object.entries(node as Record<string, unknown>).slice(0, 30)) {
      if (TOKEN_KEY_RE.test(k)) {
        hasAuthField = true;
        if (!tokenPreview && typeof v === 'string' && v.length >= 6) {
          tokenPreview = `${k}=${maskAuditValue(v)}`;
        }
      }
      if (CHANNEL_KEY_RE.test(k) && (typeof v === 'string' || typeof v === 'number')) {
        channels.push(`${k}:${String(v).slice(0, 60)}`);
      }
      if (v && typeof v === 'object') visit(v, depth + 1);
    }
  };
  visit(obj, 0);

  return { channels: [...new Set(channels)].slice(0, 10), tokenPreview, hasAuthField };
}

/**
 * Parse a WebSocket text frame into JSON-RPC, Socket.IO, GraphQL Subscription, or raw
 * metadata — masking any token values and flagging sensitive commands without auth fields.
 */
export function parseWsFrame(rawPayload: string): ParsedWsFrame {
  const trimmed = rawPayload.trim().slice(0, 16_000);
  if (!trimmed) {
    return { protocol: 'raw', action: 'empty', channels: [], unauthenticatedRisk: false };
  }

  // 1. Socket.IO packet format: e.g. `42["joinRoom", {"roomId": "42"}]` or `42/admin,["deleteUser", {...}]`
  const sioMatch = /^42(?:(\/[a-z0-9_/-]+),)?(\[[\s\S]*\])$/i.exec(trimmed);
  if (sioMatch?.[2]) {
    try {
      const arr = JSON.parse(sioMatch[2]) as unknown[];
      const eventName = typeof arr[0] === 'string' ? arr[0] : 'message';
      const ns = sioMatch[1] ? [sioMatch[1]] : [];
      const payloadObj =
        arr[1] && typeof arr[1] === 'object' && !Array.isArray(arr[1])
          ? (arr[1] as Record<string, unknown>)
          : {};
      const meta = scanObjectForMeta(payloadObj);
      return {
        protocol: 'socket.io',
        action: eventName.slice(0, 80),
        channels: [...ns, ...meta.channels].slice(0, 10),
        tokenPreview: meta.tokenPreview,
        unauthenticatedRisk: SENSITIVE_ACTION_RE.test(eventName) && !meta.hasAuthField,
      };
    } catch {
      // fall through
    }
  }

  // 2. JSON-based protocols (JSON-RPC 2.0, graphql-ws / subscriptions-transport-ws, generic JSON)
  if (trimmed.startsWith('{')) {
    try {
      const obj = JSON.parse(trimmed) as Record<string, unknown>;
      const meta = scanObjectForMeta(obj);

      // JSON-RPC
      if (obj.jsonrpc === '2.0' || typeof obj.method === 'string') {
        const method = String(obj.method ?? 'rpc').slice(0, 80);
        return {
          protocol: 'json-rpc',
          action: method,
          channels: meta.channels,
          tokenPreview: meta.tokenPreview,
          unauthenticatedRisk: SENSITIVE_ACTION_RE.test(method) && !meta.hasAuthField,
        };
      }

      // GraphQL Subscription (`graphql-ws` / `subscriptions-transport-ws`)
      const msgType = typeof obj.type === 'string' ? obj.type : '';
      const payload =
        obj.payload && typeof obj.payload === 'object'
          ? (obj.payload as Record<string, unknown>)
          : undefined;
      if (
        msgType === 'subscribe' ||
        msgType === 'start' ||
        msgType === 'connection_init' ||
        (payload && typeof payload.query === 'string')
      ) {
        const opName =
          typeof payload?.operationName === 'string'
            ? payload.operationName
            : typeof payload?.query === 'string'
              ? (/subscription\s+([A-Za-z0-9_]+)/.exec(payload.query)?.[1] ?? msgType)
              : msgType || 'subscribe';
        return {
          protocol: 'graphql-ws',
          action: opName.slice(0, 80),
          channels: meta.channels,
          tokenPreview: meta.tokenPreview,
          unauthenticatedRisk: SENSITIVE_ACTION_RE.test(opName) && !meta.hasAuthField,
        };
      }

      const action = String(obj.action ?? obj.event ?? obj.type ?? 'json-frame').slice(0, 80);
      return {
        protocol: 'raw',
        action,
        channels: meta.channels,
        tokenPreview: meta.tokenPreview,
        unauthenticatedRisk: SENSITIVE_ACTION_RE.test(action) && !meta.hasAuthField,
      };
    } catch {
      // fall through
    }
  }

  return {
    protocol: 'raw',
    action: trimmed.slice(0, 40),
    channels: [],
    unauthenticatedRisk: false,
  };
}

export function buildObservedWsEvent(input: {
  origin: string;
  url: string;
  subprotocols?: readonly string[];
  direction: WsDirection;
  payload?: string;
  now?: number;
}): ObservedWsEvent | null {
  let cleanUrl: string;
  try {
    const u = new URL(input.url);
    if (u.protocol !== 'ws:' && u.protocol !== 'wss:') return null;
    cleanUrl = `${u.protocol}//${u.host}${u.pathname}`;
  } catch {
    return null;
  }

  const parsed =
    input.direction === 'open'
      ? { protocol: 'raw' as const, action: 'connect', channels: [], unauthenticatedRisk: false }
      : parseWsFrame(input.payload ?? '');

  const id = `${input.origin}|${cleanUrl}|${parsed.protocol}|${parsed.action}`;
  return {
    id,
    origin: input.origin,
    url: cleanUrl,
    subprotocols: [...new Set((input.subprotocols ?? []).filter(Boolean))].slice(0, 8),
    protocol: parsed.protocol,
    direction: input.direction,
    action: parsed.action,
    channels: parsed.channels,
    ...(parsed.tokenPreview ? { tokenPreview: parsed.tokenPreview } : {}),
    unauthenticatedRisk: parsed.unauthenticatedRisk,
    count: 1,
    lastSeen: input.now ?? Date.now(),
  };
}

export function mergeObservedWsEvent(
  existing: ObservedWsEvent | undefined,
  incoming: ObservedWsEvent,
): ObservedWsEvent {
  if (!existing) return incoming;
  return {
    ...existing,
    subprotocols: [...new Set([...existing.subprotocols, ...incoming.subprotocols])].slice(0, 8),
    channels: [...new Set([...existing.channels, ...incoming.channels])].slice(0, 12),
    tokenPreview: incoming.tokenPreview ?? existing.tokenPreview,
    unauthenticatedRisk: existing.unauthenticatedRisk || incoming.unauthenticatedRisk,
    count: existing.count + incoming.count,
    lastSeen: Math.max(existing.lastSeen, incoming.lastSeen),
  };
}
