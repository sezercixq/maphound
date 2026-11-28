/**
 * Strictly static, linear-time constant folding & deobfuscation pre-processor.
 * Never evaluates code (`eval`/`Function` are never called).
 *
 * Resolves:
 * - Hex (`\x41`) and Unicode (`\u0041`, `\u{41}`) escapes inside string literals
 * - `String.fromCharCode(101, 118, 97, 108)` -> `"eval"`
 * - `atob("L2FwaS92Mi9hZG1pbg==")` -> `"/api/v2/admin"`
 * - Concatenated string literals (`"/api/" + "v2/" + "admin"` -> `"/api/v2/admin"`)
 * - Simple `const`/`let`/`var` string constant propagation (`const base = "/internal"; base + "/debug"`)
 * - Static template literals (`` `/api/${base}/admin` ``)
 * - Bracket-access deobfuscation (`window["ev" + "al"]` -> `window["eval"]`)
 */

export const MAX_DEOBFUSCATE_CHARS = 1_500_000;
const MAX_CONST_VARS = 400;

export interface DeobfuscationResult {
  /** Normalized source text with folded string constants (line count preserved). */
  code: string;
  /** Number of static folding transformations applied. */
  foldedCount: number;
  /** Distinct decoded literals (from atob, fromCharCode, or folded concatenations). */
  decodedStrings: string[];
}

function escapeJsString(value: string): string {
  return JSON.stringify(value);
}

/** Decode `\xHH`, `\uHHHH`, and `\u{H...}` escape sequences inside a raw string body. */
export function decodeEscapes(raw: string): string {
  if (!raw.includes('\\')) return raw;
  return raw
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    )
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    )
    .replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (_, hex: string) => {
      const cp = Number.parseInt(hex, 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    });
}

function safeBase64Decode(b64: string): string | null {
  if (!/^[A-Za-z0-9+/=_-]{4,512}$/.test(b64)) return null;
  try {
    const normalized = b64.replace(/-/g, '+').replace(/_/g, '/');
    const decoded =
      typeof atob === 'function'
        ? atob(normalized)
        : Buffer.from(normalized, 'base64').toString('utf8');
    // Only keep printable ASCII/UTF-8 strings (skip binary blobs)
    if (!decoded || /[\x00-\x08\x0e-\x1f]/.test(decoded)) return null;
    return decoded;
  } catch {
    return null;
  }
}

const FROM_CHAR_CODE_RE =
  /String\.fromCharCode\(\s*((?:(?:0x[0-9a-fA-F]+|\d+)\s*,\s*){0,64}(?:0x[0-9a-fA-F]+|\d+))\s*\)/g;

const ATOB_RE = /\batob\(\s*(['"])([A-Za-z0-9+/=_-]{4,512})\1\s*\)/g;

const ESCAPED_STR_RE =
  /(['"])((?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]{1,6}\}|[^'"\\\n\r])*)\1/g;

const CONCAT_PAIR_RE = /(['"])([^'"\\\n\r]{0,200})\1\s*\+\s*(['"])([^'"\\\n\r]{0,200})\3/g;

const CONST_STR_DECL_RE =
  /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]{0,40})\s*=\s*(['"])([^'"\\\n\r]{1,200})\2\s*[;,]/g;

const VAR_PLUS_STR_RE = /\b([A-Za-z_$][A-Za-z0-9_$]{0,40})\s*\+\s*(['"])([^'"\\\n\r]{1,200})\2/g;

const STR_PLUS_VAR_RE = /(['"])([^'"\\\n\r]{1,200})\1\s*\+\s*\b([A-Za-z_$][A-Za-z0-9_$]{0,40})\b/g;

const TEMPLATE_VAR_RE = /`([^`\\\n\r]{0,200})`/g;

/**
 * Statically fold obfuscated string literals and simple constant variables in linear time.
 * Preserves newline positions so line numbers in downstream scanners remain accurate.
 */
export function deobfuscateSource(input: string): DeobfuscationResult {
  if (!input || input.length > MAX_DEOBFUSCATE_CHARS) {
    return { code: input, foldedCount: 0, decodedStrings: [] };
  }

  let code = input;
  let foldedCount = 0;
  const decoded = new Set<string>();
  const record = (val: string) => {
    if (val.length >= 3 && val.length <= 300 && decoded.size < 200) decoded.add(val);
  };

  // 1. Resolve String.fromCharCode(...)
  if (code.includes('fromCharCode')) {
    code = code.replace(FROM_CHAR_CODE_RE, (full, args: string) => {
      const nums = args.split(',').map((s) => Number(s.trim()));
      if (nums.some((n) => !Number.isFinite(n) || n < 9 || n > 126)) return full;
      const str = String.fromCharCode(...nums);
      foldedCount++;
      record(str);
      return escapeJsString(str);
    });
  }

  // 2. Resolve atob("...")
  if (code.includes('atob(')) {
    code = code.replace(ATOB_RE, (full, _q: string, b64: string) => {
      const str = safeBase64Decode(b64);
      if (!str) return full;
      foldedCount++;
      record(str);
      return escapeJsString(str);
    });
  }

  // 3. Decode \xHH / \uHHHH escapes inside string literals
  if (code.includes('\\x') || code.includes('\\u')) {
    code = code.replace(ESCAPED_STR_RE, (full, _q: string, body: string) => {
      if (!body.includes('\\x') && !body.includes('\\u')) return full;
      const str = decodeEscapes(body);
      if (str === body) return full;
      foldedCount++;
      record(str);
      return escapeJsString(str);
    });
  }

  // 4. Fold adjacent string literal concatenations (up to 4 passes for chained `"a"+"b"+"c"+"d"`)
  for (let pass = 0; pass < 4; pass++) {
    let changed = false;
    code = code.replace(CONCAT_PAIR_RE, (_full, _q1: string, a: string, _q2: string, b: string) => {
      changed = true;
      foldedCount++;
      const combined = a + b;
      record(combined);
      return escapeJsString(combined);
    });
    if (!changed) break;
  }

  // 5. Simple constant string variable propagation (`const base = "/internal"; base + "/debug"`)
  const consts = new Map<string, string>();
  for (const m of code.matchAll(CONST_STR_DECL_RE)) {
    if (consts.size >= MAX_CONST_VARS) break;
    const name = m[1];
    const val = m[3];
    if (name && val) consts.set(name, val);
  }

  if (consts.size > 0) {
    code = code.replace(VAR_PLUS_STR_RE, (full, name: string, _q: string, right: string) => {
      const left = consts.get(name);
      if (left === undefined) return full;
      const combined = left + right;
      foldedCount++;
      record(combined);
      return escapeJsString(combined);
    });

    code = code.replace(STR_PLUS_VAR_RE, (full, _q: string, left: string, name: string) => {
      const right = consts.get(name);
      if (right === undefined) return full;
      const combined = left + right;
      foldedCount++;
      record(combined);
      return escapeJsString(combined);
    });

    // Resolve simple template literals whose `${var}` expressions are known string constants
    if (code.includes('`')) {
      code = code.replace(TEMPLATE_VAR_RE, (full, body: string) => {
        if (!body.includes('${')) return full;
        let allResolved = true;
        const resolved = body.replace(
          /\$\{\s*([A-Za-z_$][A-Za-z0-9_$]{0,40})\s*\}/g,
          (m, v: string) => {
            const val = consts.get(v);
            if (val === undefined) {
              allResolved = false;
              return m;
            }
            return val;
          },
        );
        if (!allResolved) return full;
        foldedCount++;
        record(resolved);
        return escapeJsString(resolved);
      });
    }

    // One final concatenation pass after variable substitution
    code = code.replace(CONCAT_PAIR_RE, (_full, _q1: string, a: string, _q2: string, b: string) => {
      foldedCount++;
      const combined = a + b;
      record(combined);
      return escapeJsString(combined);
    });
  }

  // 6. Normalize deobfuscated bracket sink access (`window["eval"](x)` -> `eval(x)`, `el["innerHTML"]` -> `el.innerHTML`)
  code = code.replace(/\b(?:window|self|globalThis)\[\s*(['"])eval\1\s*\]/g, () => {
    foldedCount++;
    return 'eval';
  });
  code = code.replace(
    /\[\s*(['"])(Function|innerHTML|outerHTML|insertAdjacentHTML|write)\1\s*\]/g,
    (_full, _q: string, prop: string) => {
      foldedCount++;
      return `.${prop}`;
    },
  );

  return {
    code,
    foldedCount,
    decodedStrings: [...decoded],
  };
}
