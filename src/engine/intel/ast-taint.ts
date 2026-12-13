/**
 * AST-based source → sink taint analysis (acorn). Unlike the line engine in `taint.ts` it works
 * on minified one-line bundles, respects lexical scope and follows calls into local functions.
 * Returns `null` when the input is not plain JavaScript (TS/JSX), so the caller can fall back.
 *
 * ponytail: flow is followed in source order only (no branch merging, no cross-file flow, no
 * object-field sensitivity). Upgrade path: a real CFG, if the benchmark shows misses that matter.
 */
import { type Node, parse } from 'acorn';
import { hasIgnoreComment } from '@/engine/scan/suppress';
import { LineIndex, lineAround } from './lexer';
import type { IntelLocation, SinkHit } from './types';

// acorn's node union is too wide to narrow usefully in a generic walker.
type N = any;

export const MAX_AST_CHARS = 5_000_000;
const MAX_FLOWS = 60;
const MAX_CALL_DEPTH = 4;
/** Total visit budget, so repeated inter-procedural walks cannot run away. */
const MAX_VISITS = 2_000_000;

interface Taint {
  source: string;
  at: number;
  variable?: string;
}
interface Binding {
  taint: Taint | null;
  fn?: { node: N; scope: Scope };
}
interface Scope {
  vars: Map<string, Binding>;
  parent: Scope | null;
}

const SANITIZERS =
  /^(?:sanitize\w*|purify|escape(?:Html|HTML)\w*|encodeURIComponent|encodeURI|parseInt|parseFloat|Number|Boolean|stringify)$/;
/** Calls whose result carries their argument's taint. */
const PASSTHROUGH =
  /^(?:decodeURIComponent|decodeURI|unescape|atob|btoa|String|parse|URL|URLSearchParams|trim|concat|join)$/;
const IS_FUNCTION = /^(?:FunctionDeclaration|FunctionExpression|ArrowFunctionExpression)$/;

function memberPath(node: N): string {
  if (node?.type === 'ChainExpression') return memberPath(node.expression);
  if (node?.type === 'Identifier') return node.name;
  if (node?.type === 'ThisExpression') return 'this';
  if (node?.type !== 'MemberExpression') return '';
  const object = memberPath(node.object);
  const prop = propName(node);
  return object && prop ? `${object}.${prop}` : '';
}

function propName(node: N): string {
  if (node.computed) return node.property.type === 'Literal' ? String(node.property.value) : '';
  return node.property.name ?? '';
}

function directSource(path: string): string | null {
  const p = path.replace(/^(?:window|self|globalThis)\./, '');
  const location = /^(?:document\.)?location\.(search|hash|href)$/.exec(p);
  if (location) return `location.${location[1]}`;
  if (p === 'document.URL' || p === 'document.referrer') return p;
  // By name only for the unambiguous spelling; `e.data` needs a real message handler.
  if (p === 'event.data') return 'postMessage(event.data)';
  return path === 'window.name' ? path : null;
}

function patternNames(node: N, out: string[] = []): string[] {
  if (!node) return out;
  if (node.type === 'Identifier') out.push(node.name);
  else if (node.type === 'ObjectPattern')
    for (const p of node.properties) patternNames(p.value ?? p.argument, out);
  else if (node.type === 'ArrayPattern') for (const e of node.elements) patternNames(e, out);
  else if (node.type === 'AssignmentPattern') patternNames(node.left, out);
  else if (node.type === 'RestElement') patternNames(node.argument, out);
  return out;
}

function children(node: N): N[] {
  const out: N[] = [];
  for (const key in node) {
    const value = node[key];
    if (Array.isArray(value)) {
      for (const v of value) if (v && typeof v.type === 'string') out.push(v);
    } else if (value && typeof value.type === 'string') out.push(value);
  }
  return out;
}

/** Declare every local up front, so a later `let x` still shadows an outer `x`. */
function hoist(node: N, scope: Scope): void {
  if (node.type === 'VariableDeclaration') {
    for (const d of node.declarations)
      for (const name of patternNames(d.id)) scope.vars.set(name, { taint: null });
  }
  if (node.type === 'FunctionDeclaration' && node.id) {
    scope.vars.set(node.id.name, { taint: null, fn: { node, scope } });
  }
  if (IS_FUNCTION.test(node.type)) return;
  for (const child of children(node)) hoist(child, scope);
}

function lookup(scope: Scope | null, name: string): Binding | undefined {
  for (let s = scope; s; s = s.parent) {
    const binding = s.vars.get(name);
    if (binding) return binding;
  }
  return undefined;
}

function parseProgram(code: string): Node | null {
  for (const sourceType of ['module', 'script'] as const) {
    try {
      return parse(code, {
        ecmaVersion: 'latest',
        sourceType,
        allowReturnOutsideFunction: true,
        allowHashBang: true,
      });
    } catch {
      // Try the next goal symbol; TS/JSX fails both and the caller falls back.
    }
  }
  return null;
}

export function extractAstTaintFlows(
  code: string,
  base: Omit<IntelLocation, 'line' | 'column'>,
): SinkHit[] | null {
  if (code.length > MAX_AST_CHARS) return null;
  const program = parseProgram(code) as N;
  if (!program) return null;

  const lines = new LineIndex(code);
  const hits: SinkHit[] = [];
  const seen = new Set<string>();
  const active = new Set<string>();
  let visits = 0;
  let depth = 0;
  /** Taint of `return` values for the function currently being walked. */
  let returned: Taint | null = null;

  const report = (ruleId: string, label: string, node: N, taint: Taint) => {
    const key = `${ruleId}:${node.start}`;
    if (hits.length >= MAX_FLOWS || seen.has(key) || hasIgnoreComment(code, node.start)) return;
    seen.add(key);
    const { line, column } = lines.position(node.start);
    hits.push({
      ruleId,
      title: `Possible Source-to-Sink Flow: ${label}`,
      category: 'taint-flow',
      level: 'high',
      snippet: lineAround(code, node.start),
      trace: {
        sourceExpr: taint.source,
        sourceLine: lines.position(taint.at).line,
        sinkLine: line,
        ...(taint.variable ? { variable: taint.variable } : {}),
      },
      location: { ...base, line, column },
    });
  };

  const functionOf = (node: N, scope: Scope): { node: N; scope: Scope } | undefined => {
    if (node && IS_FUNCTION.test(node.type)) return { node, scope };
    return node?.type === 'Identifier' ? lookup(scope, node.name)?.fn : undefined;
  };

  const walkFunction = (fn: N, outer: Scope, args: (Taint | null)[]): Taint | null => {
    const key = `${fn.start}:${args.map((a) => (a ? 1 : 0)).join('')}`;
    if (depth >= MAX_CALL_DEPTH || active.has(key)) return null;
    active.add(key);
    depth++;
    const previous = returned;
    returned = null;
    const scope: Scope = { vars: new Map(), parent: outer };
    hoist(fn.body, scope);
    fn.params.forEach((param: N, i: number) => {
      for (const name of patternNames(param))
        scope.vars.set(name, {
          taint: args[i] ? { ...(args[i] as Taint), variable: name } : null,
        });
    });
    const value = evaluate(fn.body, scope);
    // Arrow functions with an expression body return it directly.
    const result = fn.body.type === 'BlockStatement' ? returned : value;
    returned = previous;
    depth--;
    active.delete(key);
    return result;
  };

  const assign = (target: N, taint: Taint | null, value: N, scope: Scope, declare: boolean) => {
    for (const name of patternNames(target)) {
      let binding = declare ? scope.vars.get(name) : lookup(scope, name);
      if (!binding) {
        binding = { taint: null };
        scope.vars.set(name, binding);
      }
      binding.taint = taint ? { ...taint, variable: name } : null;
      if (target.type === 'Identifier') binding.fn = functionOf(value, scope);
    }
  };

  const call = (node: N, scope: Scope): Taint | null => {
    const callee = node.callee.type === 'ChainExpression' ? node.callee.expression : node.callee;
    const path = memberPath(callee).replace(/^(?:window|self|globalThis)\./, '');
    const name = callee.type === 'MemberExpression' ? propName(callee) : (callee.name ?? '');
    const receiver = callee.type === 'MemberExpression' ? evaluate(callee.object, scope) : null;
    if (IS_FUNCTION.test(callee.type)) {
      const args = node.arguments.map((a: N) => evaluate(a, scope));
      return walkFunction(callee, scope, args);
    }
    const args: (Taint | null)[] = node.arguments.map((a: N) => evaluate(a, scope));
    const any = args.find(Boolean) ?? null;

    // `addEventListener('message', handler)`: the handler's event is attacker-controlled.
    if (name === 'addEventListener' && node.arguments[0]?.value === 'message') {
      const handler = functionOf(node.arguments[1], scope);
      if (handler)
        walkFunction(handler.node, handler.scope, [
          { source: 'postMessage(event.data)', at: node.start },
        ]);
      return null;
    }

    const first = args[0] ?? null;
    if (name === 'insertAdjacentHTML' && args[1])
      report('taint-dom-xss', 'DOM XSS (insertAdjacentHTML)', node, args[1]);
    else if (/^document\.write(?:ln)?$/.test(path) && any)
      report('taint-dom-xss', 'DOM XSS (document.write)', node, any);
    else if (name === 'bypassSecurityTrustHtml' && first)
      report('taint-dom-xss', 'DOM XSS (bypassSecurityTrustHtml)', node, first);
    else if (name === 'html' && first && /^(?:\$|jQuery)$/.test(callee.object?.callee?.name ?? ''))
      report('taint-dom-xss', 'DOM XSS (jQuery .html)', node, first);
    else if (path === 'eval' && first)
      report('taint-code-exec', 'Code Execution (eval)', node, first);
    else if ((path === 'setTimeout' || path === 'setInterval') && first)
      report('taint-code-exec', 'Code Execution (setTimeout/setInterval)', node, first);
    else if (/^(?:(?:document\.)?location\.(?:assign|replace)|open)$/.test(path) && first)
      report('taint-open-redirect', 'Open Redirect (location / window.open)', node, first);
    else if (/^(?:Object\.assign|deepMerge|mergeDeep|extend)$/.test(path || name)) {
      const merged = args.slice(1).find(Boolean);
      if (merged) report('taint-proto-pollution', 'Prototype Pollution (merge)', node, merged);
    }

    if (SANITIZERS.test(name) && name !== 'parse') return null;
    if (name === 'getItem' && /^(?:local|session)Storage\.getItem$/.test(path))
      return { source: path, at: node.start };

    const local = functionOf(callee, scope);
    if (local) return walkFunction(local.node, local.scope, args);
    if (receiver) return receiver;
    return PASSTHROUGH.test(name) ? any : null;
  };

  const evaluate = (node: N, scope: Scope): Taint | null => {
    if (!node || ++visits > MAX_VISITS) return null;
    switch (node.type) {
      case 'Identifier':
        return lookup(scope, node.name)?.taint ?? null;
      case 'Literal':
        return null;
      case 'MemberExpression': {
        const source = directSource(memberPath(node));
        if (source) return { source, at: node.start };
        const object = evaluate(node.object, scope);
        if (node.computed) evaluate(node.property, scope);
        return propName(node) === 'length' ? null : object;
      }
      case 'CallExpression':
        return call(node, scope);
      case 'NewExpression': {
        const args = node.arguments.map((a: N) => evaluate(a, scope));
        const any = args.find(Boolean) ?? null;
        if (node.callee.name === 'Function' && any)
          report('taint-code-exec', 'Code Execution (new Function)', node, any);
        return PASSTHROUGH.test(node.callee.name ?? '') ? any : null;
      }
      case 'VariableDeclarator': {
        const taint = evaluate(node.init, scope);
        assign(node.id, taint, node.init, scope, true);
        return null;
      }
      case 'AssignmentExpression': {
        const taint = evaluate(node.right, scope);
        const left = node.left;
        if (left.type === 'MemberExpression') {
          evaluate(left.object, scope);
          const prop = propName(left);
          const path = memberPath(left).replace(/^(?:window|self|globalThis)\./, '');
          if (taint && /^(?:innerHTML|outerHTML|srcdoc)$/.test(prop))
            report('taint-dom-xss', `DOM XSS (${prop})`, node, taint);
          else if (taint && /^(?:document\.)?location(?:\.href)?$/.test(path))
            report('taint-open-redirect', 'Open Redirect (location / window.open)', node, taint);
          else if (taint && /__proto__|constructor\.prototype/.test(path))
            report('taint-proto-pollution', 'Prototype Pollution (__proto__)', node, taint);
          if (prop === 'onmessage') {
            const handler = functionOf(node.right, scope);
            if (handler)
              walkFunction(handler.node, handler.scope, [
                { source: 'postMessage(event.data)', at: node.start },
              ]);
          }
        } else if (taint && left.name === 'location' && !lookup(scope, 'location')) {
          report('taint-open-redirect', 'Open Redirect (location / window.open)', node, taint);
        } else {
          const kept = node.operator === '=' ? taint : (taint ?? evaluate(left, scope));
          assign(left, kept, node.right, scope, false);
        }
        return taint;
      }
      case 'Property': {
        const taint = evaluate(node.value, scope);
        const key = node.key.name ?? node.key.value;
        // Compiled JSX: `{ dangerouslySetInnerHTML: { __html: value } }`.
        if (key === '__html' && taint)
          report('taint-dom-xss', 'DOM XSS (dangerouslySetInnerHTML)', node, taint);
        return taint;
      }
      case 'ReturnStatement': {
        returned = evaluate(node.argument, scope) ?? returned;
        return null;
      }
      case 'FunctionDeclaration':
      case 'FunctionExpression':
      case 'ArrowFunctionExpression':
        walkFunction(node, scope, []);
        return null;
      case 'BinaryExpression': {
        const left = evaluate(node.left, scope);
        const right = evaluate(node.right, scope);
        return node.operator === '+' ? (left ?? right) : null;
      }
      case 'UnaryExpression':
        evaluate(node.argument, scope);
        return null;
      case 'ConditionalExpression':
        evaluate(node.test, scope);
        return evaluate(node.consequent, scope) ?? evaluate(node.alternate, scope);
      case 'SequenceExpression':
        return node.expressions.map((e: N) => evaluate(e, scope)).at(-1) ?? null;
      default: {
        let found: Taint | null = null;
        for (const child of children(node)) found = evaluate(child, scope) ?? found;
        return /Statement|Program|Declaration|Clause|Case/.test(node.type) ? null : found;
      }
    }
  };

  try {
    const root: Scope = { vars: new Map(), parent: null };
    hoist(program, root);
    evaluate(program, root);
  } catch {
    // Stack overflow on pathologically nested output: keep what was found.
  }
  return hits;
}
