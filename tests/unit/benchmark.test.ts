/**
 * Accuracy benchmark for source → sink analysis. Every real false alarm or miss found while
 * using MapHound belongs here as a new row. Each case runs as readable source and as a bundle.
 */
import { describe, expect, it } from 'vitest';
import { analyzeSourceFile } from '@/engine/intel';

const VULNERABLE: Record<string, string> = {
  'hash to innerHTML': 'var a=location.hash.slice(1);document.body.innerHTML=a;',
  'query param to document.write':
    'const p=new URLSearchParams(location.search);document.write(p.get("q"));',
  'through a local function':
    'function r(h){document.getElementById("o").innerHTML=h}r(decodeURIComponent(location.hash));',
  'through a return value': 'const read=()=>location.search;const v=read();eval(v);',
  'message handler': 'addEventListener("message",t=>{el.innerHTML=t.data});',
  'named message handler': 'function h(m){eval(m.data.code)}window.addEventListener("message",h);',
  'storage to redirect':
    'const{next}=JSON.parse(sessionStorage.getItem("r"));window.location.assign(next);',
  'referrer to location': 'if(document.referrer){location.href=document.referrer}',
  'compiled JSX html': 'h("div",{dangerouslySetInnerHTML:{__html:location.hash}});',
  'jQuery html': '$("#x").html(window.name);',
  'template literal': 'el.outerHTML=`<p>${location.href}</p>`;',
};

const SAFE: Record<string, string> = {
  sanitized: 'el.innerHTML=DOMPurify.sanitize(location.hash);',
  'numeric conversion': 'el.innerHTML=parseInt(location.hash.slice(1),10);',
  'encoded redirect': 'location.href="/login?next="+encodeURIComponent(location.href);',
  'constant markup': 'const a=location.hash;el.innerHTML="<b>ok</b>";',
  'shadowed minified name': 'var a=location.hash;function f(a){el.innerHTML=a}f("x");',
  'later local shadows outer': 'var a=location.hash;(function(){el.innerHTML=b;var a,b="y"})();',
  'event.data outside a message handler': 'stream.on("data",e=>{el.innerHTML=e.data});',
  'comparison only': 'el.innerHTML=location.hash==="#a"?"A":"B";',
  'timer callback': 'const q=location.search;setTimeout(()=>track(q),100);',
  'reassigned to constant': 'let v=location.hash;v="safe";el.innerHTML=v;',
};

function flows(code: string, isBundle: boolean) {
  return analyzeSourceFile(
    code,
    { file: 'app.js', kind: isBundle ? 'bundle' : 'source', scriptUrl: 'https://a.test/app.js' },
    { isBundle, bundleTaint: isBundle },
  ).sinks.filter((s) => s.category === 'taint-flow');
}

describe.each([false, true])('taint benchmark (bundle: %s)', (isBundle) => {
  it.each(Object.entries(VULNERABLE))('detects %s', (_name, code) => {
    expect(flows(code, isBundle).length).toBeGreaterThan(0);
  });

  it.each(Object.entries(SAFE))('stays quiet on %s', (_name, code) => {
    expect(flows(code, isBundle)).toEqual([]);
  });
});

describe('TypeScript sources', () => {
  it('fall back to the line engine', () => {
    const code = 'const q: string = location.hash;\nel.innerHTML = q;';
    expect(flows(code, false)).toHaveLength(1);
  });
});
