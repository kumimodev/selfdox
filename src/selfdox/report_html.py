"""Self-contained HTML report with an identity map. No external requests, so it works offline."""

from __future__ import annotations

import datetime as dt
import html
import json
from collections import Counter
from collections.abc import Sequence
from typing import Any

from . import __version__
from .exposure import FACT_LABELS, RepoExposure, activity_line, find_links, grade, timezone_line
from .models import Finding
from .ui import fix_hint, group_findings, location, plural

_MAP_KINDS = ("device", "wifi", "email", "github_id", "name", "username", "host", "tailnet", "network", "place", "author", "personal",
              "secret")
_MAX_OWN_FACTS = 6
_MAX_SHARED = 16


def map_data(repos: list[RepoExposure]) -> dict[str, Any]:
    """Nodes and edges: repositories, what each reveals, and what they share."""
    shared = {(x.kind, x.value): x.repos for x in [x for x in find_links(repos) if x.strong][:_MAX_SHARED]}
    nodes: list[dict[str, Any]] = []
    edges: list[list[str]] = []
    for repo in repos:
        letter, score = grade(repo.result.findings)
        nodes.append({"id": f"r:{repo.name}", "type": "repo", "label": repo.name, "grade": letter, "score": score})
        linked_names = {v for (k, v), names in shared.items() if k == "author" and repo.name in names}
        own = [(k, v) for k in _MAP_KINDS for v, _ in repo.facts.get(k, Counter()).most_common(3)
               if (k, v) not in shared and not (k == "name" and v in linked_names)]
        for kind, value in own[:_MAX_OWN_FACTS]:
            node = f"f:{repo.name}:{kind}:{value}"
            nodes.append({"id": node, "type": "fact", "kind": FACT_LABELS[kind], "label": value})
            edges.append([f"r:{repo.name}", node])
    for (kind, value), names in shared.items():
        node = f"s:{kind}:{value}"
        nodes.append({"id": node, "type": "shared", "kind": FACT_LABELS[kind], "label": value})
        edges += [[f"r:{name}", node] for name in names]
    return {"nodes": nodes, "edges": edges}


def _headline(repos: list[RepoExposure]) -> tuple[str, str]:
    if repos[0].name == "GitHub profile":  # one account owns them all, so a link is no surprise
        return "Your GitHub account, as a stranger sees it", "The highlighted details appear in more than one place."
    if len(repos) > 1:
        linked = {name for x in find_links(repos) if x.strong for name in x.repos}
        if linked:
            return (f"{plural(len(linked), 'repository').replace('repositorys', 'repositories')} lead to the same person",
                    "The highlighted details appear in more than one place. Anyone can follow them.")
        return "Nothing ties these repositories together", "No identifying detail appears in more than one of them."
    problems = sum(g[0].severity == "error" for g in group_findings(repos[0].result.findings))
    if problems:
        return f"{plural(problems, 'thing')} to fix before anyone looks", "This is what the repository reveals about you."
    return "No serious leaks found", "This is what a stranger can still learn from the repository."


def _findings(findings: list[Finding]) -> str:
    esc, blocks = html.escape, []
    for group in [g for g in group_findings(findings) if g[0].severity != "info"][:60]:
        f = group[0]
        where = "<br>".join(f"<span class=v>{esc(location(x))}</span>" for x in group[:4])
        if len(group) > 4:
            where += f"<br>and {len(group) - 4} more"
        title, _, value = f.message.partition(": ")
        shown = f"{esc(title)}: <span class=v>{esc(value)}</span>" if value else esc(title)
        hint = fix_hint(f.rule_id, bool(f.metadata.get("embedded")))
        fix = f"<p class=fix>{esc(hint)}</p>" if hint else ""
        level = "Fix" if f.severity == "error" else "Check"
        blocks.append(f"<li class={f.severity}><span class=tag>{level}</span><div><b>{shown}</b>"
                      f"<code>{where}</code>{fix}</div></li>")
    return f"<ul>{''.join(blocks)}</ul>" if blocks else ""


def _repo_section(repo: RepoExposure) -> str:
    esc = html.escape
    letter, score = grade(repo.result.findings)
    now = [f for f in repo.result.findings if f.metadata.get("scope") not in ("history", "message")]
    said = _findings([f for f in repo.result.findings if f.metadata.get("scope") == "message"])
    current = _findings([f for f in now if f.checker != "code-privacy"])
    code = _findings([f for f in now if f.checker == "code-privacy"])
    old = _findings([f for f in repo.result.findings if f.metadata.get("scope") == "history"])
    rows = [(FACT_LABELS[k], ", ".join(v for v, _ in repo.facts[k].most_common(12))) for k in FACT_LABELS
            if repo.facts.get(k)]
    zone = timezone_line(repo)
    rows += [("Your time zone", zone)] if zone else []
    table = "".join(f"<tr><th>{esc(a)}<td><span class=v>{esc(b)}</span>" for a, b in rows)
    habits = activity_line(repo)
    if habits:
        table += f"<tr><th>Your day<td><span class=v>{esc(habits)}</span>{_clock(repo)}"
    errors = "".join(f"<p class=problem>Scan problem: {esc(e)}</p>" for e in repo.result.errors)
    return (
        f"<section><header><span class='grade g{letter}'>{letter}</span><div><h2 class=v>{esc(repo.name)}</h2>"
        f"<p class=mute>{score} out of 100 · {plural(repo.commits, 'commit')} checked</p></div></header>{errors}"
        + (current or ("" if code else "<p class=mute>No leaks in the current files.</p>"))
        + (f"<h3>Code that will leak details once it runs</h3>{code}" if code else "")
        + (f"<h3>Deleted, but still in git history</h3>{old}" if old else "")
        + (f"<h3>In your commit messages, which stay public for ever</h3>{said}" if said else "")
        + (f"<h3>What a stranger can learn</h3><table>{table}</table>" if rows else "") + "</section>"
    )


def _clock(repo: RepoExposure) -> str:
    """Commits per hour of the day, as 24 bars."""
    top = max(repo.hours.values())
    bars = "".join(
        f"<rect x='{h * 10}' y='{40 - max(1.5, 38 * repo.hours[h] / top):.1f}' width='8' height='{max(1.5, 38 * repo.hours[h] / top):.1f}' rx='1.5'>"
        f"<title>{h:02d}:00 · {repo.hours[h]}</title></rect>"
        for h in range(24)
    )
    labels = "".join(f"<text x='{h * 10 + 4}' y='54'>{h:02d}</text>" for h in (0, 6, 12, 18))
    return (f"<svg class='clock v' viewBox='-6 0 252 58' role='img' aria-label='Commits per hour of the day'>"
            f"<g class=bars>{bars}</g><g class=hours>{labels}</g></svg>")


def _next(steps: Sequence[tuple[str, str]]) -> str:
    if not steps:
        return ""
    items = "".join(f"<li><div><code class=cmd>{html.escape(cmd)}</code><p class=mute>{html.escape(why)}</p></div></li>"
                    for cmd, why in steps)
    return f"<section class=next><h2>What to do next</h2><ol>{items}</ol></section>"


def _dossier(repos: list[RepoExposure]) -> str:
    from . import dossier

    lines = dossier.write(repos)
    if not lines:
        return ""
    rows, last = [], ""
    for line in lines:
        parts = html.escape(line.text).replace("⟧", "⟦").split("⟦")
        text = "".join(f"<span class=v>{p}</span>" if i % 2 else p for i, p in enumerate(parts))
        label = html.escape(line.section) if line.section != last else ""
        last = line.section
        rows.append(f"<tr><th>{label}<td>{text}<small class='mute v'>from {html.escape(line.source)}</small>")
    return ("<section class=dossier><p class=stamp>Dossier</p><h2>What a stranger could write about you</h2>"
            f"<table>{''.join(rows)}</table><p class=mute>Every line comes from what selfdox found above or in your "
            "commit history. Nothing here was looked up online.</p></section>")


def render_html(repos: list[RepoExposure], steps: Sequence[tuple[str, str]] = ()) -> str:
    title, subtitle = _headline(repos)
    data = json.dumps(map_data(repos), ensure_ascii=False).replace("<", "\\u003c").replace("\u2028", " ")
    return _PAGE.format(
        css=_CSS, js=_JS, data=data, title=html.escape(title), subtitle=html.escape(subtitle),
        meta=f"selfdox {html.escape(__version__)} · {dt.date.today().isoformat()}",
        sections=_dossier(repos) + _next(steps) + "".join(_repo_section(r) for r in repos),
    )


_PAGE = """<!DOCTYPE html>
<html lang=en><head><meta charset=utf-8><meta name=viewport content="width=device-width">
<meta http-equiv=Content-Security-Policy content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data: blob:">
<meta name=robots content=noindex><title>selfdox report</title><style>{css}</style></head><body>
<main><div class=top><div><h1>{title}</h1><p class=mute>{subtitle}</p></div>
<div class=buttons><button id=hide aria-pressed=false>Hide details</button><button id=save>Save map</button></div></div>
<figure><svg id=map role=img aria-label="Map of repositories and the details they reveal"></svg>
<figcaption class=mute><i class=dot></i> found in more than one place &nbsp; <i class="dot own"></i> found in one place
&nbsp; Drag anything to rearrange.</figcaption></figure>
{sections}
<footer class=mute>{meta}. This page contains private details. Use “Hide details” before sharing a screenshot, and do not publish the file.</footer>
</main><script type=application/json id=data>{data}</script><script>{js}</script></body></html>
"""

_CSS = """
:root{color-scheme:dark;--bg:#06070d;--card:rgba(17,19,36,.72);--solid:#0d0f1e;--ink:#eef0ff;--mute:#9aa0c3;--line:rgba(167,139,250,.16);
--hot:#f472b6;--hot2:#a78bfa;--cool:#22d3ee;--hotbg:#2a1233;--bad:#fb7185;--warn:#fbbf24;--ok:#5eead4;--edge:#3a3f66;
--glow:0 0 0 1px rgba(167,139,250,.12),0 18px 50px -20px rgba(0,0,0,.8),inset 0 1px 0 rgba(255,255,255,.04)}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;background:
radial-gradient(900px 520px at 8% -6%,rgba(167,139,250,.20),transparent 60%),radial-gradient(820px 560px at 100% 18%,rgba(34,211,238,.12),transparent 60%),
radial-gradient(700px 500px at 40% 110%,rgba(244,114,182,.10),transparent 60%),
linear-gradient(rgba(167,139,250,.045) 1px,transparent 1px) 0 0/44px 44px,linear-gradient(90deg,rgba(167,139,250,.045) 1px,transparent 1px) 0 0/44px 44px,var(--bg);
background-attachment:fixed}
main{max-width:1080px;margin:0 auto;padding:52px 24px}
h1{font-size:36px;line-height:1.12;letter-spacing:-.025em;margin:0 0 8px;text-wrap:balance;
background:linear-gradient(92deg,#fff 0%,#e9d5ff 35%,#f9a8d4 65%,#67e8f9 100%);-webkit-background-clip:text;background-clip:text;color:transparent}
h2{font-size:21px;line-height:1.25;margin:0;overflow-wrap:anywhere;letter-spacing:-.01em}
h3{font:600 12px/1.4 ui-monospace,Menlo,Consolas,monospace;letter-spacing:.16em;text-transform:uppercase;color:var(--cool);margin:30px 0 6px}
p{margin:0}.mute{color:var(--mute)}
.top{display:flex;gap:24px;justify-content:space-between;align-items:flex-end;flex-wrap:wrap}.buttons{display:flex;gap:8px}
button{font:inherit;font-size:14.5px;color:var(--ink);background:rgba(255,255,255,.04);border:1px solid var(--line);border-radius:10px;padding:8px 15px;cursor:pointer;
transition:border-color .2s,box-shadow .2s}
button:hover{border-color:rgba(167,139,250,.55);box-shadow:0 0 18px -4px rgba(167,139,250,.55)}
button[aria-pressed=true]{background:linear-gradient(135deg,var(--hot),var(--hot2));border-color:transparent;color:#fff}
:focus-visible{outline:2px solid var(--cool);outline-offset:2px}
figure{margin:26px 0 34px}
#map{display:block;width:100%;border:1px solid var(--line);border-radius:18px;touch-action:none;box-shadow:var(--glow);
background:radial-gradient(60% 70% at 50% 50%,rgba(167,139,250,.10),transparent 70%),rgba(10,11,24,.78)}
figcaption{font-size:13.5px;margin-top:12px}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;background:linear-gradient(135deg,var(--hot),var(--hot2));box-shadow:0 0 10px var(--hot)}
.dot.own{background:var(--edge);box-shadow:none}
section{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:28px 30px;margin:0 0 22px;box-shadow:var(--glow);
-webkit-backdrop-filter:blur(14px);backdrop-filter:blur(14px)}
header{display:flex;gap:16px;align-items:center;margin-bottom:16px}
.grade{width:56px;height:56px;border-radius:14px;display:grid;place-items:center;font-size:27px;font-weight:800;color:#06070d;flex:none}
.gA,.gB{background:linear-gradient(135deg,#5eead4,#22d3ee);box-shadow:0 0 24px -4px rgba(34,211,238,.6)}
.gC{background:linear-gradient(135deg,#fde68a,#fbbf24);box-shadow:0 0 24px -4px rgba(251,191,36,.55)}
.gD,.gF{background:linear-gradient(135deg,#fda4af,#f472b6);box-shadow:0 0 24px -4px rgba(244,114,182,.6)}
ul{list-style:none;margin:0;padding:0}li{display:flex;gap:16px;padding:15px 0;border-top:1px solid var(--line)}li div{min-width:0}
li b{font-weight:600;overflow-wrap:anywhere}
.tag{flex:none;width:54px;height:fit-content;margin-top:2px;font:700 11px/1.9 ui-monospace,Menlo,Consolas,monospace;letter-spacing:.1em;text-transform:uppercase;
text-align:center;border-radius:6px;color:var(--warn);background:rgba(251,191,36,.10);border:1px solid rgba(251,191,36,.28)}
.error .tag{color:var(--bad);background:rgba(251,113,133,.10);border-color:rgba(251,113,133,.32)}
code{display:block;font:13px/1.6 ui-monospace,Menlo,Consolas,monospace;color:#b4b9dc;overflow-wrap:anywhere}
.fix{color:var(--ok);font-size:14.5px;margin-top:3px}.problem{color:var(--bad)}
table{border-collapse:collapse;width:100%;margin-top:8px}
th,td{text-align:left;vertical-align:top;border-top:1px solid var(--line);padding:10px 14px 10px 0;overflow-wrap:anywhere}
th{font-weight:400;color:var(--mute);width:190px}
footer{font-size:13.5px;margin-top:30px}
.next{border-color:rgba(94,234,212,.3)}.next ol{margin:12px 0 0;padding-left:22px}.next li::marker{color:var(--ok)}
.dossier{position:relative;border:1.5px solid transparent;
background:linear-gradient(rgba(13,15,30,.92),rgba(13,15,30,.92)) padding-box,linear-gradient(135deg,var(--hot),var(--hot2) 45%,var(--cool)) border-box;
box-shadow:0 0 60px -22px rgba(244,114,182,.55),0 0 80px -30px rgba(34,211,238,.45)}
.dossier .stamp{position:absolute;top:24px;right:28px;transform:rotate(-6deg);border:2px solid var(--hot);color:var(--hot);border-radius:6px;
padding:2px 12px;font:700 14px/1.4 ui-monospace,Menlo,Consolas,monospace;letter-spacing:.24em;text-transform:uppercase;
text-shadow:0 0 12px rgba(244,114,182,.8);box-shadow:0 0 16px -2px rgba(244,114,182,.6),inset 0 0 12px -4px rgba(244,114,182,.6)}
.dossier h2{margin-bottom:12px;padding-right:130px}.dossier td{font-size:17px}.dossier small{display:block;font-size:12.5px;margin-top:3px;color:var(--mute);font-weight:400}
.dossier td>.v{font-weight:600;color:#fff}.dossier td>small.v{color:#9d95c9;font-weight:500}.dossier .v{color:#fbcfe8}.dossier>p.mute{font-size:13.5px;margin-top:16px}
.next li{display:list-item;border:0;padding:6px 0}.next .cmd{color:var(--ink);font-size:14px}
.clock{display:block;width:240px;margin-top:8px}.bars{fill:var(--hot)}.hours{fill:var(--mute);font-size:9px;text-anchor:middle}
.hidden .v{filter:blur(6px);user-select:none}
@media(max-width:600px){main{padding:28px 16px}h1{font-size:27px}section{padding:20px 18px}th{width:120px}}
@media print{:root{color-scheme:light;--card:#fff;--ink:#14171c;--mute:#5b6472;--line:#dfe3e8;--edge:#c3cad3;--hotbg:#fff1e8;--solid:#fff}
body{background:#fff}h1{color:#14171c;background:none}section,#map{box-shadow:none;background:#fff}.dossier{background:#fff;border-color:#14171c}}
"""

_JS = r"""
const data=JSON.parse(document.getElementById('data').textContent),svg=document.getElementById('map');
const NS='http://www.w3.org/2000/svg',repos=data.nodes.filter(n=>n.type==='repo'),shared=data.nodes.filter(n=>n.type==='shared');
const byId=new Map(data.nodes.map(n=>[n.id,n]));let hidden=false,W=1080,H=0,scale=1;
const el=(tag,attrs,parent)=>{const e=document.createElementNS(NS,tag);for(const k in attrs)e.setAttribute(k,attrs[k]);parent.append(e);return e};
const short=(s,n)=>s.length>n?s.slice(0,n-1)+'…':s;
const ctx=document.createElement('canvas').getContext('2d'),FONT='system-ui,-apple-system,Segoe UI,sans-serif';
const measure=(s,size,weight)=>{ctx.font=`${weight} ${size}px ${FONT}`;return ctx.measureText(s).width};
function layout(){
  const narrow=svg.clientWidth<640;W=narrow?620:1080;const many=repos.length;
  H=Math.max(narrow?760:many<3?440:520,Math.min(1200,250+many*70+shared.length*22));const cx=W/2,cy=H/2;
  for(const n of data.nodes){n.w=n.type==='repo'?Math.min(250,66+measure(short(n.label,20),15.5,600)):Math.max(measure(n.kind,11.5,500),measure(short(n.label,30),13.5,600))+30;n.h=n.type==='repo'?48:44}
  repos.forEach((n,i)=>{const a=narrow?Math.PI/2+i*2*Math.PI/many:Math.PI+i*2*Math.PI/many;n.angle=a;
    const rx=shared.length||many>1?W*(narrow?.2:.25):0,ry=shared.length||many>1?H*.3:0;n.x=cx+Math.cos(a)*rx;n.y=cy+Math.sin(a)*ry;
    if(many===2&&!narrow)n.x=cx+Math.cos(a)*W*.25});
  shared.forEach((n,i)=>{const own=data.edges.filter(e=>e[1]===n.id).map(e=>byId.get(e[0]));
    n.x=own.reduce((s,r)=>s+r.x,0)/own.length;n.y=(many===2&&!narrow?cy:own.reduce((s,r)=>s+r.y,0)/own.length)+(i-(shared.length-1)/2)*54});
  repos.forEach(r=>{const facts=data.edges.filter(e=>e[0]===r.id).map(e=>byId.get(e[1])).filter(n=>n.type==='fact');
    facts.forEach((n,i)=>{const spread=many===1?2*Math.PI:Math.min(2.6,.62*facts.length),a=many===1?i*2*Math.PI/facts.length-1.2:r.angle+(facts.length>1?(i/(facts.length-1)-.5)*spread:0);
      const d=many===1?1.35:1;n.x=r.x+Math.cos(a)*195*d;n.y=r.y+Math.sin(a)*150*d})});
  for(let step=0;step<400;step++){for(let i=0;i<data.nodes.length;i++)for(let j=i+1;j<data.nodes.length;j++){
      const a=data.nodes[i],b=data.nodes[j],ox=(a.w+b.w)/2+14-Math.abs(a.x-b.x),oy=(a.h+b.h)/2+12-Math.abs(a.y-b.y);
      if(ox>0&&oy>0){if(ox<oy){const s=(a.x<b.x?-1:1)*ox/4;a.x+=s;b.x-=s}else{const s=(a.y<b.y||(a.y===b.y&&i<j)?-1:1)*oy/4;a.y+=s;b.y-=s}}}
    for(const n of data.nodes)clamp(n)}
}
const clamp=n=>{n.x=Math.max(n.w/2+12,Math.min(W-n.w/2-12,n.x));n.y=Math.max(n.h/2+12,Math.min(H-n.h/2-12,n.y))};
function draw(){
  svg.replaceChildren();svg.setAttribute('viewBox',`0 0 ${W} ${H}`);const css=getComputedStyle(document.documentElement),c=k=>css.getPropertyValue('--'+k).trim();
  const defs=el('defs',{},svg),grad=(id,stops)=>{const g=el('linearGradient',{id,x1:0,y1:0,x2:1,y2:1},defs);stops.forEach((s,i)=>el('stop',{offset:i/(stops.length-1),'stop-color':s},g))};
  grad('hotgrad',['#f472b6','#a78bfa','#22d3ee']);grad('repograd',['#a78bfa','#22d3ee']);
  const glow=el('filter',{id:'glow',x:'-50%',y:'-50%',width:'200%',height:'200%'},defs);el('feGaussianBlur',{stdDeviation:4,result:'b'},glow);
  const merge=el('feMerge',{},glow);el('feMergeNode',{in:'b'},merge);el('feMergeNode',{in:'SourceGraphic'},merge);
  const lines=el('g',{fill:'none'},svg);
  for(const [a,b] of data.edges){const A=byId.get(a),B=byId.get(b),hot=B.type==='shared';
    const e=el('path',{stroke:hot?'#f472b6':c('edge'),'stroke-width':hot?2.4:1.3,'stroke-opacity':hot?.95:.9,filter:hot?'url(#glow)':'',class:hot?'edge hot':'edge'},lines);e.dataset.a=a;e.dataset.b=b}
  for(const n of data.nodes){const g=el('g',{style:'cursor:grab',class:'node '+n.type},svg);n.g=g;const repo=n.type==='repo',hot=n.type==='shared';
    el('rect',{x:-n.w/2,y:-n.h/2,width:n.w,height:n.h,rx:repo?13:22,fill:repo?'#0b0c1c':hot?c('hotbg'):'#111326',stroke:repo?'url(#repograd)':hot?'url(#hotgrad)':c('edge'),'stroke-width':repo?1.8:hot?1.8:1.2,filter:hot||repo?'url(#glow)':''},g);
    const text=(s,x,y,size,color,weight,anchor)=>{const t=el('text',{x,y,'font-size':size,fill:color,'font-weight':weight,'text-anchor':anchor,'font-family':FONT},g);t.textContent=s;return t};
    if(repo){const color={A:'#5eead4',B:'#5eead4',C:'#fbbf24'}[n.grade]||'#f472b6';el('rect',{x:-n.w/2+8,y:-16,width:32,height:32,rx:9,fill:color},g);
      text(n.grade,-n.w/2+24,6,17,'#06070d',800,'middle');const t=text(short(n.label,20),-n.w/2+50,5.5,15.5,'#eef0ff',600,'start');if(hidden)t.style.filter='blur(5px)'}
    else{text(n.kind,0,-5,11.5,hot?'#f9a8d4':c('mute'),500,'middle');const t=text(short(n.label,30),0,12,13.5,c('ink'),600,'middle');if(hidden)t.style.filter='blur(5px)'}
    el('title',{},g).textContent=hidden?n.type:(n.kind?n.kind+': ':'')+n.label;
    g.addEventListener('pointerdown',ev=>{g.setPointerCapture(ev.pointerId);const p=point(ev),dx=n.x-p.x,dy=n.y-p.y;
      g.onpointermove=m=>{const q=point(m);n.x=q.x+dx;n.y=q.y+dy;clamp(n);place()};g.onpointerup=g.onpointercancel=()=>{g.onpointermove=null}});
    g.addEventListener('pointerenter',()=>focus(n));g.addEventListener('pointerleave',()=>focus(null))}
  place()}
const point=ev=>{const r=svg.getBoundingClientRect();return{x:(ev.clientX-r.left)*W/r.width,y:(ev.clientY-r.top)*H/r.height}};
function place(){for(const n of data.nodes)n.g.setAttribute('transform',`translate(${n.x} ${n.y})`);
  for(const e of svg.querySelectorAll('path')){const a=byId.get(e.dataset.a),b=byId.get(e.dataset.b),mx=(a.x+b.x)/2;e.setAttribute('d',`M${a.x} ${a.y}C${mx} ${a.y} ${mx} ${b.y} ${b.x} ${b.y}`)}}
function focus(n){const near=n&&new Set([n.id,...data.edges.filter(e=>e.includes(n.id)).flat()]);
  for(const m of data.nodes)m.g.style.opacity=!n||near.has(m.id)?1:.25;
  for(const e of svg.querySelectorAll('path'))e.style.opacity=!n||e.dataset.a===n.id||e.dataset.b===n.id?1:.12}
document.getElementById('hide').onclick=ev=>{hidden=!hidden;ev.target.setAttribute('aria-pressed',hidden);ev.target.textContent=hidden?'Show details':'Hide details';document.body.classList.toggle('hidden',hidden);draw()};
document.getElementById('save').onclick=()=>{const copy=svg.cloneNode(true);copy.setAttribute('xmlns',NS);copy.setAttribute('width',W);copy.setAttribute('height',H);
  const bg=document.createElementNS(NS,'rect');bg.setAttribute('width',W);bg.setAttribute('height',H);bg.setAttribute('fill','#0a0b18');copy.prepend(bg);
  if(hidden)for(const t of copy.querySelectorAll('title'))t.remove();if(hidden)for(const t of copy.querySelectorAll('text'))if(t.style.filter)t.textContent='•'.repeat(8);
  const img=new Image();img.onload=()=>{const k=document.createElement('canvas');k.width=W*2;k.height=H*2;k.getContext('2d').drawImage(img,0,0,W*2,H*2);k.toBlob(b=>{const a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='selfdox-map.png';a.click()})};
  img.src='data:image/svg+xml;charset=utf-8,'+encodeURIComponent(new XMLSerializer().serializeToString(copy))};
const show=()=>{layout();draw()};show();let wide=svg.clientWidth<640;addEventListener('resize',()=>{const w=svg.clientWidth<640;if(w!==wide){wide=w;show()}});
matchMedia('(prefers-color-scheme: dark)').addEventListener('change',draw);
"""
