const dark=()=>!matchMedia('(prefers-color-scheme: light)').matches, css=n=>getComputedStyle(document.documentElement).getPropertyValue(n).trim();
const color=t=>(dark()?DARK:LIGHT)[Math.max(0,TYPES.indexOf(t))];
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const safeHref=u=>{const s=String(u??'').trim();if(!s||/[\x00-\x1f\x7f\\]/.test(s)||s.startsWith('//')||/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(s))return '#';return s};
const labelLine=d=>{const m=/^([A-Z][A-Za-z' ]{1,28}:)(.*)$/.exec(String(d??''));return m?'<b>'+esc(m[1])+'</b>'+esc(m[2]):esc(d??'')};
const nodes=(DATA.entities||[]).map((e,i)=>({...e,i,deg:0,x:0,y:0,vx:0,vy:0,name:e.name||'',type:e.type||'',kind:e.kind||(['owner','contact'].includes(e.identity)?'key':'shared'),attached_to:e.attached_to||[],names:e.names||[],descriptions:e.descriptions||[]})), byId=new Map(nodes.map(n=>[n.id,n]));
const links=(DATA.edges||[]).filter(f=>byId.has(f.s)&&byId.has(f.o)).map(f=>({...f,flags:f.flags||[],from:f.from||'',to:f.to||'',status:f.status||'',started_on:f.started_on||'',started_on_source:f.started_on_source||'',ended_on:f.ended_on||'',ended_by:f.ended_by||'',a:byId.get(f.s),b:byId.get(f.o)}));
links.forEach(l=>{l.a.deg++;l.b.deg++});
const homes=[];nodes.forEach(n=>{const c=n.attached_to.map(id=>byId.get(id)).find(x=>x&&x!==n);if(c){n.home=c;(c.locals=c.locals||[]).push(n);homes.push({a:n,b:c})}});
nodes.forEach(n=>{n.w=1+0.6*Math.sqrt(n.locals?n.locals.length:0);if(n.locals)n.R=40+5*Math.sqrt(n.locals.length)});
const hubs=nodes.filter(n=>n.locals);
const owner=nodes.find(n=>n.identity==='owner')||nodes.slice().sort((a,b)=>b.deg-a.deg)[0]||null;
const radius=n=>n===owner?13:(n.kind==='key'?6:n.kind==='local'?3.5:4)+Math.sqrt(n.deg)*2.2;
nodes.slice().sort((a,b)=>(b.pagerank||0)-(a.pagerank||0)||b.deg-a.deg).forEach((n,k)=>{const r=30*Math.sqrt(k),t=k*2.39996;n.x=r*Math.cos(t);n.y=r*Math.sin(t)});
function tick(alpha){
  for(let i=0;i<nodes.length;i++){const a=nodes[i];for(let j=i+1;j<nodes.length;j++){const b=nodes[j];let dx=a.x-b.x,dy=a.y-b.y,d2=dx*dx+dy*dy+0.01;
    if(d2>640000)continue;const own=a.home===b||b.home===a||(a.home&&a.home===b.home),f=6500*alpha/d2*(own?0.3:Math.max(a.w,b.w)),d=Math.sqrt(d2);dx/=d;dy/=d;a.vx+=dx*f;a.vy+=dy*f;b.vx-=dx*f;b.vy-=dy*f}}
  for(const l of links){let dx=l.b.x-l.a.x,dy=l.b.y-l.a.y,d=Math.sqrt(dx*dx+dy*dy)+0.01;const out=(l.a.home&&l.a.home!==l.b&&l.a.home!==l.b.home)||(l.b.home&&l.b.home!==l.a&&l.b.home!==l.a.home);
    const want=95+9*Math.min(l.a.deg,l.b.deg,12),f=(d-want)*0.04*alpha*(out?0.1:1);dx/=d;dy/=d;l.a.vx+=dx*f;l.a.vy+=dy*f;l.b.vx-=dx*f;l.b.vy-=dy*f}
  for(const l of homes){let dx=l.b.x-l.a.x,dy=l.b.y-l.a.y,d=Math.sqrt(dx*dx+dy*dy)+0.01;const f=(d-(26+5*Math.sqrt(l.b.locals.length)))*0.25*alpha;dx/=d;dy/=d;l.a.vx+=dx*f;l.a.vy+=dy*f;l.b.vx-=dx*f*0.1;l.b.vy-=dy*f*0.1}
  for(const c of hubs)for(const n of nodes){if(n===c||n.home===c)continue;let dx=n.x-c.x,dy=n.y-c.y,d=Math.sqrt(dx*dx+dy*dy)+0.01;const gap=c.R+(n.R||radius(n))+8-d;if(gap<=0)continue;
    const f=gap*0.3*alpha,back=n===owner||n.held?1:0.25;dx/=d;dy/=d;n.vx+=dx*f;n.vy+=dy*f;c.vx-=dx*f*back;c.vy-=dy*f*back}
  for(const n of nodes){n.vx-=n.x*0.012*alpha;n.vy-=n.y*0.012*alpha;if(n===owner||n.held){n.vx=n.vy=0;if(n===owner&&!n.held){n.x=n.y=0}continue}
    n.x+=n.vx=Math.max(-40,Math.min(40,n.vx*0.82));n.y+=n.vy=Math.max(-40,Math.min(40,n.vy*0.82))}}
for(let k=0;k<420;k++)tick(Math.max(0.05,1-k/420));
function settle(){const shift=(n,dx,dy)=>{n.x+=dx;n.y+=dy;(n.locals||[]).forEach(m=>{m.x+=dx;m.y+=dy})};
  for(const l of homes){const c=l.b,n=l.a,dx=n.x-c.x,dy=n.y-c.y,d=Math.sqrt(dx*dx+dy*dy)+0.01,most=c.R-radius(n)-5;if(d>most){n.x=c.x+dx/d*most;n.y=c.y+dy/d*most}}
  for(let k=0;k<80;k++){let moved=0;for(const c of hubs)for(const n of nodes){if(n===c||n.home)continue;let dx=n.x-c.x,dy=n.y-c.y,d=Math.sqrt(dx*dx+dy*dy);
      if(d<0.01){dx=1;dy=0;d=1}const gap=c.R+(n.R||radius(n))+8-d;if(gap<=0)continue;dx=dx/d*gap;dy=dy/d*gap;moved++;
      if(n===owner)shift(c,-dx,-dy);else if(n.locals){shift(n,dx/2,dy/2);if(c!==owner)shift(c,-dx/2,-dy/2)}else shift(n,dx,dy)}
    if(!moved)break}}
settle();
const cv=document.getElementById('c'),ctx=cv.getContext('2d'),tip=document.getElementById('tip'),side=document.getElementById('side');
let W=0,H=0,scale=1,ox=0,oy=0,sel=null,hover=null,hideRest=false,off=new Set(),allLabels=false,query='';
function fit(){if(!nodes.length||W<=0||H<=0){scale=1;ox=W/2;oy=H/2;return}
  let x0=1e9,x1=-1e9,y0=1e9,y1=-1e9;for(const n of nodes){x0=Math.min(x0,n.x);x1=Math.max(x1,n.x);y0=Math.min(y0,n.y);y1=Math.max(y1,n.y)}
  scale=Math.max(0.15,Math.min(2,0.92*Math.min(W/(x1-x0+80),H/(y1-y0+80))));ox=W/2-scale*(x0+x1)/2;oy=H/2-scale*(y0+y1)/2}
function size(){const r=cv.getBoundingClientRect(),d=devicePixelRatio||1;W=r.width;H=r.height;cv.width=Math.max(1,W*d);cv.height=Math.max(1,H*d);ctx.setTransform(d,0,0,d,0,0)}
let onlyServed=false;const hasServed=(DATA.entities||[]).some(e=>'served' in e);if(!hasServed)document.getElementById('servedbox').hidden=true;
const servedOk=l=>!onlyServed||(l.served!==false&&l.a.served!==false&&l.b.served!==false);
const showLink=l=>servedOk(l)&&!off.has(l.a.type)&&!off.has(l.b.type);
function visible(){const ls=links.filter(showLink),ns=new Set();ls.forEach(l=>{ns.add(l.a);ns.add(l.b)});nodes.forEach(n=>{if(!off.has(n.type)&&(!onlyServed||n.served!==false))ns.add(n)});return [ls,ns]}
function draw(){const [ls,ns]=visible();ctx.clearRect(0,0,W,H);const X=n=>ox+n.x*scale,Y=n=>oy+n.y*scale,near=sel?new Set([sel]):null;
  if(sel)ls.forEach(l=>{if(l.a===sel)near.add(l.b);if(l.b===sel)near.add(l.a)});
  if(sel){if(sel.home)near.add(sel.home);(sel.locals||[]).forEach(n=>near.add(n))}
  ctx.setLineDash([]);for(const c of nodes){if(!c.locals||!ns.has(c))continue;const inside=c.locals.filter(n=>ns.has(n));if(!inside.length)continue;
    let R=0;for(const n of inside)R=Math.max(R,Math.hypot(n.x-c.x,n.y-c.y)*scale+radius(n));R=Math.max(R+5,c.R*scale);
    const hot=sel&&(sel===c||sel.home===c),dim=sel&&!hot;ctx.beginPath();ctx.arc(X(c),Y(c),R,0,6.2832);
    if(dim&&hideRest)continue;ctx.globalAlpha=dim?0.015:hot?0.24:0.15;ctx.fillStyle=color(c.type);ctx.fill();ctx.globalAlpha=dim?0.04:hot?0.95:0.55;ctx.lineWidth=hot?1.6:1;ctx.strokeStyle=hot?css('--hot'):color(c.type);ctx.stroke()}
  ctx.lineWidth=1;for(const l of ls){const hot=sel&&(l.a===sel||l.b===sel);if(sel&&!hot&&hideRest)continue;ctx.globalAlpha=sel?(hot?0.95:0.015):0.55;ctx.strokeStyle=hot?css('--hot'):css('--edge');ctx.lineWidth=hot?1.6:1;
    ctx.setLineDash(l.status==='planned'||l.flags.some(f=>f.startsWith('planned'))?[4,3]:[]);ctx.beginPath();ctx.moveTo(X(l.a),Y(l.a));ctx.lineTo(X(l.b),Y(l.b));ctx.stroke();
    if(hot){ctx.setLineDash([]);ctx.globalAlpha=1;ctx.fillStyle=css('--muted');ctx.font='11px -apple-system,Helvetica,Arial';ctx.textAlign='center';ctx.fillText((l.predicate||'').replace('_',' '),(X(l.a)+X(l.b))/2,(Y(l.a)+Y(l.b))/2-3)}}
  ctx.setLineDash([]);const q=query.toLowerCase();
  const order=[...ns].sort((a,b)=>(b===sel)-(a===sel)||(b===owner)-(a===owner)||(b===hover)-(a===hover)||(b.kind==='key')-(a.kind==='key')||(b.pagerank||0)-(a.pagerank||0)||b.deg-a.deg),boxes=[];
  for(const n of order){const r=radius(n),dim=sel&&!near.has(n),hit=q&&n.name.toLowerCase().includes(q);if(dim&&hideRest&&!hit)continue;ctx.globalAlpha=dim?0.06:1;ctx.beginPath();ctx.arc(X(n),Y(n),r,0,6.2832);
    if(n.kind==='local'){ctx.fillStyle=css('--surface');ctx.fill();ctx.lineWidth=2;ctx.strokeStyle=hit||n===sel?css('--hot'):color(n.type);ctx.stroke();continue}
    ctx.fillStyle=color(n.type);ctx.fill();ctx.lineWidth=2;ctx.strokeStyle=hit||n===sel?css('--hot'):css('--surface');ctx.stroke();
    if(n.kind==='key'){ctx.beginPath();ctx.arc(X(n),Y(n),r+3,0,6.2832);ctx.lineWidth=1.5;ctx.strokeStyle=hit||n===sel?css('--hot'):color(n.type);ctx.stroke()}}
  if(sel&&ns.has(sel)){const r=radius(sel),x=X(sel),y=Y(sel);ctx.globalAlpha=0.16;ctx.beginPath();ctx.arc(x,y,r+14,0,6.2832);ctx.fillStyle=css('--hot');ctx.fill();ctx.globalAlpha=1;ctx.beginPath();ctx.arc(x,y,r+8,0,6.2832);ctx.lineWidth=3;ctx.strokeStyle=css('--hot');ctx.stroke();ctx.beginPath();ctx.arc(x,y,r+3,0,6.2832);ctx.lineWidth=1.5;ctx.strokeStyle=css('--surface');ctx.stroke()}
  for(const n of order){const must=(sel&&near.has(n))||(!sel&&allLabels)||(!sel&&n===owner)||n===hover||n===sel||(q&&n.name.toLowerCase().includes(q));if(sel&&!near.has(n)&&!must)continue;
    ctx.font=(n===sel||n===owner?'600 ':'')+'12px -apple-system,Helvetica,Arial';const w=ctx.measureText(n.name).width,x=X(n),y=Y(n)+radius(n)+12,box=[x-w/2-3,y-11,x+w/2+3,y+4];
    if(!must&&boxes.some(b=>box[0]<b[2]&&box[2]>b[0]&&box[1]<b[3]&&box[3]>b[1]))continue;boxes.push(box);ctx.globalAlpha=1;ctx.fillStyle=css('--text');ctx.textAlign='center';ctx.fillText(n.name,x,y)}
  if(owner&&ns.has(owner))for(const L of loops()){const hot=hoverLoop&&hoverLoop.s===L.s;if(sel&&sel!==owner&&hideRest)continue;ctx.globalAlpha=sel&&sel!==owner?0.05:1;ctx.beginPath();ctx.arc(L.x,L.y,L.r,0,6.2832);
    ctx.lineWidth=hot?2.2:L.s.kind==='year'?1.8:1.1;ctx.strokeStyle=hot?css('--hot'):L.s.kind==='year'?css('--text'):css('--muted');ctx.stroke()}
  ctx.globalAlpha=1;document.getElementById('back').hidden=!sel;document.getElementById('count').textContent=ns.size+' entities, '+ls.length+' edges shown'+(selfEdges.length?' · '+selfEdges.length+' summary edges from you to yourself':'')}
const selfEdges=((owner&&owner.summaries)||[]).slice().sort((a,b)=>(b.kind==='year')-(a.kind==='year')||(a.period||'').localeCompare(b.period||''));let hoverLoop=null;
function loops(){const out=[],n=selfEdges.length;if(!n||!owner)return out;const R0=radius(owner)*Math.max(1,Math.min(scale,2.2)),cx=ox+owner.x*scale,cy=oy+owner.y*scale;
  const rl=Math.max(3.5,Math.min(9,34/Math.sqrt(n)))*Math.max(0.8,Math.min(scale,1.8));let i=0,ring=0;
  while(i<n){const D=R0+rl+ring*(2*rl+3),cap=Math.max(6,Math.floor(2*Math.PI*D/(2*rl+3))),k=Math.min(cap,n-i);
    for(let j=0;j<k;j++,i++){const t=-Math.PI/2+2*Math.PI*j/k,s=selfEdges[i];out.push({s,x:cx+D*Math.cos(t),y:cy+D*Math.sin(t),r:s.kind==='year'?rl*1.25:rl})}ring++}
  return out}
function pickLoop(mx,my){if(!owner)return null;const [,ns]=visible();if(!ns.has(owner))return null;for(const L of loops()){if(Math.hypot(L.x-mx,L.y-my)<=L.r+3)return L}return null}
function pick(mx,my){let best=null,bd=1e9;const [,ns]=visible();for(const n of ns){const dx=ox+n.x*scale-mx,dy=oy+n.y*scale-my,d=Math.sqrt(dx*dx+dy*dy)-radius(n);if(d<8&&d<bd){bd=d;best=n}}return best}
const MONTH_NAMES=['January','February','March','April','May','June','July','August','September','October','November','December'],
  dayName=d=>{const m=/^(\d{2})-(\d{2})$/.exec(String(d??''));if(!m)return String(d??'');const mo=+m[1],da=+m[2];if(mo<1||mo>12||da<1||da>31)return String(d);return MONTH_NAMES[mo-1]+' '+da},
  PAST_LBL={'Lives in':'Past homes','From':'Earlier origin','Works at':'Past roles','Studied at':'Education','Partner':'Past partners','Family':'Family (ended)','Groups':'Past groups','Where':'Past locations'},
  cleanFlag=x=>{const s=String(x||'').replace(/_/g,' ').trim();return (s==='not shown'||s==='not confirmed')?'unconfirmed':s},
  fieldItem=i=>{const when=i.status==='ended'?(i.until&&i.ended_by!=='superseded'?'until '+i.until.slice(0,7):'ended'):i.status==='planned'?'planned':(i.since?(i.since_source==='stated'?'since ':'by ')+i.since.slice(0,7):'');
    const bits=[when,cleanFlag((i.note||'').replace(/_/g,' ')),i.unsure?'unsure which is current':''].filter(Boolean).join(', ');
    const meta=bits?(i.status==='planned'?` (${esc(bits)})`:` <span class="dim">(${esc(bits)})</span>`):'';
    const label=i.id?`<a data-id="${esc(i.id)}">${esc(i.name??'')}</a>`:esc(i.name??'');
    const link=label+meta;
    return i.status==='planned'?`<span class="dim">${link}</span>`:link},
  fieldLines=c=>((c&&c.fields)||[]).map(f=>{const items=f.items||[],now=items.filter(i=>i.status!=='ended');
    if(!now.length)return '';return `<p><b>${esc(f.label)}:</b> ${now.map(fieldItem).join('; ')}</p>`}).join(''),
  pastFieldLines=c=>((c&&c.fields)||[]).map(f=>{const past=(f.items||[]).filter(i=>i.status==='ended');
    if(!past.length)return '';const pl=PAST_LBL[f.label]||('Past '+String(f.label||'').toLowerCase());
    return `<p><b>${esc(pl)}:</b> ${past.map(fieldItem).join('; ')}</p>`}).join(''),
  distinctAliases=(nm,xs)=>{const base=String(nm||'').toLowerCase().replace(/\s+/g,' ').trim(),seen=new Set([base]),out=[];
    for(const x of (xs||[])){const k=String(x||'').toLowerCase().replace(/\s+/g,' ').trim();if(k&&!seen.has(k)){seen.add(k);out.push(String(x).trim())}}return out},
  cardLine=c=>{if(!c)return '';const out=[];if(c.birthday)out.push('<b>Birthday:</b> '+esc(dayName(c.birthday)));else if((c.birthday_also||[]).length)out.push('<b>Birthday:</b> unsure, '+c.birthday_also.map(dayName).map(esc).join(' or '));
    if((c.allergies||[]).length)out.push('<b>Allergies:</b> '+c.allergies.map(esc).join('; '));if((c.diet||[]).length)out.push('<b>Diet:</b> '+c.diet.map(esc).join('; '));return out.length?'<p>'+out.join(' · ')+'</p>':''};
function panel(n){if(!n){side.innerHTML='<p class="dim">Click a node to see what the graph holds about it. Drag to move, scroll to zoom.</p>';return}
  const mine=links.filter(l=>(l.a===n||l.b===n)&&servedOk(l)),row=l=>{const out=l.a===n,o=out?l.b:l.a;
    const stLbl=l.status?esc(l.status)+' · ':'',startLbl=l.started_on?(l.started_on_source==='stated'?'since ':'by ')+esc(l.started_on.slice(0,7))+' · ':(l.from?'from '+esc(l.from.slice(0,7))+' · ':''),endLbl=l.to&&l.ended_by!=='superseded'?'until '+esc(l.to.slice(0,7))+' · ':'';
    return `<li>${out?'':'← '}<b>${esc((l.predicate||'').replace(/_/g,' '))}</b>${out?' → ':' '}<a data-id="${esc(o.id)}">${esc(o.name)}</a> <span class="dim">${esc((o.type||'').toLowerCase())}</span>`+
    `<div class="dim">${stLbl}${startLbl}${endLbl}${l.flags.map(f=>esc(f.split('@')[0])).filter((v,i,a)=>a.indexOf(v)===i).join(', ')}${l.flags.length?' · ':''}${esc(l.messages??0)} messages</div></li>`};
  const home=n.attached_to.map(id=>byId.get(id)).filter(Boolean).map(c=>`<a data-id="${esc(c.id)}">${esc(c.name)}</a>`).join(', ');
  const CARDED=new Set(['romantic','family_of','lives_in','from_place','works_at','studied_at','member_of','event_location']),
    OUT={friend_of:'Friends',works_with:'Works with',does_activity:'Does',owns:'Owns',traveled_to:'Trips',attended:'Went to',event_activity:'Activity',located_in:'Inside'},
    IN={attended:'Who went',friend_of:'Friends',works_with:'Works with',located_in:'Has inside'},groups={};
  mine.forEach(l=>{if(CARDED.has(l.predicate))return;const out=l.a===n,o=out?l.b:l.a,label=out?(OUT[l.predicate]||(l.predicate||'').replace(/_/g,' ')):(IN[l.predicate]||'← '+(l.predicate||'').replace(/_/g,' '));
    const flags=l.flags.map(f=>cleanFlag(f.split('@')[0])).filter(Boolean),from=l.from&&!l.from.startsWith('2000-01-01')?l.from.slice(0,7):'';
    const byK=(groups[label]=groups[label]||new Map()),slot=byK.get(o.id);
    if(!slot){byK.set(o.id,{from,o,flags:new Set(flags),count:1})}else{slot.count+=1;flags.forEach(fl=>slot.flags.add(fl));if(from>slot.from)slot.from=from}});
  const extraTies=[];
  const tieLines=Object.keys(groups).sort((a,b)=>(a!=='Who went')-(b!=='Who went')||a.localeCompare(b)).map(k=>{
    const xs=[...groups[k].values()].sort((a,b)=>b.from.localeCompare(a.from)||b.count-a.count).map(s=>{
      const bits=[s.from,s.count>1?'×'+s.count:'',...[...s.flags].sort()].filter(Boolean).join(', ');
      return `<a data-id="${esc(s.o.id)}">${esc(s.o.name)}</a>`+(bits?` <span class="dim">(${esc(bits)})</span>`:'')});
    if(xs.length>6)extraTies.push(`<p><b>More ${esc(k.toLowerCase())}:</b> ${xs.slice(6).join('; ')}</p>`);
    return `<p><b>${esc(k)}:</b> ${xs.slice(0,6).join('; ')}${xs.length>6?` <span class="dim">(+${xs.length-6} earlier)</span>`:''}</p>`}).join('');
  const TOP=new Set(['Partner','Family']),allFields=(n.card&&n.card.fields)||[],
    closest=fieldLines({fields:allFields.filter(f=>TOP.has(f.label))});
  const cardBody=closest+cardLine(n.card)+fieldLines({fields:allFields.filter(f=>!TOP.has(f.label))})+tieLines,
    pastHtml=pastFieldLines(n.card)+extraTies.join(''),
    aliases=distinctAliases(n.name,n.names),
    histParts=[pastHtml,aliases.length?`<p class="dim">Also written as: ${aliases.map(esc).join(', ')}</p>`:''].filter(Boolean).join(''),
    who=n.identity==='contact'?'saved contact':n.identity==='owner'?'you':n.kind==='local'?'local to one chat':n.kind==='shared'?'shared across chats':'';
  side.innerHTML=`<h2>${esc(n.name)}</h2><div class="type"><span class="dot" style="background:${color(n.type)}"></span> ${esc(n.type.toLowerCase())}${who?' · '+who:''}${n.served===false?' · not shown to your assistant':''}</div>`+
    (home?`<p class="dim">came up in the conversation with ${home}</p>`:'')+
    (n.description?`<p class="lead">${esc(n.description)}</p>`:'')+
    (n.long_description!==undefined&&n.long_description!==null?(n.long_description?`<div class="bio">${n.long_description.split(/\n+/).map(d=>`<p>${labelLine(d)}</p>`).join('')}</div>`:'')
      :n.descriptions.filter(d=>d!==n.description).map(d=>`<p>${esc(d)}</p>`).join(''))+
    (cardBody?`<div class="cardbox">${cardBody}</div>`:'')+
    (histParts?`<details class="sum"><summary>Earlier &amp; aliases</summary>${histParts}</details>`:'')+
    ((n.summaries||[]).length?`<h3 class="sec">${n.identity==='owner'?'Your years and months':'Month by month with you'} (${n.summaries.length})</h3>`+n.summaries.map(s=>`<details class="sum" data-p="${esc(s.period??'')}"><summary>${esc(s.period??'')}${s.kind==='year'?' · the year':''}</summary><p>${esc(s.text??'')}</p></details>`).join(''):'')+
    `<details class="sum"><summary>Every edge, with where it came from (${mine.length})</summary><ul>${mine.map(row).join('')}</ul></details>`+
    ((n.lines||[]).length?`<details class="sum"><summary>Notes it was written from (${n.lines.length})</summary><ul>${n.lines.map(l=>`<li><span class="dim">${esc(l.month??'')} · ${esc((l.category||'').replace(/_/g,' '))}</span> ${esc(l.text??'')} <span class="dim">(${esc(l.basis??'')}, ${esc((l.status||'').replace(/_/g,' '))})</span></li>`).join('')}</ul></details>`:'')+
    (n.descriptions.length&&n.long_description?`<details class="sum"><summary>Earlier notes about it (${n.descriptions.length})</summary>${n.descriptions.map(d=>`<p class="dim">${esc(d)}</p>`).join('')}</details>`:'');
  side.querySelectorAll('a[data-id]').forEach(a=>a.onclick=()=>{const target=byId.get(a.dataset.id);if(target){sel=target;panel(sel);draw()}})}
let drag=null,moved=false;
cv.onmousedown=e=>{const n=pick(e.offsetX,e.offsetY);drag={n,x:e.offsetX,y:e.offsetY};moved=false;if(n)n.held=true};
cv.onmousemove=e=>{if(drag){const dx=e.offsetX-drag.x,dy=e.offsetY-drag.y;if(Math.abs(dx)+Math.abs(dy)>2)moved=true;if(drag.n){drag.n.x+=dx/scale;drag.n.y+=dy/scale}else{ox+=dx;oy+=dy}drag.x=e.offsetX;drag.y=e.offsetY;draw();return}
  const L=pickLoop(e.offsetX,e.offsetY);if((L&&L.s)!==(hoverLoop&&hoverLoop.s)){hoverLoop=L;draw()}
  if(L){tip.style.display='block';tip.style.left=(e.offsetX+12)+'px';tip.style.top=(e.offsetY+12)+'px';tip.textContent=L.s.period+' · your '+L.s.kind+' · a summary edge from you to yourself';return}
  const n=pick(e.offsetX,e.offsetY);if(n!==hover){hover=n;draw()}if(n){tip.style.display='block';tip.style.left=(e.offsetX+12)+'px';tip.style.top=(e.offsetY+12)+'px';tip.textContent=n.name+' · '+n.type.toLowerCase()+' · '+n.deg+' edges'+(n.home?' · local to the conversation with '+n.home.name:n.locals?' · '+n.locals.length+' local to this conversation':'')}else tip.style.display='none'};
window.onmouseup=()=>{if(drag){if(drag.n)drag.n.held=false;if(!moved){const L=!drag.n&&pickLoop(drag.x,drag.y);sel=L?owner:(drag.n||null);panel(sel);try{if(parent!==window)parent.postMessage({graphSelect:sel?sel.name:null,from:window.name},'*')}catch(x){}
      if(L){const d=[...side.querySelectorAll('details.sum')].find(x=>x.dataset.p===L.s.period);if(d){d.open=true;d.scrollIntoView({block:'center'})}}}drag=null;draw()}};
cv.onmouseleave=()=>{hover=null;tip.style.display='none';draw()};
cv.onwheel=e=>{e.preventDefault();const k=Math.exp(-e.deltaY*0.0015),s=Math.max(0.15,Math.min(6,scale*k));ox=e.offsetX-(e.offsetX-ox)*s/scale;oy=e.offsetY-(e.offsetY-oy)*s/scale;scale=s;draw()};
const legend=document.getElementById('legend');TYPES.filter(t=>nodes.some(n=>n.type===t)).forEach(t=>{const c=document.createElement('span');c.className='chip';
  c.innerHTML=`<span class="dot" style="background:${color(t)}"></span>${t.toLowerCase()} <span class="dim">${nodes.filter(n=>n.type===t).length}</span>`;c.onclick=()=>{off.has(t)?off.delete(t):off.add(t);c.classList.toggle('off');draw()};legend.appendChild(c)});
document.getElementById('served').onchange=e=>{onlyServed=e.target.checked;draw()};document.getElementById('labels').onchange=e=>{allLabels=e.target.checked;draw()};
document.getElementById('q').oninput=e=>{query=e.target.value.trim();const hit=query&&nodes.find(n=>n.name.toLowerCase().includes(query.toLowerCase()));if(hit){sel=hit;panel(sel)}draw()};
document.getElementById('tbl').insertAdjacentHTML('beforeend',links.map(l=>`<tr><td>${esc(l.subject??l.a.name??'')}</td><td>${esc(l.predicate??'')}</td><td>${esc(l.object??l.b.name??'')}</td><td>${esc(l.status||'')}</td><td>${esc(l.from?l.from.slice(0,7):'')}</td><td>${esc(l.to&&l.ended_by!=='superseded'?l.to.slice(0,7):'')}</td><td>${esc(l.flags.join(' '))}</td><td>${esc(l.messages??0)}</td></tr>`).join(''));
const head=document.getElementById('head'),headH=()=>document.documentElement.style.setProperty('--head',head.offsetHeight+'px');
const restBtn=document.getElementById('rest');restBtn.onclick=()=>{hideRest=!hideRest;restBtn.textContent=hideRest?'Hide rest':'Dim rest';draw()};
const tellParent=()=>{try{if(parent!==window)parent.postMessage({graphSelect:sel?sel.name:null,from:window.name},'*')}catch(x){}};
const clearFocus=()=>{sel=null;panel(null);fit();draw();tellParent()};
document.getElementById('back').onclick=clearFocus;
if(window.addEventListener){
window.addEventListener('keydown',e=>{if(e.key==='Escape'&&sel)clearFocus()});
window.addEventListener('message',e=>{const d=e.data;if(!d||!('graphSelect' in d)||e.source===window)return;const nm=d.graphSelect,low=nm&&String(nm).toLowerCase();
  const hit=low&&(nodes.find(n=>n.name.toLowerCase()===low));sel=hit||null;panel(sel);if(!sel)fit();draw()});
}
function selectFromHash(){const m=/^#entity=(.+)$/.exec(location.hash||'');if(!m)return;try{const id=decodeURIComponent(m[1]),hit=byId.get(id);if(hit){sel=hit;panel(sel)}}catch(_){}}
function start(){headH();size();fit();selectFromHash();draw()}
window.onresize=()=>{headH();size();draw()};
if(typeof ResizeObserver!=='undefined'){new ResizeObserver(()=>{headH();size();draw()}).observe(document.getElementById('stage'))}
matchMedia('(prefers-color-scheme: dark)').onchange=draw;matchMedia('(prefers-color-scheme: light)').onchange=draw;start();
