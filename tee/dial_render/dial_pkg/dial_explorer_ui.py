"""The page around the "Decade as a Dial" explorer: styles, markup and behaviour, one self-contained offline document.

`dial_explorer.py` builds the data and calls `build_page`; nothing here reads a database. The page loads and sends nothing: the CSP below
blocks resource loads, connections and form submissions (it does not govern navigation), `<style>` holds no `url(...)`,
the `<head>` holds no `<link>`, and the script holds no network-capable API, no scheme-with-host string (the SVG namespace is joined from
two parts) and no hard-coded date: the dial's first month and length (`y0`, `m0`, `nm`) arrive in the data.

Cards: a place, a school, a workplace, a group and an interest each have a card (`Ent` models it, `renderEntity` draws it).
Whatever opens one (`openSel`) also shows it on the dial: beside the person it was opened from when it is one of their surroundings, otherwise as a mark
of its own among the people tied to it, which can be dragged.
Shared moments (derived "episodes") are retired: the data carries none (`E`, a person's `ep` and `sm`, a place's `ep` are gone), and no surface here
counts, lists, searches, ticks or draws one. Life milestones (`me.ms`) are separate and stay.
"""
import html
import json
import re

CSP_META = (
    '<meta http-equiv="Content-Security-Policy" '
    'content="default-src \'none\'; script-src \'unsafe-inline\'; style-src \'unsafe-inline\'; '
    'img-src data:; font-src data:; connect-src \'none\'; form-action \'none\'; base-uri \'none\'">'
)

CSS = r'''
:root{
  --serif:ui-serif,"New York","Iowan Old Style","Palatino Linotype",Palatino,Georgia,serif;
  --sans:-apple-system,BlinkMacSystemFont,"SF Pro Text","SF Pro Display",system-ui,"Helvetica Neue",Arial,sans-serif;
  --rail:76px;--list-w:clamp(296px,30vw,392px);--pane-w:clamp(360px,42vw,520px);
  --dial-h:min(100vw,50vh);
  --ease:cubic-bezier(.22,.8,.24,1);
}
@supports (height:1dvh){:root{--dial-h:min(100vw,50dvh)}}
html[data-theme="dark"]{color-scheme:dark;
  --bg:#171a18;--bg2:#1e211f;--bg3:#272b28;--sunk:#111312;
  --ink:#f0ece4;--ink2:#d3cdc3;--ink3:#9a9288;--read:#e6e1d8;--dot:#f0ece4;--glow:0;
  --line:rgba(252,251,248,.12);--line2:rgba(252,251,248,.22);
  --accent:#7db8a4;--accent-weak:rgba(125,184,164,.16);--on-accent:#171a18;
  --fam:#d9be79;--con:#8eaedc;--shadow:0 24px 70px rgba(0,0,0,.55);
  --h1:#26443c;--h2:#30564b;--h3:#3a685a;--h4:#46776b;--h5:#568a7b;--h6:#69a08e;--h7:#81b4a3;--h8:#9bc8b7;--h9:#b8ddcf}
html[data-theme="light"]{color-scheme:light;
  --bg:#fff9ef;--bg2:#fffdf8;--bg3:#fbe1c6;--sunk:#e7eee4;
  --ink:#153e32;--ink2:#3e584e;--ink3:#51685e;--read:#153e32;--dot:#153e32;--glow:.08;
  --line:#dadbd0;--line2:#c7cbbd;
  --accent:#b33c05;--accent-weak:rgba(179,60,5,.10);--on-accent:#ffffff;
  --fam:#8a5a00;--con:#1f6f50;--shadow:0 24px 70px rgba(21,62,50,.14);
  --h1:#e5cfa8;--h2:#dfb986;--h3:#d99e63;--h4:#cf8042;--h5:#c56129;--h6:#b33c05;--h7:#983109;--h8:#7b260b;--h9:#5e1c0a}

*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
html,body{height:100%;margin:0}
body{font-family:var(--sans);font-size:16px;line-height:1.45;color:var(--ink);background:var(--bg);
  -webkit-font-smoothing:antialiased;overflow:hidden;overscroll-behavior:none;
  -webkit-tap-highlight-color:transparent;touch-action:manipulation}
button,input,select{font:inherit;color:inherit}
button{background:none;border:0;padding:0;margin:0;text-align:inherit;cursor:pointer;-webkit-appearance:none;appearance:none}
h1,h2,h3,p,dl,dd,dt,ol,ul,figure{margin:0;padding:0}
ul,ol{list-style:none}
:focus{outline:none}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:8px}
[hidden]{display:none!important}
::selection{background:var(--accent-weak)}

/* ---------- shell */
#app{height:100vh;height:100dvh;display:grid;grid-template-columns:var(--rail) minmax(0,1fr);position:relative;overflow:hidden;background:var(--bg)}
#rail{display:flex;flex-direction:column;align-items:center;gap:4px;z-index:30;background:var(--bg);border-right:1px solid var(--line);
  padding:calc(16px + env(safe-area-inset-top)) 0 calc(12px + env(safe-area-inset-bottom)) env(safe-area-inset-left)}
.rail-me{width:46px;height:46px;border-radius:50%;border:1px solid var(--line2);font:600 15px var(--serif);display:grid;place-items:center;margin-bottom:16px;color:var(--ink)}
.rail-me[aria-current="true"]{border-color:var(--accent);color:var(--accent)}
.rail-btn{width:64px;min-height:58px;border-radius:14px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:5px;
  color:var(--ink3);font-size:11px;font-weight:600;letter-spacing:.025em}
.rail-btn svg{width:24px;height:24px;stroke:currentColor;fill:none;stroke-width:1.6;stroke-linecap:round;stroke-linejoin:round}
.rail-btn[aria-current="page"]{color:var(--ink);background:var(--bg3)}
.rail-btn[aria-current="page"] svg{stroke:var(--accent)}
.rail-btn:active,.rail-me:active{background:var(--bg3)}
.rail-btn,.rail-me,.btn,.icon-btn,.chip,.more,.row,.ccard,.fact,.yr-index button,.dos-nav button{transition:background-color .22s,border-color .22s,color .22s,transform .22s var(--ease)}
.rail-btn:active,.rail-me:active,.btn:active,.icon-btn:active,.chip:active,.more:active,.row:active,.ccard:active,.fact:active{transition-duration:0s}
.btn:active,.icon-btn:active,.chip:active,.rail-me:active{transform:scale(.96)}
.rail-spacer{flex:1}
#stage{position:relative;min-width:0;min-height:0;overflow:hidden}
.view{position:absolute;inset:0;display:none;min-height:0;min-width:0}
#app[data-view="dial"] #v-dial,#app[data-view="years"] #v-years{display:grid}
#app[data-view="people"] #v-people,#app[data-view="circles"] #v-circles,#app[data-view="places"] #v-places{display:flex}
.view.entering{animation:viewIn .32s var(--ease) both}
@keyframes viewIn{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}

/* ---------- atoms */
.eyebrow{font:600 11px/1.25 var(--sans);letter-spacing:.09em;text-transform:uppercase;color:var(--ink3)}
.btn{min-height:44px;padding:0 16px;border-radius:12px;border:1px solid var(--line2);font-weight:600;font-size:14px;display:inline-flex;align-items:center;justify-content:center;gap:8px;white-space:nowrap;color:var(--ink)}
.btn:active{background:var(--bg3)}
.btn.quiet{border-color:transparent;color:var(--ink2);padding:0 10px}
.btn svg{width:18px;height:18px;stroke:currentColor;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.btn[disabled]{opacity:.35;pointer-events:none}
.icon-btn{width:44px;height:44px;border-radius:12px;display:grid;place-items:center;color:var(--ink2);flex:none}
.icon-btn:active{background:var(--bg3)}
.icon-btn svg{width:22px;height:22px;stroke:currentColor;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.pick{-webkit-appearance:none;appearance:none;min-height:44px;max-width:100%;padding:0 34px 0 14px;border-radius:12px;border:1px solid var(--line2);
  background-color:var(--bg2);
  background-image:linear-gradient(45deg,transparent 50%,#879088 50%),linear-gradient(135deg,#879088 50%,transparent 50%);
  background-position:calc(100% - 19px) 53%,calc(100% - 14px) 53%;background-size:5px 5px,5px 5px;background-repeat:no-repeat;
  font-weight:600;font-size:14px;color:var(--ink);text-overflow:ellipsis;cursor:pointer}
.av{flex:none;width:40px;height:40px;border-radius:50%;display:grid;place-items:center;font:600 13px var(--sans);letter-spacing:.03em;
  color:var(--ink);background:var(--bg3);border:1px solid var(--line2)}
.av.r1{color:var(--fam);border-color:color-mix(in srgb,var(--fam) 48%,transparent)}
.av.r2{color:var(--con);border-color:color-mix(in srgb,var(--con) 44%,transparent)}
.av.big{width:62px;height:62px;font:600 21px var(--serif);letter-spacing:0}
.av.me{color:var(--accent);border-color:var(--accent)}
.row{display:flex;align-items:center;gap:12px;width:100%;min-height:60px;padding:8px 12px;border-radius:14px;text-align:left;color:var(--ink)}
button.row:active{background:var(--bg3)}
.row[aria-selected="true"]{background:var(--bg3);box-shadow:inset 0 0 0 1px var(--line2)}
.row-main{flex:1;min-width:0;display:flex;flex-direction:column;gap:2px}
.row-main b{font-weight:600;font-size:16px;line-height:1.25;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.row-main i{font-style:normal;font-size:13px;line-height:1.3;color:var(--ink2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.row.wrap .row-main i{white-space:normal;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical}
.row-side{flex:none;display:flex;flex-direction:column;align-items:flex-end;gap:6px}
.row-side em{font-style:normal;font-size:12px;line-height:1;color:var(--ink3);font-variant-numeric:tabular-nums}
.row-count{font:500 20px/1 var(--serif);color:var(--ink2);font-variant-numeric:tabular-nums lining-nums}
.row-side{gap:5px}
.strip-wrap{display:block;width:120px}
.strip{width:100%;height:24px;display:block;shape-rendering:crispEdges}
.strip .bg{fill:var(--line2)}
.strip .yt{fill:var(--ink3);opacity:.6}
.strip-ax{display:block;position:relative;height:9px;margin-top:1px;font:500 8.5px/9px var(--sans);letter-spacing:.03em;color:var(--ink3);font-variant-numeric:tabular-nums lining-nums}
.strip-ax i{position:absolute;top:0;font-style:normal;transform:translateX(-50%)}
.strip-ax i:first-child{transform:none}
.row.quiet .strip{opacity:.62}
.more,.readon{min-height:44px;padding:0 12px;font-weight:600;font-size:14px;color:var(--accent);border-radius:10px}
.more:active,.readon:active{background:var(--accent-weak)}
.readon{margin:6px 0 0 -12px;transition:background-color .22s}
.sub>.more,.dos section>.more{margin-left:-12px}

/* ---------- the dial */
#v-dial{grid-template-columns:minmax(0,1fr) var(--pane-w)}
.dial-wrap{position:relative;min-width:0;min-height:0;display:flex;flex-direction:column}
.dial-stage{position:relative;flex:1;min-height:0;min-width:0;touch-action:none;-webkit-user-select:none;user-select:none}
.dial-stage.rim-hot{cursor:pointer}
.text-heat{flex:none;padding:2px 22px 8px;color:var(--ink2);font-size:12px}
.text-heat[hidden]{display:none}
.text-heat-head{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}
.text-heat-track{display:flex;gap:1px;height:13px;margin-top:5px}
.text-heat-track.dense{gap:0}
.text-heat-track i{flex:1;min-width:0;background:var(--accent)}
.text-heat-track .unknown{background:repeating-linear-gradient(135deg,var(--line2) 0 2px,transparent 2px 4px)}
.text-heat-track .l0{background:var(--line2)}
.text-heat-track .l1{opacity:.2}.text-heat-track .l2{opacity:.29}.text-heat-track .l3{opacity:.38}
.text-heat-track .l4{opacity:.47}.text-heat-track .l5{opacity:.56}.text-heat-track .l6{opacity:.65}
.text-heat-track .l7{opacity:.74}.text-heat-track .l8{opacity:.86}.text-heat-track .l9{opacity:1}
.text-heat input{width:100%;height:28px;margin:0;accent-color:var(--accent)}
.text-heat-scale{display:flex;justify-content:space-between;gap:8px;color:var(--ink3)}
/* the margin round the dial is part of the stage, so a finger on a year number has room beyond the number itself */
#dialsvg{position:absolute;left:14px;top:9px;width:calc(100% - 28px);height:calc(100% - 18px);touch-action:none;-webkit-user-select:none;user-select:none;display:block;overflow:visible}
.dial-tools{flex:none;display:flex;gap:8px;padding:calc(16px + env(safe-area-inset-top)) 18px 0}
.dial-tools .pick{max-width:240px;min-width:0}
/* a marginal note, set in the corner the round dial leaves free: what on the dial answers to a touch */
.dial-guide{position:absolute;right:18px;top:calc(14px + env(safe-area-inset-top));width:232px;pointer-events:none;color:var(--ink2);font-size:12px;line-height:1.36}
.dial-guide.off{display:none}
.dial-wrap.guided .dial-tools{padding-right:258px}
.dial-guide .eyebrow{font-size:10.5px;display:flex;align-items:center;gap:8px;margin-bottom:7px}
.dial-guide .eyebrow::after{content:"";flex:1;height:1px;background:var(--line2)}
.dial-guide li{display:grid;grid-template-columns:15px minmax(0,1fr);column-gap:8px;align-items:start;text-wrap:pretty}
.dial-guide li+li{margin-top:5px}
.dial-guide b{font-weight:600;color:var(--ink)}
.dial-guide svg{width:15px;height:15px;margin-top:.5px;stroke:var(--accent);fill:none;stroke-width:1.3;stroke-linecap:round;stroke-linejoin:round;overflow:visible}
.dial-guide svg .f{fill:var(--accent);stroke:none}
.dial-legend .cue{display:none}
.dial-legend.cue .cue{display:inline-flex}
.dial-legend{flex:none;padding:6px 22px calc(16px + env(safe-area-inset-bottom));display:flex;flex-wrap:wrap;gap:6px 18px;align-items:center;font-size:12.5px;color:var(--ink2)}
.dial-legend span.n{color:var(--ink3)}
.dial-legend span{display:inline-flex;align-items:center;gap:7px;white-space:nowrap}
.dial-legend i{width:10px;height:10px;border-radius:50%;background:var(--dot);display:inline-block;flex:none}
.dial-legend i.h{background:none;border:1.5px solid var(--ink2)}
.dial-legend i.f{background:var(--fam)}
.dial-legend i.c{background:var(--con)}
.ring{fill:none;stroke:var(--line);stroke-width:1}
.tick{stroke:var(--ink);stroke-width:1.5;stroke-linecap:round;opacity:.4}
.tick.jan{opacity:.95;stroke-width:2.4}
.tick.fut{opacity:.13}
.tick.pon{stroke:var(--accent);opacity:1;stroke-width:2.6}
.tick.poff{opacity:.13}
.yrnum{font:600 17px var(--sans);font-size:calc(var(--u,1.5)*13px);fill:var(--ink2);letter-spacing:.06em;text-anchor:middle;dominant-baseline:central;font-variant-numeric:tabular-nums lining-nums}
.yrnum.fut{opacity:.32}
.yrnum.on{fill:var(--accent)}
/* the rim answers to touch: a year number or a month tick warms under a pointer, deepens under a finger, and stays lit while its summary is open */
.yrnum,.gapmark{transition:fill .2s,opacity .2s}
.yrnum.hot,.gapmark.hot{fill:var(--ink);opacity:1}
.yrnum.sel,.gapmark.sel{fill:var(--accent);opacity:1;font-weight:700}
.yrnum.invite{animation:invite 1s ease-in-out;animation-delay:calc(var(--k,0)*85ms)}
@keyframes invite{50%{fill:var(--accent);opacity:1}}
.rimhit{fill:var(--accent);opacity:0;pointer-events:none;transition:opacity .2s}
.rimhit.hot{opacity:.12}
.rimhit.press{opacity:.24;transition-duration:0s}
.rimsel{pointer-events:none;animation:tiesIn .3s ease-out both}
.rimsel .cell{fill:var(--accent);opacity:.24}
.rimsel .band{fill:var(--accent);opacity:.11}
.rimsel .wedge{fill:var(--accent);opacity:.05}
.rimsel .edge{fill:none;stroke:var(--accent);stroke-width:calc(var(--u,1.5)*1.6px);stroke-linecap:round}
.tick.msel{stroke:var(--accent);opacity:1;stroke-width:3}
.d.fresh{stroke:var(--accent);stroke-width:2.2}
.d.fresh.s1{stroke-width:2.2}
.gapmark{font:600 12.5px var(--sans);font-size:calc(var(--u,1.5)*10.5px);fill:var(--ink2);opacity:.82;letter-spacing:.1em}
.chap{fill:none;stroke:var(--ink3);stroke-width:2.6;opacity:.42;stroke-linecap:round}
.chap.on{stroke:var(--accent);opacity:1}
.hand line{stroke-width:2.2;stroke-linecap:round}
.hand .grip{fill:var(--bg);stroke:var(--accent);stroke-width:3}
.hand .halo{fill:var(--accent);opacity:.14}
.hand{transition:opacity .3s}
#dialsvg.has-sel .hand{opacity:.32}
.hubglow{pointer-events:none}
.hub .face{fill:var(--bg2);stroke:var(--accent);stroke-opacity:.62;stroke-width:1.5;transition:fill .22s}
.hub.press .face{fill:var(--bg3);transition-duration:0s}
.hub text{font:600 21px var(--serif);font-size:calc(var(--u,1.5)*17.5px);fill:var(--ink);text-anchor:middle;dominant-baseline:central}
/* while a finger is on the rim the centre reads the month it is on: the one place a hand never covers */
.hub .hub-date{display:none;font-size:calc(var(--u,1.5)*15.5px)}
.hub.dating .hub-date{display:inline}
.hub.dating .hub-you{display:none}
.hub .hub-date .hy{font:600 11px var(--sans);font-size:calc(var(--u,1.5)*10.5px);fill:var(--accent);letter-spacing:.06em;font-variant-numeric:tabular-nums lining-nums}
.d{color:var(--dot);fill:currentColor;stroke:currentColor;stroke-width:0;transition:opacity .3s,fill-opacity .3s}
.d.r1{color:var(--fam)}
.d.r2{color:var(--con)}
.d.s1{fill-opacity:0;stroke-width:1.6;opacity:.5}
.d.dim{opacity:.1}
.d.s0,.d.s0.dim{opacity:0}
.chord{fill:none;stroke:var(--accent);stroke-linecap:round}
.chord.me{stroke-width:2.4;opacity:.9}
.selring{fill:none;stroke:var(--accent);stroke-width:2.4;transform-box:fill-box;transform-origin:center;animation:ringIn .42s var(--ease) both}
.selhalo{fill:var(--accent);opacity:.16}
.chords{animation:tiesIn .5s ease-out both}
@keyframes ringIn{from{transform:scale(.5);opacity:0}to{transform:none;opacity:1}}
@keyframes tiesIn{from{opacity:0}to{opacity:1}}
.lab,.heldlab{font-family:var(--sans);font-weight:600;fill:var(--ink);paint-order:stroke;stroke:var(--bg);stroke-width:.34em;stroke-linejoin:round;pointer-events:none}
.lab.sel,.heldlab.sel{fill:var(--accent)}
#app.sweeping .labels{opacity:0}
.labels{transition:opacity .3s}
/* people moved by hand: a hairline back to the slot the dial gave them, so the month they arrived stays legible */
.tether,.lift{color:var(--dot);pointer-events:none}
.tether.r1,.lift.r1{color:var(--fam)}
.tether.r2,.lift.r2{color:var(--con)}
.tether{transition:opacity .3s}
.tether line{stroke:currentColor;stroke-width:1;stroke-linecap:round;opacity:.52}
.tether circle{fill:currentColor;opacity:.7}
.tether.s1{opacity:.6}
.tether.dim{opacity:.2}
.tether.s0,.tether.s0.dim{opacity:0}
.lift{fill:currentColor;opacity:0;transition:opacity .2s}
.lift.on{opacity:.14}
.chords.held{animation:none;opacity:.8;transition:opacity .28s}
.chords.held.out{opacity:0}
#dialsvg.dragging{cursor:grabbing}
/* what surrounds the selected person: cities, school and work, groups and interests */
.satl,.sats,.fan{transition:opacity .3s}
.satl.gone,.sats.gone,.fan.gone{opacity:0}
.sl{fill:none;stroke:var(--ink);stroke-opacity:.4;stroke-width:calc(var(--u,1.5)*1px);stroke-linecap:round;transition:opacity .25s,stroke-opacity .25s}
.sl.on{stroke:var(--accent);stroke-opacity:.95}
.sat{color:var(--ink);transition:opacity .25s;animation:tiesIn .26s ease-out backwards}
.sat .sg{fill:var(--bg);stroke:currentColor;stroke-width:calc(var(--u,1.5)*1.4px);stroke-linejoin:miter}
.sat .sgd{fill:currentColor}
.sat text{font-family:var(--sans);font-weight:500;fill:var(--ink);paint-order:stroke;stroke:var(--bg);stroke-width:.34em;stroke-linejoin:round;dominant-baseline:central;animation:tiesIn .4s .12s ease-out backwards}
.sat .sy{fill:var(--ink3);font-weight:400;font-size:.9em;font-variant-numeric:tabular-nums lining-nums}
.sat.past{color:var(--ink3)}
.sat.past text{fill:var(--ink2)}
.sat.on{color:var(--accent)}
.sat.on text,.sat.on .sy{fill:var(--accent)}
.sat.held .sg{stroke-width:calc(var(--u,1.5)*2px)}
/* with one in focus the rest step back, but their names stay solid so they still read over the people now lit */
.sats.has-focus .sat:not(.on) .sg,.sats.has-focus .sat:not(.on) .sgd,.satl.has-focus .sl:not(.on){opacity:.45}
.sats.has-focus .sat:not(.on) text,.sats.has-focus .sat:not(.on) .sy{fill:var(--ink3)}
.fan line,.lonefan line{stroke:var(--accent);stroke-width:calc(var(--u,1.5)*.9px);stroke-linecap:round;animation:tiesIn .4s ease-out backwards}
/* a card open on its own: its mark among the people tied to it */
.lone{color:var(--accent);animation:tiesIn .3s ease-out backwards}
.lone .lh{fill:var(--accent);opacity:.16}
.lone .sg{fill:var(--bg);stroke:currentColor;stroke-width:calc(var(--u,1.5)*1.9px);stroke-linejoin:miter}
.lone .sgd{fill:currentColor}
.lone text{font-family:var(--sans);font-weight:600;fill:var(--accent);paint-order:stroke;stroke:var(--bg);stroke-width:.34em;stroke-linejoin:round;dominant-baseline:central;pointer-events:none}
.chords.mute{animation:none;opacity:.1;transition:opacity .28s}
.dial-legend.off{visibility:hidden}
.dial-cap{position:absolute;left:0;right:0;bottom:0;min-height:44px;padding:0 16px calc(6px + env(safe-area-inset-bottom)) 22px;display:flex;align-items:center;gap:6px 16px;
  font-size:12.5px;color:var(--ink2);white-space:nowrap;overflow:hidden;animation:tiesIn .3s ease-out backwards}
.dial-cap>span{display:inline-flex;align-items:center;gap:7px;flex:none}
.dial-cap svg{width:15px;height:15px;flex:none;overflow:visible}
.dial-cap .sg{fill:none;stroke:currentColor;stroke-width:1.5}
.dial-cap .sgd{fill:currentColor}
.dial-cap .then svg{width:20px}
.dial-cap .then line{stroke:currentColor;stroke-width:1.5;stroke-linecap:round;stroke-dasharray:.1 4.2}
.dial-cap .cap-k{font:600 11px/1 var(--sans);letter-spacing:.09em;text-transform:uppercase;color:var(--accent)}
.dial-cap .cap-t{flex:1 1 auto;min-width:0;display:block;overflow:hidden;text-overflow:ellipsis}
.dial-cap .cap-t b{font-weight:600;color:var(--ink);margin-right:9px}
.dial-cap .chip{color:var(--ink)}
.pill{flex:none;position:relative;align-self:center;height:34px;padding:0 14px 0 11px;border-radius:17px;border:1px solid var(--line2);background:var(--bg2);
  display:inline-flex;align-items:center;gap:7px;font-size:13px;font-weight:600;color:var(--ink2);white-space:nowrap;animation:pillIn .3s var(--ease) both;
  transition:background-color .22s,border-color .22s,color .22s,transform .22s var(--ease)}
.pill::after{content:"";position:absolute;inset:-5px -1px}
.pill svg{width:15px;height:15px;stroke:currentColor;fill:none;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}
.pill:active{background:var(--bg3);color:var(--ink);transform:scale(.96);transition-duration:0s}
@keyframes pillIn{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}

.readout{border-left:1px solid var(--line);overflow-y:auto;-webkit-overflow-scrolling:touch;padding:calc(26px + env(safe-area-inset-top)) 28px 48px;min-height:0}
.ro-when{font:500 46px/1.02 var(--serif);letter-spacing:-.018em;margin:12px 0 0}
.ro-when span{display:block}
#roYear{color:var(--accent);font-variant-numeric:lining-nums tabular-nums}
.ro-step{display:flex;gap:8px;margin:18px 0 0;flex-wrap:wrap}
.ro-line{margin-top:24px}
.ro-line p.say{font:400 17.5px/1.56 var(--serif);color:var(--read);margin-top:9px;text-wrap:pretty}
.ro-more{display:flex;flex-wrap:wrap;gap:0 4px;margin:4px 0 0 -12px}
.tri{display:grid;grid-auto-flow:column;grid-auto-columns:minmax(0,1fr);border-top:1px solid var(--line);border-bottom:1px solid var(--line);margin:22px 0 0}
.tri>div{padding:14px 0 13px}
.tri>div+div{padding-left:14px;border-left:1px solid var(--line)}
.tri dd{font:500 28px/1 var(--serif);font-variant-numeric:tabular-nums lining-nums;letter-spacing:-.01em}
.tri dd small{font:600 12px var(--sans);color:var(--ink3);letter-spacing:.02em;margin-left:3px}
.tri dt{font:600 11px/1.3 var(--sans);letter-spacing:.075em;text-transform:uppercase;color:var(--ink3);margin-top:8px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ro-cap{font-size:13px;color:var(--ink3);margin-top:10px}
.ro-sec{margin-top:26px}
.ro-sec .rows{margin:6px -12px 0}
.ro-empty{font:italic 400 16px/1.5 var(--serif);color:var(--ink3);margin-top:8px}

/* ---------- years */
#v-years{grid-template-columns:96px minmax(0,1fr)}
.yr-index{display:flex;flex-direction:column;justify-content:center;gap:0;border-right:1px solid var(--line);padding:env(safe-area-inset-top) 0 0}
.yr-index button{min-height:46px;display:flex;align-items:center;justify-content:center;gap:8px;font:500 15px var(--serif);color:var(--ink3);font-variant-numeric:lining-nums tabular-nums;position:relative}
.yr-index button::before{content:"";width:5px;height:5px;border-radius:50%;background:transparent;margin-left:-13px}
.yr-index button[aria-current="true"]{color:var(--ink);font-weight:600}
.yr-index button[aria-current="true"]::before{background:var(--accent)}
.yr-scroll{overflow-y:auto;-webkit-overflow-scrolling:touch;padding:0 clamp(24px,6vw,84px) 160px;min-height:0}
.yr-col{max-width:740px;margin:0 auto}
.yr-head{padding:calc(36px + env(safe-area-inset-top)) 0 18px}
.yr-head h1{font:500 40px/1.1 var(--serif);letter-spacing:-.018em;margin-top:12px;text-wrap:balance}
.yr-head p.ctx{font:400 18px/1.6 var(--serif);color:var(--ink2);margin-top:16px;text-wrap:pretty}
.chapter{margin-top:44px;padding:20px 24px;border-radius:14px;background:var(--bg3);border:1px solid var(--line2)}
.chapter .eyebrow{color:var(--accent)}
.chapter p.say{font:400 20px/1.5 var(--serif);margin-top:8px;text-wrap:pretty;color:var(--ink)}
.year{margin-top:24px;padding:28px 30px;border-radius:16px;background:var(--bg2);border:1px solid var(--line);scroll-margin-top:16px}
.year-num{font:300 72px/.94 var(--serif);letter-spacing:-.03em;font-variant-numeric:lining-nums;color:var(--ink)}
.year-meta{display:flex;flex-wrap:wrap;gap:8px 10px;font-size:13px;color:var(--ink2);margin:14px 0 20px}
.year-meta>span{display:inline-flex;align-items:center;gap:4px;padding:4px 11px;border-radius:999px;background:var(--bg);border:1px solid var(--line)}
.year-meta b{font-weight:600;color:var(--ink);font-variant-numeric:tabular-nums}
.prose p{font:400 17px/1.68 var(--serif);color:var(--read);margin:0 0 1em;text-wrap:pretty}
.prose p:last-child{margin-bottom:0}
.sub{margin-top:24px;padding-top:18px;border-top:1px solid var(--line)}
.sub>.eyebrow{display:flex;align-items:center;gap:10px;margin-bottom:8px}
.sub>.eyebrow::after{content:"";flex:1;height:1px;background:var(--line)}
.mark{margin-top:12px;padding:12px 16px;background:var(--bg);border:1px solid var(--line);border-left:3px solid var(--accent);border-radius:10px}
.mark b{font:600 11.5px var(--sans);letter-spacing:.07em;text-transform:uppercase;color:var(--accent)}
.mark p{font:400 16px/1.55 var(--serif);color:var(--read);margin-top:5px;text-wrap:pretty}

/* ---------- list columns */
.listcol{width:var(--list-w);flex:none;display:flex;flex-direction:column;border-right:1px solid var(--line);min-height:0;min-width:0}
.list-head{flex:none;padding:calc(24px + env(safe-area-inset-top)) 20px 10px;display:flex;flex-direction:column;gap:12px}
.list-title{display:flex;align-items:baseline;justify-content:space-between;gap:12px}
.list-title h1{font:500 30px/1.1 var(--serif);letter-spacing:-.012em}
.list-title span{font-size:13px;color:var(--ink3);font-variant-numeric:tabular-nums;white-space:nowrap}
.list-note{font-size:13.5px;line-height:1.45;color:var(--ink2);text-wrap:pretty}
.field{position:relative}
.field input{width:100%;height:44px;border-radius:12px;border:1px solid var(--line2);background:var(--bg2);padding:0 14px 0 40px;font-size:16px;-webkit-appearance:none;appearance:none}
.field input::placeholder{color:var(--ink3)}
.field input:focus{border-color:var(--accent)}
.field svg{position:absolute;left:12px;top:12px;width:20px;height:20px;stroke:var(--ink3);fill:none;stroke-width:1.8;stroke-linecap:round;pointer-events:none}
.chips{display:flex;gap:6px;overflow-x:auto;scrollbar-width:none;margin:0 -20px;padding:5px 20px}
.chips::-webkit-scrollbar{display:none}
.chip{flex:none;position:relative;height:34px;padding:0 13px;border-radius:17px;border:1px solid var(--line2);font-size:13.5px;font-weight:600;color:var(--ink2);white-space:nowrap}
.chip::after{content:"";position:absolute;inset:-5px -1px}
.chip[aria-pressed="true"]{background:var(--ink);border-color:var(--ink);color:var(--bg)}
.picks{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
.picks .pick{width:100%;font-size:13.5px}
.picks .pick.wide{grid-column:1/-1}
.list-body{flex:1;min-height:0;overflow-y:auto;-webkit-overflow-scrolling:touch;padding:2px 8px calc(48px + env(safe-area-inset-bottom))}
.ghead{position:sticky;top:0;z-index:1;background:var(--bg);padding:14px 12px 7px;font:600 11px/1.2 var(--sans);letter-spacing:.09em;text-transform:uppercase;color:var(--ink3);display:flex;justify-content:space-between}
.list-empty{padding:40px 16px;text-align:center;color:var(--ink2);font:italic 400 17px/1.5 var(--serif)}
.ccard{display:block;width:100%;text-align:left;padding:15px 14px;border-radius:14px;margin-bottom:6px;border:1px solid var(--line);background:var(--bg2)}
.ccard:active{background:var(--bg3)}
.ccard[aria-selected="true"]{background:var(--bg3);border-color:var(--accent);box-shadow:inset 0 0 0 1px var(--accent)}
.ccard h3{font:500 19px/1.2 var(--serif);letter-spacing:-.005em;text-wrap:balance;display:flex;align-items:baseline;justify-content:space-between;gap:8px}
.ccard h3 .cbadge{font:600 11px/1.1 var(--sans);letter-spacing:.05em;text-transform:uppercase;color:var(--accent);background:var(--bg);border:1px solid var(--line);border-radius:999px;padding:2px 7px;flex:none}
.ccard .cdiff{font-size:13px;line-height:1.35;color:var(--ink);font-weight:500;margin-top:4px;text-wrap:pretty}
.ccard p{font-size:12.5px;color:var(--ink3);margin-top:4px}
.ccard .faces{display:flex;margin-top:12px;align-items:center}
.ccard .faces .av{width:30px;height:30px;font-size:10.5px;margin-right:-7px;background:var(--bg2)}
.ccard .faces em{font-style:normal;font-size:12.5px;color:var(--ink3);margin-left:16px}

/* ---------- the reading pane */
#pane{--pane-bg:var(--bg2);position:absolute;top:0;right:0;bottom:0;width:var(--pane-w);background:var(--pane-bg);border-left:1px solid var(--line);z-index:20;
  display:flex;flex-direction:column;transform:translateX(103%);transition:transform .36s var(--ease);min-height:0}
#app.pane-open #pane{transform:none}
#scrim{display:none}
.pane-bar{flex:none;display:flex;align-items:center;gap:2px;padding:calc(6px + env(safe-area-inset-top)) 8px 2px;min-height:54px;touch-action:none}
.pane-bar .ttl{flex:1;min-width:0;font-weight:600;font-size:14px;color:var(--ink2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;opacity:0;transition:opacity .2s;padding:0 6px}
#pane.scrolled .pane-bar .ttl{opacity:1}
#pane.scrolled .pane-bar{box-shadow:0 1px 0 var(--line)}
.grab{display:none}
#paneBody{flex:1;min-height:0;overflow-y:auto;-webkit-overflow-scrolling:touch;container-type:inline-size;container-name:pane}
.dos{padding:2px 28px calc(96px + env(safe-area-inset-bottom));max-width:716px;margin:0 auto}
.dos-id{display:flex;gap:16px;align-items:center}
.dos-id>div{min-width:0}
.dos h1{font:600 33px/1.08 var(--serif);letter-spacing:-.014em;text-wrap:balance;margin-top:5px}
.dos .eyebrow.role{color:var(--accent)}
.dos-sub{font-size:14.5px;color:var(--ink2);margin-top:6px}
.thread{margin:20px 0 0}
.thread svg{width:100%;height:68px;display:block}
.thread .bars{height:56px}
.thread .off{fill:var(--ink3);opacity:.5}
.thread .yr{fill:var(--ink3);opacity:.7}
.thread .grid{fill:var(--line)}
.thread .cur{fill:var(--accent);opacity:0;pointer-events:none}
.thread .cur.on{opacity:.34}
.thread-top{display:flex;align-items:center;justify-content:space-between;gap:12px;min-height:30px;margin-bottom:6px}
.thread-read{font-size:13px;line-height:1.35;color:var(--ink2);min-width:0;text-wrap:pretty}
.thread-read b{font-weight:600;color:var(--ink);font-variant-numeric:tabular-nums lining-nums}
.thread-key{flex:none;display:inline-flex;align-items:center;gap:2px;font:600 10px/1 var(--sans);letter-spacing:.08em;text-transform:uppercase;color:var(--ink3)}
.thread-key i{width:6px;height:12px;border-radius:1px;display:inline-block}
.thread-key i:first-of-type{margin-left:6px}
.thread-key i:last-of-type{margin-right:6px}
.thread-plot{position:relative;touch-action:pan-y;cursor:crosshair;-webkit-user-select:none;user-select:none}
.thread-foot{display:flex;align-items:center;justify-content:space-between;gap:10px;min-height:44px;margin-top:2px}
.thread-foot .asof{margin:0;text-wrap:pretty}
.thread-foot .more{flex:none;margin-right:-12px}
.thread-foot .asof[hidden]+.more{margin-left:-12px}
.dos-meta{display:flex;flex-wrap:wrap;gap:2px 16px;font-size:13.5px;color:var(--ink2);margin-top:6px}
.dos-meta b{font-weight:600;color:var(--ink);font-variant-numeric:tabular-nums lining-nums}
.dos-facts{display:flex;flex-wrap:wrap;align-items:baseline;gap:0 18px}
.dos-facts .dos-sub:empty{display:none}
.stepnav{display:grid;grid-template-columns:minmax(0,1fr) auto minmax(0,1fr);align-items:center;gap:2px;width:100%}
.pane-bar .ttl.steps{opacity:1;padding:0;overflow:visible}
.dos section>.dos-actions{margin-top:22px}
.dos section>.h3:first-child{margin-top:0}
.narr-more+.h3{margin-top:14px}
.stepnav>b{font:600 14px/1 var(--sans);color:var(--ink);padding:0 4px;white-space:nowrap;font-variant-numeric:tabular-nums lining-nums}
.stepnav>:first-child{justify-self:start}
.stepnav>:last-child{justify-self:end}
.stp{min-height:44px;min-width:44px;padding:0 8px;border-radius:12px;display:inline-flex;align-items:center;gap:3px;font-weight:600;font-size:14px;color:var(--ink2);white-space:nowrap;font-variant-numeric:tabular-nums lining-nums;
  transition:background-color .22s,color .22s}
.stp svg{width:18px;height:18px;stroke:currentColor;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex:none}
.stp:active{background:var(--bg3);color:var(--ink);transition-duration:0s}
.dos h1 .yr{color:var(--accent);font-variant-numeric:lining-nums tabular-nums}
.mgrid{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:6px;margin-top:8px}
.mcell{min-height:54px;border-radius:12px;border:1px solid var(--line2);display:flex;flex-direction:column;align-items:center;justify-content:center;gap:7px;font:600 12.5px/1 var(--sans);color:var(--ink);
  transition:background-color .22s,border-color .22s}
.mcell i{display:block;width:56%;height:5px;border-radius:2.5px;background:var(--line2)}
.mcell:active{background:var(--bg3);transition-duration:0s}
.mcell.none{border-style:dashed;border-color:var(--line);color:var(--ink3);opacity:.5}
.prose.morebox{margin-top:1.05em}
.narr-more{margin-left:-12px}
.thread-axis{position:relative;height:18px;margin-top:6px;font:600 10.5px/1 var(--sans);color:var(--ink3);letter-spacing:.05em;font-variant-numeric:tabular-nums}
.thread-axis span{position:absolute;transform:translateX(-50%)}
.dos .tri{margin-top:10px}
.dos .tri dd{font-size:21px}
.dos-actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:16px}
.dos-nav{position:sticky;top:0;z-index:3;display:flex;gap:2px;overflow-x:auto;scrollbar-width:none;background:var(--pane-bg);margin:18px -28px 0;padding:4px 20px 0;border-bottom:1px solid var(--line)}
.dos-nav::-webkit-scrollbar{display:none}
.dos-nav button{flex:none;position:relative;min-height:46px;padding:0 9px 2px;font-weight:600;font-size:14px;color:var(--ink3);border-radius:10px 10px 0 0}
/* underline is ::before on purpose: ::after is reserved for hit-area extenders */
.dos-nav button::before{content:"";position:absolute;left:9px;right:9px;bottom:0;height:2px;border-radius:2px 2px 0 0;background:var(--accent);opacity:0;transform:scaleX(.35);transition:opacity .2s,transform .28s var(--ease)}
.dos-nav button[aria-current="true"]{color:var(--ink)}
.dos-nav button[aria-current="true"]::before{opacity:1;transform:none}
.dos-nav button:active{color:var(--ink)}
.dos section{padding-top:34px;scroll-margin-top:58px}
.dos h2{font:600 11px/1.2 var(--sans);letter-spacing:.09em;text-transform:uppercase;color:var(--ink3);margin-bottom:14px;display:flex;align-items:center;gap:10px}
.dos h2::after{content:"";flex:1;height:1px;background:var(--line)}
.dos h2 small{font:inherit;letter-spacing:.04em;color:var(--ink3);text-transform:none;font-weight:500}
.lead{font:400 22px/1.42 var(--serif);letter-spacing:-.006em;text-wrap:pretty}
.lead+.prose{margin-top:18px}
.dos .prose p{font-size:17.5px;line-height:1.64}
.prose.beat-p{margin-top:16px}
.beat{display:grid;grid-template-columns:minmax(0,1fr);gap:7px;margin-top:28px}
.prose+.beat,.lead+.beat{margin-top:32px}
.beat p{font:400 17.5px/1.64 var(--serif);color:var(--read);text-wrap:pretty}
.beat p.beat-l{font:600 12.5px/1.35 var(--sans);letter-spacing:.06em;color:var(--accent);font-variant-numeric:tabular-nums lining-nums}
.beat p.beat-l:empty{display:none}
@container pane (min-width:600px){
  .beat{grid-template-columns:128px minmax(0,1fr);gap:22px}
  .beat .beat-l{padding-top:6px;text-align:right}
  .lead{font-size:24px}
}
.asof{font-size:13px;color:var(--ink3);margin-top:10px}
.h3{font:600 13.5px/1.3 var(--sans);color:var(--ink2);margin:22px 0 4px}
.tl{position:relative;margin-left:5px;border-left:1px solid var(--line2);padding-left:20px}
.tl li{position:relative;padding:0 0 18px}
.tl li:last-child{padding-bottom:2px}
.tl li::before{content:"";position:absolute;left:-24.5px;top:6px;width:8px;height:8px;border-radius:50%;background:var(--pane-bg);border:1.5px solid var(--ink3)}
.tl time{font:600 12px/1.4 var(--sans);color:var(--ink3);letter-spacing:.05em;font-variant-numeric:tabular-nums;display:block;margin-bottom:2px}
.tl p{font:400 16.5px/1.56 var(--serif);color:var(--read);text-wrap:pretty}
.rows{margin:0 -12px}
.fact{display:flex;justify-content:space-between;gap:14px;align-items:center;width:100%;min-height:46px;padding:9px 0;border-bottom:1px solid var(--line);text-align:left}
.fact:last-child{border-bottom:0}
.fact>span:first-child{min-width:0}
.fact b{font-weight:500;font-size:15.5px;line-height:1.3;display:block}
.fact i{font-style:normal;color:var(--ink3);font-size:12px;display:block;margin-bottom:1px}
.fact em{font-style:normal;font-size:12.5px;color:var(--ink3);white-space:nowrap;font-variant-numeric:tabular-nums;flex:none;display:inline-flex;align-items:center;gap:6px}
.fact em svg{width:14px;height:14px;stroke:var(--ink3);fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
button.fact:active{background:var(--bg3)}
.plainline{font:400 16.5px/1.6 var(--serif);color:var(--read);text-wrap:pretty}
.plainline+.plainline{margin-top:10px}
.plainline b{font:600 12px var(--sans);letter-spacing:.05em;text-transform:uppercase;color:var(--ink3);margin-right:8px}
details.fold>summary{list-style:none;cursor:pointer;min-height:44px;display:inline-flex;align-items:center;font-weight:600;font-size:14px;color:var(--accent);margin-top:8px}
details.fold>summary::-webkit-details-marker{display:none}
details.fold[open]>summary{color:var(--ink3)}
.bars{display:block;width:100%;height:56px;margin-top:6px}
.bars rect{fill:var(--ink)}
.bars rect.z{fill:var(--line2)}
svg .v1{fill:var(--h1)}svg .v2{fill:var(--h2)}svg .v3{fill:var(--h3)}svg .v4{fill:var(--h4)}svg .v5{fill:var(--h5)}svg .v6{fill:var(--h6)}svg .v7{fill:var(--h7)}svg .v8{fill:var(--h8)}svg .v9{fill:var(--h9)}
i.v1{background:var(--h1)}i.v2{background:var(--h2)}i.v3{background:var(--h3)}i.v4{background:var(--h4)}i.v5{background:var(--h5)}i.v6{background:var(--h6)}i.v7{background:var(--h7)}i.v8{background:var(--h8)}i.v9{background:var(--h9)}
/* ---------- cards for places, schools, workplaces, groups and interests */
.ent-mark{flex:none;width:62px;height:62px;border-radius:50%;display:grid;place-items:center;color:var(--accent);background:var(--accent-weak);border:1px solid color-mix(in srgb,var(--accent) 52%,transparent)}
.ent-mark svg{width:32px;height:32px;overflow:visible}
.ent-mark .sg{fill:none;stroke:currentColor;stroke-width:1.5;stroke-linejoin:miter}
.ent-mark .sgd{fill:currentColor}
.dos-sub.mine{color:var(--ink);font-weight:600;margin-top:14px}
.dos-sub.mine+.dos-sub{margin-top:3px}
.tie-h{display:flex;align-items:center;gap:9px;font:600 13.5px/1.3 var(--sans);color:var(--ink);margin:26px 0 4px}
.dos section>.tie-h:first-child{margin-top:0}
.tie-h small{font:500 12.5px/1 var(--sans);color:var(--ink3);font-variant-numeric:tabular-nums lining-nums;margin-left:-2px}
/* the same two strokes as on the dial: a full line for a tie that holds now, a dotted one for a tie that is past or passing */
.tie-h i{flex:none;width:18px;height:0;border-top:2px solid var(--accent)}
.tie-h i.then{border-top:2px dotted var(--ink3)}
.row.tie{min-height:58px}
.thread.ent-fig{margin-top:30px}
.row-when{flex:none;max-width:44%;text-align:right;font-size:12.5px;line-height:1.3;color:var(--ink2);font-variant-numeric:tabular-nums lining-nums;text-wrap:balance}
.row-when.then{color:var(--ink3)}
.plainline.also{font-size:15px;line-height:1.55;margin-top:8px;color:var(--ink2)}
.rows+.plainline.also{padding-top:10px;border-top:1px solid var(--line)}
.icon-btn.back{width:auto;min-width:44px;max-width:46%;display:inline-flex;align-items:center;justify-content:center;gap:1px;padding:0 4px;font-weight:600;font-size:14px;transition:background-color .22s,color .22s,transform .22s var(--ease)}
.icon-btn.back span{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;padding-right:8px}
.icon-btn.back span:empty{display:none}
.icon-btn.back svg{flex:none}
.pane-empty{height:100%;display:grid;place-items:center;padding:40px;text-align:center}
.pane-empty p{font:italic 400 20px/1.5 var(--serif);color:var(--ink3);max-width:320px;text-wrap:balance}

/* ---------- search */
#search{position:fixed;inset:0;z-index:60;display:none;background:color-mix(in srgb,var(--sunk) 72%,transparent);-webkit-backdrop-filter:blur(14px);backdrop-filter:blur(14px)}
#search.open{display:block}
.search-panel{position:absolute;left:50%;top:max(7vh,calc(12px + env(safe-area-inset-top)));transform:translateX(-50%);width:min(640px,calc(100vw - 32px));max-height:min(80vh,760px);
  background:var(--bg2);border:1px solid var(--line2);border-radius:22px;box-shadow:var(--shadow);display:flex;flex-direction:column;overflow:hidden}
.search-top{display:flex;gap:8px;align-items:center;padding:12px 12px 12px 14px;border-bottom:1px solid var(--line)}
.search-top .field{flex:1}
.search-top .field input{background:var(--bg);height:48px;font-size:17px}
.search-top .field svg{top:14px}
#searchOut{overflow-y:auto;-webkit-overflow-scrolling:touch;padding:6px 10px 16px}
#searchOut .ghead{background:var(--bg2);position:static;padding-top:16px}

/* ---------- wide: list views and reading pane dock side-by-side */
@media (min-width:681px){
  #app[data-view="people"] #pane,#app[data-view="circles"] #pane,#app[data-view="places"] #pane{
    left:calc(var(--rail) + var(--list-w));width:auto;transform:none;transition:none;border-left:0;--pane-bg:var(--bg)}
  #app[data-view="people"] .dos,#app[data-view="circles"] .dos,#app[data-view="places"] .dos{
    max-width:none;padding:8px clamp(24px,4vw,52px) 96px}
  #app[data-view="people"] .pane-bar,#app[data-view="circles"] .pane-bar,#app[data-view="places"] .pane-bar{
    padding-left:clamp(24px,4vw,52px);padding-right:clamp(24px,4vw,52px);min-height:42px}
  #app[data-view="people"] #paneBack[style*="hidden"],#app[data-view="circles"] #paneBack[style*="hidden"],#app[data-view="places"] #paneBack[style*="hidden"]{display:none}
  #app[data-view="people"] #paneClose,#app[data-view="circles"] #paneClose,#app[data-view="places"] #paneClose{display:none}
  #app.pane-open[data-view="years"] .yr-scroll{padding-right:calc(var(--pane-w) + 28px);padding-left:28px}
  #paneGrow{display:none}
}

/* ---------- narrow: tab bar and sheets */
@media (max-width:680px){
  #app{grid-template-columns:minmax(0,1fr);grid-template-rows:minmax(0,1fr) auto}
  #rail{grid-row:2;flex-direction:row;justify-content:space-around;align-items:center;gap:0;border-right:0;border-top:1px solid var(--line);
    padding:6px max(6px,env(safe-area-inset-right)) calc(6px + env(safe-area-inset-bottom)) max(6px,env(safe-area-inset-left))}
  .rail-me{margin:0 4px;flex:none}
  .rail-spacer{display:none}
  .rail-btn{flex:1 1 0;min-width:0;width:auto;max-width:96px}
  #v-dial{grid-template-columns:minmax(0,1fr);grid-template-rows:var(--dial-h) minmax(0,1fr)}
  .readout{border-left:0;border-top:1px solid var(--line);padding:22px 28px 40px;display:grid;grid-template-columns:minmax(0,5fr) minmax(0,6fr);column-gap:32px;align-content:start}
  .readout .ro-a{grid-column:1}
  .readout .ro-b{grid-column:2;grid-row:1}
  .readout .ro-b .ro-sec:first-child{margin-top:0}
  .ro-when{font-size:40px}
  .dial-legend{font-size:12px;padding-bottom:14px}
  .dial-cap{font-size:12px;padding-bottom:calc(4px + env(safe-area-inset-bottom))}
  .listcol{width:100%;border-right:0}
  .list-head{padding-left:24px;padding-right:24px}
  .chips{margin:0 -24px;padding:5px 24px}
  .list-body{padding-left:12px;padding-right:12px}
  .listcol .strip-wrap{width:180px}
  .dial-guide{width:178px}
  .dial-wrap.guided .dial-tools{padding-right:204px}
  #v-years{grid-template-columns:minmax(0,1fr);grid-template-rows:auto minmax(0,1fr)}
  .yr-index{flex-direction:row;justify-content:space-between;border-right:0;border-bottom:1px solid var(--line);padding:env(safe-area-inset-top) 10px 0;overflow-x:auto;scrollbar-width:none}
  .yr-index button{flex:1 0 auto;min-width:56px;flex-direction:column;gap:3px;padding-top:6px}
  .yr-index button::before{margin:0;order:2}
  .yr-head{padding-top:32px}
  #pane{position:fixed;left:0;right:0;width:auto;top:max(30px,calc(10px + env(safe-area-inset-top)));bottom:0;border-left:0;border-radius:22px 22px 0 0;
    box-shadow:0 -1px 0 var(--line2),var(--shadow);transform:translateY(104%);z-index:40;overflow:hidden}
  #app[data-view="dial"] #pane:not(.full){top:calc(var(--dial-h) + env(safe-area-inset-top));border-radius:0;box-shadow:0 -1px 0 var(--line2)}
  #app.pane-open #scrim{display:block;position:fixed;inset:0;z-index:35;background:color-mix(in srgb,var(--sunk) 62%,transparent)}
  #app.pane-open[data-view="dial"] #scrim:not(.full){display:none}
  .pane-bar{padding-top:10px;position:relative}
  .grab{display:block;position:absolute;left:50%;top:7px;width:38px;height:5px;margin-left:-19px;border-radius:3px;background:var(--ink3);opacity:.55}
  #app:not([data-view="dial"]) #paneGrow{display:none}
  #pane.full #paneGrow svg{transform:rotate(180deg)}
  .dos{padding-left:32px;padding-right:32px}
  .dos-nav{margin-left:-32px;margin-right:-32px;padding-left:24px;padding-right:24px}
}
@media (max-width:640px){
  .rail-btn span{display:none}
  .rail-btn{min-height:48px}
  .readout{display:block}
  .strip-wrap{width:90px}
  .dial-guide{display:none}
  .dial-legend .cue{display:inline-flex}
  .year-num{font-size:68px}
  .dos{padding-left:20px;padding-right:20px}
  .dos-nav{margin-left:-20px;margin-right:-20px;padding-left:12px;padding-right:12px}
}
@media (max-width:480px){
  #pplRole{flex-wrap:wrap;overflow:visible}
  #v-people .listcol .strip-wrap{width:80px}
  #v-people .strip-ax{display:none}
  #v-people .row-main b{white-space:normal;overflow-wrap:anywhere}
}
@media (hover:hover){
  .rail-btn:hover{color:var(--ink)}
  button.row:hover,.ccard:hover{background:var(--bg3)}
  .btn:hover,.chip:hover,.pick:hover,.pill:hover,.mcell:hover{border-color:var(--ink3)}
  .icon-btn.back:hover{color:var(--ink)}
  .stp:hover{color:var(--ink)}
  .icon-btn:hover,button.fact:hover{background:var(--bg3)}
  .more:hover,.readon:hover{background:var(--accent-weak)}
  .yr-index button:hover,.dos-nav button:hover{color:var(--ink)}
}
@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{animation:none!important;transition:none!important}
  .yr-scroll,#paneBody{scroll-behavior:auto!important}
}
@media print{#rail,#pane,#search,.dial-tools,.dial-guide{display:none!important}}
'''

HTML = r'''
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="__TITLE__">
<meta name="format-detection" content="telephone=no,date=no,address=no,email=no">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex,nofollow,noarchive">
<meta name="theme-color" content="#171a18">
<title>__TITLE__</title>
<script>(function(){var t=null;try{t=localStorage.getItem('decade-theme')}catch(e){}if(t!=='light'&&t!=='dark'){t=(window.matchMedia&&matchMedia('(prefers-color-scheme: light)').matches)?'light':'dark'}document.documentElement.setAttribute('data-theme',t)})();</script>
<style>__CSS__</style>
</head>
<body>
<div id="app" data-view="dial">
  <nav id="rail" aria-label="Sections">
    <button class="rail-me" data-open="me" aria-label="Your own page" id="railMe"></button>
    <button class="rail-btn" data-nav="dial" aria-label="Dial"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8.6"/><path d="M12 12l4.4-5.4"/><circle cx="12" cy="12" r="1.1"/></svg><span>Dial</span></button>
    <button class="rail-btn" data-nav="years" aria-label="Years"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 3.5v17M6 7h8M6 12h12M6 17h6"/></svg><span>Years</span></button>
    <button class="rail-btn" data-nav="people" aria-label="People"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="9" cy="8.6" r="3.3"/><path d="M3 19.2c.7-3.3 3-5.2 6-5.2s5.3 1.9 6 5.2"/><circle cx="17.2" cy="8" r="2.5"/><path d="M16.6 13.7c2.3.3 3.9 1.9 4.4 4.5"/></svg><span>People</span></button>
    <button class="rail-btn" data-nav="circles" aria-label="Circles"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="9" cy="10" r="5.6"/><circle cx="15" cy="14" r="5.6"/></svg><span>Circles</span></button>
    <button class="rail-btn" data-nav="places" aria-label="Places"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 21s-6.6-5.7-6.6-11.1a6.6 6.6 0 0113.2 0C18.6 15.3 12 21 12 21z"/><circle cx="12" cy="9.9" r="2.3"/></svg><span>Places</span></button>
    <span class="rail-spacer"></span>
    <button class="rail-btn" data-act="search" aria-label="Search everything"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.6"/><path d="M16 16l4.6 4.6"/></svg><span>Search</span></button>
    <button class="rail-btn" data-act="theme" aria-label="Switch between dark and light"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8.6"/><path d="M12 3.4v17.2a8.6 8.6 0 000-17.2z" fill="currentColor" stroke="none"/></svg><span id="themeLbl">Light</span></button>
  </nav>
  <main id="stage">
    <section class="view" id="v-dial" aria-label="The dial">
      <div class="dial-wrap">
        <div class="dial-tools">
          <select class="pick" id="dialPick" aria-label="Highlight a group on the dial"></select>
          <button class="btn" data-act="replay"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M8 5.5v13l10.5-6.5z"/></svg>Replay</button>
          <button class="pill" id="dialReset" data-act="unmove" title="Put everyone you moved back in their place on the dial" hidden><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12a7 7 0 1 0 2.2-5.1"/><path d="M4.6 5v4.2h4.2"/></svg>Reset positions</button>
        </div>
        <div class="dial-stage"><svg id="dialsvg" viewBox="-520 -520 1040 1040" role="img" aria-label="Your history as a dial. Months run clockwise; each dot is a person. Touch a year or a month on the outer ring to read its summary. Touch a person to see their places, schools, work, groups and interests, and any of those to open its card."></svg></div>
        <section class="text-heat" id="textHeat" aria-label="Texts in this build" hidden>
          <div class="text-heat-head"><b>Texts in this build</b><span id="textHeatRead" aria-live="polite"></span></div>
          <div class="text-heat-track" id="textHeatTrack" aria-hidden="true"></div>
          <input type="range" id="textHeatSlider" min="0" step="1" aria-label="Select month for text count">
          <div class="text-heat-scale"><span>Fewer texts</span><span>More texts</span><span>Grey: zero · striped: no count available</span></div>
          <p>Counts cover the messages included in this build.</p>
        </section>
        <aside class="dial-guide" id="dialGuide" aria-label="Reading the dial">
          <p class="eyebrow">Reading the dial</p>
          <ul>
            <li><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M2.2 11.2a5.9 5.9 0 0 1 11.6 0"/><path d="M8 2.4v2M3.5 4.6l1.3 1.4M12.5 4.6l-1.3 1.4"/></svg><span>Tap a <b>year</b> or a <b>month</b> on the outer ring to read its full summary.</span></li>
            <li><svg viewBox="0 0 16 16" aria-hidden="true"><circle class="f" cx="7.4" cy="8.6" r="2.3"/><circle cx="13" cy="4" r="1.5"/><circle cx="2.6" cy="4.6" r="1.5"/><circle cx="12" cy="13.2" r="1.5"/></svg><span>Tap a <b>person</b> to bring out their places, schools, work, groups and interests.</span></li>
            <li><svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="4.4" cy="11.6" r="2.3"/><path d="M7.2 8.8l5.6-5.6M9.2 3h3.8v3.8"/></svg><span>Tap one of those for its <b>card</b>. <b>Drag</b> anything anywhere.</span></li>
          </ul>
        </aside>
        <div class="dial-legend" aria-hidden="true">
          <span><i></i>In touch that year</span><span><i class="h"></i>Gone quiet</span><span><i class="f"></i>Family</span><span><i class="c"></i>Acquaintance</span><span class="n">Nearer the center, closer to you</span><span class="n cue">Tap the outer ring to read a year or a month</span>
        </div>
        <div class="dial-cap" id="dialCap" hidden></div>
      </div>
      <div class="readout" id="readout">
        <div class="ro-a">
          <p class="eyebrow" id="roSpan"></p>
          <h1 class="ro-when" aria-live="polite"><span id="roMonth"></span><span id="roYear"></span></h1>
          <div class="ro-step">
            <button class="btn" data-act="yback" id="roBack" aria-label="One year earlier"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M14.5 6l-6 6 6 6"/></svg>Earlier</button>
            <button class="btn" data-act="yfwd" id="roFwd" aria-label="One year later">Later<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9.5 6l6 6-6 6"/></svg></button>
            <button class="btn quiet" data-act="now" id="roNow">Back to now</button>
          </div>
          <dl class="tri">
            <div><dd id="roLit"></dd><dt>In touch</dt></div>
            <div><dd id="roNewN"></dd><dt>New faces</dt></div>
          </dl>
          <p class="ro-cap" id="roCap"></p>
          <div class="ro-line">
            <p class="eyebrow" id="roChap"></p>
            <p class="say" id="roSay"></p>
            <div class="ro-more"><button class="more" id="roReadM" data-open=""></button><button class="more" id="roRead" data-open=""></button></div>
          </div>
        </div>
        <div class="ro-b">
          <div class="ro-sec"><p class="eyebrow" id="roNewLab">New in your life</p><div class="rows" id="roNew"></div></div>
        </div>
      </div>
    </section>
    <section class="view" id="v-years" aria-label="Years">
      <nav class="yr-index" id="yrIndex" aria-label="Jump to a year"></nav>
      <div class="yr-scroll" id="yrScroll"><div class="yr-col" id="yrCol"></div></div>
    </section>
    <section class="view" id="v-people" aria-label="People">
      <div class="listcol">
        <div class="list-head">
          <div class="list-title"><h1>People</h1><span id="pplCount"></span></div>
          <p class="list-note">Timeline directory of contacts.</p>
          <label class="field"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.6"/><path d="M16 16l4.6 4.6"/></svg><input id="pplQ" type="search" inputmode="search" enterkeyhint="search" autocomplete="off" autocorrect="off" spellcheck="false" placeholder="Name, city, school or workplace" aria-label="Filter people"></label>
          <div class="chips" id="pplRole" role="group" aria-label="Relationship"></div>
          <div class="picks">
            <select class="pick wide" id="pplSort" aria-label="Order"></select>
            <select class="pick" id="pplCircle" aria-label="Circle"></select>
            <select class="pick" id="pplCity" aria-label="City"></select>
          </div>
        </div>
        <div class="list-body" id="pplList"></div>
      </div>
    </section>
    <section class="view" id="v-circles" aria-label="Circles">
      <div class="listcol">
        <div class="list-head">
          <div class="list-title"><h1>Circles</h1><span id="cirCount"></span></div>
          <p class="list-note">Places, activities, schools, organizations, and groups with the most people connected.</p>
        </div>
        <div class="list-body" id="cirList"></div>
      </div>
    </section>
    <section class="view" id="v-places" aria-label="Places">
      <div class="listcol">
        <div class="list-head">
          <div class="list-title"><h1>Places</h1><span id="plcCount"></span></div>
          <p class="list-note">Cities, schools, work, and interests across your history.</p>
          <div class="chips" id="plcKind" role="group" aria-label="Kind of place"></div>
        </div>
        <div class="list-body" id="plcList"></div>
      </div>
    </section>
  </main>
  <div id="scrim" data-act="close"></div>
  <aside id="pane" aria-label="Details">
    <div class="pane-bar" id="paneBar">
      <i class="grab" aria-hidden="true"></i>
      <button class="icon-btn back" id="paneBack" data-act="back" aria-label="Back"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M14.5 5l-7 7 7 7"/></svg><span id="paneBackLbl"></span></button>
      <span class="ttl" id="paneTtl"></span>
      <button class="icon-btn" id="paneGrow" data-act="grow" aria-label="Make this taller or shorter"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 14.5l6-6 6 6"/></svg></button>
      <button class="icon-btn" id="paneClose" data-act="close" aria-label="Close"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/></svg></button>
    </div>
    <div id="paneBody" tabindex="-1"></div>
  </aside>
  <div id="search" role="dialog" aria-modal="true" aria-label="Search everything">
    <div class="search-panel">
      <div class="search-top">
        <label class="field"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.6"/><path d="M16 16l4.6 4.6"/></svg><input id="searchQ" type="search" inputmode="search" enterkeyhint="search" autocomplete="off" autocorrect="off" spellcheck="false" placeholder="A person, a place, a school or a group" aria-label="Search everything"></label>
        <button class="btn quiet" data-act="search-close">Done</button>
      </div>
      <div id="searchOut"></div>
    </div>
  </div>
</div>
<script>window.__DIAL_DATA__=__DATA__;</script>
<script>__JS__</script>
</body>
</html>
'''

JS_CORE = r'''
(() => {
'use strict';
const D = window.__DIAL_DATA__;
const P = D.P, C = D.C, X = D.X, ME = D.me, XL = D.XL, N = D.N || [], NR = D.NR || [];
const NM = D.st.nm, GAP = D.st.gap, NOW = NM - 1, Y0 = D.st.y0, M0 = D.st.m0;
function textHeatModel(counts, nm) {
  if (!Array.isArray(counts) || counts.length !== nm || !counts.every(n => n === null || (Number.isSafeInteger(n) && n >= 0))) return null;
  const peak = counts.reduce((a, n) => n === null ? a : Math.max(a, n), 0);
  return {counts, levels: counts.map(n => n === null ? null : n === 0 ? 0 : Math.max(1, Math.ceil(9 * n / peak)))};
}
const textHeat = textHeatModel(D.st.text_counts, NM);
const TW = 240 / NM, SW = 100 / NM;                /* one month, in the units of a person's bars and of the small strip */
const sx = k => +(k * SW).toFixed(3);
const $ = (s, r) => (r || document).querySelector(s);
const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
const app = $('#app'), pane = $('#pane'), paneBody = $('#paneBody'), scrim = $('#scrim');
const ESC = {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'};
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ESC[c]);
const MO = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const MOL = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
const CHEV = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9.5 6l6 6-6 6"/></svg>';
const ymOf = m => { const t = m + M0 - 1; return [Y0 + Math.floor(t / 12), t % 12]; };
const fmtM = m => { const a = ymOf(m); return MO[a[1]] + ' ' + a[0]; };
const fmtML = m => { const a = ymOf(m); return MOL[a[1]] + ' ' + a[0]; };
const mi = s => { if (!s || s.length < 7) return -1; const v = (parseInt(s.slice(0, 4), 10) - Y0) * 12 + parseInt(s.slice(5, 7), 10) - M0; return v >= 0 && v < NM ? v : -1; };
const moName = s => { const k = parseInt(s.slice(5, 7), 10); return k >= 1 && k <= 12 ? MO[k - 1] : ''; };
const fmtYM = s => !s ? '' : (s.length >= 7 && moName(s) ? moName(s) + ' ' + s.slice(0, 4) : s.slice(0, 4));
const plural = (n, one, many) => n + ' ' + (n === 1 ? one : (many || one + 's'));
const paras = t => String(t || '').split(/\n+/).map(s => s.trim()).filter(Boolean).map(s => '<p>' + esc(s) + '</p>').join('');
const initials = n => { const w = String(n).replace(/[^\p{L}\s'-]/gu, '').trim().split(/\s+/).filter(Boolean); return w.length ? (w[0][0] + (w.length > 1 ? w[w.length - 1][0] : '')).toUpperCase() : '·'; };
const shortPlace = c => { if (!c) return ''; const k = c.indexOf(', '); return k > 0 && c.length - k - 2 > 4 ? c.slice(0, k) : c; };
const clip = (s, n) => { if (s.length <= n) return s; const cut = s.slice(0, n - 1), sp = cut.lastIndexOf(' '); return (sp > n * 0.6 ? cut.slice(0, sp) : cut).replace(/[\s,.;:·–-]+$/, '') + '…'; };
const isWide = () => window.matchMedia('(min-width:681px)').matches;
const reduced = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;
const YEARS = []; for (let y = Y0, y1 = ymOf(NOW)[0]; y <= y1; y++) YEARS.push(y);
const yearRange = y => [Math.max(0, (y - Y0) * 12 - (M0 - 1)), Math.min(NOW, (y - Y0) * 12 + (12 - M0))];
/* a year that starts after the first month gets a tick on the bars; a year with at least three months is named on the rim and under the bars */
const TICK_YEARS = YEARS.filter(y => yearRange(y)[0] > 0);
const LABEL_YEARS = YEARS.filter(y => yearRange(y)[1] - yearRange(y)[0] >= 2);
const yearNote = y => {
  const last = ymOf(NOW)[1];
  if (y === YEARS[0] && M0 > 1) return 'The record begins in ' + MOL[M0 - 1];
  if (y === YEARS[YEARS.length - 1] && last < 11) return 'January to ' + MOL[last] + ', so far';
  return '';
};

/* ---------- hydrate */
P.forEach((p, i) => {
  p.i = i;
  const pres = new Uint8Array(NM), la = new Int16Array(NM), lv = new Uint8Array(NM);
  let cnt = 0, last = -1;
  if (p.pm) for (let m = 0; m < NM; m++) { if ((parseInt(p.pm[p.pm.length - 1 - (m >> 2)], 16) >> (m & 3)) & 1) { pres[m] = 1; cnt++; lv[m] = p.pv ? (p.pv.charCodeAt(m) - 48) || 1 : 3; } }
  for (let m = 0; m < NM; m++) { if (pres[m]) last = m; la[m] = last; }
  p.pres = pres; p.la = la; p.lv = lv; p.cnt = cnt; p.last = last;
  p.ini = initials(p.n); p.short = p.n.split(' ')[0];
  p.key = [p.n, p.c, p.w, p.s].filter(Boolean).join(' ').toLowerCase();
});
const yearStat = {};
YEARS.forEach(y => {
  const r = yearRange(y); let n = 0; const fresh = [];
  P.forEach(p => {
    for (let m = r[0]; m <= r[1]; m++) if (p.pres[m]) { n++; break; }
    if (p.fm >= r[0] && p.fm <= r[1]) fresh.push(p.i);
  });
  fresh.sort((u, v) => P[v].cb - P[u].cb);
  yearStat[y] = {people: n, fresh};
});
const circleSet = C.map(c => new Set(c.m));
/* people in touch in each single month, and that as a step on the same nine-step scale the bars use */
const monthPeople = new Uint16Array(NM);
P.forEach(p => { for (let m = 0; m < NM; m++) if (p.lv[m]) monthPeople[m]++; });
const monthPeak = Math.max.apply(null, Array.from(monthPeople).concat([1]));
const stepOf = (v, mx) => v > 0 ? Math.max(1, Math.min(9, Math.round(v / mx * 9))) : 0;
const LEVEL = ['', 'Less recorded', 'Less recorded', 'Some recorded', 'Some recorded', 'More recorded', 'More recorded', 'Most recorded', 'Most recorded', 'Most recorded'];

/* ---------- shared pieces */
const isQuiet = p => p.last < 0 || NOW - p.last >= 12;
const subline = p => p.q + (p.c ? ' · ' + shortPlace(p.c) : '');
const avatar = (p, cls) => '<span class="av r' + p.r + (cls ? ' ' + cls : '') + '" aria-hidden="true">' + esc(p.ini) + '</span>';
/* The whole span under a name, a column a month: taller and warmer where more was on record, a rule where nothing was.
   Ticks mark each January; the first, the middle and the last of them are named. */
const STRIP_YEARS = TICK_YEARS.length <= 3 ? TICK_YEARS : [TICK_YEARS[0], TICK_YEARS[TICK_YEARS.length >> 1], TICK_YEARS[TICK_YEARS.length - 1]];
const STRIP_TICKS = TICK_YEARS.map(y => { const x = yearRange(y)[0], tall = STRIP_YEARS.includes(y); return 'M' + sx(x) + ' 21.2h.6v' + (tall ? 2.8 : 1.6) + 'h-.6z'; }).join('');
const STRIP_AXIS = '<span class="strip-ax" aria-hidden="true">' + STRIP_YEARS.map(y => '<i style="left:' + (yearRange(y)[0] / NM * 100).toFixed(1) + '%">' + y + '</i>').join('') + '</span>';
function stripSvg(p) {
  const d = ['', '', '', '', '', '', '', '', '', ''];
  let m = 0;
  while (m < NM) {
    const v = p.lv[m];
    if (!v) { m++; continue; }
    const s = m; while (m < NM && p.lv[m] === v) m++;
    const h = Math.round((4 + v / 9 * 16) * 10) / 10;
    d[v] += 'M' + sx(s) + ' ' + (20 - h) + 'h' + sx(m - s) + 'v' + h + 'h-' + sx(m - s) + 'z';
  }
  let h = '<span class="strip-wrap"><svg class="strip" viewBox="0 0 100 24" preserveAspectRatio="none" aria-hidden="true"><path class="bg" d="M0 20h100v.8h-100z"/><path class="yt" d="' + STRIP_TICKS + '"/>';
  for (let v = 1; v <= 9; v++) if (d[v]) h += '<path class="v' + v + '" d="' + d[v] + '"/>';
  return h + '</svg>' + STRIP_AXIS + '</span>';
}
function personRow(i, sub, wrap) {
  const p = P[i];
  return '<button class="row' + (isQuiet(p) ? ' quiet' : '') + (wrap ? ' wrap' : '') + '" data-open="p' + i + '">' + avatar(p) +
    '<span class="row-main"><b>' + esc(p.n) + '</b><i>' + esc(sub != null ? sub : subline(p)) + '</i></span>' +
    '<span class="row-side">' + stripSvg(p) + '<em>' + (p.last >= 0 ? fmtM(p.last) : 'No dated contact') + '</em></span></button>';
}
function foldRows(rows, shown, noun) {
  if (rows.length <= shown + 1) return rows.join('');
  return rows.slice(0, shown).join('') + '<div class="morebox" hidden>' + rows.slice(shown).join('') + '</div><button class="more" data-act="more">Show all ' + rows.length + (noun ? ' ' + noun : '') + '</button>';
}
function span(st, f, l, fl) {
  const cs = fl & 2, ce = fl & 1, F = fmtYM(f), L = fmtYM(l);
  if (st === 2) return 'Planned';
  if (st === 1) {
    if (ce && F && L && F !== L) return F + ' – ' + L;
    if (ce && L) return 'Until ' + L;
    return L ? 'Last noted ' + L : (F ? 'Noted ' + F : '');
  }
  if (cs && F) return 'Since ' + F;
  const lm = mi(l);
  if (F && L && L !== F && lm >= 0 && NOW - lm > 12) return 'First noted ' + F + ', last ' + L;
  if (F && lm >= 0 && NOW - lm > 12) return 'Noted ' + F;
  return F ? 'First noted ' + F : '';
}
function barsSvg(vals) {
  const mx = Math.max.apply(null, vals.concat([1])), w = 240 / vals.length;
  return '<svg class="bars" viewBox="0 0 240 56" preserveAspectRatio="none" aria-hidden="true">' + vals.map((v, k) => {
    const h = v ? Math.max(1.5, v / mx * 54) : 1;
    return '<rect class="' + (v ? 'v' + stepOf(v, mx) : 'z') + '" x="' + (k * w + w * 0.14).toFixed(2) + '" y="' + (56 - h).toFixed(2) + '" width="' + (w * 0.72).toFixed(2) + '" height="' + h.toFixed(2) + '"/>';
  }).join('') + '</svg>';
}
const yearAxis = () => '<div class="thread-axis" aria-hidden="true">' + LABEL_YEARS.map(y => { const r = yearRange(y); return '<span style="left:' + ((r[0] + r[1] + 1) / 2 / NM * 100).toFixed(2) + '%">' + y + '</span>'; }).join('') + '</div>';

/* ---------- places, schools, workplaces, groups and interests in their own right */
const isEnt = s => !!s && (s.k === 'x' || s.k === 'n');
/* a thing with a page in Places is always known by that page, so it has one card and one address */
const canon = s => s && s.k === 'n' && N[s.i] && N[s.i][2] >= 0 ? {k: 'x', i: N[s.i][2], a: s.a} : s;
const LAST_Y = ymOf(NOW)[0];
const sameName = (a, b) => !!a && !!b && String(a).trim().toLowerCase() === String(b).trim().toLowerCase();
const xKind = x => x.k === 0 ? 0 : x.k === 1 ? (x.et === 'SCHOOL' ? 1 : 2) : (x.et === 'ACTIVITY' ? 4 : 3);
const nOfX = {};
N.forEach((n, j) => { if (n[2] >= 0 && nOfX[n[2]] == null) nOfX[n[2]] = j; });
/* what is shown around a person on the dial, by the key of each one's card */
const aroundKeys = i => { const p = P[i], out = []; (p.sa || []).forEach(t => out.push(N[t[0]][2] >= 0 ? 'x' + N[t[0]][2] : 'n' + t[0])); return out; };
const f2 = v => Math.round(v * 100) / 100;
/* plain geometry, one shape per kind: ringed dot for a place, diamond for school or work, open circle for a group or interest */
function glyph(kind, g) {
  if (kind === 0) return '<circle class="sg" r="' + f2(g) + '"/><circle class="sgd" r="' + f2(g * 0.34) + '"/>';
  if (kind === 1 || kind === 2) { const h = g * 0.8; return '<rect class="sg" x="' + f2(-h) + '" y="' + f2(-h) + '" width="' + f2(h * 2) + '" height="' + f2(h * 2) + '" transform="rotate(45)"/>'; }
  return '<circle class="sg" r="' + f2(g * 0.92) + '"/>';
}
const Ent = (() => {
  const memo = new Map();
  const BADGE = ['Place', 'School', 'Workplace', 'Group', 'Interest'];
  const GRAIN = {country: 'Country', state: 'State', region: 'Region', metro: 'City', city: 'City'};
  /* how a card sorts its ties, in reading order: [id, heading, standing], standing 0 for a tie that holds now and 1 for one that is past or passing */
  const GROUPS = [
    [['now', 'Lives here now', 0], ['past', 'Previously lived here', 1], ['from', 'From here', 1], ['plan', 'Planning a visit', 1], ['visit', 'Visited', 1], ['other', 'Also connected', 1]],
    [['now', 'There now', 0], ['past', 'Alumni and earlier', 1], ['work', 'Worked here', 1], ['other', 'Also connected', 1]],
    [['now', 'Works here now', 0], ['tie', 'Work ties, not noted this year', 1], ['past', 'Worked here before', 1], ['study', 'Studied here', 1], ['other', 'Also connected', 1]],
    [['now', 'Part of this now', 0], ['tie', 'Members, not noted this year', 1], ['past', 'Used to be part of this', 1], ['other', 'Also connected', 1]],
    [['now', 'Enjoys this', 0], ['tie', 'Enjoyed, not noted this year', 1], ['past', 'Used to enjoy this', 1], ['other', 'Also connected', 1]],
  ];
  const NOWS = [['lives here now', 'live here now'], ['is there now', 'are there now'], ['works here now', 'work here now'], ['is part of this now', 'are part of this now'], ['enjoys this', 'enjoy this']];
  /* Which group a tie belongs in. "Now" is only said where the record supports it: a home with no end; a workplace or a
     group with no end that was noted this year, or that has no dates and stands on the person's own card; a school
     that their card names as the current one. A tie with no end that was last noted in an earlier year is never
     called current: it is listed as not noted this year, or among alumni. */
  function groupOf(kind, t, name) {
    const lab = t.lab, ended = t.st === 1, p = typeof t.who === 'number' ? P[t.who] : null;
    const stale = !ended && !!t.l && +t.l.slice(0, 4) < LAST_Y;
    if (kind === 0) return lab === 'Lives in' ? (ended ? 'past' : 'now') : lab === 'Lived in' ? 'past' : lab === 'From' ? 'from' : lab === 'Planning visit to' ? 'plan' : lab === 'Visited' ? 'visit' : 'other';
    if (kind === 1) return lab === 'Studied at' ? (!ended && !stale && p && sameName(p.s, name) ? 'now' : 'past') : /^Work/.test(lab) ? 'work' : 'other';
    if (kind === 2) {
      if (lab === 'Worked at' || (ended && /^Work/.test(lab))) return 'past';
      if (lab === 'Works at' || lab === 'Work tie') return lab === 'Works at' && !stale ? 'now' : 'tie';
      return lab === 'Studied at' ? 'study' : 'other';
    }
    if (kind === 3) return lab === 'Former member' || (ended && lab === 'Member of') ? 'past' : lab === 'Member of' ? (stale ? 'tie' : 'now') : lab === 'Group tie' ? 'tie' : 'other';
    return lab === 'Enjoyed' || (ended && lab === 'Enjoys') ? 'past' : lab === 'Enjoys' ? (stale ? 'tie' : 'now') : lab === 'Shared interest' ? 'tie' : 'other';
  }
  const byClose = (a, b) => P[b].cb - P[a].cb || a - b;
  function build(s) {
    const x = s.k === 'x' ? X[s.i] : null, nj = x ? nOfX[s.i] : s.i, n = nj != null ? N[nj] : null;
    const kind = x ? xKind(x) : n[0], name = x ? x.n : n[1], ties = [], seen = new Set();
    if (x) x.pp.forEach(r => {
      const parts = XL[r[1]].split(' · ');
      ties.push({who: r[0], lab: parts[0], also: parts.slice(1).join(' · '), st: r[2], f: r[3], l: r[4], fl: r[5]});
      if (typeof r[0] === 'number') seen.add(r[0]);
    });
    if (n) (n[5] || []).forEach(r => { if (!seen.has(r[0])) { seen.add(r[0]); ties.push({who: r[0], lab: NR[r[1]], also: '', st: r[2], f: r[3], l: r[4], fl: r[5]}); } });
    ties.forEach(t => { t.g = groupOf(kind, t, name); });
    const known = ties.filter(t => typeof t.who === 'number');
    const dial = known.filter(t => P[t.who].x != null).map(t => t.who).sort(byClose);
    const cur = new Set(known.filter(t => t.g === 'now').map(t => t.who));
    const strong = new Set(known.filter(t => t.g !== 'visit' && t.g !== 'plan').map(t => t.who));
    const key = (x ? 'x' : 'n') + s.i;
    const grain = x ? (x.gr || '') : (n[8] || ''), nowN = ties.filter(t => t.g === 'now').length;
    return {key, kind, badge: kind === 0 ? (GRAIN[grain] || BADGE[0]) : BADGE[kind], name, x, xi: x ? s.i : -1, ties, dial, cur, strong,
      me: x && x.me ? x.me : n && n[6] ? n[6] : null, bio: x ? (x.bio || '') : (n[7] || ''), within: !x && n[9] ? n[9] : '', nowN,
      say: plural(ties.length, 'person', 'people') + ' connected' + (nowN ? ' · ' + nowN + ' ' + NOWS[kind][nowN === 1 ? 0 : 1] : '')};
  }
  return {
    GROUPS,
    get(s) { s = canon(s); const key = s.k + s.i; let e = memo.get(key); if (!e) { e = build(s); memo.set(key, e); } return e; },
  };
})();

/* ---------- where you are: view, argument, selection */
const VIEWS = ['dial', 'years', 'people', 'circles', 'places'];
const LISTV = ['people', 'circles', 'places'];
const DEFSEL = {people: 'p', circles: 'c', places: 'x'};
const S = {view: '', arg: '', sel: null, pd: 0};
const lastSel = {};
let depth = 0, autoSel = false, paneFull = false, paneKey = null, tapEl = null;
/* where each card was left (how far down, what was unfolded), by its place in history, so Back returns to the same spot */
const paneMem = new Map();
function remember() {
  if (paneKey) paneMem.set(depth, {key: paneKey, top: paneBody.scrollTop, open: $$('.morebox', paneBody).map(b => !b.hidden)});
}

let histFallback = false, memHash = location.hash || '#dial';
const histStack = [{st: {i: 0, pd: 0, prev: ''}, url: memHash}];
let histIdx = 0;
function curHistState() {
  return histFallback ? ((histStack[histIdx] && histStack[histIdx].st) || {}) : (history.state || {});
}
function setHist(st, url, replace) {
  if (!histFallback) {
    try {
      if (replace) history.replaceState(st, '', url);
      else history.pushState(st, '', url);
      return;
    } catch (err) { histFallback = true; }
  }
  memHash = url || '#dial';
  if (replace) histStack[histIdx] = {st, url: memHash};
  else { histStack.splice(histIdx + 1); histStack.push({st, url: memHash}); histIdx = histStack.length - 1; }
  try { if (location.hash !== memHash) location.hash = memHash; } catch (err) { /* opaque origin */ }
}
function histBack() {
  if (!histFallback) { history.back(); return; }
  if (histIdx > 0) {
    remember();
    histIdx--;
    memHash = histStack[histIdx].url;
    depth = (histStack[histIdx].st && histStack[histIdx].st.i) || 0;
    try { if (location.hash !== memHash) location.hash = memHash; } catch (err) { /* opaque origin */ }
    apply();
  }
}

function parseHash() {
  let h = (histFallback ? memHash : location.hash).replace(/^#/, '');
  try { h = decodeURIComponent(h); } catch (err) { /* keep raw */ }
  let sel = null;
  const t = h.indexOf('~');
  if (t >= 0) {
    const raw = h.slice(t + 1); h = h.slice(0, t);
    if (raw === 'me') sel = {k: 'me', i: 0};
    else {
      /* "x12@5": the card of place 12, opened beside person 5 on the dial */
      const at = raw.indexOf('@'), body = at >= 0 ? raw.slice(0, at) : raw, a = at >= 0 ? parseInt(raw.slice(at + 1), 10) : -1;
      const k = body[0], i = parseInt(body.slice(1), 10), lim = {p: P.length, c: C.length, x: X.length, n: N.length}[k];
      if (k === 'y' ? (i >= YEARS[0] && i <= YEARS[YEARS.length - 1]) : k === 'm' ? (i >= 0 && i < NM) : (lim && i >= 0 && i < lim)) sel = {k, i};
      if (isEnt(sel)) {
        sel = canon(sel); delete sel.a;
        if (a >= 0 && a < P.length && P[a].x != null && aroundKeys(a).includes(sel.k + sel.i)) sel.a = a;
      }
    }
  }
  const parts = h.split('/'), view = VIEWS.includes(parts[0]) ? parts[0] : 'dial';
  if (sel && sel.a != null && view !== 'dial') delete sel.a;
  return {view, arg: parts.slice(1).join('/'), sel};
}
const baseKey = s => !s ? '' : (s.k === 'me' ? 'me' : s.k + s.i);
const selKey = s => baseKey(s) + (s && s.a != null ? '@' + s.a : '');
const fmtHash = (view, arg, sel) => view + (arg ? '/' + arg : '') + (sel ? '~' + selKey(sel) : '');
function go(view, arg, sel, replace) {
  const stacked = sel && S.sel && view === S.view && !autoSel;
  const pd = sel ? (stacked ? S.pd + (replace ? 0 : 1) : 1) : 0;
  autoSel = false;
  const url = '#' + fmtHash(view, arg || '', sel || null);
  remember();
  /* each step remembers the card it came from, so the way back can be named and retraced */
  if (replace) setHist({i: depth, pd, prev: curHistState().prev || ''}, url, true);
  else { setHist({i: ++depth, pd, prev: stacked ? selKey(S.sel) : ''}, url, false); paneMem.delete(depth); }
  apply();
}
/* a card opened on the dial keeps the person it was opened beside, when it is one of the things shown around them. `toDial`: it was opened
   from another view, where a person's own page being open counts the same way */
function beside(sel, toDial) {
  if (!isEnt(sel)) return sel;
  sel = canon(sel);
  const cur = S.sel, a = (S.view !== 'dial' && !toDial) || !cur ? -1 : cur.k === 'p' ? cur.i : isEnt(cur) && cur.a != null ? cur.a : -1;
  return a >= 0 && P[a].x != null && aroundKeys(a).includes(sel.k + sel.i) ? {k: sel.k, i: sel.i, a} : {k: sel.k, i: sel.i};
}
/* A place, a school, a workplace, a group or an interest shows on the dial as well as in its card, wherever it is opened from:
   a person's page, Places, Years, a month or a year, another card, a person's surroundings or search. Opened from another view, the dial comes forward. */
function openSel(sel) {
  const toDial = isEnt(sel) && S.view !== 'dial';
  sel = beside(sel, toDial);
  if (toDial) go('dial', '', sel);
  else if (selKey(sel) !== selKey(S.sel)) go(S.view, S.arg, sel);
}
function closePane() { delete lastSel[S.view]; go(S.view, S.arg, null); }
function nav(view) {
  if (view === S.view && !S.sel) return;
  go(view, '', isWide() && LISTV.includes(view) ? (lastSel[view] || null) : null);
}
window.addEventListener('popstate', e => { if (histFallback) return; remember(); depth = (e.state && e.state.i) || 0; apply(); });

function apply(first) {
  const n = parseHash(), st = curHistState();
  const viewChanged = first === true || n.view !== S.view, argChanged = n.arg !== S.arg;
  S.view = n.view; S.arg = n.arg; S.sel = n.sel; S.pd = n.sel ? (st.pd || 1) : 0;
  if (!S.sel && isWide() && LISTV.includes(S.view)) {
    const defK = DEFSEL[S.view], defLen = ({p: P.length, c: C.length, x: X.length})[defK] || 0;
    const cand = lastSel[S.view] || (defLen > 0 ? {k: defK, i: 0} : null);
    if (cand) {
      S.sel = cand; S.pd = 1; autoSel = true;
      setHist({i: depth, pd: 1}, '#' + fmtHash(S.view, S.arg, S.sel), true);
    }
  }
  if (S.sel && S.sel.k !== 'y' && S.sel.k !== 'm') lastSel[S.view] = S.sel;
  app.dataset.view = S.view;
  $$('#rail [data-nav]').forEach(b => { if (b.dataset.nav === S.view) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current'); });
  $('#railMe').setAttribute('aria-current', S.sel && S.sel.k === 'me' ? 'true' : 'false');
  if (viewChanged) {
    paneFull = false;
    if (S.view === 'years') Years.build();
    if (S.view === 'people') People.build();
    if (S.view === 'circles') Circles.build();
    if (S.view === 'places') Places.build();
    const v = $('#v-' + S.view);
    v.classList.remove('entering'); void v.offsetWidth; v.classList.add('entering');
  }
  if (!S.sel) paneFull = false;
  const hold = !viewChanged && S.view === 'years' && isWide() && app.classList.contains('pane-open') !== !!S.sel ? Years.anchor(tapEl) : null;
  app.classList.toggle('pane-open', !!S.sel);
  if (hold) hold();
  pane.classList.toggle('full', paneFull); scrim.classList.toggle('full', paneFull);
  renderPane();
  if (S.view === 'dial') {   /* a person, or a card: beside the person it was opened from, or on its own among the people tied to it */
    const s = S.sel, ent = isEnt(s) ? s : null;
    Dial.init(); Dial.select(s && s.k === 'p' ? s.i : ent && ent.a != null ? ent.a : -1, ent); Dial.mark(s);
  }
  if (S.view === 'years' && S.arg && (viewChanged || argChanged)) Years.show(S.arg, !viewChanged);
  if (LISTV.includes(S.view)) syncList();
}
function syncList() {
  const v = $('#v-' + S.view);
  $$('[aria-selected="true"]', v).forEach(el => el.removeAttribute('aria-selected'));
  if (!S.sel) return;
  const el = v.querySelector('.list-body [data-open="' + baseKey(S.sel) + '"]');
  if (el) { el.setAttribute('aria-selected', 'true'); if (isWide() && el.scrollIntoView) el.scrollIntoView({block: 'nearest'}); }
}

/* ---------- the dial */
const Dial = (() => {
  const svg = $('#dialsvg'), pick = $('#dialPick');
  const VB = 520, R_FIELD = 398, R_CH = 412, R_T0 = 426, R_NUM = 486, R_HUB = 54, R_RIM = R_FIELD + 2, R_CELL = R_T0 + 27;
  const STEP = (360 - GAP) / NM;
  const ang = m => GAP / 2 + (m + 0.5) * STEP;
  const pol = (r, deg) => { const a = deg * Math.PI / 180; return [r * Math.sin(a), -r * Math.cos(a)]; };
  const f1 = v => Math.round(v * 10) / 10;
  const onDial = P.filter(p => p.x != null);
  const state = new Int8Array(P.length).fill(-1);
  const el = {};
  let built = false, M = NOW, sel = -1, hi = null, hiVal = '', scale = 0.66, raf = 0, drag = null, labT = 0, roT = 0, listsAt = 0, capYear = 0;
  let dots = [], ticks = [], nums = [], chaps = [], hand, hubG, chordsG, selG, labelsG, unit = 0;
  /* the rim: a year or a month that is open (marked), and the one under a pointer or a finger (hot) */
  const stage = svg.parentNode, guideEl = $('#dialGuide');
  let yearEls = [], rimSelG, rimHot, hubM, hubY, markSel = null, markKey = '', markSet = null, hot = '', hubT = 0, invited = false;
  /* people moved by hand. p.x/p.y is where a person is drawn; p.hx/p.hy is the slot the dial gave them */
  const SLOP = 6, SNAP = 8, TWICE = 360, HOME_MS = 340, NS = 'http:' + '//www.w3.org/2000/svg';
  const resetBtn = $('#dialReset');
  const moved = new Map(), homing = new Map();
  let ties = [], tieOf = -1, held = -1, heldRaf = 0, homeRaf = 0, fadeT = 0, lastTap = null, tethersG, liftEl, heldLab;
  /* what surrounds the selected person. Each one sits at an offset (dx, dy) from that person, so the whole set travels with them */
  const BLOOM_MS = 400, FAN_MAX = 36, hitD = {node: 1e9, sat: 1e9};
  const legendEl = $('.dial-legend'), capEl = $('#dialCap');
  let sats = [], satOf = -1, focus = -1, satHeld = -1, satRaf = 0, satGone = false, fan = [], sg = null, capMode = -1, satsG, satlG, fanG;
  /* the card that is open: lensKey names it. Beside a person it is one of the things around them (focus); with no person it stands on its own (lone) */
  let lensKey = '', lone = null, loneG, loneFanG;
  onDial.forEach(p => { p.hx = p.x; p.hy = p.y; p.hr = Math.hypot(p.x, p.y); });

  const arc =(r, a0, a1) => { const p0 = pol(r, a0), p1 = pol(r, a1); return 'M' + f1(p0[0]) + ' ' + f1(p0[1]) + 'A' + r + ' ' + r + ' 0 ' + (a1 - a0 > 180 ? 1 : 0) + ' 1 ' + f1(p1[0]) + ' ' + f1(p1[1]); };
  const TICK = 5;

  function build() {
    built = true;
    let h = '<defs><radialGradient id="hubGlow"><stop offset=".6" style="stop-color:var(--accent);stop-opacity:var(--glow)"/><stop offset="1" style="stop-color:var(--accent);stop-opacity:0"/></radialGradient>' +
      '<linearGradient id="handFade" gradientUnits="userSpaceOnUse" x1="0" y1="' + (-(R_HUB + 9)) + '" x2="0" y2="' + (-(R_T0 + 32)) + '"><stop offset="0" style="stop-color:var(--accent);stop-opacity:.16"/><stop offset=".4" style="stop-color:var(--accent);stop-opacity:.62"/><stop offset=".72" style="stop-color:var(--accent);stop-opacity:1"/></linearGradient></defs>' +
      '<g><circle class="ring" r="150"/><circle class="ring" r="272"/><circle class="ring" r="' + R_FIELD + '"/><circle class="hubglow" r="' + (R_HUB + 34) + '" fill="url(#hubGlow)"/></g><g>';
    h += ME.ch.map(c => '<path class="chap" d="' + arc(R_CH, ang(c[1]) - STEP * 0.32, ang(c[2]) + STEP * 0.32) + '"/>').join('') + '</g><g class="rimsel"></g><path class="rimhit" d=""/><g>';
    for (let m = 0; m < NM; m++) {
      const a = ang(m), p0 = pol(R_T0, a), p1 = pol(R_T0 + TICK, a);
      h += '<line class="tick' + (ymOf(m)[1] === 0 ? ' jan' : '') + '" x1="' + f1(p0[0]) + '" y1="' + f1(p0[1]) + '" x2="' + f1(p1[0]) + '" y2="' + f1(p1[1]) + '"/>';
    }
    h += '</g><g>';
    for (const y of LABEL_YEARS) {
      const r = yearRange(y), q = pol(R_NUM, ang((r[0] + r[1]) / 2));
      h += '<text class="yrnum" data-y="' + y + '" x="' + f1(q[0]) + '" y="' + f1(q[1]) + '">' + y + '</text>';
    }
    h += '</g>' +
      '<text class="gapmark" x="-14" y="' + (-R_NUM) + '" text-anchor="end" dominant-baseline="central">NOW</text>' +
      '<text class="gapmark" data-y="' + YEARS[0] + '" x="14" y="' + (-R_NUM) + '" dominant-baseline="central">' + esc(fmtM(0).toUpperCase()) + '</text>';
    h += '<g class="hand"><line stroke="url(#handFade)" x1="0.01" y1="' + (-(R_HUB + 9)) + '" x2="0" y2="' + (-(R_T0 + 32)) + '"/><circle class="halo" cx="0" cy="' + (-(R_T0 + 11)) + '" r="22"/><circle class="grip" cx="0" cy="' + (-(R_T0 + 11)) + '" r="9"/></g>';
    h += '<g class="tethers"></g><g class="chords"></g><g class="fan"></g><g class="selg"></g><circle class="lift" r="0"/><g class="satl"></g>' +
      '<g class="lonefan"></g><g class="dots">' + onDial.map(p => '<circle class="d r' + p.r + '" data-i="' + p.i + '" cx="' + p.x + '" cy="' + p.y + '" r="' + p.sz + '"/>').join('') + '</g><g class="sats"></g><g class="lonemark"></g><g class="labels"></g><text class="heldlab"></text>';
    h += '<g class="hub"><circle class="face" r="' + R_HUB + '"/><text class="hub-you" x="0" y="1">You</text>' +
      '<text class="hub-date" x="0" y="1"><tspan class="hm" x="0" dy="-.46em"></tspan><tspan class="hy" x="0" dy="1.75em"></tspan></text></g>';
    svg.innerHTML = h;
    $$('.d', svg).forEach((n, k) => { dots[onDial[k].i] = n; });
    ticks = $$('.tick', svg); nums = $$('.yrnum', svg); chaps = $$('.chap', svg);
    hand = $('.hand', svg); hubG = $('.hub', svg); chordsG = $('.chords', svg); selG = $('.selg', svg); labelsG = $('.labels', svg);
    tethersG = $('.tethers', svg); liftEl = $('.lift', svg); heldLab = $('.heldlab', svg);
    satsG = $('.sats', svg); satlG = $('.satl', svg); fanG = $('.fan', svg); loneG = $('.lonemark', svg); loneFanG = $('.lonefan', svg);
    yearEls = $$('[data-y]', svg); rimSelG = $('.rimsel', svg); rimHot = $('.rimhit', svg); hubM = $('.hub-date .hm', svg); hubY = $('.hub-date .hy', svg);
    ['Month', 'Year', 'Lit', 'NewN', 'Cap', 'Chap', 'Say', 'Read', 'ReadM', 'New', 'NewLab', 'Back', 'Fwd', 'Now'].forEach(k => { el[k] = $('#ro' + k); });
    $('#roSpan').textContent = 'Your history · ' + D.st.span;
    svg.setAttribute('aria-label', 'Your history as a dial. Months run clockwise from ' + fmtML(0) + ' to ' + fmtML(NOW) + '; each dot is a person. Touch a year or a month on the outer ring to read its summary.');

    const top = X.map((x, i) => ({x, i})).filter(o => o.x.k === 0 && o.x.ar >= 3).sort((a, b) => b.x.ar - a.x.ar).slice(0, 10);
    pick.innerHTML = '<option value="">Highlight: everyone</option>' +
      '<optgroup label="Relationship"><option value="r0">Friends</option><option value="r1">Family</option><option value="r2">Acquaintances</option></optgroup>' +
      '<optgroup label="Circles">' + C.map((c, k) => '<option value="c' + k + '">' + esc(c.n) + '</option>').join('') + '</optgroup>' +
      '<optgroup label="Where they live now" id="dialPickPlaces">' + top.map(o => '<option value="x' + o.i + '">' + esc(o.x.n) + '</option>').join('') + '</optgroup>';
    pick.addEventListener('change', () => highlight(pick.value));
    if (hiVal) highlight(hiVal);

    /* the stage, not the drawing, takes the touches: its margin is the outer part of the year numbers' reach */
    stage.addEventListener('pointerdown', down);
    stage.addEventListener('pointermove', move);
    stage.addEventListener('pointerup', up);
    stage.addEventListener('pointercancel', e => { if (drag && e.pointerId === drag.id) release(); });
    stage.addEventListener('pointerleave', () => { if (!drag) heat(null); });
    /* touch-action:none already keeps the page still; cancelling the touch as well stops Safari from scrolling or rubber-banding under a moving finger */
    stage.addEventListener('touchmove', e => { if (drag && e.cancelable) e.preventDefault(); }, {passive: false});
  }

  function measure() {
    const r = svg.getBoundingClientRect(), size = Math.min(r.width, r.height);
    if (size > 0) scale = size / (2 * VB);
    const u = Math.round(1000 / scale) / 1000;
    if (u !== unit) { unit = u; svg.style.setProperty('--u', String(u)); }
    return r;
  }
  function units(e) {
    const r = measure();
    return {x: (e.clientX - (r.left + r.width / 2)) / scale, y: (e.clientY - (r.top + r.height / 2)) / scale};
  }
  function monthAt(u) {
    let deg = Math.atan2(u.x, -u.y) * 180 / Math.PI; if (deg < 0) deg += 360;
    if (deg < GAP / 2) return 0;
    if (deg > 360 - GAP / 2) return NOW;
    return Math.max(0, Math.min(NOW, Math.round((deg - GAP / 2) / STEP - 0.5)));
  }
  /* The rim in two bands. The inner one, over the ticks, is the months; the outer one, over the numbers, is the years.
     Each is at least 44 points deep wherever the screen gives the dial room; along the ring a touch goes to the month it is nearest. */
  const rimSplit = () => Math.min(Math.max(462, R_RIM + 44.5 / scale), R_NUM - 7 / scale);
  const rimOuter = () => rimSplit() + 50 / scale;
  function rimAt(u, r) {
    let deg = Math.atan2(u.x, -u.y) * 180 / Math.PI; if (deg < 0) deg += 360;
    if (r < rimSplit()) return {k: 'm', i: monthAt(u)};
    if (deg > 360 - GAP / 2) return {k: 'm', i: NOW};                        /* "NOW" */
    return {k: 'y', i: deg < GAP / 2 ? YEARS[0] : ymOf(monthAt(u))[0]};      /* the start mark stands for the first year, which may hold only a month or two */
  }
  const sector = (r0, r1, a0, a1) => {
    const p0 = pol(r1, a0), p1 = pol(r1, a1), p2 = pol(r0, a1), p3 = pol(r0, a0), big = a1 - a0 > 180 ? 1 : 0;
    return 'M' + f1(p0[0]) + ' ' + f1(p0[1]) + 'A' + r1 + ' ' + r1 + ' 0 ' + big + ' 1 ' + f1(p1[0]) + ' ' + f1(p1[1]) + 'L' + f1(p2[0]) + ' ' + f1(p2[1]) + 'A' + r0 + ' ' + r0 + ' 0 ' + big + ' 0 ' + f1(p3[0]) + ' ' + f1(p3[1]) + 'Z';
  };
  const spanOf = t => { const r = t.k === 'm' ? [t.i, t.i] : yearRange(t.i); return [ang(r[0]) - STEP / 2, ang(r[1]) + STEP / 2]; };
  /* the year or month under a pointer warms; under a finger it deepens */
  function heat(t, press) {
    const key = t ? t.k + t.i + (press ? '!' : '') : '';
    if (key === hot) return;
    hot = key;
    for (const n of yearEls) n.classList.toggle('hot', !!t && t.k === 'y' && +n.dataset.y === t.i);
    stage.classList.toggle('rim-hot', !!t);
    if (!t) { rimHot.setAttribute('class', 'rimhit'); return; }
    const a = spanOf(t);
    rimHot.setAttribute('d', sector(R_RIM + 3, t.k === 'm' ? R_CELL : R_NUM + 20, a[0], a[1]));
    rimHot.setAttribute('class', 'rimhit ' + (press ? 'press' : 'hot'));
  }
  /* the centre reads the month while a finger is on the rim; ms < 0 keeps it up, 0 takes it down, otherwise it lingers that long */
  function showDate(ms) {
    clearTimeout(hubT); hubT = 0;
    if (ms === 0) { hubG.classList.remove('dating'); return; }
    hubG.classList.add('dating');
    if (ms > 0) hubT = setTimeout(() => hubG.classList.remove('dating'), ms);
  }
  /* a year or a month is open: its stretch of the rim stays lit, the people in touch then stay solid, the ones who arrived then are ringed */
  function mark(s) {
    const t = s && (s.k === 'y' || s.k === 'm') ? s : null, key = t ? t.k + t.i : '';
    if (!built || key === markKey) return;
    markKey = key; markSel = t; markSet = null;
    let fresh = null;
    if (t) {
      const r = t.k === 'm' ? [t.i, t.i] : yearRange(t.i);
      markSet = new Set(); fresh = new Set();
      for (const p of onDial) {
        for (let m = r[0]; m <= r[1]; m++) if (p.pres[m]) { markSet.add(p.i); break; }
        if (p.fm >= r[0] && p.fm <= r[1]) fresh.add(p.i);
      }
    }
    for (const p of onDial) dots[p.i].classList.toggle('fresh', !!fresh && fresh.has(p.i));
    for (const n of yearEls) n.classList.toggle('sel', !!t && t.k === 'y' && +n.dataset.y === t.i);
    for (let m = 0; m < NM; m++) ticks[m].classList.toggle('msel', !!t && t.k === 'm' && m === t.i);
    if (!t) rimSelG.innerHTML = '';
    else {
      const a = spanOf(t);
      rimSelG.innerHTML = t.k === 'm'
        ? '<path class="cell" d="' + sector(R_RIM + 3, R_CELL, a[0], a[1]) + '"/>'
        : '<path class="wedge" d="' + sector(R_HUB + 14, R_FIELD - 1, a[0], a[1]) + '"/><path class="band" d="' + sector(R_RIM + 3, R_CELL, a[0], a[1]) + '"/><path class="edge" d="' + arc(R_CELL, a[0], a[1]) + '"/>';
      const to = t.k === 'm' ? t.i : yearRange(t.i)[1];
      if (to !== M) { if (Math.abs(to - M) <= 2) { stop(); setMonth(to); } else sweep(M, to, 420); } else setMonth(M);
    }
    showDate(t ? -1 : 0);   /* the centre goes on reading the month or year for as long as its summary is open */
    paint();
  }
  /* a summary that is open keeps to the hand: move the hand and it turns to that month, or to that year */
  function follow() {
    const s = S.sel;
    if (!s || S.view !== 'dial') return;
    const y = ymOf(M)[0];
    if (s.k === 'm' && s.i !== M) go('dial', S.arg, {k: 'm', i: M}, true);
    else if (s.k === 'y' && s.i !== y) go('dial', S.arg, {k: 'y', i: y}, true);
  }
  /* once, as the opening sweep ends, the year numbers take the light in turn: they can be touched */
  function invite() {
    if (invited || reduced()) return;
    invited = true;
    nums.forEach((n, k) => { n.style.setProperty('--k', k); n.classList.add('invite'); });
    setTimeout(() => nums.forEach(n => n.classList.remove('invite')), 2400);
  }
  /* the note beside the dial shows only where the corner is really free: clear of the ticks and of every year number */
  function fitGuide() {
    if (!guideEl) return;
    guideEl.classList.remove('off');
    const r = measure(), g = guideEl.getBoundingClientRect();
    let clash = false;
    if (g.width > 0 && r.width > 0) {
      const cx = r.left + r.width / 2, cy = r.top + r.height / 2, nx = Math.max(g.left, Math.min(cx, g.right)), ny = Math.max(g.top, Math.min(cy, g.bottom));
      clash = Math.hypot(nx - cx, ny - cy) < (R_T0 + 24) * scale + 8;
      for (const n of $$('.yrnum, .gapmark', svg)) { const b = n.getBoundingClientRect(); if (b.left < g.right + 10 && b.right > g.left - 10 && b.top < g.bottom + 10 && b.bottom > g.top - 10) clash = true; }
    }
    guideEl.classList.toggle('off', clash);
    legendEl.classList.toggle('cue', clash);
    guideEl.parentNode.classList.toggle('guided', g.width > 0 && !clash);
  }
  function nearHand(u) {
    const a = ang(M) * Math.PI / 180, dx = Math.sin(a), dy = -Math.cos(a);
    const along = u.x * dx + u.y * dy, off = Math.abs(u.x * dy - u.y * dx);
    return along > R_FIELD - 30 && off < 30;
  }
  function nodeAt(u, px) {
    let best = -1, bd = 1e9;
    for (const p of onDial) {
      if (state[p.i] === 0) continue;
      let d = Math.hypot(u.x - p.x, u.y - p.y) - p.sz;
      if (dots[p.i].classList.contains('dim')) d += 12;
      if (d < bd) { bd = d; best = p.i; }
    }
    hitD.node = bd;
    return best >= 0 && bd <= px / scale ? best : -1;
  }
  function satAt(u, px) {
    let best = -1, bd = 1e9;
    if (sel >= 0 && sats.length && !satGone) {
      const p = P[sel], pad = 5 * sg.U;
      for (const s of sats) {
        const x = p.x + s.dx, y = p.y + s.dy, x0 = s.side > 0 ? x + sg.gap : x - sg.gap - s.lw;
        let d = Math.hypot(u.x - x, u.y - y) - sg.g;
        if (u.x >= x0 - pad && u.x <= x0 + s.lw + pad && Math.abs(u.y - y) <= sg.lh / 2 + pad) d = Math.min(d, -sg.g / 4);   /* its name is part of the target, though a mark right under the finger comes first */
        if (d < bd) { bd = d; best = s.k; }
      }
    }
    hitD.sat = bd;
    return best >= 0 && bd <= px / scale ? best : -1;
  }
  /* what is under the finger: a person, or one of the things around the selected person, whichever is nearer */
  function pickAt(u, nodePx, satPx) {
    let node = nodeAt(u, nodePx), sat = satAt(u, satPx);
    if (node >= 0 && sat >= 0) { if (hitD.sat <= hitD.node) node = -1; else sat = -1; }
    return {node, sat};
  }
  function down(e) {
    if (e.button) return;
    if (drag) { if (!e.isPrimary) return; release(); }   /* a second finger never takes over */
    stop();
    const u = units(e), r = Math.hypot(u.x, u.y), grab = r > R_RIM, byHand = grab || nearHand(u);
    if (r > rimOuter()) return;   /* the far corners of the stage are nobody's */
    /* the rim always belongs to the hand; beside the hand, only a finger squarely on someone picks them up */
    const hit = grab || r <= R_HUB + 6 ? {node: -1, sat: -1} : pickAt(u, byHand ? 10 : 26, byHand ? 8 : 18), sat = hit.sat;
    let node = hit.node, onLone = false;
    if (lone && sel < 0 && !grab && r > R_HUB + 6) {   /* the mark of a card that stands on its own can be picked up too */
      const d = Math.hypot(u.x - lone.x, u.y - lone.y) - lone.q.g;
      if (d <= (byHand ? 8 : 16) / scale && (node < 0 || d <= hitD.node)) { onLone = true; node = -1; }
    }
    drag = {id: e.pointerId, x: e.clientX, y: e.clientY, k: scale, mode: byHand && node < 0 && sat < 0 && !onLone ? 'hand' : 'tap', moved: false, grab, node, sat, lone: onLone, touch: e.pointerType === 'touch', rim: grab ? rimAt(u, r) : null};
    if (onLone) { drag.nx = lone.x; drag.ny = lone.y; }
    if (node >= 0) {
      if (homing.delete(node)) { labels(); syncReset(); }   /* caught on the way home: it stays where it was caught */
      drag.nx = P[node].x; drag.ny = P[node].y;
    }
    if (sat >= 0) { drag.nx = sats[sat].dx; drag.ny = sats[sat].dy; drag.fly = !!sats[sat].tw; }
    try { stage.setPointerCapture(e.pointerId); } catch (err) { /* synthetic pointer */ }
    if (r <= R_HUB + 6) hubG.classList.add('press');
    if (drag.grab) {   /* a finger on a tick brings the hand to that month at once; on a year number the hand waits to see whether it is a tap or a pull */
      heat(drag.rim, true);
      if (drag.rim.k === 'm') { app.classList.add('scrubbing'); setMonth(drag.rim.i, true); showDate(-1); }
    }
  }
  function move(e) {
    if (!drag) {   /* a pointer passing over the rim, nothing held */
      if (e.pointerType !== 'touch') { const u = units(e), r = Math.hypot(u.x, u.y); heat(r > R_RIM && r <= rimOuter() ? rimAt(u, r) : null, false); }
      return;
    }
    if (e.pointerId !== drag.id) return;
    const far = Math.hypot(e.clientX - drag.x, e.clientY - drag.y);
    if (drag.lone) {
      if (!drag.moved && far >= SLOP) { drag.moved = true; lastTap = null; svg.classList.add('dragging'); }
      if (drag.moved) {
        drag.tx = drag.nx + (e.clientX - drag.x) / drag.k; drag.ty = drag.ny + (e.clientY - drag.y) / drag.k;
        if (!heldRaf) heldRaf = requestAnimationFrame(heldFrame);
      }
      return;
    }
    if (drag.sat >= 0) {
      if (!drag.moved && far >= SLOP) { drag.moved = true; liftSat(drag, e); }
      if (drag.moved) {
        const c = satField(drag.nx + (e.clientX - drag.x) / drag.k, drag.ny + (e.clientY - drag.y) / drag.k);
        drag.tx = c[0]; drag.ty = c[1];
        if (!heldRaf) heldRaf = requestAnimationFrame(heldFrame);
      }
      return;
    }
    if (drag.node >= 0) {
      if (!drag.moved && far >= SLOP) { drag.moved = true; lift(drag); }
      if (drag.moved) {
        const c = inField(P[drag.node], drag.nx + (e.clientX - drag.x) / drag.k, drag.ny + (e.clientY - drag.y) / drag.k);
        drag.tx = c[0]; drag.ty = c[1];
        if (!heldRaf) heldRaf = requestAnimationFrame(heldFrame);
      }
      return;
    }
    if (far > 9) drag.moved = true;
    if (drag.mode === 'hand' && drag.moved) { if (hot) heat(null); app.classList.add('scrubbing'); setMonth(monthAt(units(e)), true); showDate(-1); }
  }
  function up(e) {
    if (!drag || e.pointerId !== drag.id) return;
    const d = drag; drag = null;
    hubG.classList.remove('press');
    app.classList.remove('scrubbing');
    if (hot) heat(null);
    if (d.lone) { if (d.moved) dropLone(d); return; }   /* a tap on the mark of the open card changes nothing */
    if (d.sat >= 0 && d.moved) { dropSat(d); return; }
    if (d.node >= 0 && d.moved) { drop(d); return; }
    if (d.mode === 'hand' && (d.grab || d.moved)) {
      if (d.grab && !d.moved) {   /* a tap on the rim: that month, or that year, opens */
        if (d.rim.k === 'm') setMonth(d.rim.i);
        lastTap = null;
        openSel({k: d.rim.k, i: d.rim.i});
        showDate(markKey ? -1 : 0);
        return;
      }
      setMonth(M); follow(); showDate(markKey ? -1 : 900);
      return;
    }
    if (!d.moved) tap(units(e), d.node, d.sat);
  }
  function release() {
    const d = drag; drag = null;
    hubG.classList.remove('press');
    app.classList.remove('scrubbing');
    if (hot) heat(null);
    showDate(markKey ? -1 : 0);
    if (d && d.lone) { if (d.moved) dropLone(d); }
    else if (d && d.sat >= 0 && d.moved) dropSat(d);
    else if (d && d.node >= 0 && d.moved) drop(d);
  }
  function tap(u, node, sat) {
    const now = performance.now();
    if (node < 0 && sat < 0 && Math.hypot(u.x, u.y) <= R_HUB + 6) { lastTap = null; openSel({k: 'me', i: 0}); return; }
    if (node < 0 && sat < 0) { const hit = pickAt(u, 26, 18); node = hit.node; sat = hit.sat; }
    if (sat >= 0) {   /* one of the things around the selected person: its card opens and its ties light up, or it is let go again */
      const s = sats[sat], twice = !!lastTap && lastTap.s === s.key && now - lastTap.t < TWICE;
      lastTap = twice ? null : {i: -1, s: s.key, t: now};
      if (twice && s.moved && !s.homing) { satHome([sat]); return; }   /* double-tap: just this one goes back */
      if (focus === sat) letGo();
      else { const cur = S.sel; go('dial', S.arg, {k: s.ek[0], i: +s.ek.slice(1), a: sel}, isEnt(cur) && cur.a === sel); }   /* from one of them to another is a step sideways, not deeper */
      return;
    }
    const i = node;
    if (i < 0) { lastTap = null; if (!letGo() && S.sel) closePane(); return; }
    const twice = !!lastTap && lastTap.i === i && now - lastTap.t < TWICE;
    lastTap = twice ? null : {i, t: now};
    if (twice && moved.has(i) && !homing.has(i)) { goHome([i]); return; }   /* double-tap: just this one goes back */
    if (i === sel && focus >= 0) { letGo(); return; }
    openSel({k: 'p', i});
  }

  /* ---------- moving people by hand */
  const tieD = (p, q) => 'M' + p.x + ' ' + p.y + 'Q' + f1((p.x + q.x) * 0.22) + ' ' + f1((p.y + q.y) * 0.22) + ' ' + q.x + ' ' + q.y;
  const hubD = p => { const r = Math.hypot(p.x, p.y) || 1, ux = p.x / r, uy = p.y / r; return 'M' + f1(ux * R_HUB) + ' ' + f1(uy * R_HUB) + 'L' + f1(p.x - ux * (p.sz + 6)) + ' ' + f1(p.y - uy * (p.sz + 6)); };
  function drawTies(i) {
    const p = i >= 0 ? P[i] : null, ends = [];
    let h = '';
    if (p) {
      h += '<path class="chord me" d="' + hubD(p) + '"/>'; ends.push(-1);
      (p.nb || []).forEach(n => {
        const q = P[n[0]]; if (q.x == null || state[q.i] === 0) return;
        const w = Math.min(n[1], 16);
        h += '<path class="chord" stroke-width="' + f1(0.9 + w / 7) + '" opacity="' + (0.22 + w / 16 * 0.5).toFixed(2) + '" d="' + tieD(p, q) + '"/>'; ends.push(q.i);
      });
    }
    chordsG.innerHTML = h;
    tieOf = i;
    ties = ends.map((b, k) => ({n: chordsG.childNodes[k], b}));
  }
  function inField(p, x, y) {
    const lo = Math.min(R_HUB + p.sz + 8, p.hr), hi = Math.max(R_FIELD - p.sz - 3, p.hr);
    let r = Math.hypot(x, y);
    if (r < 0.01) { x = p.hx; y = p.hy; r = p.hr; }
    const k = r < lo ? lo / r : r > hi ? hi / r : 1;
    return [x * k, y * k];
  }
  /* one person to a new spot: the dot, its tether, its ring and every tie that ends on it */
  function place(i, x, y) {
    const p = P[i], n = dots[i], t = moved.get(i);
    p.x = f1(x); p.y = f1(y);
    n.setAttribute('cx', p.x); n.setAttribute('cy', p.y);
    if (t) {
      const dx = p.x - p.hx, dy = p.y - p.hy, len = Math.hypot(dx, dy), cut = p.sz + 2.5, k = len > cut ? (len - cut) / len : 0;
      t.line.setAttribute('x2', f1(p.hx + dx * k)); t.line.setAttribute('y2', f1(p.hy + dy * k));
    }
    if (i === sel) for (let c = selG.firstChild; c; c = c.nextSibling) { c.setAttribute('cx', p.x); c.setAttribute('cy', p.y); }
    if (tieOf >= 0) for (const tie of ties) if (tieOf === i || tie.b === i) tie.n.setAttribute('d', tie.b < 0 ? hubD(P[tieOf]) : tieD(P[tieOf], P[tie.b]));
    if (i === sel && sats.length) { const at = 'translate(' + p.x + ' ' + p.y + ')'; satsG.setAttribute('transform', at); satlG.setAttribute('transform', at); }
    if (fan.length) syncFan(i === sel ? -1 : i);
    if (lone) syncLoneFan(i);
    if (i === held) {
      liftEl.setAttribute('cx', p.x); liftEl.setAttribute('cy', p.y);
      heldLab.setAttribute('x', p.x); heldLab.setAttribute('y', f1(p.y - p.sz - (drag && drag.touch ? 22 : 9) / scale));
    }
  }
  function syncTether(i) {
    const t = moved.get(i), c = 'tether r' + P[i].r + ' s' + state[i] + (dots[i].classList.contains('dim') ? ' dim' : '');
    if (t && t.c !== c) { t.c = c; t.g.setAttribute('class', c); }
  }
  function tether(i) {
    if (moved.has(i)) return;
    const p = P[i], g = document.createElementNS(NS, 'g'), line = document.createElementNS(NS, 'line'), pin = document.createElementNS(NS, 'circle');
    [['x1', p.hx], ['y1', p.hy], ['x2', p.hx], ['y2', p.hy]].forEach(a => line.setAttribute(a[0], a[1]));
    [['cx', p.hx], ['cy', p.hy], ['r', 2.4]].forEach(a => pin.setAttribute(a[0], a[1]));
    g.setAttribute('data-i', i); g.appendChild(line); g.appendChild(pin); tethersG.appendChild(g);
    moved.set(i, {g, line, c: '', set: false});
    syncTether(i);
  }
  function dropLabel(i) { const l = labelsG.querySelector('[data-i="' + i + '"]'); if (l) l.remove(); }
  function syncReset() {
    let n = 0;
    moved.forEach((t, i) => { if (t.set && !homing.has(i)) n++; });
    for (const s of sats) if (s.moved && !s.homing) n++;
    resetBtn.hidden = n === 0;
  }
  function lift(d) {
    const i = d.node, p = P[i], n = dots[i];
    held = i; lastTap = null;
    n.parentNode.appendChild(n);   /* above the people around it from here on */
    svg.classList.add('dragging');
    tether(i);
    dropLabel(i);
    liftEl.setAttribute('r', f1(p.sz + 15)); liftEl.setAttribute('class', 'lift on r' + p.r);
    heldLab.textContent = p.short; heldLab.setAttribute('text-anchor', 'middle'); heldLab.setAttribute('class', 'heldlab' + (i === sel ? ' sel' : ''));
    heldLab.style.fontSize = f1(12.5 / scale) + 'px';
    if (sel < 0) {   /* nobody is selected: show whose ties these are for as long as they are held */
      clearTimeout(fadeT); fadeT = 0;
      chordsG.setAttribute('class', 'chords held');
      drawTies(i);
    }
  }
  function heldFrame() {
    heldRaf = 0;
    if (!drag || !drag.moved) return;
    if (drag.lone) { if (lone) moveLone(drag.tx, drag.ty); }
    else if (drag.sat >= 0) { if (drag.sat === satHeld) dragSat(satHeld, drag.tx, drag.ty); }
    else if (drag.node === held && held >= 0) place(held, drag.tx, drag.ty);
  }
  function drop(d) {
    const i = d.node, p = P[i];
    if (heldRaf) { cancelAnimationFrame(heldRaf); heldRaf = 0; }
    place(i, d.tx, d.ty);
    held = -1;
    svg.classList.remove('dragging');
    liftEl.setAttribute('class', 'lift'); heldLab.textContent = '';
    moved.get(i).set = true;
    if (tieOf === i && sel !== i) {   /* the ties shown while holding leave again */
      const clear = () => { fadeT = 0; drawTies(sel); chordsG.setAttribute('class', 'chords'); };
      clearTimeout(fadeT);
      if (reduced()) clear(); else { chordsG.setAttribute('class', 'chords held out'); fadeT = setTimeout(clear, 300); }
    }
    if (Math.hypot(p.x - p.hx, p.y - p.hy) <= SNAP / scale) goHome([i]);   /* set down on its own slot: it clicks back in */
    else { if (i === sel) reflow(); labels(); syncReset(); }
  }
  function goHome(list) {
    const now = performance.now();
    list.forEach(i => { if (moved.has(i) && i !== held) { homing.set(i, {x: P[i].x, y: P[i].y, t: now}); dropLabel(i); } });
    syncReset();
    if (reduced()) homeFrame(Infinity);
    else if (homing.size && !homeRaf) homeRaf = requestAnimationFrame(homeFrame);
  }
  function homeFrame(now) {
    homeRaf = 0;
    let landed = false, mine = false;
    homing.forEach((h, i) => {
      const p = P[i], k = Math.max(0, Math.min(1, (now - h.t) / HOME_MS)), e = 1 - Math.pow(1 - k, 3);
      if (k < 1) { place(i, h.x + (p.hx - h.x) * e, h.y + (p.hy - h.y) * e); return; }
      place(i, p.hx, p.hy);
      moved.get(i).g.remove(); moved.delete(i); homing.delete(i);
      landed = true; if (i === sel) mine = true;
    });
    if (mine) reflow();
    if (landed) { labels(); syncReset(); }
    if (homing.size) homeRaf = requestAnimationFrame(homeFrame);
  }

  /* ---------- what surrounds a person: cities, school and work, groups and interests */
  const TIE1 = {'Lives in': 'lives here', 'Lived in': 'lived here', 'From': 'is from here', 'Works at': 'works here', 'Worked at': 'worked here', 'Studied at': 'studied here',
    'Member of': 'is part of this', 'Former member': 'used to be part of this', 'Enjoys': 'enjoys this'};
  /* a short date for the label: years only, and only what the record confirms */
  function tagOf(st, f, l, fl) {
    const fy = f ? f.slice(0, 4) : '', ly = l ? l.slice(0, 4) : '';
    if (st === 2) return 'planned';
    if (st === 1) {
      if ((fl & 1) && fy && ly && fy !== ly) return fy + '–' + (fy.slice(0, 2) === ly.slice(0, 2) ? ly.slice(2) : ly);
      if ((fl & 1) && ly) return 'until ' + ly;
      return ly ? 'noted ' + ly : fy ? 'noted ' + fy : 'earlier';
    }
    return (fl & 2) && fy ? 'since ' + fy : '';
  }
  function satsFor(i) {
    const p = P[i], out = [];
    (p.sa || []).forEach(t => {
      /* everyone its card lists who is on the dial shares it: those who live, work or study there and those who only passed through */
      const n = N[t[0]], rel = NR[t[1]], ent = Ent.get(n[2] >= 0 ? {k: 'x', i: n[2]} : {k: 'n', i: t[0]});
      out.push({key: 'n' + t[0], ek: ent.key, ent, kind: n[0], full: n[1], name: clip(n[0] === 0 ? shortPlace(n[1]) : n[1], 26), x: n[2], rel, st: t[2], f: t[3], l: t[4], fl: t[5], past: t[2] === 1,
        tag: rel === 'From' ? 'hometown' : tagOf(t[2], t[3], t[4], t[5]), share: ent.dial.filter(j => j !== i)});
    });
    out.forEach((s, k) => { s.k = k; });
    return out;
  }
  /* sizes are fixed on screen, so they are worked out in dial units for the dial's current size */
  function geom() {
    measure();
    const U = 1 / scale;
    return {k: scale, U, g: 5.4 * U, gap: 12 * U, fs: 12 * U, lh: 16.5 * U, pitch: 21 * U, arm: 50 * U, minW: 46 * U};
  }
  function buildSats(bloom) {
    for (const s of sats) s.tw = null;
    if (satHeld >= 0) { satHeld = -1; svg.classList.remove('dragging'); }
    if (drag && drag.sat >= 0) { drag.sat = -1; drag.mode = 'gone'; drag.moved = true; }
    satOf = sel; focus = -1; fan = []; fanG.innerHTML = '';
    sats = sel >= 0 ? satsFor(sel) : [];
    if (!sats.length) { satsG.innerHTML = ''; satlG.innerHTML = ''; return; }
    sg = geom();
    const p = P[sel], at = 'translate(' + p.x + ' ' + p.y + ')', dotted = f2(sg.U * 0.1) + ' ' + f2(sg.U * 4.2);
    satsG.setAttribute('transform', at); satlG.setAttribute('transform', at);
    satsG.style.fontSize = f1(sg.fs) + 'px';
    satlG.innerHTML = sats.map(s => '<line class="sl"' + (s.past ? ' stroke-dasharray="' + dotted + '"' : '') + '/>').join('');
    satsG.innerHTML = sats.map(s => '<g class="sat k' + s.kind + (s.past ? ' past' : '') + '" data-s="' + s.k + '">' + glyph(s.kind, sg.g) +
      '<text><tspan class="sn">' + esc(s.name) + '</tspan>' + (s.tag ? '<tspan class="sy" dx="' + f1(sg.fs * 0.42) + '">' + esc(s.tag) + '</tspan>' : '') + '</text></g>').join('');
    sats.forEach((s, k) => {
      s.g = satsG.childNodes[k]; s.line = satlG.childNodes[k]; s.txt = s.g.lastChild; s.sn = s.txt.firstChild; s.sy = s.tag ? s.txt.lastChild : null;
      s.wn = s.sn.getComputedTextLength(); s.w = s.wn + (s.sy ? sg.fs * 0.42 + s.sy.getComputedTextLength() : 0); s.lw = s.w;
      s.dx = 0; s.dy = 0; s.hx = 0; s.hy = 0; s.side = 1; s.moved = false; s.homing = false;
    });
    arrange(bloom ? BLOOM_MS : 0, bloom ? 26 : 0);
    satGone = state[sel] === 0;
    for (const g of [satsG, satlG, fanG]) g.classList.toggle('gone', satGone);
  }
  /* the dial changed size: same things, redrawn at the new size */
  function freshen() {
    measure();
    if (!sats.length || !sg || Math.abs(scale - sg.k) < 1e-4) return;
    buildSats(false);
    focus = lensKey ? sats.findIndex(s => s.ek === lensKey) : -1;
    syncSats(); syncReset();
  }
  const boxOnCircle = (x, y, w, h, cx, cy, r) => Math.hypot(cx - Math.max(x, Math.min(cx, x + w)), cy - Math.max(y, Math.min(cy, y + h))) < r;
  /* how much width a name has on one side of a point before it would leave the field or run into the centre */
  function roomAt(x, y, side) {
    const lim = R_CH - 8, hub = R_HUB + 9, e = Math.abs(y) + sg.lh / 2, half = e < lim ? Math.sqrt(lim * lim - e * e) : 0, e0 = Math.max(0, Math.abs(y) - sg.lh / 2);
    let room = side > 0 ? half - (x + sg.gap) : (x - sg.gap) + half;
    if (e0 < hub && (side > 0 ? x < 0 : x > 0)) room = Math.min(room, Math.abs(x) - sg.gap - Math.sqrt(hub * hub - e0 * e0));
    return room;
  }
  /* Where each one goes. Two stacks, right and left of the person, on a shallow arc: names run outward from their
     marks and rows are a full line apart, so names never meet. The split and the lift of each stack are whatever
     keeps the most of every name inside the field and off the centre and the people still lit. */
  function arrange(ms, stagger) {
    const p = P[sel], K = sats.length, arm = p.sz + sg.arm, rMax = R_FIELD - sg.g - 4, rMin = R_HUB + sg.g + 12;
    const lit = [];
    (p.nb || []).forEach(n => { const q = P[n[0]]; if (q.x != null && state[q.i] > 0) lit.push(q); });
    const rows = (side, n, shift) => {
      const ys = [];
      let far = 0;
      for (let j = 0; j < n; j++) { const oy = ((side > 0 ? j : n - 1 - j) - (n - 1) / 2 + shift) * sg.pitch; ys.push(oy); far = Math.max(far, Math.abs(oy)); }
      const b = Math.max(arm, far / 0.86);
      return ys.map(oy => [side * arm * Math.sqrt(Math.max(0, 1 - (oy / b) * (oy / b))), oy]);
    };
    const cost = (side, from, n, shift) => {
      let c = Math.abs(shift) * 0.8;
      const at = rows(side, n, shift);
      for (let j = 0; j < n; j++) {
        const s = sats[from + j], x = p.x + at[j][0], y = p.y + at[j][1], r = Math.hypot(x, y), room = roomAt(x, y, side);
        if (r > rMax) c += 60 + (r - rMax); else if (r < rMin) c += 60 + (rMin - r);
        let w = s.w;
        if (room < s.w) { w = s.wn; if (s.tag) c += 1; if (room < s.wn) { w = Math.max(0, room); c += 2.5 + (s.wn - room) / sg.fs; if (room < Math.min(sg.minW, s.wn)) c += 40; } }
        const bx = side > 0 ? x + sg.gap : x - sg.gap - w, by = y - sg.lh / 2;
        if (boxOnCircle(bx, by, w, sg.lh, 0, 0, R_HUB + 8)) c += 40;
        for (const q of lit) {
          if (Math.hypot(q.x - x, q.y - y) < q.sz + sg.g + 3 * sg.U) c += 6;
          else if (boxOnCircle(bx, by, w, sg.lh, q.x, q.y, q.sz + 1)) c += 2.5;
        }
      }
      return c;
    };
    const lift = (side, from, n) => {
      let bs = 0, bc = n ? 1e9 : 0;
      for (let sh = -(n / 2 + 2); n && sh <= n / 2 + 2; sh += 0.5) {
        const v = cost(side, from, n, sh);
        if (v < bc - 1e-6 || (v < bc + 1e-6 && Math.abs(sh) < Math.abs(bs))) { bc = v; bs = sh; }
      }
      return [bs, bc];
    };
    let best = null;
    for (let nR = K; nR >= 0; nR--) {
      const R = lift(1, 0, nR), L = lift(-1, nR, K - nR), c = R[1] + L[1] + Math.abs(2 * nR - K) * 0.9;
      if (!best || c < best.c - 1e-6) best = {c, nR, shR: R[0], shL: L[0]};
    }
    const right = rows(1, best.nR, best.shR), left = rows(-1, K - best.nR, best.shL);
    sats.forEach((s, k) => {
      const at = k < best.nR ? right[k] : left[k - best.nR];
      s.hx = at[0]; s.hy = at[1]; s.hside = k < best.nR ? 1 : -1; s.hroom = roomAt(p.x + s.hx, p.y + s.hy, s.hside);
      if (s.moved && !s.homing) { const c = satField(s.dx, s.dy); setSat(s, c[0], c[1]); settle(s); return; }   /* left where it was put, kept inside the field */
      setSide(s, s.hside); fitLabel(s, s.hroom);
      glide(s, s.hx, s.hy, ms, k * (stagger || 0), s.homing ? () => { s.moved = false; s.homing = false; } : null);
    });
  }
  function reflow() { if (sats.length) arrange(260, 0); }
  function setSide(s, side) {
    s.side = side;
    s.txt.setAttribute('x', f1(side * sg.gap)); s.txt.setAttribute('text-anchor', side > 0 ? 'start' : 'end');
  }
  /* the date goes first, then letters, until the name fits the room it has */
  function fitLabel(s, room) {
    const tag = !!s.sy && s.w <= room;
    let w = tag ? s.w : s.wn, text = s.name;
    if (w > room) {
      let n = Math.max(3, Math.min(s.name.length - 1, Math.floor(s.name.length * room / s.wn)));
      for (;;) {
        text = s.name.slice(0, n).replace(/[\s,.;:·–-]+$/, '') + '…';
        s.sn.textContent = text; w = s.sn.getComputedTextLength();
        if (w <= room || n <= 3) break;
        n--;
      }
    }
    if (s.sn.textContent !== text) s.sn.textContent = text;
    if (s.sy) { const t = tag ? s.tag : ''; if (s.sy.textContent !== t) s.sy.textContent = t; }
    s.lw = w;
  }
  /* one of them to a new offset from the person: its mark, its name and the line that ties it to the person */
  function setSat(s, dx, dy) {
    const p = P[sel], len = Math.hypot(dx, dy), a0 = p.sz + 10, a1 = len - sg.g - 2.5 * sg.U, ok = len > 0.01 && a1 > a0, ux = ok ? dx / len : 0, uy = ok ? dy / len : 0;
    s.dx = dx; s.dy = dy;
    s.g.setAttribute('transform', 'translate(' + f1(dx) + ' ' + f1(dy) + ')');
    s.line.setAttribute('x1', f1(ux * a0)); s.line.setAttribute('y1', f1(uy * a0));
    s.line.setAttribute('x2', f1(ok ? ux * a1 : 0)); s.line.setAttribute('y2', f1(ok ? uy * a1 : 0));
    if (s.k === focus && fan.length) syncFan(-1);
  }
  function glide(s, x, y, ms, wait, done) {
    if (!ms || reduced()) { s.tw = null; setSat(s, x, y); if (done) done(); return; }
    s.tw = {x0: s.dx, y0: s.dy, x1: x, y1: y, t0: performance.now() + (wait || 0), ms, done};
    if (!satRaf) satRaf = requestAnimationFrame(satFrame);
  }
  function satFrame(now) {
    satRaf = 0;
    let live = false, landed = false;
    for (const s of sats) {
      const t = s.tw;
      if (!t) continue;
      const q = Math.max(0, Math.min(1, (now - t.t0) / t.ms)), e = 1 - Math.pow(1 - q, 3);
      setSat(s, t.x0 + (t.x1 - t.x0) * e, t.y0 + (t.y1 - t.y0) * e);
      if (q < 1) { live = true; continue; }
      s.tw = null; landed = true;
      if (t.done) t.done();
    }
    if (landed && !live) { labels(); syncReset(); }
    if (live) satRaf = requestAnimationFrame(satFrame);
  }
  /* inside the field, off the centre, and never on top of the person it belongs to */
  function satField(dx, dy) {
    const p = P[sel], lo = R_HUB + sg.g + 10, hi = R_FIELD - sg.g - 4, near = p.sz + sg.g + 14 * sg.U, len = Math.hypot(dx, dy);
    if (len < 0.01) { dx = near; dy = 0; } else if (len < near) { dx *= near / len; dy *= near / len; }
    let x = p.x + dx, y = p.y + dy;
    const r = Math.hypot(x, y);
    if (r > hi) { x *= hi / r; y *= hi / r; } else if (r < 0.01) { x = lo; y = 0; } else if (r < lo) { x *= lo / r; y *= lo / r; }
    return [x - p.x, y - p.y];
  }
  /* set down by hand: the name goes on the side where it is clear of the others and has room, and is shortened to stay inside the field */
  function settle(s) {
    const p = P[sel], x = p.x + s.dx, y = p.y + s.dy, away = s.dx >= 0 ? 1 : -1, others = [];
    for (const o of sats) {
      if (o === s) continue;
      const ox = p.x + o.dx, oy = p.y + o.dy;
      others.push([ox - sg.g, oy - sg.g, 2 * sg.g, 2 * sg.g], [o.side > 0 ? ox + sg.gap : ox - sg.gap - o.lw, oy - sg.lh / 2, o.lw, sg.lh]);
    }
    const score = side => {
      const room = roomAt(x, y, side), w = Math.max(0, Math.min(s.w, room)), bx = side > 0 ? x + sg.gap : x - sg.gap - w, by = y - sg.lh / 2;
      let hits = 0;
      for (const b of others) if (bx < b[0] + b[2] && bx + w > b[0] && by < b[1] + b[3] && by + sg.lh > b[1]) hits++;
      return (room < Math.min(s.wn, sg.minW) ? 5000 : 0) + hits * 1000 + Math.max(0, Math.min(s.w, 70 * sg.U) - room) + (side === away ? 0 : 1);   /* inside the field first, then clear of the others */
    };
    const side = score(away) <= score(-away) ? away : -away;
    setSide(s, side); fitLabel(s, roomAt(x, y, side));
  }
  function liftSat(d, e) {
    const s = sats[d.sat];
    if (d.fly || s.tw) { d.nx = s.dx - (e.clientX - d.x) / d.k; d.ny = s.dy - (e.clientY - d.y) / d.k; }   /* caught in flight: it carries on from where it is */
    s.tw = null; s.homing = false;
    satHeld = d.sat; lastTap = null;
    svg.classList.add('dragging'); s.g.classList.add('held');
    s.g.parentNode.appendChild(s.g);
  }
  function dragSat(k, dx, dy) {
    const s = sats[k];
    if (Math.abs(dx) > 5 * sg.U && (dx > 0 ? 1 : -1) !== s.side) setSide(s, dx > 0 ? 1 : -1);   /* its name stays on the far side from the person */
    setSat(s, dx, dy);
  }
  function dropSat(d) {
    const s = sats[d.sat];
    if (heldRaf) { cancelAnimationFrame(heldRaf); heldRaf = 0; }
    dragSat(d.sat, d.tx, d.ty);
    satHeld = -1;
    svg.classList.remove('dragging'); s.g.classList.remove('held');
    s.moved = true;
    if (Math.hypot(s.dx - s.hx, s.dy - s.hy) <= SNAP / scale) { satHome([d.sat]); return; }   /* set down on its own slot: it clicks back in */
    makeRoom(s); settle(s); labels(); syncReset();
  }
  /* set down on top of another one's mark or name: it slides the shortest way, up, down or sideways, to sit clear of them all */
  function makeRoom(s) {
    const half = sg.g + 2.5 * sg.U, boxes = [];
    for (const o of sats) if (o !== s) boxes.push([o.dx - sg.g, o.dy - sg.g, 2 * sg.g, 2 * sg.g], [o.side > 0 ? o.dx + sg.gap : o.dx - sg.gap - o.lw, o.dy - sg.lh / 2, o.lw, sg.lh]);
    const under = (x, y) => boxes.filter(q => x + half > q[0] && x - half < q[0] + q[2] && y + half > q[1] && y - half < q[1] + q[3]);
    if (!under(s.dx, s.dy).length) return;
    let best = null;
    for (const way of [[0, -1], [0, 1], [-1, 0], [1, 0]]) {
      let x = s.dx, y = s.dy, clear = false;
      for (let pass = 0; pass < 10 && !clear; pass++) {
        const hit = under(x, y);
        if (!hit.length) { clear = true; break; }
        if (way[1] < 0) y = Math.min(...hit.map(q => q[1])) - half - 0.05;
        else if (way[1] > 0) y = Math.max(...hit.map(q => q[1] + q[3])) + half + 0.05;
        else if (way[0] < 0) x = Math.min(...hit.map(q => q[0])) - half - 0.05;
        else x = Math.max(...hit.map(q => q[0] + q[2])) + half + 0.05;
        const c = satField(x, y);
        if (Math.abs(c[0] - x) > 0.5 || Math.abs(c[1] - y) > 0.5) break;   /* that way runs into the edge of the field, the centre or the person */
      }
      const far = Math.hypot(x - s.dx, y - s.dy);
      if (clear && (!best || far < best.far)) best = {x, y, far};
    }
    if (best) setSat(s, best.x, best.y);
  }
  function satHome(list) {
    list.forEach(k => {
      const s = sats[k];
      if (!s || !s.moved || k === satHeld) return;
      s.homing = true;
      setSide(s, s.hside); fitLabel(s, s.hroom);
      glide(s, s.hx, s.hy, HOME_MS, 0, () => { s.moved = false; s.homing = false; });
    });
    labels(); syncReset();
  }
  /* boxes the names of people must keep clear of: each mark and each name, where they are heading */
  function satBoxes() {
    const p = P[sel], out = [];
    for (const s of sats) {
      const x = p.x + (s.tw ? s.tw.x1 : s.dx), y = p.y + (s.tw ? s.tw.y1 : s.dy), m = sg.g + 3 * sg.U, px = 3 * sg.U, py = 2 * sg.U;   /* with a little air, so the halos round the letters do not touch */
      out.push({x: x - m, y: y - m, w: 2 * m, h: 2 * m});
      out.push({x: (s.side > 0 ? x + sg.gap : x - sg.gap - s.lw) - px, y: y - sg.lh / 2 - py, w: s.lw + 2 * px, h: sg.lh + 2 * py});
    }
    return out;
  }
  /* from a card opened on one of the things around a person, back to that person: the way it came, when that is where it came from */
  function letGo() {
    const s = S.sel;
    if (!isEnt(s) || s.a == null || S.view !== 'dial') return false;
    if (S.pd > 1 && curHistState().prev === 'p' + s.a) histBack(); else go('dial', S.arg, {k: 'p', i: s.a}, true);
    return true;
  }
  /* who gets a hairline: everyone tied to it while that is few enough to read; past that the lasting ties, then only the ones that hold now;
     and when even those are too many, or none holds now, the closest few (`share` runs closest first): a thing with people tied to it is never drawn bare */
  function fanPick(share, ent) {
    if (share.length <= FAN_MAX) return share;
    const strong = share.filter(i => ent.strong.has(i));
    if (strong.length && strong.length <= FAN_MAX) return strong;
    const cur = share.filter(i => ent.cur.has(i));
    return (cur.length ? cur : strong.length ? strong : share).slice(0, FAN_MAX);
  }
  const dots2 = U => f2(U * 0.1) + ' ' + f2(U * 4.2);
  function syncSats() {
    for (const s of sats) { s.g.classList.toggle('on', s.k === focus); s.line.classList.toggle('on', s.k === focus); }
    satsG.classList.toggle('has-focus', focus >= 0); satlG.classList.toggle('has-focus', focus >= 0);
    drawFan(); caption();
  }
  /* hairlines from the one in focus to everyone on the dial who shares it */
  function drawFan() {
    const s = focus >= 0 ? sats[focus] : null, list = s ? fanPick(s.share, s.ent) : [];
    fanG.innerHTML = list.map(i => '<line' + (s.ent.cur.has(i) ? '' : ' stroke-dasharray="' + dots2(sg.U) + '"') + '/>').join('');   /* dotted: a tie that is past, or a visit */
    fan = list.map((b, k) => ({n: fanG.childNodes[k], b}));
    if (fan.length) { fanG.setAttribute('opacity', Math.max(0.26, 0.72 - fan.length * 0.014).toFixed(2)); syncFan(-1); }
  }
  function syncFan(only) {
    const s = sats[focus];
    if (!s) return;
    const p = P[sel], x = p.x + s.dx, y = p.y + s.dy, a0 = sg.g + 3 * sg.U;
    for (const t of fan) {
      if (only >= 0 && t.b !== only) continue;
      const q = P[t.b], dx = q.x - x, dy = q.y - y, len = Math.hypot(dx, dy), a1 = len - q.sz - 2.5;
      if (state[q.i] === 0 || a1 <= a0) { t.n.setAttribute('visibility', 'hidden'); continue; }
      t.n.removeAttribute('visibility');
      t.n.setAttribute('x1', f1(x + dx / len * a0)); t.n.setAttribute('y1', f1(y + dy / len * a0));
      t.n.setAttribute('x2', f1(x + dx / len * a1)); t.n.setAttribute('y2', f1(y + dy / len * a1));
    }
  }
  /* the line under the dial: a key to the marks, or what the one in focus is and who shares it */
  const keyGlyph = kind => '<svg viewBox="-9 -9 18 18" aria-hidden="true">' + glyph(kind, 6.4) + '</svg>';
  const KEY = [[0, 'Place'], [1, 'School or work'], [3, 'Group or interest']].map(k => '<span>' + keyGlyph(k[0]) + k[1] + '</span>').join('') +
    '<span class="then"><svg viewBox="0 0 24 18" aria-hidden="true"><line x1="2" y1="9" x2="22" y2="9"/></svg>Dotted: in the past</span>';
  function caption() {
    const mode = sel >= 0 && sats.length ? (focus >= 0 ? 2 : 1) : (sel < 0 && lone ? 3 : 0);
    if (mode === capMode && mode < 2) return;
    capMode = mode;
    legendEl.classList.toggle('off', mode > 0); capEl.hidden = mode === 0;
    if (mode < 2) { capEl.innerHTML = mode ? KEY : ''; return; }
    if (mode === 3) {   /* a card open on its own: what it is, and how much of it is on the dial */
      const e = lone.ent, n = lone.order.length;
      capEl.innerHTML = '<span class="cap-k">' + keyGlyph(e.kind) + esc(e.badge) + '</span><span class="cap-t"><b>' + esc(e.name) + '</b>' +
        esc(e.say + ' · ' + (n ? n + ' on the dial' : 'no one on the dial')) + '</span>';
      return;
    }
    const s = sats[focus], n = s.share.length, others = n === 0 ? 'no one else on the dial' : n === 1 ? '1 other person on the dial' : n + ' others on the dial';
    const sp = span(s.st, s.f, s.l, s.fl), say = P[sel].short + ' ' + TIE1[s.rel] + (sp ? ', ' + sp.charAt(0).toLowerCase() + sp.slice(1) : '') + ' · ' + others;
    capEl.innerHTML = '<span class="cap-k">' + keyGlyph(s.kind) + esc(s.ent.badge) + '</span><span class="cap-t"><b>' + esc(s.full) + '</b>' + esc(say.charAt(0).toUpperCase() + say.slice(1)) + '</span>';
  }

  /* ---------- a card open on its own (from search, from Places, from a page): its mark is set down in a clear spot among the people tied to it */
  function loneSpot(pts, w, q) {
    let cx = 0, cy = 0;
    for (const p of pts) { cx += p.x; cy += p.y; }
    if (pts.length) { cx /= pts.length; cy /= pts.length; } else cy = -(R_HUB + 90);
    const shown = onDial.filter(p => state[p.i] > 0), mine = new Set(pts.map(p => p.i));
    const ha = ang(M) * Math.PI / 180, hx = Math.sin(ha), hy = -Math.cos(ha), lim = R_CH - 10;
    let best = null;
    for (let r = R_HUB + 46; r <= R_FIELD - 30; r += 20) for (let a = 4; a < 360; a += 8) {
      const c = pol(r, a), x = c[0], y = c[1], near = Math.hypot(x - cx, y - cy);
      if (best && near >= best.cost) continue;
      const onHand = x * hx + y * hy > 0 && Math.abs(x * hy - y * hx) < 16 * q.U;
      for (const side of [1, -1]) {
        const bx = side > 0 ? x + q.gap : x - q.gap - w, by = y - q.lh / 2;
        let cost = near + (side < 0 ? 2 : 0) + (onHand ? 600 : 0);
        if (Math.max(Math.hypot(bx, by), Math.hypot(bx + w, by), Math.hypot(bx, by + q.lh), Math.hypot(bx + w, by + q.lh)) > lim) cost += 4000;
        if (boxOnCircle(bx, by, w, q.lh, 0, 0, R_HUB + 10)) cost += 4000;
        for (const p of shown) {
          if (best && cost >= best.cost) break;
          if (Math.hypot(p.x - x, p.y - y) - p.sz < q.g + 9 * q.U) cost += 1500;
          else if (boxOnCircle(bx - 3 * q.U, by - 2 * q.U, w + 6 * q.U, q.lh + 4 * q.U, p.x, p.y, p.sz + 1)) cost += mine.has(p.i) ? 420 : 160;
        }
        if (!best || cost < best.cost) best = {x, y, side, cost};
      }
    }
    return best;
  }
  function buildLone(ent) {
    lone = null; loneG.innerHTML = ''; loneFanG.innerHTML = '';
    if (!ent) return;
    measure();
    const U = 1 / scale, q = {U, g: 6.6 * U, gap: 13.5 * U, fs: 13 * U, lh: 18 * U};
    const order = ent.dial, list = fanPick(order, ent);
    loneG.style.fontSize = f1(q.fs) + 'px';
    loneG.innerHTML = '<g class="lone k' + ent.kind + '"><circle class="lh" r="' + f2(q.g + 8.5 * U) + '"/>' + glyph(ent.kind, q.g) + '<text>' + esc(clip(ent.kind === 0 ? shortPlace(ent.name) : ent.name, 24)) + '</text></g>';
    const g = loneG.firstChild, txt = g.lastChild, w = txt.getComputedTextLength();
    loneFanG.innerHTML = list.map(i => '<line' + (ent.cur.has(i) ? '' : ' stroke-dasharray="' + dots2(U) + '"') + '/>').join('');
    loneFanG.setAttribute('opacity', Math.max(0.3, 0.76 - list.length * 0.014).toFixed(2));
    lone = {ent, key: ent.key, q, g, txt, w, x: 0, y: 0, side: 1, set: new Set(order), order, fan: list.map((b, k) => ({n: loneFanG.childNodes[k], b}))};
    const at = loneSpot(order.map(i => P[i]).filter(p => state[p.i] > 0), w, q);
    setLone(at.x, at.y, at.side);
  }
  function setLone(x, y, side) {
    const q = lone.q;
    lone.x = x; lone.y = y;
    if (side && side !== lone.sideSet) { lone.side = lone.sideSet = side; lone.txt.setAttribute('x', f1(side * q.gap)); lone.txt.setAttribute('text-anchor', side > 0 ? 'start' : 'end'); }
    lone.g.setAttribute('transform', 'translate(' + f1(x) + ' ' + f1(y) + ')');
    syncLoneFan(-1);
  }
  function syncLoneFan(only) {
    if (!lone) return;
    const a0 = lone.q.g + 4 * lone.q.U;
    for (const t of lone.fan) {
      if (only >= 0 && t.b !== only) continue;
      const p = P[t.b], dx = p.x - lone.x, dy = p.y - lone.y, len = Math.hypot(dx, dy), a1 = len - p.sz - 2.5;
      if (state[p.i] === 0 || a1 <= a0) { t.n.setAttribute('visibility', 'hidden'); continue; }
      t.n.removeAttribute('visibility');
      t.n.setAttribute('x1', f1(lone.x + dx / len * a0)); t.n.setAttribute('y1', f1(lone.y + dy / len * a0));
      t.n.setAttribute('x2', f1(lone.x + dx / len * a1)); t.n.setAttribute('y2', f1(lone.y + dy / len * a1));
    }
  }
  /* moved by hand: kept inside the field and off the centre, its name on whichever side still has room */
  function moveLone(x, y) {
    const q = lone.q, lo = R_HUB + q.g + 16, hi = R_FIELD - q.g - 6, r = Math.hypot(x, y) || 1, k = r < lo ? lo / r : r > hi ? hi / r : 1;
    x *= k; y *= k;
    const fits = side => { const bx = side > 0 ? x + q.gap : x - q.gap - lone.w; return Math.max(Math.hypot(bx, y - q.lh / 2), Math.hypot(bx + lone.w, y - q.lh / 2), Math.hypot(bx, y + q.lh / 2), Math.hypot(bx + lone.w, y + q.lh / 2)) <= R_CH - 8 && !boxOnCircle(bx, y - q.lh / 2, lone.w, q.lh, 0, 0, R_HUB + 8); };
    setLone(x, y, fits(lone.side) ? lone.side : fits(-lone.side) ? -lone.side : lone.side);
  }
  function dropLone(d) {
    if (heldRaf) { cancelAnimationFrame(heldRaf); heldRaf = 0; }
    if (lone && d.tx != null) moveLone(d.tx, d.ty);
    svg.classList.remove('dragging');
    labels();
  }
  function loneBoxes() {
    const q = lone.q, m = q.g + 9 * q.U;
    return [{x: lone.x - m, y: lone.y - m, w: 2 * m, h: 2 * m},
      {x: (lone.side > 0 ? lone.x + q.gap : lone.x - q.gap - lone.w) - 3 * q.U, y: lone.y - q.lh / 2 - 2 * q.U, w: lone.w + 6 * q.U, h: q.lh + 4 * q.U}];
  }

  function setMonth(m, live) {
    M = Math.max(0, Math.min(NOW, Math.round(m)));
    if (textHeat) {
      const n = textHeat.counts[M], label = fmtML(M) + ': ' + (n === null ? 'text count unavailable' : n.toLocaleString() + (n === 1 ? ' text' : ' texts'));
      $('#textHeatSlider').value = M;
      $('#textHeatSlider').setAttribute('aria-valuetext', label);
      $('#textHeatRead').textContent = label;
    }
    hand.setAttribute('transform', 'rotate(' + f1(ang(M)) + ')');
    for (let k = 0; k < onDial.length; k++) {
      const p = onDial[k], s = p.fm > M ? 0 : (p.la[M] >= 0 && M - p.la[M] < 12 ? 2 : 1);
      if (state[p.i] !== s) { const n = dots[p.i]; if (state[p.i] >= 0) n.classList.remove('s' + state[p.i]); n.classList.add('s' + s); state[p.i] = s; }
    }
    if (moved.size) moved.forEach((t, i) => syncTether(i));
    if (sats.length) {
      const gone = state[sel] === 0;
      if (gone !== satGone) { satGone = gone; for (const g of [satsG, satlG, fanG]) g.classList.toggle('gone', gone); }
      if (fan.length) syncFan(-1);
    }
    if (lone) syncLoneFan(-1);
    for (let k = 0; k < NM; k++) ticks[k].classList.toggle('fut', k > M);
    const y = ymOf(M)[0];
    nums.forEach(n => { const ny = +n.dataset.y; n.classList.toggle('fut', ny > y); n.classList.toggle('on', ny === y); });
    ME.ch.forEach((c, k) => chaps[k].classList.toggle('on', M >= c[1] && M <= c[2]));
    const a = ymOf(M);
    el.Month.textContent = MOL[a[1]]; el.Year.textContent = a[0];
    if (markSel && markSel.k === 'y' && !app.classList.contains('scrubbing')) { hubM.textContent = markSel.i; hubY.textContent = 'THE YEAR'; }   /* a year is open: the centre names it, whatever month the hand rests on */
    else { hubM.textContent = MO[a[1]]; hubY.textContent = a[0]; }
    el.ReadM.textContent = 'Read ' + MOL[a[1]]; el.ReadM.dataset.open = 'm' + M;
    let lit = 0, fresh = 0;
    for (const p of onDial) { if (state[p.i] === 2) lit++; if (p.fm <= M && p.fm > M - 12) fresh++; }
    el.Lit.textContent = lit; el.NewN.textContent = fresh;
    el.Cap.textContent = M === 0 ? 'The first month on record.' : M < 11 ? 'From ' + fmtML(0) + ' to ' + fmtML(M) + '.' : 'Over the twelve months to ' + fmtML(M) + '.';
    if (y !== capYear) {
      capYear = y;
      const ch = ME.ch.find(c => M >= c[1] && M <= c[2]);
      el.Chap.textContent = y + (ch ? ' · in the chapter ' + ch[0] : '');
      el.Say.textContent = ME.yh[y] || '';
      el.Read.textContent = 'Read ' + y; el.Read.dataset.open = 'y' + y;
    }
    clearTimeout(roT); clearTimeout(labT);
    if (live) {
      const now = performance.now();
      if (now - listsAt > 125) lists(); else roT = setTimeout(lists, 130);
      labT = setTimeout(labels, 150);
    } else { lists(); labels(); }
  }
  function lists() {
    listsAt = performance.now();
    const fresh = onDial.filter(p => p.fm <= M && p.fm > M - 12).sort((u, v) => v.cb - u.cb);
    el.New.innerHTML = fresh.length
      ? fresh.slice(0, 4).map(p => personRow(p.i, p.q + ' · first noted ' + fmtM(p.fm), true)).join('') + (fresh.length > 4 ? '<p class="ro-cap" style="padding:0 12px">and ' + (fresh.length - 4) + ' more in these twelve months</p>' : '')
      : '<p class="ro-empty" style="padding:0 12px">No one new in these twelve months.</p>';
    el.Back.disabled = M <= 0; el.Fwd.disabled = M >= NOW; el.Now.hidden = M >= NOW;
  }

  function paint() {
    if (satOf !== sel) { buildSats(true); syncReset(); }
    focus = sel >= 0 && lensKey ? sats.findIndex(s => s.ek === lensKey) : -1;   /* the card that is open, when it is one of the things around this person */
    const lens = focus >= 0 ? sats[focus] : null;   /* in focus: the people who share it are the ones lit */
    const solo = sel < 0 ? lone : null;
    let near = null;
    if (sel >= 0) { near = new Set([sel]); if (lens) lens.share.forEach(i => near.add(i)); else (P[sel].nb || []).forEach(n => near.add(n[0])); }
    const lit = near || (solo ? solo.set : null) || markSet || hi;   /* a person's ties first, then a card open on its own, then the year or month that is open, then a highlighted group */
    for (const p of onDial) dots[p.i].classList.toggle('dim', lit ? !lit.has(p.i) : false);
    const p = sel >= 0 ? P[sel] : null;
    clearTimeout(fadeT); fadeT = 0;
    chordsG.setAttribute('class', (p || held < 0 ? 'chords' : 'chords held') + (lens ? ' mute' : ''));
    drawTies(p ? sel : held);
    selG.innerHTML = p ? '<circle class="selhalo" cx="' + p.x + '" cy="' + p.y + '" r="' + (p.sz + 17) + '"/><circle class="selring" cx="' + p.x + '" cy="' + p.y + '" r="' + (p.sz + 7) + '"/>' : '';
    if (held >= 0) heldLab.setAttribute('class', 'heldlab' + (held === sel ? ' sel' : ''));
    if (moved.size) moved.forEach((t, i) => syncTether(i));
    svg.classList.toggle('has-sel', !!p || !!solo);
    const pm = p ? p.pres : null;   /* the rim shows when a person was in touch; a card open on its own lights no months */
    for (let m = 0; m < NM; m++) {
      const on = !!(pm && pm[m]), q = pol(R_T0 + (pm ? (on ? 21 : 4) : TICK), ang(m));
      ticks[m].setAttribute('x2', f1(q[0])); ticks[m].setAttribute('y2', f1(q[1]));
      ticks[m].classList.toggle('pon', on); ticks[m].classList.toggle('poff', !!pm && !on);
    }
    if (sats.length) syncSats(); else caption();
    labels();
  }
  function labels() {
    if (!built) return;
    measure();
    const fs = 12.5 / scale, lh = fs * 1.2;
    let cand;
    const around = sel >= 0 && sats.length > 0 && !satGone, solo = sel < 0 ? lone : null;
    if (sel >= 0 && focus >= 0 && sats[focus]) cand = [sel].concat(sats[focus].share.slice(0, 12));
    else if (sel >= 0) cand = [sel].concat((P[sel].nb || []).slice(0, 8).map(n => n[0]));
    else if (solo) cand = solo.order.slice(0, 14);
    else if (markSet) cand = Array.from(markSet).sort((a, b) => (markSel.k === 'm' ? P[b].lv[markSel.i] - P[a].lv[markSel.i] : 0) || P[b].cb - P[a].cb).slice(0, 16);
    else if (hi) cand = Array.from(hi).sort((a, b) => P[b].cb - P[a].cb).slice(0, 16);
    else cand = onDial.filter(p => state[p.i] === 2).slice(0, 16).map(p => p.i);
    if (moved.size) {   /* people you pulled out keep their names */
      const mine = [];
      moved.forEach((t, i) => { if (i !== sel && mine.length < 24 && !homing.has(i) && !dots[i].classList.contains('dim')) mine.push(i); });
      cand = (sel >= 0 ? [sel] : []).concat(mine, cand.filter(i => i !== sel && !mine.includes(i)));
    }
    cand = cand.filter(i => P[i].x != null && state[i] > 0 && i !== held);
    const shown = onDial.filter(p => state[p.i] > 0 && p.i !== held && !dots[p.i].classList.contains('dim'));
    const boxes = around ? satBoxes() : solo ? loneBoxes() : [];   /* names of people give way to what is shown around the selected person, or to the mark of the open card */
    const ha = ang(M) * Math.PI / 180, hx = Math.sin(ha), hy = -Math.cos(ha), clear = fs * 0.3;
    const onHand = b => {
      let mn = 1e9, mx = -1e9, reach = -1e9;
      for (const c of [[b.x, b.y], [b.x + b.w, b.y], [b.x, b.y + b.h], [b.x + b.w, b.y + b.h]]) {
        const side = c[0] * hy - c[1] * hx, along = c[0] * hx + c[1] * hy;
        if (side < mn) mn = side; if (side > mx) mx = side; if (along > reach) reach = along;
      }
      return reach > R_HUB && mn < clear && mx > -clear;
    };
    const hits = (b, self, strict, free) => {
      if (strict && onHand(b)) return true;
      for (const o of boxes) if (b.x < o.x + o.w && b.x + b.w > o.x && b.y < o.y + o.h && b.y + b.h > o.y) return true;
      if (!free) for (const q of shown) {
        if (q.i === self) continue;
        const cx = Math.max(b.x, Math.min(q.x, b.x + b.w)), cy = Math.max(b.y, Math.min(q.y, b.y + b.h));
        if (Math.hypot(q.x - cx, q.y - cy) < q.sz + 1.5) return true;
      }
      const far = Math.max(Math.hypot(b.x, b.y), Math.hypot(b.x + b.w, b.y), Math.hypot(b.x, b.y + b.h), Math.hypot(b.x + b.w, b.y + b.h));
      if (far > R_CH - 8) return true;
      const nx = Math.max(b.x, Math.min(0, b.x + b.w)), ny = Math.max(b.y, Math.min(0, b.y + b.h));
      return Math.hypot(nx, ny) < R_HUB + 6;
    };
    let h = '';
    cand.forEach(i => {
      const p = P[i];
      const clash = cand.some(j => j !== i && P[j].short === p.short), w0 = p.n.split(' ');
      const txt = clash && w0.length > 1 ? p.short + ' ' + w0[w0.length - 1][0] + '.' : p.short;
      const w = txt.length * fs * 0.6 + fs * 0.4, off = p.sz + (i === sel ? 12 : 5);
      const dg = off * 0.72;
      const tries = [
        {x: p.x + off, y: p.y - lh / 2, a: 'start', tx: p.x + off},
        {x: p.x - off - w, y: p.y - lh / 2, a: 'end', tx: p.x - off},
        {x: p.x - w / 2, y: p.y - off - lh, a: 'middle', tx: p.x},
        {x: p.x - w / 2, y: p.y + off, a: 'middle', tx: p.x},
        {x: p.x + dg, y: p.y - dg - lh, a: 'start', tx: p.x + dg},
        {x: p.x + dg, y: p.y + dg, a: 'start', tx: p.x + dg},
        {x: p.x - dg - w, y: p.y - dg - lh, a: 'end', tx: p.x - dg},
        {x: p.x - dg - w, y: p.y + dg, a: 'end', tx: p.x - dg},
      ];
      if (i === sel && around) tries.unshift(tries[2], tries[3]);   /* above or below first: the sides are taken */
      place: for (let pass = 0, passes = moved.has(i) ? 3 : 2; pass < passes; pass++) {
        for (const t of tries) {
          const b = {x: t.x, y: t.y, w, h: lh};
          if (hits(b, i, pass === 0, pass === 2)) continue;
          boxes.push(b);
          h += '<text class="lab' + (i === sel ? ' sel' : '') + '" data-i="' + i + '" x="' + f1(t.tx) + '" y="' + f1(t.y + lh * 0.76) + '" text-anchor="' + t.a + '">' + esc(txt) + '</text>';
          break place;
        }
      }
    });
    labelsG.style.fontSize = f1(fs) + 'px';
    labelsG.innerHTML = h;
  }

  function stop() { if (raf) { cancelAnimationFrame(raf); raf = 0; app.classList.remove('sweeping'); } }
  function sweep(from, to, ms, done) {
    stop();
    if (reduced() || from === to) { setMonth(to); if (done) done(); return; }
    app.classList.add('sweeping');
    const t0 = performance.now();
    const step = now => {
      const k = Math.min(1, (now - t0) / ms), e = k < 0.5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2;
      setMonth(from + (to - from) * e, true);
      if (k < 1) raf = requestAnimationFrame(step); else { raf = 0; app.classList.remove('sweeping'); setMonth(to); if (done) done(); }
    };
    raf = requestAnimationFrame(step);
  }
  function highlight(v) {
    hiVal = v || ''; hi = null;
    if (!built) return;
    if (hiVal) {
      const s = new Set(), k = +hiVal.slice(1);
      if (hiVal[0] === 'r') P.forEach(p => { if (p.r === k) s.add(p.i); });
      else if (hiVal[0] === 'c' && C[k]) C[k].m.forEach(i => s.add(i));
      else if (hiVal[0] === 'x' && X[k]) {
        const x = X[k], lives = XL.indexOf('Lives in');
        let rows = x.pp.filter(r => typeof r[0] === 'number' && r[2] !== 1);
        if (x.k === 0) { const here = rows.filter(r => r[1] === lives); if (here.length) rows = here; }
        rows.forEach(r => s.add(r[0]));
        if (!pick.querySelector('option[value="' + hiVal + '"]')) $('#dialPickPlaces').insertAdjacentHTML('beforeend', '<option value="' + hiVal + '">' + esc(x.n) + '</option>');
      }
      hi = s;
    }
    pick.value = hiVal;
    paint();
  }
  return {
    init() {
      if (built) { freshen(); if (lone) { buildLone(lone.ent); paint(); } else labels(); fitGuide(); return; }
      build();
      const intro = !S.sel && !reduced();
      setMonth(intro ? 0 : NOW);
      paint();
      fitGuide();
      if (intro) setTimeout(() => { if (M === 0 && !markKey) sweep(0, NOW, 2100, invite); }, 260);   /* unless the hand was already taken somewhere */
    },
    /* a person, and with them or instead of them the thing whose card is open */
    select(i, ent) {
      if (!built) return;
      if (i >= 0 && P[i].x == null) i = -1;
      const key = ent ? ent.k + ent.i : '', same = i === sel;
      if (same && key === lensKey) return;
      sel = i; lensKey = key;
      if (!same && sel >= 0) { const sweeping = !!raf; stop(); if (sweeping || P[sel].fm > M) setMonth(NOW); }
      if (sel < 0 && key) { if (raf) { stop(); setMonth(NOW); } buildLone(Ent.get(ent)); }
      else if (lone) buildLone(null);
      paint();
    },
    highlight,
    mark,
    step(dy) { sweep(M, Math.max(0, Math.min(NOW, M + dy * 12)), 420, follow); },
    nudge(dm) { stop(); setMonth(M + dm); follow(); },
    now() { sweep(M, NOW, 520, follow); },
    replay() { if (S.sel) closePane(); sweep(0, NOW, 2600); },
    unmove() { goHome(Array.from(moved.keys())); satHome(sats.filter(s => s.moved).map(s => s.k)); },
    get moved() { const out = []; moved.forEach((t, i) => { if (t.set && !homing.has(i)) out.push(i); }); return out; },
    /* what is shown around the selected person, as positions and counts (for checks; no names) */
    get around() {
      const p = sel >= 0 && sats.length ? P[sel] : null;
      return {of: p ? sel : -1, focus, lens: lensKey, moved: sats.filter(s => s.moved && !s.homing).length, items: !p ? [] : sats.map(s => ({kind: s.kind, key: s.ek, past: s.past, dated: !!s.tag, side: s.side,
        x: f1(p.x + s.dx), y: f1(p.y + s.dy), hx: f1(p.x + s.hx), hy: f1(p.y + s.hy), moved: s.moved && !s.homing, share: s.share.slice(), now: s.share.filter(j => s.ent.cur.has(j)).length, fan: fanPick(s.share, s.ent).length, link: true})),
        lone: sel < 0 && lone ? {key: lone.key, kind: lone.ent.kind, x: f1(lone.x), y: f1(lone.y), side: lone.side, people: lone.order.slice(), now: lone.order.filter(j => lone.ent.cur.has(j)).length, fan: lone.fan.length} : null};
    },
    /* the card that is open beside a person is put away, in place (for checks; a tap or Escape goes back the way it came) */
    clearFocus() { if (focus < 0) return false; go('dial', S.arg, {k: 'p', i: sel}, true); return true; },
    letGo,
    resize() { if (built && S.view === 'dial') { freshen(); if (lone) { buildLone(lone.ent); paint(); } else labels(); fitGuide(); } },
    /* the two bands of the rim and what is lit on it, in dial units (for checks) */
    get rim() { measure(); return {inner: R_RIM, split: rimSplit(), outer: rimOuter(), num: R_NUM, tick: R_T0, k: scale, mark: markKey, hot, lit: markSet ? markSet.size : -1, guide: !!guideEl && !guideEl.classList.contains('off')}; },
    get month() { return M; },
    get busy() { return !!raf; },
  };
})();
'''

JS_VIEWS = r'''
/* ---------- years */
const Years = (() => {
  const scroll = $('#yrScroll'), col = $('#yrCol'), index = $('#yrIndex');
  let built = false, ticking = false;
  function build() {
    if (built) return;
    built = true;
    index.innerHTML = YEARS.map(y => '<button data-act="yr" data-y="' + y + '">' + y + '</button>').join('');
    const lead = ME.b.find(s => s[0] === 'l'), ctx = ME.b.find(s => s[0] === 'c');
    let h = '<header class="yr-head"><p class="eyebrow">' + esc(D.st.span) + ' · year by year</p><h1>' + esc(lead ? lead[2] : 'Your years') + '</h1>' + (ctx ? '<p class="ctx">' + esc(ctx[2]) + '</p>' : '') + '<p class="list-note" style="margin-top:12px">Tap a year at the left to jump, or open a card for its month-by-month record.</p></header>';
    let chapter = -1;
    YEARS.forEach(y => {
      const r = yearRange(y), st = yearStat[y];
      const ck = ME.ch.findIndex(c => r[1] >= c[1] && r[1] <= c[2]);
      if (ck >= 0 && ck !== chapter) {
        chapter = ck;
        h += '<section class="chapter"><p class="eyebrow">' + esc(ME.ch[ck][0]) + '</p><p class="say">' + esc(ME.ch[ck][3]) + '</p></section>';
      }
      h += '<article class="year" id="y' + y + '" data-y="' + y + '"><h2 class="year-num">' + y + '</h2><p class="year-meta">' +
        (yearNote(y) && y === YEARS[0] ? '<span>' + esc(yearNote(y)) + '.</span>' : '') +
        '<span><b>' + st.people + '</b> ' + (st.people === 1 ? 'person' : 'people') + ' in touch</span>' +
        (st.fresh.length ? '<span><b>' + st.fresh.length + '</b> new ' + (st.fresh.length === 1 ? 'face' : 'faces') + '</span>' : '') + '</p>';
      if (ME.ys[y]) h += '<div class="prose">' + paras(ME.ys[y]) + '</div>';
      if (ME.yf[y]) h += '<button class="readon" data-open="y' + y + '">The full account of ' + y + ', and each month</button>';
      ME.ms.filter(m => m[0].slice(0, 4) === String(y)).forEach(m => {
        h += '<div class="mark"><b>' + esc(fmtYM(m[0])) + (m[1] ? ' · ' + esc(m[1]) : '') + '</b><p>' + esc(m[2]) + '</p></div>';
      });
      if (st.fresh.length) h += '<div class="sub"><p class="eyebrow">New faces</p><div class="rows">' + foldRows(st.fresh.map(i => personRow(i, P[i].q + ' · first noted ' + fmtM(P[i].fm))), 4, 'new faces') + '</div></div>';
      h += '</article>';
    });
    col.innerHTML = h;
    scroll.addEventListener('scroll', () => { if (!ticking) { ticking = true; requestAnimationFrame(spy); } }, {passive: true});
    spy();
  }
  function spy() {
    ticking = false;
    const line = scroll.getBoundingClientRect().top + 150;
    let cur = YEARS[0];
    $$('.year', col).forEach(a => { if (a.getBoundingClientRect().top <= line) cur = +a.dataset.y; });
    $$('button', index).forEach(b => b.setAttribute('aria-current', +b.dataset.y === cur ? 'true' : 'false'));
  }
  function show(arg, smooth) {
    build();
    const parts = String(arg || '').split('/'), art = $('#y' + parseInt(parts[0], 10));
    if (!art) return;
    const top = art.getBoundingClientRect().top - scroll.getBoundingClientRect().top + scroll.scrollTop;
    scroll.scrollTo({top: Math.max(0, top), behavior: smooth && !reduced() ? 'smooth' : 'auto'});
  }
  /* the column narrows when the pane opens; keep whatever was being read where it was */
  function anchor(prefer) {
    const box = scroll.getBoundingClientRect(), inner = col.getBoundingClientRect();
    let node = prefer && col.contains(prefer) ? prefer : null;
    for (const fy of node ? [] : [0.4, 0.3, 0.5, 0.2, 0.6, 0.1, 0.7]) {
      for (const fx of [0.25, 0.5, 0.1]) {
        const hit = document.elementFromPoint(inner.left + inner.width * fx, box.top + box.height * fy);
        node = hit && hit.closest ? hit.closest('p, .row, h2, .mark') : null;
        if (node && col.contains(node)) break;
        node = null;
      }
      if (node) break;
    }
    if (!node) return null;
    const was = node.getBoundingClientRect().top;
    return () => { scroll.scrollTop += node.getBoundingClientRect().top - was; };
  }
  return {build, show, anchor};
})();

/* ---------- people */
const People = (() => {
  const F = {q: '', role: -1, circle: -1, city: '', sort: 'close'};
  const listEl = $('#pplList'), qEl = $('#pplQ');
  let built = false;
  function build() {
    if (built) return;
    built = true;
    $('#pplRole').innerHTML = [['-1', 'All'], ['0', 'Friends'], ['1', 'Family'], ['2', 'Acquaintances']]
      .map(r => '<button class="chip" data-act="role" data-v="' + r[0] + '" aria-pressed="' + (r[0] === '-1') + '">' + r[1] + '</button>').join('');
    $('#pplSort').innerHTML = [['close', 'Closest first'], ['recent', 'Most recent contact'], ['first', 'In order of arrival'], ['az', 'A to Z'], ['quiet', 'Gone quiet']]
      .map(o => '<option value="' + o[0] + '">' + o[1] + '</option>').join('');
    $('#pplCircle').innerHTML = '<option value="-1">Any circle</option>' + C.map((c, k) => '<option value="' + k + '">' + esc(circleOptLabel(c, k)) + '</option>').join('');
    const cities = {};
    P.forEach(p => { if (p.c) cities[p.c] = (cities[p.c] || 0) + 1; });
    $('#pplCity').innerHTML = '<option value="">Any city</option>' + Object.keys(cities).filter(c => cities[c] >= 2).sort((a, b) => cities[b] - cities[a] || a.localeCompare(b))
      .map(c => '<option value="' + esc(c) + '">' + esc(c) + ' (' + cities[c] + ')</option>').join('');
    qEl.addEventListener('input', () => { F.q = qEl.value; render(); });
    $('#pplSort').addEventListener('change', e => { F.sort = e.target.value; render(); });
    $('#pplCircle').addEventListener('change', e => { F.circle = +e.target.value; render(); });
    $('#pplCity').addEventListener('change', e => { F.city = e.target.value; render(); });
    render();
  }
  function render() {
    const toks = F.q.toLowerCase().split(/\s+/).filter(Boolean);
    let a = P.filter(p => (F.role < 0 || p.r === F.role) && (F.circle < 0 || circleSet[F.circle].has(p.i)) && (!F.city || p.c === F.city) && toks.every(t => p.key.includes(t)));
    let group = null, note = '';
    if (F.sort === 'recent') { a.sort((u, v) => v.last - u.last || v.cb - u.cb); group = p => p.last >= 0 ? 'Last in touch ' + ymOf(p.last)[0] : 'No dated contact'; }
    else if (F.sort === 'first') { a.sort((u, v) => (u.fm < 0 ? 999 : u.fm) - (v.fm < 0 ? 999 : v.fm) || v.cb - u.cb); group = p => p.fm >= 0 ? 'First noted ' + ymOf(p.fm)[0] : 'Undated'; }
    else if (F.sort === 'az') { a.sort((u, v) => u.n.localeCompare(v.n)); group = p => p.n.charAt(0).toUpperCase(); }
    else if (F.sort === 'quiet') { a = a.filter(p => p.cnt >= 6 && isQuiet(p)).sort((u, v) => v.cnt - u.cnt); note = 'In touch for six months or more, then quiet for at least a year.'; }
    $('#pplCount').textContent = a.length === P.length ? P.length + ' people' : a.length + ' of ' + P.length;
    let h = note ? '<p class="list-note" style="padding:6px 12px 10px">' + note + '</p>' : '', g = null;
    a.forEach(p => {
      if (group) { const k = group(p); if (k !== g) { g = k; h += '<div class="ghead"><span>' + esc(k) + '</span></div>'; } }
      h += personRow(p.i, F.sort === 'quiet' ? plural(p.cnt, 'month') + ' in touch' + (p.c ? ' · ' + shortPlace(p.c) : '') : null);
    });
    listEl.innerHTML = a.length ? h : '<p class="list-empty">No one matches. Try fewer words, or clear a filter.</p>';
    listEl.scrollTop = 0;
    if (S.view === 'people') syncList();
  }
  return {
    build,
    setRole(v) { F.role = +v; $$('#pplRole .chip').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.v === String(v)))); render(); },
  };
})();

/* ---------- circles */
const circleNameCounts = {};
C.forEach(c => { const k = c.n.toLowerCase(); circleNameCounts[k] = (circleNameCounts[k] || 0) + 1; });
function circleFocus(c, k) {
  const m = c.m.map(i => P[i]).sort((u, v) => v.cb - u.cb);
  const topNames = m.slice(0, 3).map(p => p.short || p.n.split(/\s+/)[0]).filter(Boolean);
  const tags = (c.tg || []).filter(Boolean).slice(0, 2);
  const bits = [];
  if (tags.length) bits.push(tags.join(' · '));
  if (topNames.length) bits.push((tags.length ? 'with ' : '') + topNames.join(', '));
  return bits.join(' · ');
}
function circleDup(c) { return (circleNameCounts[c.n.toLowerCase()] || 0) > 1; }
function circleOptLabel(c, k) {
  if (!circleDup(c)) return c.n;
  const focus = circleFocus(c, k);
  return c.n + ' (' + (focus || plural(c.m.length, 'person', 'people')) + ')';
}
const Circles = (() => {
  let built = false;
  return {
    build() {
      if (built) return;
      built = true;
      $('#cirCount').textContent = C.length + ' circles';
      $('#cirList').innerHTML = C.map((c, k) => {
        const m = c.m.map(i => P[i]).sort((u, v) => v.cb - u.cb), active = m.filter(p => !isQuiet(p)).length;
        const focus = circleFocus(c, k), isDup = circleDup(c);
        const badge = isDup ? '<span class="cbadge">' + m.length + ' people</span>' : '';
        return '<button class="ccard" data-open="c' + k + '"><h3><span>' + esc(c.n) + '</span>' + badge + '</h3>' +
          (focus ? '<div class="cdiff">' + esc(focus) + '</div>' : '') +
          '<p>' + plural(m.length, 'person', 'people') + ' · ' + active + ' in touch this past year</p><div class="faces">' +
          m.slice(0, 6).map(p => avatar(p)).join('') + (m.length > 6 ? '<em>and ' + (m.length - 6) + ' more</em>' : '') + '</div></button>';
      }).join('');
    },
  };
})();

/* ---------- places */
const TIE = {'Lives in': 'Your home', 'Lived in': 'You lived here', 'Visited': 'You have visited', 'From': 'Where you are from', 'Planning visit to': 'You plan to visit',
  'Studied at': 'You studied here', 'Worked at': 'You worked here', 'Works at': 'You work here', 'Enjoys': 'One of your interests', 'Shared interest': 'One of your interests',
  'Enjoyed': 'A past interest', 'Group tie': 'You are part of this', 'Former member': 'You were part of this', 'Work tie': 'Tied to your work'};
const lowerFirst = s => s ? s.charAt(0).toLowerCase() + s.slice(1) : '';
function tieText(me) {
  const key = Object.keys(TIE).find(k => me[0] === k) || Object.keys(TIE).find(k => me[0].indexOf(k) === 0);
  const sp = key === me[0] ? span(me[1], me[2], me[3], me[4]) : '';
  return (key ? TIE[key] : me[0]) + (sp ? ' · ' + lowerFirst(sp) : '');
}
const Places = (() => {
  const KINDS = ['Cities and regions', 'Schools and work', 'Interests and groups'];
  const CHIP = ['Cities', 'School and work', 'Interests'];
  const NOUN = ['places', 'schools and workplaces', 'interests and groups'];
  let built = false, kind = 0;
  function render() {
    const rows = X.map((x, i) => ({x, i})).filter(o => o.x.k === kind);
    $('#plcCount').textContent = rows.length + ' ' + NOUN[kind];
    $$('#plcKind .chip').forEach(b => b.setAttribute('aria-pressed', String(+b.dataset.v === kind)));
    $('#plcList').innerHTML = '<div class="ghead"><span>' + KINDS[kind] + '</span><span>People connected</span></div>' + rows.map(o => {
      const x = o.x, bits = [], ent = Ent.get({k: 'x', i: o.i});   /* the same counts the card gives */
      if (x.me) bits.push(tieText(x.me));
      if (x.k === 0 && ent.nowN) bits.push(ent.nowN + (ent.nowN === 1 ? ' lives here' : ' live here'));
      return '<button class="row" data-open="x' + o.i + '"><span class="row-main"><b>' + esc(x.n) + '</b><i>' + esc(bits.join(' · ') || ent.badge) + '</i></span><span class="row-count">' + ent.ties.length + '</span></button>';
    }).join('');
    $('#plcList').scrollTop = 0;
    if (S.view === 'places') syncList();
  }
  return {
    build() {
      if (built) return;
      built = true;
      $('#plcKind').innerHTML = CHIP.map((k, i) => '<button class="chip" data-act="kind" data-v="' + i + '" aria-pressed="' + (i === 0) + '">' + k + '</button>').join('');
      render();
    },
    setKind(k) { if (k !== kind) { kind = k; render(); } },
    reveal(i) { if (built && X[i] && X[i].k !== kind) { kind = X[i].k; render(); } },
  };
})();

/* ---------- the reading pane */
function sectioned(head, secs) {
  const live = secs.filter(s => s && s[2]);
  const nav = live.length > 2 ? '<nav class="dos-nav" aria-label="Sections">' + live.map(s => '<button data-act="jump" data-to="' + s[0] + '">' + s[1] + '</button>').join('') + '</nav>' : '';
  return '<article class="dos">' + head + nav + live.map(s => '<section id="' + s[0] + '">' + (s[3] ? '<h2>' + s[3] + '</h2>' : '') + s[2] + '</section>').join('') + '</article>';
}
function storyHtml(segs) {
  let h = '';
  const lead = segs.find(s => s[0] === 'l'), ctx = segs.filter(s => s[0] === 'c');
  if (lead) h += '<p class="lead">' + esc(lead[2]) + '</p>';
  if (ctx.length) h += '<div class="prose">' + ctx.map(s => '<p>' + esc(s[2]) + '</p>').join('') + '</div>';
  segs.forEach(s => {
    if (s[0] === 'b') h += '<div class="beat"><p class="beat-l">' + esc(s[1] || 'Over time') + '</p><p>' + esc(s[2]) + '</p></div>';
    else if (s[0] === 'p') h += '<div class="prose beat-p"><p>' + esc(s[2]) + '</p></div>';
    else if (s[0] === 't') h += '<div class="beat"><p class="beat-l">Together</p><p>' + esc(s[2]) + '</p></div>';
  });
  return h;
}
/* A person's span, a bar a month. Height and warmth both say how much was on record that month, on one scale for
   everyone; a short grey stub is a month with nothing after you had met. Any bar can be read by touch or pointer. */
function threadFig(p) {
  let r = '', best = -1;
  for (const y of TICK_YEARS) { const x = (yearRange(y)[0] * TW - 0.35).toFixed(2); r += '<rect class="grid" x="' + x + '" y="0" width="0.45" height="60"/><rect class="yr" x="' + x + '" y="62" width="0.6" height="6"/>'; }
  for (let m = 0; m < NM; m++) {
    const x = (m * TW + 0.15 * TW).toFixed(2), v = p.lv[m];
    if (v) { const h = Math.round((7 + v / 9 * 51) * 10) / 10; r += '<rect class="v' + v + '" x="' + x + '" y="' + (60 - h).toFixed(1) + '" width="' + (0.7 * TW).toFixed(2) + '" height="' + h + '"/>'; if (best < 0 || v > p.lv[best]) best = m; }
    else if (p.fm >= 0 && m > p.fm) r += '<rect class="off" x="' + x + '" y="58" width="' + (0.7 * TW).toFixed(2) + '" height="2"/>';
  }
  r += '<rect class="cur" x="0" y="0" width="' + TW.toFixed(2) + '" height="60"/>';
  return '<figure class="thread" data-p="' + p.i + '" role="group" aria-label="Recorded summaries by month, from ' + fmtML(0) + ' to ' + fmtML(NOW) + (best >= 0 ? '. In touch in ' + p.cnt + ' of ' + NM + ' months; the fullest was ' + fmtML(best) : '') + '">' +
    '<div class="thread-top"><p class="thread-read" aria-live="polite">' + (best >= 0 ? 'Fullest month: <b>' + fmtM(best) + '</b>' : 'No dated contact on record') + '</p>' +
    '<span class="thread-key" aria-hidden="true">Less<i class="v1"></i><i class="v3"></i><i class="v5"></i><i class="v7"></i><i class="v9"></i>More</span></div>' +
    '<div class="thread-plot"><svg viewBox="0 0 240 68" preserveAspectRatio="none" aria-hidden="true">' + r + '</svg></div>' + yearAxis() +
    '<div class="thread-foot"><p class="asof">Bars show summary length. Touch a bar to read it.</p><button class="more" data-open="" hidden></button></div></figure>';
}
function inspectThread(plot, clientX) {
  const fig = plot.parentNode, p = P[+fig.dataset.p], box = plot.getBoundingClientRect();
  if (!p || !box.width) return;
  const m = Math.max(0, Math.min(NM - 1, Math.floor((clientX - box.left) / box.width * NM)));
  if (fig.dataset.m === String(m)) return;
  fig.dataset.m = m;
  const cur = plot.querySelector('.cur'), v = p.lv[m];
  cur.setAttribute('x', (m * TW).toFixed(2)); cur.classList.add('on');
  fig.querySelector('.thread-read').innerHTML = '<b>' + fmtM(m) + '</b> · ' + (v ? LEVEL[v] : p.fm >= 0 && m < p.fm ? 'Before you were in touch' : 'No contact on record');
  const btn = fig.querySelector('.thread-foot .more');
  btn.hidden = false; btn.dataset.open = 'm' + m; btn.textContent = 'Read ' + fmtM(m);
  fig.querySelector('.thread-foot .asof').hidden = true;
}
function factRow(f) {
  /* a place, a school, a workplace or a group leads to its card; a person to their page */
  const sp = span(f[3], f[4], f[5], f[6]), to = f[7] >= 0 ? 'x' + f[7] : f[9] != null ? 'n' + f[9] : f[8] >= 0 ? 'p' + f[8] : '';
  const inner = '<span><i>' + esc(f[1]) + '</i><b>' + esc(f[2]) + '</b></span><em>' + esc(sp) + (to ? CHEV : '') + '</em>';
  return to ? '<button class="fact" data-open="' + to + '">' + inner + '</button>' : '<div class="fact">' + inner + '</div>';
}
const PLACE_RANK = {'Lives in': 0, 'Lived in': 1, 'From': 2, 'Planning visit to': 3, 'Visited': 4};

function renderPerson(i) {
  const p = P[i], quiet = isQuiet(p);
  let head = '<header><div class="dos-id">' + avatar(p, 'big') + '<div><p class="eyebrow role">' + esc(p.q) + '</p><h1>' + esc(p.n) + '</h1></div></div>';
  const where = [p.c, p.w, p.s && p.s !== p.w ? p.s : ''].filter(Boolean).join(' · ');
  if (where) head += '<p class="dos-sub">' + esc(where) + '</p>';
  head += threadFig(p) + '<dl class="tri"><div><dd>' + (p.fm >= 0 ? fmtM(p.fm) : '—') + '</dd><dt>First noted</dt></div>' +
    '<div><dd>' + (p.cnt ? p.cnt + '<small>' + (p.cnt === 1 ? 'month' : 'months') + '</small>' : '—') + '</dd><dt>In touch</dt></div>' +
    '<div><dd>' + (p.last >= 0 ? fmtM(p.last) : '—') + '</dd><dt>' + (quiet && p.last >= 0 ? 'Quiet since' : 'Most recently') + '</dt></div></dl>';
  if (p.x != null && S.view !== 'dial') head += '<div class="dos-actions"><button class="btn" data-act="todial" data-i="' + i + '">Find on the dial</button></div>';
  head += '</header>';

  let lately = '';
  const isFollowup = !!(p.fu || (D.st && D.st.v5f));
  const ly = p.b.filter(s => s[0] === 'y');
  if (p.fu && p.fu.ask) {
    lately += '<div class="prose"><p>' + esc(p.fu.ask) + '</p>' +
      (p.fu.gift ? '<p><b>Gift idea:</b> ' + esc(p.fu.gift) + '</p>' : '') + '</div>' +
      ((p.fu.basis || p.fu.lym) ? '<p class="asof">' + esc([p.fu.basis, p.fu.lym ? 'Last exchange ' + fmtYM(p.fu.lym) : ''].filter(Boolean).join(' · ')) + '</p>' : '');
  } else if (p.lat) lately += '<div class="prose">' + paras(p.lat) + '</div>' + (p.lym ? '<p class="asof">As of ' + esc(fmtYM(p.lym)) + '</p>' : '');
  else if (ly.length) lately += '<div class="prose">' + ly.map(s => '<p>' + esc(s[2]) + '</p>').join('') + '</div>';
  const fullHist = p.fh && p.fh.length
    ? p.fh.map(c => '<div class="mark">' + (c[0] ? '<p class="eyebrow">' + esc(c[0]) + '</p>' : '') +
        (c[1] ? '<b>' + esc(c[1]) + '</b>' : '') + '<div class="prose">' + paras(c[2]) + '</div></div>').join('')
    : '';
  const timeline = p.rs && p.rs.length
    ? '<details class="fold"><summary>Conversation timeline</summary><ol class="tl" style="margin-top:14px">' +
      p.rs.map(r => '<li><time>' + esc(fmtYM(r[0])) + '</time><p>' + esc(r[1]) + '</p></li>').join('') + '</ol></details>'
    : '';

  const years = p.ms ? '<ol class="tl">' + p.ms.map(m => '<li>' + (m[0] ? '<time>' + esc(m[0]) + '</time>' : '') + '<p>' + esc(m[1]) + '</p></li>').join('') + '</ol>' : '';

  let people = '';
  const inNb = new Set((p.nb || []).map(n => n[0]));
  if (p.nb) people += '<div class="rows">' + foldRows(p.nb.map(n => personRow(n[0], n[2] || subline(P[n[0]]), true)), 8, 'people') + '</div>';
  const fx = p.fx || [];
  const also = fx.filter(f => f[0] === 3 && (f[1] === 'Friend' || f[1] === 'Family' || f[1] === 'Coworker') && !(f[8] >= 0 && inNb.has(f[8])) && f[8] !== i).map(f => f[2]);
  if (also.length) people += '<p class="plainline" style="margin-top:16px"><b>Also connected to</b>' + esc(Array.from(new Set(also)).slice(0, 24).join(', ')) + '</p>';

  let details = '';
  const places = fx.filter(f => f[0] === 0).sort((a, b) => (PLACE_RANK[a[1]] || 0) - (PLACE_RANK[b[1]] || 0));
  const work = fx.filter(f => f[0] === 1), groups = fx.filter(f => f[0] === 2), owns = fx.filter(f => f[0] === 4);
  const partner = fx.filter(f => f[0] === 3 && (f[1] === 'Dating' || f[1] === 'Engaged to' || f[1] === 'Married to' || f[1] === 'Partner'));
  if (places.length) details += '<p class="h3">Places</p>' + foldRows(places.map(factRow), 6, 'places');
  if (work.length) details += '<p class="h3">School and work</p>' + work.map(factRow).join('');
  if (groups.length) details += '<p class="h3">Groups</p>' + foldRows(groups.map(factRow), 6, 'groups');
  if (owns.length) details += '<p class="h3">Also noted</p>' + owns.map(factRow).join('');
  let know = '';
  if (p.bd) know += '<p class="plainline"><b>Birthday</b>' + esc(p.bd) + '</p>';
  if (p.pt) know += '<p class="plainline"><b>Partner</b>' + esc(p.pt) + (p.pts ? ', ' + esc(p.pts) : '') + '</p>';
  else if (partner.length) know += '<p class="plainline"><b>Partner</b>' + esc(partner[0][2]) + '</p>';
  if (p.int) know += '<p class="plainline"><b>Enjoys</b>' + esc(p.int.join(', ')) + '</p>';
  (p.nt || []).forEach(n => { know += '<p class="plainline"><b>' + esc(n[0]) + '</b>' + esc(n[1]) + '</p>'; });
  if (know) details += '<p class="h3">Good to know</p>' + know;

  return sectioned(head, [
    ['s-story', 'About', storyHtml(p.b), 'About'],
    ['s-lately', isFollowup ? 'Follow up' : 'Lately', lately, isFollowup ? 'Follow up' : 'Lately'],
    ['s-fullhist', 'Full history', fullHist, 'Full history'],
    ['s-timeline', 'Conversations', timeline, ''],
    ['s-years', 'Years', years, 'Through the years'],
    ['s-people', 'People', people, 'People in common'],
    ['s-details', 'Details', details, 'On record'],
  ]);
}

/* ---------- a month and a year, each in its own words */
const BACK = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M14.5 6l-6 6 6 6"/></svg>';
function stepNav(act, prev, cur, next) {
  const side = (d, lab) => !lab ? '<span></span>' : '<button class="stp" data-act="' + act + '" data-d="' + d + '" aria-label="' + (d < 0 ? 'Earlier: ' : 'Later: ') + esc(lab) + '">' + (d < 0 ? BACK : '') + '<span>' + esc(lab) + '</span>' + (d > 0 ? CHEV : '') + '</button>';
  return '<nav class="stepnav" aria-label="Step through time">' + side(-1, prev) + '<b>' + esc(cur) + '</b>' + side(1, next) + '</nav>';
}
/* the narrative as the record has it: an opening line, then the rest, the first paragraphs in view and the others one tap away */
function narrative(pair) {
  if (!pair || !(pair[0] || pair[1])) return '';
  const ps = String(pair[1] || '').split(/\n+/).map(t => t.trim()).filter(Boolean).map(t => '<p>' + esc(t) + '</p>'), shown = pair[0] ? 2 : 3;
  const lead = pair[0] ? '<p class="lead">' + esc(pair[0]) + '</p>' : '';
  if (ps.length <= shown + 1) return lead + (ps.length ? '<div class="prose narr">' + ps.join('') + '</div>' : '');
  return lead + '<div class="prose narr">' + ps.slice(0, shown).join('') + '</div><div class="prose narr morebox" hidden>' + ps.slice(shown).join('') + '</div><button class="more narr-more" data-act="more">Keep reading</button>';
}
const chaptersIn = (m0, m1) => ME.ch.filter(c => m1 >= c[1] && m0 <= c[2]);
const markHtml = x => '<div class="mark"><b>' + esc(fmtYM(x[0])) + (x[1] ? ' · ' + esc(x[1]) : '') + '</b><p>' + esc(x[2]) + '</p></div>';
const toDial = v => S.view !== 'dial' ? '<button class="btn" data-act="tosel" data-v="' + v + '">Show on the dial</button>' : '';
const tally = (people, fresh) => '<p class="dos-meta"><span><b>' + people + '</b> in touch</span><span><b>' + fresh + '</b> new ' + (fresh === 1 ? 'face' : 'faces') + '</span></p>';

function renderMonth(m) {
  const a = ymOf(m), y = a[0], ym = y + '-' + String(a[1] + 1).padStart(2, '0');
  const there = P.filter(p => p.lv[m] > 0).sort((u, v) => v.lv[m] - u.lv[m] || v.cb - u.cb);
  const fresh = P.filter(p => p.fm === m).sort((u, v) => v.cb - u.cb);
  const ch = chaptersIn(m, m), marks = ME.ms.filter(x => x[0].slice(0, 7) === ym);
  let head = '<header><p class="eyebrow role">Month summary</p><h1>' + MOL[a[1]] + ' <span class="yr">' + y + '</span></h1>' +
    '<div class="dos-facts"><p class="dos-sub">' + esc(m === 0 ? 'The first month on record' : (m === NOW ? 'The latest month on record' : '') + (ch.length ? (m === NOW ? ' · in' : 'In') + ' the chapter ' + ch[0][0] : '')) + '</p>' +
    tally(there.length, fresh.length) + '</div></header>';
  return sectioned(head, [
    ['s-story', 'Story', narrative(ME.mo[m]) + '<div class="dos-actions"><button class="btn" data-open="y' + y + '">The year ' + y + '</button>' + toDial('m' + m) + '</div>', ''],
    ['s-milestones', 'Milestones', marks.map(markHtml).join(''), 'Milestones this month'],
    ['s-new', 'New faces', fresh.length ? '<div class="rows">' + foldRows(fresh.map(p => personRow(p.i, p.q + ' · first noted this month')), 6, 'new faces') + '</div>' : '', 'New in your life <small>' + fresh.length + '</small>'],
    ['s-people', 'In touch', there.length ? '<div class="rows">' + foldRows(there.map(p => personRow(p.i, LEVEL[p.lv[m]] + ' · ' + p.q)), 8, 'people') + '</div>' : '', 'In touch this month <small>' + there.length + '</small>'],
  ]);
}

function renderYear(y) {
  const r = yearRange(y), st = yearStat[y], span = r[1] - r[0] + 1, chs = chaptersIn(r[0], r[1]);
  const marks = ME.ms.filter(x => x[0].slice(0, 4) === String(y));
  const busy = P.map(p => { let c = 0, w = 0; for (let m = r[0]; m <= r[1]; m++) if (p.lv[m]) { c++; w += p.lv[m]; } return {p, c, w}; })
    .filter(o => o.c).sort((u, v) => v.c - u.c || v.w - u.w || v.p.cb - u.p.cb).slice(0, 24);
  let head = '<header><p class="eyebrow role">Year summary</p><h1><span class="yr">' + y + '</span></h1>' +
    '<div class="dos-facts"><p class="dos-sub">' + esc(yearNote(y) + (chs.length ? (yearNote(y) ? ' · in' : 'In') + ' the chapter ' + chs.map(c => c[0]).join(' and ') : '')) + '</p>' +
    tally(st.people, st.fresh.length) + '</div></header>';
  const months = '<p class="h3">Month by month</p><div class="mgrid">' + MO.map((name, k) => {
    const m = (y - Y0) * 12 + k - (M0 - 1);
    if (m < 0 || m > NOW) return '<span class="mcell none" aria-hidden="true">' + name + '<i></i></span>';
    return '<button class="mcell" data-open="m' + m + '" aria-label="' + MOL[k] + ' ' + y + ': ' + plural(monthPeople[m], 'person', 'people') + ' in touch">' + name + '<i class="v' + stepOf(monthPeople[m], monthPeak) + '"></i></button>';
  }).join('') + '</div>';
  const acts = (S.view !== 'years' ? '<button class="btn" data-go="years/' + y + '">Open in Years</button>' : '') + toDial('y' + y);
  return sectioned(head, [
    ['s-story', 'Story', narrative(ME.yf[y]) + months + (acts ? '<div class="dos-actions">' + acts + '</div>' : ''), ''],
    ['s-chapter', 'Chapter', chs.map(c => '<div class="mark"><b>' + esc(c[0]) + '</b><p>' + esc(c[3]) + '</p></div>').join(''), chs.length > 1 ? 'Life chapters' : 'Life chapter'],
    ['s-milestones', 'Milestones', marks.map(markHtml).join(''), 'Milestones'],
    ['s-new', 'New faces', st.fresh.length ? '<div class="rows">' + foldRows(st.fresh.map(i => personRow(i, P[i].q + ' · first noted ' + fmtM(P[i].fm))), 5, 'new faces') + '</div>' : '', 'New faces <small>' + st.fresh.length + '</small>'],
    ['s-people', 'In touch', busy.length ? '<div class="rows">' + foldRows(busy.map(o => personRow(o.p.i, 'In touch ' + o.c + ' of ' + span + (span === 1 ? ' month' : ' months') + ' · ' + o.p.q)), 8, 'people') + '</div>' : '', 'Most in touch that year'],
  ]);
}

function renderMe() {
  const active = P.filter(p => !isQuiet(p)).length;
  let head = '<header><div class="dos-id"><span class="av big me" aria-hidden="true">' + esc(initials(ME.n)) + '</span><div><p class="eyebrow role">You</p><h1>' + esc(ME.n) + '</h1></div></div>';
  const home = ME.home && ME.home[0];
  if (ME.c) head += '<p class="dos-sub">' + esc(ME.c) + (home ? ' · home ' + esc(lowerFirst(span(0, home[2], '', home[3]))) : '') + '</p>';
  head += '<figure class="thread" role="img" aria-label="People in touch each year">' + barsSvg(YEARS.map(y => yearStat[y].people)) +
    '<div class="thread-axis" aria-hidden="true">' + YEARS.map((y, k) => '<span style="left:' + ((k + 0.5) / YEARS.length * 100).toFixed(2) + '%">' + y + '</span>').join('') + '</div></figure>' +
    '<p class="asof">People you were in touch with, year by year.</p>';
  head += '<dl class="tri"><div><dd>' + P.length + '</dd><dt>People</dt></div><div><dd>' + active + '</dd><dt>Still in touch</dt></div></dl></header>';
  const ly = ME.b.filter(s => s[0] === 'y');
  const lately = ly.length ? '<div class="prose">' + ly.map(s => '<p>' + esc(s[2]) + '</p>').join('') + '</div><p class="asof">As of ' + esc(D.st.asof) + '</p>' : '';
  const closest = '<div class="rows">' + foldRows(P.slice(0, 24).map(p => personRow(p.i)), 10, 'closest people') + '</div>';
  const marks = ME.ms.length ? '<ol class="tl">' + ME.ms.slice().sort((a, b) => a[0] < b[0] ? 1 : -1).map(m => '<li><time>' + esc(fmtYM(m[0])) + (m[1] ? ' · ' + esc(m[1]) : '') + '</time><p>' + esc(m[2]) + '</p></li>').join('') + '</ol>' : '';
  const vis = ME.vis.length ? foldRows(ME.vis.map(v => factRow([0, 'Visited', v[0], 0, v[2], v[3], 0, v[1], -1].concat(v[4] >= 0 ? [v[4]] : []))), 8, 'places') : '';
  const notes = ME.b.filter(s => s[0] === 'o').map(s => '<p class="plainline"><b>' + esc(s[1]) + '</b>' + esc(s[1] === 'Birthday' ? s[2].replace(/\s*\(\d{2}-\d{2}\)/, '').replace(/\.$/, '') : s[2]) + '</p>').join('');
  return sectioned(head, [
    ['s-story', 'Story', storyHtml(ME.b), 'Your story'],
    ['s-lately', 'Lately', lately, 'Lately'],
    ['s-people', 'People', closest, 'Closest to you'],
    ['s-years', 'Milestones', marks, 'Milestones'],
    ['s-places', 'Places', vis, 'Places you return to'],
    ['s-details', 'Notes', notes, 'Good to know'],
  ]);
}

function renderCircle(k) {
  const c = C[k], m = c.m.map(i => P[i]).sort((u, v) => v.cb - u.cb), active = m.filter(p => !isQuiet(p)).length;
  const firsts = m.filter(p => p.fm >= 0).map(p => p.fm).sort((a, b) => a - b);
  const focus = circleFocus(c, k);
  let head = '<header><p class="eyebrow role">Circle</p><h1>' + esc(c.n) + '</h1>' +
    (focus ? '<p class="dos-sub" style="font-weight:500;color:var(--ink)">' + esc(focus) + '</p>' : '') +
    '<p class="dos-sub">' + plural(m.length, 'person', 'people') + ' · ' + active + ' in touch this past year' +
    (firsts.length ? ' · first noted ' + ymOf(firsts[0])[0] : '') + '</p>';
  const bins = [];
  for (let q = 0; q < NM / 3; q++) { let n = 0; m.forEach(p => { if (p.pres[q * 3] || p.pres[q * 3 + 1] || p.pres[q * 3 + 2]) n++; }); bins.push(n); }
  head += '<figure class="thread" role="img" aria-label="How many of this circle you were in touch with, quarter by quarter">' + barsSvg(bins) + yearAxis() + '</figure><p class="asof">How many of them you were in touch with, quarter by quarter.</p>';
  head += '<div class="dos-actions"><button class="btn" data-act="hl" data-v="c' + k + '">Show on the dial</button></div></header>';
  const members = '<div class="rows">' + foldRows(m.map(p => personRow(p.i)), 14, 'people') + '</div>';
  const bridges = c.br.length ? '<div class="rows">' + c.br.filter(b => C[b[1]]).map(b => personRow(b[0], 'Also part of ' + C[b[1]].n, true)).join('') + '</div>' : '';
  const tags = c.tg.length ? '<p class="plainline">' + esc(c.tg.join(' · ')) + '</p>' : '';
  return sectioned(head, [
    ['s-people', 'People', members, 'In this circle'],
    ['s-bridges', 'Links', bridges, 'Links to other circles'],
    ['s-details', 'Overlaps', tags, 'Overlaps with'],
  ]);
}

/* ---------- a card for a place, a school, a workplace, a group, an interest: what it is, and every tie it has */
const entMark = kind => '<span class="ent-mark" aria-hidden="true"><svg viewBox="-12 -12 24 24">' + glyph(kind, 7.2) + '</svg></span>';
const NOW_LAB = ['Here now', 'There now', 'Here now', 'Part of it now', 'Enjoy it now'];
function tieWhen(t) {
  if (t.g === 'visit') { const L = fmtYM(t.l), F = fmtYM(t.f); return L ? 'Last visited ' + L : F ? 'Visited ' + F : ''; }
  return span(t.st, t.f, t.l, t.fl);
}
/* one tie: the person, what they are to you, and the dates the record supports for this tie */
function tieRow(t, standing) {
  const p = P[t.who], when = tieWhen(t);
  return '<button class="row tie" data-open="p' + t.who + '">' + avatar(p) + '<span class="row-main"><b>' + esc(p.n) + '</b><i>' + esc(p.q + (t.also ? ' · also ' + lowerFirst(t.also) : '')) + '</i></span>' +
    (when ? '<span class="row-when' + (standing ? ' then' : '') + '">' + esc(when) + '</span>' : '') + '</button>';
}
/* first and last date among the ties that last (homes, work, study, membership), or among visits when there is nothing else */
function tieRange(ent) {
  let lasting = ent.ties.filter(t => t.g !== 'visit' && t.g !== 'plan' && (t.f || t.l));
  if (!lasting.length) lasting = ent.ties.filter(t => t.f || t.l);
  const dates = lasting.map(t => t.f || t.l).concat(lasting.map(t => t.l || t.f)).sort();
  if (!dates.length) return '';
  const F = fmtYM(dates[0]), L = fmtYM(dates[dates.length - 1]);
  return F === L ? 'On record ' + F : 'On record ' + F + ' – ' + L;
}
function renderEntity(ent) {
  const kind = ent.kind, total = ent.ties.length, known = ent.ties.filter(t => typeof t.who === 'number');
  let head = '<header><div class="dos-id">' + entMark(kind) + '<div><p class="eyebrow role">' + esc(ent.badge) + '</p><h1>' + esc(ent.name) + '</h1></div></div>';
  if (ent.me) head += '<p class="dos-sub mine">' + esc(tieText(ent.me)) + '</p>';
  const short = ent.bio && ent.bio.length < 60 ? ent.bio.replace(/\.$/, '') : '';
  const bits = [short, ent.within ? 'In the ' + ent.within + ' area' : '', tieRange(ent)].filter(Boolean);
  if (bits.length) head += '<p class="dos-sub">' + esc(bits.join(' · ')) + '</p>';
  /* the ties at a glance, by standing: for a place who is here now, who was before, who passed through; otherwise everyone, who is there now, who was earlier */
  const passing = ent.ties.filter(t => t.g === 'visit' || t.g === 'plan').length;
  const cells = kind === 0 ? [[ent.nowN, 'Here now'], [total - ent.nowN - passing, 'Before'], [passing, 'Visited']] : [[total, total === 1 ? 'Person' : 'People'], [ent.nowN, NOW_LAB[kind]], [total - ent.nowN, 'Earlier']];
  head += '<dl class="tri">' + cells.map(c => '<div><dd>' + c[0] + '</dd><dt>' + c[1] + '</dt></div>').join('') + '</dl>';
  let acts = '';
  if (ent.x && ent.x.mp != null && X[ent.x.mp]) acts += '<button class="btn" data-open="x' + ent.x.mp + '">Part of ' + esc(X[ent.x.mp].n) + '</button>';
  if (S.view !== 'dial') acts += '<button class="btn" data-act="tosel" data-v="' + ent.key + '">Show on the dial</button>';
  if (acts) head += '<div class="dos-actions">' + acts + '</div>';
  head += '</header>';

  let about = '';
  if (ent.bio && !short) {   /* its opening sentence, and the rest one tap away, so the ties are never far down */
    const cut = ent.bio.search(/[.!?](?=\s+[A-Z“"])/), first = cut > 30 && cut < 230 ? ent.bio.slice(0, cut + 1) : '', rest = first ? ent.bio.slice(cut + 1).trim() : ent.bio;
    about = (first ? '<p class="lead">' + esc(first) + '</p>' : '') + (!rest ? '' : !first ? '<div class="prose">' + paras(rest) + '</div>' : '<div class="prose morebox" hidden>' + paras(rest) + '</div><button class="more narr-more" data-act="more">Keep reading</button>');
  }
  let who = '';
  Ent.GROUPS[kind].forEach(g => {
    const rows = ent.ties.filter(t => t.g === g[0]);
    if (!rows.length) return;
    const mine = rows.filter(t => typeof t.who === 'number').sort((a, b) => a.who - b.who), names = rows.filter(t => typeof t.who !== 'number').map(t => t.who);
    who += '<p class="tie-h" data-g="' + g[0] + '"><i class="' + (g[2] ? 'then' : 'now') + '" aria-hidden="true"></i>' + g[1] + '<small>' + rows.length + '</small></p>';
    if (mine.length) who += '<div class="rows">' + foldRows(mine.map(t => tieRow(t, g[2])), 6, 'people') + '</div>';
    /* people the record names here who have no page of their own are listed plainly: nothing to tap, so nothing dressed as a button */
    if (names.length) who += '<p class="plainline also"><b>' + (mine.length ? 'Also on record' : 'On record') + '</b>' + esc(names.slice(0, 18).join(', ')) + (names.length > 18 ? ', and ' + (names.length - 18) + ' more' : '') + '</p>';
  });
  if (!who) who = '<p class="ro-empty">No one else is tied to this on record' + (ent.me ? ': it is yours alone.' : '.') + '</p>';
  if (known.length >= 3) {
    const bins = [];
    for (let q = 0; q < NM / 3; q++) { let n = 0; known.forEach(t => { const p = P[t.who]; if (p.pres[q * 3] || p.pres[q * 3 + 1] || p.pres[q * 3 + 2]) n++; }); bins.push(n); }
    who += '<figure class="thread ent-fig" role="img" aria-label="How many of the people tied to this you were in touch with, quarter by quarter">' + barsSvg(bins) + yearAxis() + '</figure><p class="asof">How many of these ' + known.length + ' people you were in touch with, quarter by quarter.</p>';
  }
  const near = ent.x && ent.x.ch ? '<p class="plainline">' + esc(ent.x.ch.join(' · ')) + '</p>' : '';
  return sectioned(head, [
    ['s-story', 'About', about, kind === 0 ? 'About this place' : 'About'],
    ['s-people', 'People', who, 'Everyone connected <small>' + total + '</small>'],
    ['s-details', 'Nearby', near, 'Neighborhoods and nearby'],
  ]);
}

/* the name of a card, for the way back */
function titleOf(key) {
  const at = String(key || '').split('@')[0], k = at[0], i = parseInt(at.slice(1), 10);
  if (at === 'me') return 'You';
  if (k === 'p' && P[i]) return P[i].short;
  if (k === 'c' && C[i]) return C[i].n;
  if (k === 'y') return String(i);
  if (k === 'm' && i >= 0 && i < NM) return fmtM(i);
  if ((k === 'x' && X[i]) || (k === 'n' && N[i])) { const n = Ent.get({k, i}); return n.kind === 0 ? shortPlace(n.name) : n.name; }
  return '';
}

function renderPane() {
  const s = S.sel, key = s ? S.view + '|' + selKey(s) : '';
  /* the way back says where it leads: the card this one was opened from */
  const from = S.pd > 1 ? titleOf(curHistState().prev) : '';
  $('#paneBack').style.visibility = S.pd > 1 ? 'visible' : 'hidden';
  $('#paneBack').setAttribute('aria-label', from ? 'Back to ' + from : 'Back');
  $('#paneBackLbl').textContent = from ? clip(from, 20) : '';
  if (key === paneKey) return;
  paneKey = key;
  if (!s) return;
  let h = '', title = '', steps = '';
  if (s.k === 'p') { h = renderPerson(s.i); title = P[s.i].n; }
  else if (s.k === 'me') { h = renderMe(); title = ME.n; }
  else if (s.k === 'c') { h = renderCircle(s.i); title = C[s.i].n; }
  else if (s.k === 'x' || s.k === 'n') { const ent = Ent.get(s); h = renderEntity(ent); title = ent.name; if (S.view === 'places' && s.k === 'x') Places.reveal(s.i); }
  else if (s.k === 'y') { h = renderYear(s.i); steps = stepNav('ystep', s.i > YEARS[0] ? String(s.i - 1) : '', String(s.i), s.i < YEARS[YEARS.length - 1] ? String(s.i + 1) : ''); }
  else if (s.k === 'm') { h = renderMonth(s.i); steps = stepNav('mstep', s.i > 0 ? fmtM(s.i - 1) : '', fmtM(s.i), s.i < NOW ? fmtM(s.i + 1) : ''); }
  paneBody.innerHTML = h;
  paneBody.scrollTop = 0;
  pane.classList.remove('scrolled');
  const mem = paneMem.get(depth);
  if (mem && mem.key === key) {   /* come back to: unfolded as it was left, at the line it was left on */
    $$('.morebox', paneBody).forEach((box, n) => { if (mem.open[n] && box.hidden) { box.hidden = false; const btn = box.nextElementSibling; if (btn && btn.classList.contains('more')) btn.remove(); } });
    paneBody.scrollTop = mem.top;
    pane.classList.toggle('scrolled', mem.top > 96);
  }
  const ttl = $('#paneTtl');
  ttl.classList.toggle('steps', !!steps);   /* a month or a year: the bar carries the way to the ones either side */
  if (steps) ttl.innerHTML = steps; else ttl.textContent = title;
  spyPane();
}
let spyQueued = false;
function spyPane() {
  spyQueued = false;
  const tabs = $$('.dos-nav button', paneBody);
  if (!tabs.length) return;
  const line = paneBody.getBoundingClientRect().top + 96;
  let cur = tabs[0].dataset.to;
  tabs.forEach(b => { const sec = paneBody.querySelector('#' + b.dataset.to); if (sec && sec.getBoundingClientRect().top <= line) cur = b.dataset.to; });
  if (paneBody.scrollTop > 0 && paneBody.scrollTop + paneBody.clientHeight >= paneBody.scrollHeight - 2) cur = tabs[tabs.length - 1].dataset.to;
  tabs.forEach(b => { if (b.dataset.to === cur) b.setAttribute('aria-current', 'true'); else b.removeAttribute('aria-current'); });
}
paneBody.addEventListener('scroll', () => {
  pane.classList.toggle('scrolled', paneBody.scrollTop > 96);
  if (!spyQueued) { spyQueued = true; requestAnimationFrame(spyPane); }
}, {passive: true});

/* the bars in a person's page: a touch, a slide or a passing pointer reads the month under it */
(() => {
  let held = null;
  const plotOf = e => e.target && e.target.closest ? e.target.closest('.thread-plot') : null;
  paneBody.addEventListener('pointerdown', e => {
    const pl = plotOf(e);
    if (!pl) return;
    held = pl;
    if (e.pointerType === 'touch') { try { pl.setPointerCapture(e.pointerId); } catch (err) { /* synthetic pointer */ } }
    inspectThread(pl, e.clientX);
  });
  paneBody.addEventListener('pointermove', e => { const pl = held || (e.pointerType !== 'touch' ? plotOf(e) : null); if (pl && pl.isConnected) inspectThread(pl, e.clientX); });
  const end = () => { held = null; };
  paneBody.addEventListener('pointerup', end);
  paneBody.addEventListener('pointercancel', end);
})();

/* sheet: drag the bar to dismiss or resize, tall layouts only */
(() => {
  const bar = $('#paneBar');
  let d = null;
  bar.addEventListener('pointerdown', e => {
    if (isWide() || e.target.closest('button')) return;
    d = {id: e.pointerId, y: e.clientY, dy: 0};
    try { bar.setPointerCapture(e.pointerId); } catch (err) { /* synthetic pointer */ }
  });
  bar.addEventListener('pointermove', e => {
    if (!d || e.pointerId !== d.id) return;
    d.dy = e.clientY - d.y;
    pane.style.transition = 'none';
    pane.style.transform = 'translateY(' + Math.max(0, d.dy) + 'px)';
  });
  const end = e => {
    if (!d || e.pointerId !== d.id) return;
    const dy = d.dy; d = null;
    pane.style.transition = ''; pane.style.transform = '';
    const canGrow = S.view === 'dial';
    if (dy > 110) { if (canGrow && paneFull) ACT.grow(); else closePane(); }
    else if (dy < -60 && canGrow && !paneFull) ACT.grow();
  };
  bar.addEventListener('pointerup', end);
  bar.addEventListener('pointercancel', end);
})();

/* ---------- search everything */
const Search = (() => {
  const box = $('#search'), q = $('#searchQ'), out = $('#searchOut');
  let back = null, things = null;
  function run() {
    const toks = q.value.toLowerCase().split(/\s+/).filter(Boolean);
    let h = '';
    if (!toks.length) {
      h = '<div class="ghead"><span>Closest to you</span></div>' + P.slice(0, 6).map(p => personRow(p.i)).join('');
    } else {
      const full = toks.join(' ');
      const ppl = P.filter(p => toks.every(t => p.key.includes(t))).sort((a, b) => (b.n.toLowerCase().indexOf(full) === 0) - (a.n.toLowerCase().indexOf(full) === 0) || b.cb - a.cb).slice(0, 8);
      /* every place, school, workplace, group and interest, with or without a page in Places; a card opens on the dial */
      if (!things) things = X.map((x, i) => ({n: x.n, low: x.n.toLowerCase(), key: 'x' + i, tp: x.tp})).concat(N.map((n, j) => n[2] < 0 ? {n: n[1], low: n[1].toLowerCase(), key: 'n' + j, tp: n[5].length} : null).filter(Boolean));
      const plc = things.filter(o => toks.every(t => o.low.includes(t))).sort((a, b) => (b.low.indexOf(full) === 0) - (a.low.indexOf(full) === 0) || b.tp - a.tp).slice(0, 8);
      const cir = C.map((c, i) => ({c, i, f: circleFocus(c, i)})).filter(o => toks.every(t => (o.c.n + ' ' + o.f).toLowerCase().includes(t))).slice(0, 4);
      if (ppl.length) h += '<div class="ghead"><span>People</span></div>' + ppl.map(p => personRow(p.i)).join('');
      if (plc.length) h += '<div class="ghead"><span>Places, schools, work, groups and interests</span></div>' + plc.map(o => { const ent = Ent.get({k: o.key[0], i: +o.key.slice(1)}); return '<button class="row" data-open="' + o.key + '"><span class="row-main"><b>' + esc(o.n) + '</b><i>' + esc(ent.badge) + '</i></span><span class="row-count">' + ent.ties.length + '</span></button>'; }).join('');
      if (cir.length) h += '<div class="ghead"><span>Circles</span></div>' + cir.map(o => '<button class="row" data-open="c' + o.i + '"><span class="row-main"><b>' + esc(o.c.n) + '</b><i>' + esc((o.f ? o.f + ' · ' : '') + plural(o.c.m.length, 'person', 'people')) + '</i></span></button>').join('');
      if (!h) h = '<p class="list-empty">Nothing found for “' + esc(q.value.trim()) + '”. Try a first name, a city, a school or a group.</p>';
    }
    out.innerHTML = h;
    out.scrollTop = 0;
  }
  q.addEventListener('input', run);
  q.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.isComposing) { const first = out.querySelector('button'); if (first) first.click(); } });
  box.addEventListener('click', e => { if (e.target === box) close(); });
  function close() { if (!box.classList.contains('open')) return; box.classList.remove('open'); q.blur(); if (back && back.focus) back.focus(); }
  return {
    open() { back = document.activeElement; box.classList.add('open'); q.value = ''; run(); setTimeout(() => q.focus(), 40); },
    close,
    get isOpen() { return box.classList.contains('open'); },
  };
})();

/* ---------- theme */
function paintTheme() {
  const dark = document.documentElement.getAttribute('data-theme') !== 'light';
  $('#themeLbl').textContent = dark ? 'Light' : 'Dark';
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', dark ? '#171a18' : '#fff9ef');
}

/* ---------- actions */
const ACT = {
  search: () => Search.open(),
  'search-close': () => Search.close(),
  theme: () => {
    const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', next);
    try { localStorage.setItem('decade-theme', next); } catch (err) { /* private mode */ }
    paintTheme(); Dial.resize();
  },
  replay: () => Dial.replay(),
  yback: () => Dial.step(-1),
  yfwd: () => Dial.step(1),
  now: () => Dial.now(),
  unmove: () => Dial.unmove(),
  close: () => closePane(),
  back: () => { if (S.pd > 1) histBack(); else closePane(); },
  grow: () => { paneFull = !paneFull; pane.classList.toggle('full', paneFull); scrim.classList.toggle('full', paneFull); },
  more: t => { const box = t.previousElementSibling; if (box) box.hidden = false; t.remove(); },
  jump: t => {
    const section = paneBody.querySelector('#' + t.dataset.to);
    if (!section) return;
    if (section.id === 's-timeline') section.querySelector('details').open = true;
    section.scrollIntoView({behavior: reduced() ? 'auto' : 'smooth', block: 'start'});
  },
  todial: t => go('dial', '', {k: 'p', i: +t.dataset.i}),
  hl: t => { Dial.highlight(t.dataset.v); go('dial', '', null); },
  yr: t => { go('years', t.dataset.y, S.sel, true); Years.show(t.dataset.y, true); },
  role: t => People.setRole(t.dataset.v),
  kind: t => Places.setKind(+t.dataset.v),
  mstep: t => stepSel('m', +t.dataset.d, 0, NOW, t),
  ystep: t => stepSel('y', +t.dataset.d, YEARS[0], YEARS[YEARS.length - 1], t),
  tosel: t => go('dial', '', {k: t.dataset.v[0], i: +t.dataset.v.slice(1)}),
};
/* the month or year either side of the one that is open, in the same sheet; the arrow that was pressed keeps the focus */
function stepSel(k, d, lo, hi, t) {
  const s = S.sel;
  if (!s || s.k !== k || s.i + d < lo || s.i + d > hi) return;
  const keep = document.activeElement === t;
  go(S.view, S.arg, {k, i: s.i + d}, true);
  const b = keep ? pane.querySelector('[data-act="' + k + 'step"][data-d="' + d + '"]') || pane.querySelector('[data-act="' + k + 'step"]') : null;
  if (b) b.focus({preventScroll: true});
}
document.addEventListener('click', e => {
  const t = e.target.closest('[data-open],[data-nav],[data-go],[data-act]');
  if (!t || t.disabled) return;
  tapEl = t;
  const inSearch = !!t.closest('#search');
  if (t.dataset.open) {
    if (inSearch) Search.close();
    const v = t.dataset.open;
    openSel(v === 'me' ? {k: 'me', i: 0} : {k: v[0], i: +v.slice(1)});
  } else if (t.dataset.nav) {
    nav(t.dataset.nav);
  } else if (t.dataset.go) {
    if (inSearch) Search.close();
    const parts = t.dataset.go.split('/');
    go(parts[0], parts.slice(1).join('/'), null);
  } else if (ACT[t.dataset.act]) {
    ACT[t.dataset.act](t, e);
  }
});
document.addEventListener('keydown', e => {
  const typing = /^(INPUT|SELECT|TEXTAREA)$/.test((e.target.tagName || ''));
  if (e.key === 'Escape') {
    if (Search.isOpen) Search.close();
    else if (S.view === 'dial' && Dial.letGo()) { /* one step back: a card opened beside a person closes first, leaving the person */ }
    else if (S.sel && !(isWide() && LISTV.includes(S.view))) closePane();
    return;
  }
  if ((e.key === '/' && !typing) || (e.key === 'k' && (e.metaKey || e.ctrlKey))) { e.preventDefault(); Search.open(); return; }
  if (typing || Search.isOpen || S.view !== 'dial') return;
  if (e.key === 'ArrowLeft') { e.preventDefault(); Dial.nudge(e.shiftKey ? -12 : -1); }
  if (e.key === 'ArrowRight') { e.preventDefault(); Dial.nudge(e.shiftKey ? 12 : 1); }
  if (e.key === 'Enter' && !(e.target.closest && e.target.closest('button, a, summary'))) { e.preventDefault(); openSel(e.shiftKey ? {k: 'y', i: ymOf(Dial.month)[0]} : {k: 'm', i: Dial.month}); }   /* the month under the hand; with Shift, its year */
});
document.addEventListener('touchstart', () => {}, {passive: true});
let resizeT = 0;
window.addEventListener('resize', () => {
  clearTimeout(resizeT);
  resizeT = setTimeout(() => {
    if (!isWide() && autoSel && S.sel && LISTV.includes(S.view)) { delete lastSel[S.view]; go(S.view, S.arg, null, true); }
    else if (isWide() && !S.sel && LISTV.includes(S.view)) apply();
    Dial.resize();
  }, 125);
});

/* ---------- optional observed text volume */
if (textHeat) {
  $('#textHeat').hidden = false;
  const track = $('#textHeatTrack');
  track.classList.toggle('dense', textHeat.levels.length > 180);
  track.innerHTML = textHeat.levels.map(n => '<i class="' + (n === null ? 'unknown' : 'l' + n) + '"></i>').join('');
  const slider = $('#textHeatSlider');
  slider.max = NOW;
  slider.addEventListener('input', () => Dial.nudge(Number(slider.value) - Dial.month));
}

/* ---------- start */
$('#railMe').textContent = initials(ME.n);
paintTheme();
setHist({i: 0, pd: parseHash().sel ? 1 : 0}, location.hash || '#dial', true);
apply(true);
/* public hooks: an embedding viewer (and tests) can read the page's state and drive it */
window.__decade = {S, go, Dial, Ent, card: s => renderEntity(Ent.get(canon(s))), ready: true};
})();
'''


_SLOT = re.compile("__TITLE__|__CSS__|__DATA__|__JS__")


def embed(value) -> str:
    """JSON for a JavaScript literal inside a <script>: it cannot end the element ("</"), open an HTML comment ("<!--") or break a line."""
    return (
        json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        .replace("</", "<\\/")
        .replace("<!--", "<\\!--")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def build_page(data: dict, title: str) -> str:
    """The whole document. Every slot is filled in one pass, so text that spells another slot's marker is never filled again."""
    slots = {
        "__TITLE__": html.escape(title, quote=True),
        "__CSS__": CSS,
        "__DATA__": embed(data),
        "__JS__": JS_CORE + JS_VIEWS,
    }
    return "<!doctype html>" + CSP_META + _SLOT.sub(lambda m: slots[m[0]], HTML)
