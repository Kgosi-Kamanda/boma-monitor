/** Styles and behaviour for the report. Everything is inline so one file can be opened, mailed or printed. */
export const CSS = `
  :root { color-scheme: light dark;
    --bg:#eef2f0; --panel:#fff; --ink:#14211e; --soft:#53645f; --line:#d5deda; --well:#f3f6f5;
    --red:#b3261e; --amber:#8a5700; --info:#3c5f7d; --ok:#1c6b49;
    --night:#10201d; --night-ink:#f2f6f4; --night-soft:#a9bdb6; --night-line:#2b423c;
    --post:#7fb69d; --ember:#ff7a59; --sun:#f3b73e; --sky:#9cc3e0; }
  @media (prefers-color-scheme: dark) { :root {
    --bg:#0b1614; --panel:#13221f; --ink:#e9f0ed; --soft:#9fb2ab; --line:#263a35; --well:#0f1c19;
    --red:#ff8a75; --amber:#f3b73e; --info:#9cc3e0; --ok:#7fcfa8; --night:#13241f; } }
  * { box-sizing:border-box; }
  [hidden] { display:none !important; }
  body { margin:0; background:var(--bg); color:var(--ink); font:16px/1.55 "Avenir Next", Avenir, "Segoe UI Variable Text", "Segoe UI", Roboto, "Helvetica Neue", sans-serif; }
  main { max-width:1080px; margin:0 auto; padding:24px 24px 72px; }
  a { color:inherit; text-underline-offset:3px; }
  code, pre { font-family:ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:.84em; }
  code { overflow-wrap:anywhere; }
  .soft { color:var(--soft); } .small { font-size:14px; }
  :focus-visible { outline:3px solid var(--sun); outline-offset:2px; }

  .hero { background:var(--night); color:var(--night-ink); border-radius:20px; padding:32px 36px; display:grid; grid-template-columns:minmax(0,1fr) 300px; gap:16px 40px; align-items:center; }
  .hero.plain { grid-template-columns:1fr; }
  .brand { font-weight:600; margin:0 0 28px; color:var(--night-soft); font-size:15px; }
  .brand b { color:var(--night-ink); font-size:18px; margin-right:10px; }
  h1 { font-size:clamp(34px, 5.2vw, 54px); line-height:1.04; letter-spacing:-.025em; font-weight:700; margin:0 0 14px; text-wrap:balance; }
  .hero .lead { font-size:18px; color:var(--night-soft); margin:0; max-width:38ch; }
  .notice { margin:0 0 14px; font-size:14px; color:var(--soft); }
  .fence { margin:0; text-align:center; }
  .fence svg { width:100%; height:auto; display:block; }
  .fence line { stroke:var(--post); stroke-width:3.2; stroke-linecap:round; }
  .fence line.none { stroke:var(--night-line); }
  .fence line.down { stroke:var(--ember); stroke-width:5; }
  .fence text { fill:var(--night-ink); font-weight:700; font-size:32px; letter-spacing:-.02em; }
  .fence text.sub { fill:var(--night-soft); font-weight:500; font-size:12.5px; letter-spacing:0; }
  .fence figcaption { font-size:13px; line-height:1.45; color:var(--night-soft); margin-top:10px; }

  h2 { font-size:22px; letter-spacing:-.015em; margin:48px 0 14px; }
  h3 { font-size:16px; margin:28px 0 8px; display:flex; align-items:center; gap:10px; }
  .mark { width:11px; height:11px; flex:none; background:var(--info); border-radius:50%; }
  .mark.red { background:var(--red); border-radius:2px; transform:rotate(45deg); } .mark.amber { background:var(--amber); border-radius:2px; }
  h3 .n { color:var(--soft); font-weight:500; }

  .tools { display:flex; flex-wrap:wrap; gap:8px; align-items:center; }
  .tools button, .tools select, .copy { font:inherit; font-size:15px; color:var(--ink); background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:8px 14px; min-height:42px; cursor:pointer; }
  .tools button:hover, .tools select:hover, .copy:hover { border-color:var(--ink); }
  .tools button[aria-pressed=true] { background:var(--ink); color:var(--bg); border-color:var(--ink); }
  .tools button b { margin-right:4px; }
  .tools .end { margin-left:auto; }

  .list, .panel { background:var(--panel); border:1px solid var(--line); border-radius:14px; overflow:hidden; }
  .item + .item { border-top:1px solid var(--line); }
  .item summary { list-style:none; cursor:pointer; display:grid; grid-template-columns:minmax(0,1fr) auto 14px; gap:4px 16px; align-items:center; padding:14px 18px; }
  .item summary::-webkit-details-marker { display:none; }
  .item summary:hover { background:var(--well); }
  .item summary::after { content:""; width:8px; height:8px; border:solid var(--soft); border-width:0 2px 2px 0; transform:rotate(45deg) translate(-2px,-2px); }
  .item[open] summary::after { transform:rotate(225deg) translate(-2px,-2px); }
  .item .title { font-weight:600; overflow-wrap:anywhere; }
  .item .who { color:var(--soft); font-size:14px; white-space:nowrap; }
  .new { font-size:13px; font-weight:600; color:var(--red); margin-left:8px; white-space:nowrap; }
  .body { padding:0 18px 18px; max-width:78ch; }
  .body p { margin:0 0 8px; } .body ul { margin:4px 0 10px; padding-left:20px; }
  .fix { margin-top:12px; background:var(--well); border:1px solid var(--line); border-radius:10px; padding:12px 14px; display:grid; grid-template-columns:minmax(0,1fr) auto; gap:4px 12px; align-items:start; }
  .fix strong { font-size:14px; } .fix pre { grid-column:1; margin:0; white-space:pre-wrap; overflow-wrap:anywhere; line-height:1.6; }
  .copy { grid-column:2; grid-row:1 / span 2; font-size:14px; min-height:36px; padding:5px 12px; }
  .body .more { margin:14px 0 0; font-size:13.5px; color:var(--soft); }
  .none-left, .clear { padding:20px; color:var(--soft); margin:12px 0 0; }

  .scroll { overflow-x:auto; }
  table { width:100%; border-collapse:collapse; font-size:15px; font-variant-numeric:tabular-nums; }
  th, td { text-align:left; padding:12px 18px; vertical-align:top; }
  tr + tr td, tbody tr:first-child td { border-top:1px solid var(--line); }
  th { font-size:14px; font-weight:500; color:var(--soft); }
  td.ok { color:var(--ok); } td.red { color:var(--red); font-weight:700; } td.amber { color:var(--amber); font-weight:700; }
  td .soft { font-size:14px; } td a { font-weight:600; }
  td.muted { color:var(--soft); }
  .strip { display:flex; gap:2px; margin-top:8px; width:220px; max-width:100%; }
  .strip i { flex:1; height:14px; border-radius:1px; background:var(--line); }
  .strip i.up { background:var(--ok); opacity:.7; } .strip i.down { background:var(--red); }
  .tag { font-size:13px; font-weight:600; color:var(--soft); margin-left:6px; white-space:nowrap; } .tag.red { color:var(--red); } .tag.amber { color:var(--amber); }
  footer { margin-top:48px; color:var(--soft); font-size:14px; max-width:78ch; }

  @media (max-width:760px) {
    main { padding:12px 12px 48px; }
    .hero { grid-template-columns:1fr; padding:24px 20px; border-radius:16px; } .fence { max-width:290px; margin:12px auto 0; }
    .item summary { grid-template-columns:minmax(0,1fr) 14px; } .item .who { grid-row:2; grid-column:1; white-space:normal; }
    .tools .end { margin-left:0; }
    .sites thead { position:absolute; clip-path:inset(50%); } .sites tr { display:grid; grid-template-columns:repeat(3, 1fr); padding:14px 16px; gap:12px; } .sites tr + tr { border-top:1px solid var(--line); }
    .sites td { padding:0; border:0 !important; } .sites td:first-child { grid-column:1 / -1; } .strip { width:100%; }
    .sites td[data-label]::before { content:attr(data-label); display:block; font-size:13px; font-weight:500; color:var(--soft); }
  }
  @media (prefers-reduced-motion:no-preference) {
    .ring { animation:raise .7s ease-out both; transform-origin:150px 150px; } @keyframes raise { from { opacity:0; transform:scale(.94); } }
  }
  @page { size:A4; margin:16mm; }
  @media print {
    :root { --bg:#fff; --panel:#fff; --ink:#000; --soft:#444; --line:#bbb; --well:#f5f5f5; --red:#b3261e; --amber:#8a5700; --info:#3c5f7d; --ok:#1c6b49; }
    body { font-size:9.5pt; } main { padding:0; max-width:none; } .body { max-width:none; }
    .hero { grid-template-columns:minmax(0,1fr) 190px; padding:20px 24px; } h1 { font-size:26pt; } .hero .lead { font-size:11pt; } .ring { animation:none; opacity:1; }
    .scroll { overflow:visible; } table { font-size:8.5pt; } th, td .soft { font-size:8pt; } .strip { width:150px; } .item summary::after { display:none; } .tools, .copy { display:none; }
    .hero, .mark, .strip i { print-color-adjust:exact; -webkit-print-color-adjust:exact; } .item, tr { break-inside:avoid; } h2, h3 { break-after:avoid; } th, td { padding:6px 8px; }
  }
`;

export const SCRIPT = `
  const $ = (s) => [...document.querySelectorAll(s)];
  const items = $('.findings .item'), chips = $('[data-filter]'), client = document.querySelector('#client'), all = document.querySelector('#expand');
  let sev = 'all';
  function show() {
    for (const c of chips) c.setAttribute('aria-pressed', String(c.dataset.filter === sev));
    for (const i of items) i.hidden = (sev !== 'all' && i.dataset.sev !== sev) || (!!client?.value && i.dataset.client !== client.value);
    for (const g of $('.findings .group')) g.hidden = !g.querySelector('.item:not([hidden])');
    const none = document.querySelector('.none-left');
    if (none) none.hidden = items.some((i) => !i.hidden);
    label();
  }
  const seen = () => items.filter((i) => !i.hidden);
  function label() { if (all) all.textContent = seen().length && seen().every((i) => i.open) ? 'Close all' : 'Open all'; }
  for (const c of chips) c.addEventListener('click', () => { sev = c.dataset.filter; show(); });
  client?.addEventListener('change', show);
  all?.addEventListener('click', () => { const open = all.textContent === 'Open all'; for (const i of seen()) i.open = open; label(); });
  for (const i of items) i.addEventListener('toggle', label);
  if (navigator.clipboard) for (const b of $('.copy')) {
    b.hidden = false;
    b.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(b.parentElement.querySelector('pre').textContent); b.textContent = 'Copied'; }
      catch { b.textContent = "Couldn't copy"; }
      setTimeout(() => { b.textContent = 'Copy'; }, 1600);
    });
  }
  // Paper can't be clicked, so print with everything open, then put it back.
  let was = [];
  addEventListener('beforeprint', () => { was = items.map((i) => i.open); for (const i of items) i.open = true; });
  addEventListener('afterprint', () => items.forEach((i, n) => { i.open = was[n]; }));
  for (const t of $('.tools')) t.hidden = false;
  show();
`;
