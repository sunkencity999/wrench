/* wrench live demo — answers the dashboard's API calls from a snapshot.
   The pages beside this file are the real wrench dashboard, unmodified apart
   from link targets. This script stands in for the server: every fetch() to
   /api/... is answered from data.js (a fictional machine and fleet made by
   scripts/demo_seed.py). Nothing is sent anywhere and nothing is saved.
   Built by scripts/build_demo.py — edit this file there, not in docs/demo. */
(function () {
  'use strict';
  var D = window.__DEMO, api = D.api, T = D.captured;

  // Keep "4m ago" true forever: move every timestamp by the time since capture.
  function fresh(v) {
    if (typeof v === 'number') return (v > T - 4e7 && v < T + 4e7) ? v + (Date.now() / 1000 - T) : v;
    if (Array.isArray(v)) return v.map(fresh);
    if (v && typeof v === 'object') { var o = {}; for (var k in v) o[k] = fresh(v[k]); return o; }
    return v;
  }

  window.__demoUrl = function (u) {
    u = String(u);
    if (u === '/') return './';
    if (u.indexOf('/fleet') === 0) return 'fleet.html' + u.slice(6);
    if (u.indexOf('/login') === 0) return './';
    return u;
  };

  var CHAT = [
    [/var|disk|fill|space|full|wal|postgres/i, 3, 9140,
      "/var fills first: 88% used and growing about 0.7% a day, so it crosses 95% in roughly six days.\n\n" +
      "The hog is /var/lib/postgresql/wal_archive at 41 GB. The archive command has been failing, so WAL " +
      "segments are piling up instead of shipping.\n\nTo confirm (I am in the suggest tier, so this one is yours to run):\n" +
      "  sudo -u postgres psql -c \"select * from pg_stat_archiver\""],
    [/port|8081|listen|open/i, 2, 6210,
      "tcp/8081 opened since the last scan. It belongs to a python3 process and is bound to 127.0.0.1, so it is " +
      "not reachable from the network.\n\nNo systemd unit owns it, which usually means someone started it by hand. " +
      "If nobody on the team recognises it:\n  wrench explain 8081"],
    [/chang|overnight|drift|new|differ/i, 1, 4480,
      "Three things changed since the last baseline:\n\n• port opened: tcp/8081 (python3)\n" +
      "• openssl and libssl3 were upgraded to 3.0.13-0ubuntu3.6\n• user:reports.service stopped\n\n" +
      "The package upgrade is routine. The stopped service and the new port are the two worth a look."],
    [/cve|vuln|patch|aiohttp|secur/i, 1, 5020,
      "One known vulnerability: aiohttp 3.9.1 has a high-severity CVE (CVE-2024-30251, denial of service on " +
      "malformed POST bodies). It is fixed in 3.9.4.\n\nSeparately, nodejs 18 is past end of life and no longer " +
      "gets security fixes.\n\n  wrench cve"],
    [/backup|restore/i, 1, 3890,
      "Both backup jobs on this machine are fresh and pass their integrity check: borg:system and " +
      "pg_dump:nightly.\n\nOne machine in the fleet is not as lucky: queue-02 reports restic:queue-state " +
      "stale by 2.4 days."],
    [/memory|ram|cpu|load|slow/i, 2, 5630,
      "Nothing unusual. Memory sits near 60%, with postgres holding about a quarter of it. CPU follows its normal " +
      "daily curve, and the 02:00 spike is the nightly pg_dump, which you told me to expect."],
  ];
  function chat(q) {
    for (var i = 0; i < CHAT.length; i++) {
      if (CHAT[i][0].test(q)) return { reply: CHAT[i][3], steps: CHAT[i][1], tokens: CHAT[i][2] };
    }
    return { steps: 0, tokens: 0, reply:
      "This is the recorded demo, so I can only answer what was captured for it. Try one of these:\n\n" +
      "• why is /var filling up?\n• should port 8081 be open?\n• what changed overnight?\n" +
      "• any known vulnerabilities?\n\nOn your own machine I investigate any question with read-only " +
      "diagnostics, on the model you choose, and cite what I find." };
  }

  function answer(path, method, body) {
    if (method === 'POST') {
      if (path === '/api/chat') return [200, chat(String((body || {}).message || '')), 1100];
      if (path === '/api/notifications/read') {
        (api['/api/notifications?all=1'] || []).forEach(function (x) { x.read = true; });
        if (api['/api/overview']) api['/api/overview'].unread = 0;
        return [200, { ok: true, marked: 0 }];
      }
      if (path === '/logout') return [200, { ok: true }];
      return [403, { error: 'This is the demo, so nothing is saved here. On your own machine this works.' }];
    }
    if (Object.prototype.hasOwnProperty.call(api, path)) return [200, fresh(api[path])];
    return [404, { error: 'not part of the demo' }];
  }

  var realFetch = window.fetch ? window.fetch.bind(window) : null;
  window.fetch = function (input, opts) {
    var url = typeof input === 'string' ? input : input.url;
    if (url.charAt(0) !== '/') return realFetch(input, opts);
    var method = ((opts && opts.method) || 'GET').toUpperCase(), body = null;
    try { body = opts && opts.body ? JSON.parse(opts.body) : null; } catch (e) { /* not JSON */ }
    var res = answer(url, method, body);
    return new Promise(function (resolve) {
      setTimeout(function () {
        resolve(new Response(JSON.stringify(res[1]), { status: res[0], headers: { 'Content-Type': 'application/json' } }));
      }, res[2] || 60);
    });
  };
})();
