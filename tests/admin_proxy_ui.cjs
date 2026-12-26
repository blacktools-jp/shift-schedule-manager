const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync('static/admin.html', 'utf8');
assert.match(html, /id="proxy-request-staff"/);
assert.match(html, /id="proxy-request-body"/);
assert.match(html, /id="proxy-request-status"/);
assert.match(html, /希望をまとめて置き換えます/);

const collector = html.match(/^      function collectProxyShiftRequestEntries\(rows\) \{[\s\S]*?^      \}/m);
assert.ok(collector, 'the proxy editor should collect only meaningful daily entries');
const context = {};
vm.runInNewContext(`${collector[0]}\nglobalThis.collect = collectProxyShiftRequestEntries;`, context);
assert.deepEqual(JSON.parse(JSON.stringify(context.collect([
  { date: '2026-11-01', preferredStart: '', preferredEnd: '', note: '' },
  { date: '2026-11-02', preferredStart: '09:00', preferredEnd: '17:00', note: '  ' },
  { date: '2026-11-03', preferredStart: '', preferredEnd: '', note: '電話で聞いた' }
]))), [
  { date: '2026-11-02', preferredStart: '09:00', preferredEnd: '17:00', note: '' },
  { date: '2026-11-03', preferredStart: '', preferredEnd: '', note: '電話で聞いた' }
]);

const save = html.match(/^      async function saveProxyShiftRequest\(\) \{[\s\S]*?^      \}/m);
assert.ok(save, 'the admin page should save a proxy request');
assert.match(save[0], /\/api\/admin\/staff\/\$\{encodeURIComponent\(staffId\)\}\/shift-requests\/\$\{encodeURIComponent\(monthInput\.value\)\}/);
assert.match(save[0], /collectProxyShiftRequestEntries/);
assert.match(save[0], /JSON\.stringify\(\{\s*entries\s*\}\)/);
assert.match(save[0], /await refresh\(\)/);
assert.match(save[0], /setStatus\([^\n]*true\)/);

console.log('admin proxy shift request UI behavior passed');
