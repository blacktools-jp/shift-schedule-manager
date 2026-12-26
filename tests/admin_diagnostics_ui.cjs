const assert = require('node:assert/strict');
const fs = require('node:fs');

const html = fs.readFileSync('static/admin.html', 'utf8');
assert.match(html, /id="sqlite-diagnostic"/);
assert.match(html, /id="run-sqlite-diagnostic"/);
assert.match(html, /id="sqlite-diagnostic-status"/);
assert.match(html, /<dl id="sqlite-diagnostic-results"[^>]*hidden>/);
assert.match(html, /id="sqlite-integrity-result"/);
assert.match(html, /id="sqlite-foreign-key-result"/);
assert.match(html, /id="sqlite-migration-result"/);
assert.ok(html.includes("api('/api/admin/diagnostics/sqlite')"));
assert.match(html, /診断に失敗しました/);
assert.match(html, /diagnostic\.status === 'healthy'/);
assert.match(html, /integrityCheck/);
assert.match(html, /foreignKeyCheck/);
assert.match(html, /migrations\.status/);
assert.doesNotMatch(html, /innerHTML|outerHTML/);

const script = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];
assert.ok(script, 'admin dashboard should have an inline script');
new Function(script);

console.log('admin SQLite diagnostic UI contract passed');
