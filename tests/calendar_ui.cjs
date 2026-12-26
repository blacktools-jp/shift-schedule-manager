const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, '..', 'static', 'index.html'), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];

assert.ok(script, 'staff page has an inline application script');
assert.doesNotThrow(() => new vm.Script(script), 'staff application JavaScript parses');
assert.match(html, /id="calendar-sync-heading"/, 'personal schedule panel includes Calendar controls');
assert.match(html, /id="calendar-connect"/, 'staff can start individual account linking');
assert.match(html, /id="calendar-sync-button"/, 'staff can sync the selected month');
assert.match(html, /api\('\/api\/staff\/me\/calendar'\)/, 'page checks the signed-in staff member link status');
assert.match(html, /\/api\/staff\/me\/calendar\/connect/, 'page uses the session-bound OAuth connect route');
assert.match(html, /\/api\/staff\/me\/calendar\/sync\//, 'page syncs through the session-bound personal endpoint');
assert.match(html, /連携状態を確認できませんでした/, 'link-status failures are visible');
assert.match(html, /Googleアカウントを連携できませんでした/, 'OAuth callback failures are visible');
assert.match(html, /同期できませんでした/, 'provider failures are visible');

console.log('calendar UI contract passed');
