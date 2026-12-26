const assert = require('node:assert/strict');
const fs = require('node:fs');

const html = fs.readFileSync('static/index.html', 'utf8');
const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
const myLoader = html.match(/^      async function loadMyShifts\(\) \{[\s\S]*?^      \}/m);
const teamLoader = html.match(/^      async function loadTeamShifts\(\) \{[\s\S]*?^      \}/m);
const itemRenderer = html.match(/^      function shiftItem\(shift, showName = false, storeName = ''\) \{[\s\S]*?^      \}/m);

assert.ok(myLoader, 'the personal confirmed shift list should load');
assert.match(myLoader[0], /\/api\/staff\/me\/shifts\?month=/);
assert.doesNotMatch(myLoader[0], /shift\.staffId|\/api\/stores\//);
assert.match(myLoader[0], /shift\.storeName/);
assert.ok(teamLoader, 'the selected store confirmed shift list should load');
assert.match(teamLoader[0], /\/api\/stores\/\$\{encodeURIComponent\(storeId\)\}\/shifts\?\$\{shiftFilter\}/);
assert.match(teamLoader[0], /date=\$\{encodeURIComponent\(selectedDay\)\}/);
assert.match(html, /data-shift-mode="day"/);
assert.match(html, /id="team-shift-day" type="date"/);
assert.match(teamLoader[0], /shiftItem\(shift, true, shift\.storeName\)/);
assert.ok(itemRenderer, 'shift rows should show the store name');
assert.match(itemRenderer[0], /storeName/);
assert.ok(scripts.length, 'the staff page should contain an inline script');
assert.doesNotThrow(() => new (require('node:vm').Script)(scripts.at(-1)[1]));

console.log('confirmed shift list UI behavior passed');
