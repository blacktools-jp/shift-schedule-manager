const assert = require('node:assert/strict');
const fs = require('node:fs');

const html = fs.readFileSync(new URL('../static/index.html', `file://${__filename}`), 'utf8');

assert.match(html, /href="\/clock"/);
assert.match(html, /id="today-attendance-panel"/);
assert.match(html, /id="today-attendance-list"/);
assert.match(html, /\/api\/staff\/me\/attendance\/today/);
assert.match(html, /not_clocked_in/);
assert.match(html, /clocked_in/);
assert.match(html, /completed/);
assert.match(html, /今日の勤怠を読み込めませんでした/);

console.log('today attendance UI contract passed');
