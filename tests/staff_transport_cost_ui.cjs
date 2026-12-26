const assert = require('node:assert/strict');
const fs = require('node:fs');

const html = fs.readFileSync(new URL('../static/admin-staff.html', `file://${__filename}`), 'utf8');

assert.match(html, /標準交通費は登録後に設定します/);
assert.match(html, /name="transportCost" type="number" min="0" step="any"/);
assert.match(html, /transportCostConfigured \? String\(person\.transportCost\) : ''/);
assert.match(html, /transportCost: null/);
assert.match(html, /標準交通費を未設定にしました/);
assert.match(html, /updated\.transportCostConfigured/);

console.log('staff transport cost configuration UI contract passed');
