const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync('static/index.html', 'utf8');
const helper = html.match(/^      function applyBulkRequestTimesToEntries\(entries, start, end\) \{[\s\S]*?^      \}/m);
assert.ok(helper, 'the staff page should define the bulk-time transformation');

const context = {};
vm.runInNewContext(`${helper[0]}\nglobalThis.apply = applyBulkRequestTimesToEntries;`, context);
const apply = context.apply;
const original = [
  { date: '2026-11-01', preferredStart: '09:00', preferredEnd: '13:00', note: '' },
  { date: '2026-11-02', preferredStart: '', preferredEnd: '', note: '' },
  { date: '2026-11-03', preferredStart: '', preferredEnd: '', note: '午前は不可' },
  { date: '2026-11-04', preferredStart: '10:00', preferredEnd: '', note: '' },
  { date: '2026-11-05', preferredStart: '', preferredEnd: '', note: '   ' }
];

const result = apply(original, '09:00', '17:00');
assert.equal(result.appliedCount, 2);
assert.deepEqual(JSON.parse(JSON.stringify(result.entries)), [
  original[0],
  { ...original[1], preferredStart: '09:00', preferredEnd: '17:00' },
  original[2],
  original[3],
  { ...original[4], preferredStart: '09:00', preferredEnd: '17:00' }
]);
assert.deepEqual(JSON.parse(JSON.stringify(original)), [
  { date: '2026-11-01', preferredStart: '09:00', preferredEnd: '13:00', note: '' },
  { date: '2026-11-02', preferredStart: '', preferredEnd: '', note: '' },
  { date: '2026-11-03', preferredStart: '', preferredEnd: '', note: '午前は不可' },
  { date: '2026-11-04', preferredStart: '10:00', preferredEnd: '', note: '' },
  { date: '2026-11-05', preferredStart: '', preferredEnd: '', note: '   ' }
]);

for (const [start, end] of [['', '17:00'], ['09:00', ''], ['24:00', '17:00'], ['09:00', '8:00']]) {
  assert.throws(() => apply(original, start, end), /開始・終了時刻を正しく入力/);
}

const handler = html.match(/^      function applyBulkRequestTimes\(\) \{[\s\S]*?^      \}/m);
assert.ok(handler, 'the bulk button should have a UI handler');
assert.match(handler[0], /applyBulkRequestTimesToEntries/);
assert.doesNotMatch(handler[0], /api\(|saveRequests\(/);

const saveHandler = html.match(/^      async function saveRequests\(\) \{[\s\S]*?^      \}/m);
assert.ok(saveHandler, 'the existing explicit save action should remain available');
assert.match(saveHandler[0], /shift-requests\/\$\{encodeURIComponent\(month\)\}\/intervals/);
assert.match(saveHandler[0], /requestIntervalsEntryFromInputs/);
assert.doesNotMatch(saveHandler[0], /storeSelect\.value/);

console.log('bulk shift request UI behavior passed');
