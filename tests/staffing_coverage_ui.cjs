const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync('static/admin-shift-builder.html', 'utf8');
const timeValidator = html.match(/^      function isValidShiftTime\(value\) \{[\s\S]*?^      \}/m);
const ruleValidator = html.match(/^      function validHeadcountRule\(weekday, startTime, endTime, requiredCount\) \{[\s\S]*?^      \}/m);
const minuteConverter = html.match(/^      function coverageMinuteOfDay\(value\) \{[\s\S]*?^      \}/m);
const analyzer = html.match(/^      function calculateStaffingCoverage\(model, rules\) \{[\s\S]*?^      \}/m);

for (const [name, match] of Object.entries({ timeValidator, ruleValidator, minuteConverter, analyzer })) {
  assert.ok(match, `${name} should be defined`);
}

const context = {};
vm.runInNewContext(`${timeValidator[0]}\n${ruleValidator[0]}\n${minuteConverter[0]}\n${analyzer[0]}\nglobalThis.analyze = calculateStaffingCoverage;`, context);

function shift(staffId, startTime, endTime) {
  return { storeId: 'ST-01', staffId, date: '2026-12-01', startTime, endTime };
}

function model(...shifts) {
  return {
    storeId: 'ST-01',
    month: '2026-12',
    dates: [{ date: '2026-12-01' }],
    rows: shifts.map((current) => ({
      staffId: current.staffId,
      cells: [{ date: '2026-12-01', shift: current }]
    }))
  };
}

const shortage = context.analyze(
  model(shift('U1', '09:00', '12:00')),
  [{ storeId: 'ST-01', shiftDate: '2026-12-01', startTime: '09:00', endTime: '12:00', requiredCount: 2, sourceTemplateId: null }]
);
assert.equal(shortage.length, 1);
assert.equal(shortage[0].assignedCount, 1);
assert.equal(shortage[0].shortageCount, 1);

const overlap = context.analyze(
  model(shift('U1', '09:00', '12:00'), shift('U2', '11:00', '13:00')),
  []
);
assert.deepEqual(Array.from(overlap, (row) => [row.startTime, row.endTime, row.assignedCount]), [
  ['09:00', '11:00', 1], ['11:00', '12:00', 2], ['12:00', '13:00', 1]
]);
assert.equal(overlap[1].hasOverlap, true);
assert.equal(overlap[0].hasOverlap, false);
assert.equal(overlap[2].hasOverlap, false);

const touching = context.analyze(
  model(shift('U1', '09:00', '12:00'), shift('U2', '12:00', '13:00')),
  []
);
assert.ok(touching.every((row) => !row.hasOverlap));

assert.throws(() => context.analyze(model(), [
  { storeId: 'ST-01', shiftDate: '2026-12-01', startTime: '09:00', endTime: '12:00', requiredCount: 2 },
  { storeId: 'ST-01', shiftDate: '2026-12-01', startTime: '11:00', endTime: '13:00', requiredCount: 1 }
]), /必要人数の時間帯が重複/);
assert.throws(() => context.analyze(model(shift('U1', '09:00', '25:00')), []), /シフト時刻が正しくありません/);
const foreignStoreShift = shift('U1', '09:00', '12:00');
foreignStoreShift.storeId = 'ST-02';
assert.throws(() => context.analyze(model(foreignStoreShift), []), /店舗\/月別シフトの形式/);

assert.match(html, /id="staffing-coverage-status"/);
assert.match(html, /id="staffing-coverage-list"/);
assert.match(html, /data-coverage-view="day"/);
assert.match(html, /data-coverage-view="week"/);
assert.match(html, /data-coverage-view="month"/, 'must support month coverage gantt view');
assert.match(html, /id="coverage-date" type="date"/);
assert.match(html, /function renderStaffingGantt\(model, coverage\)/);
assert.match(html, /gantt-coverage \$\{band\.shortageCount \? 'shortage'/);
assert.match(html, /pointerdown', beginGanttDrag/);
assert.match(html, /pointermove', previewGanttDrag/);
assert.match(html, /pointerup', finishGanttDrag/);
assert.match(html, /\/ 15\) \* 15/);
assert.match(html, /保存はしていません/);
assert.match(html, /renderStaffingCoverage\(model\);/);
assert.match(html, /id="shift-adjustment-candidates-status"/);
assert.match(html, /id="shift-adjustment-candidates-list"/);
assert.match(html, /shift-adjustment-candidates\/\$\{encodeURIComponent\(month\)\}/);
assert.match(html, /candidate\.recommendedForAdjustment/);
assert.match(html, /確定シフトは変更していません/);
assert.match(html, /必要人数設定を読み込めないため、配置を確認できません/);
assert.match(html, /同時間帯に複数配置/);
assert.match(html, /id="save-shifts-gantt"/);
assert.match(html, /id="gantt-unsaved-badge"/);
assert.match(html, /id="gantt-edit-notice"/);
assert.match(html, /id="gantt-draft-feedback"/);
assert.match(html, /自動保存されません/);
assert.match(html, /drag\.preview\.start === drag\.start && drag\.preview\.end === drag\.end/, 'zero-minute Gantt drag must be treated as a no-op');
assert.match(html, /のシフトを保存済みの時間に戻しました/, 'reverting Gantt edit back to saved baseline must clear dirty warning');
assert.doesNotThrow(() => new vm.Script([...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].at(-1)[1]));

console.log('staffing coverage UI behavior passed');

// An overnight shift is judged on both calendar days.
const overnightModel = {
  storeId: 'ST-01',
  month: '2026-12',
  dates: [{ date: '2026-12-01' }, { date: '2026-12-02' }],
  rows: [{ staffId: 'U1', cells: [{ date: '2026-12-01', shift: shift('U1', '22:00', '02:00') }, { date: '2026-12-02', shift: null }] }]
};
const overnight = context.analyze(overnightModel, [
  { storeId: 'ST-01', shiftDate: '2026-12-02', startTime: '00:00', endTime: '02:00', requiredCount: 1 }
]);
const carried = overnight.filter((band) => band.date === '2026-12-02');
assert.equal(carried.length, 1);
assert.equal(carried[0].assignedCount, 1);
assert.equal(carried[0].shortageCount, 0);
