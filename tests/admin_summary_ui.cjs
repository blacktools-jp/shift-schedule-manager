const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync('static/admin.html', 'utf8');
const validate = html.match(/^      function validateShiftRequestSummary\(report\) \{[\s\S]*?^      \}/m);
const formatRate = html.match(/^      function formatShiftSummaryRate\(rate\) \{[\s\S]*?^      \}/m);
const formatDifference = html.match(/^      function formatShiftSummaryDifference\(value, unit, rate\) \{[\s\S]*?^      \}/m);
assert.ok(validate, 'the report contract should be validated before rendering');
assert.ok(formatRate, 'rates should be displayed with one decimal place');
assert.ok(formatDifference, 'day and hour differences should include their deviation rates');

const context = {};
vm.runInNewContext(`${validate[0]}\n${formatRate[0]}\n${formatDifference[0]}\nglobalThis.contract = validateShiftRequestSummary; globalThis.formatDifference = formatShiftSummaryDifference;`, context);
const report = [{
  staffId: 'S-1', staffName: 'Staff One', requestedDays: 2, requestedHours: 8,
  confirmedDays: 1, confirmedHours: 5, dayDifference: -1, hourDifference: -3,
  dayDifferenceRate: -50, hourDifferenceRate: -37.5
}];
assert.equal(context.contract(report), report);
assert.equal(context.formatDifference(-1, '日', -50), '-1日 (-50.0%)');
assert.equal(context.formatDifference(-3, '時間', -37.5), '-3時間 (-37.5%)');
assert.equal(context.formatDifference(0, '日', null), '0日 (希望なし)');
assert.throws(() => context.contract(null), /差分レポートの形式が正しくありません/);
assert.throws(() => context.contract([{ ...report[0], requestedHours: '8' }]), /差分レポートの形式が正しくありません/);

const loader = html.match(/^      async function loadShiftRequestSummary\(\) \{[\s\S]*?^      \}/m);
const refresh = html.match(/^      async function refresh\(\) \{[\s\S]*?^      \}/m);
assert.ok(loader, 'the selected store/month report should be loaded');
assert.match(loader[0], /\/api\/admin\/stores\/\$\{encodeURIComponent\(storeId\)\}\/shift-request-summary\/\$\{encodeURIComponent\(targetMonth\)\}/);
assert.match(loader[0], /const requestId = \+\+state\.summaryRequestId/);
assert.match(loader[0], /if \(requestId !== state\.summaryRequestId\) return/);
assert.match(loader[0], /差分を集計できませんでした/);
assert.match(loader[0], /textContent = cells\[index\]/);
assert.ok(refresh);
assert.match(refresh[0], /loadShiftRequestSummary\(\)/);
assert.match(html, /希望と確定の差分/);
assert.match(html, /id="shift-summary-list"/);
assert.match(html, /複数店舗に所属するスタッフの希望は各店舗の集計に表示されます/);

console.log('admin shift request summary UI behavior passed');
