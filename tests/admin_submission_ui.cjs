const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync('static/admin.html', 'utf8');
const helper = html.match(/^      function summarizeShiftRequestSubmissions\(report, month\) \{[\s\S]*?^      \}/m);
assert.ok(helper, 'the admin page should summarize monthly submission data');

const context = {};
vm.runInNewContext(`${helper[0]}\nglobalThis.summarize = summarizeShiftRequestSubmissions;`, context);
const summarize = context.summarize;
const summary = summarize([
  { staffId: 'S-1', staffName: 'Submitted', submitted: true },
  { staffId: 'S-2', staffName: 'Pending A', submitted: false },
  { staffId: 'S-3', staffName: 'Pending B', submitted: false }
], '2026-11');
assert.equal(summary.submittedCount, 1);
assert.equal(summary.unsubmittedCount, 2);
assert.equal(summary.message, '2026-11 · 提出済み 1人 / 未提出 2人');
assert.throws(() => summarize(null, '2026-11'), /提出状況の形式が正しくありません/);
assert.throws(() => summarize([{ staffId: 'S-1', staffName: 'Bad', submitted: 1 }], '2026-11'), /提出状況の形式が正しくありません/);

const loader = html.match(/^      async function loadShiftRequestSubmissions\(\) \{[\s\S]*?^      \}/m);
assert.ok(loader, 'the admin page should load submission status');
assert.match(loader[0], /\/api\/admin\/shift-requests\/\$\{encodeURIComponent\(monthInput\.value\)\}\/submissions/);
assert.match(loader[0], /list\.replaceChildren\(row\)/);
assert.match(loader[0], /setStatus\(status, error\.message[^\n]*true\)/);
assert.match(loader[0], /summary\.message/);

const deadlineLoader = html.match(/^      async function loadShiftRequestDeadline\(\) \{[\s\S]*?^      \}/m);
const refresh = html.match(/^      async function refresh\(\) \{[\s\S]*?^      \}/m);
assert.ok(deadlineLoader, 'the admin page should load the global submission deadline');
assert.match(deadlineLoader[0], /\/api\/admin\/settings\/shift-request-deadline/);
assert.match(deadlineLoader[0], /全店舗共通 · 希望提出締切: 毎月\$\{setting\.day\}日/);
assert.match(deadlineLoader[0], /全社共通の希望締切を読み込めませんでした/);
assert.match(deadlineLoader[0], /requestId !== state\.deadlineRequestId/);
assert.ok(refresh);
assert.match(refresh[0], /loadShiftRequestDeadline\(\)/);
assert.match(html, /id="shift-request-deadline"/);
assert.match(html, /class="user-badge"/);
assert.match(html, /class="tab-bar top-bar admin-tabs"/);
const shellCss = fs.readFileSync('static/admin-shell.css', 'utf8');
assert.match(shellCss, /nav\.tab-bar\.top-bar\.admin-tabs a/);
assert.match(html, /\.submission-table \{ min-width:0; table-layout:fixed/);

console.log('admin shift request submission UI behavior passed');
