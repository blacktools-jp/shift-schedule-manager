const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync('static/admin.html', 'utf8');
assert.match(html, /id="admin-request-list"/);
assert.match(html, /id="admin-request-status"/);
assert.match(html, /全員の希望/);

const timeHelper = html.match(/^      function formatAdminShiftRequestTime\(start, end\) \{[\s\S]*?^      \}/m);
assert.ok(timeHelper, 'the admin page should format complete and note-only time preferences');
const visibilityHelper = html.match(/^      function adminShiftVisibilityLabel\(visibility\) \{[\s\S]*?^      \}/m);
assert.ok(visibilityHelper, 'the admin page should label each visibility mode');

const context = {};
vm.runInNewContext(`${timeHelper[0]}\n${visibilityHelper[0]}\nglobalThis.formatTime = formatAdminShiftRequestTime; globalThis.visibility = adminShiftVisibilityLabel;`, context);
assert.equal(context.formatTime('09:00', '17:00'), '09:00〜17:00');
assert.equal(context.formatTime('', ''), '時間指定なし');
assert.equal(context.visibility('public'), '公開');
assert.equal(context.visibility('admin_only'), '管理者限定');
assert.equal(context.visibility('none'), '非公開');

const loader = html.match(/^      async function loadAdminShiftRequests\(\) \{[\s\S]*?^      \}/m);
assert.ok(loader, 'the admin page should load the complete global request list');
assert.match(loader[0], /\/api\/admin\/shift-requests\/\$\{encodeURIComponent\(monthInput\.value\)\}/);
assert.match(loader[0], /row\.append\(date, staff, time, visibility, note\)/);
assert.match(loader[0], /note\.textContent = request\.note/);
assert.doesNotMatch(loader[0], /innerHTML/);
assert.match(loader[0], /list\.replaceChildren\(row\)/);
assert.match(loader[0], /setStatus\(status, state\.adminRequestsError, true\)/);
assert.doesNotMatch(loader[0], /selectedStore|storeSelect/);

const refresh = html.match(/^      async function refresh\(\) \{[\s\S]*?^      \}/m);
assert.ok(refresh, 'the admin page should refresh global request data with its month');
assert.match(refresh[0], /const requestsPromise = loadAdminShiftRequests\(\)/);
assert.match(refresh[0], /const shiftSummaryPromise = loadShiftRequestSummary\(\)/);
assert.match(refresh[0], /Promise\.all\(\[loadStaff\(\), loadShifts\(\), deadlinePromise, submissionsPromise, requestsPromise, shiftSummaryPromise\]\)/);

console.log('admin monthly shift request UI behavior passed');
