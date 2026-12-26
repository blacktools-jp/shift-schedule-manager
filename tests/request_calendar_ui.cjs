const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync('static/index.html', 'utf8');
const helper = html.match(/^      function teamRequestCalendarWeeks\(month, requests\) \{[\s\S]*?^      \}/m);
assert.ok(helper, 'the team page should define a calendar-week projection');

const context = {};
vm.runInNewContext(`${helper[0]}\nglobalThis.weeks = teamRequestCalendarWeeks;`, context);
const weeksFor = context.weeks;
const requests = [
  { date: '2026-11-01', staffName: 'Staff A', preferredStart: '09:00', preferredEnd: '13:00', storeId: 'ignored' },
  { date: '2026-11-01', staffName: 'Staff B', preferredStart: '10:00', preferredEnd: '14:00', storeId: 'ignored' },
  { date: '2026-11-30', staffName: 'Staff C', preferredStart: '12:00', preferredEnd: '16:00', storeId: 'ignored' }
];

const november = weeksFor('2026-11', requests);
assert.equal(november.length, 5);
assert.equal(november[0][0].date, '2026-11-01');
const novemberDays = november.flat().filter(Boolean);
assert.equal(novemberDays.length, 30);
assert.equal(new Set(novemberDays.map((day) => day.date)).size, 30);
assert.equal(novemberDays.reduce((count, day) => count + day.requests.length, 0), 3);
assert.deepEqual(JSON.parse(JSON.stringify(novemberDays[0].requests.map((request) => request.staffName))), ['Staff A', 'Staff B']);

const march = weeksFor('2025-03', []);
assert.equal(march.length, 6);
assert.equal(march[0].filter(Boolean).length, 1);
assert.equal(march[0][6].date, '2025-03-01');

const renderer = html.match(/^      function renderTeamRequestCalendar\(month, requests\) \{[\s\S]*?^      \}/m);
assert.ok(renderer, 'calendar rendering should be defined');
assert.match(renderer[0], /body\.replaceChildren\(\)/);
assert.doesNotMatch(renderer[0], /storeId/);
assert.match(renderer[0], /request\.visibility === 'admin_only'/);

const loader = html.match(/^      async function loadTeamShifts\(\) \{[\s\S]*?^      \}/m);
assert.ok(loader, 'team calendar should refresh with the team view');
assert.match(loader[0], /api\(`\/api\/shift-requests\/\$\{encodeURIComponent\(month\)\}`\)/);
assert.match(loader[0], /renderTeamRequestCalendar\(month, requests\)/);
assert.match(loader[0], /管理者限定/);
assert.match(loader[0], /希望一覧を読み込めませんでした/);

// Staff request submission calendar & store badge tests (T-002)
const reqCalHelper = html.match(/^      function buildRequestSubmissionCalendarWeeks\(month, entries\) \{[\s\S]*?^      \}/m);
assert.ok(reqCalHelper, 'staff shift request submission should define buildRequestSubmissionCalendarWeeks');
const storeBadgeHelper = html.match(/^      function storeBadgeColors\(storeId\) \{[\s\S]*?^      \}/m);
assert.ok(storeBadgeHelper, 'multi-store view should define storeBadgeColors');

const reqCalCtx = {};
vm.runInNewContext(`${reqCalHelper[0]}\n${storeBadgeHelper[0]}\nglobalThis.buildWeeks = buildRequestSubmissionCalendarWeeks;\nglobalThis.badgeColors = storeBadgeColors;`, reqCalCtx);
const subWeeks = reqCalCtx.buildWeeks('2026-11', [
  { date: '2026-11-01', preferredStart: '09:00', preferredEnd: '15:00', preferredStoreId: 'S2', additionalIntervals: [] }
]);
assert.equal(subWeeks.length, 5);
assert.equal(subWeeks[0][0].date, '2026-11-01');
assert.equal(subWeeks[0][0].entry.preferredStart, '09:00');
assert.equal(subWeeks[0][0].entry.preferredStoreId, 'S2');

const s1Badge = reqCalCtx.badgeColors('S1');
const s2Badge = reqCalCtx.badgeColors('S2');
assert.ok(s1Badge.bg && s1Badge.fg && s2Badge.bg && s2Badge.fg);
assert.notEqual(s1Badge.bg, s2Badge.bg, 'different stores should receive distinct badge colors');

assert.match(html, /id="request-view-calendar"/);
assert.match(html, /id="request-view-list"/);
assert.match(html, /id="request-calendar-wrap"/);
assert.match(html, /id="save-requests-top"/, 'must have save-requests-top button above calendar');
assert.match(html, /id="request-status-top"/, 'must have request-status-top indicator above calendar');
assert.match(html, /id="request-day-editor"/);
assert.match(html, /id="editor-req-additional"/, 'day editor modal must support additional intervals for multiple stores');
assert.match(html, /id="editor-req-add-interval"/, 'day editor modal must provide a button to add a second store/time interval');
assert.match(html, /全店舗（管理者表示）:/, 'must distinguish admin view from regular multi-store staff');
assert.match(html, /＋ 時間帯を追加/, 'single-store fallback label must exist');
assert.match(html, /同じ日の中で希望時間帯が重複しています/, 'modal apply must validate overlapping time intervals before closing');
assert.match(html, /id="editor-req-priority"/, 'day editor modal must expose request priority selector');
assert.match(html, /id="request-month-preference"/, 'request submission page must include collapsible monthly preference panel');
assert.match(html, /name="request-volume"/, 'monthly preference panel must include volume radios');
assert.match(html, /id="request-month-message"/, 'monthly preference panel must include monthly message textarea');
assert.match(html, /className = 'request-priority'/, 'request list rows must expose priority select');
assert.match(html, /\/preference`/, 'request loader/saver must sync monthly preference endpoint');
assert.doesNotMatch(html, /innerHTML|outerHTML/);

console.log('team shift request calendar behavior passed');
