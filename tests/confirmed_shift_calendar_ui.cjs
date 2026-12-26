const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync('static/index.html', 'utf8');
const weeksHelper = html.match(/^      function confirmedShiftCalendarWeeks\(month, shifts\) \{[\s\S]*?^      \}/m);
const storeBadgeHelper = html.match(/^      function storeBadgeColors\(storeId\) \{[\s\S]*?^      \}/m);
const renderer = html.match(/^      function renderConfirmedShiftCalendar\(body, status, month, shifts, showStaffName\) \{[\s\S]*?^      \}/m);
const errorRenderer = html.match(/^      function renderConfirmedShiftCalendarError\(body, status, message\) \{[\s\S]*?^      \}/m);
const myLoader = html.match(/^      async function loadMyShifts\(\) \{[\s\S]*?^      \}/m);
const teamLoader = html.match(/^      async function loadTeamShifts\(\) \{[\s\S]*?^      \}/m);

assert.ok(weeksHelper, 'confirmed shifts should be projected into calendar weeks');
const context = {};
vm.runInNewContext(`${weeksHelper[0]}\nglobalThis.weeks = confirmedShiftCalendarWeeks;`, context);
const shifts = [
  { date: '2026-11-01', startTime: '09:00', endTime: '13:00', storeName: 'Store 1' },
  { date: '2026-11-01', startTime: '11:00', endTime: '15:00', staffName: 'Staff B', storeName: 'Store 2' },
  { date: '2026-11-30', startTime: '10:00', endTime: '14:00', staffName: 'Staff C', storeName: 'Store 1' },
  { date: '2026-12-01', startTime: '08:00', endTime: '12:00', storeName: 'Other month' }
];
const november = context.weeks('2026-11', shifts);
assert.equal(november.length, 5);
assert.equal(november[0][0].date, '2026-11-01');
assert.deepEqual(JSON.parse(JSON.stringify(november[0][0].shifts.map((shift) => shift.storeName))), ['Store 1', 'Store 2']);
assert.equal(november.flat().filter(Boolean).length, 30);
assert.equal(november.flat().filter(Boolean).reduce((count, day) => count + day.shifts.length, 0), 3);
assert.equal(november[4][1].date, '2026-11-30');
assert.equal(context.weeks('2025-03', []).length, 6);

assert.ok(renderer, 'calendar cells should render without HTML interpolation');
assert.match(renderer[0], /textContent/);
assert.ok(errorRenderer, 'calendar failures should render as errors instead of empty months');
class Element {
  constructor(tag) { this.tag = tag; this.children = []; this.attributes = {}; this.className = ''; this.textContent = ''; this.style = {}; this.dataset = {}; }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  setAttribute(name, value) { this.attributes[name] = value; }
  closest() { return this.table; }
}
const document = { createElement: (tag) => new Element(tag) };
const status = { textContent: '', classList: { toggle(name, enabled) { this[name] = enabled; } } };
const table = new Element('table');
const body = new Element('tbody');
body.table = table;
const renderContext = { document };
vm.runInNewContext(`${weeksHelper[0]}\n${storeBadgeHelper[0]}\n${renderer[0]}\n${errorRenderer[0]}\nfunction showStatus(element, message, error = false) { element.textContent = message; element.classList.toggle('error', error); }\nglobalThis.render = renderConfirmedShiftCalendar; globalThis.renderError = renderConfirmedShiftCalendarError;`, renderContext);
renderContext.render(body, status, '2026-11', shifts, true);
assert.match(status.textContent, /3件/);
const firstDay = body.children[0].children[0];
assert.equal(firstDay.children[0].dateTime, '2026-11-01');
assert.equal(firstDay.children[1].children.length, 2);
assert.equal(firstDay.children[1].children[0].children[0].textContent, '09:00〜13:00');
assert.equal(firstDay.children[1].children[0].children[1].textContent, 'Store 1');
assert.equal(firstDay.children[1].children[1].children[1].textContent, 'Staff B · Store 2');
renderContext.render(body, status, '2026-11', [], false);
assert.equal(status.textContent, 'この月の確定シフトはありません。');
renderContext.renderError(body, status, '確定シフトを読み込めませんでした');
assert.equal(status.textContent, '確定シフトを読み込めませんでした');
assert.equal(status.classList.error, true);
assert.equal(body.children[0].children[0].textContent, '確定シフトを読み込めませんでした');
assert.ok(myLoader, 'the personal calendar should refresh with the selected month');
assert.match(myLoader[0], /\/api\/staff\/me\/shifts\?month=/);
assert.match(myLoader[0], /renderConfirmedShiftCalendar/);
assert.match(myLoader[0], /読み込めませんでした/);
assert.ok(teamLoader, 'the team calendar should refresh with the selected store and month');
assert.match(teamLoader[0], /\/api\/stores\/\$\{encodeURIComponent\(storeId\)\}\/shifts\?\$\{shiftFilter\}/);
assert.match(teamLoader[0], /date=\$\{encodeURIComponent\(selectedDay\)\}/);
assert.match(html, /data-shift-mode="day"/);
assert.match(teamLoader[0], /renderConfirmedShiftCalendar/);
assert.match(html, /id="my-shift-calendar-body"/);
assert.match(html, /id="team-shift-calendar-body"/);
assert.match(html, /id="team-calendar-day-gantt"/, 'must have a day gantt section under calendar');
assert.match(html, /function renderTeamDayGantt\(container, targetDate, shifts\)/, 'must define day gantt renderer for calendar click');
assert.match(html, /data-shift-date/, 'calendar cells must have data-shift-date for click handling');
assert.match(html, /data-shift-mode="calendar"/);
assert.match(html, /data-shift-mode="gantt"/, 'team shifts must support month gantt view');
assert.match(html, /aria-pressed="true"/);
assert.match(html, /\.calendar-wrap \{ overflow-x: auto;/);
assert.match(html, /\.calendar-table td \{[^}]*overflow: hidden;/, 'calendar cells must prevent horizontal pill spillover into adjacent days');
assert.match(html, /\.calendar-table td\[data-shift-date\] \{[^}]*cursor: pointer;/, 'calendar cells must have pointer cursor');
assert.match(html, /\.calendar-shift-entry \{[^}]*min-width: 0;/, 'calendar shift entry must allow grid shrinking inside table cell');
assert.match(html, /\.calendar-shift-entry \.store-badge[\s\S]*?white-space: normal;/, 'store badge inside calendar cells must wrap instead of overflowing into next day');

// 指摘3・4: 月入力と日入力の分離、CSS変数によるガント見出し位置合わせ
assert.match(html, /id="team-shift-month"\s+type="month"/, 'must have a dedicated month input for team gantt');
assert.match(html, /--gantt-scale-h:\s*22px/, 'must define --gantt-scale-h CSS variable');
assert.match(html, /margin:\s*calc\(var\(--gantt-scale-h\)\s*\+\s*6px\)\s+0\s+0/, 'must use --gantt-scale-h for gantt-day-title top margin');

// 指摘1・2: setConfirmedShiftView と normalizeMonthInputValue の単体テスト
const monthValidator = html.match(/^      function normalizeMonthInputValue\(value, fallback\) \{[\s\S]*?^      \}/m);
assert.ok(monthValidator, 'must define normalizeMonthInputValue');
const viewSetter = html.match(/^      function setConfirmedShiftView\(scope, mode\) \{[\s\S]*?^      \}/m);
assert.ok(viewSetter, 'must define setConfirmedShiftView');

const viewElements = {
  '#team-shift-list-wrap': { hidden: false },
  '#team-shift-calendar-wrap': { hidden: true },
  '#team-shift-day-filter': { hidden: true },
  '#team-shift-day-wrap': { hidden: false },
  '#team-shift-month-wrap': { hidden: true },
  '#team-shift-day': { value: '2026-11-15' },
  '#team-shift-month': { value: '2026-11' },
  '#team-shift-gantt-wrap': { hidden: true },
  '#team-calendar-day-gantt': { hidden: true }
};
const viewCtx = {
  state: { teamShiftSelectedDate: '2026-11-15' },
  monthInput: { value: '2026-11' },
  monthKey: () => '2026-11',
  $: (sel) => viewElements[sel],
  document: { querySelectorAll: () => [] }
};
vm.runInNewContext(`${monthValidator[0]}\n${viewSetter[0]}\nglobalThis.normalizeMonthInputValue = normalizeMonthInputValue;\nglobalThis.setConfirmedShiftView = setConfirmedShiftView;`, viewCtx);

assert.equal(viewCtx.normalizeMonthInputValue('2026-12', '2026-11'), '2026-12');
assert.equal(viewCtx.normalizeMonthInputValue('abc', '2026-11'), '2026-11');
assert.equal(viewCtx.normalizeMonthInputValue('2026-13', '2026-11'), '2026-11');

viewCtx.setConfirmedShiftView('team', 'gantt');
assert.equal(viewElements['#team-shift-month-wrap'].hidden, false);
assert.equal(viewElements['#team-shift-day-wrap'].hidden, true);
viewCtx.monthInput.value = '2026-12';
viewCtx.setConfirmedShiftView('team', 'day');
assert.equal(viewElements['#team-shift-day'].value, '2026-12-01');
assert.equal(viewCtx.state.teamShiftSelectedDate, '2026-12-01');

console.log('confirmed shift calendar UI behavior passed');
