const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const shiftsHtml = fs.readFileSync('static/admin-shifts.html', 'utf8');
const builderHtml = fs.readFileSync('static/admin-shift-builder.html', 'utf8');

// Static security & anti-fallback contracts
assert.doesNotMatch(shiftsHtml, /\.innerHTML\s*[+=]?=/, 'admin-shifts.html must not assign innerHTML');
assert.match(shiftsHtml, /id="store-quick-tabs"/);
assert.match(shiftsHtml, /id="calendar-container"/);
assert.match(shiftsHtml, /id="day-timeline-panel"/);
assert.match(shiftsHtml, /id="staff-filter-bar"/);
assert.match(shiftsHtml, /data-view-mode="split-calendar"[^>]*aria-pressed="true"/);
assert.match(shiftsHtml, /data-view-mode="unified-calendar"[^>]*aria-pressed="false"/);
assert.match(shiftsHtml, /data-view-mode="staff-matrix"[^>]*aria-pressed="false"/);
assert.match(shiftsHtml, /viewMode:\s*'split-calendar'/);
assert.match(shiftsHtml, /\.cal-warn-pill\s*\{/);
assert.match(shiftsHtml, /@media print/);

function extractFn(source, name) {
  const regex = new RegExp(`^      function ${name}\\([\\s\\S]*?^      \\}$`, 'm');
  const match = source.match(regex);
  assert.ok(match, `function ${name} should be defined at 6-space indent`);
  return match[0];
}

const fnNames = [
  'monthDayCount',
  'monthDates',
  'shiftMonthKey',
  'parseShiftMinutes',
  'assignStoreThemePalette',
  'evaluateDayStoreCoverage',
  'buildConfirmedShiftsModel',
  'buildCalendarWeeks',
  'computeTimelineBounds',
  'buildMultiStoreStaffMatrix',
  'formatShortageTooltip',
];

const context = { URLSearchParams };
const extractedCode = fnNames.map((name) => extractFn(shiftsHtml, name)).join('\n');
const builderFn = extractFn(builderHtml, 'resolveInitialBuilderSelection');

vm.runInNewContext(
  `const weekdays = ['日', '月', '火', '水', '木', '金', '土'];\n` +
    extractedCode +
    '\n' +
    builderFn +
    '\n' +
    fnNames.map((name) => `globalThis.${name} = ${name};`).join('\n') +
    '\nglobalThis.resolveInitialBuilderSelection = resolveInitialBuilderSelection;',
  context
);

// 1. Month helpers (triangulation + leap year + validation)
// Arrange & Act & Assert
assert.equal(context.monthDayCount('2026-10'), 31);
assert.equal(context.monthDayCount('2026-11'), 30);
assert.equal(context.monthDayCount('2024-02'), 29);
assert.equal(context.monthDayCount('2025-02'), 28);
assert.equal(context.monthDates('2026-11').length, 30);
assert.equal(context.shiftMonthKey('2026-01', -1), '2025-12');
assert.equal(context.shiftMonthKey('2026-12', 1), '2027-01');
assert.throws(() => context.monthDayCount('2026-13'), /対象月の形式が正しくありません/);
assert.throws(() => context.monthDayCount('bad'), /対象月の形式が正しくありません/);

// 2. Time parser boundaries
assert.equal(context.parseShiftMinutes('00:00'), 0);
assert.equal(context.parseShiftMinutes('09:30'), 570);
assert.equal(context.parseShiftMinutes('24:00'), 1440);
assert.throws(() => context.parseShiftMinutes('25:00'), /時刻の形式が正しくありません/);
assert.throws(() => context.parseShiftMinutes('09:60'), /時刻の形式が正しくありません/);
assert.throws(() => context.parseShiftMinutes(''), /時刻の形式が正しくありません/);

// 3. Store palette assignment
const palette = context.assignStoreThemePalette([
  { storeId: 'S1', name: 'Store A' },
  { storeId: 'S2', name: 'Store B' },
  { storeId: 'S3', name: 'Store C' },
]);
assert.notEqual(palette.get('S1').accent, palette.get('S2').accent);
assert.notEqual(palette.get('S2').accent, palette.get('S3').accent);

// 4. Coverage evaluation (monthly precedence, weekly fallback, unset honesty, shortage detection)
// Arrange: 2026-11-02 is Monday (UTC weekday = 1)
const weeklyRules = [
  { storeId: 'S1', weekday: 1, startTime: '09:00', endTime: '17:00', requiredCount: 2 },
];
const monthlyRules = [
  { storeId: 'S1', shiftDate: '2026-11-02', startTime: '10:00', endTime: '14:00', requiredCount: 1 },
];
// Act: monthly rules take precedence over weekly rules when monthlyRules is non-empty
const covWithMonthly = context.evaluateDayStoreCoverage(
  'S1',
  '2026-11-02',
  [{ startTime: '10:00', endTime: '14:00', staffId: 'U1' }],
  monthlyRules,
  weeklyRules
);
// Assert
assert.equal(covWithMonthly.hasRules, true);
assert.equal(covWithMonthly.shortageCount, 0);
assert.equal(covWithMonthly.excessCount, 0);

// Act: when monthlyRules is empty, weeklyRules applies and detects shortage
const covWithWeekly = context.evaluateDayStoreCoverage(
  'S1',
  '2026-11-02',
  [{ startTime: '09:00', endTime: '13:00', staffId: 'U1' }],
  [],
  weeklyRules
);
// Assert
assert.equal(covWithWeekly.hasRules, true);
assert.equal(covWithWeekly.shortageCount, 2); // [09:00,13:00) short 1, [13:00,17:00) short 2

// Act: when neither monthly nor weekly rule exists for that date, hasRules must be false (no dummy fallback)
const covUnset = context.evaluateDayStoreCoverage(
  'S1',
  '2026-11-03', // Tuesday
  [{ startTime: '09:00', endTime: '17:00', staffId: 'U1' }],
  [],
  weeklyRules
);
// Assert
assert.equal(covUnset.hasRules, false);
assert.equal(covUnset.segments.length, 0);
assert.equal(covUnset.shortageCount, 0);

// Assert: invalid shift order throws
assert.throws(
  () =>
    context.evaluateDayStoreCoverage(
      'S1',
      '2026-11-02',
      [{ startTime: '17:00', endTime: '17:00', staffId: 'U1' }],
      [],
      []
    ),
  /シフト時間の前後関係が正しくありません/
);

// An earlier end time is an overnight shift, not an error.
assert.doesNotThrow(() =>
  context.evaluateDayStoreCoverage('S1', '2026-11-02', [{ startTime: '22:00', endTime: '02:00', staffId: 'U1' }], [], [])
);

// 5. Multi-store model construction (2 stores, multi_store, overlap, storeScope, staff filter)
// Arrange
const stores = [
  { storeId: 'S1', name: '鷺ノ宮店', timezone: 'Asia/Tokyo', status: 'active' },
  { storeId: 'S2', name: '野方店', timezone: 'Asia/Tokyo', status: 'active' },
];
const shiftsByStore = new Map([
  [
    'S1',
    [
      { shiftId: 'SH1', storeId: 'S1', storeName: '鷺ノ宮店', staffId: 'U1', staffName: 'スタッフ1', date: '2026-11-02', startTime: '09:00', endTime: '13:00', status: 'confirmed' },
      { shiftId: 'SH2', storeId: 'S1', storeName: '鷺ノ宮店', staffId: 'U2', staffName: 'スタッフ2', date: '2026-11-03', startTime: '10:00', endTime: '15:00', status: 'confirmed' },
    ],
  ],
  [
    'S2',
    [
      { shiftId: 'SH3', storeId: 'S2', storeName: '野方店', staffId: 'U1', staffName: 'スタッフ1', date: '2026-11-02', startTime: '14:00', endTime: '18:00', status: 'confirmed' },
      { shiftId: 'SH4', storeId: 'S2', storeName: '野方店', staffId: 'U2', staffName: 'スタッフ2', date: '2026-11-03', startTime: '13:00', endTime: '17:00', status: 'confirmed' },
    ],
  ],
]);
const staffByStore = new Map([
  ['S1', [{ staffId: 'U1', name: 'スタッフ1' }, { staffId: 'U2', name: 'スタッフ2' }]],
  ['S2', [{ staffId: 'U1', name: 'スタッフ1' }, { staffId: 'U2', name: 'スタッフ2' }, { staffId: 'U3', name: 'スタッフ3' }]],
]);
const monthlyRulesByStore = new Map([
  ['S1', []],
  ['S2', []],
]);
const weeklyRulesByStore = new Map([
  ['S1', [{ storeId: 'S1', weekday: 1, startTime: '09:00', endTime: '17:00', requiredCount: 2 }]],
  ['S2', []],
]);

// Act
const allModel = context.buildConfirmedShiftsModel({
  month: '2026-11',
  stores,
  shiftsByStore,
  staffByStore,
  monthlyRulesByStore,
  weeklyRulesByStore,
  storeScope: 'all',
  selectedStaffIds: null,
});

// Assert: 2 stores visible, multi_store & overlap flagged across stores
assert.equal(allModel.visibleStores.length, 2);
const nov02S1 = allModel.dayEntriesMap.get('2026-11-02').stores.find((s) => s.storeId === 'S1');
const nov02S2 = allModel.dayEntriesMap.get('2026-11-02').stores.find((s) => s.storeId === 'S2');
assert.equal(nov02S1.shifts[0].conflictKind, 'multi_store');
assert.equal(nov02S2.shifts[0].conflictKind, 'multi_store');

const nov03S1 = allModel.dayEntriesMap.get('2026-11-03').stores.find((s) => s.storeId === 'S1');
const nov03S2 = allModel.dayEntriesMap.get('2026-11-03').stores.find((s) => s.storeId === 'S2');
assert.equal(nov03S1.shifts[0].conflictKind, 'overlap');
assert.equal(nov03S2.shifts[0].conflictKind, 'overlap');

const nightModel = context.buildConfirmedShiftsModel({
  month: '2026-11',
  stores,
  shiftsByStore: new Map([['S1', [{ shiftId: 'SH9', storeId: 'S1', storeName: '鷺ノ宮店', staffId: 'U1', staffName: 'スタッフ1', date: '2026-11-02', startTime: '22:00', endTime: '02:00', status: 'confirmed' }]], ['S2', []]]),
  staffByStore,
  monthlyRulesByStore: new Map([['S1', [{ storeId: 'S1', shiftDate: '2026-11-03', startTime: '00:00', endTime: '02:00', requiredCount: 1 }]], ['S2', []]]),
  weeklyRulesByStore: new Map([['S1', []], ['S2', []]]),
  storeScope: 'all',
  selectedStaffIds: null,
});
const carriedDay = nightModel.dayEntriesMap.get('2026-11-03').stores.find((s) => s.storeId === 'S1');
assert.equal(carriedDay.coverage.shortageCount, 0, 'the after-midnight part covers the next day');
assert.equal(carriedDay.shifts.length, 0, 'the shift is still listed only on its start date');

const s1Summary = allModel.storeSummaries.find((s) => s.storeId === 'S1');
assert.equal(s1Summary.shiftCount, 2);
assert.equal(s1Summary.totalMinutes, 540); // 4h + 5h = 9h
assert.equal(s1Summary.activeDays, 2);
assert.equal(s1Summary.hasRules, true);
assert.ok(s1Summary.shortageDays >= 1);

// Act: single store scope + staff filter
const filteredModel = context.buildConfirmedShiftsModel({
  month: '2026-11',
  stores,
  shiftsByStore,
  staffByStore,
  monthlyRulesByStore,
  weeklyRulesByStore,
  storeScope: 'S2',
  selectedStaffIds: new Set(['U1']),
});
// Assert
assert.equal(filteredModel.visibleStores.length, 1);
assert.equal(filteredModel.visibleStores[0].storeId, 'S2');
assert.equal(filteredModel.dayEntriesMap.get('2026-11-02').stores[0].shifts.length, 1);
assert.equal(filteredModel.dayEntriesMap.get('2026-11-03').stores[0].shifts.length, 0);

// 6. Calendar weeks (Sunday start, padding)
const novWeeks = context.buildCalendarWeeks('2026-11', allModel.dayEntriesMap);
assert.equal(novWeeks.length, 5);
assert.equal(novWeeks[0][0].date, '2026-11-01');
assert.equal(novWeeks[4][1].date, '2026-11-30');
assert.equal(novWeeks[4][2].isPadding, true);

const octModel = context.buildConfirmedShiftsModel({
  month: '2026-10',
  stores,
  shiftsByStore: new Map([['S1', []], ['S2', []]]),
  staffByStore,
  monthlyRulesByStore: new Map([['S1', []], ['S2', []]]),
  weeklyRulesByStore: new Map([['S1', []], ['S2', []]]),
  storeScope: 'all',
  selectedStaffIds: null,
});
const octWeeks = context.buildCalendarWeeks('2026-10', octModel.dayEntriesMap);
// 2026-10-01 is Thursday (4) -> 4 leading padding cells
assert.equal(octWeeks[0].filter((c) => c.isPadding).length, 4);
assert.equal(octWeeks[0][4].date, '2026-10-01');

// 7. Timeline bounds
assert.deepEqual(
  JSON.parse(
    JSON.stringify(
      context.computeTimelineBounds([
        { shifts: [{ startTime: '09:00', endTime: '17:00' }], rules: [] },
      ])
    )
  ),
  { startMinute: 360, endMinute: 1380 }
);
assert.deepEqual(
  JSON.parse(
    JSON.stringify(
      context.computeTimelineBounds([
        { shifts: [{ startTime: '05:15', endTime: '23:30' }], rules: [] },
      ])
    )
  ),
  { startMinute: 300, endMinute: 1440 }
);

// 8. Staff x Date multi-store matrix
const matrix = context.buildMultiStoreStaffMatrix(allModel);
assert.equal(matrix.rows.length, 3); // U1, U2, U3 deduplicated across S1 & S2
const u1Row = matrix.rows.find((r) => r.staffId === 'U1');
assert.equal(u1Row.totalShifts, 2);
assert.equal(u1Row.totalMinutes, 480); // 4h + 4h
assert.equal(u1Row.activeDays, 1); // same day 2026-11-02
assert.equal(u1Row.cells[1].shifts.length, 2); // 2026-11-02 has S1 and S2

// 9. Builder initial query resolution
const resolvedValid = JSON.parse(
  JSON.stringify(context.resolveInitialBuilderSelection('?store=S2&month=2026-12', stores, '2026-11'))
);
assert.deepEqual(resolvedValid, { storeId: 'S2', month: '2026-12' });
const resolvedFallback = JSON.parse(
  JSON.stringify(context.resolveInitialBuilderSelection('?store=UNKNOWN&month=bad', stores, '2026-11'))
);
assert.deepEqual(resolvedFallback, { storeId: 'S1', month: '2026-11' });

// 10. Shortage tooltip formatting
const tooltipText = context.formatShortageTooltip(covWithWeekly);
assert.match(tooltipText, /注意:/);
assert.match(tooltipText, /09:00-13:00 \(配置1\/必要2名\)/);
assert.match(tooltipText, /13:00-17:00 \(配置0\/必要2名\)/);
assert.equal(context.formatShortageTooltip(covWithMonthly), '');

console.log('admin_shifts_ui.cjs: all unit & contract checks passed');
