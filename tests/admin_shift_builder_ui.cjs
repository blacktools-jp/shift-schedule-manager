const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync('static/admin-shift-builder.html', 'utf8');
const shiftEditorPosition = html.indexOf('<section class="panel" aria-labelledby="grid-title">');
const staffingSummaryPosition = html.indexOf('<section class="panel" id="staffing-coverage"');
assert.ok(shiftEditorPosition >= 0 && shiftEditorPosition < staffingSummaryPosition, 'the monthly shift editor should appear before optional analysis panels');
const dayCount = html.match(/^      function monthDayCount\(month\) \{[\s\S]*?^      \}/m);
const dates = html.match(/^      function monthDates\(month\) \{[\s\S]*?^      \}/m);
const validTime = html.match(/^      function isValidShiftTime\(value\) \{[\s\S]*?^      \}/m);
const quarterHourTime = html.match(/^      function isQuarterHourShiftTime\(value\) \{[\s\S]*?^      \}/m);
const showStatus = html.match(/^      function showStatus\(element, message, error = false\) \{[\s\S]*?^      \}/m);
const build = html.match(/^      function buildShiftGridModel\(storeId, month, staff, shifts, requests = \[\]\) \{[\s\S]*?^      \}/m);
assert.ok(dayCount, 'the calendar day count should handle month lengths and leap years');
assert.ok(dates, 'the grid should generate every date for the selected month');
assert.ok(build, 'the month grid should be built from store members and confirmed shifts');
assert.ok(validTime, 'preference times should be validated before they are placed');
assert.ok(quarterHourTime, 'shift time edits should be limited to 15-minute increments');
assert.ok(showStatus, 'shift adjustment loading and error states should update their own status element');
assert.match(showStatus[0], /element\.classList\.toggle\('error', error\)/);
const updateShiftTimes = html.match(/^      function updateDraftShiftTimes\(model, staffId, date, startTime, endTime\) \{[\s\S]*?^      \}/m);
assert.ok(updateShiftTimes, 'a shift time edit should update only the selected draft cell');
const applyRequest = html.match(/^      function applyShiftRequestToDraft\(model, staffId, date, intervalOrdinal\) \{[\s\S]*?^      \}/m);
assert.ok(applyRequest, 'a matching store member preference should be placeable into the shift draft');
const shiftFromRequest = html.match(/^      function shiftFromRequest\(model, staffId, date, currentShift, request\) \{[\s\S]*?^      \}/m);
assert.ok(shiftFromRequest, 'individual and bulk placement should use the same store-scoped shift mapping');
const applyBulkRequests = html.match(/^      function applyShiftRequestsToEmptyDraft\(model\) \{[\s\S]*?^      \}/m);
assert.ok(applyBulkRequests, 'all eligible preferences should be placeable into empty draft cells');
const placedCheck = html.match(/^      function hasShiftRequestBeenPlaced\(cell, request = cell\?\.request\) \{[\s\S]*?^      \}/m);
assert.ok(placedCheck, 'the UI should distinguish an already placed preference from an available action');
const countBulkRequests = html.match(/^      function countEmptyShiftRequests\(model\) \{[\s\S]*?^      \}/m);
assert.ok(countBulkRequests, 'the UI should count preferences that can still be bulk placed');
const preferredStoreNotice = html.match(/^      function preferredStoreCandidateNotice\(model\) \{[\s\S]*?^      \}/m);
assert.ok(preferredStoreNotice, 'filtered store preferences should explain why they are not candidates');
const countEmptyCells = html.match(/^      function countEmptyShiftCells\(model\) \{[\s\S]*?^      \}/m);
assert.ok(countEmptyCells, 'the UI should count empty draft cells before applying standard time');
const createDraftShift = html.match(/^      function createDraftShift\(model, staffId, date, currentShift, startTime, endTime\) \{[\s\S]*?^      \}/m);
assert.ok(createDraftShift, 'standard and requested shifts should use the selected store and staff identity');
const applyStandardTime = html.match(/^      function applyStandardTimeToEmptyDraft\(model, startTime, endTime\) \{[\s\S]*?^      \}/m);
assert.ok(applyStandardTime, 'standard times should apply to empty draft cells only');
const clearDraft = html.match(/^      function clearDraftShift\(model, staffId, date\) \{[\s\S]*?^      \}/m);
assert.ok(clearDraft, 'an existing shift should be removable from the unsaved draft');
const monthlyPayload = html.match(/^      function monthlyDraftPayload\(model\) \{[\s\S]*?^      \}/m);
assert.ok(monthlyPayload, 'the save request should include selected store members and nonempty cells only');
const confirmedSave = html.match(/^      async function runDraftSaveAfterConfirmation\(confirmSave, saveOperation\) \{[\s\S]*?^      \}/m);
assert.ok(confirmedSave, 'saving should be gated by an explicit confirmation');
const laborEstimator = html.match(/^      function calculateDraftLaborCost\(model, hourlyWages\) \{[\s\S]*?^      \}/m);
assert.ok(laborEstimator, 'the current hourly wages should be applied to draft shift durations');
const deviationEstimator = html.match(/^      function calculateDraftShiftDeviations\(model\) \{[\s\S]*?^      \}/m);
assert.ok(deviationEstimator, 'request and draft differences should be computed from the live grid model');
const deviationBuckets = html.match(/^      function calculateDraftShiftDeviationBuckets\(deviations\) \{[\s\S]*?^      \}/m);
const deviationBucketDefinitions = html.match(/^      const DRAFT_SHIFT_DEVIATION_BUCKETS = \[[\s\S]*?^      \];/m);
assert.ok(deviationBuckets && deviationBucketDefinitions, 'requested-day bands should group live deviation rates');
const formatDeviationRate = html.match(/^      function formatDraftDeviationRate\(rate\) \{[\s\S]*?^      \}/m);
const formatDeviationDifference = html.match(/^      function formatDraftDeviationDifference\(value, unit, rate\) \{[\s\S]*?^      \}/m);
assert.ok(formatDeviationRate, 'a missing request baseline should not be rendered as zero percent');
assert.ok(formatDeviationDifference, 'day and hour differences should include their deviation rates');
const filterRows = html.match(/^      function filterShiftGridRows\(model, visibleStaffIds\) \{[\s\S]*?^      \}/m);
const mergeFiltered = html.match(/^      function mergeFilteredDraftModel\(fullModel, updatedFilteredModel\) \{[\s\S]*?^      \}/m);
const buildTransposed = html.match(/^      function buildTransposedShiftGrid\(model, visibleStaffIds\) \{[\s\S]*?^      \}/m);
const buildDailyList = html.match(/^      function buildDailyShiftList\(model, visibleStaffIds, activeOnly = false\) \{[\s\S]*?^      \}/m);
const diffDraft = html.match(/^      function diffDraftChanges\(baselineModel, currentModel\) \{[\s\S]*?^      \}/m);
assert.ok(filterRows && mergeFiltered && buildTransposed && buildDailyList && diffDraft, 'staff filter, vertical/list projections, and diff functions should be defined');

const context = {};
const classifyDiff = html.match(/^      function classifyShiftAssignmentDifference[\s\S]*?^      \}/m);
const classifyBandExclusive = html.match(/^      function classifyShiftBandExclusive\(startM, endM\) \{[\s\S]*?^      \}/m);
const classifySlotBandLabelFn = html.match(/^      function classifySlotBandLabel\(startTime, endTime\) \{[\s\S]*?^      \}/m);
const buildInitialDayFocusSlotsFn = html.match(/^      function buildInitialDayFocusSlots\(storeId, date, existingShifts, monthlyRules, weeklyRules\) \{[\s\S]*?^      \}/m);
const mutateDayFocusSlotsFn = html.match(/^      function mutateDayFocusSlots\(slots, action\) \{[\s\S]*?^      \}/m);
const evaluateDayFocusStaffOptionsFn = html.match(/^      function evaluateDayFocusStaffOptions\(params\) \{[\s\S]*?^      \}/m);
const findDayFocusSlotTimeConflictFn = html.match(/^      function findDayFocusSlotTimeConflict\(storeId, slotId, newStartTime, newEndTime, staffId, otherStoreAssignments\) \{[\s\S]*?^      \}/m);
const stepDayFocusDateFn = html.match(/^      function stepDayFocusDate\(dates, currentDate, delta\) \{[\s\S]*?^      \}/m);
const applyDaySlotsToModelFn = html.match(/^      function applyDaySlotsToModel\(draftModel, savedModel, storeId, date, slots\) \{[\s\S]*?^      \}/m);
assert.ok(classifyBandExclusive && classifySlotBandLabelFn && buildInitialDayFocusSlotsFn && mutateDayFocusSlotsFn && evaluateDayFocusStaffOptionsFn && findDayFocusSlotTimeConflictFn && stepDayFocusDateFn && applyDaySlotsToModelFn, 'Day-Focus pure helper functions must be defined');
vm.runInNewContext(`const weekdays = ['日', '月', '火', '水', '木', '金', '土'];\n${classifyDiff?.[0] || ''}\n${classifyBandExclusive[0]}\n${dayCount[0]}\n${dates[0]}\n${validTime[0]}\n${quarterHourTime?.[0] || ''}\n${build[0]}\n${createDraftShift[0]}\n${updateShiftTimes?.[0] || ''}\n${confirmedSave?.[0] || ''}\n${laborEstimator?.[0] || ''}\n${deviationEstimator?.[0] || ''}\n${deviationBucketDefinitions?.[0] || ''}\n${deviationBuckets?.[0] || ''}\n${formatDeviationRate?.[0] || ''}\n${formatDeviationDifference?.[0] || ''}\n${shiftFromRequest[0]}\n${applyRequest[0]}\n${applyBulkRequests[0]}\n${placedCheck[0]}\n${countBulkRequests[0]}\n${countEmptyCells[0]}\n${applyStandardTime[0]}\n${clearDraft[0]}\n${monthlyPayload[0]}\n${filterRows[0]}\n${mergeFiltered[0]}\n${buildTransposed[0]}\n${buildDailyList[0]}\n${diffDraft[0]}\n${classifySlotBandLabelFn[0]}\n${buildInitialDayFocusSlotsFn[0]}\n${mutateDayFocusSlotsFn[0]}\n${evaluateDayFocusStaffOptionsFn[0]}\n${findDayFocusSlotTimeConflictFn[0]}\n${stepDayFocusDateFn[0]}\n${applyDaySlotsToModelFn[0]}\nglobalThis.build = buildShiftGridModel;\nglobalThis.apply = applyShiftRequestToDraft;\nglobalThis.applyBulk = applyShiftRequestsToEmptyDraft;\nglobalThis.isPlaced = hasShiftRequestBeenPlaced;\nglobalThis.countBulk = countEmptyShiftRequests;\nglobalThis.applyStandard = applyStandardTimeToEmptyDraft;\nglobalThis.clear = clearDraftShift;\nglobalThis.monthlyPayload = monthlyDraftPayload;\nglobalThis.updateTimes = updateDraftShiftTimes;\nglobalThis.runConfirmedSave = runDraftSaveAfterConfirmation;\nglobalThis.estimateLabor = calculateDraftLaborCost;\nglobalThis.estimateDeviations = calculateDraftShiftDeviations;\nglobalThis.estimateDeviationBuckets = calculateDraftShiftDeviationBuckets;\nglobalThis.formatDeviationRate = formatDraftDeviationRate;\nglobalThis.formatDeviation = formatDraftDeviationDifference;\nglobalThis.filterRows = filterShiftGridRows;\nglobalThis.mergeFiltered = mergeFilteredDraftModel;\nglobalThis.buildTransposed = buildTransposedShiftGrid;\nglobalThis.buildDailyList = buildDailyShiftList;\nglobalThis.diffDraft = diffDraftChanges;\nglobalThis.classifyShiftAssignmentDifference = classifyShiftAssignmentDifference;\nglobalThis.classifySlotBandLabel = classifySlotBandLabel;\nglobalThis.buildInitialDayFocusSlots = buildInitialDayFocusSlots;\nglobalThis.mutateDayFocusSlots = mutateDayFocusSlots;\nglobalThis.evaluateDayFocusStaffOptions = evaluateDayFocusStaffOptions;\nglobalThis.findDayFocusSlotTimeConflict = findDayFocusSlotTimeConflict;\nglobalThis.stepDayFocusDate = stepDayFocusDate;\nglobalThis.applyDaySlotsToModel = applyDaySlotsToModel;`, context);
const staff = [
  { staffId: 'U1', name: 'Staff One' }
];
const shifts = [{
  shiftId: 'SH-1', storeId: 'S1', staffId: 'U1', date: '2026-11-02',
  startTime: '10:00', endTime: '14:00'
}];
const requests = [
  { staffId: 'U1', targetMonth: '2026-11', date: '2026-11-01', preferredStart: '09:00', preferredEnd: '13:00', preferredStoreId: null },
  { staffId: 'U2', targetMonth: '2026-11', date: '2026-11-01', preferredStart: '11:00', preferredEnd: '15:00', preferredStoreId: null }
];
const grid = context.build('S1', '2026-11', staff, shifts, requests);
const splitIntervalRequest = {
  staffId: 'U1', targetMonth: '2026-11', date: '2026-11-06',
  preferredStart: '09:00', preferredEnd: '12:00', preferredStoreId: 'S1',
  additionalIntervals: [
    { ordinal: 1, preferredStart: '13:00', preferredEnd: '17:00', preferredStoreId: 'S2' }
  ]
};
const firstStoreSplitGrid = context.build('S1', '2026-11', staff, [], [splitIntervalRequest]);
const secondStoreSplitGrid = context.build('S2', '2026-11', staff, [], [splitIntervalRequest]);
assert.deepEqual(
  JSON.parse(JSON.stringify(firstStoreSplitGrid.rows[0].cells[5].requests.map(({ intervalOrdinal, preferredStart, preferredEnd, preferredStoreId }) => ({ intervalOrdinal, preferredStart, preferredEnd, preferredStoreId })))),
  [{ intervalOrdinal: 0, preferredStart: '09:00', preferredEnd: '12:00', preferredStoreId: 'S1' }],
  'the first store should expose the primary interval only'
);
assert.deepEqual(
  JSON.parse(JSON.stringify(secondStoreSplitGrid.rows[0].cells[5].requests.map(({ intervalOrdinal, preferredStart, preferredEnd, preferredStoreId }) => ({ intervalOrdinal, preferredStart, preferredEnd, preferredStoreId })))),
  [{ intervalOrdinal: 1, preferredStart: '13:00', preferredEnd: '17:00', preferredStoreId: 'S2' }],
  'the second store should expose the child interval with its own time and store'
);
const secondStoreSplitPlaced = context.apply(secondStoreSplitGrid, 'U1', '2026-11-06', 1);
assert.equal(secondStoreSplitPlaced.rows[0].cells[5].shift.startTime, '13:00');
assert.equal(secondStoreSplitPlaced.rows[0].cells[5].shift.endTime, '17:00');
const ambiguousIntervalsRequest = {
  ...splitIntervalRequest,
  date: '2026-11-07',
  preferredStoreId: null,
  additionalIntervals: [
    { ordinal: 1, preferredStart: '13:00', preferredEnd: '15:00', preferredStoreId: null }
  ]
};
const ambiguousGrid = context.build('S1', '2026-11', staff, [], [ambiguousIntervalsRequest]);
assert.equal(context.countBulk(ambiguousGrid), 0, 'bulk placement must not choose between multiple eligible ranges');
const ambiguousBulk = context.applyBulk(ambiguousGrid);
assert.equal(ambiguousBulk.placedCount, 0);
assert.equal(ambiguousBulk.skippedAmbiguousCount, 1);
assert.equal(ambiguousBulk.model.rows[0].cells[6].shift, null);
const preferredStoreNoticeContext = {};
vm.runInNewContext(`${preferredStoreNotice[0]}\nglobalThis.preferredStoreNotice = preferredStoreCandidateNotice;`, preferredStoreNoticeContext);
assert.equal(context.isQuarterHourShiftTime('12:15'), true);
assert.equal(context.isQuarterHourShiftTime('12:07'), false);
const movedAndResized = context.updateTimes(grid, 'U1', '2026-11-02', '10:15', '14:30');
assert.equal(movedAndResized.rows[0].cells[1].shift.startTime, '10:15', 'a shift can move in a 15-minute increment');
assert.equal(movedAndResized.rows[0].cells[1].shift.endTime, '14:30', 'a shift can also be resized in a 15-minute increment');
assert.equal(movedAndResized.rows[0].cells[1].shift.shiftId, 'SH-1', 'editing should preserve the confirmed shift identity');
assert.equal(grid.rows[0].cells[1].shift.startTime, '10:00', 'editing a time should preserve the source draft');
const quarterAccepted = context.updateTimes(grid, 'U1', '2026-11-02', '12:15', '16:15');
assert.equal(quarterAccepted.rows[0].cells[1].shift.startTime, '12:15', '12:15 should be accepted');
assert.throws(() => context.updateTimes(grid, 'U1', '2026-11-02', '12:07', '16:00'), /15分刻み/);
assert.throws(() => context.updateTimes(grid, 'U1', '2026-11-02', '10:15', '10:00'), /15分刻み/);
assert.equal(context.updateTimes(grid, 'U1', '2026-11-02', '22:00', '02:00').rows[0].cells[1].shift.endTime, '02:00', 'an overnight shift can be entered');
assert.throws(() => context.updateTimes(grid, 'U1', '2026-11-02', '10:00', '10:00'), /15分刻み/);
const laborGrid = context.build('S1', '2026-11', staff, [{ ...shifts[0], date: '2026-11-02', startTime: '09:00', endTime: '13:00' }]);
const laborCost = context.estimateLabor(laborGrid, [{ storeId: 'S1', staffId: 'U1', hourlyWage: 1300 }]);
assert.equal(laborCost.days[0].hours, 4);
assert.equal(laborCost.days[0].estimatedCost, 5200);
assert.equal(laborCost.totalEstimatedCost, 5200);
assert.throws(() => context.estimateLabor(laborGrid, []), /時給/);
assert.throws(() => context.estimateLabor(laborGrid, [{ storeId: 'S1', staffId: 'U1', hourlyWage: null }]), /時給/);
assert.throws(() => context.estimateLabor(laborGrid, [{ storeId: 'S2', staffId: 'U1', hourlyWage: 1300 }]), /店舗別の時給/);
assert.throws(() => context.estimateLabor({ ...laborGrid, rows: [{ ...laborGrid.rows[0], cells: laborGrid.rows[0].cells.map((cell) => cell.date === '2026-11-02' ? { ...cell, shift: { ...cell.shift, endTime: '09:00' } } : cell) }] }, [{ storeId: 'S1', staffId: 'U1', hourlyWage: 1300 }]), /シフト/);
const overnightGrid = context.build('S1', '2026-11', staff, [{ ...shifts[0], date: '2026-11-02', startTime: '22:00', endTime: '02:00' }]);
assert.equal(context.estimateLabor(overnightGrid, [{ storeId: 'S1', staffId: 'U1', hourlyWage: 1300 }]).days[0].hours, 4, 'a saved overnight shift ends on the following day');
const deviationModel = context.build('S1', '2026-12', staff, [{ ...shifts[0], date: '2026-12-02', startTime: '09:00', endTime: '14:00' }], [
  { staffId: 'U1', targetMonth: '2026-12', date: '2026-12-01', preferredStart: '09:00', preferredEnd: '13:00', preferredStoreId: null },
  { staffId: 'U1', targetMonth: '2026-12', date: '2026-12-02', preferredStart: '09:00', preferredEnd: '13:00', preferredStoreId: null }
]);
const dayOffModel = context.build('S1', '2026-12', staff, [], [
  { staffId: 'U1', targetMonth: '2026-12', date: '2026-12-03', preferredStart: '00:00', preferredEnd: '00:00', preferredStoreId: null }
]);
assert.equal(context.estimateDeviations(dayOffModel)[0].requestedDays, 0, 'a requested day off is not a requested working day');
const deviation = context.estimateDeviations(deviationModel)[0];
assert.equal(deviation.requestedDays, 2);
assert.equal(deviation.requestedHours, 8);
assert.equal(deviation.draftDays, 1);
assert.equal(deviation.draftHours, 5);
assert.equal(deviation.dayDifference, -1);
assert.equal(deviation.hourDifference, -3);
assert.equal(deviation.dayDifferenceRate, -50);
assert.equal(deviation.hourDifferenceRate, -37.5);
const averagedBuckets = context.estimateDeviationBuckets([
  { requestedDays: 1, dayDifferenceRate: -100, hourDifferenceRate: -100 },
  { requestedDays: 3, dayDifferenceRate: 100, hourDifferenceRate: 50 },
  { requestedDays: 4, dayDifferenceRate: -25, hourDifferenceRate: -20 },
  { requestedDays: 0, dayDifferenceRate: null, hourDifferenceRate: null }
]);
assert.equal(averagedBuckets[0].label, '1〜3日');
assert.equal(averagedBuckets[0].count, 2);
assert.equal(averagedBuckets[0].averageDayRate, 0, 'bucket averages should be unweighted means of staff percentages');
assert.equal(averagedBuckets[0].averageHourRate, -25);
assert.equal(averagedBuckets[1].count, 1);
assert.equal(averagedBuckets[1].averageDayRate, -25);
assert.equal(averagedBuckets[2].count, 0);
assert.equal(averagedBuckets[2].averageDayRate, null);
assert.equal(context.formatDeviation(-1, '日', -50), '-1日 (-50.0%)');
assert.equal(context.formatDeviation(-3, '時間', -37.5), '-3時間 (-37.5%)');
assert.equal(context.formatDeviation(0, '日', null), '0日 (希望なし)');
const roundedDeviationModel = context.build('S1', '2026-12', staff, [{ ...shifts[0], date: '2026-12-01', startTime: '09:00', endTime: '10:00' }], [
  { staffId: 'U1', targetMonth: '2026-12', date: '2026-12-01', preferredStart: '09:00', preferredEnd: '10:15', preferredStoreId: null }
]);
const roundedDeviation = context.estimateDeviations(roundedDeviationModel)[0];
assert.equal(roundedDeviation.requestedHours, 1.3);
assert.equal(roundedDeviation.draftHours, 1);
assert.ok(Math.abs(roundedDeviation.hourDifference + 0.3) < 0.000001);
const changedDeviationModel = context.updateTimes(deviationModel, 'U1', '2026-12-02', '09:00', '13:00');
assert.equal(context.estimateDeviations(changedDeviationModel)[0].hourDifference, -4, 'a draft time edit should recalculate the deviation');
assert.equal(context.estimateDeviations(context.build('S1', '2026-12', staff, [], []))[0].dayDifferenceRate, null, 'a missing request baseline should remain unknown');
assert.throws(() => context.estimateDeviations({ ...deviationModel, rows: [{ ...deviationModel.rows[0], cells: deviationModel.rows[0].cells.map((cell) => cell.request ? { ...cell, request: { ...cell.request, targetMonth: '2027-01' } } : cell) }] }), /希望差分/);
assert.throws(() => context.estimateDeviations({ ...deviationModel, rows: [{ ...deviationModel.rows[0], cells: deviationModel.rows[0].cells.map((cell) => cell.shift ? { ...cell, shift: { ...cell.shift, storeId: 'S2' } } : cell) }] }), /シフト下書き/);
assert.equal(grid.dates.length, 30);
assert.equal(grid.dates[0].date, '2026-11-01');
assert.equal(grid.dates[0].weekday, '日');
assert.equal(grid.dates[1].weekday, '月');
assert.equal(grid.rows.length, 1);
assert.equal(grid.rows[0].cells[1].shift.startTime, '10:00');
assert.equal(grid.rows[0].cells[0].request.preferredStart, '09:00');
assert.equal(grid.rows[0].cells[0].request.staffId, 'U1', 'only the store member preference should enter this store draft');
const storeScopedRequest = {
  ...requests[0],
  date: '2026-11-05',
  preferredStoreId: 'S2'
};
const wrongStoreGrid = context.build('S1', '2026-11', staff, [], [storeScopedRequest]);
assert.equal(wrongStoreGrid.rawRequests.length, 1, 'rawRequests must preserve excluded store requests across saves');
assert.equal(wrongStoreGrid.rows[0].cells[4].request, null, 'a specified request must not enter a different store draft');
assert.equal(context.countBulk(wrongStoreGrid), 0, 'a specified request for another store must not count as a placement candidate');
assert.equal(context.estimateDeviations(wrongStoreGrid)[0].requestedDays, 0, 'another store request must not affect this store deviation');
assert.equal(context.apply(wrongStoreGrid, 'U1', '2026-11-05'), wrongStoreGrid, 'single placement must not use a request for another store');
assert.equal(context.applyBulk(wrongStoreGrid).placedCount, 0, 'bulk placement must not use a request for another store');
assert.equal(preferredStoreNoticeContext.preferredStoreNotice(wrongStoreGrid), '希望店舗指定またはスタッフの所属状態により、希望1件は選択店舗の候補ではありません。店舗とスタッフの有効な所属を確認してください。');
const matchingStoreGrid = context.build('S2', '2026-11', staff, [], [storeScopedRequest]);
assert.equal(matchingStoreGrid.rows[0].cells[4].request.preferredStoreId, 'S2', 'a specified request remains available in its chosen store');
assert.equal(context.apply(matchingStoreGrid, 'U1', '2026-11-05').rows[0].cells[4].shift.storeId, 'S2');
const anyStoreRequest = { ...requests[0], date: '2026-11-06', preferredStoreId: null };
const affiliatedStoreGrid = context.build('S2', '2026-11', staff, [], [anyStoreRequest]);
assert.equal(affiliatedStoreGrid.rows[0].cells[5].request.preferredStoreId, null, 'NULL requests remain candidates in an affiliated store');
assert.equal(context.applyBulk(affiliatedStoreGrid).model.rows[0].cells[5].shift.storeId, 'S2');
const unstaffedStoreGrid = context.build('S2', '2026-11', [], [], [anyStoreRequest]);
assert.equal(context.countBulk(unstaffedStoreGrid), 0, 'a NULL request is not a candidate when the selected store has no affiliated staff row');
const staleAffiliationGrid = context.build('S2', '2026-11', [], [], [storeScopedRequest]);
assert.equal(context.countBulk(staleAffiliationGrid), 0);
assert.equal(preferredStoreNoticeContext.preferredStoreNotice(staleAffiliationGrid), '希望店舗指定またはスタッフの所属状態により、希望1件は選択店舗の候補ではありません。店舗とスタッフの有効な所属を確認してください。', 'a removed affiliation should explain why its request has no candidate');
assert.equal(preferredStoreNoticeContext.preferredStoreNotice(unstaffedStoreGrid), '希望店舗指定またはスタッフの所属状態により、希望1件は選択店舗の候補ではありません。店舗とスタッフの有効な所属を確認してください。', 'an any-store request with no active selected-store member should explain why it is unavailable');
const { preferredStoreId: _omittedPreference, ...requestWithoutStoreField } = requests[0];
assert.throws(() => context.build('S1', '2026-11', staff, [], [requestWithoutStoreField]), /店舗\/月別希望/);
const placed = context.apply(grid, 'U1', '2026-11-01');
assert.equal(placed.rows[0].cells[0].shift.storeId, 'S1');
assert.equal(placed.rows[0].cells[0].shift.staffId, 'U1');
assert.equal(placed.rows[0].cells[0].shift.date, '2026-11-01');
assert.equal(placed.rows[0].cells[0].shift.startTime, '09:00');
assert.equal(placed.rows[0].cells[0].shift.endTime, '13:00');
assert.equal(context.isPlaced(placed.rows[0].cells[0]), true);
assert.equal(context.isPlaced(grid.rows[0].cells[1]), false);
assert.equal(grid.rows[0].cells[0].shift, null, 'placing a request must preserve the original draft object');
assert.equal(placed.rows[0].cells[1].shift.startTime, '10:00', 'an unrelated existing draft cell must be preserved');
const savePayload = context.monthlyPayload(grid);
assert.deepEqual(Array.from(savePayload.staffIds), ['U1']);
assert.equal(savePayload.shifts.length, 1);
assert.equal(savePayload.shifts[0].shiftId, 'SH-1');
assert.equal(savePayload.shifts[0].date, '2026-11-02');
const clearedGrid = context.clear(grid, 'U1', '2026-11-02');
assert.equal(clearedGrid.rows[0].cells[1].shift, null);
assert.equal(grid.rows[0].cells[1].shift.shiftId, 'SH-1', 'clearing should not mutate the loaded schedule');
assert.equal(context.monthlyPayload(clearedGrid).shifts.length, 0, 'an empty cell should be omitted for cancellation');
assert.equal(context.clear(clearedGrid, 'U1', '2026-11-02'), clearedGrid, 'clearing an empty cell should be a no-op');
assert.throws(() => context.monthlyPayload({ ...grid, rows: [{ ...grid.rows[0], cells: grid.rows[0].cells.map((cell) => cell.date === '2026-11-02' ? { ...cell, shift: { ...shifts[0], startTime: '25:00' } } : cell) }] }), /店舗\/月別シフト/);
const replacementRequest = { staffId: 'U1', targetMonth: '2026-11', date: '2026-11-02', preferredStart: '08:00', preferredEnd: '12:00', preferredStoreId: null };
const withReplacementRequest = context.build('S1', '2026-11', staff, shifts, [...requests, replacementRequest]);
const replaced = context.apply(withReplacementRequest, 'U1', '2026-11-02');
assert.equal(replaced.rows[0].cells[1].shift.shiftId, 'SH-1', 'placing over a confirmed shift must retain its update identity');
assert.equal(replaced.rows[0].cells[1].shift.startTime, '08:00');
assert.equal(context.apply(placed, 'U1', '2026-11-03'), placed, 'a date without a request must leave the draft untouched');
assert.equal(context.apply(placed, 'U2', '2026-11-01'), placed, 'a non-member preference must leave the draft untouched');
const bulkRequests = [
  requests[0],
  replacementRequest,
  { staffId: 'U1', targetMonth: '2026-11', date: '2026-11-03', preferredStart: '12:00', preferredEnd: '16:00', preferredStoreId: null },
  { staffId: 'U1', targetMonth: '2026-11', date: '2026-11-04', preferredStart: '13:00', preferredEnd: '17:00', preferredStoreId: null },
  requests[1]
];
const bulkGrid = context.build('S1', '2026-11', staff, shifts, bulkRequests);
assert.equal(context.countBulk(bulkGrid), 3);
const bulkPlaced = context.applyBulk(bulkGrid);
assert.equal(bulkPlaced.placedCount, 3, 'bulk placement should fill only three empty member cells');
assert.equal(context.countBulk(bulkPlaced.model), 0, 'the UI should report no remaining empty preference cells');
assert.equal(bulkPlaced.model.rows[0].cells[0].shift.startTime, '09:00');
assert.equal(bulkPlaced.model.rows[0].cells[1].shift.shiftId, 'SH-1', 'bulk placement must preserve an existing draft cell');
assert.equal(bulkPlaced.model.rows[0].cells[1].shift.startTime, '10:00');
assert.equal(bulkPlaced.model.rows[0].cells[2].shift.startTime, '12:00');
assert.equal(bulkPlaced.model.rows[0].cells[3].shift.startTime, '13:00');
assert.equal(context.isPlaced(bulkPlaced.model.rows[0].cells[0]), true);
assert.equal(context.isPlaced(bulkPlaced.model.rows[0].cells[1]), false, 'an existing shift with different times must remain actionable');
assert.equal(context.isPlaced({ shift: null, request: null }), false);
assert.equal(bulkGrid.rows[0].cells[0].shift, null, 'bulk placement must preserve the original draft');
const noOpBulk = context.applyBulk(bulkPlaced.model);
assert.equal(noOpBulk.placedCount, 0, 'a repeated bulk action must not add duplicate shifts');
assert.equal(noOpBulk.model, bulkPlaced.model);
const invalidBulkGrid = {
  ...bulkGrid,
  rows: bulkGrid.rows.map((row) => ({
    ...row,
    cells: row.cells.map((cell) => cell.date === '2026-11-04'
      ? {
          ...cell,
          request: { ...cell.request, preferredStart: '99:99' },
          requests: cell.requests.map((request) => ({ ...request, preferredStart: '99:99' }))
        }
      : cell)
  }))
};
assert.throws(() => context.applyBulk(invalidBulkGrid), /店舗\/月別希望/);
assert.equal(bulkGrid.rows[0].cells[0].shift, null, 'invalid bulk data must not partially change the source draft');
const standardApplied = context.applyStandard(grid, '09:00', '17:00');
assert.equal(standardApplied.updatedCount, 29);
assert.equal(standardApplied.model.rows[0].cells[0].shift.startTime, '09:00');
assert.equal(standardApplied.model.rows[0].cells[0].shift.endTime, '17:00');
assert.equal(standardApplied.model.rows[0].cells[1].shift.startTime, '10:00', 'standard time must not overwrite an existing shift');
assert.equal(standardApplied.model.rows[0].cells[1].shift.endTime, '14:00');
assert.equal(grid.rows[0].cells[0].shift, null, 'standard time application must preserve the source draft');
assert.throws(() => context.applyStandard(grid, '', '17:00'), /標準時間/);
assert.throws(() => context.applyStandard(grid, '25:00', '17:00'), /標準時間/);
assert.equal(grid.rows[0].cells[0].shift, null, 'invalid standard times must leave the whole draft unchanged');
assert.equal(context.build('ST-01', '2024-02', [], []).dates.length, 29);
assert.throws(() => context.build('ST-01', '2026-13', staff, shifts), /対象月/);
assert.throws(() => context.build('ST-01', '2026-11', staff, [
  { ...shifts[0], storeId: 'S2' }
]), /店舗\/月別シフト/);
assert.throws(() => context.build('ST-01', '2026-11', staff, [
  { ...shifts[0], date: '2026-10-31' }
]), /店舗\/月別シフト/);
assert.throws(() => context.build('S1', '2026-11', staff, shifts, [
  { ...requests[0], date: '2026-10-31' }
]), /店舗\/月別希望/);
assert.throws(() => context.build('S1', '2026-11', staff, shifts, [
  requests[0], requests[0]
]), /店舗\/月別希望/);
assert.throws(() => context.build('S1', '2026-11', staff, shifts, [
  { ...requests[0], preferredStart: '25:00' }
]), /店舗\/月別希望/);

const refresh = html.match(/^      async function refreshGrid\(\) \{[\s\S]*?^      \}/m);
assert.ok(refresh, 'the grid should load on the selected store and month');
assert.match(refresh[0], /\/api\/stores\/\$\{encodedStoreId\}\/shift-staff/);
assert.match(refresh[0], /\/api\/stores\/\$\{encodedStoreId\}\/shifts\?month=\$\{encodedMonth\}/);
assert.match(refresh[0], /\/api\/admin\/shift-requests\/\$\{encodedMonth\}/);
assert.match(refresh[0], /Promise\.all\(\[/);
assert.match(refresh[0], /requestId !== state\.requestId/);
assert.match(refresh[0], /renderLoadError\(error\.message\)/);
assert.match(html, /希望を配置/);
assert.match(html, /addEventListener\('click', placeRequestedShift\)/);
assert.match(html, /id="place-request-bulk"/);
assert.match(html, /addEventListener\('click', placeAllShiftRequests\)/);
assert.match(html, /配置できる希望はありません/);
assert.match(html, /id="standard-start-time"/);
assert.match(html, /id="standard-end-time"/);
assert.match(html, /id="standard-start-time" type="time" value="09:00"/);
assert.match(html, /id="standard-end-time" type="time" value="17:00"/);
assert.match(html, /id="apply-standard-time"/);
assert.match(html, /addEventListener\('click', applyStandardShiftTime\)/);
assert.match(html, /id="save-shifts"/);
assert.match(html, /addEventListener\('click', saveMonthlyDraft\)/);
assert.match(html, /id="shift-time-dialog"/);
assert.match(html, /id="shift-edit-start" type="time" step="900" required/);
assert.match(html, /id="shift-edit-end" type="time" step="900" required/);
assert.match(html, /data-shift-edit/);
assert.match(html, /時間を変更/);
assert.match(html, /addEventListener\('click', openShiftTimeEditor\)/);
assert.match(html, /addEventListener\('click', applyShiftTimeEditor\)/);
assert.match(html, /勤務時間を下書きに反映しました。保存はしていません。/);
const saveFunction = html.match(/^      async function saveMonthlyDraft\(\) \{[\s\S]*?^      \}/m);
assert.ok(saveFunction, 'the save action should retain draft edits until confirmation');
assert.match(saveFunction[0], /runDraftSaveAfterConfirmation\(/);
assert.match(saveFunction[0], /window\.confirm\(/);
assert.match(saveFunction[0], /保存をキャンセルしました。下書きは保持しています。/);
assert.ok(saveFunction[0].indexOf('window.confirm(') < saveFunction[0].indexOf('state.saving = true'), 'confirmation should happen before save state or network activity');
assert.match(html, /id="draft-labor-cost"/);
assert.match(html, /id="draft-labor-cost-status"/);
assert.match(html, /id="draft-labor-cost-total"/);
assert.match(html, /id="draft-labor-cost-days"/);
assert.match(html, /今日時点の時給/);
assert.match(html, /今日時点の時給が登録されていません/);
assert.match(html, /function renderDraftLaborCost\(model = state\.model\)/);
assert.match(html, /function refreshDraftHourlyWages\(storeId\)/);
assert.match(html, /shift-wages\/for-date/);
assert.match(html, /id="draft-shift-deviation"/);
assert.match(html, /id="draft-shift-deviation-status"/);
assert.match(html, /id="draft-shift-deviation-list"/);
assert.match(html, /id="draft-shift-deviation-bucket-body"/);
assert.match(html, /希望日数帯ごとの平均乖離率/);
assert.match(html, /function renderDraftShiftDeviations\(model = state\.model\)/);
assert.match(html, /希望と下書きの差/);
assert.match(html, /希望またはシフトを読み込めないため、差分を確認できません。/);
const gridRenderer = html.match(/^      function renderGrid\(model\) \{[\s\S]*?^      \}/m);
assert.ok(gridRenderer);
assert.match(gridRenderer[0], /renderDraftShiftDeviations\(model\)/);
assert.match(gridRenderer[0], /preferredStoreCandidateNotice\(model\)/);
assert.match(gridRenderer[0], /item\.requests/);
assert.match(gridRenderer[0], /hasShiftRequestBeenPlaced\(item, request\)/);
const placementHandler = html.match(/^      function placeRequestedShift\(event\) \{[\s\S]*?^      \}/m);
assert.ok(placementHandler);
assert.match(placementHandler[0], /intervalOrdinal/);
assert.match(html, /id="preferred-store-notice"/);
assert.match(html, /\/api\/admin\/stores\/\$\{storeId\}\/shifts\/\$\{month\}/);
assert.match(html, /x-csrf-token/);
assert.match(html, /data-shift-clear/);
assert.match(html, /取消履歴に残ります/);
assert.doesNotMatch(html, /innerHTML/);
assert.match(html, /id="shift-grid"/);
assert.match(html, /id="store-select"/);
assert.match(html, /id="target-month"/);
assert.match(html, /id="mobile-day-select"/);
assert.match(html, /id="mobile-day-staff"/);
assert.match(html, /function renderSelectedMobileDay\(\)/);
assert.match(html, /function createRequestPlacementButton\(staffId, staffName, date, request, placed\)/);
assert.match(html, /dataset\.intervalOrdinal/);
assert.match(html, /配置済み/);
assert.match(html, /data-shift-placement/);
assert.match(html, /月間シフトの下書き/);
assert.match(html, /\.grid-scroll \{ display:none; \}/);
assert.match(html, /\.mobile-day-view \{ display:block; \}/);

// Zero-length (00:00-00:00) shift request handling & Pattern A+B default view assertions
const zeroLengthRequests = [
  {
    staffId: 'U1', targetMonth: '2026-11', date: '2026-11-03',
    preferredStart: '00:00', preferredEnd: '00:00', preferredStoreId: null
  }
];
const zeroLengthGrid = context.build('S1', '2026-11', staff, [], zeroLengthRequests);
assert.equal(zeroLengthGrid.rows[0].cells[2].requests.length, 0, 'zero-length 00:00-00:00 request should be skipped cleanly');
assert.throws(
  () => context.build('S1', '2026-11', staff, [], [{
    staffId: 'U1', targetMonth: '2026-11', date: '2026-11-03',
    preferredStart: '18:00', preferredEnd: '10:00', preferredStoreId: null
  }]),
  /店舗\/月別希望の形式が正しくありません/,
  'reversed time request must still throw validation error'
);
assert.match(html, /coverageView:\s*'day'/, 'daily Gantt chart should be enabled by default alongside the monthly matrix');
assert.match(html, /id="store-quick-tabs"/, 'quick store switcher tabs should exist');

// Staff filter, vertical matrix, daily list, and diff pure function tests (T-001)
const twoStaff = [{ staffId: 'U1', name: 'Staff One' }, { staffId: 'U2', name: 'Staff Two' }];
const twoStaffGrid = context.build('S1', '2026-11', twoStaff, [
  { shiftId: 'SH-1', storeId: 'S1', staffId: 'U1', date: '2026-11-02', startTime: '10:00', endTime: '14:00' },
  { shiftId: 'SH-2', storeId: 'S1', staffId: 'U2', date: '2026-11-01', startTime: '10:00', endTime: '14:00' }
], [
  { staffId: 'U1', targetMonth: '2026-11', date: '2026-11-01', preferredStart: '09:00', preferredEnd: '13:00', preferredStoreId: null }
]);
const filteredRows = context.filterRows(twoStaffGrid, ['U2']);
assert.equal(filteredRows.length, 1);
assert.equal(filteredRows[0].staffId, 'U2');
const stdAppliedOnFiltered = context.applyStandard({ ...twoStaffGrid, rows: filteredRows }, '09:00', '17:00');
const mergedModel = context.mergeFiltered(twoStaffGrid, stdAppliedOnFiltered.model);
assert.equal(mergedModel.rows[0].cells[0].shift, null, 'hidden staff U1 empty cell must remain untouched');
assert.equal(mergedModel.rows[0].cells[1].shift.startTime, '10:00', 'hidden staff U1 existing shift must remain preserved');
assert.equal(mergedModel.rows[1].cells[1].shift.startTime, '09:00', 'visible staff U2 empty cell receives standard time');
assert.deepEqual(Array.from(context.monthlyPayload(mergedModel).staffIds), ['U1', 'U2'], 'monthlyPayload must preserve hidden staffIds');
assert.throws(() => context.filterRows(twoStaffGrid, 'U1'), /表示スタッフ条件の形式が正しくありません/);
assert.throws(() => context.mergeFiltered(twoStaffGrid, { ...twoStaffGrid, storeId: 'S2' }), /店舗または対象月が異なる下書きはマージできません/);

const transposedOne = context.buildTransposed(twoStaffGrid, ['U1']);
assert.equal(transposedOne.staffColumns.length, 1);
assert.equal(transposedOne.dateRows.length, 30);
assert.equal(transposedOne.dateRows[0].date, '2026-11-01');
assert.equal(transposedOne.dateRows[0].entries[0].staffId, 'U1');

const dailyListActiveOnly = context.buildDailyList(twoStaffGrid, ['U1', 'U2'], true);
assert.equal(dailyListActiveOnly.length, 30);
assert.equal(dailyListActiveOnly[0].assignedCount, 1);
assert.equal(dailyListActiveOnly[0].requestCount, 1);
assert.equal(dailyListActiveOnly[0].totalVisibleStaffCount, 2);
assert.equal(dailyListActiveOnly[0].items.length, 2, 'day 1 has U1 request and U2 shift');
assert.equal(dailyListActiveOnly[2].items.length, 0, 'empty day 3 has 0 items when activeOnly is true');
const dailyListAll = context.buildDailyList(twoStaffGrid, ['U1', 'U2'], false);
assert.equal(dailyListAll[2].items.length, 2, 'empty day 3 has 2 items when activeOnly is false');

const editedForDiff = context.updateTimes(grid, 'U1', '2026-11-02', '10:15', '14:30');
assert.deepEqual(JSON.parse(JSON.stringify(context.diffDraft(grid, editedForDiff))), { dirty: true, changedCount: 1 });
const revertedForDiff = context.updateTimes(editedForDiff, 'U1', '2026-11-02', '10:00', '14:00');
assert.deepEqual(JSON.parse(JSON.stringify(context.diffDraft(grid, revertedForDiff))), { dirty: false, changedCount: 0 });
assert.deepEqual(JSON.parse(JSON.stringify(context.diffDraft(null, grid))), { dirty: false, changedCount: 0 });
assert.throws(() => context.diffDraft({}, grid), /シフト下書きの比較データが正しくありません/);

// 3-view switcher & checkbox staff filter DOM/event contract assertions (T-002)
assert.match(html, /id="draft-view-switcher"/);
assert.match(html, /data-draft-view="matrix"/);
assert.match(html, /data-draft-view="transposed"/);
assert.match(html, /data-draft-view="day-list"/);
assert.match(html, /id="draft-staff-filter-bar"/);
assert.match(html, /id="staff-filter-all"/);
assert.match(html, /id="staff-filter-none"/);
assert.match(html, /id="draft-staff-filter-list"/);
assert.match(html, /id="transposed-scroll-wrap"/);
assert.match(html, /id="shift-transposed-grid"/);
assert.match(html, /id="day-list-wrap"/);
assert.match(html, /id="day-list-active-only"/);
assert.match(html, /id="shift-day-list"/);
assert.match(html, /function renderTransposedGrid\(model\)/);
assert.match(html, /function renderDailyShiftList\(model\)/);
assert.match(gridRenderer[0], /renderMobileDay\(model\)/, 'renderMobileDay must always receive full model so state.model does not lose hidden staff');
assert.match(html, /id="unsaved-sticky-bar"/);
assert.match(html, /id="discard-draft-changes"/);
assert.match(html, /id="save-shifts-sticky"/);
assert.match(html, /function syncUnsavedUi/);
assert.match(html, /function discardDraftChanges/);
const loadErrorRenderer = html.match(/^      function renderLoadError\(message\) \{[\s\S]*?^      \}/m);
const refreshHelper = html.match(/^      async function refreshGrid\(\) \{[\s\S]*?^      \}/m);
assert.ok(loadErrorRenderer && refreshHelper);
assert.match(loadErrorRenderer[0], /\$\('#matrix-scroll-wrap'\)\.hidden = false;/, 'load error must unhide matrix-scroll-wrap so error row is visible even from transposed/day-list view');
assert.match(refreshHelper[0], /\$\('#matrix-scroll-wrap'\)\.hidden = false;/, 'refreshGrid must unhide matrix-scroll-wrap so loading row is visible even from transposed/day-list view');

const classifyShiftAssignmentDifference = context.classifyShiftAssignmentDifference || context.window?.classifyShiftAssignmentDifference;
assert.equal(typeof classifyShiftAssignmentDifference, 'function', 'classifyShiftAssignmentDifference must be defined');
const norm = (v) => JSON.parse(JSON.stringify(v));
assert.deepEqual(
  norm(classifyShiftAssignmentDifference(null, { intervals: [{ preferredStart: '09:00', preferredEnd: '17:00', preferredStoreId: 'S1' }] })),
  { kind: 'unassigned', reasons: [], isWarning: false }
);
assert.deepEqual(
  norm(classifyShiftAssignmentDifference({ storeId: 'S1', startTime: '09:00', endTime: '17:00' }, { intervals: [{ preferredStart: '09:00', preferredEnd: '17:00', preferredStoreId: 'S1' }] })),
  { kind: 'match', reasons: [], isWarning: false }
);
assert.deepEqual(
  norm(classifyShiftAssignmentDifference({ storeId: 'S1', startTime: '09:00', endTime: '17:00' }, null)),
  { kind: 'no_request', reasons: ['希望なし'], isWarning: true }
);
assert.deepEqual(
  norm(classifyShiftAssignmentDifference({ storeId: 'S1', startTime: '09:00', endTime: '17:00' }, { status: 'day_off', intervals: [] })),
  { kind: 'day_off_request', reasons: ['休み希望'], isWarning: true }
);
const storeTimeDiff = norm(classifyShiftAssignmentDifference(
  { storeId: 'S2', startTime: '10:00', endTime: '18:00' },
  { intervals: [{ preferredStart: '09:00', preferredEnd: '17:00', preferredStoreId: 'S1' }] }
));
assert.equal(storeTimeDiff.isWarning, true);
assert.ok(storeTimeDiff.reasons.includes('店舗差'));
assert.ok(storeTimeDiff.reasons.includes('時間差'));

assert.deepEqual(
  norm(classifyShiftAssignmentDifference(
    { storeId: 'S1', startTime: '09:00', endTime: '13:00' },
    { intervals: [{ preferredStart: '09:00', preferredEnd: '13:00', preferredStoreId: null }, { preferredStart: '17:00', preferredEnd: '21:00', preferredStoreId: 'S1' }] }
  )),
  { kind: 'match', reasons: [], isWarning: false }
);

// Verify staff-multi tab and container presence
assert.match(html, /data-draft-view="staff-multi"/, 'staff-multi tab button must exist');
assert.match(html, /id="staff-multi-wrap"/, 'staff-multi-wrap container must exist');
assert.match(html, /id="staff-multi-container"/, 'staff-multi-container must exist');
assert.match(html, /function renderStaffMultiStoreView/, 'renderStaffMultiStoreView must be defined');
assert.match(html, /function updateStoreDraftShift/, 'updateStoreDraftShift must be defined');
assert.doesNotMatch(html, /day\.dayNumber/, 'renderStaffMultiStoreView must use day.day (from monthDates), not day.dayNumber');

// Shift request hints, priorities, and monthly preference badges
assert.match(html, /function createRequestHintBadges\(/, 'admin shift builder must define createRequestHintBadges');
assert.match(html, /★必須/, 'admin shift builder must render must priority badge');
assert.match(html, /△余裕/, 'admin shift builder must render backup priority badge');
assert.match(html, /↑多め/, 'admin shift builder must render more volume badge');
assert.match(html, /↓少なめ/, 'admin shift builder must render less volume badge');
assert.match(html, /\/shift-requests\/\$\{encodedMonth\}\/preferences/, 'refreshGrid must fetch monthly preferences for staff');
assert.doesNotMatch(html, /innerHTML|outerHTML/);

// Staff detail modal: editable shift requests + save button
assert.match(html, /id="save-staff-detail-requests"/, 'staff detail modal must have save requests button');
assert.match(html, /id="staff-detail-request-status"/, 'staff detail modal must have request save status element');
const collectDetailEntries = html.match(/^      function collectStaffDetailRequestEntries\(rows\) \{[\s\S]*?^      \}/m);
assert.ok(collectDetailEntries, 'collectStaffDetailRequestEntries must be defined');

// Staff multi-store view: D&D move across stores + scroll preservation
const moveStoreShift = html.match(/^      function moveStoreDraftShift\(fromStoreId, toStoreId, month, staffId, date, shiftTimes\) \{[\s\S]*?^      \}/m);
assert.ok(moveStoreShift, 'moveStoreDraftShift must be defined for cross-store D&D');
assert.match(html, /data-multi-store-id/, 'multi-store cells must expose store id for cross-store drop');
assert.match(html, /window\.scrollTo\(/, 'renderStaffMultiStoreView must restore scroll position after rerender');
assert.match(html, /tableScroll\.scrollTop\s*=\s*savedTableScrollTop/, 'renderStaffMultiStoreView must restore inner .grid-scroll vertical scrollTop');
assert.doesNotMatch(html, /diffDraftChanges\([^)]+\)\s*>\s*0/, 'diffDraftChanges returns { dirty, changedCount }, never > 0');
assert.match(html, /staffDetailRenderToken/, 'renderStaffDetailModal must guard against async race conditions');
assert.match(html, /pointercancel/, 'multi-store drag must clean up and restore bar position on pointercancel');
assert.match(html, /function shouldUseMultiStoreSave\(/, 'shouldUseMultiStoreSave helper must unify multi/other-store dirty detection');
const saveAllDirtyStoresFn = html.match(/^      async function saveAllDirtyStores\(\) \{[\s\S]*?^      \}/m);
assert.ok(saveAllDirtyStoresFn, 'saveAllDirtyStores must be defined');
assert.match(saveAllDirtyStoresFn[0], /if\s*\(entry\.isPreClear\)\s*\{[\s\S]*?savedModelsByStore\.set/, 'isPreClear must still sync savedModelsByStore on success');
assert.match(html, /staff-detail-draft-store/, 'staff detail modal must have draft store selector');
assert.match(html, /staff-detail-draft-start/, 'staff detail modal must have draft start time input');
assert.match(html, /staff-detail-draft-end/, 'staff detail modal must have draft end time input');
assert.match(html, /draftReqInputs/, 'rerenderAfterDraftEdit must preserve unsaved request inputs');
assert.match(html, /targetConflict/, 'commitDraftEdit must confirm before overwriting an existing shift in target store');
assert.match(html, /failedStoreDraftLoads/, 'renderStaffDetailModal must warn when affiliated store drafts fail to load');
const applyDetailDraftMatch = html.match(/^      function applyStaffDetailDraftChange\(prevStoreId, nextStoreId, month, staffId, date, startTime, endTime\) \{[\s\S]*?^      \}/m);
assert.ok(applyDetailDraftMatch, 'applyStaffDetailDraftChange must be defined');

// Day-Focus modal DOM & function contract assertions (T-003)
assert.match(html, /id="day-focus-dialog"/, 'day-focus-dialog must exist');
assert.match(html, /id="day-focus-stores-grid"/, 'day-focus-stores-grid must exist');
assert.match(html, /id="day-focus-prev-day"/, 'day-focus-prev-day must exist');
assert.match(html, /id="day-focus-next-day"/, 'day-focus-next-day must exist');
assert.match(html, /id="day-focus-date-select"/, 'day-focus-date-select must exist');
assert.match(html, /dayFocusOpen/, 'all-stores day header must expose data-day-focus-open');
assert.match(html, /async function ensureDayFocusData\(month\)/, 'ensureDayFocusData must be defined');
assert.match(html, /function syncDayFocusStoreSlotsToDraft\(storeId, month, date, slots\)/, 'syncDayFocusStoreSlotsToDraft must be defined');
assert.match(html, /async function openDayFocusModal\(date\)/, 'openDayFocusModal must be defined');
assert.match(html, /function renderDayFocusModal\(\)/, 'renderDayFocusModal must be defined');
assert.doesNotMatch(html, /innerHTML|outerHTML/);

const orderMultiStoreSaveEntriesMatch = html.match(/^      function orderMultiStoreSaveEntries\(dirtyEntries\) \{[\s\S]*?^      \}/m);
assert.ok(orderMultiStoreSaveEntriesMatch, 'orderMultiStoreSaveEntries must be defined for multi-store save ordering');

vm.runInContext(`${collectDetailEntries[0]}`, context);
const collected = norm(context.collectStaffDetailRequestEntries([
  { date: '2026-12-21', preferredStart: '09:00', preferredEnd: '17:00', preferredStoreId: 'S1', note: 'メモ' },
  { date: '2026-12-22', preferredStart: '', preferredEnd: '', preferredStoreId: '', note: '' },
  { date: '2026-12-23', preferredStart: '10:00', preferredEnd: '18:00', preferredStoreId: '', note: '' },
  { date: '2026-12-24', preferredStart: '', preferredEnd: '', preferredStoreId: '', note: '通院', isDayOff: true, cleared: false },
  { date: '2026-12-25', preferredStart: '', preferredEnd: '', preferredStoreId: '', note: '削除予定', isDayOff: true, cleared: true },
  { date: '2026-12-26', preferredStart: '', preferredEnd: '', preferredStoreId: '', note: '', isDayOff: true, cleared: false }
]));
assert.deepEqual(collected, [
  { date: '2026-12-21', preferredStart: '09:00', preferredEnd: '17:00', note: 'メモ', preferredStoreId: 'S1' },
  { date: '2026-12-23', preferredStart: '10:00', preferredEnd: '18:00', note: '', preferredStoreId: null },
  { date: '2026-12-24', preferredStart: '', preferredEnd: '', note: '通院', preferredStoreId: null },
  { date: '2026-12-26', preferredStart: '', preferredEnd: '', note: '', preferredStoreId: null }
]);
assert.throws(() => context.collectStaffDetailRequestEntries([
  { date: '2026-12-21', preferredStart: '18:00', preferredEnd: '09:00', preferredStoreId: 'S1', note: '' }
]), /時刻/);

// Test moveStoreDraftShift logic with mocked updateStoreDraftShift
const moveCalls = [];
context.updateStoreDraftShift = (storeId, month, staffId, date, newTimes) => {
  moveCalls.push({ storeId, month, staffId, date, newTimes });
};
vm.runInContext(`${moveStoreShift[0]}`, context);
assert.equal(context.moveStoreDraftShift('S1', 'S1', '2026-12', 'U1', '2026-12-02', { startTime: '14:00', endTime: '20:00' }), false);
assert.equal(moveCalls.length, 0);
assert.equal(context.moveStoreDraftShift('S1', 'S2', '2026-12', 'U1', '2026-12-02', { startTime: '14:00', endTime: '20:00' }), true);
assert.deepEqual(norm(moveCalls), [
  { storeId: 'S1', month: '2026-12', staffId: 'U1', date: '2026-12-02', newTimes: null },
  { storeId: 'S2', month: '2026-12', staffId: 'U1', date: '2026-12-02', newTimes: { startTime: '14:00', endTime: '20:00' } }
]);

// Test orderMultiStoreSaveEntries logic: clear source store before target store, and break cycles with pre-clear
vm.runInContext(`${orderMultiStoreSaveEntriesMatch[0]}`, context);
const makeModel = (storeId, rows) => ({ storeId, month: '2026-12', rows });
const orderedMove = norm(context.orderMultiStoreSaveEntries([
  {
    key: 'S1|2026-12',
    saved: makeModel('S1', [{ staffId: 'U1', cells: [{ date: '2026-12-02', shift: null }] }]),
    draft: makeModel('S1', [{ staffId: 'U1', cells: [{ date: '2026-12-02', shift: { startTime: '14:00', endTime: '20:00' } }] }])
  },
  {
    key: 'S2|2026-12',
    saved: makeModel('S2', [{ staffId: 'U1', cells: [{ date: '2026-12-02', shift: { startTime: '14:00', endTime: '20:00' } }] }]),
    draft: makeModel('S2', [{ staffId: 'U1', cells: [{ date: '2026-12-02', shift: null }] }])
  }
]));
assert.deepEqual(orderedMove.map((e) => e.key), ['S2|2026-12', 'S1|2026-12']);

const orderedCycle = norm(context.orderMultiStoreSaveEntries([
  {
    key: 'S1|2026-12',
    saved: makeModel('S1', [{ staffId: 'U1', cells: [{ date: '2026-12-01', shift: { startTime: '09:00', endTime: '15:00' } }, { date: '2026-12-02', shift: null }] }]),
    draft: makeModel('S1', [{ staffId: 'U1', cells: [{ date: '2026-12-01', shift: null }, { date: '2026-12-02', shift: { startTime: '14:00', endTime: '20:00' } }] }])
  },
  {
    key: 'S2|2026-12',
    saved: makeModel('S2', [{ staffId: 'U1', cells: [{ date: '2026-12-01', shift: null }, { date: '2026-12-02', shift: { startTime: '14:00', endTime: '20:00' } }] }]),
    draft: makeModel('S2', [{ staffId: 'U1', cells: [{ date: '2026-12-01', shift: { startTime: '09:00', endTime: '15:00' } }, { date: '2026-12-02', shift: null }] }])
  }
]));
assert.equal(orderedCycle[0].isPreClear, true);
assert.equal(orderedCycle[0].draft.rows[0].cells.every((c) => c.shift === null), true);
assert.equal(orderedCycle.filter((e) => !e.isPreClear).length, 2);

// Test applyStaffDetailDraftChange: move across stores, update same store, clear store
const detailDraftCalls = [];
context.updateStoreDraftShift = (storeId, month, staffId, date, newTimes) => {
  detailDraftCalls.push({ op: 'update', storeId, month, staffId, date, newTimes });
};
context.moveStoreDraftShift = (fromStoreId, toStoreId, month, staffId, date, shiftTimes) => {
  detailDraftCalls.push({ op: 'move', fromStoreId, toStoreId, month, staffId, date, shiftTimes });
  return true;
};
vm.runInContext(`${applyDetailDraftMatch[0]}`, context);
assert.equal(context.applyStaffDetailDraftChange('S1', 'S2', '2026-12', 'U1', '2026-12-01', '08:00', '14:00'), true);
assert.equal(context.applyStaffDetailDraftChange('S1', 'S1', '2026-12', 'U1', '2026-12-01', '09:00', '15:00'), true);
assert.equal(context.applyStaffDetailDraftChange('S2', '', '2026-12', 'U1', '2026-12-01', '', ''), true);
assert.deepEqual(norm(detailDraftCalls), [
  { op: 'move', fromStoreId: 'S1', toStoreId: 'S2', month: '2026-12', staffId: 'U1', date: '2026-12-01', shiftTimes: { startTime: '08:00', endTime: '14:00' } },
  { op: 'update', storeId: 'S1', month: '2026-12', staffId: 'U1', date: '2026-12-01', newTimes: { startTime: '09:00', endTime: '15:00' } },
  { op: 'update', storeId: 'S2', month: '2026-12', staffId: 'U1', date: '2026-12-01', newTimes: null }
]);

// Day-Focus pure function tests (T-001)
assert.deepEqual(
  [['08:00', '14:00'], ['10:00', '16:00'], ['14:00', '20:00'], ['08:00', '20:00']].map(([s, e]) => context.classifySlotBandLabel(s, e)),
  ['早番', '中番', '遅番', '通し']
);
assert.throws(() => context.classifySlotBandLabel('14:00', '14:00'), /枠の時刻が正しくありません/);

const defaultFocusSlots = norm(context.buildInitialDayFocusSlots('S2', '2026-11-01', [], [], []));
assert.deepEqual(defaultFocusSlots, [
  { slotId: 'S2|2026-11-01|slot-1', startTime: '08:00', endTime: '14:00', staffId: '', label: '早番' },
  { slotId: 'S2|2026-11-01|slot-2', startTime: '10:00', endTime: '16:00', staffId: '', label: '中番' },
  { slotId: 'S2|2026-11-01|slot-3', startTime: '14:00', endTime: '20:00', staffId: '', label: '遅番' }
]);

const monthlyRuleSlots = norm(context.buildInitialDayFocusSlots(
  'S1',
  '2026-11-01',
  [{ staffId: 'U1', startTime: '08:00', endTime: '14:00' }],
  [
    { shiftDate: '2026-11-01', startTime: '08:00', endTime: '14:00', requiredCount: 1 },
    { shiftDate: '2026-11-01', startTime: '10:00', endTime: '16:00', requiredCount: 2 }
  ],
  [{ weekday: 0, startTime: '09:00', endTime: '12:00', requiredCount: 1 }]
));
assert.deepEqual(monthlyRuleSlots, [
  { slotId: 'S1|2026-11-01|slot-1', startTime: '08:00', endTime: '14:00', staffId: 'U1', label: '早番' },
  { slotId: 'S1|2026-11-01|slot-2', startTime: '10:00', endTime: '16:00', staffId: '', label: '中番' },
  { slotId: 'S1|2026-11-01|slot-3', startTime: '10:00', endTime: '16:00', staffId: '', label: '中番' }
]);

const dupMid = norm(context.mutateDayFocusSlots(defaultFocusSlots, { type: 'duplicate', slotId: 'S2|2026-11-01|slot-2', nextSlotId: 'S2|2026-11-01|slot-dup' }));
assert.equal(dupMid.length, 4);
const excludedMid = norm(context.mutateDayFocusSlots(dupMid, { type: 'excludeBand', bandLabel: '中番' }));
assert.deepEqual(excludedMid.map((s) => s.label), ['早番', '遅番']);
const throughPreset = norm(context.mutateDayFocusSlots(defaultFocusSlots, { type: 'presetThrough', nextSlotId: 'th-1', keepStaffId: 'U1' }));
assert.deepEqual(throughPreset, [{ slotId: 'th-1', startTime: '08:00', endTime: '20:00', staffId: 'U1', label: '通し' }]);
assert.throws(
  () => context.mutateDayFocusSlots(monthlyRuleSlots, { type: 'assignStaff', slotId: 'S1|2026-11-01|slot-2', staffId: 'U1' }),
  /同じ店舗の別枠に既に割り当てられています。/
);

const evaluatedOptions = norm(context.evaluateDayFocusStaffOptions({
  storeId: 'S2',
  date: '2026-11-01',
  slotId: 'S2|2026-11-01|slot-3',
  slotStartTime: '14:00',
  slotEndTime: '20:00',
  storeStaff: [
    { staffId: 'U_MATCH', name: '希望一致さん' },
    { staffId: 'U_NOREQ', name: '未提出さん' },
    { staffId: 'U_TOUCH', name: '他店早番さん' },
    { staffId: 'U_OVERLAP', name: '他店遅番さん' },
    { staffId: 'U_SAME', name: '自店早番さん' }
  ],
  currentStoreSlots: [
    { slotId: 'S2|2026-11-01|slot-1', startTime: '08:00', endTime: '14:00', staffId: 'U_SAME' },
    { slotId: 'S2|2026-11-01|slot-3', startTime: '14:00', endTime: '20:00', staffId: '' }
  ],
  otherStoreAssignments: [
    { storeId: 'S1', storeName: '鷺ノ宮店', staffId: 'U_TOUCH', startTime: '08:00', endTime: '14:00' },
    { storeId: 'S1', storeName: '鷺ノ宮店', staffId: 'U_OVERLAP', startTime: '13:45', endTime: '18:00' }
  ],
  rawRequests: [
    { staffId: 'U_MATCH', date: '2026-11-01', preferredStart: '14:00', preferredEnd: '20:00', preferredStoreId: null, priority: 'must' }
  ],
  storeNameById: { S1: '鷺ノ宮店', S2: '野方店' }
}));
assert.deepEqual(evaluatedOptions.map((o) => o.staffId), ['U_MATCH', 'U_NOREQ', 'U_TOUCH', 'U_OVERLAP', 'U_SAME']);
assert.deepEqual(evaluatedOptions.map((o) => o.disabled), [false, false, false, true, true]);
assert.equal(evaluatedOptions[0].requestCategory, 'request_match');
assert.equal(evaluatedOptions[1].requestCategory, 'no_request');
assert.equal(evaluatedOptions[2].otherStoreNonOverlapNote, '他店: 鷺ノ宮店 08:00〜14:00');
assert.equal(evaluatedOptions[3].conflictKind, 'other_store_overlap');
assert.equal(evaluatedOptions[4].conflictKind, 'same_store');

assert.deepEqual(
  norm(context.findDayFocusSlotTimeConflict('S2', 'S2|2026-11-01|slot-3', '13:30', '20:00', 'U_TOUCH', [
    { storeId: 'S1', storeName: '鷺ノ宮店', staffId: 'U_TOUCH', startTime: '08:00', endTime: '14:00' }
  ])),
  { storeId: 'S1', storeName: '鷺ノ宮店', startTime: '08:00', endTime: '14:00' }
);
assert.equal(
  context.findDayFocusSlotTimeConflict('S2', 'S2|2026-11-01|slot-3', '14:00', '20:00', 'U_TOUCH', [
    { storeId: 'S1', storeName: '鷺ノ宮店', staffId: 'U_TOUCH', startTime: '08:00', endTime: '14:00' }
  ]),
  null
);

assert.deepEqual(norm(context.stepDayFocusDate([{ date: '2026-11-01' }, { date: '2026-11-02' }], '2026-11-01', -1)), { date: '2026-11-01', index: 0, hasPrev: false, hasNext: true });
assert.deepEqual(norm(context.stepDayFocusDate([{ date: '2026-11-01' }, { date: '2026-11-02' }], '2026-11-01', 1)), { date: '2026-11-02', index: 1, hasPrev: true, hasNext: false });
assert.deepEqual(norm(context.stepDayFocusDate([{ date: '2026-11-01' }, { date: '2026-11-02' }], '2026-11-02', 1)), { date: '2026-11-02', index: 1, hasPrev: true, hasNext: false });
assert.throws(() => context.stepDayFocusDate([{ date: '2026-11-01' }], '2026-11-99', 0), /対象日が対象月の範囲外です/);
assert.throws(() => context.buildInitialDayFocusSlots('S1', '2026-11-01', [], [{ shiftDate: '2026-11-01', startTime: '25:00', endTime: '26:00', requiredCount: 1 }], []), /必要人数設定の形式が正しくありません/);

const baseDraftForSlots = context.build('S1', '2026-11', [{ staffId: 'U1', name: 'Staff One' }], [
  { shiftId: 'SH-1', storeId: 'S1', staffId: 'U1', date: '2026-11-02', startTime: '10:00', endTime: '14:00' }
], []);
const appliedSlotsModel = norm(context.applyDaySlotsToModel(baseDraftForSlots, baseDraftForSlots, 'S1', '2026-11-02', [
  { slotId: 's1', startTime: '09:00', endTime: '15:00', staffId: 'U1', label: '早番' }
]));
assert.equal(appliedSlotsModel.rows[0].cells[1].shift.shiftId, 'SH-1', 'applyDaySlotsToModel must preserve existing shiftId');
assert.equal(appliedSlotsModel.rows[0].cells[1].shift.startTime, '09:00');
assert.equal(appliedSlotsModel.rows[0].cells[1].shift.endTime, '15:00');

let databaseWrites = 0;
context.runConfirmedSave(() => false, async () => { databaseWrites += 1; }).then((saved) => {
  assert.equal(saved, false, 'canceling the confirmation should report no save');
  assert.equal(databaseWrites, 0, 'canceling the confirmation should not call the database operation');
  console.log('admin monthly shift builder UI behavior passed');
}).catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
