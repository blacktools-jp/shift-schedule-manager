const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync('static/index.html', 'utf8');
const helper = html.match(/^      function requestStoreSelectionModel\(stores, preferredStoreId\) \{[\s\S]*?^      \}/m);
assert.ok(helper, 'the staff page should define a request-store presentation model');

const context = {};
vm.runInNewContext(`${helper[0]}\nglobalThis.model = requestStoreSelectionModel;`, context);
const model = context.model;
const stores = [
  { storeId: 'ST-A', name: 'Store A', status: 'active' },
  { storeId: 'ST-B', name: 'Store B', status: 'active' },
  { storeId: 'ST-INACTIVE', name: 'Inactive Store', status: 'inactive' }
];

assert.deepEqual(JSON.parse(JSON.stringify(model(stores.slice(0, 1), null))), {
  mode: 'fixed',
  storeId: 'ST-A',
  storeName: 'Store A'
});

const anyStore = model(stores, null);
assert.equal(anyStore.mode, 'select');
assert.equal(anyStore.selectedValue, '');
assert.deepEqual(JSON.parse(JSON.stringify(anyStore.options)), [
  { value: '', label: 'どの所属店舗でも可', disabled: false },
  { value: 'ST-A', label: 'Store A', disabled: false },
  { value: 'ST-B', label: 'Store B', disabled: false }
]);

const specificStore = model(stores, 'ST-B');
assert.equal(specificStore.selectedValue, 'ST-B');
assert.deepEqual(JSON.parse(JSON.stringify(specificStore.options.map((option) => option.value))), ['', 'ST-A', 'ST-B']);

const unavailableStore = model(stores, 'ST-REMOVED');
assert.equal(unavailableStore.selectedValue, 'ST-REMOVED');
assert.deepEqual(JSON.parse(JSON.stringify(unavailableStore.options[0])), {
  value: 'ST-REMOVED',
  label: '現在選択できない店舗（再選択してください）',
  disabled: true
});
assert.equal(unavailableStore.options.some((option) => option.value === 'ST-INACTIVE'), false);

const payloadHelper = html.match(/^      function requestEntryFromInputs\(date, preferredStart, preferredEnd, note, storeInput\) \{[\s\S]*?^      \}/m);
assert.ok(payloadHelper, 'the save path should define a request-entry transformation');
vm.runInNewContext(`${payloadHelper[0]}\nglobalThis.buildEntry = requestEntryFromInputs;`, context);
const buildEntry = context.buildEntry;
assert.deepEqual(JSON.parse(JSON.stringify(buildEntry('2026-11-05', '', '', '', { value: 'ST-B' }))), {
  date: '2026-11-05',
  preferredStart: '',
  preferredEnd: '',
  note: '',
  preferredStoreId: 'ST-B'
});
assert.deepEqual(JSON.parse(JSON.stringify(buildEntry('2026-11-06', '09:00', '17:00', '', { value: '' }))), {
  date: '2026-11-06',
  preferredStart: '09:00',
  preferredEnd: '17:00',
  note: '',
  preferredStoreId: null
});
assert.equal(buildEntry('2026-11-07', '', '', '', { value: '' }), null);
assert.deepEqual(JSON.parse(JSON.stringify(buildEntry('2026-11-08', '09:00', '17:00', '', null))), {
  date: '2026-11-08',
  preferredStart: '09:00',
  preferredEnd: '17:00',
  note: ''
});

const renderer = html.match(/^      function renderRequests\(entries\) \{[\s\S]*?^      \}/m);
assert.ok(renderer, 'per-date request controls should render from requestStoreSelectionModel');
assert.match(renderer[0], /requestStoreSelectionModel\(state\.stores, existing\.preferredStoreId\)/);
assert.match(renderer[0], /preferred-store-id/);
assert.match(renderer[0], /mode === 'fixed'/);
assert.match(renderer[0], /mode === 'select'/);

const saveHandler = html.match(/^      async function saveRequests\(\) \{[\s\S]*?^      \}/m);
assert.ok(saveHandler, 'the existing explicit save action should remain available');
assert.match(saveHandler[0], /preferred-store-id/);
assert.match(saveHandler[0], /requestIntervalsEntryFromInputs/);

const rangeHelper = html.match(/^      function requestTimeRangeError\(start, end, required\) \{[\s\S]*?^      \}/m);
assert.ok(rangeHelper, 'staff request time ranges should have explicit validation');
vm.runInNewContext(`${rangeHelper[0]}\nglobalThis.rangeError = requestTimeRangeError;`, context);
assert.equal(context.rangeError('09:00', '12:00', true), null);
assert.match(context.rangeError('09:00', '09:00', true), /0時間/);
assert.match(context.rangeError('12:00', '09:00', true), /終了時刻/);
assert.match(context.rangeError('', '12:00', true), /両方/);
assert.equal(context.rangeError('', '', false), null);
assert.equal(context.rangeError('00:00', '00:00', false), null, 'a requested day off stays saveable');
assert.match(context.rangeError('00:00', '00:00', true), /0時間/);

const intervalsPayloadHelper = html.match(/^      function requestIntervalsEntryFromInputs\(date, preferredStart, preferredEnd, note, storeInput, additionalIntervals\) \{[\s\S]*?^      \}/m);
assert.ok(intervalsPayloadHelper, 'the intervals API should have a dedicated payload transformation');
vm.runInNewContext(
  `${rangeHelper[0]}\n${payloadHelper[0]}\n${intervalsPayloadHelper[0]}\nglobalThis.buildIntervalsEntry = requestIntervalsEntryFromInputs;`,
  context
);
const buildIntervalsEntry = context.buildIntervalsEntry;
assert.deepEqual(JSON.parse(JSON.stringify(buildIntervalsEntry(
  '2026-11-05', '09:00', '12:00', '午前', { value: 'ST-A' }, [
    { startInput: { value: '13:00' }, endInput: { value: '17:00' }, storeInput: { value: 'ST-B' } }
  ]
))), {
  date: '2026-11-05',
  preferredStart: '09:00',
  preferredEnd: '12:00',
  note: '午前',
  preferredStoreId: 'ST-A',
  additionalIntervals: [{ preferredStart: '13:00', preferredEnd: '17:00', preferredStoreId: 'ST-B' }]
});
assert.throws(() => buildIntervalsEntry(
  '2026-11-05', '', '', '', null,
  [{ startInput: { value: '13:00' }, endInput: { value: '13:00' }, storeInput: null }]
), /0時間/);
assert.throws(() => buildIntervalsEntry('2026-11-05', '09:00', '09:00', '', null, []), /0時間/);
assert.throws(() => buildIntervalsEntry(
  '2026-11-05', '', '', '', null,
  [{ startInput: { value: '' }, endInput: { value: '' }, storeInput: null }]
), /両方/);
assert.deepEqual(JSON.parse(JSON.stringify(buildIntervalsEntry(
  '2026-11-05', '', '', '', null,
  [{ startInput: { value: '13:00' }, endInput: { value: '17:00' }, storeInput: null }]
))), {
  date: '2026-11-05', preferredStart: '', preferredEnd: '', note: '',
  additionalIntervals: [{ preferredStart: '13:00', preferredEnd: '17:00' }]
});

assert.match(renderer[0], /existing\.additionalIntervals/);
assert.match(renderer[0], /createRequestIntervalEditor/);
const childEditor = html.match(/^      function createRequestIntervalEditor\(date, ordinal, existing, removable\) \{[\s\S]*?^      \}/m);
assert.ok(childEditor, 'additional intervals should render independent editable controls');
assert.match(childEditor[0], /requestStoreSelectionModel/);
assert.match(childEditor[0], /aria-label/);
assert.match(childEditor[0], /remove-interval/);
assert.match(renderer[0], /add-interval/);
const intervalActionHandler = html.match(/^      \$\('#request-list'\)\.addEventListener\('click', \(event\) => \{[\s\S]*?^      \}\);/m);
assert.ok(intervalActionHandler, 'interval add/remove buttons should use a row-scoped delegated handler');
assert.match(intervalActionHandler[0], /add-interval/);
assert.match(intervalActionHandler[0], /remove-interval/);
assert.match(intervalActionHandler[0], /createRequestIntervalEditor/);
assert.match(intervalActionHandler[0], /renumberRequestIntervalEditors/);
assert.match(saveHandler[0], /requestIntervalsEntryFromInputs/);
assert.match(saveHandler[0], /additionalIntervals/);
assert.match(saveHandler[0], /loadedShiftRequestKey/);
assert.match(saveHandler[0], /\/intervals/);
const loadHandler = html.match(/^      async function loadRequests\(\) \{[\s\S]*?^      \}/m);
assert.ok(loadHandler);
assert.match(loadHandler[0], /\/intervals/);
assert.match(loadHandler[0], /loadedShiftRequestKey/);
assert.match(loadHandler[0], /button\.disabled = true/);
assert.doesNotMatch(loadHandler[0], /renderRequests\(\[\]\)/);

console.log('preferred shift request store UI behavior passed');
