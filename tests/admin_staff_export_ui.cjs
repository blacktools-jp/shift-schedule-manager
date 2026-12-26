const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');

const html = readFileSync('static/admin.html', 'utf8');

assert.match(html, /<details class="export-menu">/);
assert.match(html, /<summary>CSV出力<\/summary>/);
assert.match(html, /header > h1 \{ flex-shrink:0; white-space:nowrap; \}/);
assert.match(html, /\.export-links \{ position:absolute;/);
assert.match(html, /header\.csv-menu-open \{ margin-bottom:var\(--csv-menu-reservation,0px\); \}/);
assert.match(html, /menu\.getBoundingClientRect\(\)\.bottom - header\.getBoundingClientRect\(\)\.bottom/);
assert.match(html, /exportMenu\.addEventListener\('toggle', updateExportMenuSpacing\)/);
assert.match(html, /window\.addEventListener\('resize', updateExportMenuSpacing\)/);
assert.match(html, /<a href="\/api\/admin\/exports\/staff\.csv">スタッフCSV<\/a>/);
assert.match(html, /<a href="\/api\/admin\/exports\/stores\.csv">店舗CSV<\/a>/);
assert.match(html, /id="export-shift-requests-csv" aria-disabled="true">希望シフトCSV<\/a>/);
assert.match(html, /\/api\/admin\/exports\/shift-requests\.csv\?month=\$\{encodeURIComponent\(month\)\}/);
assert.match(html, /monthInput\.addEventListener\('change', \(\) => \{\s*updateShiftRequestsExportLink\(\);/);
assert.match(html, /id="export-confirmed-shifts-csv" aria-disabled="true">確定シフトCSV<\/a>/);
assert.match(html, /\/api\/admin\/stores\/\$\{encodeURIComponent\(storeId\)\}\/exports\/confirmed-shifts\.csv\?month=\$\{encodeURIComponent\(month\)\}/);
assert.match(html, /storeSelect\.addEventListener\('change', \(\) => \{\s*updateConfirmedShiftsExportLink\(\);/);
assert.match(html, /monthInput\.addEventListener\('change', \(\) => \{\s*updateShiftRequestsExportLink\(\);\s*updateConfirmedShiftsExportLink\(\);/);
assert.match(html, /id="export-attendance-csv" aria-disabled="true">勤怠CSV<\/a>/);
assert.match(html, /\/api\/admin\/stores\/\$\{encodeURIComponent\(storeId\)\}\/exports\/attendance\.csv\?month=\$\{encodeURIComponent\(month\)\}/);
assert.match(html, /storeSelect\.addEventListener\('change', \(\) => \{\s*updateConfirmedShiftsExportLink\(\);\s*updateAttendanceExportLink\(\);/);
assert.match(html, /monthInput\.addEventListener\('change', \(\) => \{\s*updateShiftRequestsExportLink\(\);\s*updateConfirmedShiftsExportLink\(\);\s*updateAttendanceExportLink\(\);/);
assert.match(html, /aria-label="管理者メニュー"/);
assert.match(html, /href="\/admin\/settings\/staff"/);
assert.doesNotMatch(html, /勤怠CSV出力|給与CSV出力/);

console.log('admin_staff_export_ui.cjs: 24 checks passed');
