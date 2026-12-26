const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');

const html = readFileSync('static/admin-staff.html', 'utf8');

assert.match(html, /id="bulk-status-form"/);
assert.match(html, /id="bulk-status"/);
assert.match(html, /id="bulk-selection-status"/);
assert.match(html, /<option value="inactive">無効にする<\/option>/);
assert.match(html, /<option value="active">有効にする<\/option>/);
assert.match(html, /className = 'staff-bulk-select'/);
assert.match(html, /checkbox\.setAttribute\('aria-label'/);
assert.match(html, /state\.bulkSelectedStaffIds\.size >= 100/);
assert.match(html, /一度に選択できるのは100人までです/);
assert.match(html, /状態・権限・店舗所属の変更は選択した人だけが対象です。無効にするとログインがすべて解除されます。/);
assert.ok(html.includes("fetch('/api/admin/staff/bulk-status'"));
assert.match(html, /method: 'PATCH'/);
assert.match(html, /'x-csrf-token'/);
assert.match(html, /JSON\.stringify\(\{ staffIds, status: targetStatus \}\)/);
assert.match(html, /window\.confirm\(`\$\{staffIds\.length\}人を無効にします/);
assert.match(html, /対象者のログインはすべて解除されます/);
assert.match(html, /response\.status === 409/);
assert.match(html, /response\.status === 404/);
assert.match(html, /results\.length !== staffIds\.length/);
assert.match(html, /results\.map\(\(item\) => `\$\{item\.name\}（\$\{item\.staffId\}）:/);
assert.match(html, /bulkStatusForm\.addEventListener\('submit', saveBulkStatus\)/);
assert.doesNotMatch(html, /JSON\.stringify\(\{[^}]*role:[^}]*bulkSelectedStaffIds/);

console.log('admin_staff_bulk_status_ui.cjs: 20 checks passed');
