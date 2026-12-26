const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');

const html = readFileSync('static/admin-staff.html', 'utf8');

assert.match(html, /id="bulk-role-form"/);
assert.match(html, /id="bulk-role"/);
assert.match(html, /id="bulk-selection-status"/);
assert.match(html, /<option value="admin">管理者にする<\/option>/);
assert.match(html, /<option value="staff">スタッフにする<\/option>/);
assert.match(html, /id="bulk-role-submit" type="submit" disabled/);
assert.match(html, /状態・権限・店舗所属の変更は選択した人だけが対象です/);
assert.ok(html.includes("fetch('/api/admin/staff/bulk-role'"));
assert.match(html, /method: 'PATCH'/);
assert.match(html, /'x-csrf-token'/);
assert.match(html, /JSON\.stringify\(\{ staffIds, role: targetRole \}\)/);
assert.match(html, /window\.confirm\(`\$\{staffIds\.length\}人に管理者権限を付与します/);
assert.match(html, /管理画面とスタッフ情報の閲覧・変更が可能になります/);
assert.match(html, /response\.status === 409/);
assert.match(html, /response\.status === 404/);
assert.match(html, /有効なスタッフを選び/);
assert.match(html, /results\.length !== staffIds\.length/);
assert.match(html, /item\.role !== targetRole/);
assert.match(html, /item\.role === 'admin' \? '管理者' : 'スタッフ'/);
assert.match(html, /bulkRoleForm\.addEventListener\('submit', saveBulkRole\)/);
assert.doesNotMatch(html, /JSON\.stringify\(\{ staffIds, role: targetRole, (?:status|storeId)/);

console.log('admin_staff_bulk_role_ui.cjs: 19 checks passed');
