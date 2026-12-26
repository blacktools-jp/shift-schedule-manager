const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');

const html = readFileSync('static/admin-staff.html', 'utf8');

assert.match(html, /id="bulk-membership-form"/);
assert.match(html, /id="bulk-membership-store"/);
assert.match(html, /id="bulk-membership-submit" type="submit" disabled/);
assert.match(html, /id="bulk-membership-status"/);
assert.match(html, /指定店舗へ追加します。現在の所属とほかの店舗の所属は解除されません/);
assert.match(html, /function renderBulkMembershipStores\(\)/);
assert.match(html, /bulkMembershipStore\.add\(new Option\(`\$\{store\.name\}/);
assert.match(html, /state\.bulkSelectedStaffIds\.size/);
assert.match(html, /async function saveBulkMembership\(event\)/);
assert.match(html, /\/api\/admin\/stores\/\$\{encodeURIComponent\(storeId\)\}\/staff-memberships/);
assert.match(html, /method: 'PUT'/);
assert.match(html, /'x-csrf-token'/);
assert.match(html, /JSON\.stringify\(\{ staffIds \}\)/);
assert.match(html, /response\.status === 404/);
assert.match(html, /response\.status === 400/);
assert.match(html, /results\.length !== staffIds\.length/);
assert.match(html, /item\.storeId !== storeId/);
assert.match(html, /item\.alreadyMember \? '所属済み' : '所属を追加'/);
assert.match(html, /選択した全員を登録していません/);
assert.match(html, /登録結果を受け取れませんでした/);
assert.match(html, /bulkMembershipForm\.addEventListener\('submit', saveBulkMembership\)/);
assert.match(html, /bulkMembershipStore\.addEventListener\('change', updateBulkMembershipControls\)/);
assert.doesNotMatch(html, /staff-memberships[^\n]*method: 'DELETE'/);

console.log('admin_staff_bulk_membership_ui.cjs: 23 checks passed');
