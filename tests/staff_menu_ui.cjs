const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const html = fs.readFileSync(path.join(__dirname, '..', 'static', 'index.html'), 'utf8');

const menu = html.match(/<nav class="tabs" role="tablist" aria-label="スタッフメニュー">([\s\S]*?)<\/nav>/);
assert.ok(menu, 'the staff home should expose its primary role-based menu');
for (const [tab, panel] of [
  ['request', 'request'], ['mine', 'mine'], ['attendance', 'attendance'],
  ['payroll', 'payroll'], ['team', 'team'], ['account', 'account']
]) {
  assert.match(menu[1], new RegExp(`id="tab-${tab}" role="tab" aria-controls="panel-${panel}"`));
  assert.match(html, new RegExp(`id="panel-${panel}" role="tabpanel" aria-labelledby="tab-${tab}"`));
}
assert.match(html, /href="\/clock"[^>]*>出退勤を打刻/);
assert.match(html, /href="\/help"[^>]*>使い方・ヘルプ/);
assert.match(html, /document\.querySelectorAll\('\[role="tab"\]'\)/);
assert.match(html, /document\.querySelectorAll\('\[role="tabpanel"\]'\)/);
assert.match(html, /id="staff-display"[^>]*readonly/);
assert.match(html, /id="staff-select"[^>]*hidden/);

const resolveFnMatch = html.match(/^      function resolveStaffControlMode\(user\) \{[\s\S]*?^      \}$/m);
assert.ok(resolveFnMatch, 'resolveStaffControlMode pure function should exist');
const ctx = {};
vm.runInNewContext(`${resolveFnMatch[0]}\nglobalThis.resolveStaffControlMode = resolveStaffControlMode;`, ctx);
const staffMode = JSON.parse(JSON.stringify(ctx.resolveStaffControlMode({ staffId: 'U1', name: 'Staff 1', isAdmin: false })));
assert.deepEqual(staffMode, { allowSelect: false, displayName: 'Staff 1', staffId: 'U1' });
const adminMode = JSON.parse(JSON.stringify(ctx.resolveStaffControlMode({ staffId: 'A1', name: 'Admin 1', isAdmin: true })));
assert.deepEqual(adminMode, { allowSelect: true, displayName: 'Admin 1', staffId: 'A1' });

console.log('staff menu UI contract passed: requests, shifts, attendance, payroll, team, account, clock and help');
