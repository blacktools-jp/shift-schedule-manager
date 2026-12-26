const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');

const admin = readFileSync('static/admin-staff.html', 'utf8');
const staff = readFileSync('static/index.html', 'utf8');

assert.match(admin, /id="issue-passcode"/, 'admin can issue or reset a selected staff member code');
assert.match(admin, /fetch\(`\/api\/admin\/staff\/\$\{encodeURIComponent\(staffId\)\}\/passcode`,\s*\{\s*method:\s*'POST'/, 'admin request is bound to selected staff ID');
assert.match(admin, /'x-csrf-token'/, 'admin issue request sends CSRF token');
assert.match(admin, /clearIssuedPasscode\(\)/, 'the one-time result can be erased');
assert.match(admin, /setTimeout\(clearIssuedPasscode, 60_000\)/, 'the displayed code expires from the page');
assert.match(admin, /window\.confirm\(/, 'reissue warns that existing sessions will be revoked');
assert.doesNotMatch(admin, /localStorage|sessionStorage|console\.(?:log|info|debug)\([^\n]*passcode/i, 'admin does not persist or log passcodes');

assert.match(staff, /id="tab-account"/, 'staff account controls have an accessible tab');
assert.match(staff, /id="panel-account"/, 'staff account tab has a matching panel');
assert.match(staff, /name="currentPasscode"[^>]*autocomplete="current-password"/, 'current code is entered as a password field');
assert.match(staff, /name="newPasscode"[^>]*autocomplete="new-password"/, 'new code is entered as a password field');
assert.match(staff, /api\('\/api\/staff\/me\/passcode',\s*\{\s*method:\s*'PUT'/, 'self-change uses the identity-bound endpoint');
assert.match(staff, /newPasscode !== confirmPasscode/, 'the form checks confirmation before sending');
assert.doesNotMatch(staff, /localStorage|sessionStorage|console\.(?:log|info|debug)\([^\n]*passcode/i, 'staff UI does not persist or log passcodes');

console.log('passcode_ui.cjs: 11 checks passed');
