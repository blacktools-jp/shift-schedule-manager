const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');

const pages = [
  ['static/admin-shifts.html', 'confirmed-shifts'],
  ['static/admin-shift-builder.html', 'shift'],
  ['static/admin-attendance.html', 'attendance'],
  ['static/admin-staff.html', 'staff'],
  ['static/admin-payroll.html', 'payroll'],
  ['static/admin-settings.html', null],
  ['static/admin-audit.html', null],
  ['static/admin-help.html', null],
  ['static/admin.html', null],
];

for (const [path, activeTab] of pages) {
  const html = readFileSync(path, 'utf8');
  assert.match(html, /href="\/admin-shell\.css"/, `${path} should use the shared GAS-style shell`);
  assert.match(html, /src="\/admin-shell\.js"/, `${path} should use the shared admin interaction script`);
  assert.match(html, /class="tab-bar top-bar admin-tabs"/, `${path} should expose the five primary tabs`);
  assert.match(html, /href="\/admin\/shifts"[\s\S]*?data-admin-tab="confirmed-shifts"/);
  assert.match(html, /href="\/admin" data-admin-tab="shift"/);
  assert.match(html, /href="\/admin\/attendance" data-admin-tab="attendance"/);
  assert.match(html, /href="\/admin\/settings\/staff" data-admin-tab="staff"/);
  assert.match(html, /href="\/admin\/payroll" data-admin-tab="payroll"/);
  assert.match(html, /href="\/admin\/migration">データ移行<\/a>/);
  assert.match(html, /data-admin-logout/);
  if (activeTab) {
    assert.match(html, new RegExp(`data-admin-tab="${activeTab}" aria-current="page"`));
  }
}

const migration = readFileSync('static/admin.html', 'utf8');
assert.match(migration, /<body class="migration-only">/);
assert.match(migration, /id="gas-migration"/);
assert.match(migration, /id="legacy-shift-layout"/);

const shellCss = readFileSync('static/admin-shell.css', 'utf8');
assert.match(shellCss, /#fff8e7/);
assert.match(shellCss, /#ffd54a/);
assert.match(shellCss, /prefers-reduced-motion/);
assert.match(shellCss, /\.admin-shell \[hidden\] \{ display: none !important; \}/);

const shellScript = readFileSync('static/admin-shell.js', 'utf8');
assert.match(shellScript, /pallog_csrf=/);
assert.match(shellScript, /x-csrf-token/);
assert.match(shellScript, /\/api\/auth\/logout/);
new Function(shellScript);

const web = readFileSync('src/web.rs', 'utf8');
assert.match(web, /\.route\("\/admin", get\(admin_index\)\)/);
assert.match(web, /\.route\("\/admin\/shifts", get\(admin_shifts_page\)\)/);
assert.match(web, /\.route\("\/admin\/migration", get\(admin_migration_page\)\)/);
assert.match(web, /\.route\("\/admin-shell\.css", get\(admin_shell_css\)\)/);
assert.match(web, /\.route\("\/admin-shell\.js", get\(admin_shell_js\)\)/);
assert.match(web, /async fn admin_index\(\)[\s\S]*?static\/admin-shift-builder\.html/);
assert.match(web, /async fn admin_shifts_page\(\)[\s\S]*?static\/admin-shifts\.html/);

console.log(`admin_shell_ui.cjs: ${pages.length} admin routes and shared controls passed`);
