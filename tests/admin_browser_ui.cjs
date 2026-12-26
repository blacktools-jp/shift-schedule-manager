const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { spawn, spawnSync } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');

let chromium;
try {
  ({ chromium } = require('playwright'));
} catch (_) {
  throw new Error('Playwright is required for this browser test. Run `npm ci` first.');
}

const repositoryRoot = path.resolve(__dirname, '..');
const cargoTargetDirectory = path.resolve(repositoryRoot, process.env.CARGO_TARGET_DIR || 'target');
const applicationBinary = process.env.PALLOG_TEST_BINARY_PATH || path.join(cargoTargetDirectory, 'debug', process.platform === 'win32' ? 'pallog.exe' : 'pallog');
const browserBinary = process.env.CHROMIUM_EXECUTABLE_PATH || [
  chromium.executablePath(),
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome',
].find((candidate) => candidate && fs.existsSync(candidate));
const temporaryDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'pallog-admin-ui-'));
const databasePath = path.join(temporaryDirectory, 'pallog.sqlite3');
const storeId = 'UI-STORE';
const clockStoreId = 'ZZ-CLOCK-STORE';
const staffId = 'UI-STAFF';
const staffName = 'テストスタッフ';
const requestStaffId = 'UI-REQUEST';
const requestStoreId = 'UI-REQUEST-STORE-2';
const requestInactiveStoreId = 'UI-REQUEST-STORE-INACTIVE';
const now = new Date();
function tokyoDateTime(date) {
  const values = Object.fromEntries(new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Tokyo', year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
  }).formatToParts(date).map((part) => [part.type, part.value]));
  return `${values.year}-${values.month}-${values.day}T${values.hour}:${values.minute}`;
}
const breakDate = tokyoDateTime(now).slice(0, 10);
const targetMonth = breakDate.slice(0, 7);
const shiftDayOfMonth = breakDate.endsWith('-15') ? '14' : '15';
const shiftDate = `${targetMonth}-${shiftDayOfMonth}`;
// Proxy attendance rejects future dates, so it always uses the previous month.
const previousMonthDay = new Date(Date.UTC(Number(targetMonth.slice(0, 4)), Number(targetMonth.slice(5, 7)) - 2, 15));
const proxyMonth = previousMonthDay.toISOString().slice(0, 7);
const proxyDate = `${proxyMonth}-15`;
const targetMonthDayCount = new Date(Date.UTC(Number(targetMonth.slice(0, 4)), Number(targetMonth.slice(5, 7)), 0)).getUTCDate();
const breakStartLocal = tokyoDateTime(new Date(now.getTime() - 60 * 60 * 1000));
const breakEndLocal = tokyoDateTime(new Date(now.getTime() - 15 * 60 * 1000));
const secondBreakStartLocal = tokyoDateTime(new Date(now.getTime() - 150 * 60 * 1000));
const secondBreakEndLocal = tokyoDateTime(new Date(now.getTime() - 135 * 60 * 1000));
const expenseMonth = '2026-09';
const pythonSeed = [
  'import sqlite3, sys',
  'from datetime import datetime, timedelta, timezone',
  'connection = sqlite3.connect(sys.argv[1])',
  'connection.execute("INSERT INTO stores(store_id, name, timezone, status) VALUES (?, ?, ?, ?)", (sys.argv[2], "テスト店舗", "Asia/Tokyo", "active"))',
  'connection.execute("INSERT INTO stores(store_id, name, timezone, status) VALUES (?, ?, ?, ?)", ("ZZ-CLOCK-STORE", "打刻テスト店舗", "Asia/Tokyo", "active"))',
  'connection.execute("INSERT INTO stores(store_id, name, timezone, status) VALUES (?, ?, ?, ?)", ("ZZ-CLOCK-INACTIVE", "無効な打刻テスト店舗", "Asia/Tokyo", "inactive"))',
  'connection.execute("UPDATE staff SET transport_cost = 0, transport_cost_configured = 1 WHERE staff_id = ?", ("UI-ADMIN",))',
  'connection.execute("INSERT INTO wage_history(wage_id, staff_id, hourly_wage, effective_from) VALUES (?, ?, ?, ?)", ("UI-WAGE-ADMIN", "UI-ADMIN", 1400, "2020-01-01"))',
  'connection.execute("INSERT INTO staff(staff_id, name, role, phone, status, join_date, note, transport_cost, shift_visibility) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (sys.argv[3], sys.argv[4], "staff", "", "active", "2020-01-01", "", 0, ""))',
  'connection.execute("INSERT INTO staff_store_memberships(staff_id, store_id) VALUES (?, ?)", (sys.argv[3], sys.argv[2]))',
  'break_now = datetime.now(timezone(timedelta(hours=9)))',
  'break_date = break_now.date().isoformat()',
  'break_clock_in = int((break_now - timedelta(hours=4)).timestamp())',
  'break_clock_out = int((break_now - timedelta(minutes=10)).timestamp())',
  'connection.execute("INSERT INTO attendance(staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_out_at, clock_out_original_at, clock_in_qr_used, break_minutes) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 45)", (sys.argv[3], sys.argv[2], break_date, break_clock_in, break_clock_in, break_clock_out, break_clock_out))',
  'connection.execute("INSERT INTO staff(staff_id, name, role, phone, status, join_date, note, transport_cost, shift_visibility) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", ("UI-UNLINKED", "所属なしスタッフ", "staff", "", "active", "2020-01-01", "", 0, ""))',
  'connection.execute("INSERT INTO staff(staff_id, name, role, phone, status, join_date, note, transport_cost, transport_cost_configured, shift_visibility) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", ("UI-CLOCK", "打刻テストスタッフ", "staff", "", "active", "2020-01-01", "", 0, 1, ""))',
  'connection.execute("INSERT INTO staff_store_memberships(staff_id, store_id) VALUES (?, ?)", ("UI-CLOCK", "ZZ-CLOCK-STORE"))',
  'connection.execute("INSERT INTO wage_history(wage_id, staff_id, hourly_wage, effective_from) VALUES (?, ?, ?, ?)", ("UI-WAGE-CLOCK", "UI-CLOCK", 1400, "2020-01-01"))',
  'connection.execute("INSERT INTO confirmed_shifts(shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", ("UI-SHIFT", sys.argv[2], sys.argv[3], sys.argv[5], "09:00", "17:00", "confirmed", "UI-ADMIN"))',
  'for synthetic_staff_id, synthetic_name in [("UI-STAFF-A", "合成スタッフA"), ("UI-STAFF-B", "合成スタッフB")]:',
  '  connection.execute("INSERT INTO staff(staff_id, name, role, phone, status, join_date, note, transport_cost, shift_visibility) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (synthetic_staff_id, synthetic_name, "staff", "", "active", "2020-01-01", "", 0, ""))',
  '  connection.execute("INSERT INTO staff_store_memberships(staff_id, store_id) VALUES (?, ?)", (synthetic_staff_id, sys.argv[2]))',
  'for synthetic_staff_id, attendance_date in [("UI-STAFF-A", "2026-09-08"), ("UI-STAFF-A", "2026-09-11"), ("UI-STAFF-B", "2026-09-08"), ("UI-STAFF-B", "2026-09-16")]:',
  '  clock_in = int(datetime.fromisoformat(attendance_date + "T10:00:00+09:00").timestamp())',
  '  clock_out = int(datetime.fromisoformat(attendance_date + "T18:00:00+09:00").timestamp())',
  '  connection.execute("INSERT INTO attendance(staff_id, store_id, local_date, clock_in_at, clock_out_at, clock_in_qr_used, transport_cost) VALUES (?, ?, ?, ?, ?, 0, 0)", (synthetic_staff_id, sys.argv[2], attendance_date, clock_in, clock_out))',
  'for synthetic_staff_id, attendance_date, break_minutes, pay_yen, transport_yen in [("UI-STAFF-A", "2026-09-08", 60, 8400, 500), ("UI-STAFF-A", "2026-09-11", None, 2400, 300), ("UI-STAFF-B", "2026-09-08", None, 5000, 0), ("UI-STAFF-B", "2026-09-16", None, 3000, 0)]:',
  '  connection.execute("UPDATE attendance SET payroll_break_minutes = ?, payroll_base_pay = ?, payroll_night_pay = 0, payroll_overtime_pay = 0, payroll_total_pay = ?, transport_cost = ? WHERE staff_id = ? AND local_date = ?", (break_minutes, pay_yen, pay_yen, transport_yen, synthetic_staff_id, attendance_date))',
  'connection.execute("INSERT INTO daily_other_expenses (attendance_id, amount_yen) SELECT attendance_id, 100 FROM attendance WHERE staff_id = ? AND local_date = ?", ("UI-STAFF-A", "2026-09-11"))',
  'settings_snapshot = "{\\"autoBreakEnabled\\":{\\"type\\":\\"boolean\\",\\"value\\":false},\\"breakRule1ThresholdHours\\":6.0,\\"breakRule1Minutes\\":45.0,\\"breakRule2ThresholdHours\\":8.0,\\"breakRule2Minutes\\":60.0,\\"nightShiftStartMinute\\":1320,\\"nightShiftEndMinute\\":300,\\"nightShiftRate\\":1.25,\\"overtimeRate\\":1.25}"',
  'connection.execute("INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES (?, ?, ?, ?)", ("UI-WAGE-CURRENT", "UI-STAFF-A", 1200, "2026-01-01"))',
  'current_clock_in = int(datetime.fromisoformat("2026-09-04T09:00:00+09:00").timestamp())',
  'current_clock_out = int(datetime.fromisoformat("2026-09-04T10:00:00+09:00").timestamp())',
  'current_attendance_id = connection.execute("INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_out_at, clock_in_qr_used, transport_cost, payroll_wage_id, payroll_hourly_wage, payroll_break_minutes, payroll_base_pay, payroll_night_pay, payroll_overtime_pay, payroll_total_pay, payroll_settings_snapshot) VALUES (?, ?, ?, ?, ?, 0, 250, ?, 1200, 0, 1200, 0, 0, 1200, ?) RETURNING attendance_id", ("UI-STAFF-A", "UI-STORE", "2026-09-04", current_clock_in, current_clock_out, "UI-WAGE-CURRENT", settings_snapshot)).fetchone()[0]',
  'connection.execute("INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used) VALUES (?, ?, ?, ?, 0)", ("UI-STAFF-A", "UI-STORE", "2026-09-03", int(datetime.fromisoformat("2026-09-03T09:00:00+09:00").timestamp())))',
  'connection.execute("INSERT INTO daily_other_expenses (attendance_id, amount_yen) VALUES (?, ?)", (current_attendance_id, 50))',
  'connection.execute("INSERT INTO migration_import_runs (source_sha256, operator_staff_id, outcome) VALUES (?, ?, ?)", ("b" * 64, "UI-ADMIN", "succeeded"))',
  'import_run_id = connection.execute("SELECT import_run_id FROM migration_import_runs WHERE source_sha256 = ?", ("b" * 64,)).fetchone()[0]',
  'connection.executemany("INSERT INTO migration_payroll_summaries VALUES (?, ?, ?, ?, ?, 0, 0, ?, 0, 0, ?, ?)", [(import_run_id, "UI-STORE", "UI-STAFF-A", "2026-09", 900, 10800, 10800, 1), (import_run_id, "UI-STORE", "UI-STAFF-B", "2026-09", 960, 8000, 8000, 0)])',
  'connection.commit()',
  'connection.close()',
].join('\n');

function delay(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

async function unusedPort() {
  const socket = net.createServer();
  await new Promise((resolve, reject) => {
    socket.once('error', reject);
    socket.listen(0, '127.0.0.1', resolve);
  });
  const { port } = socket.address();
  await new Promise((resolve) => socket.close(resolve));
  return port;
}

function runBootstrap() {
  const result = spawnSync(applicationBinary, ['bootstrap-admin', '--staff-id', 'UI-ADMIN', '--name', 'UI Test Admin'], {
    cwd: repositoryRoot,
    env: { ...process.env, PALLOG_DATABASE_PATH: databasePath },
    encoding: 'utf8',
  });
  if (result.status !== 0) throw new Error(`temporary admin setup failed: ${result.stderr || result.stdout}`);
  const passcode = result.stdout.match(/^One-time passcode: ([0-9]{8})$/m)?.[1];
  if (!passcode) throw new Error('temporary admin setup did not return an eight digit passcode');
  return passcode;
}

function queryTemporaryDatabase(query, parameters = []) {
  const script = [
    'import json, sqlite3, sys',
    'connection = sqlite3.connect(sys.argv[1])',
    'rows = connection.execute(sys.argv[2], json.loads(sys.argv[3])).fetchall()',
    'connection.commit()',
    'print(json.dumps(rows))',
    'connection.close()',
  ].join('\n');
  const result = spawnSync('python3', ['-c', script, databasePath, query, JSON.stringify(parameters)], {
    cwd: repositoryRoot,
    encoding: 'utf8',
  });
  if (result.status !== 0) throw new Error(`temporary SQLite query failed: ${result.stderr || result.stdout}`);
  return JSON.parse(result.stdout.trim());
}

function measureTextContrast(locator, backgroundSelector = '.expense-entry') {
  return locator.evaluate((element, selector) => {
    const channels = (color) => color.match(/[\d.]+/g).slice(0, 3).map(Number);
    const luminance = (color) => {
      const [red, green, blue] = channels(color).map((value) => {
        const channel = value / 255;
        return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
      });
      return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
    };
    const foreground = getComputedStyle(element).color;
    const background = getComputedStyle(element.closest(selector)).backgroundColor;
    const [first, second] = [luminance(foreground), luminance(background)].sort((a, b) => b - a);
    return (first + 0.05) / (second + 0.05);
  }, backgroundSelector);
}

async function waitForServer(baseUrl, server) {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    if (server.exitCode !== null) throw new Error(`temporary app exited before startup: ${server.stderrText}`);
    try {
      const response = await fetch(`${baseUrl}/healthz`);
      if (response.ok) return;
    } catch (_) {
      // The app has not bound its local test port yet.
    }
    await delay(250);
  }
  throw new Error(`temporary app did not start: ${server.stderrText}`);
}

async function runBrowserChecks() {
  if (!fs.existsSync(applicationBinary)) throw new Error('build target/debug/pallog before running the browser UI test');
  if (!browserBinary || !fs.existsSync(browserBinary)) {
    throw new Error('Chromium was not found. Run `npx playwright install chromium` or set CHROMIUM_EXECUTABLE_PATH.');
  }

  const passcode = runBootstrap();
  const seed = spawnSync('python3', ['-c', pythonSeed, databasePath, storeId, staffId, staffName, shiftDate], {
    cwd: repositoryRoot,
    encoding: 'utf8',
  });
  if (seed.status !== 0) throw new Error(`temporary UI data setup failed: ${seed.stderr || seed.stdout}`);

  const port = await unusedPort();
  const baseUrl = `http://localhost:${port}`;
  const server = spawn(applicationBinary, [], {
    cwd: repositoryRoot,
    env: {
      ...process.env,
      PALLOG_DATABASE_PATH: databasePath,
      PALLOG_BIND_ADDR: `127.0.0.1:${port}`,
      PALLOG_ENV: 'production',
      PALLOG_QR_MASTER_KEY: crypto.randomBytes(32).toString('base64'),
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  server.stderrText = '';
  server.stderr.setEncoding('utf8');
  server.stderr.on('data', (chunk) => { server.stderrText = `${server.stderrText}${chunk}`.slice(-4000); });

  let browser;
  try {
    await waitForServer(baseUrl, server);
    browser = await chromium.launch({ headless: true, executablePath: browserBinary, args: ['--no-sandbox'] });
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 2, locale: 'ja-JP', timezoneId: 'UTC' });
    const page = await context.newPage();
    page.setDefaultTimeout(10000);
    const pageErrors = [];
    page.on('pageerror', (error) => pageErrors.push(error.message));
    const waitPath = (expected) => page.waitForFunction((pathName) => window.location.pathname === pathName, expected);

    await page.goto(`${baseUrl}/login`);
    await page.waitForSelector('#login-form:not([hidden])');
    await page.locator('#staff-id').fill('UI-ADMIN');
    await page.locator('#passcode').fill(passcode);
    await page.locator('#submit').click();
    await waitPath('/admin');

    const unpairedKioskContext = await browser.newContext({ viewport: { width: 390, height: 844 }, locale: 'ja-JP' });
    const unpairedKioskPage = await unpairedKioskContext.newPage();
    await unpairedKioskPage.goto(`${baseUrl}/clock/kiosk`);
    await unpairedKioskPage.waitForFunction(() => document.querySelector('#clock-kiosk-unregistered')?.style.display === 'block');
    assert.match(await unpairedKioskPage.locator('#clock-kiosk-status').innerText(), /登録されていません/);
    assert.equal(await unpairedKioskPage.locator('#clock-kiosk-qr svg').count(), 0, 'unregistered browsers must not display a QR');
    const unpairedQrStatus = await unpairedKioskPage.evaluate(async (id) => {
      const response = await fetch(`/api/clock-kiosk/stores/${encodeURIComponent(id)}/qr`, { cache: 'no-store' });
      return response.status;
    }, clockStoreId);
    assert.equal(unpairedQrStatus, 401, 'unregistered browsers cannot issue a QR');
    assert.equal(await unpairedKioskPage.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true,
      'unregistered mobile kiosk should not overflow horizontally');
    await unpairedKioskContext.close();

    await page.goto(`${baseUrl}/admin/settings`);
    await page.waitForFunction(() => document.querySelector('#clock-qr-store')?.disabled === false);
    await page.locator('#clock-qr-store').selectOption(clockStoreId);
    await page.waitForFunction(() => !document.querySelector('#clock-qr-device-status')?.textContent.includes('読み込んでいます'));
    if (process.env.PALLOG_CLOCK_DEVICE_ADMIN_DESKTOP_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_CLOCK_DEVICE_ADMIN_DESKTOP_SCREENSHOT_PATH), { recursive: true });
      await page.locator('section[aria-labelledby="clock-qr-heading"]').screenshot({ path: process.env.PALLOG_CLOCK_DEVICE_ADMIN_DESKTOP_SCREENSHOT_PATH, scale: 'css' });
    }
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true,
      'mobile device registration settings should not overflow horizontally');
    if (process.env.PALLOG_CLOCK_DEVICE_ADMIN_MOBILE_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_CLOCK_DEVICE_ADMIN_MOBILE_SCREENSHOT_PATH), { recursive: true });
      await page.locator('section[aria-labelledby="clock-qr-heading"]').screenshot({ path: process.env.PALLOG_CLOCK_DEVICE_ADMIN_MOBILE_SCREENSHOT_PATH, scale: 'css' });
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.locator('#clock-qr-device-name').fill('合成テスト端末');
    await page.locator('#clock-qr-device-register').click();
    await page.waitForFunction(() => document.querySelector('#clock-qr-device-status')?.textContent.includes('登録しました'));
    await page.waitForFunction(() => document.querySelectorAll('#clock-qr-device-list li').length === 1);
    assert.deepEqual(
      queryTemporaryDatabase('SELECT device_name, length(token_hash), revoked_at FROM store_clock_qr_devices WHERE store_id = ?', [clockStoreId]),
      [['合成テスト端末', 64, null]],
      'the browser registration should persist only a 64-character token digest'
    );
    const kioskDeviceId = queryTemporaryDatabase('SELECT device_id FROM store_clock_qr_devices WHERE store_id = ?', [clockStoreId])[0][0];
    assert.deepEqual(
      queryTemporaryDatabase("SELECT action FROM audit_log WHERE action = 'store.clock_qr_device.register' AND target_store_id = ?", [clockStoreId]),
      [['store.clock_qr_device.register']],
      'device registration should have an audit record'
    );
    const kioskCookie = (await context.cookies(`${baseUrl}/api/clock-kiosk/device`)).find((cookie) => cookie.name === 'pallog_clock_kiosk');
    assert.ok(kioskCookie, 'enrollment should set an HttpOnly browser cookie');
    assert.equal(kioskCookie.httpOnly, true);
    assert.equal(kioskCookie.secure, true);
    assert.equal(kioskCookie.sameSite, 'Strict');
    assert.equal(kioskCookie.path, '/api/clock-kiosk');

    const kioskDeviceStatus = await page.evaluate(async () => {
      const response = await fetch('/api/clock-kiosk/device', { cache: 'no-store' });
      return { status: response.status, body: await response.json() };
    });
    assert.equal(kioskDeviceStatus.status, 200, `the registered browser should authenticate to the kiosk API: ${JSON.stringify(kioskDeviceStatus)}`);
    const kioskQrResponse = await page.evaluate(async (id) => {
      const response = await fetch(`/api/clock-kiosk/stores/${encodeURIComponent(id)}/qr`, { cache: 'no-store' });
      return { status: response.status, body: await response.json() };
    }, clockStoreId);
    assert.equal(kioskQrResponse.status, 200, `the registered browser should obtain today's QR: ${JSON.stringify(kioskQrResponse)}`);

    await page.goto(`${baseUrl}/clock/kiosk`);
    await page.waitForFunction(() => document.querySelector('#clock-kiosk-status')?.textContent !== 'QRを読み込んでいます…');
    assert.equal(await page.locator('#clock-kiosk-qr svg').count(), 1,
      `the kiosk should render its signed QR: ${await page.locator('#clock-kiosk-status').innerText()}`);
    assert.match(await page.locator('#clock-kiosk-store').innerText(), /打刻テスト店舗/);
    assert.match(await page.locator('#clock-kiosk-status').innerText(), /当日QRを表示/);
    const issuedKioskQr = await page.evaluate(async (id) => {
      const response = await fetch(`/api/clock-kiosk/stores/${encodeURIComponent(id)}/qr`, { cache: 'no-store' });
      return { status: response.status, body: await response.json() };
    }, clockStoreId);
    assert.equal(issuedKioskQr.status, 200);
    assert.match(issuedKioskQr.body.clockUrl, /^\/clock\?/);
    const scannerContext = await browser.newContext({ viewport: { width: 390, height: 844 }, locale: 'ja-JP' });
    const scannerPage = await scannerContext.newPage();
    const scannerResponse = await scannerPage.goto(new URL(issuedKioskQr.body.clockUrl, baseUrl).href);
    assert.equal(scannerResponse.status(), 200, 'a separate staff phone can open the signed QR destination without the kiosk cookie');
    assert.equal(new URL(scannerPage.url()).pathname, '/clock');
    await scannerContext.close();
    if (process.env.PALLOG_CLOCK_KIOSK_DESKTOP_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_CLOCK_KIOSK_DESKTOP_SCREENSHOT_PATH), { recursive: true });
      await page.screenshot({ path: process.env.PALLOG_CLOCK_KIOSK_DESKTOP_SCREENSHOT_PATH, fullPage: true });
    }
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true,
      'registered mobile kiosk should not overflow horizontally');
    if (process.env.PALLOG_CLOCK_KIOSK_MOBILE_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_CLOCK_KIOSK_MOBILE_SCREENSHOT_PATH), { recursive: true });
      await page.screenshot({ path: process.env.PALLOG_CLOCK_KIOSK_MOBILE_SCREENSHOT_PATH, fullPage: true });
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.goto(`${baseUrl}/`);
    await page.locator('#logout').click();
    await waitPath('/login');
    await page.goto(`${baseUrl}/clock/kiosk`);
    await page.waitForSelector('#clock-kiosk-qr svg');
    assert.match(await page.locator('#clock-kiosk-status').innerText(), /当日QRを表示/,
      'the enrolled kiosk must continue after admin logout');
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true,
      'registered desktop kiosk should not overflow horizontally');

    await page.goto(`${baseUrl}/login`);
    await page.locator('#staff-id').fill('UI-ADMIN');
    await page.locator('#passcode').fill(passcode);
    await page.locator('#submit').click();
    await waitPath('/admin');
    await page.goto(`${baseUrl}/admin/settings`);
    await page.waitForFunction(() => document.querySelector('#clock-qr-store')?.disabled === false);
    await page.locator('#clock-qr-store').selectOption(clockStoreId);
    await page.waitForFunction(() => document.querySelectorAll('#clock-qr-device-list li').length === 1);
    page.once('dialog', (dialog) => dialog.accept());
    await page.locator('.clock-qr-device-revoke').click();
    await page.waitForFunction(() => {
      const status = document.querySelector('#clock-qr-device-status');
      return status?.textContent.includes('登録を解除しました') || status?.classList.contains('error');
    });
    const revokeStatus = await page.locator('#clock-qr-device-status').innerText();
    assert.match(revokeStatus, /登録を解除しました/, `device revocation should report its result: ${revokeStatus}`);
    assert.deepEqual(
      queryTemporaryDatabase('SELECT revoked_at IS NOT NULL FROM store_clock_qr_devices WHERE store_id = ?', [clockStoreId]),
      [[1]],
      'revocation should persist in the disposable database'
    );
    assert.deepEqual(
      queryTemporaryDatabase("SELECT action FROM audit_log WHERE action = 'store.clock_qr_device.revoke' AND target_store_id = ?", [clockStoreId]),
      [['store.clock_qr_device.revoke']],
      'device revocation should have an audit record'
    );
    await page.goto(`${baseUrl}/clock/kiosk`);
    await page.waitForFunction(() => document.querySelector('#clock-kiosk-status')?.classList.contains('error'));
    assert.equal(await page.locator('#clock-kiosk-qr svg').count(), 0, 'revoked browser must stop displaying its QR');
    assert.match(await page.locator('#clock-kiosk-unregistered').innerText(), /管理者に依頼/);
    queryTemporaryDatabase('DELETE FROM audit_log WHERE entity_type = ? AND entity_id = ?', ['store_clock_qr_device', kioskDeviceId]);
    queryTemporaryDatabase('DELETE FROM store_clock_qr_devices WHERE device_id = ?', [kioskDeviceId]);

    await page.goto(`${baseUrl}/clock`);
    await page.waitForFunction(() => document.querySelector('#membership-panel')?.hidden === false);
    assert.match(await page.locator('#status').innerText(), /打刻する勤務先店舗を選んでください/);
    assert.equal(await page.locator('#membership-settings-link').getAttribute('href'), '/admin/settings/staff');
    assert.equal(await page.locator('#membership-settings-link').isVisible(), true, 'admins without memberships should see the staff settings link');
    await page.waitForFunction(() => document.querySelector('#membership-status')?.textContent !== '店舗を読み込んでいます。');
    assert.equal(await page.locator('#membership-submit').isDisabled(), false, `admin store picker should load active stores: ${await page.locator('#membership-status').innerText()}`);
    assert.equal(await page.locator('#clock-form').isVisible(), false, 'admin clock actions stay hidden until membership is persisted');
    assert.deepEqual(
      (await page.locator('#membership-store-picker option').evaluateAll((options) => options.map((option) => option.value))).sort(),
      [storeId, clockStoreId].sort(),
      'admin enrollment offers active stores only'
    );
    assert.deepEqual(queryTemporaryDatabase('SELECT COUNT(*) FROM staff_store_memberships WHERE staff_id = ?', ['UI-ADMIN']), [[0]], 'opening /clock must not auto-enroll an admin');
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, 'admin self-enrollment should fit a phone viewport');
    if (process.env.PALLOG_CLOCK_ADMIN_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_CLOCK_ADMIN_SCREENSHOT_PATH), { recursive: true });
      await page.locator('main').screenshot({ path: process.env.PALLOG_CLOCK_ADMIN_SCREENSHOT_PATH });
    }
    await page.setViewportSize({ width: 1440, height: 1000 });

    const enrollmentRoute = `**/api/stores/${clockStoreId}/staff/UI-ADMIN`;
    await page.route(enrollmentRoute, async (route) => {
      if (route.request().method() === 'PUT') return route.fulfill({ status: 503, body: '' });
      return route.continue();
    });
    await page.locator('#membership-store-picker').selectOption(clockStoreId);
    await page.locator('#membership-submit').click();
    await page.waitForFunction(() => document.querySelector('#membership-status')?.classList.contains('error'));
    assert.match(await page.locator('#membership-status').innerText(), /所属店舗を保存できませんでした/);
    assert.equal(await page.locator('#clock-form').isVisible(), false, 'failed membership writes must not enable clocking');
    assert.deepEqual(queryTemporaryDatabase('SELECT COUNT(*) FROM staff_store_memberships WHERE staff_id = ?', ['UI-ADMIN']), [[0]], 'failed enrollment must not write membership');
    await page.unroute(enrollmentRoute);

    await page.locator('#membership-submit').click();
    await page.waitForSelector('#clock-form:not([hidden])');
    assert.equal(await page.locator('#membership-panel').isVisible(), false, 'the enrollment panel closes after the persisted membership refresh');
    assert.equal(await page.locator('#store-picker option').count(), 1, 'admin clock picker contains only the selected active membership');
    assert.deepEqual(
      queryTemporaryDatabase('SELECT COUNT(*) FROM staff_store_memberships WHERE staff_id = ? AND store_id = ?', ['UI-ADMIN', clockStoreId]),
      [[1]],
      'explicit enrollment should persist only the selected store membership'
    );
    assert.deepEqual(
      queryTemporaryDatabase('SELECT actor_staff_id, action, target_staff_id, target_store_id, before_json, after_json FROM audit_log WHERE actor_staff_id = ? AND action = ? AND target_staff_id = ? AND target_store_id = ?', ['UI-ADMIN', 'staff.membership.add', 'UI-ADMIN', clockStoreId]),
      [['UI-ADMIN', 'staff.membership.add', 'UI-ADMIN', clockStoreId, '{"member":false}', '{"member":true}']],
      'self-enrollment should use the existing audited admin API'
    );
    assert.equal(await page.locator('#payroll-setup-note').isVisible(), true, 'admins see the truthful wage/transport setup note before clock-out');
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, 'enrolled admin clock screen should fit desktop width');
    assert.deepEqual(queryTemporaryDatabase('SELECT COUNT(*) FROM attendance WHERE staff_id = ? AND store_id = ?', ['UI-ADMIN', clockStoreId]), [[0]]);
    await page.locator('#clock-in').click();
    await page.waitForFunction(() => document.querySelector('#clock-in')?.textContent.trim() === '退勤する');
    assert.deepEqual(queryTemporaryDatabase('SELECT COUNT(*), COUNT(clock_in_at), COUNT(clock_out_at) FROM attendance WHERE staff_id = ? AND store_id = ?', ['UI-ADMIN', clockStoreId]), [[1, 1, 0]], 'the newly enrolled admin can clock in through the existing flow');
    assert.deepEqual(
      queryTemporaryDatabase('SELECT action FROM audit_log WHERE target_staff_id = ? AND target_store_id = ? AND entity_type = ? ORDER BY action', ['UI-ADMIN', clockStoreId, 'attendance']),
      [['attendance.clock_in']],
      'admin clock-in should persist its attendance audit'
    );
    await delay(1100);
    await page.locator('#clock-in').click();
    await page.waitForFunction(() => document.querySelector('#clock-in')?.textContent.trim() === '退勤済み');
    assert.deepEqual(queryTemporaryDatabase('SELECT COUNT(*), COUNT(clock_out_at), COUNT(payroll_total_pay), COUNT(payroll_settings_snapshot) FROM attendance WHERE staff_id = ? AND store_id = ?', ['UI-ADMIN', clockStoreId]), [[1, 1, 1, 1]], 'synthetic configured admin can persist clock-out and payroll snapshot');
    assert.deepEqual(
      queryTemporaryDatabase('SELECT action FROM audit_log WHERE target_staff_id = ? AND target_store_id = ? AND entity_type = ? ORDER BY action', ['UI-ADMIN', clockStoreId, 'attendance']),
      [['attendance.clock_in'], ['attendance.clock_out']],
      'admin clock-in and clock-out should both persist audits'
    );
    const adminClockAttendanceId = queryTemporaryDatabase('SELECT attendance_id FROM attendance WHERE staff_id = ? AND store_id = ?', ['UI-ADMIN', clockStoreId])[0][0];
    if (process.env.PALLOG_CLOCK_ENROLLED_ADMIN_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_CLOCK_ENROLLED_ADMIN_SCREENSHOT_PATH), { recursive: true });
      await page.locator('main').screenshot({ path: process.env.PALLOG_CLOCK_ENROLLED_ADMIN_SCREENSHOT_PATH });
    }
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, 'enrolled admin clock screen should fit a phone viewport');
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.goto(`${baseUrl}/`);
    await page.locator('#logout').click();
    await waitPath('/login');
    queryTemporaryDatabase('DELETE FROM audit_log WHERE actor_staff_id = ? AND target_staff_id = ? AND target_store_id = ? AND action IN (?, ?, ?)', ['UI-ADMIN', 'UI-ADMIN', clockStoreId, 'staff.membership.add', 'attendance.clock_in', 'attendance.clock_out']);
    queryTemporaryDatabase('DELETE FROM attendance WHERE attendance_id = ?', [adminClockAttendanceId]);
    queryTemporaryDatabase('DELETE FROM wage_history WHERE staff_id = ?', ['UI-ADMIN']);
    queryTemporaryDatabase('DELETE FROM staff_store_memberships WHERE staff_id = ? AND store_id = ?', ['UI-ADMIN', clockStoreId]);
    queryTemporaryDatabase('DELETE FROM stores WHERE store_id = ?', ['ZZ-CLOCK-INACTIVE']);
    assert.deepEqual(queryTemporaryDatabase('SELECT COUNT(*) FROM staff_store_memberships WHERE staff_id = ?', ['UI-ADMIN']), [[0]], 'the admin self-enrollment fixture should be cleaned before other browser checks');
    assert.deepEqual(queryTemporaryDatabase('SELECT COUNT(*) FROM stores WHERE store_id = ?', ['ZZ-CLOCK-INACTIVE']), [[0]], 'the inactive-store fixture should be cleaned before unrelated browser checks');

    await page.locator('#staff-id').fill('UI-ADMIN');
    await page.locator('#passcode').fill(passcode);
    await page.locator('#submit').click();
    await waitPath('/admin');
    await page.goto(`${baseUrl}/clock?store_id=${storeId}&date=${shiftDate}&token=synthetic-invalid-token`);
    await page.waitForFunction(() => document.querySelector('#membership-panel')?.hidden === false);
    assert.match(await page.locator('#status').innerText(), /打刻する勤務先店舗を選んでください/);
    assert.equal(await page.locator('#membership-settings-link').isVisible(), true, 'QR for an unlinked store should offer the same admin fix');

    await page.goto(`${baseUrl}/admin/settings/staff`);
    await page.locator('.staff-select[data-staff-id="UI-UNLINKED"]').click();
    page.once('dialog', (dialog) => dialog.accept());
    await page.locator('#issue-passcode').click();
    await page.waitForFunction(() => !document.querySelector('#issued-passcode-panel')?.hidden);
    const unlinkedStaffPasscode = await page.locator('#issued-passcode').innerText();
    assert.match(unlinkedStaffPasscode, /^\d{8}$/);
    await page.locator('[data-admin-logout]').click();
    await waitPath('/login');
    await page.locator('#staff-id').fill('UI-UNLINKED');
    await page.locator('#passcode').fill(unlinkedStaffPasscode);
    await page.locator('#submit').click();
    await waitPath('/');
    await page.goto(`${baseUrl}/clock`);
    await page.waitForFunction(() => document.querySelector('#status')?.classList.contains('error'));
    assert.match(await page.locator('#status').innerText(), /管理者に確認してください/);
    assert.equal(await page.locator('#membership-settings-link').isVisible(), false, 'non-admins must not see the admin-only staff settings link');
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, 'staff clock guidance should fit a phone viewport');
    if (process.env.PALLOG_CLOCK_STAFF_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_CLOCK_STAFF_SCREENSHOT_PATH), { recursive: true });
      await page.locator('main').screenshot({ path: process.env.PALLOG_CLOCK_STAFF_SCREENSHOT_PATH });
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.goto(`${baseUrl}/clock?store_id=${storeId}&date=${shiftDate}&token=synthetic-invalid-token`);
    await page.waitForFunction(() => document.querySelector('#status')?.classList.contains('error'));
    assert.match(await page.locator('#status').innerText(), /管理者に確認してください/);
    assert.equal(await page.locator('#membership-settings-link').isVisible(), false, 'non-admin QR errors must not expose the admin settings link');
    await page.goto(`${baseUrl}/`);
    await page.locator('#logout').click();
    await waitPath('/login');
    await page.locator('#staff-id').fill('UI-ADMIN');
    await page.locator('#passcode').fill(passcode);
    await page.locator('#submit').click();
    await waitPath('/admin');

    await page.goto(`${baseUrl}/admin/settings/staff`);
    await page.locator('.staff-select[data-staff-id="UI-CLOCK"]').click();
    page.once('dialog', (dialog) => dialog.accept());
    await page.locator('#issue-passcode').click();
    await page.waitForFunction(() => !document.querySelector('#issued-passcode-panel')?.hidden);
    const clockStaffPasscode = await page.locator('#issued-passcode').innerText();
    assert.match(clockStaffPasscode, /^\d{8}$/, 'admin should issue a synthetic clock-test staff passcode');
    await page.locator('[data-admin-logout]').click();
    await waitPath('/login');
    await page.locator('#staff-id').fill('UI-CLOCK');
    await page.locator('#passcode').fill(clockStaffPasscode);
    await page.locator('#submit').click();
    await waitPath('/');

    await page.goto(`${baseUrl}/clock`);
    await page.waitForSelector('#clock-form:not([hidden])');
    assert.equal(await page.locator('#clock-in').innerText(), '出勤する');
    assert.equal(await page.locator('#store-picker option').count(), 1, 'the single-store synthetic member should have one available clock store');
    assert.deepEqual(queryTemporaryDatabase('SELECT COUNT(*) FROM attendance WHERE staff_id = ? AND store_id = ?', ['UI-CLOCK', clockStoreId]), [[0]]);
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, 'member clock-in screen should fit a phone viewport');
    await page.locator('#clock-in').click();
    await page.waitForFunction(() => document.querySelector('#clock-in')?.textContent.trim() === '退勤する');
    assert.match(await page.locator('#status').innerText(), /出勤中です/);
    assert.deepEqual(
      queryTemporaryDatabase('SELECT COUNT(*), COUNT(clock_in_at), COUNT(clock_out_at) FROM attendance WHERE staff_id = ? AND store_id = ?', ['UI-CLOCK', clockStoreId]),
      [[1, 1, 0]],
      'pressing 出勤する should persist one open attendance row'
    );
    assert.deepEqual(
      queryTemporaryDatabase('SELECT action FROM audit_log WHERE target_staff_id = ? AND entity_type = ? ORDER BY action', ['UI-CLOCK', 'attendance']),
      [['attendance.clock_in']],
      'clock-in should persist an audit record'
    );
    await delay(1100);
    await page.locator('#clock-in').click();
    await page.waitForFunction(() => document.querySelector('#clock-in')?.textContent.trim() === '退勤済み');
    assert.match(await page.locator('#status').innerText(), /退勤済み/);
    assert.deepEqual(
      queryTemporaryDatabase('SELECT COUNT(*), COUNT(clock_out_at), COUNT(payroll_total_pay), COUNT(payroll_settings_snapshot) FROM attendance WHERE staff_id = ? AND store_id = ?', ['UI-CLOCK', clockStoreId]),
      [[1, 1, 1, 1]],
      'pressing 退勤する should close the same row and persist the payroll snapshot'
    );
    assert.deepEqual(
      queryTemporaryDatabase('SELECT action FROM audit_log WHERE target_staff_id = ? AND entity_type = ? ORDER BY action', ['UI-CLOCK', 'attendance']),
      [['attendance.clock_in'], ['attendance.clock_out']],
      'clock-out should persist its audit record alongside clock-in'
    );
    const clockAttendanceId = queryTemporaryDatabase(
      'SELECT attendance_id FROM attendance WHERE staff_id = ? AND store_id = ?', ['UI-CLOCK', clockStoreId]
    )[0][0];
    await page.setViewportSize({ width: 1440, height: 1000 });
    if (process.env.PALLOG_CLOCK_MEMBER_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_CLOCK_MEMBER_SCREENSHOT_PATH), { recursive: true });
      await page.locator('main').screenshot({ path: process.env.PALLOG_CLOCK_MEMBER_SCREENSHOT_PATH });
    }
    await page.goto(`${baseUrl}/`);
    await page.locator('#logout').click();
    await waitPath('/login');
    queryTemporaryDatabase('DELETE FROM audit_log WHERE target_staff_id = ? AND entity_type = ?', ['UI-CLOCK', 'attendance']);
    queryTemporaryDatabase('DELETE FROM attendance WHERE attendance_id = ?', [clockAttendanceId]);
    queryTemporaryDatabase('DELETE FROM wage_history WHERE staff_id = ?', ['UI-CLOCK']);
    queryTemporaryDatabase('DELETE FROM staff_store_memberships WHERE staff_id = ?', ['UI-CLOCK']);
    queryTemporaryDatabase('DELETE FROM staff WHERE staff_id = ?', ['UI-CLOCK']);
    queryTemporaryDatabase('DELETE FROM stores WHERE store_id = ?', [clockStoreId]);
    assert.deepEqual(queryTemporaryDatabase('SELECT COUNT(*) FROM staff WHERE staff_id = ?', ['UI-CLOCK']), [[0]], 'the synthetic clock fixture should be removed before unrelated browser checks');
    await page.locator('#staff-id').fill('UI-ADMIN');
    await page.locator('#passcode').fill(passcode);
    await page.locator('#submit').click();
    await waitPath('/admin');

    await page.waitForSelector('[data-admin-tab="shift"][aria-current="page"]');
    await page.waitForFunction((id) => document.querySelector(`#store-select option[value="${id}"]`), storeId);
    await page.waitForSelector(`button.edit-shift-button[aria-label*="${shiftDate}"]`);
    assert.equal(await page.locator('nav.admin-tabs a[data-admin-tab]').count(), 5, 'all five main admin tabs should render');
    assert.equal(await page.locator('nav.admin-tabs a.confirmed-shift-link').count(), 1, 'the confirmed-shift view link should render beside the admin tabs');

    // Verify Plan Optimizer toolbar & scoring & default wage setting
    assert.equal(await page.locator('#plan-optimizer-bar').count(), 1, 'plan optimizer toolbar should render');
    assert.equal(await page.locator('#plan-preset-select').count(), 1, 'plan preset dropdown should render');
    assert.equal(await page.locator('#default-wage-input').count(), 1, 'default wage input should render');
    assert.equal(await page.locator('#default-wage-input').inputValue(), '1163', 'default wage initial value should be 1163 yen (Tokyo minimum wage)');

    // Select preset option and verify score badge update
    await page.locator('#plan-preset-select').selectOption('coverageMax');
    assert.match(await page.locator('#plan-score-badge').innerText(), /店舗充足: 98%/);

    assert.equal(await page.locator('#plan-cost-badge').count(), 1, 'cost badge should render');
    assert.equal(await page.locator('.grid-daily-summary-row').count(), 1, 'daily summary row should render in grid');
    assert.ok(await page.locator('.staff-summary-compact').count() >= 1, 'compact staff summary metrics should render under staff name in matrix');

    // Verify Staff Detail Analysis modal
    const staffNameBtn = page.locator('.staff-name-btn').first();
    assert.equal(await staffNameBtn.count(), 1, 'staff name button should render');
    await staffNameBtn.click();
    await page.waitForFunction(() => document.querySelector('#staff-detail-dialog')?.open === true);
    assert.match(await page.locator('#staff-detail-title').innerText(), /\(/);
    assert.match(await page.locator('#staff-detail-satisfaction').innerText(), /点/);
    assert.match(await page.locator('#staff-detail-realization').innerText(), /%/);
    assert.match(await page.locator('#staff-detail-shifts').innerText(), /早 \d+ \/ 中 \d+ \/ 遅 \d+/);
    // Test navigation: next staff
    await page.locator('#next-staff-detail').click();
    await page.locator('#close-staff-detail').click();
    await page.waitForFunction(() => document.querySelector('#staff-detail-dialog')?.open === false);

    const desktopEdit = page.locator(`button.edit-shift-button[aria-label*="${shiftDate}"]`).first();
    await desktopEdit.click();
    await page.waitForFunction(() => document.querySelector('#shift-time-dialog')?.open === true);
    assert.equal(await page.locator('#shift-edit-start').inputValue(), '09:00');
    await page.locator('#shift-edit-start').fill('09:30');
    await page.locator('#apply-shift-time-edit').click();
    await page.waitForFunction(() => document.querySelector('#shift-time-dialog')?.open === false);
    assert.match(await page.locator('#grid-status').innerText(), /下書きに反映しました/);
    await page.locator(`button.edit-shift-button[aria-label*="${shiftDate}"]`).first().click();
    assert.equal(await page.locator('#shift-edit-start').inputValue(), '09:30', 'editing should update the in-memory draft');
    await page.locator('#cancel-shift-time-edit').click();
    await page.waitForFunction(() => document.querySelector('#shift-time-dialog')?.open === false);

    assert.equal(await page.locator('#unsaved-sticky-bar').isVisible(), true, 'sticky unsaved bar must become visible after draft change');
    assert.match(await page.locator('#unsaved-sticky-text').innerText(), /1\s*件/);
    assert.ok(await measureTextContrast(page.locator('#unsaved-sticky-text'), '#unsaved-sticky-bar') >= 7, 'unsaved sticky warning text must meet 7:1 contrast');
    assert.equal(await page.locator('#save-shifts-gantt').isDisabled(), false, 'gantt save button must enable when draft is dirty');
    assert.equal(await page.locator('#gantt-edit-notice').isVisible(), true, 'non-autosave notice above gantt must be visible');

    await page.locator('button[data-draft-view="transposed"]').click();
    assert.equal(await page.locator('#transposed-scroll-wrap').isVisible(), true, 'transposed grid view should be visible');
    assert.match(await page.locator('#shift-transposed-grid').innerText(), /09:30〜/);

    await page.locator('button[data-draft-view="day-list"]').click();
    assert.equal(await page.locator('#day-list-wrap').isVisible(), true, 'daily vertical list view should be visible');
    assert.match(await page.locator('#shift-day-list').innerText(), /09:30〜/);

    await page.locator('button[data-draft-view="all-stores"]').click();
    assert.equal(await page.locator('#all-stores-wrap').isVisible(), true, 'all-stores stacked view should be visible');
    assert.match(await page.locator('#all-stores-container').innerText(), /09:30〜/);

    await page.locator('#staff-filter-none').click();
    assert.match(await page.locator('#shift-day-list').innerText(), /表示するスタッフを上のチェックボックスで選択してください。/);
    await page.locator('#staff-filter-all').click();
    assert.match(await page.locator('#shift-day-list').innerText(), /09:30〜/, 're-enabling staff filter must restore hidden draft edits intact');

    await page.locator('button[data-draft-view="matrix"]').click();
    assert.equal(await page.locator('#matrix-scroll-wrap').isVisible(), true);

    // Test apply plan preset on dirty draft and check status & update
    await page.locator('#apply-plan-preset').click();
    await page.waitForFunction(() => document.querySelector('#grid-status')?.textContent.includes('展開しました'));

    for (const panelId of ['shift-adjustment-candidates', 'draft-labor-cost', 'draft-shift-deviation']) {
      const panel = page.locator(`#${panelId}`);
      assert.equal(await panel.evaluate((element) => element.open), false, `${panelId} should start collapsed`);
      await panel.locator(':scope > summary').click();
      assert.equal(await panel.evaluate((element) => element.open), true, `${panelId} should open on tap`);
      await panel.locator(':scope > summary').click();
    }

    for (const [tab, route] of [
      ['attendance', '/admin/attendance'],
      ['staff', '/admin/settings/staff'],
      ['payroll', '/admin/payroll'],
    ]) {
      await page.locator(`a[data-admin-tab="${tab}"]`).click();
      await waitPath(route);
      await page.waitForSelector(`a[data-admin-tab="${tab}"][aria-current="page"]`);
    }

    await page.locator('#target-month').fill(expenseMonth);
    await page.locator('#refresh').click();
    await page.waitForFunction((month) => document.querySelector('#page-status')?.textContent.includes(`${month} · 退勤済み5件`), expenseMonth);
    await page.waitForFunction(() => document.querySelector('#payroll-summary-status')?.textContent.includes('移行データ')).catch(async (error) => {
      const statusText = await page.locator('#payroll-summary-status').innerText();
      const staffText = await page.locator('#payroll-summary-staff').innerText();
      throw new Error(`${error.message}; payroll summary status=${statusText}; staff=${staffText}`);
    });
    assert.equal(await page.locator('#payroll-amount-scope-note').isVisible(), true, 'admin must see that PalLog payroll is a pre-deduction reference');
    assert.match(await page.locator('#payroll-amount-scope-note').innerText(), /控除前の参考額/);
    assert.match(await page.locator('#payroll-amount-scope-note').innerText(), /所得税・住民税・社会保険料/);
    assert.match(await page.locator('#payroll-summary-staff').innerText(), /移行元の締め状態: 締め済み/);
    assert.match(await page.locator('#payroll-summary-staff').innerText(), /移行元の締め状態: 未締め/);
    assert.match(await page.locator('#payroll-summary-status').innerText(), /Rust側.*未締め/);
    assert.equal(await page.locator('#payroll-recompute').isDisabled(), true, 'archived payroll must not be recalculated');
    assert.equal(await page.locator('#payroll-export-csv').getAttribute('aria-disabled'), 'true', 'archived payroll CSV must be disabled');
    assert.match(await page.locator('#payroll-summary-staff').innerText(), /8,000/);
    assert.match(await page.locator('#payroll-summary-staff').innerText(), /12,000/, 'admin should combine the saved archive with current calculated pay');
    assert.match(await page.locator('#payroll-summary-staff').innerText(), /勤怠3件/, 'admin should include the current completed attendance in the archive employee row');
    if (process.env.PALLOG_ADMIN_PAYROLL_DESKTOP_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_ADMIN_PAYROLL_DESKTOP_SCREENSHOT_PATH), { recursive: true });
      await page.locator('#payroll-summary').screenshot({ path: process.env.PALLOG_ADMIN_PAYROLL_DESKTOP_SCREENSHOT_PATH, scale: 'css' });
    }
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, 'mobile admin payroll summary should not overflow');
    if (process.env.PALLOG_ADMIN_PAYROLL_MOBILE_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_ADMIN_PAYROLL_MOBILE_SCREENSHOT_PATH), { recursive: true });
      await page.locator('#payroll-summary').screenshot({ path: process.env.PALLOG_ADMIN_PAYROLL_MOBILE_SCREENSHOT_PATH, scale: 'css' });
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    const adminSummaryRoute = /\/api\/admin\/stores\/UI-STORE\/payroll-summary\?month=2026-09$/;
    await page.route(adminSummaryRoute, async (route) => {
      const response = await route.fetch();
      const invalidSummary = await response.json();
      invalidSummary.staff[0].sourceLocked = null;
      await route.fulfill({ response, json: invalidSummary });
    });
    await page.locator('#refresh').click();
    await page.waitForFunction(() => document.querySelector('#payroll-summary-status')?.classList.contains('error'));
    assert.match(await page.locator('#payroll-summary-status').innerText(), /移行元の締め状態が正しくありません/);
    assert.equal(await page.locator('#payroll-recompute').isDisabled(), true, 'invalid archive must not enable recomputation');
    assert.equal(await page.locator('#payroll-export-csv').getAttribute('aria-disabled'), 'true', 'invalid archive must not enable payroll CSV');
    await page.unroute(adminSummaryRoute);
    await page.locator('#refresh').click();
    await page.waitForFunction(() => document.querySelector('#payroll-summary-status')?.textContent.includes('移行データ'));
    const expenseCalendar = page.locator('#expense-calendar');
    const expenseDateButton = (date) => expenseCalendar.locator(`button[data-expense-date="${date}"]`);
    assert.equal(await page.locator('#expense-calendar-month').innerText(), '2026年9月', 'calendar should repeat the selected month beside its dates');
    assert.equal(await page.locator('#expense-calendar-weekdays li').count(), 7, 'daily expense calendar should show all seven weekdays');
    assert.equal(await expenseCalendar.locator('button[data-expense-date]').count(), 30, 'September should show all 30 dates');
    assert.match(await expenseDateButton('2026-09-08').innerText(), /2件/, 'date count should count attendance rows for both staff');
    assert.match(await expenseDateButton('2026-09-11').innerText(), /1件/);
    assert.match(await expenseDateButton('2026-09-16').innerText(), /1件/);
    assert.equal(await expenseDateButton('2026-09-07').innerText(), '7', 'empty dates should not repeat visual zero-count badges');
    assert.match(await expenseDateButton('2026-09-07').getAttribute('aria-label'), /0件.*選択できません/, 'screen readers should retain the zero count and disabled state');
    assert.equal(await expenseDateButton('2026-09-07').isDisabled(), true, 'empty dates should remain unavailable');
    assert.equal(await page.locator('#expense-list .expense-entry').count(), 0, 'expense editors should be collapsed until a date is selected');
    assert.equal(await expenseDateButton('2026-09-08').getAttribute('aria-pressed'), 'false');
    assert.match(await expenseDateButton('2026-09-04').innerText(), /1件/, 'current attendance should be included in the expense calendar');
    assert.equal(await page.locator('#expense-date-dialog').evaluate((dialog) => dialog.open), false, 'the expense dialog should start closed');
    if (process.env.PALLOG_PAYROLL_CALENDAR_DESKTOP_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_PAYROLL_CALENDAR_DESKTOP_SCREENSHOT_PATH), { recursive: true });
      await page.locator('#daily-expense-section').screenshot({ path: process.env.PALLOG_PAYROLL_CALENDAR_DESKTOP_SCREENSHOT_PATH, scale: 'css' });
    }
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, 'closed mobile payroll calendar should not overflow');
    if (process.env.PALLOG_PAYROLL_CALENDAR_MOBILE_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_PAYROLL_CALENDAR_MOBILE_SCREENSHOT_PATH), { recursive: true });
      await page.locator('#daily-expense-section').screenshot({ path: process.env.PALLOG_PAYROLL_CALENDAR_MOBILE_SCREENSHOT_PATH, scale: 'css' });
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    await expenseDateButton('2026-09-08').focus();
    await page.keyboard.press('Enter');
    await page.waitForFunction(() => document.querySelector('#expense-date-dialog')?.open === true);
    await page.waitForFunction(() => document.querySelectorAll('#expense-list .expense-entry').length === 2);
    assert.equal(await expenseDateButton('2026-09-08').getAttribute('aria-pressed'), 'true', 'keyboard selection should expose the selected date');
    assert.match(await page.locator('#expense-date-dialog-title').innerText(), /2026-09-08.*2件/);
    assert.match(await page.locator('#expense-list').innerText(), /合成スタッフA/);
    assert.match(await page.locator('#expense-list').innerText(), /合成スタッフB/);
    if (process.env.PALLOG_PAYROLL_DIALOG_DESKTOP_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_PAYROLL_DIALOG_DESKTOP_SCREENSHOT_PATH), { recursive: true });
      await page.locator('#expense-date-dialog').screenshot({ path: process.env.PALLOG_PAYROLL_DIALOG_DESKTOP_SCREENSHOT_PATH, scale: 'css' });
    }
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, 'open mobile expense dialog should not overflow');
    if (process.env.PALLOG_PAYROLL_DIALOG_MOBILE_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_PAYROLL_DIALOG_MOBILE_SCREENSHOT_PATH), { recursive: true });
      await page.locator('#expense-date-dialog').screenshot({ path: process.env.PALLOG_PAYROLL_DIALOG_MOBILE_SCREENSHOT_PATH, scale: 'css' });
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => document.querySelector('#expense-date-dialog')?.open === false);
    await expenseDateButton('2026-09-11').click();
    await page.waitForFunction(() => document.querySelector('#expense-date-dialog')?.open === true);
    await page.waitForFunction(() => document.querySelectorAll('#expense-list .expense-entry').length === 1);
    assert.match(await page.locator('#expense-list').innerText(), /合成スタッフA/);
    assert.doesNotMatch(await page.locator('#expense-list').innerText(), /合成スタッフB/);
    await page.locator('#close-expense-dialog').click();
    await page.waitForFunction(() => document.querySelector('#expense-date-dialog')?.open === false);
    await expenseDateButton('2026-09-16').click();
    await page.waitForFunction(() => document.querySelector('#expense-date-dialog')?.open === true);
    await page.waitForFunction(() => document.querySelectorAll('#expense-list .expense-entry').length === 1);
    assert.match(await page.locator('#expense-list').innerText(), /合成スタッフB/);
    assert.doesNotMatch(await page.locator('#expense-list').innerText(), /合成スタッフA/);
    await page.locator('#close-expense-dialog').click();
    await page.waitForFunction(() => document.querySelector('#expense-date-dialog')?.open === false);

    await page.locator('#expense-view-mode').selectOption('person');
    assert.equal(await page.locator('#expense-staff-filter').isVisible(), true, 'person mode should show the staff selector');
    assert.equal(await page.locator('#expense-calendar button[aria-pressed="true"]').count(), 0, 'switching mode should clear the selected date');
    await page.locator('#expense-staff-select').selectOption('UI-STAFF-B');
    assert.equal(await expenseDateButton('2026-09-08').innerText(), '8\n1件');
    assert.equal(await expenseDateButton('2026-09-11').isDisabled(), true, 'B should not have an eligible September 11 attendance');
    assert.equal(await expenseDateButton('2026-09-16').innerText(), '16\n1件');
    if (process.env.PALLOG_PAYROLL_PERSON_DESKTOP_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_PAYROLL_PERSON_DESKTOP_SCREENSHOT_PATH), { recursive: true });
      await page.locator('#daily-expense-section').screenshot({ path: process.env.PALLOG_PAYROLL_PERSON_DESKTOP_SCREENSHOT_PATH, scale: 'css' });
    }
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, 'person calendar should fit a mobile viewport');
    if (process.env.PALLOG_PAYROLL_PERSON_MOBILE_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_PAYROLL_PERSON_MOBILE_SCREENSHOT_PATH), { recursive: true });
      await page.locator('#daily-expense-section').screenshot({ path: process.env.PALLOG_PAYROLL_PERSON_MOBILE_SCREENSHOT_PATH, scale: 'css' });
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    await expenseDateButton('2026-09-16').click();
    await page.waitForFunction(() => document.querySelector('#expense-date-dialog')?.open === true);
    assert.equal(await page.locator('#expense-list .expense-entry').count(), 1);
    assert.match(await page.locator('#expense-date-dialog-title').innerText(), /UI-STAFF-B|合成スタッフB/);
    assert.match(await page.locator('#expense-list').innerText(), /合成スタッフB/);
    assert.doesNotMatch(await page.locator('#expense-list').innerText(), /合成スタッフA/);
    if (process.env.PALLOG_PAYROLL_PERSON_DIALOG_DESKTOP_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_PAYROLL_PERSON_DIALOG_DESKTOP_SCREENSHOT_PATH), { recursive: true });
      await page.locator('#expense-date-dialog').screenshot({ path: process.env.PALLOG_PAYROLL_PERSON_DIALOG_DESKTOP_SCREENSHOT_PATH, scale: 'css' });
    }
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, 'person dialog should fit a mobile viewport');
    if (process.env.PALLOG_PAYROLL_PERSON_DIALOG_MOBILE_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_PAYROLL_PERSON_DIALOG_MOBILE_SCREENSHOT_PATH), { recursive: true });
      await page.locator('#expense-date-dialog').screenshot({ path: process.env.PALLOG_PAYROLL_PERSON_DIALOG_MOBILE_SCREENSHOT_PATH, scale: 'css' });
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => document.querySelector('#expense-date-dialog')?.open === false);
    await expenseDateButton('2026-09-08').click();
    await page.waitForFunction(() => document.querySelector('#expense-date-dialog')?.open === true);
    assert.equal(await page.locator('#expense-list .expense-entry').count(), 1);
    assert.match(await page.locator('#expense-list').innerText(), /合成スタッフB/);
    assert.doesNotMatch(await page.locator('#expense-list').innerText(), /合成スタッフA/);
    await page.locator('#close-expense-dialog').click();
    await page.waitForFunction(() => document.querySelector('#expense-date-dialog')?.open === false);
    await page.locator('#expense-staff-select').selectOption('UI-STAFF-A');
    assert.equal(await page.locator('#expense-calendar button[aria-pressed="true"]').count(), 0, 'changing staff should clear the selected date');
    assert.equal(await expenseDateButton('2026-09-11').isDisabled(), false, 'A should have an eligible September 11 attendance');
    assert.equal(await expenseDateButton('2026-09-16').isDisabled(), true, 'A should not have an eligible September 16 attendance');
    await expenseDateButton('2026-09-11').click();
    await page.waitForFunction(() => document.querySelector('#expense-date-dialog')?.open === true);
    assert.equal(await page.locator('#expense-list .expense-entry').count(), 1);
    assert.match(await page.locator('#expense-list').innerText(), /合成スタッフA/);
    assert.doesNotMatch(await page.locator('#expense-list').innerText(), /合成スタッフB/);
    await page.locator('#close-expense-dialog').click();
    await page.waitForFunction(() => document.querySelector('#expense-date-dialog')?.open === false);
    await page.locator('#expense-view-mode').selectOption('date');
    assert.equal(await page.locator('#expense-staff-filter').isVisible(), false, 'date mode should hide the staff selector');
    assert.equal(await page.locator('#expense-calendar button[aria-pressed="true"]').count(), 0, 'returning to date mode should clear the selected date');
    assert.match(await expenseDateButton('2026-09-08').innerText(), /2件/, 'date mode should keep the all-staff count');

    await page.locator('#target-month').fill('2026-10');
    await page.locator('#refresh').click();
    const octoberAttendanceCount = breakDate.startsWith('2026-10') ? '1' : '0';
    await page.waitForFunction((count) => document.querySelector('#page-status')?.textContent.includes(`退勤済み${count}件`), octoberAttendanceCount);
    assert.equal(await page.locator('#expense-list .expense-entry').count(), 0, 'changing month should collapse the selected date');
    assert.equal(await page.locator('#expense-calendar button[aria-pressed="true"]').count(), 0, 'changing month should clear the selected date state');
    await page.locator('#target-month').fill(expenseMonth);
    await page.locator('#refresh').click();
    await page.waitForFunction((month) => document.querySelector('#page-status')?.textContent.includes(`${month} · 退勤済み5件`), expenseMonth);
    await expenseDateButton('2026-09-08').click();
    await page.waitForFunction(() => document.querySelector('#expense-date-dialog')?.open === true);
    await page.waitForFunction(() => document.querySelectorAll('#expense-list .expense-entry').length === 2);
    await page.locator('#close-expense-dialog').click();
    await page.waitForFunction(() => document.querySelector('#expense-date-dialog')?.open === false);
    await page.locator('#store-select').selectOption('');
    await page.waitForFunction(() => document.querySelectorAll('#expense-calendar button[data-expense-date]').length === 0);
    assert.equal(await page.locator('#expense-list .expense-entry').count(), 0, 'changing store should clear the selected date details');
    await page.locator('#store-select').selectOption(storeId);
    await page.waitForFunction((month) => document.querySelector('#page-status')?.textContent.includes(`${month} · 退勤済み5件`), expenseMonth);
    await expenseDateButton('2026-09-08').click();
    await page.waitForFunction(() => document.querySelector('#expense-date-dialog')?.open === true);
    await page.waitForFunction(() => document.querySelectorAll('#expense-list .expense-entry').length === 2);
    assert.ok(await measureTextContrast(page.locator('#expense-list .entry-context span').first()) >= 7,
      'staff labels should meet a 7:1 contrast ratio for high legibility');
    assert.ok(await measureTextContrast(page.locator('#expense-list label').first()) >= 7,
      'expense input labels should meet a 7:1 contrast ratio for high legibility');

    if (process.env.PALLOG_PAYROLL_EXPENSE_DESKTOP_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_PAYROLL_EXPENSE_DESKTOP_SCREENSHOT_PATH), { recursive: true });
      await page.locator('#expense-date-dialog').screenshot({ path: process.env.PALLOG_PAYROLL_EXPENSE_DESKTOP_SCREENSHOT_PATH, scale: 'css' });
    }
    await page.setViewportSize({ width: 390, height: 844 });
    const expenseMobileLayout = await page.evaluate(() => ({ viewport: window.innerWidth, document: document.documentElement.scrollWidth }));
    assert.equal(expenseMobileLayout.document, expenseMobileLayout.viewport, `mobile payroll calendar should not overflow horizontally: ${JSON.stringify(expenseMobileLayout)}`);
    if (process.env.PALLOG_PAYROLL_EXPENSE_MOBILE_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_PAYROLL_EXPENSE_MOBILE_SCREENSHOT_PATH), { recursive: true });
      await page.locator('#expense-date-dialog').screenshot({ path: process.env.PALLOG_PAYROLL_EXPENSE_MOBILE_SCREENSHOT_PATH, scale: 'css' });
    }
    await page.setViewportSize({ width: 1440, height: 1000 });

    const staffAEntry = page.locator('#expense-list .expense-entry').filter({ hasText: 'UI-STAFF-A' });
    const staffAAmount = staffAEntry.locator('input[type="number"]');
    await staffAAmount.fill('275');
    await staffAEntry.getByRole('button', { name: '保存', exact: true }).click();
    await page.waitForFunction(() => document.querySelector('#page-status')?.textContent.includes('保存しました'));
    assert.equal(await staffAAmount.inputValue(), '275', 'saved amount should remain visible in the editor');
    await staffAEntry.locator('input[type="text"]').fill('synthetic expense test');
    await staffAEntry.getByRole('button', { name: 'メモを保存' }).click();
    await page.waitForFunction(() => document.querySelector('#page-status')?.textContent.includes('費用メモを保存しました'));
    const savedExpense = queryTemporaryDatabase(
      'SELECT daily_other_expenses.amount_yen, daily_other_expenses.memo FROM daily_other_expenses INNER JOIN attendance ON attendance.attendance_id = daily_other_expenses.attendance_id WHERE attendance.staff_id = ? AND attendance.local_date = ?',
      ['UI-STAFF-A', '2026-09-08'],
    );
    assert.deepEqual(savedExpense, [[275, 'synthetic expense test']], 'browser input should change the isolated SQLite amount and memo');
    await page.reload();
    await page.waitForSelector('#store-select');
    await page.waitForFunction((id) => document.querySelector('#store-select')?.value === id, storeId);
    await page.locator('#target-month').fill(expenseMonth);
    await page.locator('#refresh').click();
    await page.waitForFunction((month) => document.querySelector('#page-status')?.textContent.includes(`${month} · 退勤済み5件`), expenseMonth);
    await expenseCalendar.locator('button[data-expense-date="2026-09-08"]').click();
    await page.waitForFunction(() => document.querySelectorAll('#expense-list .expense-entry').length === 2);
    const reloadedStaffAEntry = page.locator('#expense-list .expense-entry').filter({ hasText: 'UI-STAFF-A' });
    assert.equal(await reloadedStaffAEntry.locator('input[type="number"]').inputValue(), '275');
    assert.equal(await reloadedStaffAEntry.locator('input[type="text"]').inputValue(), 'synthetic expense test');
    await reloadedStaffAEntry.getByRole('button', { name: '削除' }).click();
    await page.waitForFunction(() => document.querySelector('#page-status')?.textContent.includes('削除しました'));
    assert.deepEqual(queryTemporaryDatabase(
      'SELECT daily_other_expenses.amount_yen FROM daily_other_expenses INNER JOIN attendance ON attendance.attendance_id = daily_other_expenses.attendance_id WHERE attendance.staff_id = ? AND attendance.local_date = ?',
      ['UI-STAFF-A', '2026-09-08'],
    ), [], 'delete should remove the row from the isolated SQLite database');
    const expenseAuditActions = queryTemporaryDatabase(
      'SELECT action FROM audit_log WHERE entity_id = CAST((SELECT attendance_id FROM attendance WHERE staff_id = ? AND local_date = ?) AS TEXT) ORDER BY rowid',
      ['UI-STAFF-A', '2026-09-08'],
    );
    assert.deepEqual(expenseAuditActions, [
      ['attendance.daily_other_expense.set'],
      ['attendance.daily_other_expense.memo_set'],
      ['attendance.daily_other_expense.delete'],
    ], 'save, memo, and delete should be audited in the isolated database');
    queryTemporaryDatabase('INSERT INTO payroll_month_locks(store_id, target_month, locked_by) VALUES (?, ?, ?)', [storeId, expenseMonth, 'UI-ADMIN']);
    await page.locator('#expense-list .expense-entry').filter({ hasText: 'UI-STAFF-A' }).locator('input[type="number"]').fill('400');
    await page.locator('#expense-list .expense-entry').filter({ hasText: 'UI-STAFF-A' }).getByRole('button', { name: '保存', exact: true }).click();
    await page.waitForFunction(() => document.querySelector('#page-status')?.textContent.includes('給与締め済み、または退勤前'));
    assert.deepEqual(queryTemporaryDatabase(
      'SELECT daily_other_expenses.amount_yen FROM daily_other_expenses INNER JOIN attendance ON attendance.attendance_id = daily_other_expenses.attendance_id WHERE attendance.staff_id = ? AND attendance.local_date = ?',
      ['UI-STAFF-A', '2026-09-08'],
    ), [], 'locked-month rejection should leave the isolated database unchanged');
    queryTemporaryDatabase('DELETE FROM payroll_month_locks WHERE store_id = ? AND target_month = ?', [storeId, expenseMonth]);
    assert.deepEqual(queryTemporaryDatabase(
      'SELECT store_id FROM payroll_month_locks WHERE store_id = ? AND target_month = ?',
      [storeId, expenseMonth],
    ), [], 'remove the temporary lock fixture so staff payroll can assert source lock independently');

    await page.locator('#close-expense-dialog').click();
    await page.waitForFunction(() => document.querySelector('#expense-date-dialog')?.open === false);

    queryTemporaryDatabase(
      'INSERT INTO stores(store_id, name, timezone, status) VALUES (?, ?, ?, ?)',
      [requestStoreId, '希望テスト店舗B', 'Asia/Tokyo', 'active'],
    );
    queryTemporaryDatabase(
      'INSERT INTO stores(store_id, name, timezone, status) VALUES (?, ?, ?, ?)',
      [requestInactiveStoreId, '無効な希望テスト店舗', 'Asia/Tokyo', 'inactive'],
    );
    queryTemporaryDatabase(
      'INSERT INTO staff(staff_id, name, role, phone, status, join_date, note, transport_cost, shift_visibility) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [requestStaffId, '希望テストスタッフ', 'staff', '', 'active', '2020-01-01', '', 0, ''],
    );
    queryTemporaryDatabase(
      'INSERT INTO staff_store_memberships(staff_id, store_id) VALUES (?, ?)',
      [requestStaffId, storeId],
    );
    queryTemporaryDatabase(
      'INSERT INTO staff_store_memberships(staff_id, store_id) VALUES (?, ?)',
      [requestStaffId, requestStoreId],
    );
    queryTemporaryDatabase(
      'INSERT INTO staff_store_memberships(staff_id, store_id) VALUES (?, ?)',
      [requestStaffId, requestInactiveStoreId],
    );
    await page.goto(`${baseUrl}/admin/settings/staff`);
    await page.locator('.staff-select[data-staff-id="UI-REQUEST"]').click();
    page.once('dialog', (dialog) => dialog.accept());
    await page.locator('#issue-passcode').click();
    await page.waitForFunction(() => !document.querySelector('#issued-passcode-panel')?.hidden);
    const requestStaffPasscode = await page.locator('#issued-passcode').innerText();
    assert.match(requestStaffPasscode, /^\d{8}$/, 'admin should issue a synthetic preferred-store browser login');
    await page.locator('[data-admin-logout]').click();
    await waitPath('/login');
    await page.locator('#staff-id').fill(requestStaffId);
    await page.locator('#passcode').fill(requestStaffPasscode);
    await page.locator('#submit').click();
    await waitPath('/');

    const loadRequestGrid = async () => {
      await page.locator('#refresh-button').click();
      await page.waitForFunction(() => document.querySelectorAll('#request-list .request-row').length > 0
        && document.querySelector('#request-status')?.textContent.includes('登録内容を読み込みました'));
    };
    await loadRequestGrid();
    const requestMonth = await page.locator('#target-month').inputValue();
    const requestMonthDayCount = new Date(Date.UTC(
      Number(requestMonth.slice(0, 4)),
      Number(requestMonth.slice(5, 7)),
      0,
    )).getUTCDate();
    const specificDate = requestMonth + '-01';
    const anyDate = requestMonth + '-02';
    const emptyDate = requestMonth + '-03';
    const intervalDate = requestMonth + '-04';
    const specificRow = page.locator('.request-row[data-date="' + specificDate + '"]');
    const anyRow = page.locator('.request-row[data-date="' + anyDate + '"]');
    const emptyRow = page.locator('.request-row[data-date="' + emptyDate + '"]');
    const storeSelector = specificRow.locator('.preferred-store-id');
    const visibleStoreIds = await storeSelector.locator('option').evaluateAll((options) => options.map((option) => option.value));
    const requestActiveMemberships = queryTemporaryDatabase(
      "SELECT stores.store_id FROM staff_store_memberships AS membership INNER JOIN stores ON stores.store_id = membership.store_id WHERE membership.staff_id = ? AND stores.status = 'active' ORDER BY stores.store_id",
      [requestStaffId],
    );
    const requestApiState = await page.evaluate(async () => {
      const [userResponse, storesResponse] = await Promise.all([fetch('/api/auth/me'), fetch('/api/stores')]);
      return {
        user: { status: userResponse.status, body: await userResponse.json() },
        stores: { status: storesResponse.status, body: await storesResponse.json() },
      };
    });
    assert.deepEqual(requestActiveMemberships, [requestStoreId, storeId].sort().map((id) => [id]),
      'the browser fixture should contain exactly two active memberships');
    assert.equal(requestApiState.user.status, 200);
    assert.equal(requestApiState.user.body.staffId, requestStaffId);
    assert.equal(await page.locator('#staff-display').isVisible(), true, 'staff should see their own name readonly');
    assert.equal(await page.locator('#staff-display').inputValue(), requestApiState.user.body.name);
    assert.equal(await page.locator('#staff-select').isVisible(), false, 'staff must not see staff selector');
    assert.equal(await page.locator('#staff-select option').count(), 0, 'staff must not receive other staff options');
    assert.equal(requestApiState.stores.status, 200);
    assert.deepEqual(requestApiState.stores.body.map((store) => store.storeId).sort(), [requestStoreId, storeId].sort(),
      'the member stores API should hide inactive and non-member stores');
    assert.deepEqual(visibleStoreIds.sort(), ['', storeId, requestStoreId].sort(),
      'multi-store request options must contain only any and the two active memberships');
    assert.deepEqual(await storeSelector.locator('option').allTextContents(), ['どの所属店舗でも可', '希望テスト店舗B', 'テスト店舗']);
    assert.equal(await page.locator('#request-list .preferred-store-id').count(), requestMonthDayCount,
      'a multi-store member should get one selector for every date');
    assert.equal(await anyRow.locator('.preferred-store-id').count(), 1);
    assert.equal(await emptyRow.locator('.preferred-store-id').count(), 1);
    assert.equal(await storeSelector.locator('option[value="' + requestInactiveStoreId + '"]').count(), 0,
      'inactive affiliated stores must not be selectable');
    assert.equal(await storeSelector.locator('option[value="' + clockStoreId + '"]').count(), 0,
      'active stores outside this staff member’s memberships must not be selectable');

    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true,
      'the multi-store request form should fit a phone viewport');
    await page.setViewportSize({ width: 1440, height: 1000 });

    await storeSelector.selectOption(requestStoreId);
    await page.locator('#save-requests').click();
    await page.waitForFunction(() => document.querySelector('#request-status')?.textContent.includes('希望を保存しました'));
    assert.deepEqual(queryTemporaryDatabase(
      'SELECT preferred_store_id, preferred_start, preferred_end, note FROM shift_requests WHERE staff_id = ? AND request_date = ?',
      [requestStaffId, specificDate],
    ), [[requestStoreId, '', '', '']], 'a store-only preference should persist without time or note');

    await page.reload();
    await loadRequestGrid();
    assert.equal(await page.locator('.request-row[data-date="' + specificDate + '"] .preferred-store-id').inputValue(), requestStoreId,
      'the selected store should be restored after reloading the page');
    const reloadedAnyRow = page.locator('.request-row[data-date="' + anyDate + '"]');
    assert.equal(await reloadedAnyRow.locator('.preferred-store-id').inputValue(), '',
      'an unsaved multi-store date should start with the any-store choice');
    await reloadedAnyRow.locator('.request-note').fill('どの所属店舗でも希望');
    await page.locator('#save-requests').click();
    await page.waitForFunction(() => document.querySelector('#request-status')?.textContent.includes('希望を保存しました'));
    assert.deepEqual(queryTemporaryDatabase(
      'SELECT request_date, preferred_store_id, preferred_start, preferred_end, note FROM shift_requests WHERE staff_id = ? AND target_month = ? ORDER BY request_date',
      [requestStaffId, requestMonth],
    ), [
      [specificDate, requestStoreId, '', '', ''],
      [anyDate, null, '', '', 'どの所属店舗でも希望'],
    ], 'the any-store preference should persist as SQL NULL beside a specific-store request');
    assert.deepEqual(queryTemporaryDatabase(
      'SELECT COUNT(*) FROM shift_requests WHERE staff_id = ? AND request_date = ?',
      [requestStaffId, emptyDate],
    ), [[0]], 'a completely empty date should not create a request row');

    await page.reload();
    await loadRequestGrid();
    assert.equal(await page.locator('.request-row[data-date="' + specificDate + '"] .preferred-store-id').inputValue(), requestStoreId);
    assert.equal(await page.locator('.request-row[data-date="' + anyDate + '"] .preferred-store-id').inputValue(), '',
      'SQL NULL should render as the any-store choice after reload');
    assert.equal(await page.locator('.request-row[data-date="' + emptyDate + '"] .preferredStart').inputValue(), '');
    assert.equal(await page.locator('.request-row[data-date="' + emptyDate + '"] .preferredEnd').inputValue(), '');
    assert.equal(await page.locator('.request-row[data-date="' + emptyDate + '"] .request-note').inputValue(), '');

    const intervalRow = page.locator('.request-row[data-date="' + intervalDate + '"]');
    await intervalRow.locator('.request-primary-interval .preferredStart').selectOption('09:00');
    await intervalRow.locator('.request-primary-interval .preferredEnd').selectOption('12:00');
    await intervalRow.locator('.primary-preferred-store-id').selectOption(storeId);
    await intervalRow.getByRole('button', { name: `${intervalDate} に希望区間を追加` }).click();
    const childInterval = intervalRow.locator('.request-additional-interval').last();
    await childInterval.locator('.preferredStart').selectOption('13:00');
    await childInterval.locator('.preferredEnd').selectOption('17:00');
    const childStoreSelector = childInterval.locator('.additional-preferred-store-id');
    assert.deepEqual(
      (await childStoreSelector.locator('option').evaluateAll((options) => options.map((option) => option.value))).sort(),
      ['', storeId, requestStoreId].sort(),
      'an additional interval should offer only the any-store option and active memberships'
    );
    await childStoreSelector.selectOption(requestStoreId);
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(
      await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
      true,
      'the multi-interval editor should fit a phone viewport'
    );
    await page.setViewportSize({ width: 1440, height: 1000 });

    const intervalSaveResponsePromise = page.waitForResponse((response) => {
      const requestUrl = new URL(response.url());
      return response.request().method() === 'PUT'
        && requestUrl.pathname.endsWith('/shift-requests/' + requestMonth + '/intervals');
    });
    await page.locator('#save-requests').click();
    const intervalSaveResponse = await intervalSaveResponsePromise;
    assert.equal(intervalSaveResponse.status(), 200, 'the real interval endpoint should accept adjacent ranges at different affiliated stores');
    await page.waitForFunction(() => document.querySelector('#request-status')?.textContent.includes('希望を保存しました'));
    assert.deepEqual(
      queryTemporaryDatabase(
        'SELECT preferred_store_id, preferred_start, preferred_end, note FROM shift_requests WHERE staff_id = ? AND request_date = ?',
        [requestStaffId, intervalDate],
      ),
      [[storeId, '09:00', '12:00', '']],
      'the primary interval should persist at store A with its requested times'
    );
    assert.deepEqual(
      queryTemporaryDatabase(
        'SELECT interval.ordinal, interval.preferred_start, interval.preferred_end, interval.preferred_store_id FROM shift_request_intervals AS interval INNER JOIN shift_requests AS request ON request.request_id = interval.request_id WHERE request.staff_id = ? AND request.request_date = ? ORDER BY interval.ordinal',
        [requestStaffId, intervalDate],
      ),
      [[1, '13:00', '17:00', requestStoreId]],
      'the additional interval should persist in order at store B'
    );

    await page.reload();
    await loadRequestGrid();
    const reloadedIntervalRow = page.locator('.request-row[data-date="' + intervalDate + '"]');
    assert.equal(await reloadedIntervalRow.locator('.request-primary-interval .preferredStart').inputValue(), '09:00');
    assert.equal(await reloadedIntervalRow.locator('.request-primary-interval .preferredEnd').inputValue(), '12:00');
    assert.equal(await reloadedIntervalRow.locator('.primary-preferred-store-id').inputValue(), storeId);
    const reloadedChildInterval = reloadedIntervalRow.locator('.request-additional-interval').last();
    assert.equal(await reloadedChildInterval.locator('.preferredStart').inputValue(), '13:00');
    assert.equal(await reloadedChildInterval.locator('.preferredEnd').inputValue(), '17:00');
    assert.equal(await reloadedChildInterval.locator('.additional-preferred-store-id').inputValue(), requestStoreId);

    const parentsBeforeOverlap = queryTemporaryDatabase(
      'SELECT request_date, preferred_store_id, preferred_start, preferred_end, note FROM shift_requests WHERE staff_id = ? AND target_month = ? ORDER BY request_date',
      [requestStaffId, requestMonth],
    );
    const intervalsBeforeOverlap = queryTemporaryDatabase(
      'SELECT request.request_date, interval.ordinal, interval.preferred_start, interval.preferred_end, interval.preferred_store_id FROM shift_request_intervals AS interval INNER JOIN shift_requests AS request ON request.request_id = interval.request_id WHERE request.staff_id = ? AND request.target_month = ? ORDER BY request.request_date, interval.ordinal',
      [requestStaffId, requestMonth],
    );
    await reloadedChildInterval.locator('.preferredStart').selectOption('11:00');
    await reloadedChildInterval.locator('.preferredEnd').selectOption('14:00');
    const overlapResponsePromise = page.waitForResponse((response) => {
      const requestUrl = new URL(response.url());
      return response.request().method() === 'PUT'
        && requestUrl.pathname.endsWith('/shift-requests/' + requestMonth + '/intervals');
    });
    await page.locator('#save-requests').click();
    const overlapResponse = await overlapResponsePromise;
    assert.equal(overlapResponse.status(), 400, 'the real endpoint should reject an interval that overlaps the primary range');
    await page.waitForFunction(() => document.querySelector('#request-status')?.classList.contains('error'));
    assert.deepEqual(
      queryTemporaryDatabase(
        'SELECT request_date, preferred_store_id, preferred_start, preferred_end, note FROM shift_requests WHERE staff_id = ? AND target_month = ? ORDER BY request_date',
        [requestStaffId, requestMonth],
      ),
      parentsBeforeOverlap,
      'overlap rejection must leave all parent requests unchanged'
    );
    assert.deepEqual(
      queryTemporaryDatabase(
        'SELECT request.request_date, interval.ordinal, interval.preferred_start, interval.preferred_end, interval.preferred_store_id FROM shift_request_intervals AS interval INNER JOIN shift_requests AS request ON request.request_id = interval.request_id WHERE request.staff_id = ? AND request.target_month = ? ORDER BY request.request_date, interval.ordinal',
        [requestStaffId, requestMonth],
      ),
      intervalsBeforeOverlap,
      'overlap rejection must leave all additional interval rows unchanged'
    );
    await page.reload();
    await loadRequestGrid();

    const rowsBeforeForgery = queryTemporaryDatabase(
      'SELECT request_date, preferred_store_id, preferred_start, preferred_end, note FROM shift_requests WHERE staff_id = ? AND target_month = ? ORDER BY request_date',
      [requestStaffId, requestMonth],
    );
    const auditsBeforeForgery = queryTemporaryDatabase(
      "SELECT COUNT(*) FROM audit_log WHERE target_staff_id = ? AND target_month = ? AND action = 'shift_request.proxy_replace'",
      [requestStaffId, requestMonth],
    );
    let forgedRequestSeen = false;
    const requestWriteRoute = '**/api/staff/' + requestStaffId + '/shift-requests/**';
    await page.route(requestWriteRoute, async (route) => {
      if (route.request().method() !== 'PUT') return route.continue();
      const payload = JSON.parse(route.request().postData() || '{}');
      const forgedEntry = payload.entries?.find((entry) => entry.date === specificDate);
      assert.ok(forgedEntry, 'the forged request should include the previously saved date');
      forgedEntry.preferredStoreId = clockStoreId;
      forgedRequestSeen = true;
      await route.continue({ postData: JSON.stringify(payload) });
    });
    const forgedResponsePromise = page.waitForResponse((response) => {
      const requestUrl = new URL(response.url());
      return response.request().method() === 'PUT'
        && requestUrl.pathname.startsWith('/api/staff/' + requestStaffId + '/shift-requests/');
    });
    await page.locator('#save-requests').click();
    const forgedResponse = await forgedResponsePromise;
    assert.equal(forgedRequestSeen, true, 'the test should intercept and alter the real interval endpoint payload');
    assert.equal(forgedResponse.status(), 400, 'the real endpoint should reject an affiliated-store mismatch');
    await page.waitForFunction(() => document.querySelector('#request-status')?.classList.contains('error'));
    await page.unroute(requestWriteRoute);
    assert.deepEqual(queryTemporaryDatabase(
      'SELECT request_date, preferred_store_id, preferred_start, preferred_end, note FROM shift_requests WHERE staff_id = ? AND target_month = ? ORDER BY request_date',
      [requestStaffId, requestMonth],
    ), rowsBeforeForgery, 'a rejected non-member store ID should leave all saved requests unchanged');
    assert.deepEqual(queryTemporaryDatabase(
      "SELECT COUNT(*) FROM audit_log WHERE target_staff_id = ? AND target_month = ? AND action = 'shift_request.proxy_replace'",
      [requestStaffId, requestMonth],
    ), auditsBeforeForgery, 'a rejected self-service request should not create proxy audit rows');
    await page.reload();
    await loadRequestGrid();
    assert.equal(await page.locator('.request-row[data-date="' + specificDate + '"] .preferred-store-id').inputValue(), requestStoreId,
      'a rejected forged value must not replace the previously saved preference');
    assert.deepEqual(pageErrors, [], 'preferred-store request browser flow should not emit browser errors');
    await page.locator('#logout').click();
    await waitPath('/login');
    await page.locator('#staff-id').fill('UI-ADMIN');
    await page.locator('#passcode').fill(passcode);
    await page.locator('#submit').click();
    await waitPath('/admin');
    queryTemporaryDatabase('DELETE FROM shift_requests WHERE staff_id = ?', [requestStaffId]);
    queryTemporaryDatabase('DELETE FROM staff_store_memberships WHERE staff_id = ?', [requestStaffId]);
    queryTemporaryDatabase('DELETE FROM staff WHERE staff_id = ?', [requestStaffId]);
    queryTemporaryDatabase('DELETE FROM stores WHERE store_id = ?', [requestStoreId]);
    queryTemporaryDatabase('DELETE FROM stores WHERE store_id = ?', [requestInactiveStoreId]);
    if (process.argv.includes('--request-ui-only')) {
      console.log('admin_browser_ui.cjs request UI checks passed: store-scoped request intervals, overlap rejection, persistence, and 390px layout.');
      return;
    }

    await page.goto(`${baseUrl}/admin/settings/staff`);
    await page.locator('.staff-select[data-staff-id="UI-STAFF-A"]').click();
    page.once('dialog', (dialog) => dialog.accept());
    await page.locator('#issue-passcode').click();
    await page.waitForFunction(() => !document.querySelector('#issued-passcode-panel')?.hidden);
    const importedStaffPasscode = await page.locator('#issued-passcode').innerText();
    assert.match(importedStaffPasscode, /^\d{8}$/, 'admin should issue an isolated login for imported-payroll browser checks');
    await page.locator('[data-admin-logout]').click();
    await waitPath('/login');
    await page.locator('#staff-id').fill('UI-STAFF-A');
    await page.locator('#passcode').fill(importedStaffPasscode);
    await page.locator('#submit').click();
    await waitPath('/');
    await page.locator('#refresh-button').click();
    await page.waitForFunction(() => document.querySelectorAll('#request-list .request-row').length > 0
      && document.querySelector('#request-status')?.textContent.includes('登録内容を読み込みました'));
    assert.equal(await page.locator('#request-list .preferred-store-id').count(), 0,
      'a one-store staff member must not see a store dropdown');
    assert.equal(await page.locator('#request-list .request-store-fixed').first().innerText(), 'テスト店舗',
      'a one-store staff member should see the fixed affiliated-store label');
    await page.locator('#tab-payroll').click();
    await page.locator('#target-month').fill(expenseMonth);
    await page.waitForFunction((month) => document.querySelector('#payroll-history-status')?.textContent.includes(`${month}の給与明細`), expenseMonth);
    assert.equal(await page.locator('#staff-payroll-amount-scope-note').isVisible(), true, 'staff must see that PalLog payroll is a pre-deduction reference');
    assert.match(await page.locator('#staff-payroll-amount-scope-note').innerText(), /控除前の参考額/);
    assert.match(await page.locator('#staff-payroll-amount-scope-note').innerText(), /所得税・住民税・社会保険料/);
    const staffPayrollList = page.locator('#payroll-history-list');
    assert.equal(await staffPayrollList.locator('.payroll-history-item').count(), 3, 'staff should see two archived and one current calculated payroll row');
    const staffPayrollText = await staffPayrollList.innerText();
    assert.match(staffPayrollText, /取込時に保存された給与/);
    assert.match(staffPayrollText, /8,400/);
    assert.match(staffPayrollText, /2,400/);
    assert.match(staffPayrollText, /1,200/);
    assert.match(staffPayrollText, /2026-09-04/);
    assert.match(staffPayrollText, /時給 ￥1,200/);
    assert.match(staffPayrollText, /時給 未保存/);
    assert.match(staffPayrollText, /休憩 未保存/);
    assert.match(staffPayrollText, /移行元の締め状態: 締め済み/);
    assert.match(staffPayrollText, /月次給与 未締め/);
    assert.match(staffPayrollText, /交通費[\s\S]*300/);
    assert.match(staffPayrollText, /その他費用[\s\S]*100/);
    assert.doesNotMatch(staffPayrollText, /2026-09-03/, 'open attendance must not appear in the personal payroll list');
    assert.doesNotMatch(staffPayrollText, /UI-STAFF-B|合成スタッフB/, 'staff payroll must not disclose another staff member');
    if (process.env.PALLOG_STAFF_PAYROLL_DESKTOP_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_STAFF_PAYROLL_DESKTOP_SCREENSHOT_PATH), { recursive: true });
      await page.locator('#panel-payroll').screenshot({ path: process.env.PALLOG_STAFF_PAYROLL_DESKTOP_SCREENSHOT_PATH, scale: 'css' });
    }
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, 'mobile staff payroll list must not overflow');
    if (process.env.PALLOG_STAFF_PAYROLL_MOBILE_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_STAFF_PAYROLL_MOBILE_SCREENSHOT_PATH), { recursive: true });
      await page.locator('#panel-payroll').screenshot({ path: process.env.PALLOG_STAFF_PAYROLL_MOBILE_SCREENSHOT_PATH, scale: 'css' });
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.locator('#payroll-history-view-calendar').click();
    await page.locator('button[data-payroll-date="2026-09-04"]').click();
    const selectedStaffPayroll = page.locator('#payroll-history-calendar-detail');
    assert.equal(await selectedStaffPayroll.locator('.payroll-history-item').count(), 1);
    const selectedPayrollText = await selectedStaffPayroll.innerText();
    assert.match(selectedPayrollText, /1,200/);
    assert.match(selectedPayrollText, /時給 ￥1,200/);
    assert.doesNotMatch(selectedPayrollText, /移行元の締め状態/);
    assert.match(await page.locator('button[data-payroll-date="2026-09-04"]').innerText(), /1,200/);
    await page.locator('button[data-payroll-date="2026-09-11"]').click();
    assert.equal(await selectedStaffPayroll.locator('.payroll-history-item').count(), 1);
    const archivedSelectedText = await selectedStaffPayroll.innerText();
    assert.match(archivedSelectedText, /2,400/);
    assert.match(archivedSelectedText, /時給 未保存/);
    assert.match(archivedSelectedText, /休憩 未保存/);
    assert.match(archivedSelectedText, /移行元の締め状態: 締め済み/);
    assert.doesNotMatch(archivedSelectedText, /UI-STAFF-B|合成スタッフB/);
    assert.match(await page.locator('button[data-payroll-date="2026-09-11"]').innerText(), /2,400/);
    if (process.env.PALLOG_STAFF_PAYROLL_CALENDAR_DESKTOP_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_STAFF_PAYROLL_CALENDAR_DESKTOP_SCREENSHOT_PATH), { recursive: true });
      await page.locator('#panel-payroll').screenshot({ path: process.env.PALLOG_STAFF_PAYROLL_CALENDAR_DESKTOP_SCREENSHOT_PATH, scale: 'css' });
    }
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, 'mobile staff payroll calendar must not overflow');
    if (process.env.PALLOG_STAFF_PAYROLL_CALENDAR_MOBILE_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_STAFF_PAYROLL_CALENDAR_MOBILE_SCREENSHOT_PATH), { recursive: true });
      await page.locator('#panel-payroll').screenshot({ path: process.env.PALLOG_STAFF_PAYROLL_CALENDAR_MOBILE_SCREENSHOT_PATH, scale: 'css' });
    }
    const staffPayrollRoute = /\/api\/staff\/me\/payroll\?month=2026-09$/;
    await page.route(staffPayrollRoute, async (route) => {
      const response = await route.fetch();
      const invalidPayroll = await response.json();
      invalidPayroll.entries.find((entry) => entry.status === 'archived').sourceLocked = null;
      await route.fulfill({ response, json: invalidPayroll });
    });
    await page.reload();
    await page.waitForSelector('#tab-payroll');
    await page.locator('#tab-payroll').click();
    await page.locator('#target-month').fill(expenseMonth);
    await page.waitForFunction(() => document.querySelector('#payroll-history-status')?.classList.contains('error'));
    assert.match(await page.locator('#payroll-history-status').innerText(), /移行時に保存された給与の形式が正しくありません/);
    assert.match(await page.locator('#payroll-history-list').innerText(), /給与明細を読み込めませんでした/);
    await page.unroute(staffPayrollRoute);
    assert.deepEqual(pageErrors, [], 'staff payroll views should not emit browser errors');
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.goto(`${baseUrl}/`);
    await page.locator('#logout').click();
    await waitPath('/login');
    await page.locator('#staff-id').fill('UI-ADMIN');
    await page.locator('#passcode').fill(passcode);
    await page.locator('#submit').click();
    await waitPath('/admin');
    await page.locator('details.admin-tools-menu > summary').click();
    await page.locator('a[href="/admin/migration"]').click();
    await waitPath('/admin/migration');
    await page.waitForSelector('#gas-migration');
    const diagnosticSummary = page.locator('summary.diagnostic-summary').first();
    if (await diagnosticSummary.count()) {
      await diagnosticSummary.click();
      assert.equal(await diagnosticSummary.evaluate((node) => node.parentElement.open), true, 'diagnostics disclosure should open by click');
    }

    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(`${baseUrl}/admin`);
    await page.waitForFunction((date) => document.querySelector(`#mobile-day-select option[value="${date}"]`), shiftDate);
    assert.equal(await page.locator('.mobile-day-view').isVisible(), true, 'mobile day view should be visible at phone width');
    assert.equal(await page.locator('nav.admin-tabs').evaluate((element) => getComputedStyle(element).flexWrap), 'nowrap', 'primary tabs should stay on one scrollable row');
    const mobileLayout = await page.evaluate(() => ({
      viewportWidth: window.innerWidth,
      documentWidth: document.documentElement.scrollWidth,
      bodyWidth: document.body.scrollWidth,
      headerChildren: Array.from(document.querySelector('header.app-header')?.children || []).map((element) => ({
        tag: element.tagName,
        className: typeof element.className === 'string' ? element.className : '',
        left: Math.floor(element.getBoundingClientRect().left),
        right: Math.ceil(element.getBoundingClientRect().right),
        width: Math.ceil(element.getBoundingClientRect().width),
        scrollWidth: element.scrollWidth,
        clientWidth: element.clientWidth,
        computedWidth: getComputedStyle(element).width,
      })),
      overflow: Array.from(document.querySelectorAll('body *')).map((element) => {
        const bounds = element.getBoundingClientRect();
        return { tag: element.tagName, id: element.id, className: typeof element.className === 'string' ? element.className : '', right: Math.ceil(bounds.right), clientWidth: element.clientWidth, scrollWidth: element.scrollWidth };
      }).filter((element) => element.right > window.innerWidth + 1 || element.scrollWidth > element.clientWidth + 1).slice(0, 12),
    }));
    assert.equal(mobileLayout.documentWidth, mobileLayout.viewportWidth, `mobile page should not need horizontal scrolling: ${JSON.stringify(mobileLayout)}`);
    await page.locator('#mobile-day-select').selectOption(shiftDate);
    await page.locator(`.mobile-day-view button.edit-shift-button[aria-label*="${shiftDate}"]`).click();
    await page.waitForFunction(() => document.querySelector('#shift-time-dialog')?.open === true);
    assert.equal(await page.locator('#shift-edit-start').inputValue(), '09:00', 'the phone view should open the shift editor');
    await page.locator('#cancel-shift-time-edit').click();

    const screenshotPath = process.env.PALLOG_UI_SCREENSHOT_PATH || path.join(temporaryDirectory, 'admin-shift-mobile.png');
    fs.mkdirSync(path.dirname(screenshotPath), { recursive: true });
    await page.screenshot({ path: screenshotPath, fullPage: true });

    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.goto(`${baseUrl}/admin/attendance`);
    try {
      await page.waitForFunction((id) => document.querySelector('#store-select')?.value === id
        && document.querySelectorAll('#staff-list .staff-card').length === 3, storeId, { timeout: 15000 });
    } catch (error) {
      const state = await page.evaluate(() => ({
        location: window.location.pathname,
        store: document.querySelector('#store-select')?.value,
        staffCards: document.querySelectorAll('#staff-list .staff-card').length,
        pageText: document.body.innerText.slice(0, 450),
      }));
      throw new Error(`attendance list did not load expected test staff: ${JSON.stringify(state)}; ${error.message}`);
    }
    const attendanceCard = page.locator('#staff-list .staff-card').filter({ hasText: staffName });
    const recordedGroup = attendanceCard.locator('details.day-group').filter({ hasText: '勤怠記録あり' });
    await recordedGroup.locator(':scope > summary').click();
    const breakItem = recordedGroup.locator('.day-item').filter({ has: page.locator(`time[datetime="${breakDate}"]`) });
    assert.equal(await breakItem.count(), 1, 'the synthetic completed attendance should appear on its Tokyo-local date');
    assert.match(await breakItem.innerText(), /開始・終了時刻の記録なし/, 'legacy duration should be labeled without inferred times');
    const correctionDisclosure = breakItem.locator('details.correction');
    await correctionDisclosure.locator(':scope > summary').click();
    assert.equal(await correctionDisclosure.evaluate((element) => element.open), true, 'admin correction disclosure should open before interval editing');
    const intervalForm = breakItem.locator('.break-interval-form');
    assert.match(await intervalForm.innerText(), /合計分数だけ保存されています/, 'admin UI should explain that legacy break times were not saved');
    await intervalForm.getByRole('button', { name: '休憩時間を追加' }).click();
    await intervalForm.locator('.break-interval-start').fill(breakStartLocal);
    await intervalForm.locator('.break-interval-end').fill(breakEndLocal);
    assert.equal(await intervalForm.locator('input[aria-label$="休憩合計分"]').inputValue(), '45', 'interval input should update aggregate minutes');
    await intervalForm.locator('input[aria-label$="休憩修正理由"]').fill('browser UI interval integration test');
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390, 'break interval editor should fit a phone viewport');
    await page.setViewportSize({ width: 1440, height: 1000 });
    await intervalForm.locator('button[type="submit"]').click();
    await page.waitForFunction((date) => document.querySelector('#attendance-status')?.textContent.includes(`${date}の休憩分数と時刻を保存しました`), breakDate);
    await recordedGroup.locator(':scope > summary').click();
    const expectedBreakStart = Math.floor(new Date(`${breakStartLocal}:00+09:00`).getTime() / 1000);
    const expectedBreakEnd = Math.floor(new Date(`${breakEndLocal}:00+09:00`).getTime() / 1000);
    assert.deepEqual(
      queryTemporaryDatabase('SELECT break_minutes, break_revision, (SELECT COUNT(*) FROM attendance_break_intervals WHERE attendance_id = attendance.attendance_id), (SELECT start_at FROM attendance_break_intervals WHERE attendance_id = attendance.attendance_id), (SELECT end_at FROM attendance_break_intervals WHERE attendance_id = attendance.attendance_id) FROM attendance WHERE staff_id = ? AND store_id = ? AND local_date = ?', [staffId, storeId, breakDate]),
      [[45, 1, 1, expectedBreakStart, expectedBreakEnd]],
      'admin UI save should persist the aggregate, revision, and exact local interval as UTC timestamps'
    );
    assert.match(await breakItem.innerText(), new RegExp(`${breakStartLocal}.*${breakEndLocal}`), 'reloaded admin history should show the saved exact times');
    await correctionDisclosure.locator(':scope > summary').click();
    await breakItem.getByRole('button', { name: '監査履歴を表示' }).click();
    await page.waitForFunction(() => document.querySelector('.audit-list')?.innerText.includes('browser UI interval integration test'));
    const unrecordedGroup = attendanceCard.locator('details.day-group').filter({ hasText: '勤怠記録なし' });
    await unrecordedGroup.locator('summary').click();
    let calendar = attendanceCard.getByRole('group', { name: '勤怠記録なしの日付カレンダー' });
    const attendanceMonth = await page.locator('#target-month').inputValue();
    const attendanceMonthDayCount = new Date(Date.UTC(
      Number(attendanceMonth.slice(0, 4)),
      Number(attendanceMonth.slice(5, 7)),
      0,
    )).getUTCDate();
    const recordedAttendanceCount = queryTemporaryDatabase(
      'SELECT COUNT(*) FROM attendance WHERE staff_id = ? AND store_id = ? AND substr(local_date, 1, 7) = ?',
      [staffId, storeId, attendanceMonth],
    )[0][0];
    assert.equal(await calendar.count(), 1, 'unrecorded attendance dates should render as a monthly calendar');
    assert.equal(await calendar.getByRole('button').count(), attendanceMonthDayCount - recordedAttendanceCount,
      'the current month should show all dates except those with recorded attendance');
    assert.equal(await calendar.locator('.calendar-cell').count(), attendanceMonthDayCount,
      'the calendar should include one cell for each day of the selected month');
    if (process.env.PALLOG_ATTENDANCE_DESKTOP_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_ATTENDANCE_DESKTOP_SCREENSHOT_PATH), { recursive: true });
      await attendanceCard.screenshot({ path: process.env.PALLOG_ATTENDANCE_DESKTOP_SCREENSHOT_PATH });
    }

    await page.locator('#target-month').fill('2024-02');
    await page.locator('#refresh').click();
    await page.waitForFunction(() => document.querySelector('#attendance-status')?.textContent.includes('2024-02'));
    await unrecordedGroup.locator('summary').click();
    calendar = attendanceCard.getByRole('group', { name: '勤怠記録なしの日付カレンダー' });
    assert.equal(await calendar.getByRole('button').count(), 29, 'leap February should show 29 dates');

    await page.setViewportSize({ width: 390, height: 844 });
    const attendanceMobileLayout = await page.evaluate(() => ({ viewport: window.innerWidth, document: document.documentElement.scrollWidth }));
    assert.equal(attendanceMobileLayout.document, attendanceMobileLayout.viewport, `mobile attendance calendar should not overflow horizontally: ${JSON.stringify(attendanceMobileLayout)}`);
    await page.locator('#target-month').fill(targetMonth);
    await page.locator('#refresh').click();
    await page.waitForFunction((month) => document.querySelector('#attendance-status')?.textContent.includes(month), targetMonth);
    await unrecordedGroup.locator('summary').click();
    calendar = attendanceCard.getByRole('group', { name: '勤怠記録なしの日付カレンダー' });
    if (process.env.PALLOG_ATTENDANCE_MOBILE_SCREENSHOT_PATH) {
      fs.mkdirSync(path.dirname(process.env.PALLOG_ATTENDANCE_MOBILE_SCREENSHOT_PATH), { recursive: true });
      await attendanceCard.screenshot({ path: process.env.PALLOG_ATTENDANCE_MOBILE_SCREENSHOT_PATH });
    }
    await page.setViewportSize({ width: 1440, height: 1000 });

    await page.locator('#target-month').fill(proxyMonth);
    await page.locator('#refresh').click();
    await page.waitForFunction((month) => document.querySelector('#attendance-status')?.textContent.includes(month), proxyMonth);
    await unrecordedGroup.locator('summary').click();
    calendar = attendanceCard.getByRole('group', { name: '勤怠記録なしの日付カレンダー' });
    const unrecordedBefore = await calendar.getByRole('button').count();
    const recordedBefore = await calendar.locator('.calendar-cell.is-recorded').count();
    await calendar.getByRole('button', { name: `${proxyDate} 勤怠記録なし。代理勤怠を作成` }).click();
    await page.waitForFunction((date) => {
      const dialog = document.querySelector('#proxy-dialog');
      return dialog?.open === true && document.querySelector('#proxy-context')?.textContent.includes(date);
    }, proxyDate);
    assert.match(await page.locator('#proxy-context').innerText(), new RegExp(staffName));
    await page.locator('#proxy-clock-in').fill('09:00');
    await page.locator('#proxy-reason').fill('calendar UI integration test');
    await page.locator('#proxy-submit').click();
    await page.waitForFunction((date) => !document.querySelector('#proxy-dialog')?.open
      && document.querySelector('#attendance-status')?.textContent.includes(`${date}の勤怠を代理作成しました`), proxyDate);
    await unrecordedGroup.locator('summary').click();
    assert.equal(await calendar.getByRole('button').count(), unrecordedBefore - 1, 'the proxy attendance date should no longer be offered as unrecorded');
    assert.equal(await calendar.locator('.calendar-cell').count(), new Date(Date.UTC(previousMonthDay.getUTCFullYear(), previousMonthDay.getUTCMonth() + 1, 0)).getUTCDate(), 'saved date should remain visible in the month grid');
    assert.equal(await calendar.locator('.calendar-cell.is-recorded').count(), recordedBefore + 1, 'the proxy attendance date should be marked recorded');
    assert.equal(await attendanceCard.locator(`.day-list time[datetime="${proxyDate}"]`).count(), 1, 'saved date should appear in the recorded attendance list');

    await page.goto(`${baseUrl}/admin/settings/staff`);
    await page.locator('.staff-select[data-staff-id="UI-STAFF"]').click();
    assert.equal(await page.locator('#selected-id').innerText(), staffId, 'admin should see the selected immutable staff ID');
    for (const [variable, width, height] of [
      ['PALLOG_STAFF_DESKTOP_SCREENSHOT_PATH', 1440, 1000],
      ['PALLOG_STAFF_MOBILE_SCREENSHOT_PATH', 390, 844],
    ]) {
      const target = process.env[variable];
      if (!target) continue;
      await page.setViewportSize({ width, height });
      fs.mkdirSync(path.dirname(target), { recursive: true });
      await page.locator('section[aria-labelledby="passcode-title"]').screenshot({ path: target });
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    page.once('dialog', (dialog) => dialog.accept());
    await page.locator('#issue-passcode').click();
    await page.waitForFunction(() => !document.querySelector('#issued-passcode-panel')?.hidden);
    const initialStaffPasscode = await page.locator('#issued-passcode').innerText();
    assert.match(initialStaffPasscode, /^\d{8}$/, 'admin issue action should reveal a generated one-time passcode');
    page.once('dialog', (dialog) => dialog.accept());
    await page.locator('#issue-passcode').click();
    await page.waitForFunction((previous) => {
      const code = document.querySelector('#issued-passcode')?.textContent || '';
      return /^\d{8}$/.test(code) && code !== previous;
    }, initialStaffPasscode);
    const resetStaffPasscode = await page.locator('#issued-passcode').innerText();
    assert.notEqual(resetStaffPasscode, initialStaffPasscode, 'admin reset should change the staff login secret');
    assert.match(await page.locator('#passcode-admin-status').innerText(), /再設定しました/);

    // Day-Focus 2-store modal E2E browser check (T-003)
    const dfStore2 = 'DF-STORE-2';
    const dfStaffReq = 'DF-STAFF-REQ';
    const dfStaffNoReq = 'DF-STAFF-NOREQ';
    const dfDate1 = `${targetMonth}-01`;
    const dfDate2 = `${targetMonth}-02`;
    try {
      queryTemporaryDatabase('INSERT INTO stores(store_id, name, timezone, status) VALUES (?, ?, ?, ?)', [dfStore2, '第2テスト店舗', 'Asia/Tokyo', 'active']);
      queryTemporaryDatabase('INSERT INTO staff(staff_id, name, role, phone, status, join_date, note, transport_cost, shift_visibility) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)', [dfStaffReq, '希望提出スタッフ', 'staff', '', 'active', '2020-01-01', '', 0, '']);
      queryTemporaryDatabase('INSERT INTO staff(staff_id, name, role, phone, status, join_date, note, transport_cost, shift_visibility) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)', [dfStaffNoReq, '希望未提出スタッフ', 'staff', '', 'active', '2020-01-01', '', 0, '']);
      for (const sId of [dfStaffReq, dfStaffNoReq]) {
        queryTemporaryDatabase('INSERT INTO staff_store_memberships(staff_id, store_id) VALUES (?, ?)', [sId, storeId]);
        queryTemporaryDatabase('INSERT INTO staff_store_memberships(staff_id, store_id) VALUES (?, ?)', [sId, dfStore2]);
      }
      queryTemporaryDatabase(
        'INSERT INTO shift_requests(request_id, staff_id, target_month, request_date, preferred_start, preferred_end, preferred_store_id, priority, note) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)',
        ['DF-REQ-1', dfStaffReq, targetMonth, dfDate1, '08:00', '14:00', 'must', '']
      );
      queryTemporaryDatabase(
        'INSERT INTO monthly_headcount_rules(store_id, shift_date, start_time, end_time, required_count) VALUES (?, ?, ?, ?, ?)',
        [dfStore2, dfDate1, '09:00', '15:00', 1]
      );

      await page.goto(`${baseUrl}/admin`);
      await page.waitForSelector('[data-admin-tab="shift"][aria-current="page"]');
      await page.locator('#target-month').fill(targetMonth);
      await page.locator('#refresh').click();
      await page.waitForFunction((id) => document.querySelector(`#store-select option[value="${id}"]`), dfStore2);
      await page.locator('button[data-draft-view="all-stores"]').click();
      await page.waitForSelector(`button[data-day-focus-open="${dfDate1}"]`);
      await page.locator(`button[data-day-focus-open="${dfDate1}"]`).first().click();
      await page.waitForFunction(() => document.querySelector('#day-focus-dialog')?.open === true && document.querySelectorAll('.day-focus-store-card').length === 2);

      const store1Card = page.locator(`.day-focus-store-card[data-day-focus-store-id="${storeId}"]`);
      const store2Card = page.locator(`.day-focus-store-card[data-day-focus-store-id="${dfStore2}"]`);
      assert.equal(await store1Card.locator('.day-focus-slot-card').count(), 3, 'store1 without headcount rules should default to 3 slots');
      assert.equal(await store2Card.locator('.day-focus-slot-card').count(), 1, 'store2 with monthly headcount rule should initialize 1 slot');
      assert.equal(await store2Card.locator('.day-focus-start-select').first().inputValue(), '09:00');
      assert.equal(await store2Card.locator('.day-focus-end-select').first().inputValue(), '15:00');

      const s1EarlySelect = store1Card.locator('.day-focus-slot-card').first().locator('.day-focus-staff-select');
      const s1EarlyOptionsText = await s1EarlySelect.innerText();
      assert.match(s1EarlyOptionsText, /🟢 希望提出スタッフ/);
      assert.match(s1EarlyOptionsText, /⚪ 希望未提出スタッフ/);
      await s1EarlySelect.selectOption(dfStaffReq);

      const s2OverlapDisabled = await store2Card.locator('.day-focus-slot-card').first().locator(`.day-focus-staff-select option[value="${dfStaffReq}"]`).evaluate((opt) => opt.disabled);
      assert.equal(s2OverlapDisabled, true, 'overlapping cross-store assignment must be disabled');

      await store2Card.locator('button[data-day-focus-add="14:00|20:00"]').click();
      assert.equal(await store2Card.locator('.day-focus-slot-card').count(), 2);
      const s2LateSelect = store2Card.locator('.day-focus-slot-card').nth(1).locator('.day-focus-staff-select');
      const s2TouchingDisabled = await s2LateSelect.locator(`option[value="${dfStaffReq}"]`).evaluate((opt) => opt.disabled);
      assert.equal(s2TouchingDisabled, false, 'non-overlapping 14:00 touching cross-store assignment must be selectable');
      await s2LateSelect.selectOption(dfStaffNoReq);
      assert.equal(await s2LateSelect.inputValue(), dfStaffNoReq, 'unsubmitted staff must be selectable');

      // Duplicate mid slot (+増員) and exclude mid (中番除外)
      await store1Card.locator('.day-focus-slot-card').nth(1).locator('.day-focus-dup-btn').click();
      assert.equal(await store1Card.locator('.day-focus-slot-card').count(), 4);
      await store1Card.locator('button[data-day-focus-preset="no-mid"]').click();
      assert.equal(await store1Card.locator('.day-focus-slot-card').count(), 2);

      // Timeline bar D&D resize and select sync
      const handleBox = await store1Card.locator('.day-focus-slot-card').first().locator('.day-focus-handle.end').boundingBox();
      assert.ok(handleBox, 'end drag handle must be visible');
      await page.mouse.move(handleBox.x + handleBox.width / 2, handleBox.y + handleBox.height / 2);
      await page.mouse.down();
      await page.mouse.move(handleBox.x + handleBox.width / 2 + 40, handleBox.y + handleBox.height / 2, { steps: 5 });
      await page.mouse.up();
      const draggedEndVal = await store1Card.locator('.day-focus-slot-card').first().locator('.day-focus-end-select').inputValue();
      assert.notEqual(draggedEndVal, '14:00', 'dragging end handle must update end select');

      // Next day / Prev day navigation preserves day 1 draft
      await page.locator('#day-focus-next-day').click();
      await page.waitForFunction((d) => document.querySelector('#day-focus-date-select')?.value === d, dfDate2);
      await page.locator('#day-focus-prev-day').click();
      await page.waitForFunction((d) => document.querySelector('#day-focus-date-select')?.value === d, dfDate1);
      assert.equal(await store1Card.locator('.day-focus-slot-card').first().locator('.day-focus-staff-select').inputValue(), dfStaffReq);

      // Mobile viewport overflow check
      await page.setViewportSize({ width: 390, height: 844 });
      const overflowInfo = await page.evaluate(() => {
        const d = document.querySelector('#day-focus-dialog');
        return d ? { ok: d.scrollWidth <= d.clientWidth, scrollWidth: d.scrollWidth, clientWidth: d.clientWidth } : { ok: false };
      });
      assert.equal(overflowInfo.ok, true, `day-focus modal must not overflow at 390px (scrollWidth=${overflowInfo.scrollWidth}, clientWidth=${overflowInfo.clientWidth})`);
      await page.setViewportSize({ width: 1440, height: 1000 });

      // Escape close must trigger rerender on all-stores view
      await page.keyboard.press('Escape');
      await page.waitForFunction(() => document.querySelector('#day-focus-dialog')?.open === false);
      assert.match(await page.locator('#all-stores-container').innerText(), /08:00〜/);

      // Clearing shift in matrix view must invalidate day-focus cache on reopen
      await page.locator(`#store-quick-tabs button[data-store-id="${storeId}"]`).click();
      await page.locator('button[data-draft-view="matrix"]').click();
      await page.locator(`#matrix-scroll-wrap button[data-shift-clear="true"][data-staff-id="${dfStaffReq}"][data-date="${dfDate1}"]`).click();
      await page.locator('button[data-draft-view="all-stores"]').click();
      await page.locator(`button[data-day-focus-open="${dfDate1}"]`).first().click();
      await page.waitForFunction(() => document.querySelector('#day-focus-dialog')?.open === true);
      assert.equal(await store1Card.locator('.day-focus-slot-card').first().locator('.day-focus-staff-select').inputValue(), '', 'cleared shift in matrix must not resurrect from day-focus cache');
      await page.locator('#day-focus-done').click();
      await page.waitForFunction(() => document.querySelector('#day-focus-dialog')?.open === false);

      // Multi-store confirmed shifts viewer E2E check (/admin/shifts)
      queryTemporaryDatabase('INSERT INTO staff_store_memberships(staff_id, store_id) VALUES (?, ?)', [staffId, dfStore2]);
      queryTemporaryDatabase(
        'INSERT INTO confirmed_shifts(shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        ['DF-CONF-S2', dfStore2, staffId, shiftDate, '18:00', '21:00', 'confirmed', 'UI-ADMIN']
      );
      await page.locator('a[data-admin-tab="confirmed-shifts"]').click();
      await waitPath('/admin/shifts');
      await page.waitForSelector('[data-admin-tab="confirmed-shifts"][aria-current="page"]');
      await page.waitForFunction(() => document.querySelectorAll('#store-summary-cards .summary-card').length === 2);
      assert.equal(
        await page.locator('#store-quick-tabs button[data-store-scope="all"]').getAttribute('aria-pressed'),
        'true',
        'all-stores simultaneous scope should be selected by default when 2+ stores exist'
      );
      assert.equal(
        await page.locator('button[data-view-mode="split-calendar"]').getAttribute('aria-pressed'),
        'true',
        'split-calendar should be selected by default'
      );
      assert.equal(await page.locator('.split-calendar-card').count(), 2, 'split calendar should render both stores side by side by default');
      await page.locator(`.split-calendar-card td[data-shift-date="${shiftDate}"]`).first().click();
      await page.waitForFunction((d) => document.querySelector('#day-timeline-subtitle')?.textContent.includes(d), shiftDate);
      assert.match(await page.locator('#calendar-container').innerText(), /🔄掛け持ち/);
      assert.match(await page.locator('#timeline-container').innerText(), /テスト店舗/);
      assert.match(await page.locator('#timeline-container').innerText(), /第2テスト店舗/);
      assert.match(await page.locator('#timeline-container').innerText(), /18:00〜21:00/);

      await page.locator('button[data-view-mode="unified-calendar"]').click();
      assert.equal(await page.locator('.split-calendar-card').count(), 0, 'unified calendar should render single integrated calendar');
      await page.locator('button[data-view-mode="staff-matrix"]').click();
      assert.equal(await page.locator('.matrix-table .matrix-shift-chip').count() >= 2, true, 'staff matrix should show shifts across stores');
      await page.locator('button[data-view-mode="split-calendar"]').click();

      await page.setViewportSize({ width: 390, height: 844 });
      const shiftsMobileOverflow = await page.evaluate(() => ({
        ok: document.documentElement.scrollWidth <= window.innerWidth,
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
      }));
      assert.equal(shiftsMobileOverflow.ok, true, `admin/shifts must not overflow horizontally at 390px: ${JSON.stringify(shiftsMobileOverflow)}`);
      assert.equal(await page.locator('#mobile-day-cards .mobile-store-card').count(), 2, 'mobile day cards should show both stores');
      await page.setViewportSize({ width: 1440, height: 1000 });

      await page.locator(`#store-summary-cards a[href*="/admin?store=${dfStore2}"]`).click();
      await waitPath('/admin');
      await page.waitForFunction((id) => document.querySelector('#store-select')?.value === id, dfStore2);
      assert.equal(await page.locator('#store-select').inputValue(), dfStore2, 'deep link from confirmed shifts should preselect target store in shift builder');

      // Admin viewing staff home (/) should be able to select another staff member by name
      await page.goto(`${baseUrl}/`);
      await page.waitForFunction(() => !document.querySelector('#staff-select')?.hidden && document.querySelectorAll('#staff-select option').length >= 2);
      assert.equal(await page.locator('#staff-display').isVisible(), false, 'admin should use staff selector instead of readonly input');
      await page.locator('#staff-select').selectOption(staffId);
      assert.equal(await page.locator('#staff-id').inputValue(), staffId);
    } finally {
      queryTemporaryDatabase('DELETE FROM confirmed_shifts WHERE store_id = ? OR staff_id IN (?, ?)', [dfStore2, dfStaffReq, dfStaffNoReq]);
      queryTemporaryDatabase('DELETE FROM monthly_headcount_rules WHERE store_id = ?', [dfStore2]);
      queryTemporaryDatabase('DELETE FROM shift_requests WHERE staff_id IN (?, ?)', [dfStaffReq, dfStaffNoReq]);
      queryTemporaryDatabase('DELETE FROM staff_store_memberships WHERE store_id = ? OR staff_id IN (?, ?)', [dfStore2, dfStaffReq, dfStaffNoReq]);
      queryTemporaryDatabase('DELETE FROM staff WHERE staff_id IN (?, ?)', [dfStaffReq, dfStaffNoReq]);
      queryTemporaryDatabase('DELETE FROM stores WHERE store_id = ?', [dfStore2]);
      await page.goto(`${baseUrl}/admin/settings/staff`);
      await page.waitForSelector('[data-admin-tab="staff"][aria-current="page"]');
    }

    await page.locator('[data-admin-logout]').click();
    await waitPath('/login');
    await page.locator('#staff-id').fill(staffId);
    await page.locator('#passcode').fill(initialStaffPasscode);
    await page.locator('#submit').click();
    await page.waitForFunction(() => document.querySelector('#status')?.classList.contains('error'));
    assert.match(await page.locator('#status').innerText(), /スタッフIDまたはパスコード/,
      'the passcode replaced by the admin should no longer authenticate');
    await page.locator('#passcode').fill(resetStaffPasscode);
    await page.locator('#submit').click();
    await waitPath('/');
    const freshCorrectionDeadline = Math.floor(Date.now() / 1000) - 1;
    queryTemporaryDatabase('UPDATE attendance SET clock_out_original_at = ? WHERE staff_id = ? AND store_id = ? AND local_date = ?', [freshCorrectionDeadline, staffId, storeId, breakDate]);
    await page.locator('#tab-attendance').click();
    await page.locator('#target-month').fill(targetMonth);
    await page.locator('#refresh-button').click();
    await page.waitForFunction((date) => document.querySelector('#attendance-history-status')?.textContent.includes(`${date.slice(0, 7)}の勤怠`), breakDate);
    const staffBreakItem = page.locator('#attendance-history-list .attendance-history-item').filter({ hasText: breakDate });
    assert.equal(await staffBreakItem.count(), 1, 'staff should see the completed attendance after login');
    await staffBreakItem.locator('details.attendance-break-editor > summary').click();
    const staffBreakEditor = staffBreakItem.locator('.attendance-break-editor');
    assert.match(await staffBreakEditor.innerText(), /12:|休憩時間・開始終了を修正/, 'staff break editor should be available for the completed attendance');
    await staffBreakEditor.getByRole('button', { name: '休憩時間を追加' }).click();
    const additionalInterval = staffBreakEditor.locator('.attendance-break-interval').last();
    await additionalInterval.locator('.break-interval-start').fill(secondBreakStartLocal);
    await additionalInterval.locator('.break-interval-end').fill(secondBreakEndLocal);
    assert.equal(await staffBreakEditor.locator('.attendance-break-minutes').inputValue(), '60', 'staff interval entry should update the payroll break total');
    await staffBreakEditor.getByRole('button', { name: '休憩分数と時刻を保存' }).click();
    await page.waitForFunction(() => document.querySelector('#attendance-history-status')?.textContent.includes('休憩分数と時刻を保存しました'));
    assert.deepEqual(
      queryTemporaryDatabase('SELECT break_minutes, break_revision, (SELECT COUNT(*) FROM attendance_break_intervals WHERE attendance_id = attendance.attendance_id) FROM attendance WHERE staff_id = ? AND store_id = ? AND local_date = ?', [staffId, storeId, breakDate]),
      [[60, 2, 2]],
      'staff UI save should change the persisted payroll minutes and interval detail'
    );
    await page.locator('#logout').click();
    await waitPath('/login');
    assert.deepEqual(pageErrors, [], `browser page errors: ${pageErrors.join('; ')}`);
    console.log('admin_browser_ui.cjs passed: authenticated login/logout, explicit admin self-enrollment from active store choices with failure-closed handling and membership audit, non-admin membership guidance, QR membership state, clock-in/out button state and disposable-DB attendance/payroll/audit persistence, shift editing, attendance calendar, archived plus calculated payroll admin/staff list/calendar at desktop and mobile, visible fail-closed handling of invalid archive responses, daily-expense date/person calendars with staff filtering, keyboard/native-dialog/Escape/save/reload/delete/audit/locked-month no-write, 7:1 text contrast, desktop/mobile overflow, migration navigation, and admin passcode issue/reset/revocation.');
    if (process.env.PALLOG_UI_SCREENSHOT_PATH) console.log(`Mobile screenshot captured: ${screenshotPath}`);
  } finally {
    if (browser) await browser.close();
    server.kill('SIGTERM');
    await Promise.race([once(server, 'exit'), delay(1500)]);
    if (server.exitCode === null) server.kill('SIGKILL');
    fs.rmSync(temporaryDirectory, { recursive: true, force: true });
  }
}

runBrowserChecks().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
