import io
import json
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest import mock
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import migrate_google_sheets as m  # noqa: E402


class MigrateGoogleSheetsReviewFixesTest(unittest.TestCase):
    def test_require_service_stopped_raises_on_stop_failure_or_still_active(self) -> None:
        self.assertTrue(
            hasattr(m, "require_service_stopped"),
            "require_service_stopped helper must exist",
        )
        with mock.patch.object(
            m.subprocess,
            "run",
            side_effect=[mock.Mock(returncode=1)],
        ):
            with self.assertRaises(RuntimeError):
                m.require_service_stopped("pallog")

        with mock.patch.object(
            m.subprocess,
            "run",
            side_effect=[mock.Mock(returncode=0), mock.Mock(returncode=0)],
        ):
            with self.assertRaises(RuntimeError):
                m.require_service_stopped("pallog")

    def test_run_reimport_rollback_refuses_mv_when_service_stop_fails(self) -> None:
        args = mock.Mock(
            pallog_bin="/usr/local/bin/pallog",
            db_path="/var/lib/pallog/pallog.sqlite3",
            backup_dir="/var/backups/pallog",
            service_name="pallog",
            service_user="pallog",
            admin_id="ADMIN-001",
            admin_passcode_env="PALLOG_ADMIN_PASSCODE",
            base_url="https://example.invalid",
            sheet=["S1=/tmp/s1.xlsx"],
        )
        mv_calls: list[list[str]] = []

        def fake_run_as_user(cmd: list[str], service_user: str) -> None:
            if cmd and cmd[0] == "mv":
                mv_calls.append(cmd)

        with (
            mock.patch.dict("os.environ", {"PALLOG_ADMIN_PASSCODE": "pass1234"}),
            mock.patch.object(m, "create_verified_backup", return_value="/tmp/backup.sqlite3"),
            mock.patch.object(m, "run_stage_dry_run", return_value={"status": "ready", "totalRows": 1, "validCount": 1}),
            mock.patch.object(m, "run_as_service_user_check", side_effect=fake_run_as_user),
            mock.patch.object(m, "require_service_stopped", side_effect=[None, RuntimeError("stop failed")]),
            mock.patch.object(m.subprocess, "check_call"),
            mock.patch.object(m, "wait_for_readyz"),
            mock.patch.object(m, "login_and_get_cookies", side_effect=RuntimeError("apply error")),
            mock.patch.object(m, "restore_verified_backup_to_isolated"),
        ):
            with self.assertRaises(RuntimeError):
                m.run_reimport(args, {})

        self.assertEqual(mv_calls, [], "mv must not run if stopping service fails during rollback")

    def test_collect_staff_audit_snapshots_uses_latest_timestamp(self) -> None:
        newer_row = [
            "AUD-2",
            "2026-10-10T12:00:00.000+09:00",
            "ADMIN-001",
            "delete",
            "S-OLD",
            "Staff",
            "",
            json.dumps({"StaffId": "S-OLD", "Name": "Newer Name", "JoinDate": "2025-05-01"}),
            "",
        ]
        older_row = [
            "AUD-1",
            "2026-09-01T09:00:00.000+09:00",
            "ADMIN-001",
            "update",
            "S-OLD",
            "Staff",
            "",
            json.dumps({"StaffId": "S-OLD", "Name": "Older Name", "JoinDate": "2024-01-01"}),
            "",
        ]
        snapshots = m.collect_staff_audit_snapshots([newer_row, older_row])
        self.assertEqual(snapshots["S-OLD"]["Name"], "Newer Name")
        self.assertEqual(snapshots["S-OLD"]["JoinDate"], "2025-05-01")

    def test_recover_deleted_staff_rejects_missing_join_date(self) -> None:
        tabs = {
            "Staff": [["StaffId", "Name", "Email", "Role", "Phone", "Status", "JoinDate", "Note", "TransportCost", "ShiftVisibility"]],
            "WageHistory": [["WageId", "StaffId", "HourlyWage", "EffectiveFrom", "EffectiveTo", "CreatedAt"]],
            "ShiftRequest": [],
            "ConfirmedShift": [
                ["ShiftId", "StaffId", "Date", "StartTime", "EndTime", "Note", "Status", "UpdatedAt"],
                ["SH-1", "S-DEL", "2026-10-01", "09:00", "17:00", "", "confirmed", "2026-09-25T10:00:00+09:00"],
            ],
            "AttendanceLog": [],
            "StoreExpense": [],
            "PayrollSummary": [],
            "AuditLog": [
                [
                    "AuditId", "Timestamp", "Actor", "Action", "TargetId", "TargetTable", "Note",
                    "BeforeJson", "AfterJson",
                ],
                [
                    "AUD-1", "2026-10-05T10:00:00+09:00", "ADMIN-001", "delete", "S-DEL", "Staff", "",
                    json.dumps({"StaffId": "S-DEL", "Name": "Deleted Staff"}), "",
                ],
            ],
            "Settings": [
                ["Key", "Value"],
                ["storeName", "Store 1"],
                ["timezone", "Asia/Tokyo"],
                ["storeStatus", "active"],
            ],
        }
        with (
            mock.patch.object(m, "load_xlsx_bytes", return_value=b"dummy"),
            mock.patch.object(m, "parse_xlsx_tabs", return_value=tabs),
        ):
            with self.assertRaises(ValueError):
                m.build_migration_bundle([("S1", "dummy.xlsx")])

    def test_post_migration_api_includes_http_error_body(self) -> None:
        err_body = json.dumps({"error": "validation_failed", "invalidCount": 3}).encode("utf-8")
        http_err = urllib.error.HTTPError(
            url="https://example.invalid/api/admin/migration/apply",
            code=422,
            msg="Unprocessable Entity",
            hdrs={},  # type: ignore[arg-type]
            fp=io.BytesIO(err_body),
        )
        with mock.patch.object(m.urllib.request, "urlopen", side_effect=http_err):
            with self.assertRaises(RuntimeError) as ctx:
                m.post_migration_api("https://example.invalid", "/api/admin/migration/apply", {}, "s", "c")
        self.assertIn("422", str(ctx.exception))
        self.assertIn("invalidCount", str(ctx.exception))

    def test_wait_for_readyz_polls_until_200_or_raises_on_timeout(self) -> None:
        self.assertTrue(hasattr(m, "wait_for_readyz"), "wait_for_readyz helper must exist")
        ok_resp = mock.MagicMock()
        ok_resp.__enter__.return_value = ok_resp
        ok_resp.status = 200
        with (
            mock.patch.object(
                m.urllib.request,
                "urlopen",
                side_effect=[OSError("conn refused"), ok_resp],
            ),
            mock.patch.object(m.time, "sleep"),
        ):
            m.wait_for_readyz("https://example.invalid", timeout_sec=5.0)

        with (
            mock.patch.object(m.urllib.request, "urlopen", side_effect=OSError("down")),
            mock.patch.object(m.time, "monotonic", side_effect=[0.0, 0.5, 1.5]),
            mock.patch.object(m.time, "sleep"),
        ):
            with self.assertRaises(RuntimeError):
                m.wait_for_readyz("https://example.invalid", timeout_sec=1.0)

    def test_build_migration_bundle_uses_latest_audit_snapshot_across_stores(self) -> None:
        base_settings = [
            ["Key", "Value"],
            ["STORE_NAME", "Store"],
            ["TIMEZONE", "Asia/Tokyo"],
            ["STORE_STATUS", "active"],
        ]
        s1_tabs = {
            "Staff": [m.TAB_HEADERS["Staff"]],
            "WageHistory": [m.TAB_HEADERS["WageHistory"]],
            "ShiftRequest": [m.TAB_HEADERS["ShiftRequest"]],
            "ConfirmedShift": [
                m.TAB_HEADERS["ConfirmedShift"],
                ["SH-1", "S-DEL", "2026-10-01", "09:00", "17:00", "", "confirmed", "2026-09-25T10:00:00+09:00"],
            ],
            "AttendanceLog": [m.TAB_HEADERS["AttendanceLog"]],
            "StoreExpense": [m.TAB_HEADERS["StoreExpense"]],
            "PayrollSummary": [m.TAB_HEADERS["PayrollSummary"]],
            "AuditLog": [
                m.TAB_HEADERS["AuditLog"],
                ["AUD-2", "2026-10-10T12:00:00+09:00", "ADMIN-001", "delete", "S-DEL", "Staff", "", json.dumps({"StaffId": "S-DEL", "Name": "Newer Name", "JoinDate": "2025-05-01"}), ""],
            ],
            "Settings": base_settings,
        }
        s2_tabs = {
            "Staff": [m.TAB_HEADERS["Staff"]],
            "WageHistory": [m.TAB_HEADERS["WageHistory"]],
            "ShiftRequest": [m.TAB_HEADERS["ShiftRequest"]],
            "ConfirmedShift": [m.TAB_HEADERS["ConfirmedShift"]],
            "AttendanceLog": [m.TAB_HEADERS["AttendanceLog"]],
            "StoreExpense": [m.TAB_HEADERS["StoreExpense"]],
            "PayrollSummary": [m.TAB_HEADERS["PayrollSummary"]],
            "AuditLog": [
                m.TAB_HEADERS["AuditLog"],
                ["AUD-1", "2026-09-01T09:00:00+09:00", "ADMIN-001", "update", "S-DEL", "Staff", "", json.dumps({"StaffId": "S-DEL", "Name": "Older Name", "JoinDate": "2024-01-01"}), ""],
            ],
            "Settings": base_settings,
        }
        with (
            mock.patch.object(m, "load_xlsx_bytes", return_value=b"dummy"),
            mock.patch.object(m, "parse_xlsx_tabs", side_effect=[s1_tabs, s2_tabs]),
            mock.patch.object(m, "build_global_settings_rows", return_value=[]),
        ):
            bundle, _ = m.build_migration_bundle([("S1", "s1.xlsx"), ("S2", "s2.xlsx")])
        self.assertIn("Newer Name", bundle["staff"])
        self.assertNotIn("Older Name", bundle["staff"])


if __name__ == "__main__":
    unittest.main()
