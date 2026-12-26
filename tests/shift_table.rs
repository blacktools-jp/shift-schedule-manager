use pallog::shift_table::{
    RequestCell, ShiftCell, format_hours, minutes_between, render_request_list, render_shift_grid,
    weekday_label,
};

fn shift(staff_id: &str, name: &str, store: &str, date: &str, start: &str, end: &str) -> ShiftCell {
    ShiftCell {
        staff_id: staff_id.to_owned(),
        staff_name: name.to_owned(),
        store_name: store.to_owned(),
        date: date.to_owned(),
        start_time: start.to_owned(),
        end_time: end.to_owned(),
    }
}

#[test]
fn weekday_label_formats_japanese_day() {
    assert_eq!(weekday_label("2026-04-01").as_deref(), Some("4/1(水)"));
    assert_eq!(weekday_label("2026-02-30"), None);
}

#[test]
fn minutes_between_handles_overnight() {
    assert_eq!(minutes_between("22:00", "02:00"), Some(240));
    assert_eq!(minutes_between("09:00", "15:00"), Some(360));
}

#[test]
fn format_hours_cases() {
    assert_eq!(format_hours(360), "6h");
    assert_eq!(format_hours(390), "6.5h");
    assert_eq!(format_hours(405), "6h45m");
    assert_eq!(format_hours(0), "0h");
}

#[test]
fn empty_grid_states_no_shifts() {
    assert_eq!(
        render_shift_grid("自分のシフト", "2026-04", &[]),
        "## 自分のシフト\n\n2026-04 の確定シフトはありません。\n"
    );
}

#[test]
fn grid_lists_two_staff_over_two_days() {
    let cells = vec![
        shift("S1", "山田", "本店", "2026-04-01", "09:00", "15:00"),
        shift("S2", "佐藤", "本店", "2026-04-01", "10:00", "14:00"),
        shift("S1", "山田", "駅前", "2026-04-02", "17:00", "21:00"),
    ];
    let text = render_shift_grid("4月のシフト", "2026-04", &cells);
    let expected = "## 4月のシフト\n\n| スタッフ | 4/1(水) | 4/2(木) | 合計 |\n|---|---|---|---:|\n| 佐藤 | 本店 10:00-14:00 | － | 4h |\n| 山田 | 本店 09:00-15:00 | 駅前 17:00-21:00 | 10h |\n| 日計（人） | 2 | 1 | 14h |\n";
    assert_eq!(text, expected);
}

#[test]
fn two_shifts_same_day_are_joined_with_br() {
    let cells = vec![
        shift("S1", "山田", "本店", "2026-04-01", "09:00", "12:00"),
        shift("S1", "山田", "駅前", "2026-04-01", "13:00", "17:00"),
    ];
    let text = render_shift_grid("t", "2026-04", &cells);
    assert!(text.contains("本店 09:00-12:00<br>駅前 13:00-17:00"));
}

#[test]
fn grid_escapes_pipe_in_names() {
    let cells = vec![shift("S1", "A|B", "本店", "2026-04-01", "09:00", "10:00")];
    let text = render_shift_grid("t", "2026-04", &cells);
    assert!(text.contains("| A\\|B |"));
}

#[test]
fn request_list_shows_all_day_and_partial_times() {
    let cells = vec![
        RequestCell {
            staff_id: "S1".to_owned(),
            staff_name: "山田".to_owned(),
            date: "2026-04-02".to_owned(),
            preferred_start: String::new(),
            preferred_end: String::new(),
            note: String::new(),
        },
        RequestCell {
            staff_id: "S1".to_owned(),
            staff_name: "山田".to_owned(),
            date: "2026-04-01".to_owned(),
            preferred_start: "10:00".to_owned(),
            preferred_end: String::new(),
            note: "午前だけ|注意\nよろしく".to_owned(),
        },
    ];
    let text = render_request_list("希望", &cells);
    assert!(text.contains("| 2026-04-01 | 山田 | 10:00- | 午前だけ\\|注意 よろしく |"));
    assert!(text.contains("| 2026-04-02 | 山田 | 終日可 |  |"));
    assert!(text.find("2026-04-01").unwrap() < text.find("2026-04-02").unwrap());
}

#[test]
fn empty_request_list_states_no_requests() {
    assert_eq!(
        render_request_list("自分の希望", &[]),
        "## 自分の希望\n\n希望シフトの登録はありません。\n"
    );
}
