//! Pure Markdown renderers for shift tables. No database access.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{Datelike, NaiveDate, NaiveTime};

const WEEKDAYS: [&str; 7] = ["月", "火", "水", "木", "金", "土", "日"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShiftCell {
    pub staff_id: String,
    pub staff_name: String,
    pub store_name: String,
    pub date: String,
    pub start_time: String,
    pub end_time: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestCell {
    pub staff_id: String,
    pub staff_name: String,
    pub date: String,
    pub preferred_start: String,
    pub preferred_end: String,
    pub note: String,
}

/// "2026-04-01" becomes "4/1(水)".
pub fn weekday_label(date: &str) -> Option<String> {
    let parsed = NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()?;
    let index = parsed.weekday().num_days_from_monday() as usize;
    Some(format!(
        "{}/{}({})",
        parsed.month(),
        parsed.day(),
        WEEKDAYS[index]
    ))
}

/// Minutes from start to end. An end at or before the start is treated as the next day.
pub fn minutes_between(start: &str, end: &str) -> Option<u32> {
    let start = NaiveTime::parse_from_str(start, "%H:%M").ok()?;
    let end = NaiveTime::parse_from_str(end, "%H:%M").ok()?;
    let diff = end.signed_duration_since(start).num_minutes();
    if diff <= 0 {
        u32::try_from(diff + 1440).ok()
    } else {
        u32::try_from(diff).ok()
    }
}

/// 360 becomes "6h", 390 becomes "6.5h", 405 becomes "6h45m".
pub fn format_hours(minutes: u32) -> String {
    let hours = minutes / 60;
    match minutes % 60 {
        0 => format!("{hours}h"),
        30 => format!("{hours}.5h"),
        rest => format!("{hours}h{rest:02}m"),
    }
}

fn escape_cell(value: &str) -> String {
    value.replace('|', "\\|")
}

/// Staff by date grid. Each cell lists the store and times, and each row ends with the total.
pub fn render_shift_grid(title: &str, month: &str, cells: &[ShiftCell]) -> String {
    if cells.is_empty() {
        return format!("## {title}\n\n{month} の確定シフトはありません。\n");
    }
    let dates: Vec<&str> = cells
        .iter()
        .map(|c| c.date.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let staff: BTreeSet<(&str, &str)> = cells
        .iter()
        .map(|c| (c.staff_name.as_str(), c.staff_id.as_str()))
        .collect();

    let mut header: Vec<String> = vec!["スタッフ".to_owned()];
    header.extend(
        dates
            .iter()
            .map(|d| weekday_label(d).unwrap_or_else(|| (*d).to_owned())),
    );
    header.push("合計".to_owned());

    let mut separator: Vec<&str> = vec!["---"; 1 + dates.len()];
    separator.push("---:");

    let mut lines = vec![
        format!("## {title}"),
        String::new(),
        format!("| {} |", header.join(" | ")),
        format!("|{}|", separator.join("|")),
    ];

    let mut day_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut day_minutes_total: u32 = 0;
    for (name, staff_id) in &staff {
        let mut row = vec![escape_cell(name)];
        let mut row_minutes: u32 = 0;
        for date in &dates {
            let mut mine: Vec<&ShiftCell> = cells
                .iter()
                .filter(|c| c.staff_id == *staff_id && c.date == *date)
                .collect();
            mine.sort_by(|a, b| a.start_time.cmp(&b.start_time));
            if mine.is_empty() {
                row.push("－".to_owned());
                continue;
            }
            *day_counts.entry(date).or_insert(0) += 1;
            let texts: Vec<String> = mine
                .iter()
                .map(|c| {
                    row_minutes += minutes_between(&c.start_time, &c.end_time).unwrap_or(0);
                    format!(
                        "{} {}-{}",
                        escape_cell(&c.store_name),
                        c.start_time,
                        c.end_time
                    )
                })
                .collect();
            row.push(texts.join("<br>"));
        }
        row.push(format_hours(row_minutes));
        day_minutes_total += row_minutes;
        lines.push(format!("| {} |", row.join(" | ")));
    }

    let mut footer = vec!["日計（人）".to_owned()];
    footer.extend(
        dates
            .iter()
            .map(|d| day_counts.get(d).copied().unwrap_or(0).to_string()),
    );
    footer.push(format_hours(day_minutes_total));
    lines.push(format!("| {} |", footer.join(" | ")));
    format!("{}\n", lines.join("\n"))
}

fn time_range(start: &str, end: &str) -> String {
    match (start.is_empty(), end.is_empty()) {
        (true, true) => "終日可".to_owned(),
        (false, true) => format!("{start}-"),
        (true, false) => format!("-{end}"),
        (false, false) => format!("{start}-{end}"),
    }
}

/// Request list sorted by date then staff name.
pub fn render_request_list(title: &str, cells: &[RequestCell]) -> String {
    if cells.is_empty() {
        return format!("## {title}\n\n希望シフトの登録はありません。\n");
    }
    let mut sorted: Vec<&RequestCell> = cells.iter().collect();
    sorted.sort_by(|a, b| a.date.cmp(&b.date).then(a.staff_name.cmp(&b.staff_name)));
    let mut lines = vec![
        format!("## {title}"),
        String::new(),
        "| 日付 | スタッフ | 希望時間 | メモ |".to_owned(),
        "|---|---|---|---|".to_owned(),
    ];
    for cell in sorted {
        let note = escape_cell(&cell.note.replace(['\r', '\n'], " "));
        lines.push(format!(
            "| {} | {} | {} | {} |",
            cell.date,
            escape_cell(&cell.staff_name),
            time_range(&cell.preferred_start, &cell.preferred_end),
            note
        ));
    }
    format!("{}\n", lines.join("\n"))
}
