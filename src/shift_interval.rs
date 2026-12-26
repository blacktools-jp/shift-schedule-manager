use chrono::{DateTime, Duration, LocalResult, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ShiftIntervalError {
    InvalidDate,
    InvalidTime,
    InvalidTimezone,
    ZeroLength,
    DateOverflow,
    AmbiguousLocalTime,
    NonexistentLocalTime,
    NonPositiveInstantRange,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedShiftInterval {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
}

impl ParsedShiftInterval {
    pub(crate) fn overlaps(&self, other: &Self) -> bool {
        self.start < other.end && other.start < self.end
    }

    pub(crate) fn start_timestamp(&self) -> i64 {
        self.start.timestamp()
    }

    pub(crate) fn end_timestamp(&self) -> i64 {
        self.end.timestamp()
    }
}

pub(crate) fn parse_shift_interval(
    date: &str,
    start: &str,
    end: &str,
    timezone: &str,
) -> Result<ParsedShiftInterval, ShiftIntervalError> {
    let timezone = timezone
        .parse::<Tz>()
        .map_err(|_| ShiftIntervalError::InvalidTimezone)?;
    let date =
        NaiveDate::parse_from_str(date, "%Y-%m-%d").map_err(|_| ShiftIntervalError::InvalidDate)?;
    let start =
        NaiveTime::parse_from_str(start, "%H:%M").map_err(|_| ShiftIntervalError::InvalidTime)?;
    let end =
        NaiveTime::parse_from_str(end, "%H:%M").map_err(|_| ShiftIntervalError::InvalidTime)?;

    if start == end {
        return Err(ShiftIntervalError::ZeroLength);
    }

    let start_local = date.and_time(start);
    let mut end_local = date.and_time(end);
    if end < start {
        end_local = end_local
            .checked_add_signed(Duration::days(1))
            .ok_or(ShiftIntervalError::DateOverflow)?;
    }

    let start = resolve_local_time(timezone, start_local)?;
    let end = resolve_local_time(timezone, end_local)?;
    if end <= start {
        return Err(ShiftIntervalError::NonPositiveInstantRange);
    }

    Ok(ParsedShiftInterval { start, end })
}

fn resolve_local_time(
    timezone: Tz,
    local: NaiveDateTime,
) -> Result<DateTime<Utc>, ShiftIntervalError> {
    match timezone.from_local_datetime(&local) {
        LocalResult::Single(value) => Ok(value.with_timezone(&Utc)),
        LocalResult::Ambiguous(_, _) => Err(ShiftIntervalError::AmbiguousLocalTime),
        LocalResult::None => Err(ShiftIntervalError::NonexistentLocalTime),
    }
}

#[cfg(test)]
mod tests {
    use super::{ShiftIntervalError, parse_shift_interval};

    #[test]
    fn intervals_overlap_when_store_local_times_resolve_to_same_utc_interval() {
        let tokyo = parse_shift_interval("2025-03-02", "09:00", "12:00", "Asia/Tokyo");
        let los_angeles =
            parse_shift_interval("2025-03-01", "16:00", "19:00", "America/Los_Angeles");

        assert!(tokyo.unwrap().overlaps(&los_angeles.unwrap()));
    }

    #[test]
    fn intervals_allow_adjacent_absolute_endpoints_across_timezones() {
        let tokyo = parse_shift_interval("2025-03-02", "09:00", "12:00", "Asia/Tokyo");
        let los_angeles =
            parse_shift_interval("2025-03-01", "19:00", "22:00", "America/Los_Angeles");

        assert!(!tokyo.unwrap().overlaps(&los_angeles.unwrap()));
    }

    #[test]
    fn intervals_overlap_overnight_shift_on_next_store_local_date() {
        let overnight = parse_shift_interval("2025-03-01", "23:00", "02:00", "Asia/Tokyo");
        let following = parse_shift_interval("2025-03-02", "01:00", "04:00", "Asia/Tokyo");

        assert!(overnight.unwrap().overlaps(&following.unwrap()));
    }

    #[test]
    fn intervals_reject_zero_length_shifts() {
        let shift = parse_shift_interval("2025-03-01", "09:00", "09:00", "Asia/Tokyo");

        assert_eq!(shift, Err(ShiftIntervalError::ZeroLength));
    }

    #[test]
    fn intervals_reject_malformed_date_time_or_timezone() {
        assert_eq!(
            parse_shift_interval("2025-02-30", "09:00", "12:00", "Asia/Tokyo"),
            Err(ShiftIntervalError::InvalidDate)
        );
        assert_eq!(
            parse_shift_interval("2025-03-01", "25:00", "26:00", "Asia/Tokyo"),
            Err(ShiftIntervalError::InvalidTime)
        );
        assert_eq!(
            parse_shift_interval("2025-03-01", "09:00", "12:00", "invalid/timezone"),
            Err(ShiftIntervalError::InvalidTimezone)
        );
    }

    #[test]
    fn intervals_fail_closed_for_store_local_dst_gaps_and_folds() {
        assert_eq!(
            parse_shift_interval("2025-03-09", "02:30", "04:00", "America/Los_Angeles"),
            Err(ShiftIntervalError::NonexistentLocalTime)
        );
        assert_eq!(
            parse_shift_interval("2025-11-02", "01:30", "02:30", "America/Los_Angeles"),
            Err(ShiftIntervalError::AmbiguousLocalTime)
        );
    }
}
