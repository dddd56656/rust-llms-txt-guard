use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CivilDate {
    pub year: i32,
    pub month: u8,
    pub day: u8,
}

impl CivilDate {
    pub fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        let date_part = if let Some(idx) = trimmed.find('T') {
            let time_part = &trimmed[idx + 1..];
            validate_iso_time_suffix(time_part)?;
            &trimmed[..idx]
        } else {
            trimmed
        };

        let bytes = date_part.as_bytes();
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            return Err(format!("expected YYYY-MM-DD date, got '{input}'"));
        }

        let year: i32 = date_part[0..4]
            .parse()
            .map_err(|_| format!("invalid year in date '{input}'"))?;
        let month: u8 = date_part[5..7]
            .parse()
            .map_err(|_| format!("invalid month in date '{input}'"))?;
        let day: u8 = date_part[8..10]
            .parse()
            .map_err(|_| format!("invalid day in date '{input}'"))?;

        if !(1..=12).contains(&month) {
            return Err(format!("month out of range in date '{input}'"));
        }
        let max_day = days_in_month(year, month);
        if day < 1 || day > max_day {
            return Err(format!("day out of range in date '{input}'"));
        }
        if !bytes[0..4].iter().all(|b| b.is_ascii_digit())
            || !bytes[5..7].iter().all(|b| b.is_ascii_digit())
            || !bytes[8..10].iter().all(|b| b.is_ascii_digit())
        {
            return Err(format!("non-digit characters in date '{input}'"));
        }

        Ok(Self { year, month, day })
    }

    pub fn days_since_epoch(self) -> i64 {
        // Howard Hinnant's days_from_civil algorithm (proleptic Gregorian calendar).
        let y = self.year as i64 - if self.month <= 2 { 1 } else { 0 };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400; // [0, 399]
        let m = self.month as i64;
        let d = self.day as i64;
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1; // [0, 365]
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
        era * 146_097 + doe - 719_468
    }

    pub fn from_days_since_epoch(z: i64) -> Self {
        let z = z + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097; // [0, 146096]
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
        let mp = (5 * doy + 2) / 153; // [0, 11]
        let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
        let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
        let year = y + if m <= 2 { 1 } else { 0 };
        Self {
            year: year as i32,
            month: m as u8,
            day: d as u8,
        }
    }

    pub fn days_since(self, earlier: Self) -> i64 {
        self.days_since_epoch() - earlier.days_since_epoch()
    }

    pub fn today_utc() -> Self {
        let secs = std::env::var("SOURCE_DATE_EPOCH")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0)
            });
        let days = secs.div_euclid(86_400);
        Self::from_days_since_epoch(days)
    }
}

impl fmt::Display for CivilDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn validate_iso_time_suffix(time_part: &str) -> Result<(), String> {
    let core = if let Some(stripped) = time_part.strip_suffix('Z') {
        stripped
    } else if let Some(stripped) = time_part.strip_suffix('z') {
        stripped
    } else if let Some(pos) = time_part.rfind(['+', '-']) {
        let offset = &time_part[pos + 1..];
        let ob = offset.as_bytes();
        if ob.len() == 5
            && ob[2] == b':'
            && ob[0..2].iter().all(|b| b.is_ascii_digit())
            && ob[3..5].iter().all(|b| b.is_ascii_digit())
        {
            &time_part[..pos]
        } else {
            return Err(format!("invalid timezone offset '{offset}'"));
        }
    } else {
        time_part
    };

    let main = core.split('.').next().unwrap_or(core);
    let mb = main.as_bytes();
    if mb.len() != 8
        || mb[2] != b':'
        || mb[5] != b':'
        || !mb[0..2].iter().all(|b| b.is_ascii_digit())
        || !mb[3..5].iter().all(|b| b.is_ascii_digit())
        || !mb[6..8].iter().all(|b| b.is_ascii_digit())
    {
        return Err(format!("invalid ISO time suffix 'T{time_part}'"));
    }
    let hh: u8 = main[0..2].parse().map_err(|_| "invalid hour".to_string())?;
    let mm: u8 = main[3..5].parse().map_err(|_| "invalid minute".to_string())?;
    let ss: u8 = main[6..8].parse().map_err(|_| "invalid second".to_string())?;
    if hh > 23 || mm > 59 || ss > 60 {
        return Err(format!("time component out of range 'T{time_part}'"));
    }
    Ok(())
}
