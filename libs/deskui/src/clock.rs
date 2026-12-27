//! Wall-clock time for the top bar: civil dates from Unix seconds, and an honest fallback.
//!
//! The kernel reads the PL031 real-time clock, until a time server has set the time; the value is only used when it is plausible (not
//! before 2020-01-01: a clock that was never set reads near the epoch). Otherwise the bar shows the
//! time since boot, labelled as such, and never a made-up date. Times are UTC: the OS has no time
//! zone database yet, and the bar says so.
use alloc::{format, string::String};

/// The earliest RTC reading taken as real: 2020-01-01 00:00:00 UTC.
pub const MIN_PLAUSIBLE_UNIX: u64 = 1_577_836_800;

/// Where the displayed time comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wall {
    /// Seconds since 1970-01-01 UTC from the hardware real-time clock.
    Rtc(u64),
    /// The same, as a time server said.
    Network(u64),
    /// Seconds since boot: no usable RTC.
    Uptime(u64),
}

impl Wall {
    /// Picks the system's time (0 = none) when it is plausible, else the uptime. `network`: the time was
    /// set by a time server.
    pub fn pick(unix: u64, network: bool, uptime_s: u64) -> Wall {
        match (unix >= MIN_PLAUSIBLE_UNIX, network) {
            (true, true) => Wall::Network(unix),
            (true, false) => Wall::Rtc(unix),
            (false, _) => Wall::Uptime(uptime_s),
        }
    }

    /// The text in the top bar.
    pub fn bar_text(&self) -> String {
        match *self {
            Wall::Rtc(u) | Wall::Network(u) => {
                let c = Civil::from_unix(u);
                format!(
                    "{} {} {}  {:02}:{:02}",
                    c.weekday_name(),
                    c.day,
                    c.month_name(),
                    c.hour,
                    c.minute
                )
            }
            Wall::Uptime(s) => format!("up {} (no RTC)", crate::fmt_uptime(s)),
        }
    }

    /// The source label shown in quick settings.
    pub fn source_label(&self) -> &'static str {
        match self {
            Wall::Rtc(_) => "Hardware clock (RTC), UTC",
            Wall::Network(_) => "Network time (NTP), UTC",
            Wall::Uptime(_) => "No usable RTC: time since boot",
        }
    }

    /// Date and time for the lock/login screen: (large time, small date line).
    pub fn big_text(&self) -> (String, String) {
        match *self {
            Wall::Rtc(u) | Wall::Network(u) => {
                let c = Civil::from_unix(u);
                (
                    format!("{:02}:{:02}", c.hour, c.minute),
                    format!(
                        "{}, {} {} {} UTC",
                        c.weekday_name(),
                        c.day,
                        c.month_name(),
                        c.year
                    ),
                )
            }
            Wall::Uptime(s) => (
                crate::fmt_uptime(s),
                String::from("Time since boot (no usable RTC)"),
            ),
        }
    }
}

/// A broken-down UTC time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Civil {
    pub year: i64,
    /// 1..=12
    pub month: u8,
    /// 1..=31
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    /// 0 = Sunday
    pub weekday: u8,
}

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

impl Civil {
    /// Converts Unix seconds (proleptic Gregorian calendar, no leap seconds).
    pub fn from_unix(unix: u64) -> Civil {
        let days = (unix / 86_400) as i64;
        let secs = unix % 86_400;
        // days since 0000-03-01, era-based civil-from-days
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097); // [0, 146096]
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
        let mp = (5 * doy + 2) / 153; // [0, 11], March = 0
        let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
        let month = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
        let year = yoe + era * 400 + i64::from(month <= 2);
        Civil {
            year,
            month,
            day,
            hour: (secs / 3600) as u8,
            minute: (secs / 60 % 60) as u8,
            second: (secs % 60) as u8,
            weekday: ((days + 4).rem_euclid(7)) as u8, // 1970-01-01 was a Thursday
        }
    }

    pub fn weekday_name(&self) -> &'static str {
        WEEKDAYS[self.weekday as usize % 7]
    }

    pub fn month_name(&self) -> &'static str {
        MONTHS[(self.month as usize).clamp(1, 12) - 1]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ymdhms(u: u64) -> (i64, u8, u8, u8, u8, u8, u8) {
        let c = Civil::from_unix(u);
        (
            c.year, c.month, c.day, c.hour, c.minute, c.second, c.weekday,
        )
    }

    #[test]
    fn the_epoch_is_a_thursday() {
        assert_eq!(ymdhms(0), (1970, 1, 1, 0, 0, 0, 4));
    }

    #[test]
    fn known_dates() {
        // 2000-02-29 12:34:56 UTC, a Tuesday, in a leap year that is a multiple of 400
        assert_eq!(ymdhms(951_827_696), (2000, 2, 29, 12, 34, 56, 2));
        // 2020-01-01 00:00:00 is the plausibility limit; a Wednesday
        assert_eq!(ymdhms(MIN_PLAUSIBLE_UNIX), (2020, 1, 1, 0, 0, 0, 3));
        // 2038-01-19 03:14:07, the 32-bit limit; a Tuesday
        assert_eq!(ymdhms(2_147_483_647), (2038, 1, 19, 3, 14, 7, 2));
        // 2026-12-06 14:03:09
        assert_eq!(ymdhms(1_796_565_789), (2026, 12, 6, 14, 3, 9, 0));
    }

    #[test]
    fn year_and_month_rollovers() {
        assert_eq!(ymdhms(946_684_799), (1999, 12, 31, 23, 59, 59, 5));
        assert_eq!(ymdhms(946_684_800), (2000, 1, 1, 0, 0, 0, 6));
        // 2100 is not a leap year: Feb has 28 days
        let feb28 = 4_107_456_000; // 2100-02-28 00:00:00
        assert_eq!(ymdhms(feb28).1, 2);
        assert_eq!(ymdhms(feb28).2, 28);
        assert_eq!(ymdhms(feb28 + 86_400).1, 3);
        assert_eq!(ymdhms(feb28 + 86_400).2, 1);
        // 2096 is: Feb 29 exists
        let feb28_2096 = 3_981_244_800; // 2096-02-28 00:00:00
        assert_eq!(ymdhms(feb28_2096 + 86_400).1, 2);
        assert_eq!(ymdhms(feb28_2096 + 86_400).2, 29);
    }

    #[test]
    fn every_day_in_four_years_advances_by_one() {
        let mut prev = Civil::from_unix(MIN_PLAUSIBLE_UNIX);
        for d in 1..(366 + 365 * 3) {
            let c = Civil::from_unix(MIN_PLAUSIBLE_UNIX + d * 86_400);
            assert_eq!(c.weekday, (prev.weekday + 1) % 7);
            let next_day = c.day == prev.day + 1 && c.month == prev.month && c.year == prev.year;
            let next_month = c.day == 1 && c.month == prev.month % 12 + 1;
            assert!(next_day || next_month, "{prev:?} -> {c:?}");
            prev = c;
        }
    }

    #[test]
    fn the_largest_input_does_not_overflow() {
        let c = Civil::from_unix(u64::MAX);
        assert!(c.month >= 1 && c.month <= 12 && c.day >= 1 && c.day <= 31);
    }

    #[test]
    fn an_unset_clock_falls_back_and_says_so() {
        assert_eq!(Wall::pick(0, false, 754), Wall::Uptime(754));
        assert_eq!(Wall::pick(MIN_PLAUSIBLE_UNIX - 1, true, 5), Wall::Uptime(5));
        assert_eq!(
            Wall::pick(MIN_PLAUSIBLE_UNIX, false, 5),
            Wall::Rtc(MIN_PLAUSIBLE_UNIX)
        );
        let network = Wall::pick(MIN_PLAUSIBLE_UNIX, true, 5);
        assert_eq!(network, Wall::Network(MIN_PLAUSIBLE_UNIX));
        assert_eq!(network.source_label(), "Network time (NTP), UTC");
        let same = Wall::Rtc(MIN_PLAUSIBLE_UNIX);
        assert_eq!(network.bar_text(), same.bar_text());
        assert_eq!(network.big_text(), same.big_text());
        assert_eq!(Wall::Uptime(754).bar_text(), "up 00:12:34 (no RTC)");
        assert!(Wall::Uptime(1).source_label().contains("No usable RTC"));
        assert!(Wall::Uptime(1).big_text().1.contains("no usable RTC"));
    }

    #[test]
    fn the_bar_text_has_weekday_date_and_time() {
        assert_eq!(Wall::Rtc(1_796_565_789).bar_text(), "Sun 6 Dec  14:03");
        assert_eq!(
            Wall::Rtc(1_796_565_789).big_text(),
            ("14:03".into(), "Sun, 6 Dec 2026 UTC".into())
        );
    }
}
