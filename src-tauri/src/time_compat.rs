// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Timestamp helpers on the `time` crate.
//!
//! The desktop crate used `chrono` until RUSTSEC-2026-0543 marked it
//! unmaintained. Every helper here reproduces, byte for byte, a string chrono
//! produced before the move, so JSON responses and stored text do not change:
//!
//! - [`utc_rfc3339`] is chrono's `Serialize` for `DateTime<Utc>`
//!   (`2026-12-17T00:25:05.123456Z`);
//! - [`utc_to_rfc3339`] is chrono's `DateTime<Utc>::to_rfc3339()`
//!   (`2026-12-17T00:25:05.123456+00:00`);
//! - [`naive_iso`] is chrono's `Serialize`/`Debug` for `NaiveDateTime`
//!   (`2026-12-17T00:25:05.123456`, no offset);
//! - [`secs`] / [`secs_z`] are `.format("%Y-%m-%dT%H:%M:%S")` and the same
//!   with a literal `Z`.
//!
//! Fractional seconds follow chrono's `SecondsFormat::AutoSi`: none when the
//! nanosecond field is zero, else 3, 6 or 9 digits, the fewest that are exact.
//! `time`'s own RFC 3339 formatter trims to the shortest exact length instead
//! (`.1234` where chrono wrote `.123400`), and its default serde shape is not
//! RFC 3339 at all, which is why the serde modules below exist.
//!
//! Signed preimages never see these strings: they bind `i64` Unix seconds
//! from [`unix_now`], exactly as they bound `crate::time_compat::unix_now()`.

use std::fmt;

use time::format_description::well_known::Rfc3339;
use time::{Date, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};

/// The current instant in UTC.
pub fn now_utc() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// The current UTC wall-clock time with no offset, for `TIMESTAMP` (without
/// time zone) columns. Replaces `crate::time_compat::now_naive_utc()`.
pub fn now_naive_utc() -> PrimitiveDateTime {
    naive_utc(OffsetDateTime::now_utc())
}

/// Seconds since the Unix epoch. Replaces `crate::time_compat::unix_now()`.
pub fn unix_now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

/// The UTC wall-clock reading of `dt`, offset dropped. Replaces
/// `DateTime<Utc>::naive_utc()`.
pub fn naive_utc(dt: OffsetDateTime) -> PrimitiveDateTime {
    let utc = dt.to_offset(UtcOffset::UTC);
    PrimitiveDateTime::new(utc.date(), utc.time())
}

/// `secs` Unix seconds as a UTC instant, `None` when out of range. Replaces
/// `chrono::DateTime::from_timestamp(secs, 0)`.
pub fn from_unix(secs: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(secs).ok()
}

/// Why [`parse_rfc3339_utc`] rejected its input.
#[derive(Debug)]
pub enum Rfc3339UtcError {
    /// The text is not RFC 3339.
    Parse(time::error::Parse),
    /// The text is valid RFC 3339, but its UTC reading falls outside the years
    /// `time` represents (-9999..=9999), e.g. `9999-12-31T23:59:59-01:00`.
    OutOfRange,
}

impl fmt::Display for Rfc3339UtcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "invalid RFC 3339 timestamp: {e}"),
            Self::OutOfRange => f.write_str("timestamp is out of range once converted to UTC"),
        }
    }
}

impl std::error::Error for Rfc3339UtcError {}

/// Parses an RFC 3339 timestamp with any offset and returns it in UTC.
/// Replaces `chrono::DateTime::parse_from_rfc3339(..).with_timezone(&Utc)`.
///
/// The UTC conversion is checked: `to_offset` would panic (and abort a release
/// build) when an offset pushes the instant past year 9999.
pub fn parse_rfc3339_utc(s: &str) -> Result<OffsetDateTime, Rfc3339UtcError> {
    OffsetDateTime::parse(s, &Rfc3339)
        .map_err(Rfc3339UtcError::Parse)?
        .checked_to_offset(UtcOffset::UTC)
        .ok_or(Rfc3339UtcError::OutOfRange)
}

/// chrono's `DateTime<Utc>` serde form, `YYYY-MM-DDTHH:MM:SS[.fff…]Z`.
pub fn utc_rfc3339(dt: OffsetDateTime) -> String {
    let mut s = String::with_capacity(30);
    write_iso(&mut s, naive_utc(dt), AutoSi, true).expect("writing to a String cannot fail");
    s
}

/// chrono's `DateTime<Utc>::to_rfc3339()`, `YYYY-MM-DDTHH:MM:SS[.fff…]+00:00`
/// (the method spells UTC as `+00:00`; only the serde form uses `Z`).
pub fn utc_to_rfc3339(dt: OffsetDateTime) -> String {
    let mut s = String::with_capacity(35);
    write_iso(&mut s, naive_utc(dt), AutoSi, false).expect("writing to a String cannot fail");
    s.push_str("+00:00");
    s
}

/// chrono's `NaiveDateTime` serde form, `YYYY-MM-DDTHH:MM:SS[.fff…]`.
pub fn naive_iso(dt: PrimitiveDateTime) -> String {
    let mut s = String::with_capacity(29);
    write_iso(&mut s, dt, AutoSi, false).expect("writing to a String cannot fail");
    s
}

/// `.format("%Y-%m-%dT%H:%M:%S")` — whole seconds, no offset.
pub fn secs(dt: PrimitiveDateTime) -> String {
    let mut s = String::with_capacity(19);
    write_iso(&mut s, dt, WholeSeconds, false).expect("writing to a String cannot fail");
    s
}

/// `.format("%Y-%m-%dT%H:%M:%SZ")` — whole seconds and a literal `Z`. The
/// value is read as UTC wall-clock time.
pub fn secs_z(dt: PrimitiveDateTime) -> String {
    let mut s = String::with_capacity(20);
    write_iso(&mut s, dt, WholeSeconds, true).expect("writing to a String cannot fail");
    s
}

/// [`secs`] for a zoned instant, read in UTC (`DateTime<Utc>::format`).
pub fn utc_secs(dt: OffsetDateTime) -> String {
    secs(naive_utc(dt))
}

/// [`secs_z`] for a zoned instant, read in UTC (`DateTime<Utc>::format`).
pub fn utc_secs_z(dt: OffsetDateTime) -> String {
    secs_z(naive_utc(dt))
}

#[derive(Clone, Copy)]
struct AutoSi;
#[derive(Clone, Copy)]
struct WholeSeconds;

trait Fraction: Copy {
    fn write(self, w: &mut impl fmt::Write, nano: u32) -> fmt::Result;
}

impl Fraction for AutoSi {
    fn write(self, w: &mut impl fmt::Write, nano: u32) -> fmt::Result {
        if nano == 0 {
            Ok(())
        } else if nano.is_multiple_of(1_000_000) {
            write!(w, ".{:03}", nano / 1_000_000)
        } else if nano.is_multiple_of(1_000) {
            write!(w, ".{:06}", nano / 1_000)
        } else {
            write!(w, ".{nano:09}")
        }
    }
}

impl Fraction for WholeSeconds {
    fn write(self, _w: &mut impl fmt::Write, _nano: u32) -> fmt::Result {
        Ok(())
    }
}

fn write_iso(
    w: &mut impl fmt::Write,
    dt: PrimitiveDateTime,
    fraction: impl Fraction,
    z: bool,
) -> fmt::Result {
    let year = dt.year();
    if (0..=9999).contains(&year) {
        write!(w, "{year:04}")?;
    } else {
        // chrono (and ISO 8601) sign years outside 0..=9999.
        write!(w, "{year:+05}")?;
    }
    write!(
        w,
        "-{:02}-{:02}T{:02}:{:02}:{:02}",
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )?;
    fraction.write(w, dt.nanosecond())?;
    if z {
        w.write_char('Z')?;
    }
    Ok(())
}

/// Why [`parse_naive_iso`] rejected its input.
#[derive(Debug, PartialEq, Eq)]
enum NaiveIsoError {
    /// Not `YYYY-MM-DD[T ]HH:MM:SS`: a separator is missing or a field is not
    /// a number.
    Shape,
    /// A `.` with no digits after it, or a non-digit in the fraction.
    InvalidFraction,
    /// The fields name no calendar date (e.g. February 30).
    InvalidDate,
    /// The fields name no time of day (e.g. hour 24).
    InvalidTime,
}

impl fmt::Display for NaiveIsoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Shape => "expected YYYY-MM-DDTHH:MM:SS[.f]",
            Self::InvalidFraction => "invalid fractional seconds",
            Self::InvalidDate => "no such calendar date",
            Self::InvalidTime => "no such time of day",
        })
    }
}

/// Parses chrono's `NaiveDateTime` string form, `YYYY-MM-DDTHH:MM:SS[.f]`
/// (a space is accepted in place of `T`, as chrono's `FromStr` does).
fn parse_naive_iso(s: &str) -> Result<PrimitiveDateTime, NaiveIsoError> {
    use NaiveIsoError::{InvalidDate, InvalidFraction, InvalidTime, Shape};

    fn num<T: std::str::FromStr>(field: Option<&str>) -> Result<T, NaiveIsoError> {
        field.ok_or(Shape)?.parse().map_err(|_| Shape)
    }

    let (date, time) = s.split_once(['T', ' ']).ok_or(Shape)?;
    let mut d = date.splitn(3, '-');
    let year: i32 = num(d.next())?;
    let month: u8 = num(d.next())?;
    let day: u8 = num(d.next())?;
    let (hms, frac) = match time.split_once('.') {
        Some((hms, frac)) => (hms, Some(frac)),
        None => (time, None),
    };
    let mut t = hms.splitn(3, ':');
    let hour: u8 = num(t.next())?;
    let minute: u8 = num(t.next())?;
    let second: u8 = num(t.next())?;
    let nano = match frac {
        None => 0,
        Some(f) if !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()) => {
            // chrono keeps the first nine digits and ignores the rest.
            let digits = &f[..f.len().min(9)];
            let value: u32 = digits.parse().map_err(|_| InvalidFraction)?;
            value * 10u32.pow(9 - digits.len() as u32)
        }
        Some(_) => return Err(InvalidFraction),
    };
    let month = time::Month::try_from(month).map_err(|_| InvalidDate)?;
    let date = Date::from_calendar_date(year, month, day).map_err(|_| InvalidDate)?;
    let time = Time::from_hms_nano(hour, minute, second, nano).map_err(|_| InvalidTime)?;
    Ok(PrimitiveDateTime::new(date, time))
}

/// `#[serde(with = "crate::time_compat::serde_utc")]` on an
/// `OffsetDateTime` field: chrono's `DateTime<Utc>` serde shape.
pub mod serde_utc {
    use serde::{de, Deserialize, Deserializer, Serializer};
    use time::OffsetDateTime;

    pub fn serialize<S: Serializer>(dt: &OffsetDateTime, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::utc_rfc3339(*dt))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<OffsetDateTime, D::Error> {
        let s = String::deserialize(d)?;
        super::parse_rfc3339_utc(&s).map_err(de::Error::custom)
    }

    /// The same shape for `Option<OffsetDateTime>` (`null` when `None`).
    pub mod option {
        use serde::{Deserialize, Deserializer, Serializer};
        use time::OffsetDateTime;

        pub fn serialize<S: Serializer>(
            dt: &Option<OffsetDateTime>,
            s: S,
        ) -> Result<S::Ok, S::Error> {
            match dt {
                Some(dt) => super::serialize(dt, s),
                None => s.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<OffsetDateTime>, D::Error> {
            Option::<String>::deserialize(d)?
                .map(|s| super::super::parse_rfc3339_utc(&s).map_err(serde::de::Error::custom))
                .transpose()
        }
    }
}

/// `#[serde(with = "crate::time_compat::serde_naive")]` on a
/// `PrimitiveDateTime` field: chrono's `NaiveDateTime` serde shape.
pub mod serde_naive {
    use serde::{de, Deserialize, Deserializer, Serializer};
    use time::PrimitiveDateTime;

    pub fn serialize<S: Serializer>(dt: &PrimitiveDateTime, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::naive_iso(*dt))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PrimitiveDateTime, D::Error> {
        let s = String::deserialize(d)?;
        super::parse_naive_iso(&s)
            .map_err(|e| de::Error::custom(format!("invalid date-time {s:?}: {e}")))
    }

    /// The same shape for `Option<PrimitiveDateTime>` (`null` when `None`).
    pub mod option {
        use serde::{de, Deserialize, Deserializer, Serializer};
        use time::PrimitiveDateTime;

        pub fn serialize<S: Serializer>(
            dt: &Option<PrimitiveDateTime>,
            s: S,
        ) -> Result<S::Ok, S::Error> {
            match dt {
                Some(dt) => super::serialize(dt, s),
                None => s.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<PrimitiveDateTime>, D::Error> {
            Option::<String>::deserialize(d)?
                .map(|s| {
                    super::super::parse_naive_iso(&s)
                        .map_err(|e| de::Error::custom(format!("invalid date-time {s:?}: {e}")))
                })
                .transpose()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    // Expected strings are chrono 0.4.45's output for the same instants
    // (`serde_json::to_string(&DateTime<Utc>)`, `NaiveDateTime`, and
    // `.format(..)`), captured before chrono was removed.
    #[test]
    fn utc_rfc3339_matches_chrono_auto_si() {
        assert_eq!(
            utc_rfc3339(datetime!(2026-12-17 00:25:05 UTC)),
            "2026-12-17T00:25:05Z"
        );
        assert_eq!(
            utc_rfc3339(datetime!(2026-12-17 00:25:05.5 UTC)),
            "2026-12-17T00:25:05.500Z"
        );
        assert_eq!(
            utc_rfc3339(datetime!(2026-12-17 00:25:05.1234 UTC)),
            "2026-12-17T00:25:05.123400Z"
        );
        assert_eq!(
            utc_rfc3339(datetime!(2026-12-17 00:25:05.000000001 UTC)),
            "2026-12-17T00:25:05.000000001Z"
        );
        // A non-UTC offset is rendered as UTC, as `DateTime<Utc>` always was.
        assert_eq!(
            utc_rfc3339(datetime!(2026-12-16 19:25:05 -5)),
            "2026-12-17T00:25:05Z"
        );
        assert_eq!(
            utc_rfc3339(datetime!(1970-01-01 0:00 UTC)),
            "1970-01-01T00:00:00Z"
        );
    }

    #[test]
    fn utc_to_rfc3339_matches_chrono_method() {
        assert_eq!(
            utc_to_rfc3339(datetime!(2026-12-17 00:25:05 UTC)),
            "2026-12-17T00:25:05+00:00"
        );
        assert_eq!(
            utc_to_rfc3339(datetime!(2026-12-17 00:25:05.25 UTC)),
            "2026-12-17T00:25:05.250+00:00"
        );
    }

    #[test]
    fn naive_iso_matches_chrono_debug() {
        assert_eq!(
            naive_iso(datetime!(2026-12-17 00:25:05)),
            "2026-12-17T00:25:05"
        );
        assert_eq!(
            naive_iso(datetime!(2026-12-17 00:25:05.123456)),
            "2026-12-17T00:25:05.123456"
        );
        assert_eq!(
            naive_iso(datetime!(2026-12-17 00:25:05.120)),
            "2026-12-17T00:25:05.120"
        );
    }

    #[test]
    fn whole_second_formats_drop_the_fraction() {
        let dt = datetime!(2026-01-02 03:04:05.999999);
        assert_eq!(secs(dt), "2026-01-02T03:04:05");
        assert_eq!(secs_z(dt), "2026-01-02T03:04:05Z");
    }

    #[test]
    fn serde_round_trips_in_chrono_shape() {
        #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
        struct Row {
            #[serde(with = "serde_utc")]
            at: OffsetDateTime,
            #[serde(with = "serde_utc::option")]
            maybe_at: Option<OffsetDateTime>,
            #[serde(with = "serde_naive")]
            naive: PrimitiveDateTime,
            #[serde(with = "serde_naive::option")]
            maybe_naive: Option<PrimitiveDateTime>,
        }
        let row = Row {
            at: datetime!(2026-12-17 00:25:05.123456 UTC),
            maybe_at: None,
            naive: datetime!(2026-12-17 00:25:05.5),
            maybe_naive: Some(datetime!(2026-12-17 00:25:05)),
        };
        let json = serde_json::to_string(&row).unwrap();
        assert_eq!(
            json,
            r#"{"at":"2026-12-17T00:25:05.123456Z","maybe_at":null,"naive":"2026-12-17T00:25:05.500","maybe_naive":"2026-12-17T00:25:05"}"#
        );
        assert_eq!(serde_json::from_str::<Row>(&json).unwrap(), row);
    }

    #[test]
    fn naive_parse_accepts_chrono_forms() {
        assert_eq!(
            parse_naive_iso("2026-12-17 00:25:05.1234567891"),
            Ok(datetime!(2026-12-17 00:25:05.123456789))
        );
        assert_eq!(
            parse_naive_iso("2026-12-17T00:25:05"),
            Ok(datetime!(2026-12-17 00:25:05))
        );
    }

    #[test]
    fn naive_parse_rejects_trailing_dot_fraction() {
        assert_eq!(
            parse_naive_iso("2026-12-17T00:25:05."),
            Err(NaiveIsoError::InvalidFraction)
        );
        assert_eq!(
            parse_naive_iso("2026-12-17T00:25:05.12a"),
            Err(NaiveIsoError::InvalidFraction)
        );
    }

    #[test]
    fn naive_parse_rejects_impossible_calendar_date() {
        assert_eq!(
            parse_naive_iso("2026-02-30T00:00:00"),
            Err(NaiveIsoError::InvalidDate)
        );
        assert_eq!(
            parse_naive_iso("2026-13-01T00:00:00"),
            Err(NaiveIsoError::InvalidDate)
        );
    }

    #[test]
    fn naive_parse_rejects_impossible_time_of_day() {
        assert_eq!(
            parse_naive_iso("2026-12-17T24:00:00"),
            Err(NaiveIsoError::InvalidTime)
        );
    }

    #[test]
    fn naive_parse_rejects_missing_separator() {
        assert_eq!(parse_naive_iso("2026-12-17"), Err(NaiveIsoError::Shape));
        assert_eq!(
            parse_naive_iso("2026-12-17T00:25"),
            Err(NaiveIsoError::Shape)
        );
    }

    #[test]
    fn unix_helpers_agree() {
        assert_eq!(from_unix(0), Some(datetime!(1970-01-01 0:00 UTC)));
        assert_eq!(
            naive_utc(from_unix(1_700_000_000).unwrap()),
            datetime!(2023-11-14 22:13:20)
        );
        assert_eq!(
            parse_rfc3339_utc("2026-12-16T19:25:05-05:00").unwrap(),
            datetime!(2026-12-17 00:25:05 UTC)
        );
    }

    #[test]
    fn from_unix_rejects_seconds_past_year_9999() {
        // `from_unix` has one failure mode; the boundary pins it.
        assert_eq!(
            from_unix(253_402_300_799),
            Some(datetime!(9999-12-31 23:59:59 UTC))
        );
        assert_eq!(from_unix(253_402_300_800), None);
    }

    #[test]
    fn rfc3339_utc_rejects_offset_that_leaves_the_year_range() {
        // Parses locally, but its UTC reading is in year 10000.
        assert!(matches!(
            parse_rfc3339_utc("9999-12-31T23:59:59-01:00"),
            Err(Rfc3339UtcError::OutOfRange)
        ));
        assert_eq!(
            parse_rfc3339_utc("9999-12-31T22:59:59-01:00").unwrap(),
            datetime!(9999-12-31 23:59:59 UTC)
        );
    }

    #[test]
    fn rfc3339_utc_rejects_non_rfc3339_text() {
        assert!(matches!(
            parse_rfc3339_utc("2026-12-17 00:25:05"),
            Err(Rfc3339UtcError::Parse(_))
        ));
    }
}
