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

/// Parses an RFC 3339 timestamp with any offset and returns it in UTC.
/// Replaces `chrono::DateTime::parse_from_rfc3339(..).with_timezone(&Utc)`.
pub fn parse_rfc3339_utc(s: &str) -> Result<OffsetDateTime, time::error::Parse> {
    OffsetDateTime::parse(s, &Rfc3339).map(|dt| dt.to_offset(UtcOffset::UTC))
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

/// Parses chrono's `NaiveDateTime` string form, `YYYY-MM-DDTHH:MM:SS[.f]`
/// (a space is accepted in place of `T`, as chrono's `FromStr` does).
fn parse_naive_iso(s: &str) -> Option<PrimitiveDateTime> {
    let (date, time) = s.split_once(['T', ' '])?;
    let mut d = date.splitn(3, '-');
    let year: i32 = d.next()?.parse().ok()?;
    let month: u8 = d.next()?.parse().ok()?;
    let day: u8 = d.next()?.parse().ok()?;
    let (hms, frac) = match time.split_once('.') {
        Some((hms, frac)) => (hms, Some(frac)),
        None => (time, None),
    };
    let mut t = hms.splitn(3, ':');
    let hour: u8 = t.next()?.parse().ok()?;
    let minute: u8 = t.next()?.parse().ok()?;
    let second: u8 = t.next()?.parse().ok()?;
    let nano = match frac {
        None => 0,
        Some(f) if !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()) => {
            // chrono keeps the first nine digits and ignores the rest.
            let digits = &f[..f.len().min(9)];
            let value: u32 = digits.parse().ok()?;
            value * 10u32.pow(9 - digits.len() as u32)
        }
        Some(_) => return None,
    };
    let date = Date::from_calendar_date(year, time::Month::try_from(month).ok()?, day).ok()?;
    let time = Time::from_hms_nano(hour, minute, second, nano).ok()?;
    Some(PrimitiveDateTime::new(date, time))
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
            .ok_or_else(|| de::Error::custom(format!("invalid date-time: {s:?}")))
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
                        .ok_or_else(|| de::Error::custom(format!("invalid date-time: {s:?}")))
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
            Some(datetime!(2026-12-17 00:25:05.123456789))
        );
        assert_eq!(parse_naive_iso("2026-12-17T00:25:05."), None);
        assert_eq!(parse_naive_iso("2026-02-30T00:00:00"), None);
    }

    #[test]
    fn unix_helpers_agree() {
        assert_eq!(from_unix(0), Some(datetime!(1970-01-01 0:00 UTC)));
        assert_eq!(
            naive_utc(from_unix(1_700_000_000).unwrap()),
            datetime!(2023-11-14 22:13:20)
        );
        assert!(from_unix(i64::MAX).is_none());
        assert_eq!(
            parse_rfc3339_utc("2026-12-16T19:25:05-05:00").unwrap(),
            datetime!(2026-12-17 00:25:05 UTC)
        );
    }
}
