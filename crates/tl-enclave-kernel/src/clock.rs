//! What time it is, as far as PID 1 believes the VM's clock. Whether a signed document has expired
//! rests on it, and the host sets it: turned back, it would bring an old policy, one that still allows
//! a withdrawn image, back to life. Two things that the host cannot change hold it: the clock may not
//! say a time before this kernel was built, and `job` compares it with the time in Google's token.
#![forbid(unsafe_code)]

use crate::ensure;
use crate::http1::now_unix_checked;

// Made by `build.rs`: `pub const COMPILED_MIN_UNIX_TIME: i64`, from `SOURCE_DATE_EPOCH`, the time of the
// commit that the image is built from. 0 in a build without it, and `main` does not start then.
include!(concat!(env!("OUT_DIR"), "/build_time.rs"));

/// Seconds since 1970, refused if this kernel did not exist yet then.
pub fn now_since_build() -> Result<i64, &'static str> {
    not_before(now_unix_checked()?, COMPILED_MIN_UNIX_TIME)
}

fn not_before(now: i64, built: i64) -> Result<i64, &'static str> {
    ensure(now >= built, "clock_behind_build").map(|()| now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::min_unix_time;

    #[test]
    fn a_clock_from_before_the_build_is_refused() {
        const BUILT: i64 = 1_798_397_541;
        for (now, want) in [
            (BUILT - 1, Err("clock_behind_build")),
            (0, Err("clock_behind_build")),
            (BUILT, Ok(BUILT)),
            (BUILT + 1, Ok(BUILT + 1)),
        ] {
            assert_eq!(not_before(now, BUILT), want);
        }
        assert_eq!(not_before(1, 0), Ok(1), "a build that names no time");
        assert!(now_since_build().unwrap() >= COMPILED_MIN_UNIX_TIME);
    }

    /// DC-AUD-05. `main.rs` does nothing on a Mac and no test can run an image's build, so this reads both.
    #[test]
    fn a_kernel_without_a_build_time_is_neither_built_nor_started() {
        let main = include_str!("main.rs");
        let check = r#"ensure(COMPILED_MIN_UNIX_TIME > 0, "no_build_time_in_image")?;"#;
        let checked = main.find(check).expect("PID 1 checks its build time");
        assert!(
            checked < main.find("make_dir(dir)?;").unwrap(),
            "before anything runs"
        );
        let image = include_str!("../../../Dockerfile.kernel");
        let build = image.find("cargo build --release").unwrap();
        let step = &image[image[..build].rfind("\nRUN ").unwrap()..build];
        assert!(
            step.contains(r#"test "${SOURCE_DATE_EPOCH:-0}" -gt 0"#),
            "{step}"
        );
        let stage = &image[image.find(" AS build\n").unwrap()..build];
        assert!(stage.contains("\nARG SOURCE_DATE_EPOCH\n"));
    }

    #[test]
    fn a_build_takes_its_time_from_a_plain_positive_number() {
        for (given, want) in [
            (None, Some(0)),
            (Some(""), Some(0)),
            (Some("1798397541"), Some(1_798_397_541)),
            (Some("0"), None),
            (Some("-5"), None),
            (Some("+5"), None),
            (Some(" 5"), None),
            (Some("today"), None),
            (Some("99999999999999999999"), None),
        ] {
            assert_eq!(min_unix_time(given), want, "{given:?}");
        }
    }
}
