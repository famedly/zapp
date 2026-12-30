// SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Time spans in the configuration: a whole number and a unit, e.g. "12h".

use std::time::Duration;

use serde::{Deserialize, Deserializer, de::Error as _};

fn parse(text: &str) -> Option<Duration> {
	let (number, unit) = [("s", 1), ("m", 60), ("h", 60 * 60), ("d", 24 * 60 * 60)]
		.into_iter()
		.find_map(|(suffix, seconds)| Some((text.strip_suffix(suffix)?, seconds)))?;
	number.parse::<u64>().ok()?.checked_mul(unit).map(Duration::from_secs)
}

pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
	let text = String::deserialize(deserializer)?;
	parse(&text).ok_or_else(|| {
		D::Error::custom(format!(
			"{text:?} is not a time span such as \"90s\", \"30m\", \"12h\" or \"7d\""
		))
	})
}

/// For a field that may be left out.
pub fn optional<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Duration>, D::Error> {
	deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn reads_a_number_and_a_unit() {
		for (text, seconds) in
			[("0s", 0), ("90s", 90), ("30m", 1800), ("12h", 43_200), ("7d", 604_800)]
		{
			assert_eq!(parse(text), Some(Duration::from_secs(seconds)), "{text}");
		}
		for text in
			["", "h", "12", "1.5h", "-1h", "12 h", "1h30m", "7days", "12H", "300000000000000000d"]
		{
			assert_eq!(parse(text), None, "{text}");
		}
	}
}
