//! @alias: ts
//! @about: Print or parse timestamps

use std::fmt;

use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Local, NaiveDate, NaiveDateTime};
use clap::Parser;

use enyo_core::Action;

#[derive(Parser)]
#[command(name = "time")]
pub struct Cmd {
    #[arg(short = 'f', help = "Print format")]
    format: Option<String>,

    #[arg(allow_negative_numbers = true, help = "Any timestamp or datetime")]
    time: Option<Vec<String>>,
}

const DEFAULT_FORMAT: &str = "%Y-%m-%d %H:%M:%S";

fn render(value: impl fmt::Display, format: &str) -> Result<String> {
    let mut output = String::new();
    fmt::write(&mut output, format_args!("{value}"))
        .with_context(|| format!("Invalid timestamp format: {format:?}"))?;
    Ok(output)
}

fn convert(input: &str, format: Option<&str>) -> Result<String> {
    if let Ok(seconds) = input.parse::<i64>() {
        let date = DateTime::from_timestamp(seconds, 0)
            .with_context(|| format!("Timestamp out of range: {input:?}"))?;
        let format = format.unwrap_or(DEFAULT_FORMAT);
        return render(date.format(format), format);
    }
    for layout in [DEFAULT_FORMAT, "%Y-%m-%dT%H:%M:%S"] {
        if let Ok(date) = NaiveDateTime::parse_from_str(input, layout) {
            let date = date.and_utc();
            return match format {
                Some(format) => render(date.format(format), format),
                None => Ok(date.timestamp().to_string()),
            };
        }
    }
    if let Ok(date) = NaiveDate::parse_from_str(input, "%Y-%m-%d") {
        let date = date
            .and_hms_opt(0, 0, 0)
            .ok_or_else(|| anyhow!("Invalid midnight"))?
            .and_utc();
        return match format {
            Some(format) => render(date.format(format), format),
            None => Ok(date.timestamp().to_string()),
        };
    }
    bail!("Invalid timestamp or datetime: {input:?}")
}

impl Action for Cmd {
    fn execute(&self) -> impl std::future::Future<Output = Result<()>> + Send {
        std::future::ready(self.execute_sync())
    }
}

impl Cmd {
    fn execute_sync(&self) -> Result<()> {
        let format = self.format.as_deref();
        let text = match &self.time {
            None => {
                let now = Local::now();
                match format {
                    Some(format) => render(now.format(format), format)?,
                    None => now.timestamp().to_string(),
                }
            }
            Some(inputs) => inputs
                .iter()
                .map(|input| convert(input, format))
                .collect::<Result<Vec<_>>>()?
                .join("\n"),
        };
        enyo_core::core::print(text.as_bytes(), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_supported_formats_to_utc() {
        assert_eq!(convert("-1", None).unwrap(), "1969-12-31 23:59:59");
        for date in ["1970-01-01", "1970-01-01 00:00:00", "1970-01-01T00:00:00"] {
            assert_eq!(convert(date, None).unwrap(), "0");
        }
        assert_eq!(
            convert("0", Some("%Y-%m-%d %:z")).unwrap(),
            "1970-01-01 +00:00"
        );
    }

    #[test]
    fn invalid_input_and_format_return_errors() {
        assert!(convert("not a date", None).is_err());
        assert!(convert("9223372036854775807", None).is_err());
        assert!(convert("0", Some("%Q")).is_err());
    }
}
