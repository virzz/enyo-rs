//! @alias: uid
//! @about: Generate UUID v4 / v7

use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use uuid::Uuid;

use enyo_core::{
    core::{output, OutputTarget},
    Action,
};

/// UUID version to generate
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// 随机 UUID（RFC 4122 version 4）
    V4,
    /// 时间有序 UUID（RFC 9562 version 7）
    V7,
}

/// Generate UUID v4 (random) or v7 (time-ordered)
#[derive(Parser)]
#[command(author, version = env!("CARGO_PKG_VERSION"), about, long_about = None)]
pub struct Cmd {
    /// Generate UUID v4 (random), the default
    #[arg(short = '4', conflicts_with = "v7")]
    v4: bool,

    /// Generate UUID v7 (time-ordered)
    #[arg(short = '7', conflicts_with = "v4")]
    v7: bool,

    /// Number of UUIDs to generate
    #[arg(short = 'n', long, default_value_t = 1)]
    count: usize,

    /// Output UUIDs in uppercase
    #[arg(short = 'u', long)]
    upper: bool,

    /// Write UUIDs to a file instead of stdout
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    output_path: Option<PathBuf>,
}

impl Action for Cmd {
    fn execute(&self) -> impl std::future::Future<Output = Result<()>> + Send {
        std::future::ready(self.execute_sync())
    }
}

impl Cmd {
    fn execute_sync(&self) -> Result<()> {
        anyhow::ensure!(self.count > 0, "count must be greater than 0");

        // `-4` 与 `-7` 互斥由 clap 保证，剩余组合都是 v4
        let version = match (self.v4, self.v7) {
            (false, true) => Version::V7,
            _ => Version::V4,
        };

        let text = generate(version, self.count, self.upper).join("\n");
        let target = match &self.output_path {
            Some(path) => OutputTarget::File(path.clone()),
            None => OutputTarget::Stdout,
        };
        output(text.as_bytes(), &target, false)
    }
}

/// 按指定版本生成 `count` 个 UUID 字符串
pub fn generate(version: Version, count: usize, upper: bool) -> Vec<String> {
    (0..count)
        .map(|_| format_uuid(next_uuid(version), upper))
        .collect()
}

fn next_uuid(version: Version) -> Uuid {
    match version {
        Version::V4 => Uuid::new_v4(),
        Version::V7 => Uuid::now_v7(),
    }
}

fn format_uuid(uuid: Uuid, upper: bool) -> String {
    let text = uuid.to_string();
    if upper {
        text.to_uppercase()
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_v4_by_default() {
        let uuids = generate(Version::V4, 3, false);

        assert_eq!(uuids.len(), 3);
        for item in &uuids {
            let uuid = Uuid::parse_str(item).expect("valid uuid");
            assert_eq!(uuid.get_version_num(), 4);
            assert_eq!(item, &item.to_lowercase());
            assert_eq!(item.len(), 36);
        }
    }

    #[test]
    fn generate_v7_is_time_ordered() {
        let uuids = generate(Version::V7, 5, false);

        assert_eq!(uuids.len(), 5);
        for item in &uuids {
            let uuid = Uuid::parse_str(item).expect("valid uuid");
            assert_eq!(uuid.get_version_num(), 7);
        }

        let mut sorted = uuids.clone();
        sorted.sort();
        assert_eq!(uuids, sorted, "v7 uuids should be time-ordered");
    }

    #[test]
    fn generate_uppercase() {
        for item in generate(Version::V4, 2, true) {
            assert_eq!(item, item.to_uppercase());
            assert!(Uuid::parse_str(&item).is_ok());
        }
    }

    #[test]
    fn generate_zero_count() {
        assert!(generate(Version::V4, 0, false).is_empty());
    }

    #[test]
    fn reject_zero_count() {
        let cmd = Cmd {
            v4: false,
            v7: false,
            count: 0,
            upper: false,
            output_path: None,
        };
        assert!(cmd.execute_sync().is_err());
    }

    #[test]
    fn write_to_file() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let path = dir.path().join("uuids.txt");
        let cmd = Cmd {
            v4: false,
            v7: true,
            count: 4,
            upper: false,
            output_path: Some(path.clone()),
        };

        cmd.execute_sync().expect("write uuids");

        let content = std::fs::read_to_string(&path).expect("read uuids");
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 4);
        for line in lines {
            assert_eq!(
                Uuid::parse_str(line).expect("valid uuid").get_version_num(),
                7
            );
        }
    }

    #[tokio::test]
    async fn execute_action() {
        let cmd = Cmd {
            v4: true,
            v7: false,
            count: 2,
            upper: false,
            output_path: None,
        };
        cmd.execute().await.expect("generate uuids");
    }
}
