use clap::{error::ErrorKind, Parser};
use enyo::App;

#[tokio::main]
async fn main() {
    match App::try_parse() {
        Ok(app) => {
            if let Err(error) = app.run().await {
                eprintln!("{error:#}");
                std::process::exit(1);
            }
        }
        Err(error) => {
            // Clap 把 --help / --version 的展示请求和真正的解析错误放在同一分支返回
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                // 展示请求属于正常退出：内容写 stdout，退出码 0
                if error.print().is_err() {
                    std::process::exit(1);
                }
                std::process::exit(0);
            }
            // 参数与用法错误属于用户错误，按项目约定返回退出码 1
            eprintln!("{error}");
            std::process::exit(1);
        }
    };
}
