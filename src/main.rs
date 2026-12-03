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
        // --help / --version 由 clap 输出到 stdout，属于正常退出（exit 0）
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            error.exit()
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    };
}
