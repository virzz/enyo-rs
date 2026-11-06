use clap::Parser;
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
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
}
