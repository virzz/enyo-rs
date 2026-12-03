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
        Err(error) => {
            // Clap returns display requests through the same branch as parse errors.
            let code = i32::from(error.use_stderr());
            if error.print().is_err() {
                std::process::exit(1);
            }
            std::process::exit(code);
        }
    };
}
