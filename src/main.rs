#![windows_subsystem = "windows"]

use std::env;
use tunneldesk::config::load_startup_options;
use tunneldesk::ui::run_app;

fn main() {
    let args: Vec<String> = env::args().collect();
    let options = load_startup_options(&args);
    if let Err(err) = run_app(options) {
        let _ = err;
        std::process::exit(1);
    }
}
