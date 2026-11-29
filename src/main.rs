mod standby;

use std::path::Path;
use std::process::ExitCode;
use wg_selector::daemon::{self, Startup, UnavailableRouter};

fn main() -> ExitCode {
    let mut command = std::env::args_os();
    let invoked_as_ctl = command.next().is_some_and(|program| {
        Path::new(&program)
            .file_name()
            .is_some_and(|name| name == "wg-selectorctl")
    });
    let args: Vec<_> = command.collect();
    let args: Vec<_> = args.iter().map(|arg| arg.to_str().unwrap_or("")).collect();
    let result = match (invoked_as_ctl, args.as_slice()) {
        (true, args) | (false, ["ctl", args @ ..]) => daemon::request(args)
            .map(|response| {
                println!("{response}");
                u8::from(response.starts_with("ERROR "))
            })
            .map_err(|error| error.to_string()),
        (false, ["daemon"]) => daemon::serve(UnavailableRouter, Startup::default())
            .map(|()| 0)
            .map_err(|error| error.to_string()),
        (false, ["--version"]) => {
            println!("wg-selector {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        (false, ["status", "--json"]) => standby::status(),
        (false, ["standby", "rotate", "--peer", peer, "--json"]) => match peer.parse::<u32>() {
            Ok(id) if id > 0 && peer.bytes().all(|byte| byte.is_ascii_digit()) => {
                standby::rotate(id)
            }
            _ => Err("Expected a positive numeric peer ID".into()),
        },
        _ => Err(
            "Usage: wg-selector --version | status --json | standby rotate --peer ID --json | daemon | ctl COMMAND".into(),
        ),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}
