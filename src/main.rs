mod standby;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let args: Vec<_> = args.iter().map(|arg| arg.to_str().unwrap_or("")).collect();
    let result = match args.as_slice() {
        ["--version"] => {
            println!("wg-selector {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        ["status", "--json"] => standby::status(),
        ["standby", "rotate", "--peer", peer, "--json"] => match peer.parse::<u32>() {
            Ok(id) if id > 0 && peer.bytes().all(|byte| byte.is_ascii_digit()) => {
                standby::rotate(id)
            }
            _ => Err("Expected a positive numeric peer ID".into()),
        },
        _ => Err(
            "Usage: wg-selector --version | status --json | standby rotate --peer ID --json".into(),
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
