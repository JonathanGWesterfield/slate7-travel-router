use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const MAX_OUTPUT: u64 = 256 * 1024;

pub(super) enum Error {
    Failed,
    TimedOut,
    Io(std::io::Error),
    InvalidOutput,
}

impl Error {
    pub(super) fn message(self, program: &str) -> String {
        match self {
            Self::Failed => format!("{program} failed"),
            Self::TimedOut => format!("{program} timed out"),
            Self::Io(error) => format!("Could not run {program}: {error}"),
            Self::InvalidOutput => format!("{program} returned invalid or oversized output"),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

pub(super) fn run(
    program: &str,
    args: &[&str],
    input: Option<&str>,
    deadline: Instant,
) -> Result<String, Error> {
    if Instant::now() >= deadline {
        return Err(Error::TimedOut);
    }
    let mut child = Command::new(program)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        // Router tools may include credentials in diagnostics.
        .stderr(Stdio::null())
        .env("LC_ALL", "C")
        .spawn()?;
    let stdout = child.stdout.take().expect("piped stdout");
    let stdin = child.stdin.take();
    thread::scope(|scope| {
        let reader = scope.spawn(move || {
            let mut bytes = Vec::new();
            stdout.take(MAX_OUTPUT + 1).read_to_end(&mut bytes)?;
            Ok::<_, std::io::Error>(bytes)
        });
        let writer = stdin
            .zip(input)
            .map(|(mut stdin, input)| scope.spawn(move || stdin.write_all(input.as_bytes())));

        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(5));
                }
                result => {
                    let _ = child.kill();
                    child.wait()?;
                    break Err(result.err().map_or(Error::TimedOut, Error::Io));
                }
            }
        }?;
        if !status.success() {
            return Err(Error::Failed);
        }
        if let Some(writer) = writer {
            writer.join().expect("stdin writer finished")?;
        }
        let bytes = reader.join().expect("stdout reader finished")?;
        if bytes.len() as u64 > MAX_OUTPUT {
            return Err(Error::InvalidOutput);
        }
        String::from_utf8(bytes).map_err(|_| Error::InvalidOutput)
    })
}
