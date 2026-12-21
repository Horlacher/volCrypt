//! Real process runner.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};

use super::{CommandOutput, CommandRunner};

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> CommandOutput {
        run_command(program, args, &[], None)
    }

    fn run_with_stdin(&self, program: &str, args: &[&str], stdin: &[u8]) -> CommandOutput {
        run_command(program, args, &[], Some(stdin))
    }

    fn run_with_env(&self, program: &str, args: &[&str], env: &[(&str, &str)]) -> CommandOutput {
        run_command(program, args, env, None)
    }

    fn run_with_env_and_stdin(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        stdin: &[u8],
    ) -> CommandOutput {
        run_command(program, args, env, Some(stdin))
    }

    fn run_interactive(&self, program: &str, args: &[&str]) -> CommandOutput {
        self.run_interactive_with_env(program, args, &[])
    }

    fn run_interactive_with_env(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> CommandOutput {
        let status = Command::new(program)
            .args(args)
            .envs(env.iter().copied())
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status();
        match status {
            Ok(status) => CommandOutput {
                success: status.success(),
                code: status.code(),
                stdout: String::new(),
                stderr: String::new(),
            },
            Err(_) => CommandOutput::not_found(program),
        }
    }

    fn run_interactive_with_stdin_and_env(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        stdin: &[u8],
    ) -> CommandOutput {
        let mut child = match Command::new(program)
            .args(args)
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
        {
            Ok(child) => child,
            Err(_) => return CommandOutput::not_found(program),
        };
        if let Some(mut pipe) = child.stdin.take() {
            // Secrets are small, so this cannot block on a full pipe buffer.
            // A broken pipe means the command exited early; wait() reports it.
            let _ = pipe.write_all(stdin);
        }
        match child.wait() {
            Ok(status) => CommandOutput {
                success: status.success(),
                code: status.code(),
                stdout: String::new(),
                stderr: String::new(),
            },
            Err(_) => CommandOutput::not_found(program),
        }
    }

    fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        on_line: &mut dyn FnMut(&str),
    ) -> CommandOutput {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(_) => return CommandOutput::not_found(program),
        };

        // Reader threads only own the pipes; `on_line` stays on this thread
        // because it is not required to be `Send`.
        let (sender, receiver) = std::sync::mpsc::channel::<(Stream, Vec<u8>)>();
        let mut readers = Vec::new();
        if let Some(pipe) = child.stdout.take() {
            readers.push(spawn_line_reader(Stream::Stdout, pipe, sender.clone()));
        }
        if let Some(pipe) = child.stderr.take() {
            readers.push(spawn_line_reader(Stream::Stderr, pipe, sender.clone()));
        }
        drop(sender);

        let mut stdout = String::new();
        let mut stderr = String::new();
        for (stream, raw) in receiver {
            let text = String::from_utf8_lossy(&raw);
            on_line(text.trim_end_matches(['\n', '\r']));
            match stream {
                Stream::Stdout => stdout.push_str(&text),
                Stream::Stderr => stderr.push_str(&text),
            }
        }
        for reader in readers {
            let _ = reader.join();
        }

        match child.wait() {
            Ok(status) => CommandOutput {
                success: status.success(),
                code: status.code(),
                stdout,
                stderr,
            },
            Err(err) => CommandOutput::fail(1, err.to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stream {
    Stdout,
    Stderr,
}

fn spawn_line_reader(
    stream: Stream,
    pipe: impl Read + Send + 'static,
    sender: std::sync::mpsc::Sender<(Stream, Vec<u8>)>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut reader = BufReader::new(pipe);
        let mut buffer = Vec::new();
        loop {
            buffer.clear();
            match read_until_any(&mut reader, &mut buffer) {
                Ok(0) => break,
                Ok(_) => {
                    if sender.send((stream, buffer.clone())).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    })
}

/// Read one line terminated by `\n` or `\r` (cryptsetup overwrites progress
/// with `\r`). The delimiter is kept so captured output stays byte-identical.
fn read_until_any(reader: &mut impl BufRead, buffer: &mut Vec<u8>) -> std::io::Result<usize> {
    let mut read = 0;
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if available.is_empty() {
            return Ok(read);
        }
        if let Some(position) = available
            .iter()
            .position(|byte| matches!(byte, b'\n' | b'\r'))
        {
            buffer.extend_from_slice(&available[..=position]);
            reader.consume(position + 1);
            return Ok(read + position + 1);
        }
        let len = available.len();
        buffer.extend_from_slice(available);
        reader.consume(len);
        read += len;
    }
}

fn run_command(
    program: &str,
    args: &[&str],
    env: &[(&str, &str)],
    stdin: Option<&[u8]>,
) -> CommandOutput {
    let mut cmd = Command::new(program);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if !env.is_empty() {
        cmd.envs(env.iter().copied());
    }
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(_) => return CommandOutput::not_found(program),
    };

    if let Some(data) = stdin {
        if let Some(mut pipe) = child.stdin.take() {
            let _ = pipe.write_all(data);
        }
    }

    match child.wait_with_output() {
        Ok(output) => CommandOutput {
            success: output.status.success(),
            code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        },
        Err(err) => CommandOutput::fail(1, err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(runner: &SystemRunner, script: &str) -> (Vec<String>, CommandOutput) {
        let mut lines = Vec::new();
        let output = runner.run_streaming("sh", &["-c", script], &mut |line| {
            lines.push(line.to_string());
        });
        (lines, output)
    }

    #[test]
    fn streaming_forwards_lines_and_captures_output() {
        let (lines, output) = collect(&SystemRunner, "printf 'one\\ntwo\\nthree\\n'");
        assert!(output.success);
        assert_eq!(lines, ["one", "two", "three"]);
        assert_eq!(output.stdout, "one\ntwo\nthree\n");
        assert_eq!(output.stderr, "");
    }

    #[test]
    fn streaming_keeps_stderr_and_exit_code() {
        let (lines, output) = collect(&SystemRunner, "printf 'boom\\n' >&2; exit 7");
        assert!(!output.success);
        assert_eq!(output.code, Some(7));
        assert_eq!(lines, ["boom"]);
        assert_eq!(output.stdout, "");
        assert_eq!(output.stderr, "boom\n");
    }

    #[test]
    fn streaming_splits_carriage_return_progress() {
        let (lines, output) = collect(&SystemRunner, "printf '10%%\\r50%%\\r100%%\\n'");
        assert_eq!(lines, ["10%", "50%", "100%"]);
        assert_eq!(output.stdout, "10%\r50%\r100%\n");
    }

    #[test]
    fn env_reaches_child_command() {
        let output = SystemRunner.run_with_env(
            "sh",
            &["-c", "printf '%s' \"$VOLCRYPT_TEST_ENV\""],
            &[("VOLCRYPT_TEST_ENV", "secret-value")],
        );
        assert!(output.success);
        assert_eq!(output.stdout, "secret-value");
    }

    #[test]
    fn streaming_forwards_a_final_line_without_newline() {
        let (lines, output) = collect(&SystemRunner, "printf tail");
        assert_eq!(lines, ["tail"]);
        assert_eq!(output.stdout, "tail");
    }

    #[test]
    fn streaming_missing_program_reports_not_found() {
        let mut lines = Vec::new();
        let output = SystemRunner.run_streaming("volcrypt-no-such-program", &[], &mut |line| {
            lines.push(line.to_string())
        });
        assert!(!output.available());
        assert!(lines.is_empty());
    }
}
