//! Real process runner.

use std::io::Write;
use std::process::{Command, Stdio};

use super::{CommandOutput, CommandRunner};

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> CommandOutput {
        run_command(program, args, None)
    }

    fn run_with_stdin(&self, program: &str, args: &[&str], stdin: &[u8]) -> CommandOutput {
        run_command(program, args, Some(stdin))
    }

    fn run_interactive(&self, program: &str, args: &[&str]) -> CommandOutput {
        let status = Command::new(program)
            .args(args)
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
}

fn run_command(program: &str, args: &[&str], stdin: Option<&[u8]>) -> CommandOutput {
    let mut cmd = Command::new(program);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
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
