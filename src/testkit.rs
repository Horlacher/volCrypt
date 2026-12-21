//! Test doubles for the backend traits.
//!
//! Kept in the library (not behind `cfg(test)`) so integration tests under
//! `tests/` can use the same harness as unit tests.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;

use crate::backend::{Call, CommandOutput, CommandRunner, FsProbe, PathMetadata};

type Handler = Box<dyn Fn(&[String], Option<&[u8]>) -> CommandOutput + Send + Sync>;

/// Scriptable command runner: register one handler per program name.
#[derive(Default)]
pub struct MockRunner {
    handlers: Mutex<HashMap<String, Handler>>,
    calls: Mutex<Vec<Call>>,
    streaming: Mutex<HashMap<String, Vec<String>>>,
}

impl MockRunner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register (or replace) the handler for `program`.
    pub fn on<F>(&self, program: &str, handler: F)
    where
        F: Fn(&[String], Option<&[u8]>) -> CommandOutput + Send + Sync + 'static,
    {
        self.handlers
            .lock()
            .expect("mock handlers lock")
            .insert(program.to_string(), Box::new(handler));
    }

    /// Script the lines that `run_streaming` forwards for `program`.
    pub fn on_streaming(&self, program: &str, lines: Vec<String>) {
        self.streaming
            .lock()
            .expect("mock streaming lock")
            .insert(program.to_string(), lines);
    }

    /// Convenience: always print `stdout` and succeed for `program`.
    pub fn on_ok(&self, program: &str, stdout: impl Into<String> + 'static) {
        let stdout = stdout.into();
        self.on(program, move |_, _| CommandOutput::ok(stdout.clone()));
    }

    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().expect("mock calls lock").clone()
    }

    pub fn calls_for(&self, program: &str) -> Vec<Call> {
        self.calls()
            .into_iter()
            .filter(|c| c.program == program)
            .collect()
    }

    pub fn clear_calls(&self) {
        self.calls.lock().expect("mock calls lock").clear();
    }

    fn record_and_run(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        stdin: &[u8],
    ) -> CommandOutput {
        let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
        let stdin = if stdin.is_empty() {
            None
        } else {
            Some(stdin.to_vec())
        };
        let env = env
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect();
        self.calls.lock().expect("mock calls lock").push(Call {
            program: program.to_string(),
            args: args.clone(),
            stdin: stdin.clone(),
            env,
        });
        let handlers = self.handlers.lock().expect("mock handlers lock");
        match handlers.get(program) {
            Some(handler) => handler(&args, stdin.as_deref()),
            None => CommandOutput::not_found(program),
        }
    }
}

impl CommandRunner for MockRunner {
    fn run(&self, program: &str, args: &[&str]) -> CommandOutput {
        self.run_with_stdin(program, args, &[])
    }

    fn run_with_stdin(&self, program: &str, args: &[&str], stdin: &[u8]) -> CommandOutput {
        self.record_and_run(program, args, &[], stdin)
    }

    fn run_with_env(&self, program: &str, args: &[&str], env: &[(&str, &str)]) -> CommandOutput {
        self.record_and_run(program, args, env, &[])
    }

    fn run_with_env_and_stdin(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        stdin: &[u8],
    ) -> CommandOutput {
        self.record_and_run(program, args, env, stdin)
    }

    fn run_interactive_with_env(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> CommandOutput {
        self.record_and_run(program, args, env, &[])
    }

    fn run_interactive_with_stdin_and_env(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        stdin: &[u8],
    ) -> CommandOutput {
        self.record_and_run(program, args, env, stdin)
    }

    fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        on_line: &mut dyn FnMut(&str),
    ) -> CommandOutput {
        let output = self.run(program, args);
        let scripted = self
            .streaming
            .lock()
            .expect("mock streaming lock")
            .get(program)
            .cloned();
        match scripted {
            Some(lines) => {
                for line in lines {
                    on_line(&line);
                }
            }
            None => {
                for line in output.stdout.lines().chain(output.stderr.lines()) {
                    on_line(line);
                }
            }
        }
        output
    }
}

/// Deterministic filesystem/device double.
#[derive(Debug, Default, Clone)]
pub struct FakeFs {
    pub block: HashSet<String>,
    pub regular: HashSet<String>,
    pub exists: HashSet<String>,
    pub mappers: HashSet<String>,
    pub links: HashMap<String, String>,
    pub dirs: HashMap<String, Vec<String>>,
    pub metadata: HashMap<String, PathMetadata>,
    pub file_sizes: HashMap<String, u64>,
}

impl FakeFs {
    pub fn new() -> Self {
        // Fixture keyfile paths the format-wizard tests type into the
        // options form; pre-registered so the early existing-keyfile
        // check passes without touching the real filesystem.
        Self::default()
            .with_regular("/tmp/format.key")
            .with_regular("/tmp/existing.key")
    }

    pub fn with_block(mut self, path: impl Into<String>) -> Self {
        let path = path.into();
        self.block.insert(path.clone());
        self.exists.insert(path);
        self
    }

    pub fn with_regular(mut self, path: impl Into<String>) -> Self {
        let path = path.into();
        self.regular.insert(path.clone());
        self.exists.insert(path);
        self
    }

    /// Register a regular file of the given byte length.
    pub fn with_file_size(mut self, path: impl Into<String>, size: u64) -> Self {
        let path = path.into();
        self.file_sizes.insert(path.clone(), size);
        self.regular.insert(path.clone());
        self.exists.insert(path);
        self
    }

    pub fn with_exists(mut self, path: impl Into<String>) -> Self {
        self.exists.insert(path.into());
        self
    }

    pub fn with_mapper(mut self, name: impl Into<String>) -> Self {
        self.mappers.insert(name.into());
        self
    }

    pub fn with_link(mut self, from: impl Into<String>, to: impl Into<String>) -> Self {
        self.links.insert(from.into(), to.into());
        self
    }

    pub fn with_metadata(mut self, path: impl Into<String>, metadata: PathMetadata) -> Self {
        let path = path.into();
        self.exists.insert(path.clone());
        self.metadata.insert(path, metadata);
        self
    }
}

impl FsProbe for FakeFs {
    fn is_block_device(&self, path: &str) -> bool {
        self.block.contains(path)
    }

    fn is_regular_file(&self, path: &str) -> bool {
        self.regular.contains(path)
    }

    fn file_size(&self, path: &str) -> Option<u64> {
        self.file_sizes.get(path).copied()
    }

    fn path_exists(&self, path: &str) -> bool {
        self.exists.contains(path)
            || self.block.contains(path)
            || self.regular.contains(path)
            || self.dirs.contains_key(path)
    }

    fn is_mapper_present(&self, name: &str) -> bool {
        self.mappers.contains(name)
    }

    fn resolve_link(&self, path: &str) -> Option<String> {
        self.links.get(path).cloned()
    }

    fn read_dir(&self, path: &str) -> Vec<String> {
        self.dirs.get(path).cloned().unwrap_or_default()
    }

    fn is_dir(&self, path: &str) -> bool {
        self.dirs.contains_key(path)
    }

    fn create_dir(&self, _path: &str) -> Result<(), String> {
        // FakeFs is immutable; tests that need creation should use RealFs.
        Err("create_dir not supported by FakeFs".into())
    }

    fn path_metadata(&self, path: &str) -> Option<PathMetadata> {
        self.metadata.get(path).copied()
    }
}

/// Real filesystem probe.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealFs;

impl FsProbe for RealFs {
    fn is_block_device(&self, path: &str) -> bool {
        use std::os::unix::fs::FileTypeExt;
        std::fs::metadata(path)
            .map(|meta| meta.file_type().is_block_device())
            .unwrap_or(false)
    }

    fn is_regular_file(&self, path: &str) -> bool {
        Path::new(path).is_file()
    }

    fn file_size(&self, path: &str) -> Option<u64> {
        let meta = std::fs::metadata(path).ok()?;
        meta.is_file().then_some(meta.len())
    }

    fn path_exists(&self, path: &str) -> bool {
        Path::new(path).exists()
    }

    fn is_mapper_present(&self, name: &str) -> bool {
        Path::new(&format!("/dev/mapper/{name}")).exists()
    }

    fn resolve_link(&self, path: &str) -> Option<String> {
        std::fs::canonicalize(path)
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }

    fn read_dir(&self, path: &str) -> Vec<String> {
        std::fs::read_dir(path)
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok())
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn is_dir(&self, path: &str) -> bool {
        Path::new(path).is_dir()
    }

    fn create_dir(&self, path: &str) -> Result<(), String> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .map_err(|e| e.to_string())
    }

    fn path_metadata(&self, path: &str) -> Option<PathMetadata> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let path = Path::new(path);
        let meta = std::fs::symlink_metadata(path).ok()?;
        Some(PathMetadata {
            is_symlink: meta.file_type().is_symlink(),
            is_dir: meta.is_dir(),
            mode: meta.permissions().mode(),
            uid: meta.uid(),
            has_posix_acl: crate::actions::header::has_posix_acl(path),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_runner_records_env() {
        let runner = MockRunner::new();
        runner.on_ok("tool", "");
        let out = runner.run_with_env(
            "tool",
            &["--flag"],
            &[("CREDENTIALS_DIRECTORY", "/run/cred")],
        );
        assert!(out.success);
        let calls = runner.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].env,
            vec![("CREDENTIALS_DIRECTORY".to_string(), "/run/cred".to_string())]
        );
    }
}
