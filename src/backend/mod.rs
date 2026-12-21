//! Backend abstraction: every external command and filesystem probe goes
//! through a trait so tests can inject scripted outputs instead of touching
//! real devices.

pub mod cryptsetup;
pub mod dmsetup;
pub mod findmnt_df;
pub mod lsblk;
pub mod lvm;
pub mod system;

pub use system::SystemRunner;

use std::fmt;

/// Captured result of one external command.
#[derive(Debug, Clone, Default)]
pub struct CommandOutput {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            success: true,
            code: Some(0),
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn fail(code: i32, stderr: impl Into<String>) -> Self {
        Self {
            success: false,
            code: Some(code),
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    /// The program could not be spawned (missing binary).
    pub fn not_found(program: &str) -> Self {
        Self {
            success: false,
            code: None,
            stdout: String::new(),
            stderr: format!("{program}: command not found"),
        }
    }

    pub fn available(&self) -> bool {
        self.code.is_some()
    }
}

/// One recorded invocation (used by the mock backend and audit logs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<Vec<u8>>,
    pub env: Vec<(String, String)>,
}

impl fmt::Display for Call {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.program)?;
        for arg in &self.args {
            write!(f, " {arg}")?;
        }
        Ok(())
    }
}

/// Runs external programs. Implementations must be blocking.
pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[&str]) -> CommandOutput;

    fn run_with_stdin(&self, program: &str, args: &[&str], stdin: &[u8]) -> CommandOutput {
        let _ = stdin;
        self.run(program, args)
    }

    /// Run with extra environment variables. Default ignores `env`.
    fn run_with_env(&self, program: &str, args: &[&str], env: &[(&str, &str)]) -> CommandOutput {
        let _ = env;
        self.run(program, args)
    }

    /// Run with stdin and extra environment variables. Default ignores `env`.
    fn run_with_env_and_stdin(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        stdin: &[u8],
    ) -> CommandOutput {
        let _ = env;
        self.run_with_stdin(program, args, stdin)
    }

    /// Run with inherited stdio (for handlers that prompt on the terminal).
    fn run_interactive(&self, program: &str, args: &[&str]) -> CommandOutput {
        self.run(program, args)
    }

    /// Run with inherited stdio and extra environment variables.
    fn run_interactive_with_env(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> CommandOutput {
        let _ = env;
        self.run_interactive(program, args)
    }

    /// Run with inherited terminal output and `stdin` piped in.
    ///
    /// Used when an interactive plan also carries a secret on stdin, e.g.
    /// `cryptsetup luksAddKey --token-only ... -`.
    fn run_interactive_with_stdin_and_env(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        stdin: &[u8],
    ) -> CommandOutput {
        let _ = env;
        let _ = stdin;
        self.run_interactive(program, args)
    }

    /// Run while forwarding output lines to `on_line`.
    ///
    /// The default fallback runs buffered and replays stdout then stderr;
    /// runners with real pipes (see `SystemRunner`) forward lines live.
    fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        on_line: &mut dyn FnMut(&str),
    ) -> CommandOutput {
        let output = self.run(program, args);
        for line in output.stdout.lines().chain(output.stderr.lines()) {
            on_line(line);
        }
        output
    }
}

/// Metadata for one path, from `symlink_metadata` (links are not followed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathMetadata {
    pub is_symlink: bool,
    pub is_dir: bool,
    pub mode: u32,
    pub uid: u32,
    pub has_posix_acl: bool,
}

/// Filesystem/device presence checks.
pub trait FsProbe: Send + Sync {
    fn is_block_device(&self, path: &str) -> bool;
    fn is_regular_file(&self, path: &str) -> bool;
    /// Byte length of a regular file; `None` when unknown or not a file.
    fn file_size(&self, _path: &str) -> Option<u64> {
        None
    }
    fn path_exists(&self, path: &str) -> bool;
    fn is_mapper_present(&self, name: &str) -> bool;
    /// Resolve a symlink; `None` when it cannot be resolved.
    fn resolve_link(&self, path: &str) -> Option<String>;
    /// Entries of a directory (used for the `/dev` fallback scan).
    fn read_dir(&self, path: &str) -> Vec<String>;
    /// Whether `path` is a directory (follows symlinks).
    fn is_dir(&self, path: &str) -> bool;
    /// Create a directory (mode 0700 on real fs).
    fn create_dir(&self, path: &str) -> Result<(), String>;
    /// Metadata for `path`; `None` when it does not exist or is unknown.
    fn path_metadata(&self, _path: &str) -> Option<PathMetadata> {
        None
    }
}
