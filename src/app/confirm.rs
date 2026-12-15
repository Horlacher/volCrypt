use std::path::PathBuf;

use crate::actions::{FormatOptions, SecretFile};
use crate::app::form::SecretBytes;

#[derive(Debug, Clone)]
pub enum ConfirmAction {
    ForceClose {
        mapping: String,
        force: bool,
    },
    RunPlan {
        title: String,
        plan: crate::actions::CommandPlan,
        /// Typed confirmation token; `None` confirms without typing (preview + Enter).
        token: Option<String>,
        secrets: Vec<std::sync::Arc<SecretFile>>,
    },
    CreateCrypttabKeyfile {
        name: String,
        device: String,
        keyslot_device: String,
        keyfile: PathBuf,
        options: Vec<String>,
        original: Option<String>,
        existing_key: PathBuf,
        secrets: Vec<std::sync::Arc<SecretFile>>,
    },
    Wipe {
        device: String,
    },
    RestoreHeader {
        device: String,
        input: PathBuf,
    },
    Format {
        options: FormatOptions,
        passphrase: Option<SecretBytes>,
        target: crate::app::format::FormatTarget,
        /// Size in bytes when a new container file must be created after
        /// confirmation (`File { exists: false }` targets only).
        create_file_size: Option<u64>,
        /// Confirmation token the user must type. `FORMAT` when unguarded,
        /// or the target short name when guard reasons are present.
        expected_token: String,
        /// Guard reasons shown at confirmation time; rechecked before execution.
        guard_reasons: Vec<String>,
    },
    EditLabel {
        plan: crate::actions::CommandPlan,
        form: Box<super::Form>,
    },
}

impl ConfirmAction {
    /// Whether confirming this action can destroy data or lock the user out.
    pub fn is_destructive(&self) -> bool {
        match self {
            ConfirmAction::Wipe { .. }
            | ConfirmAction::RestoreHeader { .. }
            | ConfirmAction::Format { .. } => true,
            // Removing a key slot can lock the user out when it is the wrong one.
            ConfirmAction::RunPlan { token, .. } => token.as_deref() == Some("remove"),
            _ => false,
        }
    }

    /// Whether the user must type a confirmation before the action runs.
    ///
    /// Only actions that can destroy data or lock the user out need a typed
    /// token. Everything else takes no typed input and runs straight from the
    /// confirm screen's Enter key.
    pub fn requires_token(&self) -> bool {
        match self {
            ConfirmAction::ForceClose { mapping, force } => *force || mapping == "__discard__",
            _ => self.is_destructive(),
        }
    }
}
