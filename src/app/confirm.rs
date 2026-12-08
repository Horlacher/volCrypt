use std::path::PathBuf;

use crate::actions::{FormatOptions, SecretFile};

#[derive(Debug, Clone)]
pub enum ConfirmAction {
    ForceClose {
        mapping: String,
        force: bool,
    },
    RunPlan {
        title: String,
        plan: crate::actions::CommandPlan,
        token: String,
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
    Mount {
        target: String,
    },
    Format {
        options: FormatOptions,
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
            ConfirmAction::RunPlan { token, .. } => token == "remove",
            _ => false,
        }
    }
}
