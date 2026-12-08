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
}
