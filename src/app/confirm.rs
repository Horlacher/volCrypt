use std::path::PathBuf;

use crate::actions::{FormatOptions, SecretFile};
use crate::app::form::SecretBytes;

#[derive(Debug, Clone)]
pub enum AddKeyAuthorize {
    KeyFile(PathBuf),
    Token(crate::actions::TokenAuthorize),
}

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
        /// Device the plan mutates, for targeted inspect-cache invalidation.
        device: Option<String>,
        secrets: Vec<std::sync::Arc<SecretFile>>,
    },
    /// Like `RunPlan`, but creates a random keyfile at `keyfile` first.
    RunPlanWithKeyfile {
        title: String,
        plan: crate::actions::CommandPlan,
        token: Option<String>,
        device: Option<String>,
        secrets: Vec<std::sync::Arc<SecretFile>>,
        keyfile: PathBuf,
    },
    CreateCrypttabKeyfile {
        name: String,
        device: String,
        keyslot_device: String,
        keyfile: PathBuf,
        options: Vec<String>,
        original: Option<String>,
        authorize: AddKeyAuthorize,
        secrets: Vec<std::sync::Arc<SecretFile>>,
        header: crate::actions::HeaderSource,
    },
    Wipe {
        device: String,
        header: crate::actions::HeaderSource,
    },
    RestoreHeader {
        device: String,
        input: PathBuf,
        header: crate::actions::HeaderSource,
    },
    RepairHeader {
        device: String,
        backup: PathBuf,
        header: crate::actions::HeaderSource,
    },
    ConvertToLuks2 {
        device: String,
        backup: PathBuf,
        key_file: PathBuf,
        secrets: Vec<std::sync::Arc<SecretFile>>,
        entry: Option<crate::model::CrypttabEntry>,
        header: crate::actions::HeaderSource,
    },
    ConvertKeyPbkdf {
        device: String,
        slot: u32,
        backup: PathBuf,
        pbkdf: crate::actions::KeySlotPbkdf,
        key_file: PathBuf,
        secrets: Vec<std::sync::Arc<SecretFile>>,
        token: String,
        header: crate::actions::HeaderSource,
    },

    ChangePassphrase {
        device: String,
        slots: Vec<u32>,
        old_key_file: PathBuf,
        new_passphrase: SecretBytes,
        secrets: Vec<std::sync::Arc<SecretFile>>,
        header: crate::actions::HeaderSource,
    },
    RemoveUnlockPath {
        device: String,
        slots: Vec<u32>,
        token_ids: Vec<u32>,
        backup: PathBuf,
        exports: Vec<(u32, PathBuf)>,
        unlock: crate::actions::enroll::UnlockSource,
        secrets: Vec<std::sync::Arc<SecretFile>>,
        header: crate::actions::HeaderSource,
        /// Typed confirmation token shown/required on the confirm screen.
        token: String,
    },
    EnrollToken {
        device: String,
        probe_target: String,
        options: crate::actions::enroll::HardwareEnrollOptions,
        unlock: crate::actions::enroll::UnlockSource,
        existing_key_secret: Option<std::sync::Arc<SecretFile>>,
        credential: Option<std::sync::Arc<crate::actions::SecretCredentialDir>>,
        crypttab_entry: Option<String>,
        crypttab_entry_hint: Option<String>,
        crypttab_token_additions: Vec<String>,
        /// Optional old slot to wipe after the new token is verified (ChangeKey flow).
        wipe_slot_after: Option<u32>,
    },
    WipeSlotAfterEnroll {
        device: String,
        probe_target: String,
        slot: u32,
        unlock: crate::actions::enroll::UnlockSource,
        backup: PathBuf,
        secrets: Vec<std::sync::Arc<crate::actions::SecretFile>>,
        token_ids: Vec<u32>,
        exports: Vec<(u32, PathBuf)>,
        crypttab_entry_hint: Option<String>,
        crypttab_token_additions: Vec<String>,
    },
    Format {
        options: FormatOptions,
        passphrase: Option<SecretBytes>,
        target: crate::app::format::FormatTarget,
        /// Size in bytes when a new container file must be created after
        /// confirmation (`File { exists: false }` targets only).
        create_file_size: Option<u64>,
        /// Confirmation token the user must type: `Some("FORMAT")` when
        /// unguarded, the target short name when guard reasons are present,
        /// or `None` when creating a new container file (nothing is
        /// overwritten, so a simple Enter confirmation is enough).
        expected_token: Option<String>,
        /// Guard reasons shown at confirmation time; rechecked before execution.
        guard_reasons: Vec<String>,
    },
    EditLabel {
        plan: crate::actions::CommandPlan,
        form: Box<super::Form>,
    },
    /// Busy-unmount fallback: type `lazy` or `force`.
    Unmount {
        target: String,
        /// Device whose inspect report the unmount changes, when known.
        device_key: Option<String>,
    },
}

impl ConfirmAction {
    /// Whether confirming this action can destroy data or lock the user out.
    pub fn is_destructive(&self) -> bool {
        match self {
            ConfirmAction::Wipe { .. }
            | ConfirmAction::RestoreHeader { .. }
            | ConfirmAction::RepairHeader { .. } => true,
            ConfirmAction::ConvertToLuks2 { .. } => true,
            ConfirmAction::ConvertKeyPbkdf { .. } => true,
            ConfirmAction::RemoveUnlockPath { .. } => true,
            ConfirmAction::WipeSlotAfterEnroll { .. } => true,
            // Formatting an existing target destroys it; creating a new
            // container file (no token) overwrites nothing.
            ConfirmAction::Format { expected_token, .. } => expected_token.is_some(),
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
            ConfirmAction::Unmount { .. } => true,
            _ => self.is_destructive(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn remove_unlock_path_is_destructive_and_requires_token() {
        let action = ConfirmAction::RemoveUnlockPath {
            device: "/dev/sda1".into(),
            slots: vec![1],
            token_ids: vec![0],
            backup: PathBuf::from("/tmp/bak"),
            exports: vec![(0, PathBuf::from("/tmp/tok.json"))],
            unlock: crate::actions::enroll::UnlockSource::KeyFile(PathBuf::from("/tmp/key")),
            secrets: Vec::new(),
            header: crate::actions::HeaderSource::default(),
            token: "remove".into(),
        };
        assert!(action.is_destructive());
        assert!(action.requires_token());
    }
}
