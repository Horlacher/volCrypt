//! Shared key-source model for form dialogs.
//!
//! Every dialog that asks for an existing (authorizing) key or a new key
//! renders its choices through this module so options do not drift.

use crate::app::form::{FormField, SOURCE_KEY_FILE, SOURCE_PASSPHRASE};
use crate::picker::Browse;

pub const SOURCE_FIDO2: &str = "fido2";
pub const SOURCE_TPM2: &str = "tpm2";
pub const SOURCE_PKCS11: &str = "pkcs11";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySourceKind {
    Passphrase,
    KeyFile,
    Fido2,
    Tpm2,
    Pkcs11,
}

impl KeySourceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Passphrase => SOURCE_PASSPHRASE,
            Self::KeyFile => SOURCE_KEY_FILE,
            Self::Fido2 => SOURCE_FIDO2,
            Self::Tpm2 => SOURCE_TPM2,
            Self::Pkcs11 => SOURCE_PKCS11,
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            SOURCE_PASSPHRASE => Some(Self::Passphrase),
            SOURCE_KEY_FILE => Some(Self::KeyFile),
            SOURCE_FIDO2 => Some(Self::Fido2),
            SOURCE_TPM2 => Some(Self::Tpm2),
            SOURCE_PKCS11 => Some(Self::Pkcs11),
            _ => None,
        }
    }

    /// LUKS2 token type name used by cryptsetup/systemd, if hardware.
    pub fn token_type(self) -> Option<&'static str> {
        match self {
            Self::Fido2 => Some("systemd-fido2"),
            Self::Tpm2 => Some("systemd-tpm2"),
            Self::Pkcs11 => Some("systemd-pkcs11"),
            Self::Passphrase | Self::KeyFile => None,
        }
    }

    pub fn is_hardware(self) -> bool {
        matches!(self, Self::Fido2 | Self::Tpm2 | Self::Pkcs11)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySourceRole {
    /// Proves the user may act on an existing slot.
    Authorize,
    /// Becomes a new key (or a new token).
    NewKey,
}

#[derive(Debug, Clone, Default)]
pub struct KeySourceCaps {
    pub luks2: bool,
    pub detached_header: bool,
    /// systemd-cryptenroll version, if the tool is present.
    pub cryptenroll: Option<u32>,
    /// Token kinds present in the LUKS header (authorize sources).
    pub header_fido2: bool,
    pub header_tpm2: bool,
    pub header_pkcs11: bool,
    /// systemd token handler directory for cryptsetup (volume-key route).
    pub cryptsetup_token_path: Option<std::path::PathBuf>,
    /// A systemd FIDO2 token handler is available for cryptsetup.
    pub cryptsetup_fido2: bool,
    /// A systemd TPM2 token handler is available for cryptsetup.
    pub cryptsetup_tpm2: bool,
    /// A PKCS#11 token is visible for enrollment.
    pub pkcs11_token: bool,
    /// Token types configured for this volume in crypttab (warnings only).
    pub crypttab_fido2: bool,
    pub crypttab_tpm2: bool,
    pub crypttab_pkcs11: bool,
}

impl KeySourceCaps {
    /// Permissive caps used by tests that only care about form shape.
    pub fn all_supported() -> Self {
        Self {
            luks2: true,
            detached_header: false,
            cryptenroll: Some(256),
            header_fido2: true,
            header_tpm2: true,
            header_pkcs11: true,
            cryptsetup_token_path: Some(std::path::PathBuf::from(
                "/run/current-system/sw/lib/cryptsetup",
            )),
            cryptsetup_fido2: true,
            cryptsetup_tpm2: true,
            pkcs11_token: true,
            crypttab_fido2: false,
            crypttab_tpm2: false,
            crypttab_pkcs11: false,
        }
    }

    pub fn passphrase_only() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizeBackend {
    /// Authorize through `systemd-cryptenroll --unlock-*` (enrollment dialogs).
    Cryptenroll,
    /// cryptsetup accepts `--token-only` directly (e.g. luksAddKey, open --test-passphrase).
    CryptsetupTokenOnly,
    /// Remove a slot via `systemd-cryptenroll --wipe-slot --unlock-*`.
    WipeSlot,
    /// Hardware authorize is intentionally unavailable; the reason is shown.
    Unsupported(&'static str),
    /// No hardware authorize for this dialog.
    None,
}

fn disabled_reason(
    kind: KeySourceKind,
    role: KeySourceRole,
    caps: &KeySourceCaps,
    backend: AuthorizeBackend,
) -> Option<String> {
    if matches!(kind, KeySourceKind::Passphrase | KeySourceKind::KeyFile) {
        return None;
    }
    if !caps.luks2 {
        return Some("Hardware keys need a LUKS2 header.".into());
    }
    match role {
        KeySourceRole::NewKey => {
            if caps.detached_header {
                return Some("Hardware enrollment is not available with a detached header.".into());
            }
            let Some(ver) = caps.cryptenroll else {
                return Some(
                    "systemd-cryptenroll not found or its version could not be read.".into(),
                );
            };
            if ver < 252 {
                return Some(format!(
                    "Hardware enrollment needs systemd 252+ (found {ver})."
                ));
            }
            if kind == KeySourceKind::Pkcs11 && !caps.pkcs11_token {
                return Some("No PKCS#11 token configured for this volume.".into());
            }
            None
        }
        KeySourceRole::Authorize => {
            if caps.detached_header {
                return Some(
                    "Hardware authorization is not available with a detached header.".into(),
                );
            }
            if matches!(kind, KeySourceKind::Pkcs11) {
                return Some("Hardware PKCS#11 authorization is not supported.".into());
            }
            match backend {
                AuthorizeBackend::None => {
                    return Some(
                        "Hardware authorization for this action is not available yet.".into(),
                    );
                }
                AuthorizeBackend::Unsupported(reason) => return Some(reason.to_string()),
                AuthorizeBackend::CryptsetupTokenOnly if caps.cryptsetup_token_path.is_none() => {
                    return Some(
                        "systemd LUKS2 token handler not found (set VOLCRYPT_CRYPTSETUP_TOKEN_PATH)."
                            .into(),
                    );
                }
                _ => {}
            }
            match kind {
                KeySourceKind::Fido2 => {
                    if !caps.header_fido2 {
                        return Some("No FIDO2 token configured for this volume.".into());
                    }
                }
                KeySourceKind::Tpm2 => {
                    if !caps.header_tpm2 {
                        return Some("No TPM2 token configured for this volume.".into());
                    }
                }
                _ => return None,
            }
            match backend {
                AuthorizeBackend::Cryptenroll | AuthorizeBackend::WipeSlot => {
                    let Some(ver) = caps.cryptenroll else {
                        return Some(
                            "systemd-cryptenroll not found or its version could not be read."
                                .into(),
                        );
                    };
                    if ver < 256 {
                        return Some(format!("Hardware keys need systemd 256+ (found {ver})."));
                    }
                    None
                }
                AuthorizeBackend::CryptsetupTokenOnly => {
                    if kind == KeySourceKind::Fido2 && !caps.cryptsetup_fido2 {
                        return Some(
                            "No systemd FIDO2 token handler found (set VOLCRYPT_CRYPTSETUP_TOKEN_PATH)."
                                .into(),
                        );
                    }
                    if kind == KeySourceKind::Tpm2 && !caps.cryptsetup_tpm2 {
                        return Some(
                            "No systemd TPM2 token handler found (set VOLCRYPT_CRYPTSETUP_TOKEN_PATH)."
                                .into(),
                        );
                    }
                    None
                }
                AuthorizeBackend::Unsupported(reason) => Some(reason.to_string()),
                AuthorizeBackend::None => None,
            }
        }
    }
}

pub fn is_key_file_source(value: &str) -> bool {
    value == SOURCE_KEY_FILE
}

pub fn is_hardware_source(value: &str) -> bool {
    matches!(value, SOURCE_FIDO2 | SOURCE_TPM2 | SOURCE_PKCS11)
}

pub fn source_choices_for(
    role: KeySourceRole,
    caps: &KeySourceCaps,
    backend: AuthorizeBackend,
) -> (Vec<String>, Vec<(String, String)>) {
    let kinds = match role {
        KeySourceRole::Authorize => {
            let mut kinds = vec![KeySourceKind::Passphrase, KeySourceKind::KeyFile];
            kinds.push(KeySourceKind::Fido2);
            kinds.push(KeySourceKind::Tpm2);
            kinds
        }
        KeySourceRole::NewKey => {
            let mut kinds = vec![KeySourceKind::Passphrase, KeySourceKind::KeyFile];
            kinds.push(KeySourceKind::Fido2);
            kinds.push(KeySourceKind::Tpm2);
            kinds.push(KeySourceKind::Pkcs11);
            kinds
        }
    };
    let mut choices = Vec::new();
    let mut disabled = Vec::new();
    for kind in kinds {
        let label = kind.label().to_string();
        if let Some(reason) = disabled_reason(kind, role, caps, backend) {
            disabled.push((label.clone(), reason));
        }
        choices.push(label);
    }
    (choices, disabled)
}

pub fn source_choice(
    label: impl Into<String>,
    selected: &str,
    role: KeySourceRole,
    caps: &KeySourceCaps,
    backend: AuthorizeBackend,
) -> FormField {
    let (choices, disabled) = source_choices_for(role, caps, backend);
    let idx = choices
        .iter()
        .position(|choice| choice == selected)
        .unwrap_or(0);
    FormField::choice(label, choices, idx).with_disabled_choices(disabled)
}

fn hardware_note() -> &'static str {
    "Authorize with the hardware token; its PIN/touch prompt runs in the terminal after the TUI temporarily steps aside, never in volCrypt's argv."
}

#[allow(clippy::too_many_arguments)]
pub fn push_key_source(
    fields: &mut Vec<FormField>,
    source_label: &str,
    source: &str,
    pass_label: &str,
    file_label: &str,
    file_browse: Browse,
    browse_start: Option<std::path::PathBuf>,
    include_repeat: bool,
    repeat_label: &str,
    role: KeySourceRole,
    caps: &KeySourceCaps,
    backend: AuthorizeBackend,
    prefix: &str,
) {
    fields.push(source_choice(source_label, source, role, caps, backend));
    match source {
        SOURCE_KEY_FILE => {
            let mut field = FormField::text(file_label, "").with_browse(file_browse);
            if let Some(start) = browse_start {
                field = field.with_browse_start(start);
            }
            fields.push(field);
        }
        SOURCE_FIDO2 => {
            if role == KeySourceRole::Authorize
                && matches!(
                    backend,
                    AuthorizeBackend::Cryptenroll | AuthorizeBackend::WipeSlot
                )
            {
                let dev_label = format!("{prefix}fido2 device");
                let mut dev = FormField::text(dev_label, "auto");
                dev = dev.with_placeholder("/dev/hidrawN or auto");
                fields.push(dev);
            }
        }
        SOURCE_TPM2 => {
            if role == KeySourceRole::Authorize
                && matches!(
                    backend,
                    AuthorizeBackend::Cryptenroll | AuthorizeBackend::WipeSlot
                )
            {
                let dev_label = format!("{prefix}tpm2 device");
                let mut dev = FormField::text(dev_label, "auto");
                dev = dev.with_placeholder("/dev/tpmrmN or auto");
                fields.push(dev);
            }
        }
        _ => {
            // passphrase (and PKCS11 authorize which is disabled)
            fields.push(FormField::secret(pass_label));
            if include_repeat {
                fields.push(FormField::secret(repeat_label));
            }
        }
    }
}

pub fn authorize_note_for(source: &str) -> Option<&'static str> {
    match source {
        SOURCE_FIDO2 | SOURCE_TPM2 => Some(hardware_note()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luks2_caps_offer_hardware_authorize_choices() {
        let caps = KeySourceCaps::all_supported();
        let (choices, disabled) = source_choices_for(
            KeySourceRole::Authorize,
            &caps,
            AuthorizeBackend::CryptsetupTokenOnly,
        );
        assert!(choices.contains(&"passphrase".to_string()));
        assert!(choices.contains(&"key file".to_string()));
        assert!(choices.contains(&"fido2".to_string()));
        assert!(choices.contains(&"tpm2".to_string()));
        // pkcs11 is not an authorize source
        assert!(!choices.contains(&"pkcs11".to_string()));
        assert!(!disabled.iter().any(|(v, _)| v == "fido2"));
        assert!(!disabled.iter().any(|(v, _)| v == "tpm2"));
    }

    #[test]
    fn non_luks2_disables_hardware_choices() {
        let caps = KeySourceCaps {
            luks2: false,
            ..KeySourceCaps::all_supported()
        };
        let (choices, disabled) =
            source_choices_for(KeySourceRole::Authorize, &caps, AuthorizeBackend::WipeSlot);
        assert!(choices.contains(&"passphrase".to_string()));
        assert!(choices.contains(&"key file".to_string()));
        assert!(choices.contains(&"fido2".to_string()));
        assert!(choices.contains(&"tpm2".to_string()));
        let fido2 = disabled.iter().find(|(v, _)| v == "fido2").unwrap();
        assert!(fido2.1.contains("Hardware keys need a LUKS2 header"));
        let tpm2 = disabled.iter().find(|(v, _)| v == "tpm2").unwrap();
        assert!(tpm2.1.contains("Hardware keys need a LUKS2 header"));
    }

    #[test]
    fn luks2_without_header_token_disables_authorize_source() {
        let caps = KeySourceCaps {
            header_fido2: false,
            ..KeySourceCaps::all_supported()
        };
        let (choices, disabled) = source_choices_for(
            KeySourceRole::Authorize,
            &caps,
            AuthorizeBackend::CryptsetupTokenOnly,
        );
        assert!(choices.contains(&"fido2".to_string()));
        let fido2 = disabled.iter().find(|(v, _)| v == "fido2").unwrap();
        assert!(fido2.1.contains("No FIDO2 token configured"));
    }

    #[test]
    fn token_only_authorize_requires_handler() {
        let caps = KeySourceCaps {
            cryptsetup_token_path: None,
            ..KeySourceCaps::all_supported()
        };
        let (_choices, disabled) = source_choices_for(
            KeySourceRole::Authorize,
            &caps,
            AuthorizeBackend::CryptsetupTokenOnly,
        );
        let fido2 = disabled.iter().find(|(v, _)| v == "fido2").unwrap();
        assert!(fido2.1.contains("token handler not found"));
        let tpm2 = disabled.iter().find(|(v, _)| v == "tpm2").unwrap();
        assert!(tpm2.1.contains("token handler not found"));
    }

    #[test]
    fn token_only_authorize_hides_device_field() {
        let caps = KeySourceCaps {
            cryptsetup_token_path: Some(std::path::PathBuf::from("/usr/lib/cryptsetup")),
            ..KeySourceCaps::all_supported()
        };
        let mut fields = Vec::new();
        push_key_source(
            &mut fields,
            "source",
            SOURCE_FIDO2,
            "passphrase",
            "key file",
            Browse::OpenFile,
            None,
            false,
            "repeat",
            KeySourceRole::Authorize,
            &caps,
            AuthorizeBackend::CryptsetupTokenOnly,
            "existing ",
        );
        assert!(
            !fields.iter().any(|f| f.label == "existing fido2 device"),
            "token-only authorize must not show a device field: {:?}",
            fields.iter().map(|f| &f.label).collect::<Vec<_>>()
        );
    }

    #[test]
    fn fido2_authorize_disabled_when_only_tpm2_handler_present() {
        let caps = KeySourceCaps {
            luks2: true,
            cryptsetup_token_path: Some(std::path::PathBuf::from("/usr/lib/cryptsetup")),
            cryptsetup_fido2: false,
            cryptsetup_tpm2: true,
            header_fido2: true,
            header_tpm2: true,
            ..KeySourceCaps::default()
        };
        let (_choices, disabled) = source_choices_for(
            KeySourceRole::Authorize,
            &caps,
            AuthorizeBackend::CryptsetupTokenOnly,
        );
        let fido2 = disabled.iter().find(|(v, _)| v == "fido2").unwrap();
        assert!(fido2.1.contains("No systemd FIDO2 token handler"));
        assert!(!disabled.iter().any(|(v, _)| v == "tpm2"));
    }
}
