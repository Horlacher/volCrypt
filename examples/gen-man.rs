use std::io::Result;
use std::path::{Path, PathBuf};

use clap::CommandFactory;
use volcrypt::cli::Cli;

const EXTRA_ROOT_SECTIONS: &str = r#"
.SH FILES
.TP
.I /etc/crypttab
Source-of-truth crypttab table. Use
.B \-\-crypttab
.I PATH
to select an alternate file.
.TP
.I /var/backups/volcrypt
Default root for backups: header images in
.IR headers/ ,
token exports in
.IR tokens/ ,
and crypttab copies in
.IR crypttab/ .
The root can be changed with the
.B backup_dir
setting in
.IR settings.json .
Header backups are written with mode
.BR 0600
inside a
.B 0700
directory.
.SH CRYPTTAB COMPATIBILITY
.I /etc/crypttab
is a convention, not a standard: no GNU or POSIX specification defines it, and
.B cryptsetup
does not read it. systemd, Debian's cryptdisks scripts and initramfs generators
parse it independently with slightly different semantics.
.B volcrypt
parses the common subset: whitespace-separated fields, comma- or
whitespace-separated options, and a key file of
.B -
or
.B none
meaning a passphrase. Only full-line comments are recognized. Duplicate mapping
names keep the first entry. Boot-only options that
.B volcrypt
cannot honor, such as
.BR keyscript= ,
are reported and ignored. Unknown options are reported and not passed to
.BR cryptsetup .
See the project documentation for the complete list.
.SH ENVIRONMENT
.TP
.B CRYPTTAB
Alternate crypttab file when not running as root.
.B \-\-crypttab
takes precedence. When running as root, inherited
.B CRYPTTAB
is ignored; use
.B \-\-crypttab
.IR PATH .
.TP
.B NO_COLOR
If set, disable color output.
.TP
.B PATH
Used to find required system tools. When running as root, inherited
.B PATH
is replaced with verified trusted tool directories.
.SH EXIT STATUS
.TP
.B 0
Success.
.TP
.B non-zero
Failure, including validation or confirmation failures, or a command failure.
With
.BR \-\-json ,
errors are emitted as a JSON object with an
.B error
field where supported.
.SH SAFETY
.B \-\-dry-run
previews mutating commands instead of executing them.
.B format,
.BR remove-key ,
.B wipe,
and
.B restore-header
are destructive. Check the target carefully.
.B format
requires
.BR \-\-yes ;
.B remove-key
requires
.BR \-\-yes ;
removing the last usable key slot additionally requires
.BR \-\-force .
.B wipe
requires
.B \-\-confirm
.IR TOKEN .
.B restore-header
requires
.BR \-\-i-know-this-device ,
.BR \-\-yes
when standard input is not interactive, and a device-path read-back. Other
operations have their own confirmation and safety checks; see the generated
subcommand pages.
.SH EXAMPLES
.EX
sudo volcrypt list
sudo volcrypt inspect cryptroot
sudo volcrypt \-\-dry-run close cryptroot
sudo volcrypt add-key /dev/sda1 \-\-existing-key-file old.key \-\-new-key-file new.key
sudo volcrypt remove-key /dev/sda1 \-\-key-file old.key \-\-key-slot 1 \-\-yes
sudo volcrypt crypttab add data UUID=abcd none luks,discard
sudo volcrypt format /dev/sda1 \-\-benchmark
volcrypt completions bash
.EE
.SH SEE ALSO
.BR volcrypt-list (1),
.BR volcrypt-status (1),
.BR volcrypt-inspect (1),
.BR volcrypt-open (1),
.BR volcrypt-close (1),
.BR volcrypt-add-key (1),
.BR volcrypt-remove-key (1),
.BR volcrypt-wipe (1),
.BR volcrypt-change-key (1),
.BR volcrypt-backup-header (1),
.BR volcrypt-restore-header (1),
.BR volcrypt-crypttab (1),
.BR volcrypt-label (1),
.BR volcrypt-format (1),
.BR volcrypt-benchmark (1),
.BR volcrypt-completions (1),
.BR cryptsetup (8),
.BR crypttab (5),
.BR lsblk (8),
.BR dmsetup (8),
.BR findmnt (8),
.BR mount (8)
"#;

/// Remove trailing whitespace and ensure a single final newline.
fn trim_trailing_whitespace(contents: &str) -> String {
    let mut trimmed = contents
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
        .trim_end()
        .to_owned();
    trimmed.push('\n');
    trimmed
}

/// Render the root and subcommand manual pages into `out_dir`.
fn render_manpages(out_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(out_dir)?;

    let command = Cli::command().display_name("volcrypt");
    clap_mangen::generate_to(command, out_dir)?;

    for entry in std::fs::read_dir(out_dir)? {
        let path = entry?.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("1") {
            continue;
        }

        let rendered = std::fs::read_to_string(&path)?;
        std::fs::write(&path, trim_trailing_whitespace(&rendered))?;
    }

    let root_page = out_dir.join("volcrypt.1");
    let mut rendered = std::fs::read_to_string(&root_page)?;
    rendered.push_str(EXTRA_ROOT_SECTIONS);
    std::fs::write(root_page, trim_trailing_whitespace(&rendered))?;

    Ok(())
}

fn main() -> Result<()> {
    let out_dir = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("man/man1"));
    render_manpages(&out_dir)
}
