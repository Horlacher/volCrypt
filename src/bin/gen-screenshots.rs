use std::fs;
use std::path::{Path, PathBuf};

use ratatui::backend::TestBackend;
use ratatui::style::{Color, Modifier};
use ratatui::Terminal;

use volcrypt::app::{App, Form, FormPurpose, Screen};
use volcrypt::gather::Context;
use volcrypt::model::{
    Device, DeviceSource, DfUsage, FsInfo, HeaderProbe, InspectReport, KeySlot, LuksHeader,
    MountPoint, OpenState,
};
use volcrypt::testkit::{FakeFs, MockRunner};

fn empty_context<'a>(runner: &'a MockRunner, fs: &'a FakeFs, dir: &Path) -> Context<'a> {
    let path = dir.join("crypttab");
    fs::write(
        &path,
        "data UUID=1111-2222 /etc/keys/data.key luks,discard\nbackup /dev/sdb1 none luks\n",
    )
    .unwrap();
    Context::new(runner, fs).with_crypttab(path)
}

fn sample_devices() -> Vec<Device> {
    vec![
        Device {
            key: "data".into(),
            name: "data".into(),
            source: DeviceSource::Crypttab("data".into()),
            container: Some("/dev/disk/by-uuid/1111-2222".into()),
            device_path: Some("/dev/sda1".into()),
            crypttab: Some(volcrypt::model::CrypttabEntry {
                name: "data".into(),
                device: "UUID=1111-2222".into(),
                keyfile: "/etc/keys/data.key".into(),
                options: vec!["luks".into(), "discard".into()],
            }),
            mapper: Some("data".into()),
            open: OpenState::Opened,
            header: HeaderProbe::Valid(LuksHeader {
                version: 2,
                uuid: "1111-2222-3333-4444".into(),
                label: Some("data".into()),
                cipher: Some("aes-xts-plain64".into()),
                key_size: Some("512 bits".into()),
                pbkdf: Some("argon2id".into()),
                keyslots: vec![
                    KeySlot {
                        id: 0,
                        kind: "luks2".into(),
                        enabled: true,
                        pbkdf: Some("argon2id".into()),
                        iterations: None,
                        memory_kib: Some(1048576),
                        threads: Some(4),
                    },
                    KeySlot {
                        id: 1,
                        kind: "luks2".into(),
                        enabled: true,
                        pbkdf: Some("argon2id".into()),
                        iterations: None,
                        memory_kib: Some(524288),
                        threads: Some(4),
                    },
                ],
                tokens: Vec::new(),
            }),
            uid: Some("1111-2222-3333-4444".into()),
            backing: None,
            fs: Some(FsInfo {
                fstype: "ext4".into(),
                label: Some("data".into()),
                uuid: Some("fs-uuid".into()),
            }),
            mounts: vec![MountPoint {
                target: "/mnt/data".into(),
                source: "/dev/mapper/data".into(),
                fstype: Some("ext4".into()),
                options: Some("rw,relatime".into()),
                label: Some("data".into()),
                df: Some(DfUsage {
                    size: "500G".into(),
                    used: "120G".into(),
                    avail: "355G".into(),
                    percent: "26%".into(),
                }),
            }],
            lvm: Default::default(),
        },
        Device {
            key: "backup".into(),
            name: "backup".into(),
            source: DeviceSource::Crypttab("backup".into()),
            container: Some("/dev/sdb1".into()),
            device_path: Some("/dev/sdb1".into()),
            crypttab: Some(volcrypt::model::CrypttabEntry {
                name: "backup".into(),
                device: "/dev/sdb1".into(),
                keyfile: "none".into(),
                options: vec!["luks".into()],
            }),
            mapper: None,
            open: OpenState::Closed,
            header: HeaderProbe::Valid(LuksHeader {
                version: 2,
                uuid: "aaaa-bbbb-cccc".into(),
                label: None,
                cipher: Some("aes-xts-plain64".into()),
                key_size: Some("512 bits".into()),
                pbkdf: Some("argon2id".into()),
                keyslots: vec![KeySlot {
                    id: 0,
                    kind: "luks2".into(),
                    enabled: true,
                    pbkdf: Some("argon2id".into()),
                    iterations: None,
                    memory_kib: Some(1048576),
                    threads: Some(4),
                }],
                tokens: Vec::new(),
            }),
            uid: Some("aaaa-bbbb-cccc".into()),
            backing: None,
            fs: None,
            mounts: Vec::new(),
            lvm: Default::default(),
        },
    ]
}

fn render_screen(app: &App, width: u16, height: u16) -> ratatui::buffer::Buffer {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal
        .draw(|frame| volcrypt::render::render(frame, app))
        .unwrap();
    terminal.backend().buffer().clone()
}

#[derive(Clone, Copy)]
struct Rgb(u8, u8, u8);

fn color_to_rgb(color: Color, fg: bool) -> Rgb {
    match color {
        Color::Reset => {
            if fg {
                Rgb(0xd4, 0xd4, 0xd4)
            } else {
                Rgb(0x1e, 0x1e, 0x1e)
            }
        }
        Color::Black => Rgb(0x1e, 0x1e, 0x1e),
        Color::Red => Rgb(0xf4, 0x47, 0x47),
        Color::Green => Rgb(0x6a, 0x99, 0x55),
        Color::Yellow => Rgb(0xd7, 0xba, 0x7d),
        Color::Blue => Rgb(0x56, 0x9c, 0xd6),
        Color::Magenta => Rgb(0xc5, 0x86, 0xc0),
        Color::Cyan => Rgb(0x4e, 0xc9, 0xb0),
        Color::Gray => Rgb(0xcc, 0xcc, 0xcc),
        Color::DarkGray => Rgb(0x80, 0x80, 0x80),
        Color::LightRed => Rgb(0xf4, 0x87, 0x71),
        Color::LightGreen => Rgb(0xb5, 0xce, 0xa8),
        Color::LightYellow => Rgb(0xdc, 0xdc, 0xaa),
        Color::LightBlue => Rgb(0x9c, 0xdc, 0xfe),
        Color::LightMagenta => Rgb(0xd7, 0xa0, 0xd7),
        Color::LightCyan => Rgb(0x9c, 0xdc, 0xfe),
        Color::White => Rgb(0xff, 0xff, 0xff),
        Color::Rgb(r, g, b) => Rgb(r, g, b),
        _ => {
            if fg {
                Rgb(0xd4, 0xd4, 0xd4)
            } else {
                Rgb(0x1e, 0x1e, 0x1e)
            }
        }
    }
}

fn cell_colors(cell: &ratatui::buffer::Cell) -> (Rgb, Rgb) {
    let mut fg = color_to_rgb(cell.fg, true);
    let mut bg = color_to_rgb(cell.bg, false);
    if cell.modifier.contains(Modifier::REVERSED) {
        std::mem::swap(&mut fg, &mut bg);
    }
    if cell.modifier.contains(Modifier::DIM) {
        fg = Rgb(fg.0 / 2 + 40, fg.1 / 2 + 40, fg.2 / 2 + 40);
    }
    if cell.modifier.contains(Modifier::BOLD) {
        fg = Rgb(
            fg.0.saturating_add(30),
            fg.1.saturating_add(30),
            fg.2.saturating_add(30),
        );
    }
    (fg, bg)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn buffer_to_svg(buf: &ratatui::buffer::Buffer) -> String {
    let area = buf.area;
    let cell_w = 9;
    let cell_h = 18;
    let width = area.width as usize * cell_w;
    let height = area.height as usize * cell_h;
    let mut out = String::new();
    out.push_str(&format!(
        "<svg xmlns='http://www.w3.org/2000/svg' width='{width}' height='{height}' viewBox='0 0 {width} {height}'>\n"
    ));
    out.push_str(&format!(
        "<rect width='100%' height='100%' fill='rgb(30,30,30)'/>\n"
    ));
    out.push_str("<g font-family='DejaVu Sans Mono, monospace' font-size='14'>\n");

    // Background rectangles per cell (only non-default).
    for y in 0..area.height {
        for x in 0..area.width {
            let cell = &buf[(x, y)];
            let (_fg, bg) = cell_colors(cell);
            if bg.0 != 30 || bg.1 != 30 || bg.2 != 30 {
                out.push_str(&format!(
                    "<rect x='{}' y='{}' width='{cell_w}' height='{cell_h}' fill='rgb({},{},{})'/>\n",
                    x as usize * cell_w,
                    y as usize * cell_h,
                    bg.0,
                    bg.1,
                    bg.2
                ));
            }
        }
    }

    // Text runs.
    for y in 0..area.height {
        let mut x = 0u16;
        while x < area.width {
            let cell = &buf[(x, y)];
            let sym = cell.symbol();
            if sym == " " {
                x += 1;
                continue;
            }
            let (fg, _bg) = cell_colors(cell);
            let style = cell.modifier;
            let mut text = String::new();
            let start_x = x;
            // Coalesce same-style run.
            loop {
                let c = &buf[(x, y)];
                let (cfg, _cbg) = cell_colors(c);
                if cfg.0 != fg.0 || cfg.1 != fg.1 || cfg.2 != fg.2 || c.modifier != style {
                    break;
                }
                let s = c.symbol();
                text.push_str(s);
                x += 1;
                if x >= area.width {
                    break;
                }
                // stop coalescing at spaces followed by different style? keep simple
                if s == " " {
                    // peek ahead: if next is also space with same style keep going, else break
                    if x < area.width {
                        let next = &buf[(x, y)];
                        let (nfg, _) = cell_colors(next);
                        if nfg.0 == fg.0
                            && nfg.1 == fg.1
                            && nfg.2 == fg.2
                            && next.modifier == style
                            && next.symbol() == " "
                        {
                            continue;
                        }
                        // include trailing spaces? trim end
                    }
                }
            }
            let trimmed = text.trim_end_matches(' ').to_string();
            if trimmed.is_empty() {
                continue;
            }
            let weight = if style.contains(Modifier::BOLD) {
                " font-weight='bold'"
            } else {
                ""
            };
            let opacity = if style.contains(Modifier::DIM) {
                " opacity='0.75'"
            } else {
                ""
            };
            out.push_str(&format!(
                "<text x='{}' y='{}' fill='rgb({},{},{})'{weight}{opacity} xml:space='preserve'>{}</text>\n",
                start_x as usize * cell_w,
                y as usize * cell_h + 14,
                fg.0,
                fg.1,
                fg.2,
                xml_escape(&trimmed)
            ));
        }
    }

    out.push_str("</g>\n</svg>\n");
    out
}

fn write_svg(path: &Path, buf: &ratatui::buffer::Buffer) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, buffer_to_svg(buf))
}

fn main() {
    let out_dir = PathBuf::from(
        std::env::args()
            .nth(1)
            .unwrap_or_else(|| "docs/media".into()),
    );
    fs::create_dir_all(&out_dir).expect("create output dir");

    let dir = std::env::temp_dir().join(format!("volcrypt-screenshots-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let runner = MockRunner::new();
    let fs_fake = FakeFs::new()
        .with_block("/dev/sda1")
        .with_block("/dev/sdb1")
        .with_exists("/etc/keys/data.key");
    let ctx = empty_context(&runner, &fs_fake, &dir);
    let mut app = App::new(&ctx);
    app.devices = sample_devices();

    // 1. Main table
    let buf = render_screen(&app, 140, 36);
    write_svg(&out_dir.join("main.svg"), &buf).unwrap();
    println!("wrote {}", out_dir.join("main.svg").display());

    // 2. Inspect panel (opened device)
    let report = InspectReport {
        device: app.devices[0].clone(),
        keyfile: None,
        open_mode: None,
        fstab: vec![volcrypt::model::FstabRef {
            spec: "UUID=fs-uuid".into(),
            target: "/mnt/data".into(),
            fstype: "ext4".into(),
            options: "defaults".into(),
        }],
    };
    app.screen = Screen::Inspect {
        report,
        scroll: 0,
        fstab_selected: 0,
    };
    let buf = render_screen(&app, 140, 36);
    write_svg(&out_dir.join("inspect.svg"), &buf).unwrap();
    println!("wrote {}", out_dir.join("inspect.svg").display());

    // 3. Key dialog showing source selector (relevant feature)
    let mut form = Form {
        title: "Remove key".into(),
        fields: Vec::new(),
        focus: 0,
        purpose: FormPurpose::RemoveKey {
            device: "/dev/sda1".into(),
            slot: 1,
        },
        error: None,
        note: None,
        cursor: 0,
        picker: None,
    };
    volcrypt::app::sync_key_form(&mut form);
    app.screen = Screen::Form(form);
    let buf = render_screen(&app, 140, 36);
    write_svg(&out_dir.join("key-dialog.svg"), &buf).unwrap();
    println!("wrote {}", out_dir.join("key-dialog.svg").display());

    // 4. Add-key dialog with mixed sources selected
    let mut form = Form {
        title: "Add key".into(),
        fields: Vec::new(),
        focus: 0,
        purpose: FormPurpose::AddKey {
            device: "/dev/sda1".into(),
        },
        error: None,
        note: None,
        cursor: 0,
        picker: None,
    };
    volcrypt::app::sync_key_form(&mut form);
    if let Some(field) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "existing source")
    {
        field.value = "passphrase".into();
    }
    if let Some(field) = form.fields.iter_mut().find(|f| f.label == "new source") {
        field.value = "key file".into();
    }
    volcrypt::app::sync_key_form(&mut form);
    // Fill example values for readability.
    if let Some(field) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "existing passphrase")
    {
        field.value = "hunter2".into();
    }
    if let Some(field) = form
        .fields
        .iter_mut()
        .find(|f| f.label == "new key file path")
    {
        field.value = "/etc/keys/data.key".into();
    }
    app.screen = Screen::Form(form);
    let buf = render_screen(&app, 140, 36);
    write_svg(&out_dir.join("add-key-dialog.svg"), &buf).unwrap();
    println!("wrote {}", out_dir.join("add-key-dialog.svg").display());

    // 5. Help
    app.screen = Screen::Help { scroll: 0 };
    let buf = render_screen(&app, 140, 36);
    write_svg(&out_dir.join("help.svg"), &buf).unwrap();
    println!("wrote {}", out_dir.join("help.svg").display());

    // 6. Settings
    app.screen = Screen::Settings { selected: 0 };
    let buf = render_screen(&app, 140, 36);
    write_svg(&out_dir.join("settings.svg"), &buf).unwrap();
    println!("wrote {}", out_dir.join("settings.svg").display());

    let _ = fs::remove_dir_all(&dir);
    println!("done");
}
