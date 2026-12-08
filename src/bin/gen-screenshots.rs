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
                subsystem: None,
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
            format: volcrypt::model::VolumeFormat::Luks2,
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
            warnings: Vec::new(),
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
                subsystem: None,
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
            format: volcrypt::model::VolumeFormat::Luks2,
            uid: Some("aaaa-bbbb-cccc".into()),
            backing: None,
            fs: None,
            mounts: Vec::new(),
            lvm: Default::default(),
            warnings: Vec::new(),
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

#[derive(Clone, Copy, PartialEq, Eq)]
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

// One terminal cell in SVG user units. Text runs are forced onto this grid
// with textLength, and box-drawing characters are drawn as rectangles, so the
// table borders line up regardless of the viewer's font.
const CELL_W: f64 = 9.0;
const CELL_H: f64 = 18.0;
const FONT_SIZE: f64 = 14.0;
const BASELINE: f64 = 14.0;

fn single_char(symbol: &str) -> Option<char> {
    let mut chars = symbol.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) => Some(c),
        _ => None,
    }
}

/// Line segments of a box-drawing character, in cell-relative directions.
#[derive(Clone, Copy, Default)]
struct LineDirs {
    left: bool,
    right: bool,
    up: bool,
    down: bool,
    heavy: bool,
}

fn box_dirs(c: char) -> Option<LineDirs> {
    let light = |left, right, up, down| {
        Some(LineDirs {
            left,
            right,
            up,
            down,
            heavy: false,
        })
    };
    let heavy = |left, right, up, down| {
        Some(LineDirs {
            left,
            right,
            up,
            down,
            heavy: true,
        })
    };
    match c {
        // light
        '─' | '┄' | '┈' | '╌' | '╍' => light(true, true, false, false),
        '│' | '┆' | '┊' | '╎' | '╏' => light(false, false, true, true),
        '┌' => light(false, true, false, true),
        '┐' => light(true, false, false, true),
        '└' => light(false, true, true, false),
        '┘' => light(true, false, true, false),
        '├' => light(false, true, true, true),
        '┤' => light(true, false, true, true),
        '┬' => light(true, true, false, true),
        '┴' => light(true, true, true, false),
        '┼' => light(true, true, true, true),
        // rounded
        '╭' => light(false, true, false, true),
        '╮' => light(true, false, false, true),
        '╰' => light(false, true, true, false),
        '╯' => light(true, false, true, false),
        // heavy
        '━' => heavy(true, true, false, false),
        '┃' => heavy(false, false, true, true),
        '┏' => heavy(false, true, false, true),
        '┓' => heavy(true, false, false, true),
        '┗' => heavy(false, true, true, false),
        '┛' => heavy(true, false, true, false),
        '┣' => heavy(false, true, true, true),
        '┫' => heavy(true, false, true, true),
        '┳' => heavy(true, true, false, true),
        '┻' => heavy(true, true, true, false),
        '╋' => heavy(true, true, true, true),
        // double (drawn as single lines so they stay straight)
        '═' => light(true, true, false, false),
        '║' => light(false, false, true, true),
        '╔' => light(false, true, false, true),
        '╗' => light(true, false, false, true),
        '╚' => light(false, true, true, false),
        '╝' => light(true, false, true, false),
        '╠' => light(false, true, true, true),
        '╣' => light(true, false, true, true),
        '╦' => light(true, true, false, true),
        '╩' => light(true, true, true, false),
        '╬' => light(true, true, true, true),
        // half lines
        '╴' => light(true, false, false, false),
        '╵' => light(false, false, true, false),
        '╶' => light(false, true, false, false),
        '╷' => light(false, false, false, true),
        '╸' => heavy(true, false, false, false),
        '╹' => heavy(false, false, true, false),
        '╺' => heavy(false, true, false, false),
        '╻' => heavy(false, false, false, true),
        _ => None,
    }
}

/// Block-element coverage: (x, y, width, height, opacity) in cell fractions.
fn block_shape(c: char) -> Option<(f64, f64, f64, f64, f64)> {
    match c {
        '█' => Some((0.0, 0.0, 1.0, 1.0, 1.0)),
        '▀' => Some((0.0, 0.0, 1.0, 0.5, 1.0)),
        '▄' => Some((0.0, 0.5, 1.0, 0.5, 1.0)),
        '▌' => Some((0.0, 0.0, 0.5, 1.0, 1.0)),
        '▐' => Some((0.5, 0.0, 0.5, 1.0, 1.0)),
        '░' => Some((0.0, 0.0, 1.0, 1.0, 0.25)),
        '▒' => Some((0.0, 0.0, 1.0, 1.0, 0.45)),
        '▓' => Some((0.0, 0.0, 1.0, 1.0, 0.7)),
        _ => None,
    }
}

fn is_shape_char(c: char) -> bool {
    box_dirs(c).is_some() || block_shape(c).is_some()
}

fn push_rect(out: &mut String, x: f64, y: f64, w: f64, h: f64, color: Rgb, opacity: f64) {
    let alpha = if opacity < 1.0 {
        format!(" fill-opacity='{opacity:.2}'")
    } else {
        String::new()
    };
    out.push_str(&format!(
        "<rect x='{x:.2}' y='{y:.2}' width='{w:.2}' height='{h:.2}' fill='rgb({},{},{})'{alpha}/>\n",
        color.0, color.1, color.2
    ));
}

/// Draw box/block characters as geometry. Returns false for ordinary glyphs.
fn draw_shape(out: &mut String, x: u16, y: u16, c: char, color: Rgb) -> bool {
    let x0 = f64::from(x) * CELL_W;
    let y0 = f64::from(y) * CELL_H;
    if let Some((fx, fy, fw, fh, opacity)) = block_shape(c) {
        push_rect(
            out,
            x0 + fx * CELL_W,
            y0 + fy * CELL_H,
            fw * CELL_W,
            fh * CELL_H,
            color,
            opacity,
        );
        return true;
    }
    let Some(dirs) = box_dirs(c) else {
        return false;
    };
    let cx = x0 + CELL_W / 2.0;
    let cy = y0 + CELL_H / 2.0;
    let thickness = if dirs.heavy { 2.6 } else { 1.5 };
    let half = thickness / 2.0;
    if dirs.left {
        push_rect(out, x0, cy - half, cx + half - x0, thickness, color, 1.0);
    }
    if dirs.right {
        push_rect(
            out,
            cx - half,
            cy - half,
            x0 + CELL_W - (cx - half),
            thickness,
            color,
            1.0,
        );
    }
    if dirs.up {
        push_rect(out, cx - half, y0, thickness, cy + half - y0, color, 1.0);
    }
    if dirs.down {
        push_rect(
            out,
            cx - half,
            cy - half,
            thickness,
            y0 + CELL_H - (cy - half),
            color,
            1.0,
        );
    }
    true
}

fn buffer_to_svg(buf: &ratatui::buffer::Buffer) -> String {
    let area = buf.area;
    let width = f64::from(area.width) * CELL_W;
    let height = f64::from(area.height) * CELL_H;
    let mut out = String::new();
    out.push_str(&format!(
        "<svg xmlns='http://www.w3.org/2000/svg' width='{width}' height='{height}' viewBox='0 0 {width} {height}'>\n"
    ));
    out.push_str("<rect width='100%' height='100%' fill='rgb(30,30,30)'/>\n");
    out.push_str(&format!(
        "<g font-family='DejaVu Sans Mono, monospace' font-size='{FONT_SIZE}'>\n"
    ));

    // Background rectangles per cell (only non-default).
    for y in 0..area.height {
        for x in 0..area.width {
            let cell = &buf[(x, y)];
            let (_fg, bg) = cell_colors(cell);
            if bg.0 != 30 || bg.1 != 30 || bg.2 != 30 {
                out.push_str(&format!(
                    "<rect x='{:.2}' y='{:.2}' width='{CELL_W}' height='{CELL_H}' fill='rgb({},{},{})'/>\n",
                    f64::from(x) * CELL_W,
                    f64::from(y) * CELL_H,
                    bg.0,
                    bg.1,
                    bg.2
                ));
            }
        }
    }

    // Foreground: box/block characters as geometry, everything else as text
    // runs pinned to the cell grid.
    for y in 0..area.height {
        let mut x = 0u16;
        while x < area.width {
            let cell = &buf[(x, y)];
            let (fg, bg) = cell_colors(cell);
            let style = cell.modifier;
            let symbol = cell.symbol();

            if let Some(c) = single_char(symbol) {
                if draw_shape(&mut out, x, y, c, fg) {
                    x += 1;
                    continue;
                }
            }
            if symbol == " " {
                x += 1;
                continue;
            }

            let start = x;
            let mut text = String::new();
            while x < area.width {
                let next = &buf[(x, y)];
                let (nfg, nbg) = cell_colors(next);
                if nfg != fg || nbg != bg || next.modifier != style {
                    break;
                }
                let next_symbol = next.symbol();
                if single_char(next_symbol).is_some_and(is_shape_char) {
                    break;
                }
                text.push_str(next_symbol);
                x += 1;
            }

            let trimmed = text.trim_end();
            if trimmed.is_empty() {
                continue;
            }
            let trimmed_cells = text.chars().count() - trimmed.chars().count();
            let cells = usize::from(x - start) - trimmed_cells;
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
                "<text x='{:.2}' y='{:.2}' fill='rgb({},{},{})'{weight}{opacity} textLength='{:.2}' lengthAdjust='spacingAndGlyphs' xml:space='preserve'>{}</text>\n",
                f64::from(start) * CELL_W,
                f64::from(y) * CELL_H + BASELINE,
                fg.0,
                fg.1,
                fg.2,
                cells as f64 * CELL_W,
                xml_escape(trimmed)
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
        report: Box::new(report),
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
