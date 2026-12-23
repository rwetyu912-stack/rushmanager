# rushmanager

> **Status: Advanced development** — tahap pengembangan lanjut, fitur inti sudah jalan dan terus disempurnakan.

Process manager GUI minimalis untuk Linux, ditulis pakai **Rust** + **egui/eframe**. Data proses diambil langsung dari `/proc` dan `/etc/passwd`, log sistem dari `journalctl` di background thread.

## Fitur

- Daftar proses real-time: PID, user, CPU%, MEM%, state, command
- Ringkasan sistem: total CPU, per-core, RAM, swap, load average, uptime, disk I/O, network RX/TX
- Halaman **Overview**: top 5 CPU/MEM, core usage, log sistem
- Filter live berdasarkan nama command atau user
- Sorting CPU% / MEM% / PID / COMMAND
- Kirim sinyal ke proses terpilih: SIGTERM / SIGKILL dengan konfirmasi
- Renice proses (-20..19)
- Mode tampilan CPU Irix/Solaris
- Tema gelap "night zen", window tanpa dekorasi
- Refresh adaptif (hemat repaint saat idle), interval bisa diatur

## Keybind

Tombol shortcut aktif saat kotak filter tidak fokus:

| Tombol | Aksi |
| --- | --- |
| `C` / `M` / `P` / `N` | Sort CPU% / MEM% / PID / COMMAND |
| `X` | Kirim SIGTERM ke proses terpilih |
| `K` | Kirim SIGKILL ke proses terpilih |
| `R` | Renice proses terpilih |
| `V` | Ganti view Processes / Overview |
| `L` | Toggle log sistem |
| `I` | Toggle mode CPU Irix / Solaris |
| `1` / `2` / `0` | Interval refresh 1s / 2s / pause |
| `Enter` | Buka detail log terpilih (saat log tampil) |
| `Esc` | Clear filter / lepas fokus filter |
| `Q` | Keluar |

## Build & Install

Butuh Rust toolchain dan dependency eframe/egui (Wayland/X11, OpenGL).

```fish
cd ~/rushmanager
cargo build --release
install -Dm755 target/release/rushmanager ~/.local/bin/rushmanager
```

Pakai PKGBUILD (Arch):

```fish
cd ~/rushmanager
makepkg -si
```

## File

- `src/main.rs` — seluruh logika aplikasi
- `.cargo/config.toml` — flag build Linux (`-crt-static` dimatikan untuk proc-macro, `target-cpu=native`)
- `PKGBUILD`, `rushmanager.desktop`, `LICENSE` — packaging Arch & desktop entry
