<div align="center">

<img src="res/public/Throne.png" width="128" alt="ShaNN logo">

# ShaNN

**Linux Qt 6 desktop proxy client, powered by [patterniha/Xray-core](https://github.com/patterniha/Xray-core)**

[![Release](https://img.shields.io/github/v/release/copmike/ShaNN?style=flat-square&label=release&color=2F80ED)](https://github.com/copmike/ShaNN/releases/latest)
[![License](https://img.shields.io/github/license/copmike/ShaNN?style=flat-square&color=6E7781)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux%20%2F%20Arch%20%2F%20Wayland-1793D1?style=flat-square&logo=archlinux&logoColor=white)](#installation)

</div>

**ShaNN** is a Linux-focused fork of the [Throne](https://github.com/throneproj/Throne) project, redesigned around [`patterniha/Xray-core`](https://github.com/patterniha/Xray-core) with first-class **Arch Linux**, **Wayland**, and **Hyprland** support.

> **Fork Notice:** ShaNN is a modified version of [Throne](https://github.com/throneproj/Throne) (forked from Throne 1.4.7 in December 2026) and is distributed under the same [GNU General Public License v3.0 or later](LICENSE). Please report ShaNN issues in this repository rather than upstream Throne.

## Key Differences from Upstream Throne

- **Single Xray-core backend**: Powered exclusively by [`patterniha/Xray-core`](https://github.com/patterniha/Xray-core) (sing-box removed).
- **Native Hysteria 2**: Built-in Hysteria 2 support including Gecko obfuscation.
- **Custom Xray configs & inspection**: Full custom Xray JSON configs automatically wire into ShaNN's local inbounds and TUN DNS, and the **Inspect Xray Config** dialog lets you inspect the exact final JSON sent to `ShaNNCore`.
- **Linux / Wayland / Hyprland first**:
  - Native Wayland support (`QT_QPA_PLATFORM="wayland;xcb"`), `shann` Wayland `app_id`, CLI quick-switcher popups (`--profiles`, `--mode`, `--routing`), and optional Hyprland Lua window rules (`/usr/share/doc/shann/hyprland.lua`, with a legacy `.conf` reference).
  - Live theme watching (including Omarchy `colors.toml` palettes) with dynamic monochrome tray icon tinting.
  - Wayland screen QR scanning via `xdg-desktop-portal` with `grim` fallback, and single-prompt `pkexec` elevation for TUN mode / kill switch.
  - Arch Linux `.pkg.tar.zst` packaging and `PKGBUILD`.
- **Streamlined UI & codebase**: Custom-painted structured LogView, Tokyo Night palette & flat sheep icon set, and removal of Windows/macOS, Clash import, headless/remote API, IP scanner, bundled SQLite, and auto-updater code.

## Supported Protocols

- VLESS (including XHTTP / XDRIVE / REALITY)
- VMess
- Trojan
- Shadowsocks
- Hysteria 2 (with Gecko obfuscation)
- WireGuard
- SOCKS / HTTP(S)
- Direct
- Custom Outbound (Xray JSON)
- Custom Full Config (Xray JSON)
- Proxy Chains
- Extra Core

## Installation

### Arch Linux (Prebuilt Package)

Download the latest `.pkg.tar.zst` package from [GitHub Releases](https://github.com/copmike/ShaNN/releases) and install it with `pacman`:

```bash
sudo pacman -U shann-*.pkg.tar.zst
```

### Arch Linux (`PKGBUILD`)

You can also build and install using the included [`dist/aur/PKGBUILD`](dist/aur/PKGBUILD) from a local checkout:

```bash
git clone https://github.com/copmike/ShaNN.git
cd ShaNN/dist/aur
makepkg -si
```

### Build from Source (Linux)

**Build dependencies (Arch Linux):**

```bash
sudo pacman -S --needed base-devel cmake ninja git go protobuf qt6-base qt6-tools qt6-wayland sqlite vulkan-headers
```

**Optional runtime packages:**
- `polkit` — grant root privileges to `ShaNNCore` for TUN mode and kill switch
- `glib2` — system proxy integration via `gsettings`
- `xdg-desktop-portal` / `grim` — Wayland screen QR capture

**Build & install:**

```bash
make
sudo make install
```

To produce an Arch `.pkg.tar.zst` package from a local build:

```bash
make arch-pkg
```

### Hyprland / Omarchy Quick Switcher & Keybindings

ShaNN never modifies your Hyprland config automatically. Load the shipped window rules so the Quick Switcher popups float, center, and stay focused, then bind any of the CLI actions below (they talk to the running instance without raising the main window; pressing the same shortcut again closes the popup):

| Command | Action |
| --- | --- |
| `shann --profiles` | Toggle profile switcher popup |
| `shann --mode` | Toggle connection mode popup (System proxy / Tun mode / Proxy only) |
| `shann --routing` | Toggle routing profile popup |
| `shann --toggle-system-proxy` | Toggle System proxy |
| `shann --toggle-tun` | Toggle Tun mode |
| `shann --toggle-connection` | Start / stop the active profile |

**Hyprland Lua / Omarchy 4** (`~/.config/hypr/hyprland.lua`):

```lua
dofile("/usr/share/doc/shann/hyprland.lua")

hl.bind("SUPER + ALT + P", hl.dsp.exec_cmd("shann --profiles"))
hl.bind("SUPER + ALT + M", hl.dsp.exec_cmd("shann --mode"))
hl.bind("SUPER + ALT + R", hl.dsp.exec_cmd("shann --routing"))
```

**Legacy Hyprland / Omarchy 1–3** (`~/.config/hypr/hyprland.conf` or `bindings.conf`):

```ini
source = /usr/share/doc/shann/hyprland.conf

bindd = SUPER ALT, P, ShaNN Profiles, exec, shann --profiles
bindd = SUPER ALT, M, ShaNN Connection Mode, exec, shann --mode
bindd = SUPER ALT, R, ShaNN Routing, exec, shann --routing
```

## License

ShaNN is free software licensed under the **GNU General Public License v3.0 or later** ([`LICENSE`](LICENSE)).

## Credits

- [Throne](https://github.com/throneproj/Throne) — upstream project this fork is based on
- [patterniha/Xray-core](https://github.com/patterniha/Xray-core) & [XTLS/Xray-core](https://github.com/xtls/xray-core)
- [Qv2ray](https://github.com/Qv2ray/Qv2ray)
- [Qt](https://www.qt.io/)
- [simple-protobuf](https://github.com/tonda-kriz/simple-protobuf)
- [quirc](https://github.com/dlbeer/quirc)
- [srombauts/sqlitecpp](https://github.com/srombauts/sqlitecpp)
- Service logos: [Simple Icons](https://github.com/simple-icons/simple-icons), [theSVG](https://github.com/glincker/thesvg), and [selfh.st/icons](https://github.com/selfhst/icons) (CC BY 4.0)
