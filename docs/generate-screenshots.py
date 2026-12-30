#!/usr/bin/env python3
"""Rebuild the rVaultSync manual screenshots from a live demo server.

Runs the real `rvault-sync-server` binary with throwaway demo data, captures
CLI output and TUI screens, then renders light-theme terminal images.

Secrets are replaced with placeholders such as rvs_EXAMPLE… before anything
is written. Re-run from the repo root:

    python3 docs/generate-screenshots.py

Needs: a built binary (the script builds release if needed), Python 3,
Pillow, pyte, and a monospace font (JetBrains Mono or DejaVu Sans Mono).
"""

from __future__ import annotations

import json
import os
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError as exc:  # pragma: no cover
    raise SystemExit("Install Pillow: pip3 install pillow") from exc

try:
    import pyte
except ImportError as exc:  # pragma: no cover
    raise SystemExit("Install pyte: pip3 install pyte") from exc

ROOT = Path(__file__).resolve().parent.parent
OUT = Path(__file__).resolve().parent / "src"
CAPTURES = Path(__file__).resolve().parent / "captures"
BIN = ROOT / "target" / "release" / "rvault-sync-server"

# Light terminal look. Highlight colour matches the shared manual style.
BG = (247, 247, 245)
FG = (31, 35, 40)
MUTED = (87, 96, 106)
PROMPT = (9, 105, 68)
RED = (229, 72, 77)  # #E5484D
TITLE_BG = (232, 232, 228)
BORDER = (208, 215, 222)
FONT_SIZE = 18
PAD_X = 22
PAD_Y = 18
TITLE_H = 36
HIGHLIGHT_W = 3
RADIUS = 10

TOKEN_PLACEHOLDER = "rvs_EXAMPLE_TOKEN_DO_NOT_USE"
INVITE_PLACEHOLDER = "rvault-invite:v1:EXAMPLE_INVITE_CODE"
HEX64 = re.compile(r"\b[0-9a-fA-F]{64}\b")
INVITE_RE = re.compile(r"rvault-invite:v1:[A-Za-z0-9_-]+")
TMP_DIR = re.compile(r"/tmp/rvault-docs-[A-Za-z0-9_]+")

NAMED = {
    "black": (31, 35, 40),
    "red": (207, 34, 46),
    "green": (26, 127, 55),
    "brown": (154, 103, 0),
    "yellow": (154, 103, 0),
    "blue": (9, 105, 218),
    "magenta": (130, 80, 223),
    "cyan": (11, 110, 153),
    "white": (31, 35, 40),
    "default": FG,
    "brightblack": (110, 119, 129),
    "brightred": (207, 34, 46),
    "brightgreen": (26, 127, 55),
    "brightbrown": (154, 103, 0),
    "brightyellow": (154, 103, 0),
    "brightblue": (9, 105, 218),
    "brightmagenta": (130, 80, 223),
    "brightcyan": (11, 110, 153),
    "brightwhite": (31, 35, 40),
}


def font_paths() -> tuple[Path, Path]:
    candidates = [
        Path("/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
        Path("/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf"),
    ]
    bold = [
        Path("/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Bold.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"),
        Path("/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf"),
    ]
    regular = next((p for p in candidates if p.exists()), None)
    heavy = next((p for p in bold if p.exists()), regular)
    if regular is None:
        raise SystemExit("No monospace font found")
    return regular, heavy  # type: ignore[return-value]


def expand_tabs(text: str) -> str:
    """Turn tab characters into spaces so screenshots do not show missing-glyph boxes."""
    return "\n".join(line.expandtabs(4) for line in text.splitlines()) + (
        "\n" if text.endswith("\n") else ""
    )


def redact(text: str) -> str:
    text = INVITE_RE.sub(INVITE_PLACEHOLDER, text)
    text = HEX64.sub(TOKEN_PLACEHOLDER, text)
    text = TMP_DIR.sub("demo-run", text)
    text = text.replace("demo-run/demo/", "demo/")
    return expand_tabs(text)


def ensure_binary() -> None:
    if BIN.exists():
        return
    subprocess.check_call(["cargo", "build", "--release", "--locked"], cwd=ROOT)


def run_cli(args: list[str], env: dict[str, str] | None = None) -> str:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    proc = subprocess.run(
        [str(BIN), *args],
        cwd=ROOT,
        env=merged,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    return proc.stdout


def wait_health(url: str, tries: int = 50) -> str:
    import urllib.request

    last = ""
    for _ in range(tries):
        try:
            with urllib.request.urlopen(url, timeout=1) as resp:
                last = resp.read().decode()
                if '"status":"ok"' in last:
                    return last
        except Exception as err:  # noqa: BLE001
            last = str(err)
        time.sleep(0.1)
    raise SystemExit(f"server did not become healthy: {last}")


class TuiSession:
    def __init__(
        self,
        db: Path,
        cols: int = 160,
        rows: int = 36,
        public_url: str = "",
        cwd: Path | None = None,
    ):
        self.cols = cols
        self.rows = rows
        self.screen = pyte.Screen(cols, rows)
        self.stream = pyte.Stream(self.screen)
        env = os.environ.copy()
        env["TERM"] = "xterm-256color"
        env["COLUMNS"] = str(cols)
        env["LINES"] = str(rows)
        if public_url:
            env["RVAULT_SYNC_PUBLIC_URL"] = public_url
        db_arg = str(db)
        pid, fd = pty.fork()
        if pid == 0:
            os.environ.update(env)
            if cwd is not None:
                os.chdir(cwd)
            os.execv(str(BIN), [str(BIN), "--db", db_arg, "admin"])
        self.pid = pid
        self.fd = fd
        self._set_winsize()
        self.pump(0.6)

    def _set_winsize(self) -> None:
        import fcntl
        import struct
        import termios

        winsize = struct.pack("HHHH", self.rows, self.cols, 0, 0)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, winsize)

    def pump(self, seconds: float) -> None:
        end = time.time() + seconds
        while time.time() < end:
            ready, _, _ = select.select([self.fd], [], [], 0.05)
            if self.fd in ready:
                try:
                    data = os.read(self.fd, 65536)
                except OSError:
                    break
                if not data:
                    break
                self.stream.feed(data.decode("utf-8", "replace"))

    def send(self, data: bytes, wait: float = 0.35) -> None:
        os.write(self.fd, data)
        self.pump(wait)

    def text(self) -> str:
        lines = []
        for y in range(self.rows):
            row = "".join(self.screen.buffer[y][x].data for x in range(self.cols))
            lines.append(row.rstrip())
        return redact("\n".join(lines).rstrip() + "\n")

    def close(self) -> None:
        try:
            os.write(self.fd, b"q")
            self.pump(0.2)
        except OSError:
            pass
        try:
            os.kill(self.pid, signal.SIGTERM)
        except OSError:
            pass
        try:
            os.close(self.fd)
        except OSError:
            pass
        try:
            os.waitpid(self.pid, 0)
        except OSError:
            pass


def color_of(value: str, fallback: tuple[int, int, int]) -> tuple[int, int, int]:
    if not value or value == "default":
        return fallback
    key = value.lower().replace("_", "")
    if key in NAMED:
        return NAMED[key]
    if value.startswith("#") and len(value) == 7:
        return tuple(int(value[i : i + 2], 16) for i in (1, 3, 5))  # type: ignore[return-value]
    return fallback


def crop_output(output: str, keep: str | None) -> str:
    if not keep:
        return output
    lines = output.splitlines()
    start = 0
    end = len(lines)
    for i, line in enumerate(lines):
        if keep.lower() in line.lower():
            start = i
            break
    # Keep a short window around the first match, plus nearby lines.
    start = max(0, start)
    end = min(len(lines), start + 18)
    return "\n".join(lines[start:end]) + ("\n" if lines[start:end] else "")


def render_cli(
    command: str,
    output: str,
    dest: Path,
    highlight: str | None,
    title: str,
    crop_from: str | None = None,
) -> None:
    regular, bold = font_paths()
    body_src = crop_output(redact(output), crop_from)
    raw_lines = [("$ " + expand_tabs(command), "cmd")]
    for raw in body_src.splitlines() or [""]:
        raw_lines.append((raw, "out"))
    while raw_lines and raw_lines[-1][0] == "":
        raw_lines.pop()
    longest = max(len(t) for t, _ in raw_lines)
    size = FONT_SIZE
    if longest > 110:
        size = 15
    elif longest > 96:
        size = 16
    font = ImageFont.truetype(str(regular), size)
    font_b = ImageFont.truetype(str(bold), size)
    title_font = ImageFont.truetype(str(bold), 15)
    bbox = font.getbbox("M")
    cw = max(8, bbox[2] - bbox[0])
    ch = size + 8
    width = PAD_X * 2 + cw * (longest + 2)
    width = min(1600, max(1200, width))
    # If the line is still too wide, shrink until it fits.
    while width > 1600 and size > 12:
        size -= 1
        font = ImageFont.truetype(str(regular), size)
        font_b = ImageFont.truetype(str(bold), size)
        bbox = font.getbbox("M")
        cw = max(7, bbox[2] - bbox[0])
        ch = size + 7
        width = min(1600, max(1200, PAD_X * 2 + cw * (longest + 2)))
    height = TITLE_H + PAD_Y * 2 + ch * len(raw_lines) + 8
    img = Image.new("RGB", (width, height), BG)
    draw = ImageDraw.Draw(img)
    draw.rectangle((0, 0, width, TITLE_H), fill=TITLE_BG)
    draw.rectangle((0, 0, width - 1, height - 1), outline=BORDER)
    draw.text((PAD_X, 8), title, font=title_font, fill=MUTED)
    y = TITLE_H + PAD_Y
    highlight_boxes: list[tuple[int, int, int, int]] = []
    needle = highlight.lower() if highlight else None
    for text, kind in raw_lines:
        x = PAD_X
        use = font_b if kind == "cmd" else font
        color = PROMPT if kind == "cmd" else FG
        visible = text
        max_chars = max(8, (width - PAD_X * 2) // cw)
        if len(visible) > max_chars:
            visible = visible[: max_chars - 1] + "…"
        draw.text((x, y), visible, font=use, fill=color)
        if needle and needle in text.lower():
            start = text.lower().index(needle)
            end = min(len(visible), start + len(needle))
            highlight_boxes.append(
                (x + start * cw - 6, y - 3, x + end * cw + 8, y + ch - 2)
            )
            needle = None  # first match only
        y += ch
    if highlight_boxes:
        x0, y0, x1, y1 = highlight_boxes[0]
        draw.rounded_rectangle((x0, y0, x1, y1), radius=RADIUS, outline=RED, width=HIGHLIGHT_W)
    dest.parent.mkdir(parents=True, exist_ok=True)
    img.save(dest, "PNG")


def render_tui(session: TuiSession, dest: Path, highlight: str | None, title: str) -> None:
    regular, bold = font_paths()
    title_font = ImageFont.truetype(str(bold), 15)
    size = 13
    font = ImageFont.truetype(str(regular), size)
    bbox = font.getbbox("M")
    cw = max(7, bbox[2] - bbox[0])
    while PAD_X * 2 + cw * session.cols > 1600 and size > 10:
        size -= 1
        font = ImageFont.truetype(str(regular), size)
        bbox = font.getbbox("M")
        cw = max(6, bbox[2] - bbox[0])
    ch = size + 4
    # Crop empty bottom rows.
    last = 0
    grid: list[list[tuple[str, tuple[int, int, int], tuple[int, int, int], bool]]] = []
    for y in range(session.rows):
        row = []
        empty = True
        for x in range(session.cols):
            cell = session.screen.buffer[y][x]
            ch_data = cell.data if cell.data else " "
            if ch_data.strip():
                empty = False
            fg = color_of(cell.fg, FG)
            bg = color_of(cell.bg, BG)
            if cell.reverse:
                fg, bg = bg, fg
                if bg == FG:
                    bg = (31, 35, 40)
                    fg = BG
            # Keep the canvas light: treat default/black backgrounds as paper.
            if cell.bg in ("default", "black") and not cell.reverse:
                bg = BG
            row.append((ch_data, fg, bg, bool(cell.bold)))
        grid.append(row)
        if not empty:
            last = y
    rows = min(session.rows, last + 2)
    width = max(1200, PAD_X * 2 + cw * session.cols)
    height = TITLE_H + PAD_Y * 2 + ch * rows
    img = Image.new("RGB", (width, height), BG)
    draw = ImageDraw.Draw(img)
    draw.rectangle((0, 0, width, TITLE_H), fill=TITLE_BG)
    draw.rectangle((0, 0, width - 1, height - 1), outline=BORDER)
    draw.text((PAD_X, 8), title, font=title_font, fill=MUTED)
    needle = highlight if highlight else None
    boxes: list[tuple[int, int, int, int]] = []
    for y in range(rows):
        line = "".join(grid[y][x][0] for x in range(session.cols))
        redacted_line = redact(line)
        # If redaction changed the line, paint the redacted text as plain.
        if redacted_line != line:
            yy = TITLE_H + PAD_Y + y * ch
            draw.text((PAD_X, yy), redacted_line[: session.cols], font=font, fill=FG)
            if needle and needle in redacted_line:  # case-sensitive
                boxes.append(
                    (
                        PAD_X - 4,
                        yy - 2,
                        PAD_X + cw * min(len(redacted_line.rstrip()), session.cols) + 4,
                        yy + ch - 2,
                    )
                )
                needle = None
            continue
        for x in range(session.cols):
            glyph, fg, bg, is_bold = grid[y][x]
            xx = PAD_X + x * cw
            yy = TITLE_H + PAD_Y + y * ch
            if bg != BG:
                draw.rectangle((xx, yy, xx + cw, yy + ch), fill=bg)
            if glyph != " ":
                draw.text((xx, yy), glyph, font=font, fill=fg)
        if needle and needle in line:
            start = line.index(needle)
            end = start + len(needle)
            yy = TITLE_H + PAD_Y + y * ch
            boxes.append(
                (
                    PAD_X + start * cw - 4,
                    yy - 2,
                    PAD_X + end * cw + 4,
                    yy + ch,
                )
            )
            needle = None
    if boxes:
        x0 = min(b[0] for b in boxes)
        y0 = min(b[1] for b in boxes)
        x1 = max(b[2] for b in boxes)
        y1 = max(b[3] for b in boxes)
        draw.rounded_rectangle((x0, y0, x1, y1), radius=RADIUS, outline=RED, width=HIGHLIGHT_W)
    dest.parent.mkdir(parents=True, exist_ok=True)
    img.save(dest, "PNG")


def save_capture(name: str, command: str, output: str) -> None:
    CAPTURES.mkdir(parents=True, exist_ok=True)
    payload = {"command": command, "output": redact(output)}
    (CAPTURES / f"{name}.json").write_text(json.dumps(payload, indent=2) + "\n")
    (CAPTURES / f"{name}.txt").write_text(f"$ {command}\n{redact(output)}")


def shot_cli(
    name: str,
    command: str,
    output: str,
    highlight: str | None,
    platform: str = "linux",
    crop_from: str | None = None,
) -> None:
    save_capture(name, command, output)
    render_cli(
        command,
        output,
        OUT / f"{name}-{platform}.png",
        highlight,
        "rVaultSync demo",
        crop_from=crop_from,
    )


def main() -> None:
    ensure_binary()
    work = Path(tempfile.mkdtemp(prefix="rvault-docs-"))
    db = work / "sync.sqlite"
    bind = "127.0.0.1:8787"
    env = os.environ.copy()
    env["RVAULT_SYNC_PUBLIC_URL"] = "https://sync.example.com"
    server = subprocess.Popen(
        [str(BIN), "--db", str(db), "--bind", bind],
        cwd=work,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        health = wait_health(f"http://{bind}/health")
        db_args = ["--db", str(db)]

        help_out = run_cli(["--help"])
        shot_cli(
            "introduction-1",
            "rvault-sync-server --help",
            help_out,
            "admin",
            "linux",
            crop_from="Commands:",
        )
        shot_cli(
            "introduction-done",
            "curl -s http://127.0.0.1:8787/health",
            health + "\n",
            '"status":"ok"',
            "linux",
        )

        version_out = run_cli(["--version"])
        shot_cli("install-1", "rvault-sync-server --version", version_out, "rvault-sync-server", "linux")
        shot_cli(
            "install-2",
            "rvault-sync-server --help",
            help_out,
            "Usage:",
            "linux",
            crop_from="Usage:",
        )

        # Create the demo database by issuing the first token (serve already created it).
        token_out = run_cli(
            db_args
            + [
                "token",
                "create",
                "family-contacts",
                "--app",
                "rContact",
                "--label",
                "Laptop",
                "--note",
                "Family contacts",
            ]
        )
        shot_cli(
            "install-3",
            'rvault-sync-server token create family-contacts --app rContact --label "Laptop"',
            token_out,
            "New token",
            "linux",
        )
        shot_cli(
            "running-1",
            "curl -s http://127.0.0.1:8787/health",
            health + "\n",
            '"status":"ok"',
            "linux",
        )
        shot_cli("running-done", "rvault-sync-server --version", version_out, "0.5.3", "linux")

        # Extra demo vaults.
        run_cli(
            db_args
            + [
                "token",
                "create",
                "work-wiki",
                "--app",
                "rVaultWiki",
                "--label",
                "Desk",
                "--note",
                "Work wiki",
            ]
        )
        run_cli(
            db_args
            + [
                "token",
                "create",
                "yard-cameras",
                "--app",
                "rCamMonitor",
                "--label",
                "Hall tablet",
                "--note",
                "Yard cameras",
            ]
        )

        vault_list = run_cli(db_args + ["vault", "list"])
        shot_cli("cli-1", "rvault-sync-server vault list", vault_list, "family-contacts", "linux")
        shot_cli("cli-done", "rvault-sync-server vault list", vault_list, "work-wiki", "linux")
        shot_cli("introduction-2", "rvault-sync-server vault list", vault_list, "VAULT_ID", "linux")

        token_list = run_cli(db_args + ["token", "list"])
        shot_cli("cli-2", "rvault-sync-server token list", token_list, "TOKEN ID", "linux")

        tag_out = run_cli(
            db_args + ["vault", "tag", "family-contacts", "--app", "rContact", "--note", "Family contacts"]
        )
        shot_cli(
            "cli-3",
            'rvault-sync-server vault tag family-contacts --app rContact --note "Family contacts"',
            tag_out,
            "family-contacts",
            "linux",
        )

        invite_out = run_cli(
            db_args
            + [
                "invite",
                "create",
                "--url",
                "https://sync.example.com",
                "--app",
                "rcontact",
                "--label",
                "Guest",
            ],
            env={"RVAULT_SYNC_PUBLIC_URL": "https://sync.example.com"},
        )
        shot_cli(
            "invites-1",
            'rvault-sync-server invite create --url https://sync.example.com --app rcontact --label "Guest"',
            invite_out,
            "rvault-invite:v1:EXAMPLE_INVITE_CODE",
            "linux",
        )
        shot_cli(
            "invites-done",
            'rvault-sync-server invite create --url https://sync.example.com --app rcontact --label "Guest"',
            invite_out,
            "https://sync.example.com",
            "linux",
        )

        invite_missing = run_cli(db_args + ["invite", "create", "--app", "rcontact"])
        shot_cli(
            "invites-2",
            "rvault-sync-server invite create --app rcontact",
            invite_missing,
            "no server URL",
            "linux",
        )

        creator_out = run_cli(
            db_args + ["creator-token", "create", "--label", "Alex phone", "--expires-in-days", "90"]
        )
        shot_cli(
            "shared-vaults-1",
            'rvault-sync-server creator-token create --label "Alex phone" --expires-in-days 90',
            creator_out,
            "New creator token",
            "linux",
        )
        creator_list = run_cli(db_args + ["creator-token", "list"])
        shot_cli(
            "shared-vaults-2",
            "rvault-sync-server creator-token list",
            creator_list,
            "Alex phone",
            "linux",
        )
        shot_cli(
            "shared-vaults-done",
            "rvault-sync-server creator-token list",
            creator_list,
            "ACTIVE",
            "linux",
        )

        demo_env = work / "sync.env"
        demo_env.write_text(
            "# rVaultSync demo settings\n"
            "RVAULT_SYNC_DB=demo/sync.sqlite\n"
            "RVAULT_SYNC_BIND=127.0.0.1:8787\n"
        )
        identity = work / "opentunnel"
        profile = identity / "rvault-sync"
        profile.mkdir(parents=True, exist_ok=True)
        (identity / "route").write_text("sync\n")
        (identity / "public-url").write_text("https://sync.abcd.example.com\n")
        (profile / "tunnel.json").write_text(
            '{"id":"abcd","hostname":"abcd.example.com","certificateExpiry":"2099-01-01T00:00:00Z"}\n'
        )
        run_cli(
            [
                "tunnel",
                "on",
                "--env-file",
                str(demo_env),
                "--no-restart",
            ]
        )
        status_args = db_args + [
            "--tunnel-dir",
            str(identity),
            "tunnel",
            "status",
            "--env-file",
            str(demo_env),
        ]
        shot_cli(
            "tunnel-1",
            "sudo rvault-sync-server tunnel on",
            "The tunnel is on. Waiting for the public address…\n"
            + run_cli(status_args)
            + "Put this https address in the apps.\n",
            "https://sync.abcd.example.com",
            "linux",
        )
        shot_cli(
            "tunnel-done",
            "sudo -u rvault-sync rvault-sync-server tunnel status",
            run_cli(status_args),
            "https://sync.abcd.example.com",
            "linux",
        )

        missing_db = run_cli(["--db", str(work / "missing.sqlite"), "vault", "list"])
        shot_cli(
            "troubleshooting-1",
            "rvault-sync-server --db ./missing.sqlite vault list",
            missing_db,
            "does not exist",
            "linux",
        )
        shot_cli(
            "troubleshooting-done",
            "curl -s http://127.0.0.1:8787/health",
            health + "\n",
            '"status":"ok"',
            "linux",
        )

        caddy = (ROOT / "deploy" / "Caddyfile.example").read_text()
        shot_cli(
            "expose-1",
            "cat deploy/Caddyfile.example",
            caddy,
            "sync.example.com {",
            "linux",
        )
        shot_cli(
            "expose-done",
            "curl -s http://127.0.0.1:8787/health",
            health + "\n",
            '"status":"ok"',
            "linux",
        )

        env_text = (
            "RVAULT_SYNC_PUBLIC_URL=https://sync.example.com\n"
            "RVAULT_SYNC_BIND=127.0.0.1:8787\n"
        )
        shot_cli(
            "configuration-1",
            "cat sync.env",
            env_text,
            "RVAULT_SYNC_PUBLIC_URL",
            "linux",
        )
        shot_cli(
            "configuration-done",
            "curl -s http://127.0.0.1:8787/health",
            health + "\n",
            '"version"',
            "linux",
        )

        backup = work / "sync.sqlite.bak"
        subprocess.check_call(
            ["sqlite3", str(db), f".backup {backup}"],
        )
        backup_list = subprocess.check_output(["ls", "-l", str(backup)], text=True)
        # Hide the temp path; show a demo path instead.
        backup_list = backup_list.replace(str(backup), "/var/lib/rvault-sync/sync.sqlite.bak")
        shot_cli(
            "updates-1",
            'sqlite3 /var/lib/rvault-sync/sync.sqlite ".backup /var/lib/rvault-sync/sync.sqlite.bak"',
            backup_list,
            "sync.sqlite.bak",
            "linux",
        )
        shot_cli(
            "updates-done",
            "curl -s http://127.0.0.1:8787/health",
            health + "\n",
            '"status":"ok"',
            "linux",
        )

        shot_cli(
            "upgrading-1",
            "rvault-sync-server vault list",
            vault_list,
            "family-contacts",
            "linux",
        )
        shot_cli(
            "upgrading-done",
            "curl -s http://127.0.0.1:8787/health",
            health + "\n",
            "rvault-sync-server",
            "linux",
        )

        shot_cli(
            "apps-1",
            "curl -s http://127.0.0.1:8787/health",
            health + "\n",
            '"status":"ok"',
            "linux",
        )
        shot_cli(
            "apps-done",
            "rvault-sync-server vault list",
            vault_list,
            "yard-cameras",
            "linux",
        )

        shot_cli(
            "security-1",
            "rvault-sync-server token list",
            token_list,
            "ACTIVE",
            "linux",
        )
        shot_cli(
            "security-done",
            "rvault-sync-server vault list",
            vault_list,
            "TOKENS",
            "linux",
        )

        shot_cli(
            "developers-1",
            "curl -s http://127.0.0.1:8787/health",
            health + "\n",
            "service",
            "linux",
        )
        shot_cli(
            "developers-done",
            "curl -s http://127.0.0.1:8787/health",
            health + "\n",
            '"status":"ok"',
            "linux",
        )

        # install done: vault list after first tokens
        shot_cli("install-done", "rvault-sync-server vault list", vault_list, "family-contacts", "linux")

        # TUI screens from the same demo database.
        demo_db = work / "demo" / "sync.sqlite"
        demo_db.parent.mkdir(parents=True, exist_ok=True)
        subprocess.check_call(["sqlite3", str(db), f".backup {demo_db}"])
        tui = TuiSession(
            Path("demo/sync.sqlite"),
            public_url="https://sync.example.com",
            cwd=work,
        )
        try:
            tui_text = tui.text()
            save_capture("tui-1", "rvault-sync-server admin", tui_text)
            render_tui(tui, OUT / "tui-1-terminal.png", "Vaults", "rVaultSync admin screen")
            render_tui(tui, OUT / "cli-4-terminal.png", "family-contacts", "rVaultSync admin screen")

            tui.send(b"i", 0.4)
            invite_form = tui.text()
            save_capture("tui-2", "press i", invite_form)
            render_tui(tui, OUT / "tui-2-terminal.png", "Server URL", "rVaultSync admin screen")
            render_tui(tui, OUT / "invites-3-terminal.png", "New invite", "rVaultSync admin screen")
            tui.send(b"\x1b", 0.3)

            tui.send(b"n", 0.4)
            new_form = tui.text()
            save_capture("tui-3", "press n", new_form)
            render_tui(tui, OUT / "tui-3-terminal.png", "New token", "rVaultSync admin screen")
            tui.send(b"\x1b", 0.3)

            tui.send(b"R", 0.3)
            done_text = tui.text()
            render_tui(tui, OUT / "tui-done-terminal.png", "family-contacts", "rVaultSync admin screen")
            save_capture("tui-done", "rvault-sync-server admin", done_text)
            tui.send(b"q", 0.2)
        finally:
            tui.close()

        print(f"Wrote screenshots to {OUT}")
        print(f"Wrote text captures to {CAPTURES}")
    finally:
        server.send_signal(signal.SIGTERM)
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
