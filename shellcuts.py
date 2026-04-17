#!/usr/bin/env python3
"""shellcuts — shell wrapper with clickable shortcuts

Usage:
    shellcuts -t "First shortcut" -c "first-command" \
              -t "Second shortcut" -c "second-command" \
              [COMMAND]

Clicking a button runs its command in the shell.

If a trailing COMMAND is provided, shellcuts wraps it instead of $SHELL.

Press Ctrl-^ to toggle mouse.
Press Ctrl-d to exit.
Press Ctrl-\\ to emergency-exit.

Set SHELLCUTS_DEBUG=1 to log diagnostics to /tmp/shellcuts.log.
"""
import argparse
import fcntl
import os
import pty
import re
import select
import signal
import struct
import sys
import termios
import time
import tty

HEADER = 1             # reserved rows at top
EMERGENCY_EXIT = 0x1c  # Ctrl-\
TOGGLE_MOUSE = 0x1e    # Ctrl-^ (Ctrl-Shift-6): arm/disarm button clicks


def parse_args():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument('-t', '--title', action='append', default=[])
    p.add_argument('-c', '--command', action='append', default=[])
    p.add_argument('rest', nargs=argparse.REMAINDER,
                   metavar='COMMAND')
    a = p.parse_args()
    if not a.title or len(a.title) != len(a.command):
        p.error("provide matching -t/-c pairs (at least one)")
    cmd = a.rest
    if cmd and cmd[0] == '--':
        cmd = cmd[1:]
    return list(zip(a.title, a.command)), cmd


DEBUG_FP = None
def dbg(msg):
    if DEBUG_FP is not None:
        try:
            DEBUG_FP.write(f"{time.time():.3f} {msg}\n")
            DEBUG_FP.flush()
        except Exception:
            pass


def get_winsize(fd):
    r, c, _, _ = struct.unpack('hhhh', fcntl.ioctl(fd, termios.TIOCGWINSZ, b'\0' * 8))
    return r, c


def set_winsize(fd, rows, cols):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('hhhh', rows, cols, 0, 0))


class Rewriter:
    """Parse child output, offset cursor positioning by HEADER rows,
    and flag events that require the parent to redraw the header."""

    def __init__(self, offset):
        self.off = offset
        self.buf = b''
        self.header_dirty = False  # set when child did something that may touch row 1
        self.state_reset = False   # child issued RIS/DECSTR; re-setup scroll region
        self.child_mouse = False   # child has enabled mouse reporting

    def feed(self, data):
        data = self.buf + data
        self.buf = b''
        out = bytearray()
        i = 0
        n = len(data)
        while i < n:
            b = data[i]
            if b == 0x1b:
                if i + 1 >= n:
                    self.buf = data[i:]
                    break
                nxt = data[i + 1]
                if nxt == ord('['):  # CSI
                    j = i + 2
                    while j < n and not (0x40 <= data[j] <= 0x7e):
                        j += 1
                    if j >= n:
                        self.buf = data[i:]
                        break
                    final = chr(data[j])
                    params = data[i + 2:j].decode('ascii', 'replace')
                    intermediate = bool(params) and params[0] in '?>!$'
                    raw = data[i:j + 1]
                    out.extend(self._rewrite(params, final, raw, intermediate))
                    i = j + 1
                    continue
                if nxt == ord('c'):  # RIS — full terminal reset
                    self.state_reset = True
                    self.header_dirty = True
                    out.extend(b'\x1bc')
                    i += 2
                    continue
                # OSC, DCS, single-char escapes — pass through byte-by-byte
                out.append(b)
                i += 1
                continue
            out.append(b)
            i += 1
        return bytes(out)

    def _rewrite(self, params, final, raw, intermediate):
        if intermediate:
            if params.startswith('?') and final in ('h', 'l'):
                modes = {int(x) for x in params[1:].split(';') if x.isdigit()}
                if modes & {1000, 1001, 1002, 1003, 1005, 1006, 1015}:
                    self.child_mouse = (final == 'h')
            if params == '!' and final == 'p':  # DECSTR soft reset
                self.state_reset = True
                self.header_dirty = True
            return raw
        # CUP/HVP/VPA are passed through unchanged — DEC origin mode (set at
        # startup and re-asserted on state reset) handles the row offset for us
        # and clamps cursor moves above the top margin.
        if final == 'J':
            n = int(params) if params else 0
            if n in (2, 3):
                self.header_dirty = True
                # clear from scroll region top instead of the whole screen;
                # with DECOM on, \x1b[1;1H lands there
                return b'\x1b[1;1H\x1b[J'
            return raw
        if final == 'r':
            self.state_reset = True
            self.header_dirty = True
            if not params:
                return b''  # we re-assert from outside
            parts = params.split(';')
            top = int(parts[0]) if parts[0] else 1
            bot = int(parts[1]) if len(parts) > 1 and parts[1] else 1
            return f'\x1b[{top + self.off};{bot + self.off}r'.encode()
        return raw


def main():
    global DEBUG_FP
    if os.environ.get('SHELLCUTS_DEBUG') == '1':
        try:
            DEBUG_FP = open('/tmp/shellcuts.log', 'a')
            dbg("=== shellcuts start ===")
        except Exception:
            DEBUG_FP = None

    buttons, run_cmd = parse_args()
    if run_cmd:
        argv = run_cmd
    else:
        argv = [os.environ.get('SHELL', '/bin/sh')]

    stdin_fd = sys.stdin.fileno()
    stdout_fd = sys.stdout.fileno()

    if not os.isatty(stdin_fd):
        sys.exit("shellcuts requires a tty on stdin")

    real_rows, real_cols = get_winsize(stdin_fd)
    if real_rows <= HEADER + 1:
        sys.exit("terminal too small")
    dbg(f"initial size rows={real_rows} cols={real_cols} argv={argv}")

    pid, master = pty.fork()
    if pid == 0:
        os.environ.setdefault('TERM', 'xterm-256color')
        try:
            os.execvp(argv[0], argv)
        except Exception as e:
            os.write(2, f"shellcuts: failed to exec {argv[0]}: {e}\n".encode())
            os._exit(127)

    set_winsize(master, real_rows - HEADER, real_cols)

    def w(b):
        os.write(stdout_fd, b)

    def draw_buttons(cols, armed):
        regions = []
        # DECSC saves cursor + origin mode; ?6l disables origin mode so that
        # \x1b[1;1H lands at the real top of the pane (not scroll region top);
        # DECRC restores cursor + origin mode together.
        parts = [b'\x1b7\x1b[?6l\x1b[1;1H\x1b[0m\x1b[2K']
        x = 1
        color = b'\x1b[0;37;46m' if armed else b'\x1b[0;37;100m'
        for i, (title, _) in enumerate(buttons):
            label = f' {title} '
            if x + len(label) > cols:
                break
            parts.append(color + label.encode() + b'\x1b[0m')
            regions.append((x, x + len(label) - 1, i))
            x += len(label) + 1
            parts.append(b' ')
        parts.append(b'\x1b8')
        w(b''.join(parts))
        return regions

    def setup_screen():
        # Main screen (no alt screen) so children like htop can use their own
        # alt screen without yanking us out. Order matters here: clear the
        # pane and paint the header row BEFORE narrowing the scroll region.
        # If we narrow first, tmux can lose the write to row 1 because that
        # row is outside the active scroll region, and nothing below is
        # touched to force a repaint of the top of the pane.
        w(b'\x1b[H\x1b[2J')

    def set_mouse(on):
        w(b'\x1b[?1000h\x1b[?1006h' if on else b'\x1b[?1000l\x1b[?1006l')

    def teardown_screen():
        try:
            w(b'\x1b[?1000l\x1b[?1006l')
            w(b'\x1b[?6l')          # origin mode off
            w(b'\x1b[r')            # scroll region reset
            w(b'\x1b[1;1H\x1b[2K')  # clear header row
            w(f'\x1b[{real_rows};1H\r\n'.encode())
        except Exception:
            pass

    setup_screen()
    mouse_armed = True
    set_mouse(mouse_armed)
    regions = draw_buttons(real_cols, mouse_armed)
    # Narrow the scroll region and enable DEC origin mode so the child's
    # cursor is confined below the header. With DECOM on, CUP (1,1) lands at
    # the scroll region top (real row HEADER+1), and CUU past the top margin
    # is clamped — so no shell sequence can move the cursor onto row 1.
    w(f'\x1b[{HEADER + 1};{real_rows}r'.encode())
    w(b'\x1b[?6h')
    w(b'\x1b[1;1H')  # with DECOM this is the scroll region top
    needs_redraw = True

    try:
        old_attrs = termios.tcgetattr(stdin_fd)
    except termios.error as e:
        dbg(f"tcgetattr failed: {e}")
        old_attrs = None
    try:
        tty.setraw(stdin_fd)
        dbg("setraw ok")
    except termios.error as e:
        dbg(f"setraw failed: {e}")

    rewriter = Rewriter(HEADER)
    mouse_re = re.compile(rb'\x1b\[<(\d+);(\d+);(\d+)([Mm])')

    def on_winch(_sig, _frm):
        nonlocal real_rows, real_cols, regions
        real_rows, real_cols = get_winsize(stdin_fd)
        set_winsize(master, max(1, real_rows - HEADER), real_cols)
        w(f'\x1b[{HEADER + 1};{real_rows}r'.encode())
        w(b'\x1b[?6h')
        regions = draw_buttons(real_cols, mouse_armed)
        try:
            os.kill(pid, signal.SIGWINCH)
        except ProcessLookupError:
            pass
    signal.signal(signal.SIGWINCH, on_winch)

    stdin_buf = b''
    exit_now = False
    try:
        while not exit_now:
            try:
                r, _, _ = select.select([stdin_fd, master], [], [], 1.0)
            except InterruptedError:
                continue

            if master in r:
                try:
                    data = os.read(master, 8192)
                except OSError as e:
                    dbg(f"master read err: {e}")
                    break
                if not data:
                    dbg("master EOF")
                    break
                dbg(f"master->out {len(data)}B")
                rewritten = rewriter.feed(data)
                if rewritten:
                    w(rewritten)
                if rewriter.state_reset:
                    rewriter.state_reset = False
                    # child wiped terminal state (RIS / DECSTR / CSI r).
                    # Re-assert scroll region, DECOM, cursor at origin, mouse.
                    w(f'\x1b[{HEADER + 1};{real_rows}r'.encode())
                    w(b'\x1b[?6h')
                    w(b'\x1b[1;1H')
                    set_mouse(mouse_armed)
                if rewriter.header_dirty or needs_redraw:
                    rewriter.header_dirty = False
                    needs_redraw = False
                    regions = draw_buttons(real_cols, mouse_armed)

            if stdin_fd in r:
                try:
                    data = os.read(stdin_fd, 4096)
                except OSError as e:
                    dbg(f"stdin read err: {e}")
                    break
                if not data:
                    dbg("stdin EOF")
                    break
                dbg(f"stdin {len(data)}B: {data!r}")
                stdin_buf += data
                forward = bytearray()
                i = 0
                while i < len(stdin_buf):
                    ch = stdin_buf[i]
                    if ch == EMERGENCY_EXIT:
                        dbg("emergency exit")
                        exit_now = True
                        i += 1
                        continue
                    if ch == TOGGLE_MOUSE:
                        mouse_armed = not mouse_armed
                        set_mouse(mouse_armed)
                        regions = draw_buttons(real_cols, mouse_armed)
                        dbg(f"mouse_armed={mouse_armed}")
                        i += 1
                        continue
                    m = mouse_re.match(stdin_buf, i)
                    if m:
                        btn = int(m.group(1))
                        mx = int(m.group(2))
                        my = int(m.group(3))
                        press = m.group(4) == b'M'
                        if my <= HEADER:
                            if press and (btn & 3) == 0:
                                for a, b_, idx in regions:
                                    if a <= mx <= b_:
                                        cmd = buttons[idx][1].encode() + b'\r'
                                        dbg(f"button {idx} -> {cmd!r}")
                                        os.write(master, cmd)
                                        break
                            # swallow row-1 mouse events
                        elif rewriter.child_mouse:
                            new_y = my - HEADER
                            forward.extend(
                                f'\x1b[<{btn};{mx};{new_y}{"M" if press else "m"}'.encode()
                            )
                        # else: swallow — child isn't listening for mouse
                        i = m.end()
                        continue
                    if ch == 0x1b:
                        if i + 1 >= len(stdin_buf):
                            break  # wait for more
                        if stdin_buf[i + 1] == ord('['):
                            j = i + 2
                            while j < len(stdin_buf) and not (0x40 <= stdin_buf[j] <= 0x7e):
                                j += 1
                            if j >= len(stdin_buf):
                                break
                            forward.extend(stdin_buf[i:j + 1])
                            i = j + 1
                            continue
                    forward.append(ch)
                    i += 1
                stdin_buf = stdin_buf[i:]
                if forward:
                    dbg(f"forward->master {len(forward)}B: {bytes(forward)!r}")
                    os.write(master, bytes(forward))
    finally:
        dbg("cleanup")
        if old_attrs is not None:
            try:
                termios.tcsetattr(stdin_fd, termios.TCSADRAIN, old_attrs)
            except Exception:
                pass
        teardown_screen()
        try:
            os.kill(pid, signal.SIGHUP)
        except ProcessLookupError:
            pass
        try:
            os.waitpid(pid, 0)
        except OSError:
            pass
        if DEBUG_FP is not None:
            dbg("=== shellcuts end ===")
            DEBUG_FP.close()


if __name__ == '__main__':
    main()
