"""Hiddify 14.2 rpxy TCP admission limit and per-listener timeout."""
import ctypes
import os
from pathlib import Path
import platform
import socket
import sys
import tempfile
import time

import performance

FEATURE = 'rpxy-capacity'
CONFIG = Path(os.environ.get('HT_MANAGER', '/opt/hiddify-manager'))/'generated/rust-rpxy-l4.toml'
DROPIN = performance.DROPIN.with_name('92-hiddify-toolkit-capacity.conf')
MARKER = '# Managed by Hiddify Toolkit: rpxy-capacity v1\n'
BASE = b'tcp_max_connections = 8192'
MANAGED = b'tcp_max_connections = 32768  # hiddify-toolkit:rpxy-capacity'
TIMEOUT_MS = 120000


def profile(raw):
    import tomllib
    settings = tomllib.loads(raw.decode())
    if settings.get('listen_port') != 443:
        raise ValueError('Expected rpxy on TCP 443')
    for line, value in ((BASE, 8192), (MANAGED, 32768)):
        if settings.get('tcp_max_connections') == value and raw.splitlines().count(line) == 1:
            return line
    raise ValueError('Custom rpxy TCP limit or unrecognized config, preserving it')


def read_config():
    if CONFIG.is_symlink() or not CONFIG.is_file():
        raise ValueError('Expected a regular generated rpxy config')
    return CONFIG.read_bytes()


def configure(enable):
    """Replace only the stock or owned line, retaining ownership and mode."""
    raw = read_config()
    if not enable and MANAGED not in raw.splitlines():
        return False
    current = profile(raw)
    target = MANAGED if enable else BASE
    if current == target:
        return False
    updated = b''.join(target + line[len(current):] if line.rstrip(b'\r\n') == current else line
                       for line in raw.splitlines(keepends=True))
    if profile(updated) != target:
        raise ValueError('Invalid capacity edit')
    st = CONFIG.stat()
    fd, name = tempfile.mkstemp(dir=CONFIG.parent, prefix='.ht-rpxy-')
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(updated)
            stream.flush()
            os.fsync(fd)
            os.fchown(fd, st.st_uid, st.st_gid)
            os.fchmod(fd, st.st_mode & 0o777)
        if read_config() != raw:
            raise RuntimeError('rpxy configuration changed during update')
        os.replace(name, CONFIG)
    finally:
        Path(name).unlink(missing_ok=True)
    return True


def listener_timeout(pid, apply=False):
    """Only inspect TCP listeners in the systemd service. Never read payloads."""
    if not pid:
        return None
    if platform.machine() not in ('x86_64', 'aarch64') or not hasattr(os, 'pidfd_open'):
        raise ValueError('Requires Linux x86_64/aarch64 with pidfd_open')
    proc = Path('/proc')/str(pid)
    libc = ctypes.CDLL(None, use_errno=True)
    pidfd = os.pidfd_open(pid)
    try:
        if (proc/'comm').read_text().strip() != 'rpxy-l4' or not any(
                line.endswith('/system.slice/'+performance.SERVICE)
                for line in (proc/'cgroup').read_text().splitlines()):
            raise ValueError('Unexpected rpxy process')
        for name in sorted(os.listdir(proc/'fd'), key=int):
            fd = libc.syscall(438, pidfd, int(name), 0)
            if fd < 0:
                if ctypes.get_errno() in (1, 38):
                    raise PermissionError('pidfd_getfd unavailable')
                continue
            try:
                sock = socket.socket(fileno=fd)
            except OSError:
                os.close(fd)
                continue
            with sock:
                if (sock.family not in (socket.AF_INET, socket.AF_INET6) or
                        sock.type != socket.SOCK_STREAM or
                        not sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) or
                        sock.getsockname()[1] != 443):
                    continue
                value = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT)
                if apply and value == 0:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT, TIMEOUT_MS)
                return sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT)
        return None
    finally:
        os.close(pidfd)


def check_owner():
    if DROPIN.is_symlink() or DROPIN.exists() and not DROPIN.read_text().startswith(MARKER):
        raise ValueError(f'Unowned capacity file: {DROPIN}')


def preflight():
    performance.host_check()
    check_owner()
    profile(read_config())
    pid, _ = performance.service_info()
    if not pid or listener_timeout(pid) not in (0, TIMEOUT_MS):
        raise ValueError('Expected active rpxy TCP 443 with compatible user timeout')


def unit():
    script = Path(__file__).resolve()
    return (MARKER + '[Service]\n'
            f'ExecStartPre=-+/usr/bin/python3 {script} prepare\n'
            f'ExecStartPost=-+/usr/bin/python3 {script} listener ${{MAINPID}}\n')


def status():
    if DROPIN.is_symlink() or not DROPIN.exists() or DROPIN.read_text() != unit():
        return False
    pid, _ = performance.service_info()
    return profile(read_config()) == MANAGED and listener_timeout(pid) == TIMEOUT_MS


def sync(enabled, *, guard=False):
    """Run outside the file lock: rpxy startup may call performance-prepare."""
    check_owner()
    if not enabled and not DROPIN.exists() and not (CONFIG.is_file() and MANAGED in read_config().splitlines()):
        return
    old_unit = DROPIN.read_bytes() if DROPIN.exists() else None
    new_unit = unit().encode() if enabled else None
    was_managed = CONFIG.is_file() and MANAGED in read_config().splitlines()
    changed = False
    restarted = False
    try:
        if old_unit != new_unit:
            performance._restore_file(DROPIN, new_unit, 0o644)
            performance.run(['systemctl', 'daemon-reload'])
        if CONFIG.exists() or enabled:
            changed = configure(enabled)
        pid, _ = performance.service_info()
        if guard:
            if pid and enabled:
                listener_timeout(pid, apply=True)
            return
        if pid and (not enabled or changed or listener_timeout(pid) != TIMEOUT_MS):
            restarted = True
            performance.run(['systemctl', 'restart', performance.SERVICE], timeout=120)
        if enabled and pid and not status():
            raise RuntimeError('rpxy capacity or TCP_USER_TIMEOUT failed verification')
    except Exception:
        if old_unit != new_unit:
            performance._restore_file(DROPIN, old_unit, 0o644)
            performance.run(['systemctl', 'daemon-reload'], check=False)
        if changed:
            configure(was_managed)
        if restarted:
            performance.run(['systemctl', 'restart', performance.SERVICE], check=False, timeout=120)
        raise


if __name__ == '__main__':
    if sys.argv[1:] == ['prepare']:
        configure(True)
    elif len(sys.argv) == 3 and sys.argv[1] == 'listener':
        for attempt in range(40):
            if listener_timeout(int(sys.argv[2]), apply=True) == TIMEOUT_MS:
                break
            time.sleep(0.1)
        else:
            sys.exit('Cannot set rpxy TCP_USER_TIMEOUT')
    else:
        sys.exit('Expected prepare or listener PID')
