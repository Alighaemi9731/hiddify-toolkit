"""Default connection tracking profile for dedicated allport-relay hosts."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from performance import atomic, memory_bytes, read_value, run

ROOT = Path(__file__).resolve().parents[1]
STATE = Path('/var/lib/hiddify-toolkit/relay.json')
SERVICE = 'allport-relay.service'
DROPIN = Path('/etc/systemd/system/allport-relay.service.d/95-hiddify-toolkit.conf')
NATIVE = Path('/etc/sysctl.d/99-allport-relay.conf')
LIMIT = 'net.netfilter.nf_conntrack_max'
IDLE = 'net.netfilter.nf_conntrack_tcp_timeout_established'
COUNT = 'net.netfilter.nf_conntrack_count'
FEATURE = 'relay-conntrack'
MARKER = '# Managed by Hiddify Toolkit: relay-conntrack v1\n'


def preflight():
    if Path('/opt/hiddify-manager/VERSION').exists():
        raise ValueError('Relay mode requires a dedicated relay')
    if not Path('/usr/local/sbin/allport-relay').is_file():
        raise ValueError('Missing allport-relay')
    run(['systemctl', 'is-active', '--quiet', SERVICE])
    rules = run(['nft', 'list', 'table', 'ip', 'allport_relay']).stdout
    if 'dnat to ' not in rules or 'snat to ' not in rules or read_value('net.ipv4.ip_forward') != '1':
        raise ValueError('Expected active IPv4 allport forwarding with DNAT and SNAT')
    for key in (LIMIT, IDLE, COUNT):
        int(read_value(key))
    if not Path('/usr/sbin/sysctl').is_file():
        raise ValueError('Missing /usr/sbin/sysctl')


def desired(original, memory_kib):
    floor = 524288 if memory_kib >= 3 * 1024**2 else 262144 if memory_kib >= 2 * 1024**2 else 0
    return {LIMIT: max(original[LIMIT], floor), IDLE: min(original[IDLE], 900)}


def unit(values):
    settings = ' '.join(f'{key}={int(values[key])}' for key in (LIMIT, IDLE))
    return MARKER + '[Service]\nExecStartPost=-/usr/sbin/sysctl -q -w ' + settings + '\n'


def current():
    return {key: int(read_value(key)) for key in (LIMIT, IDLE)}


def write(key, value):
    if key not in (LIMIT, IDLE) or not isinstance(value, int) or value <= 0:
        raise ValueError('Invalid relay parameter')
    run(['/usr/sbin/sysctl', '-q', '-w', f'{key}={value}'])
    if int(read_value(key)) != value:
        raise RuntimeError(f'{key} verification failed')


def contents(path):
    if path.is_symlink():
        raise ValueError(f'Unexpected symlink at {path}')
    return path.read_text() if path.exists() else None


def restore(path, previous, mode):
    if previous is None:
        path.unlink(missing_ok=True)
    else:
        atomic(path, previous, mode)


def native_text(limit):
    return f'net.ipv4.ip_forward = 1\n{LIMIT} = {limit}\n'


def sync(action):
    record = contents(STATE)
    old = json.loads(record) if record else {}
    dropin = contents(DROPIN)
    if dropin is not None and (not old.get('enabled') or dropin != unit(old['desired'])):
        raise ValueError(f'Unowned or modified file: {DROPIN}')
    if action == 'bootstrap':
        enabled = old.get('enabled', os.environ.get('HT_SKIP_PERFORMANCE_DEFAULTS') != '1')
    else:
        enabled = action == 'apply'
    if enabled:
        preflight()
    before = current()
    native = contents(NATIVE)
    new = {'enabled': enabled}
    target = dict(before)
    new_native = native
    if enabled:
        if old.get('enabled'):
            new = old
        else:
            mem = memory_bytes() // 1024
            new.update(original=before, desired=desired(before, mem), native=native)
        target = new['desired']
    elif old.get('enabled'):
        for key in before:
            if before[key] == old['desired'][key]:
                target[key] = old['original'][key]
        # The relay script copies the live maximum into its own file on restart.
        if (native == native_text(old['desired'][LIMIT]) and
                old['native'] == native_text(old['original'][LIMIT]) and
                target[LIMIT] == old['original'][LIMIT]):
            new_native = old['native']
        if target[LIMIT] < before[LIMIT] and int(read_value(COUNT)) >= target[LIMIT]:
            raise ValueError('Cannot lower maximum below active usage. Retry when usage falls.')
    next_unit = unit(target) if enabled else None
    changed = []
    try:
        if enabled:
            atomic(STATE, json.dumps(new, indent=2))
        if dropin != next_unit:
            restore(DROPIN, next_unit, 0o644)
            run(['systemctl', 'daemon-reload'])
        if new_native != native:
            restore(NATIVE, new_native, NATIVE.stat().st_mode & 0o777)
        for key in (LIMIT, IDLE):
            if target[key] != before[key]:
                changed.append(key)
                write(key, target[key])
        if not enabled:
            atomic(STATE, json.dumps(new, indent=2))
    except Exception:
        for key in reversed(changed):
            if int(read_value(key)) == target[key]:
                write(key, before[key])
        if new_native != native:
            restore(NATIVE, native, NATIVE.stat().st_mode & 0o777)
        if dropin != next_unit:
            restore(DROPIN, dropin, 0o644)
            run(['systemctl', 'daemon-reload'], check=False)
        restore(STATE, record, 0o600)
        raise


def status():
    state = json.loads(contents(STATE) or '{}')
    live = current()
    label = 'OFF'
    if state.get('enabled'):
        applied = (live == state['desired'] and contents(DROPIN) == unit(live)
                   and run(['systemctl', 'is-active', '--quiet', SERVICE], check=False).returncode == 0)
        label = 'APPLIED' if applied else 'DRIFTED'
    print(f'1. {FEATURE} {label}  tracked={read_value(COUNT)}/{live[LIMIT]}  TCP established idle={live[IDLE]}s')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', nargs='?', default='menu', choices=[
        'preflight', 'bootstrap', 'apply', 'revert', 'status', 'version', 'menu', 'uninstall', 'diagnose'])
    parser.add_argument('feature', nargs='?', choices=[FEATURE])
    args = parser.parse_args()
    action = args.action
    if action == 'version':
        print((ROOT/'VERSION').read_text().strip())
        return
    if os.geteuid():
        raise ValueError('Run as root')
    if action == 'preflight':
        preflight()
        return
    if action == 'menu':
        status()
        choice = input('1=apply relay-conntrack, r=revert, u=update, q=quit: ').strip()
        if choice == 'u':
            os.execl('/bin/bash', 'bash', str(ROOT/'install.sh'), '--no-menu')
        if choice not in ('1', 'r'):
            return
        action = 'apply' if choice == '1' else 'revert'
    elif action in ('apply', 'revert') and not args.feature:
        parser.error('Specify relay-conntrack')
    if action in ('status', 'diagnose'):
        status()
        return
    if ROOT != Path('/opt/hiddify-toolkit') or not (ROOT/'.relay-mode').is_file():
        raise ValueError('Run via the installed relay toolkit')
    STATE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open('/run/hiddify-toolkit-relay.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        sync(action)
        if action == 'uninstall':
            STATE.unlink()
            entry = Path('/usr/local/bin/hiddify-toolkit')
            if entry.is_symlink() and entry.resolve() == ROOT/'bin/hiddify-toolkit':
                entry.unlink()
            shutil.rmtree(ROOT)
        else:
            status()


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        sys.exit(f'Relay error: {exc}')
