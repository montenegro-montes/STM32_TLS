"""Let the active MTU/RTT condition finish, then stop before the next one."""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import time

from mtu_rtt_campaign import ROOT, artifacts


def processes():
    output = subprocess.check_output(
        ['ps', '-axo', 'pid=,ppid=,stat=,command='], text=True)
    result = {}
    for line in output.splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4:
            pid, ppid, status, command = parts
            result[int(pid)] = (int(ppid), status, command)
    return result


def active_slot(journal):
    state = json.loads(journal.read_text())
    active = [(index, slot) for index, slot in enumerate(state['slots'])
              if slot['status'] == 'running']
    if len(active) != 1:
        raise ValueError('Expected exactly one running condition')
    return active[0]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('journal', type=Path)
    args = parser.parse_args(argv)
    journal = args.journal.expanduser().resolve()
    if journal.parent != (ROOT/'artifacts/mtu-rtt').resolve():
        parser.error('Expected a journal in artifacts/mtu-rtt')
    index, slot = active_slot(journal)
    identity = slot['campaign_id']
    table = processes()
    parents = [pid for pid, (_, _, command) in table.items()
               if pid != os.getpid() and journal.name in command and
               ('host/mtu_rtt_resume.py' in command or
                'host/mtu_rtt_campaign.py' in command)]
    if len(parents) != 1:
        parser.error('Expected exactly one active MTU/RTT controller for this journal')
    parent = parents[0]
    os.kill(parent, signal.SIGSTOP)
    stopped = True
    try:
        current_index, current = active_slot(journal)
        if current_index != index or current['campaign_id'] != identity:
            raise ValueError('Condition changed before the controller stopped; retry')
        measurement, _ = artifacts(slot)
        record_path = measurement/'campaign.json'
        record = json.loads(record_path.read_text()) if record_path.is_file() else {}
        complete = record.get('status') == 'complete' and len(record.get('results', [])) == 105
        table = processes()
        live_children = [pid for pid, (ppid, status, _) in table.items()
                         if ppid == parent and not status.startswith('Z')]
        zombie_children = [pid for pid, (ppid, status, _) in table.items()
                           if ppid == parent and status.startswith('Z')]
        if len(live_children) > 1 or (not complete and not live_children and not zombie_children):
            raise ValueError('No identifiable active or finished condition; controller will continue')
        if live_children:
            child = live_children[0]
            print(f'Controller paused; waiting for condition {index + 1} ({identity}) to finish', flush=True)
            deadline = time.monotonic() + 7200
            while True:
                entry = processes().get(child)
                if entry is None or entry[1].startswith('Z'):
                    break
                if time.monotonic() >= deadline:
                    raise TimeoutError('Condition did not exit within two hours; controller will continue')
                time.sleep(2)
            record = json.loads(record_path.read_text()) if record_path.is_file() else {}
            complete = record.get('status') == 'complete' and len(record.get('results', [])) == 105
        os.kill(parent, signal.SIGKILL)
        stopped = False
        if complete:
            print(f'Condition {index + 1} finished all 105 attempts; controller stopped before the next condition')
            print('Its CSV analysis will finish when the matrix is resumed')
        else:
            print(f'Condition {index + 1} ended incomplete; controller stopped and artifacts retained')
        print(f'Resume later with: caffeinate -i ./bin/stm32-mtu-rtt-resume {args.journal}')
    finally:
        if stopped:
            try:
                os.kill(parent, signal.SIGCONT)
            except ProcessLookupError:
                pass


if __name__ == '__main__':
    raise SystemExit(main())
