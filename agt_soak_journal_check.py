#!/usr/bin/env python3
"""Read only durable, aggregate proof from the exact owned AGT soak deployment."""
import argparse
import json
from pathlib import Path
import uuid


def check(rows, terminal):
    starts=[(i,e) for i,e in enumerate(rows) if e.get('event')=='soak_start']
    completed=[(i,e) for i,e in enumerate(rows) if e.get('event')=='soak_pass']
    if len(starts)!=1 or len(completed)!=1:
        raise ValueError('soak_start_or_pass_not_unique')
    first,start=starts[0];last,end=completed[0]
    active=rows[first:last+1]
    pid=start['nova_pid'];wrapper=start['wrapper_pid']
    if (last<=first or end['seconds']<3600 or end['green_health'] is not True or
        end['clean_logs'] is not True or end['restarts']!=0 or
        terminal.get('exit_code')!=0 or terminal.get('nova_pid')!=pid or terminal.get('wrapper_pid')!=wrapper or
        any(x.get('nova_pid')!=pid or x.get('wrapper_pid')!=wrapper for x in active) or
        any(x.get('event') in ('child_exit','wrapper_reentered','supervisor_signal') for x in rows[:last+1])):
        raise ValueError('soak_exit_pid_duration_or_health_gate')
    cycles=[e for e in active if e.get('event')=='cycle_pass']
    if (len(cycles)!=end['cycles'] or len(cycles)<25 or sum(x['logins'] for x in cycles)!=end['logins'] or
        [x['cycle'] for x in cycles]!=list(range(1,len(cycles)+1)) or
        any(x['logins']!=6 or not all(x[k] is True for k in ('failover','tcp','verification_retry','reset_retry')) for x in cycles)):
        raise ValueError('missing_or_invalid_fault_cycle')
    health=[x for x in active if x.get('event')=='health']
    if len(health)<120 or any(x.get('http')!=200 for x in health):
        raise ValueError('missing_or_non_green_health_samples')
    sample_times=[start['epoch'],*(x['epoch'] for x in health),end['epoch']]
    gaps=[b-a for a,b in zip(sample_times,sample_times[1:])]
    maximum=max(gaps)
    if min(gaps)<0 or maximum>30:
        raise ValueError(f'unverified_health_gap_{maximum}_seconds')
    return f'seconds={end["seconds"]} cycles={end["cycles"]} logins={end["logins"]} pid={pid} restarts=0 samples={len(health)} max_gap_seconds={maximum} green_health=true clean_logs=true exit_code=0'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('deployment_id')
    a=parser.parse_args()
    if str(uuid.UUID(a.deployment_id))!=a.deployment_id:
        raise ValueError('invalid_uuid')
    p=Path.cwd().resolve(strict=True).parent/a.deployment_id/'.agt-dns-soak-journal'
    if p.resolve(strict=True)!=p:
        raise ValueError('unexpected_proof_path')
    events_path=p/'events.jsonl'
    if events_path.resolve(strict=True)!=events_path or events_path.stat().st_size>1024*1024:
        raise ValueError('unexpected_journal_file')
    with events_path.open() as f:
        rows=[json.loads(line) for line in f if line.endswith('\n')]
    terminals=p/'terminal.json'
    if not terminals.is_file():
        last=rows[-1]
        if any(x.get('event')=='wrapper_reentered' for x in rows):
            print('AGT_JOURNAL_NO_TERMINAL wrapper_restarted=true',flush=True)
            raise SystemExit(2)
        if last.get('event') not in ('child_started','health','soak_start','cycle_phase','cycle_pass','soak_pass','soak_failure','child_exit','supervisor_signal'):
            raise ValueError('unknown_last_event')
        print(f'AGT_JOURNAL_NO_TERMINAL last_event={last["event"]} nova_pid={last["nova_pid"]} elapsed={last["elapsed"]}',flush=True)
        raise SystemExit(2)
    if terminals.resolve(strict=True)!=terminals or terminals.stat().st_size>2048:
        raise ValueError('unexpected_terminal_file')
    terminal=json.loads(terminals.read_text())
    if terminal['exit_code']!=0:
        print(f'AGT_JOURNAL_FAIL terminal_exit_code={int(terminal["exit_code"])}',flush=True)
        raise SystemExit(1)
    print('AGT_JOURNAL_PASS '+check(rows,terminal),flush=True)


if __name__=='__main__':
    try:main()
    except (OSError,KeyError,TypeError,ValueError) as exc:
        reason=str(exc) if isinstance(exc,ValueError) and str(exc).replace('_','').isalnum() else type(exc).__name__
        print(f'AGT_JOURNAL_FAIL reason={reason}',flush=True)
        raise SystemExit(1)
