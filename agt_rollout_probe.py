#!/usr/bin/env python3
"""Check loopback liveness and safe aggregate DB counts in a new owned deployment."""
import argparse
import json
from pathlib import Path
import re
import sqlite3
import time
from urllib.request import ProxyHandler, build_opener
import uuid

from agt_restore_check import counts


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('deployment_id')
    a=p.parse_args()
    uid=a.deployment_id
    if not re.fullmatch('[a-f0-9-]{36}',uid) or str(uuid.UUID(uid))!=uid:
        p.error('invalid deployment id')
    parent=Path.cwd().resolve(strict=True).parent
    data=parent/uid/'pb_data'
    if data.resolve(strict=True)!=data:
        raise ValueError('unexpected_target_data_path')
    if not (data/'.agt-cutover-verified.json').is_file():
        raise ValueError('new_data_identity_marker_missing')
    opener=build_opener(ProxyHandler({}))
    for attempt in range(4):
        with opener.open('http://127.0.0.1:8090/api/health',timeout=4) as r:
            payload=json.load(r)
            if r.status!=200 or payload.get('code')!=200:
                raise ValueError('new_health_not_green')
        if attempt<3:time.sleep(3)
    result=counts(data/'data.db',match_expected=False)
    summary=' '.join(f'{key}={value}' for key,value in result.items())
    storage=sum(p.is_file() for p in (data/'storage').rglob('*'))
    print(f'AGT_ROLLOUT_PASS green_health=true probes=4 {summary} storage_files={storage}',flush=True)


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,sqlite3.Error) as exc:
        reason=str(exc) if isinstance(exc,ValueError) and re.fullmatch('[a-z0-9_]+',str(exc)) else type(exc).__name__
        print(f'AGT_ROLLOUT_FAIL reason={reason}',flush=True)
        raise SystemExit(1)
