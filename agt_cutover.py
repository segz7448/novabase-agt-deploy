#!/usr/bin/env python3
"""Start NovaBase on a staged copy of an already-stopped, owned AGT deployment."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import stat
import sys
import tempfile

from agt_restore_check import counts, sha256, source_path, verify_zip

HOST, PORT = '127.0.0.1', 8090
DBS = ('data.db', 'auxiliary.db')
TRANSIENT = {'.pb_temp_to_delete', '.notify', '.autocert_cache', 'lost+found'}
MARKER = '.agt-cutover-verified.json'
OLD_OPTIONS = ('pb_hooks', 'pb_migrations', 'pb_public', 'functions')


def require_free_port():
    with socket.socket() as listener:
        listener.bind((HOST, PORT))


def regular_tree(src, dest, exclude=()):
    dest.mkdir(parents=True, exist_ok=True)
    for item in sorted(src.iterdir()):
        if item.name in exclude:
            continue
        mode = item.lstat().st_mode
        if stat.S_ISDIR(mode):
            regular_tree(item, dest/item.name)
        elif stat.S_ISREG(mode):
            copy_regular(item, dest/item.name)
        else:
            raise ValueError('unexpected_non_regular_source_entry')


def copy_regular(src, dst):
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
    with os.fdopen(os.open(src, flags), 'rb') as source, dst.open('xb') as target:
        initial = os.fstat(source.fileno())
        if not stat.S_ISREG(initial.st_mode):
            raise ValueError('unexpected_non_regular_source_entry')
        shutil.copyfileobj(source, target)
        after = os.fstat(source.fileno())
        fields = ('st_size','st_mtime_ns','st_ino','st_dev')
        if any(getattr(initial,k) != getattr(after,k) for k in fields):
            raise ValueError('source_file_changed_during_cold_copy')
        os.fchmod(target.fileno(), 0o600)


def checked_cold_sqlite_copy(old, cold, final):
    cold.mkdir()
    for name in DBS:
        copy_regular(old/name, cold/name)
        wal = old/(name+'-wal')
        if wal.exists():
            copy_regular(wal, cold/wal.name)
        # The old source remains untouched. SQLite processes any WAL only in the staged copy.
        with sqlite3.connect(cold/name, timeout=5) as src, sqlite3.connect(final/name, timeout=5) as dst:
            if src.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
                raise ValueError('cold_source_copy_integrity_failed')
            src.backup(dst)
            if dst.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
                raise ValueError('final_sqlite_integrity_failed')
        os.chmod(final/name, 0o600)


def store_fingerprint(directory):
    result = hashlib.sha256()
    if directory.exists():
        for p in sorted(directory.rglob('*')):
            if p.is_file():
                rel = str(p.relative_to(directory)).encode()
                result.update(len(rel).to_bytes(4,'big')); result.update(rel)
                result.update(bytes.fromhex(sha256(p)))
    return result.hexdigest()


def db_fingerprint(path):
    # Logical comparison; VACUUM/online backups may change binary layout. Never log values.
    h = hashlib.sha256()
    with sqlite3.connect(path.resolve().as_uri()+'?mode=ro', uri=True, timeout=5) as db:
        for line in db.iterdump():
            b = line.encode()
            h.update(len(b).to_bytes(8, 'big')); h.update(b)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('source_uuid')
    ap.add_argument('archive_name')
    ap.add_argument('expected_size',type=int)
    ap.add_argument('expected_sha256')
    args=ap.parse_args()
    os.umask(0o077)
    cwd=Path.cwd().resolve(strict=True)
    final=cwd/'pb_data'
    identity = {'source_uuid':args.source_uuid,'archive_sha256':args.expected_sha256}
    require_free_port()
    if final.exists():
        marker=final/MARKER
        if marker.is_symlink() or not marker.is_file() or json.loads(marker.read_text()) != identity:
            raise ValueError('final_data_directory_not_verified_for_this_release')
        print(f'AGT_CUTOVER_RESTART existing_verified_data=true pid={os.getpid()}',flush=True)
        run_server(cwd,final)
    old_archive=source_path(cwd,args.source_uuid,args.archive_name)
    old=old_archive.parent.parent
    # These default paths were in effect on the old deployment too. Copy only
    # their regular files, no symlinks or guessed external script locations.
    companions = [name for name in OLD_OPTIONS if (old.parent/name).exists()]
    for name in companions:
        folder = old.parent/name
        if not folder.is_dir() or folder.resolve(strict=True) != folder or (cwd/name).exists():
            raise ValueError('invalid_old_companion_directory')
    with tempfile.TemporaryDirectory(prefix='.agt-cutover-',dir=cwd) as temp:
        workspace=Path(temp); verified=workspace/'verified-backup'; verified.mkdir()
        archive=workspace/'backup.zip'; copy_regular(old_archive,archive)
        if archive.stat().st_size!=args.expected_size or sha256(archive)!=args.expected_sha256:
            raise ValueError('backup_fingerprint_mismatch')
        verify_zip(cwd/'novabase', archive, verified)
        counts(verified/'data.db')
        stage=workspace/'data';stage.mkdir()
        scripts=workspace/'companions';scripts.mkdir()
        for name in companions:
            regular_tree(old.parent/name,scripts/name)
        db_exclusions={name+suffix for name in DBS for suffix in ('','-wal','-shm','-journal')}
        regular_tree(old, stage, exclude=TRANSIENT|db_exclusions)
        checked_cold_sqlite_copy(old,workspace/'cold-dbs',stage)
        copied=counts(stage/'data.db',match_expected=False)
        wrote=[name for name in DBS if db_fingerprint(verified/name)!=db_fingerprint(stage/name)]
        if store_fingerprint(verified/'storage')!=store_fingerprint(stage/'storage'):
            wrote.append('storage')
        if (verified/'types.d.ts').is_file() and (stage/'types.d.ts').is_file() and sha256(verified/'types.d.ts')!=sha256(stage/'types.d.ts'):
            wrote.append('types')
        storage_files=sum(1 for p in (stage/'storage').rglob('*') if p.is_file())
        require_free_port()
        (stage/MARKER).write_text(json.dumps(identity,sort_keys=True))
        for name in companions:
            (scripts/name).rename(cwd/name)
        stage.rename(final)
    summary=' '.join(f'{k}={v}' for k,v in copied.items())
    changes=','.join(wrote) if wrote else 'none'
    print(f'AGT_CUTOVER_DATA_READY {summary} storage_files={storage_files} reconciled={changes} companion_dirs={len(companions)} pid={os.getpid()}',flush=True)
    run_server(cwd,final)


def run_server(cwd,final):
    env=dict(os.environ,NOVABASE_ANDROID='1')
    os.execve(str(cwd/'novabase'),[str(cwd/'novabase'),'serve','--http',f'{HOST}:{PORT}','--dir',str(final)],env)


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,sqlite3.Error) as exc:
        reason=str(exc) if isinstance(exc,ValueError) and str(exc).replace('_','').isalnum() else type(exc).__name__
        print(f'AGT_CUTOVER_FAIL reason={reason}',flush=True)
        sys.exit(1)
