#!/usr/bin/env python3
"""Verify an owned NovaBase backup without starting an app or writing to the source."""
import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import uuid
import zipfile


CHECKED = {
    'collections': (('_collections',), 44),
    'chat_users': (('chat_users', 'chatusers', 'users'), 3),
    'messages': (('chat_messages', 'chatmessages', 'messages'), 1),
    'conversations': (('chat_conversations', 'chatconversations', 'conversations'), 1),
    'superusers': (('_superusers',), 2),
}
MAX_ZIP_BYTES = 2 * 1024**3


def sha256(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest() if hasattr(hashlib, 'file_digest') else sha256_legacy(f)


def sha256_legacy(f):
    h = hashlib.sha256()
    for chunk in iter(lambda: f.read(1024 * 1024), b''):
        h.update(chunk)
    return h.hexdigest()


def source_path(current_dir, source_uuid, filename):
    if not re.fullmatch(r'[a-f0-9-]{36}', source_uuid) or str(uuid.UUID(source_uuid)) != source_uuid:
        raise ValueError('invalid_source_deployment_id')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{1,128}\.zip', filename):
        raise ValueError('invalid_backup_name')
    root = current_dir.resolve(strict=True).parent
    source = root/source_uuid/'pb_data'/'backups'/filename
    if not source.is_file() or source.resolve(strict=True) != source:
        raise ValueError('backup_not_available_in_exact_owned_path')
    return source


def verify_zip(binary, archive, stage):
    # Capture output: only our named status and the agreed counts go to AGT logs.
    p = subprocess.run([str(binary), 'verify-backup', str(archive)], cwd=stage, capture_output=True, timeout=90)
    if p.returncode != 0:
        raise ValueError('novabase_verify_backup_rejected')
    with zipfile.ZipFile(archive) as z:
        seen, total = set(), 0
        for member in z.infolist():
            name = PurePosixPath(member.filename)
            if (name.is_absolute() or not name.parts or '..' in name.parts or
                '\\' in member.filename or name in seen or stat.S_ISLNK(member.external_attr >> 16)):
                raise ValueError('invalid_archive_entry')
            seen.add(name)
            total += member.file_size
            if total > MAX_ZIP_BYTES:
                raise ValueError('archive_too_large')
            target = stage.joinpath(*name.parts)
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(member) as src, target.open('xb') as dest:
                shutil.copyfileobj(src, dest)
                os.fchmod(dest.fileno(), 0o600)
    for file in ('data.db', 'auxiliary.db'):
        if not (stage/file).is_file():
            raise ValueError('missing_backup_database')


def counts(dbpath, *, match_expected=True):
    with sqlite3.connect(dbpath.resolve().as_uri()+'?mode=ro', uri=True, timeout=6) as db:
        if db.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
            raise ValueError('database_integrity_failed')
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        out = {}
        for label, (options, expected) in CHECKED.items():
            # Prefer the app-specific chat collection over NovaBase's generic
            # default collection when both exist. Multiple app-specific matches
            # still fail closed; never silently select a lookalike.
            named = [t for t in options[:-1] if t in tables]
            matches = named or ([options[-1]] if options[-1] in tables else [])
            if len(matches) != 1:
                raise ValueError('ambiguous_table_for_'+label)
            # Only allowlisted identifiers can get here; no record values leave the process.
            actual = db.execute('SELECT count(*) FROM "'+matches[0]+'"').fetchone()[0]
            if match_expected and actual != expected:
                raise ValueError('restored_count_mismatch_'+label)
            out[label] = actual
        return out


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('source_uuid')
    p.add_argument('archive_name')
    p.add_argument('expected_size', type=int)
    p.add_argument('expected_sha256')
    a = p.parse_args()
    os.umask(0o077)
    if a.expected_size <= 0 or not re.fullmatch(r'[a-f0-9]{64}', a.expected_sha256):
        p.error('invalid backup fingerprint')
    current = Path.cwd()
    try:
        backup = source_path(current, a.source_uuid, a.archive_name)
        with tempfile.TemporaryDirectory(prefix='.restore-check-', dir=current) as tmp:
            tmp = Path(tmp)
            copy = tmp/'archive.zip'
            shutil.copyfile(backup, copy)
            if copy.stat().st_size != a.expected_size or sha256(copy) != a.expected_sha256:
                raise ValueError('backup_fingerprint_mismatch')
            stage = tmp/'offline-data'; stage.mkdir()
            verify_zip(current/'novabase', copy, stage)
            values = counts(stage/'data.db')
            expected_storage = 2
            actual_storage = sum(1 for p in (stage/'storage').rglob('*') if p.is_file())
            if actual_storage != expected_storage:
                raise ValueError('restored_storage_count_mismatch')
            summary = ' '.join(f'{k}={v}' for k,v in values.items())
            print(f'AGT_RESTORE_PREFLIGHT_PASS bytes={a.expected_size} sha256={a.expected_sha256} {summary} storage_files={actual_storage} served=false', flush=True)
    except (OSError, ValueError, sqlite3.Error, zipfile.BadZipFile, subprocess.SubprocessError) as exc:
        label = str(exc) if isinstance(exc,ValueError) and re.fullmatch('[a-z0-9_]+',str(exc)) else type(exc).__name__
        print(f'AGT_RESTORE_PREFLIGHT_FAIL reason={label}',flush=True)
        raise SystemExit(1)


if __name__ == '__main__':
    main()
