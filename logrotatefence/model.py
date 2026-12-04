"""Strict JSON snapshot contract. No filesystem access beyond input files."""
import json
import re
from hashlib import sha256
from pathlib import Path, PurePosixPath

MAX_BYTES = 4 * 1024 * 1024
PATH = re.compile(r'/(?:[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)?\Z')
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}\Z')
DIGEST = re.compile(r'[0-9a-f]{64}\Z')
MODE = re.compile(r'[0-7]{4}\Z')
PHASES = {'firstaction', 'prerotate', 'postrotate', 'lastaction', 'preremove'}

class InputError(ValueError):
    pass


def unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise InputError('duplicate JSON key')
        result[k] = v
    return result


def constant(_):
    raise InputError('non-finite number')


def load(path):
    try:
        with Path(path).open('rb') as f:
            raw = f.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise InputError('input exceeds 4 MiB')
        doc = json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=constant)
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, InputError):
            raise
        raise InputError('invalid or unreadable UTF-8 JSON') from exc
    return doc, sha256(raw).hexdigest()


def fields(obj, names):
    if not isinstance(obj, dict) or set(obj) != set(names.split()):
        raise InputError('missing or unexpected fields')


def version(obj):
    if type(obj['schema_version']) is not int or obj['schema_version'] != 1:
        raise InputError('unsupported schema version')


def integer(v, lo=0, hi=2**32-2):
    if type(v) is not int or not lo <= v <= hi:
        raise InputError('integer outside permitted range')
    return v


def boolean(v):
    if type(v) is not bool:
        raise InputError('expected boolean')
    return v


def match(v, regex):
    if not isinstance(v, str) or not regex.fullmatch(v):
        raise InputError('invalid string format')
    return v


def path(v):
    match(v, PATH)
    if len(v) > 512 or any(x in ('.', '..') for x in v.split('/')):
        raise InputError('noncanonical or oversized path')
    return v


def array(v, limit):
    if not isinstance(v, list) or len(v) > limit:
        raise InputError('expected bounded array')
    return v


def distinct(v):
    if len(v) != len(set(v)):
        raise InputError('duplicate array item')
    return v


def parents(p):
    return tuple(str(x) for x in reversed(PurePosixPath(p).parents))


def snapshot(doc):
    fields(doc, 'schema_version run_uid run_gid metadata jobs')
    version(doc)
    integer(doc['run_uid']); integer(doc['run_gid'])
    entries = {}
    for row in array(doc['metadata'], 20000):
        fields(row, 'path kind uid gid mode nlink sha256')
        p = path(row['path'])
        if p in entries: raise InputError('duplicate metadata path')
        if row['kind'] not in ('file', 'dir', 'symlink', 'other'):
            raise InputError('unsupported file kind')
        integer(row['uid']); integer(row['gid']); integer(row['nlink'], 1)
        match(row['mode'], MODE)
        if row['sha256'] is not None:
            if row['kind'] != 'file': raise InputError('digest only valid for file')
            match(row['sha256'], DIGEST)
        entries[p] = row
    jobs = {}
    for row in array(doc['jobs'], 1000):
        fields(row, 'id config log olddir su create copytruncate rotate period_hours size_trigger hooks')
        key = match(row['id'], ID)
        if key in jobs: raise InputError('duplicate job id')
        for k in ('config', 'log'):
            if path(row[k]) == '/': raise InputError('root is not a file')
        if row['olddir'] is not None: path(row['olddir'])
        if row['su'] is not None:
            fields(row['su'], 'uid gid'); integer(row['su']['uid']); integer(row['su']['gid'])
        if row['create'] is not None:
            fields(row['create'], 'uid gid mode'); integer(row['create']['uid']); integer(row['create']['gid']); match(row['create']['mode'], MODE)
        boolean(row['copytruncate']); boolean(row['size_trigger'])
        integer(row['rotate'], -1, 100000); integer(row['period_hours'], 1, 87600)
        phases = []
        for h in array(row['hooks'], 5):
            fields(h, 'phase script_sha256 dependencies')
            if not isinstance(h['phase'], str) or h['phase'] not in PHASES: raise InputError('unsupported hook phase')
            phases.append(h['phase']); match(h['script_sha256'], DIGEST)
            distinct([path(p) for p in array(h['dependencies'], 100)])
        distinct(phases)
        jobs[key] = row
    if not jobs: raise InputError('snapshot must contain jobs')
    return {'run_uid': doc['run_uid'], 'run_gid': doc['run_gid'], 'metadata': entries, 'jobs': jobs}


def policy(doc):
    fields(doc, 'schema_version trusted_uids trusted_gids approved_scripts approved_files protected_prefixes min_rotations min_nominal_hours allow_copytruncate allow_infinite_rotation')
    version(doc)
    for k in ('trusted_uids', 'trusted_gids'):
        distinct([integer(v) for v in array(doc[k], 1000)])
        if 0 not in doc[k]: raise InputError('policy must trust root uid and gid')
    distinct([match(v, DIGEST) for v in array(doc['approved_scripts'], 1000)])
    if not isinstance(doc['approved_files'], dict) or len(doc['approved_files']) > 20000:
        raise InputError('expected bounded approved files map')
    for k, v in doc['approved_files'].items(): path(k); match(v, DIGEST)
    distinct([path(v) for v in array(doc['protected_prefixes'], 1000)])
    if not doc['protected_prefixes']: raise InputError('protected prefixes required')
    integer(doc['min_rotations'], 1, 100000); integer(doc['min_nominal_hours'], 1, 87600000)
    boolean(doc['allow_copytruncate']); boolean(doc['allow_infinite_rotation'])
    return doc
