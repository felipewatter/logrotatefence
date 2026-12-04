"""Conservative static trust analysis; findings never expose raw input paths."""
from collections import Counter
from hashlib import sha256
from .model import parents

LEVELS = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
RULES = {
 'LRF001': ('high', 'Missing filesystem evidence'),
 'LRF002': ('critical', 'Unexpected file type in trust chain'),
 'LRF003': ('critical', 'Privileged operation crosses untrusted writable path'),
 'LRF004': ('high', 'Multiple hard links on file'),
 'LRF005': ('high', 'Log or archive directory outside protected prefixes'),
 'LRF006': ('high', 'Log is accessible to other users or group-writable'),
 'LRF007': ('high', 'Unsafe requested creation mode'),
 'LRF008': ('high', 'Rotation identity differs from current log owner'),
 'LRF009': ('high', 'Root rotation has no explicit non-root su on untrusted log chain'),
 'LRF010': ('critical', 'Hook script digest not approved for privileged execution'),
 'LRF011': ('high', 'Hook script digest not approved'),
 'LRF012': ('high', 'Hook dependency inventory is empty'),
 'LRF013': ('critical', 'Privileged configuration or hook dependency digest not approved'),
 'LRF014': ('high', 'Configuration or hook dependency digest not approved'),
 'LRF015': ('high', 'copytruncate disallowed by policy'),
 'LRF016': ('medium', 'copytruncate can lose writes and ignores create'),
 'LRF017': ('high', 'Rotation count below policy'),
 'LRF018': ('high', 'Nominal count-times-period below policy'),
 'LRF019': ('medium', 'Size trigger prevents time-based retention inference'),
 'LRF020': ('high', 'Infinite rotation requires explicit policy approval'),
 'LRF021': ('high', 'Duplicate log target in jobs'),
 'LRF022': ('high', 'Creation ownership differs from effective rotation identity'),
 'LRF023': ('medium', 'No explicit create or copytruncate behavior declared'),
 'LRF024': ('high', 'Privileged invocation uses non-root rotation identity in untrusted chain'),
 'LRD001': ('high', 'New rotation job requires review'),
 'LRD002': ('high', 'Rotation job removed; review evidence continuity'),
 'LRD003': ('high', 'Effective job configuration changed'),
 'LRD004': ('high', 'Filesystem trust metadata changed'),
 'LRD005': ('high', 'Invocation identity changed'),
}


def under(p, prefixes):
    return any(x == '/' or p == x or p.startswith(x + '/') for x in prefixes)


def untrusted(row, p):
    mode = int(row['mode'], 8)
    return row['uid'] not in p['trusted_uids'] or bool(mode & 0o002) or bool(mode & 0o020 and row['gid'] not in p['trusted_gids'])


def audit(s, p):
    hits = Counter()
    jobs, entries = s['jobs'], s['metadata']
    counts = Counter(j['log'] for j in jobs.values())
    for jid, j in sorted(jobs.items()):
        def add(rule, field): hits[rule, jid, field] += 1
        privileged = s['run_uid'] == 0
        effective_uid = j['su']['uid'] if j['su'] is not None else s['run_uid']
        effective_gid = j['su']['gid'] if j['su'] is not None else s['run_gid']
        def check(target, kind, field, root_operation=False, approved=False):
            bad = False
            for node, expected in [(x, 'dir') for x in parents(target)] + [(target, kind)]:
                row = entries.get(node)
                if row is None:
                    add('LRF001', field); bad = True; continue
                if row['kind'] != expected:
                    add('LRF002', field); bad = True; continue
                if untrusted(row, p):
                    bad = True
                    if root_operation: add('LRF003', field)
                if expected == 'file' and row['nlink'] != 1: add('LRF004', field)
            if approved:
                row = entries.get(target)
                if not row or not row['sha256'] or p['approved_files'].get(target) != row['sha256']:
                    add('LRF013' if root_operation else 'LRF014', field)
            return bad
        check(j['config'], 'file', 'config', privileged, True)
        risky = check(j['log'], 'file', 'log', effective_uid == 0)
        if j['olddir'] is not None:
            risky |= check(j['olddir'], 'dir', 'olddir', effective_uid == 0)
        if privileged and risky:
            if effective_uid == 0: add('LRF009', 'su')
            else: add('LRF024', 'su')
        for field in ('log', 'olddir'):
            if j[field] is not None and not under(j[field], p['protected_prefixes']): add('LRF005', field)
        row = entries.get(j['log'])
        if row and row['kind'] == 'file':
            if int(row['mode'], 8) & 0o027: add('LRF006', 'log')
            if row['uid'] != effective_uid: add('LRF008', 'su')
        if j['create'] is not None:
            if int(j['create']['mode'], 8) & 0o7027: add('LRF007', 'create')
            if (j['create']['uid'], j['create']['gid']) != (effective_uid, effective_gid): add('LRF022', 'create')
        elif not j['copytruncate']: add('LRF023', 'create')
        for h in j['hooks']:
            field = 'hook:' + h['phase']
            if h['script_sha256'] not in p['approved_scripts']: add('LRF010' if privileged else 'LRF011', field)
            if not h['dependencies']: add('LRF012', field)
            for dep in h['dependencies']: check(dep, 'file', field, privileged, True)
        if j['copytruncate']:
            if not p['allow_copytruncate']: add('LRF015', 'copytruncate')
            add('LRF016', 'copytruncate')
        if j['rotate'] == -1:
            if not p['allow_infinite_rotation']: add('LRF020', 'rotate')
        else:
            if j['rotate'] < p['min_rotations']: add('LRF017', 'rotate')
            if j['rotate'] * j['period_hours'] < p['min_nominal_hours']: add('LRF018', 'period_hours')
        if j['size_trigger']: add('LRF019', 'size_trigger')
        if counts[j['log']] > 1: add('LRF021', 'log')
    return hits


def canonical_job(j):
    return {**j, 'hooks': sorted(({**h, 'dependencies': sorted(h['dependencies'])} for h in j['hooks']), key=lambda h:h['phase'])}


def relevant(j):
    paths = {j['config'], j['log']}
    if j['olddir']: paths.add(j['olddir'])
    for h in j['hooks']: paths.update(h['dependencies'])
    return paths | {p for target in paths for p in parents(target)}


def compare(a, b):
    hits = Counter()
    if (a['run_uid'], a['run_gid']) != (b['run_uid'], b['run_gid']): hits['LRD005', '@snapshot', 'identity'] = 1
    for jid in sorted(a['jobs'].keys() | b['jobs'].keys()):
        old, new = a['jobs'].get(jid), b['jobs'].get(jid)
        if old is None: hits['LRD001', jid, 'job'] = 1; continue
        if new is None: hits['LRD002', jid, 'job'] = 1; continue
        x, y = canonical_job(old), canonical_job(new)
        for k in x:
            if x[k] != y[k]: hits['LRD003', jid, k] = 1
        n = sum(a['metadata'].get(p) != b['metadata'].get(p) for p in relevant(old) | relevant(new))
        if n: hits['LRD004', jid, 'metadata'] = n
    return hits


def findings(hits):
    result = []
    for (rule, job, field), count in hits.items():
        sev, msg = RULES[rule]
        result.append({'rule': rule, 'severity': sev, 'job': job, 'field': field, 'count': count, 'message': msg,
                       'fingerprint': sha256(f'{rule}\0{job}\0{field}'.encode()).hexdigest()})
    return sorted(result, key=lambda x: (-LEVELS[x['severity']], x['job'], x['rule'], x['field']))
