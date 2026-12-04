import copy
import json
import tempfile
import unittest
from pathlib import Path
from logrotatefence.model import snapshot, policy, load, InputError, parents
from logrotatefence.engine import audit, compare, findings, RULES

ROOT=Path(__file__).resolve().parents[1]
BASE=json.loads((ROOT/'examples/baseline.json').read_text())
POL=json.loads((ROOT/'examples/policy.json').read_text())
BAD=json.loads((ROOT/'examples/candidate.json').read_text())

def row(d,p):return next(r for r in d['metadata'] if r['path']==p)
def rules(d,p=POL):return {f['rule'] for f in findings(audit(snapshot(d),policy(p)))}

class Engine(unittest.TestCase):
    def test_clean(self):self.assertEqual(rules(BASE),set())
    def test_candidate(self):self.assertTrue({'LRF003','LRF004','LRF007','LRF009','LRF010','LRF013','LRF015','LRF016','LRF017','LRF018','LRF019','LRF022'}<=rules(BAD))
    def test_all_audit_rules(self):
        cases={
         'LRF001':lambda d:d['metadata'].remove(row(d,'/etc')),
         'LRF002':lambda d:row(d,'/var/log/app').update(kind='symlink'),
         'LRF003':lambda d:row(d,'/var/log/app').update(mode='0777'),
         'LRF004':lambda d:row(d,'/var/log/app/service.log').update(nlink=2),
         'LRF005':lambda d:d['jobs'][0].update(olddir='/etc'),
         'LRF006':lambda d:row(d,'/var/log/app/service.log').update(mode='0666'),
         'LRF007':lambda d:d['jobs'][0]['create'].update(mode='4764'),
         'LRF008':lambda d:row(d,'/var/log/app/service.log').update(uid=1000),
         'LRF009':lambda d:row(d,'/var/log/app').update(uid=1000),
         'LRF010':lambda d:d['jobs'][0]['hooks'][0].update(script_sha256='d'*64),
         'LRF011':lambda d:(d.update(run_uid=1000),d['jobs'][0]['hooks'][0].update(script_sha256='d'*64)),
         'LRF012':lambda d:d['jobs'][0]['hooks'][0].update(dependencies=[]),
         'LRF013':lambda d:row(d,'/etc/logrotate.d/app').update(sha256=None),
         'LRF014':lambda d:(d.update(run_uid=1000),row(d,'/etc/logrotate.d/app').update(sha256=None)),
         'LRF015':lambda d:d['jobs'][0].update(copytruncate=True),
         'LRF016':lambda d:d['jobs'][0].update(copytruncate=True),
         'LRF017':lambda d:d['jobs'][0].update(rotate=0),
         'LRF018':lambda d:d['jobs'][0].update(period_hours=1),
         'LRF019':lambda d:d['jobs'][0].update(size_trigger=True),
         'LRF020':lambda d:d['jobs'][0].update(rotate=-1),
         'LRF021':lambda d:d['jobs'].append({**d['jobs'][0],'id':'duplicate'}),
         'LRF022':lambda d:d['jobs'][0]['create'].update(gid=1000),
         'LRF023':lambda d:d['jobs'][0].update(create=None),
         'LRF024':lambda d:(d['jobs'][0].update(su={'uid':1000,'gid':1000}),row(d,'/var/log/app').update(uid=1000)),
        }
        self.assertEqual(set(cases),{r for r in RULES if r.startswith('LRF')})
        for rule,mutation in cases.items():
            with self.subTest(rule=rule):
                d=copy.deepcopy(BASE);mutation(d);self.assertIn(rule,rules(d))
    def test_su_does_not_apply_to_hooks(self):
        d=copy.deepcopy(BASE);d['jobs'][0].update(su={'uid':1000,'gid':1000});row(d,'/usr/local/sbin').update(uid=1000)
        self.assertIn('LRF003',rules(d))
    def test_group_boundary(self):
        d=copy.deepcopy(BASE);row(d,'/etc').update(gid=1000,mode='0775');self.assertIn('LRF003',rules(d))
        p=copy.deepcopy(POL);p['trusted_gids'].append(1000);self.assertNotIn('LRF003',rules(d,p))
    def test_prefix_boundary(self):
        d=copy.deepcopy(BASE);d['jobs'][0].update(olddir='/var/logs');self.assertIn('LRF005',rules(d))
    def test_infinite_and_copy_policy(self):
        d=copy.deepcopy(BASE);d['jobs'][0].update(rotate=-1,copytruncate=True);p=copy.deepcopy(POL);p.update(allow_infinite_rotation=True,allow_copytruncate=True)
        self.assertEqual(rules(d,p),{'LRF016'})
    def test_all_drift_rules(self):
        a=copy.deepcopy(BASE);a['jobs'].append({**a['jobs'][0],'id':'removed'});b=copy.deepcopy(BAD);b['jobs'].append({**b['jobs'][0],'id':'new'});b['run_uid']=1000
        self.assertEqual({r['rule'] for r in findings(compare(snapshot(a),snapshot(b)))},{r for r in RULES if r.startswith('LRD')})
    def test_drift_noop(self):self.assertFalse(compare(snapshot(BASE),snapshot(BASE)))
    def test_drift_order_independence(self):
        a=copy.deepcopy(BASE);a['jobs'][0]['hooks'][0]['dependencies'].append('/etc/logrotate.d/app');b=copy.deepcopy(a);b['metadata'].reverse();b['jobs'][0]['hooks'][0]['dependencies'].reverse();self.assertFalse(compare(snapshot(a),snapshot(b)))
    def test_drift_ancestor(self):
        d=copy.deepcopy(BASE);row(d,'/').update(mode='0777');self.assertIn('LRD004',{x['rule'] for x in findings(compare(snapshot(BASE),snapshot(d)))})
    def test_fingerprint_stable(self):
        d=copy.deepcopy(BAD);d['metadata'].reverse();self.assertEqual(findings(audit(snapshot(BAD),policy(POL))),findings(audit(snapshot(d),policy(POL))))
    def test_parents(self):self.assertEqual(parents('/a/b/c'),('/','/a','/a/b'));self.assertEqual(parents('/'),())

class Input(unittest.TestCase):
    def test_snapshot_rejections(self):
        mutations=[lambda d:d.update(schema_version=True),lambda d:d.update(extra=1),lambda d:d.update(run_uid=True),lambda d:d.update(jobs=[]),lambda d:d.update(jobs={}),lambda d:d['jobs'].append(d['jobs'][0]),lambda d:d['metadata'].append(d['metadata'][0]),lambda d:d['jobs'][0].update(id='bad\n'),lambda d:d['jobs'][0].update(log='/a/../b'),lambda d:d['jobs'][0].update(log='/a//b'),lambda d:d['jobs'][0].update(log='/'),lambda d:d['jobs'][0].update(log='/a/*'),lambda d:d['jobs'][0].update(log='relative'),lambda d:d['jobs'][0].update(log='/'+'x'*513),lambda d:d['jobs'][0].update(rotate=-2),lambda d:d['jobs'][0].update(period_hours=0),lambda d:d['jobs'][0].update(copytruncate=1),lambda d:d['jobs'][0].update(su={'uid':1}),lambda d:d['jobs'][0]['create'].update(mode='9999'),lambda d:d['jobs'][0]['hooks'][0].update(phase=[]),lambda d:d['jobs'][0]['hooks'][0].update(script_sha256='x'),lambda d:d['jobs'][0]['hooks'][0].update(dependencies=['/a','/a']),lambda d:d['jobs'][0]['hooks'].append(d['jobs'][0]['hooks'][0]),lambda d:d['metadata'][0].update(sha256='a'*64),lambda d:d['metadata'][0].update(kind=[]),lambda d:d['metadata'][0].update(nlink=0)]
        for i,m in enumerate(mutations):
            with self.subTest(i=i):
                d=copy.deepcopy(BASE);m(d)
                with self.assertRaises(InputError):snapshot(d)
    def test_policy_rejections(self):
        for k,v in [('trusted_uids',[]),('trusted_gids',[0,0]),('approved_scripts',['x']),('approved_files',[]),('approved_files',{'/a/..':'a'*64}),('protected_prefixes',[]),('min_rotations',0),('min_nominal_hours',True),('allow_copytruncate',1)]:
            with self.subTest(k=k):
                p=copy.deepcopy(POL);p[k]=v
                with self.assertRaises(InputError):policy(p)
    def test_load_reject(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'x'
            for b in [b'{',b'\xff',b'{"a":1,"a":2}',b'{"x":NaN}',b'['*2000,b' '*(4*1024*1024+1),b'1'*5000]:
                with self.subTest(n=len(b)):
                    p.write_bytes(b)
                    with self.assertRaises(InputError):load(p)
            with self.assertRaises(InputError):load(p.with_name('missing'))
    def test_load_hash(self):
        doc,h=load(ROOT/'examples/baseline.json');self.assertEqual(doc,BASE);self.assertEqual(len(h),64)

class ExtraBranches(unittest.TestCase):
    def test_log_not_file_and_olddir_null(self):
        d=copy.deepcopy(BASE);d['jobs'][0]['olddir']=None;row(d,'/var/log/app/service.log').update(kind='symlink')
        self.assertIn('LRF002',rules(d))
    def test_create_none_copytruncate(self):
        d=copy.deepcopy(BASE);d['jobs'][0].update(create=None,copytruncate=True)
        self.assertNotIn('LRF023',rules(d));self.assertIn('LRF015',rules(d))
