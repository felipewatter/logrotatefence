import json
import subprocess
import sys
import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def run(name='baseline.json',cmd='audit',*args):
    return subprocess.run([sys.executable,'-m','logrotatefence',cmd,'--snapshot',str(ROOT/'examples'/name),'--policy',str(ROOT/'examples/policy.json'),*args],cwd=ROOT,capture_output=True,text=True)
class CLI(unittest.TestCase):
    def test_pass(self):self.assertEqual(run().returncode,0)
    def test_block(self):self.assertEqual(run('candidate.json').returncode,1)
    def test_json(self):
        r=run('candidate.json','audit','--format','json');d=json.loads(r.stdout);self.assertFalse(d['passed']);self.assertEqual(sum(d['counts'].values()),len(d['findings']));self.assertNotIn('/var/log',r.stdout)
    def test_sarif(self):
        r=run('candidate.json','audit','--format','sarif');d=json.loads(r.stdout);self.assertEqual(d['version'],'2.1.0');self.assertEqual(len(d['runs'][0]['tool']['driver']['rules']),29)
    def test_diff(self):
        r=run('candidate.json','diff','--baseline',str(ROOT/'examples/baseline.json'),'--format','json');self.assertTrue(any(f['rule'].startswith('LRD') for f in json.loads(r.stdout)['findings']))
    def test_error(self):
        r=run('absent.json');self.assertEqual(r.returncode,2);self.assertFalse(r.stdout);self.assertIn('Input rejected',r.stderr)
    def test_determinism(self):self.assertEqual(run('candidate.json','audit','--format','json').stdout,run('candidate.json','audit','--format','json').stdout)
    def test_version(self):self.assertEqual(subprocess.check_output([sys.executable,'-m','logrotatefence','--version'],cwd=ROOT,text=True).strip(),'1.0.0')

class DirectCLI(unittest.TestCase):
    def call(self,name='baseline.json',cmd='audit',*extra):
        from contextlib import redirect_stdout,redirect_stderr
        from io import StringIO
        from logrotatefence.cli import main
        out,err=StringIO(),StringIO()
        args=[cmd,'--snapshot',str(ROOT/'examples'/name),'--policy',str(ROOT/'examples/policy.json'),*extra]
        with redirect_stdout(out),redirect_stderr(err):code=main(args)
        return code,out.getvalue(),err.getvalue()
    def test_direct_text(self):
        self.assertIn('PASS',self.call()[1]);self.assertIn('BLOCK',self.call('candidate.json')[1])
    def test_direct_json(self):
        code,out,_=self.call('candidate.json','diff','--baseline',str(ROOT/'examples/baseline.json'),'--format','json');self.assertEqual(code,1);self.assertEqual(len(json.loads(out)['findings']),19)
    def test_direct_sarif(self):
        code,out,_=self.call('candidate.json','audit','--format','sarif');self.assertEqual(code,1);self.assertEqual(json.loads(out)['version'],'2.1.0')
    def test_direct_error(self):
        code,out,err=self.call('absent.json');self.assertEqual(code,2);self.assertFalse(out);self.assertIn('Input rejected',err)
    def test_threshold(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            d=json.loads((ROOT/'examples/baseline.json').read_text());d['jobs'][0]['size_trigger']=True;p=Path(tmp)/'fixture.json';p.write_text(json.dumps(d))
            self.assertEqual(self.call(str(p))[0],0);self.assertEqual(self.call(str(p),'audit','--fail-on','medium')[0],1)
    def test_module_entry_point(self):
        import runpy
        from unittest.mock import patch
        from contextlib import redirect_stdout
        from io import StringIO
        with patch.object(sys,'argv',['logrotatefence','--version']),redirect_stdout(StringIO()):
            with self.assertRaises(SystemExit) as e:runpy.run_module('logrotatefence',run_name='__main__')
        self.assertEqual(e.exception.code,0)
