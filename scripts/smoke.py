from pathlib import Path
from hashlib import sha256
import sys
import subprocess
ROOT=Path(__file__).resolve().parents[1];dist=ROOT/'dist'
for line in (dist/'SHA256SUMS.txt').read_text().splitlines():
    digest,name=line.split('  ',1)
    if sha256((dist/name).read_bytes()).hexdigest()!=digest:raise SystemExit('digest mismatch')
app=next(dist.glob('*.pyz'))
for fixture,code in [('baseline.json',0),('candidate.json',1),('missing.json',2)]:
    r=subprocess.run([sys.executable,str(app),'audit','--snapshot',str(ROOT/'examples'/fixture),'--policy',str(ROOT/'examples/policy.json'),'--format','json'],cwd=dist,capture_output=True)
    if r.returncode!=code:raise SystemExit(f'unexpected exit {r.returncode}, wanted {code}')
print('Three portable CLI smoke cases and checksums passed')
