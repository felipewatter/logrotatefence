"""Deterministic source archive and portable zipapp, without runtime dependencies."""
from hashlib import sha256
from pathlib import Path
import sys
from zipfile import ZipFile, ZipInfo, ZIP_STORED
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from logrotatefence import __version__

def put(z,name,data):
    info=ZipInfo(name,(1980,1,1,0,0,0));info.create_system=3;info.external_attr=0o100644<<16;info.compress_type=ZIP_STORED
    z.writestr(info,data)

def main():
    dist=ROOT/'dist';dist.mkdir(exist_ok=True)
    app=dist/f'logrotatefence-{__version__}.pyz';src=dist/f'logrotatefence-{__version__}-source.zip'
    with ZipFile(app,'w') as z:
        put(z,'__main__.py',b'from logrotatefence.cli import main\nraise SystemExit(main())\n')
        for p in sorted((ROOT/'logrotatefence').glob('*.py')):put(z,p.relative_to(ROOT).as_posix(),p.read_bytes())
    patterns=['*.md','LICENSE','.gitignore','.gitattributes','pyproject.toml','logrotatefence/*.py','tests/*.py','scripts/*.py','examples/*.json','docs/*.md','docs/assets/*.svg','docs/assets/*.dot','.github/*.yml','.github/*.md','.github/workflows/*.yml','.github/ISSUE_TEMPLATE/*.yml']
    files={p for pat in patterns for p in ROOT.glob(pat)}
    with ZipFile(src,'w') as z:
        for p in sorted(files):
            if not p.is_file() or p.is_symlink() or not p.resolve().is_relative_to(ROOT):raise ValueError('unexpected source file')
            put(z,f'logrotatefence-{__version__}/'+p.relative_to(ROOT).as_posix(),p.read_bytes())
    (dist/'SHA256SUMS.txt').write_bytes(''.join(f'{sha256(p.read_bytes()).hexdigest()}  {p.name}\n' for p in (app,src)).encode())
    print('Built source archive and zipapp')
if __name__=='__main__':main()
