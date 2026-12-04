"""Static security review of normalized logrotate snapshots."""
import argparse
import json
import sys
from . import __version__
from .model import load, snapshot, policy, InputError
from .engine import audit, compare, findings, LEVELS, RULES


def sarif(report):
    def level(s): return 'error' if LEVELS[s] >= 3 else 'warning' if s == 'medium' else 'note'
    return {'version':'2.1.0', '$schema':'https://json.schemastore.org/sarif-2.1.0.json', 'runs':[{
        'tool':{'driver':{'name':'LogRotateFence','version':__version__, 'rules':[
            {'id':k,'shortDescription':{'text':v[1]},'defaultConfiguration':{'level':level(v[0])}} for k,v in sorted(RULES.items())]}},
        'properties':{k:v for k,v in report.items() if k!='findings'},
        'results':[{'ruleId':f['rule'],'level':level(f['severity']), 'message':{'text':f"{f['job']} {f['field']}: {f['message']} ({f['count']})"},
                    'partialFingerprints':{'logrotateFence/v1':f['fingerprint']}} for f in report['findings']]}]}


def main(argv=None):
    parser=argparse.ArgumentParser(prog='logrotatefence',description=__doc__)
    parser.add_argument('--version',action='version',version=__version__)
    subs=parser.add_subparsers(dest='cmd',required=True)
    for cmd in ('audit','diff'):
        p=subs.add_parser(cmd); p.add_argument('--snapshot',required=True); p.add_argument('--policy',required=True)
        p.add_argument('--format',choices=('text','json','sarif'),default='text'); p.add_argument('--fail-on',choices=tuple(LEVELS),default='high')
        if cmd=='diff': p.add_argument('--baseline',required=True)
    args=parser.parse_args(argv)
    try:
        doc,d=load(args.snapshot); s=snapshot(doc)
        doc,pd=load(args.policy); p=policy(doc)
        hashes={'snapshot':d,'policy':pd}; hits=audit(s,p)
        if args.cmd=='diff':
            doc,bd=load(args.baseline); hashes['baseline']=bd; hits.update(compare(snapshot(doc),s))
    except InputError as exc:
        print(f'Input rejected: {exc}',file=sys.stderr); return 2
    rows=findings(hits); passed=not any(LEVELS[f['severity']]>=LEVELS[args.fail_on] for f in rows)
    report={'schema_version':1,'tool_version':__version__,'inputs_sha256':hashes,'threshold':args.fail_on,'passed':passed,
            'counts':{x:sum(f['severity']==x for f in rows) for x in LEVELS},'findings':rows}
    if args.format=='json': print(json.dumps(report,sort_keys=True,indent=2))
    elif args.format=='sarif': print(json.dumps(sarif(report),sort_keys=True,indent=2))
    else:
        print('Gate:', 'PASS' if passed else 'BLOCK')
        for f in rows: print(f"{f['severity'].upper():8} {f['rule']} {f['job']} {f['field']}: {f['message']} ({f['count']})")
        print('Counts:', ' '.join(f'{k}={v}' for k,v in report['counts'].items()))
    return 0 if passed else 1
