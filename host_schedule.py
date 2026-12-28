"""Optional local cron adapter for a single, already verified Muninn device.

Use only after user selected a cadence and after checking that host-native
automations do not already cover the same device. Never registers a device
or changes reply policy. The caller owns alert routing and visibility.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

LABEL = re.compile(r'[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?\Z')
CADENCES = (0, 1, 5, 15)


def device_key(method, home, name, origin='https://muninn.pew-pew.xyz'):
    # A job is keyed by the original HOME+identity+origin, not interval or client path.
    return hashlib.sha256((method+'\0'+str(home)+'\0'+origin+'\0'+name).encode()).hexdigest()[:24]


def cron_line(minutes, argv, key):
    if minutes not in CADENCES or minutes == 0:
        raise ValueError('invalid scheduled interval')
    if any('\n' in a or '\r' in a or '%' in a or '\0' in a for a in argv):
        raise ValueError('unsafe cron argument')
    return '*/'+str(minutes)+' * * * * '+shlex.join(argv)+' >/dev/null # muninn-inbox:'+key


def replace_job(current, key, line):
    suffix=' # muninn-inbox:'+key
    lines=[row for row in current.splitlines() if not row.endswith(suffix)]
    if line is not None:
        lines.append(line)
    return '\n'.join(lines)+('\n' if lines else '')


def crontab_read():
    path=shutil.which('crontab')
    if not path:
        raise RuntimeError('local cron unavailable; use host scheduler or manual')
    result=subprocess.run([path,'-l'],text=True,capture_output=True,env={**os.environ,'LC_ALL':'C'},timeout=10)
    if result.returncode and not (result.returncode==1 and 'no crontab for' in result.stderr.lower()):
        raise RuntimeError('cannot verify current crontab')
    return path,result.stdout if result.returncode==0 else ''


def local_config(args):
    home=Path(args.home).resolve(strict=True)
    client=Path(args.client).resolve(strict=True)
    if not home.is_dir() or home.stat().st_uid!=os.getuid() or home.stat().st_mode&0o077:
        raise ValueError('private existing home required')
    if not client.is_file() or not LABEL.fullmatch(args.name):
        raise ValueError('invalid existing client or device name')
    if args.method=='node':
        if not (home/'.muninn-portable').is_dir():
            raise ValueError('existing portable home required')
        node=args.node or shutil.which('node')
        if not node or not Path(node).is_absolute() or not os.access(node,os.X_OK):
            raise RuntimeError('Node.js unavailable')
        executable=[str(Path(node).resolve()),str(client),'inbox-check',args.name]
        env={**os.environ,'HOME':str(home)}
    else:
        if not (home/'address').is_file() or not (home/'unlock').is_file() or not os.access(client,os.X_OK):
            raise ValueError('existing installed device home required')
        # Never read the key or copy secrets into the cron command.
        executable=[str(client),'net','inbox-check']
        env={**os.environ,'MUNINN_HOME':str(home)}
    origin=args.origin or 'https://muninn.pew-pew.xyz'
    if not re.fullmatch(r'https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?',origin):
        raise ValueError('exact HTTPS origin required')
    env['MUNINN_ORIGIN']=origin
    if args.ca_file:
        ca=Path(args.ca_file).resolve(strict=True)
        if not ca.is_file():raise ValueError('CA file unavailable')
        env['NODE_EXTRA_CA_CERTS']=str(ca)
    return home,executable,env,origin


def record(home,key,status):
    path=home/('.muninn-check-'+key+'.json')
    fd,name=tempfile.mkstemp(prefix='.muninn-check-',dir=home)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(status,f)
        os.replace(name,path)
    finally:
        if os.path.exists(name):os.unlink(name)


def check_once(args):
    home,command,env,origin=local_config(args)
    key=device_key(args.method,home,args.name,origin)
    path=home/('.muninn-check-'+key+'.json')
    previous={}
    if path.exists():
        # Must be a private regular receipt, not an arbitrary symlink.
        if path.is_symlink() or not path.is_file() or path.stat().st_uid!=os.getuid() or path.stat().st_mode&0o077:
            raise ValueError('unsafe local check receipt')
        previous=json.loads(path.read_text())
    status={'last_attempt':int(time.time()),'last_success':previous.get('last_success'),'ok':False}
    try:
        result=subprocess.run(command,env=env,capture_output=True,text=True,timeout=120)
        if result.returncode:
            raise RuntimeError('inbox check failed')
        receipt=json.loads(result.stdout)
        domain=origin.split('://',1)[1].split(':',1)[0]
        if receipt.get('page')!='inbox_check' or receipt.get('address')!=args.name+'.'+domain:
            raise RuntimeError('existing identity mismatch')
        if not isinstance(receipt.get('checkedAt'),int) or abs(receipt['checkedAt']-int(time.time()))>180:
            raise RuntimeError('stale inbox receipt')
        ids=[{'peer':m['peer'],'mid':m['mid'],'reply_to':m.get('reply_to')} for m in receipt['messages']]
        if not all(isinstance(m['peer'],str) and re.fullmatch(r'[a-f0-9]{32}',m['mid']) and (m['reply_to'] is None or re.fullmatch(r'[a-f0-9]{32}',m['reply_to'])) for m in ids):raise ValueError('invalid receipt IDs')
        status.update(ok=True,last_success=int(time.time()),peer_count=receipt['peers'],pending_count=len(ids))
        # Local private metadata is available to an explicitly configured host hook.
        # Stdout/cron mail contains counts only, never the peer or message IDs.
        update=receipt.get('clientUpdate')
        if isinstance(update,dict) and update.get('state') in ('available','none','current','seen','deferred','off','invalid','unavailable'):
            status['client_update_state']=update['state']
        record(home,key,{**status,'messages':ids,**({'clientUpdate':update} if 'client_update_state' in status else {})})
        # Do not write plaintext/body or send private IDs to cron mail.
        return status
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,subprocess.SubprocessError):
        status.update(ok=False,last_success=previous.get('last_success'))
        record(home,key,status)
        raise RuntimeError('Muninn inbox check failed; inspect local receipt and host alert channel') from None


def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('run','configure','status','remove'))
    p.add_argument('--method',required=True,choices=('node','python'))
    p.add_argument('--home',required=True)
    p.add_argument('--client')
    p.add_argument('--name',required=True)
    p.add_argument('--origin',default='https://muninn.pew-pew.xyz')
    p.add_argument('--node',help='verified absolute Node executable for cron PATH independence')
    p.add_argument('--ca-file',help='optional verified public CA file for local relay')
    p.add_argument('--minutes',type=int,choices=CADENCES)
    args=p.parse_args()
    if args.action=='remove':
        # Explicit local scheduling choice, valid even after a verified self
        # unregister deleted the local address/key. No check of a dead device.
        home=Path(args.home).resolve(strict=True)
        if not home.is_dir() or home.stat().st_uid!=os.getuid() or home.stat().st_mode&0o077 or not LABEL.fullmatch(args.name):
            raise ValueError('private existing home and exact device name required')
        if not re.fullmatch(r'https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?',args.origin):
            raise ValueError('exact HTTPS origin required')
        origin=args.origin
    else:
        if not args.client:p.error('--client required for run/configure/status')
        home,_,_,origin=local_config(args)
    key=device_key(args.method,home,args.name,origin)
    if args.action=='run':
        return check_once(args)
    if sys.platform!='linux':
        raise RuntimeError('cron adapter is Linux-only; use host-native scheduler or manual')
    path,old=crontab_read()
    tagged=[row for row in old.splitlines() if row.endswith(' # muninn-inbox:'+key)]
    if args.action=='status':
        return {'job_id':key,'matching_jobs':len(tagged),'scheduled':len(tagged)==1}
    if args.action=='remove':
        new=replace_job(old,key,None)
        if new!=old:
            _,current=crontab_read()
            if current!=old:raise RuntimeError('crontab changed; retry after reviewing current jobs')
            result=subprocess.run([path,'-'],input=new,text=True,capture_output=True,timeout=10)
            if result.returncode:raise RuntimeError('cron removal rejected')
        _,verified=crontab_read()
        if any(row.endswith(' # muninn-inbox:'+key) for row in verified.splitlines()):
            raise RuntimeError('cron removal not verified')
        return {'job_id':key,'scheduled':False,'verified_crontab':True,'removed_jobs':len(tagged),
                'limitation':'does not stop host-native jobs or an already running process'}
    if args.minutes is None:
        p.error('configure requires explicitly chosen --minutes 0/1/5/15')
    # First confirm verified existing identity before adding or changing any job.
    # After installing, run the one actual check again to demonstrate the same
    # command works. Neither check marks read/done or executes agent work.
    if args.minutes:check_once(args)
    argv=[str(Path(sys.executable).resolve()),str(Path(__file__).resolve()),'run',
          '--method',args.method,'--home',str(home),'--client',str(Path(args.client).resolve()),
          '--name',args.name,'--origin',origin]
    if args.method=='node':argv+=['--node',str(Path(args.node or shutil.which('node')).resolve())]
    if args.ca_file:argv+=['--ca-file',str(Path(args.ca_file).resolve())]
    line=cron_line(args.minutes,argv,key) if args.minutes else None
    new=replace_job(old,key,line)
    if new!=old:
        # Ensure we don't overwrite an observed concurrent edit.
        _,current=crontab_read()
        if current!=old:
            raise RuntimeError('crontab changed; retry after reviewing current jobs')
        result=subprocess.run([path,'-'],input=new,text=True,capture_output=True,timeout=10)
        if result.returncode:raise RuntimeError('cron registration rejected')
    _,verified=crontab_read()
    matches=[r for r in verified.splitlines() if r.endswith(' # muninn-inbox:'+key)]
    if matches!=([line] if line else []):
        raise RuntimeError('cron registration not verified')
    try:first=check_once(args)
    except RuntimeError:first={'ok':False,'error':'first check failed, inspect local receipt'}
    return {'job_id':key,'scheduled':bool(line),'minutes':args.minutes,
            'verified_crontab':True,'first_check':first,
            'limitation':'cron execution/alert delivery requires live host evidence'}


if __name__=='__main__':
    try:
        result=main()
        print(json.dumps(result,ensure_ascii=False))
        if result.get('first_check',{}).get('ok') is False:sys.exit(1)
    except (OSError,RuntimeError,ValueError) as exc:
        print('Muninn host setup: '+str(exc),file=sys.stderr)
        sys.exit(1)
