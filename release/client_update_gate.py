"""Release gate: compare staged downloadable client bytes to previous verified release.

Run before publishing and again against independently fetched public artifacts.
Only deployment operator installs the resulting manifest after that verification.
No credentials, HTTP publication, installation or mutable relay state.
"""
import argparse
from email.parser import BytesParser
import hashlib
import json
from pathlib import Path
import sys
import subprocess
import tempfile
from zipfile import ZipFile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from client_updates import ARTIFACTS, read_manifest, validate, version_key


def hashes(paths):
    result={}
    for kind,path in paths.items():
        with path.open('rb') as src:
            result[kind]=hashlib.file_digest(src,'sha256').hexdigest()
    return result


def gate(previous, candidate, actual):
    """Previous is verified released manifest, not arbitrary source files."""
    validate(previous)
    if actual == previous['artifacts']:
        if candidate is not None and candidate != previous:
            raise ValueError('server-only release must preserve existing client notice')
        return previous, False
    if candidate is None:
        raise ValueError('changed client artifacts require a client notice')
    validate(candidate)
    if version_key(candidate['version']) <= version_key(previous['version']):
        raise ValueError('changed client bytes require strictly newer immutable version')
    if candidate['artifacts'] != actual:
        raise ValueError('client artifact SHA256 mismatch')
    return candidate, True


def stage_versions(paths, expected):
    # Execute only locally built, trusted candidates in a throwaway HOME.
    # Public readback never executes remote bytes.
    with tempfile.TemporaryDirectory() as home:
        import os
        for kind in ('node','node_mcp'):
            result=subprocess.run(['node',str(paths[kind].resolve()),'--version'],
                  cwd=home,env={'HOME':home,'PATH':os.environ['PATH']},capture_output=True,
                  text=True,timeout=15,check=True)
            if result.stdout.strip()!=expected:
                raise ValueError('Node candidate version mismatch')
    with ZipFile(paths['python']) as wheel:
        names=[n for n in wheel.namelist() if n.endswith('.dist-info/METADATA')]
        if len(names)!=1 or wheel.getinfo(names[0]).file_size>65536:
            raise ValueError('unexpected wheel metadata')
        meta=BytesParser().parsebytes(wheel.read(names[0]))
        if meta['Name']!='pewpew-muninn' or meta['Version']!=expected:
            raise ValueError('Python candidate version mismatch')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--stage',action='store_true',help='verify locally built trusted candidate version')
    mode.add_argument('--readback',type=Path,help='verified stage receipt; compare read-back bytes only')
    p.add_argument('--previous',type=Path,required=True)
    p.add_argument('--candidate',type=Path)
    for kind in ARTIFACTS:p.add_argument('--'+kind.replace('_','-'),type=Path,required=True)
    a=p.parse_args()
    paths={kind:getattr(a,kind) for kind in ARTIFACTS}
    actual=hashes(paths)
    manifest,changed=gate(read_manifest(a.previous),read_manifest(a.candidate),actual)
    receipt=dict(client_changed=changed,manifest=manifest)
    if a.stage and changed:
        stage_versions(paths,manifest['version'])
    if a.readback and json.loads(a.readback.read_text())!=receipt:
        raise ValueError('public readback differs from verified staging receipt')
    print(json.dumps(receipt,ensure_ascii=False))


if __name__=='__main__':
    try:main()
    except (ValueError,OSError,TypeError,KeyError,subprocess.SubprocessError):sys.exit('Client update gate failed: verify previous receipt, version, notice and all three artifact hashes')
