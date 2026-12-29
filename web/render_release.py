"""Generate only active release callouts from a single verified deployment manifest."""
import argparse
import json
import re
from pathlib import Path

WEB = Path(__file__).resolve().parent

def render(root,manifest):
    data=json.loads(manifest.read_text())
    assert set(data)=={'origin','version','wheel_sha256','node_sha256','mcp_sha256'}
    assert data['origin']=='https://muninn.pew-pew.xyz'
    version=data['version']
    assert re.fullmatch(r'\d+\.\d+\.\d+',version)
    for k in ('wheel_sha256','node_sha256','mcp_sha256'):
        assert re.fullmatch(r'[0-9a-f]{64}',data[k])
    url=f"{data['origin']}/pewpew_muninn-{version}-py3-none-linux_x86_64.whl"
    cmd=f"uv tool install {url}#sha256={data['wheel_sha256']}"
    results={}
    def update(name,replacements):
        old=(root/name).read_text()
        new=old
        for pattern,value in replacements:
            new,n=re.subn(pattern,lambda m:value,new)
            assert n==1,(name,pattern,n)
        results[name]=new
    update('index.html',[(r'(?<=<code>)uv tool install https://muninn\.pew-pew\.xyz/pewpew_muninn-\d+\.\d+\.\d+-py3-none-linux_x86_64\.whl#sha256=[a-f0-9]{64}(?=</code>)',cmd),
                         (r'(?<=<a href="/install\.html#username">)\d+\.\d+\.\d+(?= · 사용자명 등록과 에이전트 선택)',version)])
    update('START.md',[(r'(?<=`pewpew-muninn` )\d+\.\d+\.\d+[을를](?= 사용한다)',version+'를')])
    update('install.txt',[(r'(?m)^uv tool install https://muninn\.pew-pew\.xyz/pewpew_muninn-\d+\.\d+\.\d+-py3-none-linux_x86_64\.whl#sha256=[a-f0-9]{64}',cmd)])
    # Other active versions/hashes are checked, not silently patched. Release
    # authors must supply the matching complete signed document set.
    portable=(root/'portable.txt').read_text()
    assert f'운영 서비스 {version}:' in portable
    assert f"운영 배포본 SHA-256 {data['node_sha256']}" in portable
    assert f"MCP 포함 파일 SHA-256 {data['mcp_sha256']}" in portable
    return results

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest',type=Path,default=WEB/'release-current.json')
    parser.add_argument('--root',type=Path,default=WEB)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    for name,content in render(args.root,args.manifest).items():
        p=args.root/name
        if args.check:assert p.read_text()==content,name
        else:p.write_text(content)
