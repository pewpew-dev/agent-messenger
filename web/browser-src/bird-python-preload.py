"""Local disposable integration fixture only: redirect exact RPC to localhost."""
import json
import os
import re
import sys
import urllib.request
import online

target=os.environ['BIRD_FIXTURE']
if not re.fullmatch(r'http://host\.docker\.internal:[0-9]+',target):
    raise SystemExit('local fixture required')

def local_post(route, packet):
    if route!='/v1/rpc':
        raise ValueError('fixture outbound disabled')
    req=urllib.request.Request(target+route,json.dumps(packet).encode(),{'Content-Type':'application/json'})
    with urllib.request.build_opener(online.NoRedirect()).open(req,timeout=20) as r:
        if r.status!=200:
            raise ValueError('synthetic relay refused')
        return json.loads(r.read(7000000))

online.Online.post=staticmethod(local_post)
try:
    online.main()
except Exception as e:
    print('Muninn fixture:',type(e).__name__,file=sys.stderr)
    sys.exit(1)
