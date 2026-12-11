#!/usr/bin/env python3
"""Build/sign only the HXAudio directory. Never read/write the player's control output."""
import base64, datetime, json, os, re, subprocess, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
def build():
    orders=json.loads((ROOT/'hxaudio/control/orders.json').read_text())
    gate=json.loads((ROOT/'hxaudio/control/gate.json').read_text())
    if orders.get('productId')!='12466666' or gate.get('productId')!='12466666': raise ValueError('HXAudio product identity mismatch')
    kdf=orders['kdf']
    if kdf.get('algorithm')!='PBKDF2-HMAC-SHA256' or not re.fullmatch(r'[0-9a-f]{64}',kdf.get('salt','')) or not 10000<=kdf.get('iterations',0)<=2000000 or kdf.get('length')!=32: raise ValueError('Invalid HXAudio KDF')
    for key in ('orders','revoked','manual_orders','manual_revoked'):
        rows=orders.get(key,[])
        if not isinstance(rows,list) or len(rows)!=len(set(rows)) or any(not re.fullmatch('[0-9a-f]{64}',row) for row in rows): raise ValueError('Invalid order hashes')
    if not isinstance(gate.get('enabled'),bool) or type(gate.get('challenge')) is not int or gate['challenge']<0: raise ValueError('Invalid campaign')
    if not 1<=gate.get('rollout_hours',0)<=2160 or not 0<=gate.get('rollout_percent',-1)<=100: raise ValueError('Invalid rollout')
    if gate.get('phase','collect') not in ('collect','verify'): raise ValueError('Invalid verification phase')
    if type(gate.get('validation_round',0)) is not int or gate.get('validation_round',0)<0: raise ValueError('Invalid validation round')
    if type(gate.get('grace_minutes',30)) is not int or not 30<=gate.get('grace_minutes',30)<=10080: raise ValueError('Invalid grace interval')
    start=datetime.datetime.fromisoformat(gate['rollout_start'].replace('Z','+00:00'))
    if start.tzinfo is None: raise ValueError('Campaign time needs timezone')
    out=ROOT/'api/hxaudio/v1/control.json'; out.parent.mkdir(parents=True,exist_ok=True)
    previous=json.loads(out.read_text())['serial'] if out.exists() else 0
    content={'format':1,'package':'com.lab.hxaudio','productId':'12466666','serial':previous+1,
             'issued_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
             'order_gate':{**gate,'kdf':kdf,'orders':orders['orders'],'revoked':orders['revoked']}}
    body=json.dumps(content,ensure_ascii=False,separators=(',',':'),sort_keys=True).encode()
    with tempfile.TemporaryDirectory() as temp:
        key=Path(temp)/'key.pem'; key.write_text(os.environ['SALAMCLOUD_SIGNING_KEY']); key.chmod(0o600)
        data=Path(temp)/'control.json';data.write_bytes(body)
        signature=subprocess.run(['openssl','dgst','-sha256','-sign',str(key),str(data)],capture_output=True,check=True).stdout
        subprocess.run(['openssl','dgst','-sha256','-verify',str(ROOT/'keys/control-signing-public.pem'),'-signature','/dev/stdin',str(data)],input=signature,capture_output=True,check=True)
    out.write_bytes(body);out.with_suffix('.json.sig').write_text(base64.b64encode(signature).decode()+'\n')
    print('HXAudio directory signed; serial',content['serial'])
if __name__=='__main__': build()
