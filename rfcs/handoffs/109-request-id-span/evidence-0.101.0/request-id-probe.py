# Starts sui-id, sends single and parallel requests, and counts the request IDs on each log line.
# Usage: S=<work folder> python3 request-id-probe.py <sui-id binary> <port>
import subprocess,os,shutil,time,re,json,urllib.request,urllib.error,sys
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
B=sys.argv[1]; PORT=int(sys.argv[2]); W=os.environ['S']+'/rid%d'%PORT; shutil.rmtree(W,ignore_errors=True); os.makedirs(W); os.chdir(W)
env={k:v for k,v in os.environ.items() if not k.startswith('SUI_ID') and k!='RUST_LOG'}
base=f'[server]\nlisten_addr="127.0.0.1:{PORT}"\nissuer="http://localhost:{PORT}"\ncookie_secure=false\n[storage]\ndb_path="{W}/s.sqlite"\nkey_file="{W}/s.key"\n[log]\naccess_log=%s\n'
def serve(al):
    open('c.toml','w').write(base%al); f=open('log'+al,'w'); p=subprocess.Popen([B,'serve','--config','c.toml'],stdout=f,stderr=f,env=env); time.sleep(2.5); return p
def get(path,h={},data=None,m=None):
    r=urllib.request.Request(f'http://127.0.0.1:{PORT}{path}',headers=h,data=data,method=m)
    class N(urllib.request.HTTPRedirectHandler):
        def redirect_request(s,*a): return None
    try: x=urllib.request.build_opener(N).open(r)
    except urllib.error.HTTPError as e: x=e
    return x.status,dict((k.lower(),v) for k,v in x.headers.items()),x.read().decode('utf8','replace')
open('c.toml','w').write(base%'false')
r=subprocess.run([B,'setup','--config','c.toml','--admin-username','admin','--admin-email','a@example.com'],capture_output=True,text=True,env=env); print('setup',r.returncode,r.stderr[-200:] if r.returncode else '')
p=serve('true'); ansi=lambda s: re.sub(r'\x1b\[[0-9;]*m','',s)
def mark(): return os.path.getsize('logtrue')
def since(n): time.sleep(.3); return ansi(open('logtrue').read()[n:])
for name,a in {'404 html':('/nope',{}),'404 html, own id':('/nope',{'X-Request-Id':'mine-123'}),'json/oauth token':('/oauth2/token',{'Content-Type':'application/x-www-form-urlencoded'},b'grant_type=x','POST'),'bad html':('/forgot-password',{}),'authorize bad':('/oauth2/authorize?client_id=x',{}),'admin login POST':('/admin/login',{'Content-Type':'application/x-www-form-urlencoded'},b'username=a&password=b','POST'),'users api':('/api/admin/users',{})}.items():
    n=mark(); st,h,b=get(*a); l=since(n)
    i=b.find("Request ID"); body=[re.sub("<[^>]*>"," ",b[i:i+260])[:90]] if i>=0 else re.findall(r"request_id[^,}]*",b)
    print(f'== {name}: {st} header={h.get("x-request-id")} body={body[:2]}'); print(l.replace(W,'W').strip()[:900])
n=mark(); 
with ThreadPoolExecutor(24) as ex: list(ex.map(lambda i: get(['/admin/login','/nope','/','/oauth2/token'][i%4],{'X-Request-Id':'req-%04d'%i},*( (b'username=u%d&password=bad'%i,'POST') if i%4==0 else ())),range(400)))
l=since(n); C=Counter(); bad=[]
for x in l.splitlines():
    ids=set(re.findall(r'req-\d{4}',x)); k=(re.search(r'(request received|request completed|request failed|[a-z_:]+: )',x) or [''])[0]; C[k,len(ids)]+=1
    if len(ids)!=1: bad.append(x)
print('== parallel, lines by number of IDs'); [print(' ',k,v) for k,v in sorted(C.items())]; print('\n'.join(b[:260] for b in bad[:4]))
p.terminate(); p.wait()
