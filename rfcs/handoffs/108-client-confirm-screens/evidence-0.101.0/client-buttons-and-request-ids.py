import subprocess,sys,time,os,re,hmac,hashlib,base64,struct,threading,http.client,urllib.parse
from html.parser import HTMLParser
D=sys.argv[1]; BIN=sys.argv[2]; PORT=18801
log=open(D+'/server.log','w')
env={k:v for k,v in os.environ.items() if not k.startswith('SUI_ID')}; env['RUST_LOG']='info'
os.umask(0o022)
p=subprocess.Popen([BIN,'dev','--bind',f'127.0.0.1:{PORT}','--db',D+'/data/dev.sqlite'],stdout=log,stderr=log,env=env,cwd=D+'/data',stdin=subprocess.DEVNULL)
class F(HTMLParser):
    def __init__(s): super().__init__(); s.forms=[];s.cur=None;s.btn=False;s.links=[]
    def handle_starttag(s,t,a):
        a=dict(a)
        if t=='form': s.cur={'action':a.get('action',''),'method':a.get('method','get'),'f':{}, 'text':''}; s.forms.append(s.cur)
        elif t=='input' and s.cur is not None and a.get('name'):
            if a.get('type') in('checkbox','radio') and 'checked' not in a: return
            s.cur['f'][a['name']]=a.get('value','')
        elif t=='button': s.btn=True
        elif t=='a': s.links.append(a.get('href',''))
    def handle_endtag(s,t):
        if t=='form': s.cur=None
        if t=='button': s.btn=False
    def handle_data(s,d):
        if s.btn and s.cur is not None: s.cur['text']+=d
ck={}
def req(m,path,form=None,hdr=None,jar=ck):
    c=http.client.HTTPConnection('127.0.0.1',PORT,timeout=20); h={'Cookie':'; '.join(f'{k}={v}' for k,v in jar.items()),'Accept':'text/html','Accept-Language':'en'}
    h.update(hdr or {}); b=None
    if form is not None: b=urllib.parse.urlencode(form); h['Content-Type']='application/x-www-form-urlencoded'
    c.request(m,path,b,h); r=c.getresponse(); t=r.read().decode('utf8','replace')
    for k,v in r.getheaders():
        if k.lower()=='set-cookie':
            n,_,x=v.split(';')[0].partition('='); jar[n]=x
    return r.status,r.getheader('location'),t
def forms(t): f=F(); f.feed(t); return f
def totp(s):
    k=base64.b32decode(s+'='*(-len(s)%8)); d=hmac.new(k,struct.pack('>Q',int(time.time())//30),hashlib.sha1).digest(); o=d[-1]&15
    return '%06d'%((struct.unpack('>I',d[o:o+4])[0]&0x7fffffff)%10**6)
def text(t): return re.sub(r'\s+',' ',re.sub(r'<[^>]+>',' ',re.sub(r'(?s)<(style|script|head).*?</\1>','',t))).strip()
try:
    for _ in range(150):
        try: req('GET','/admin/login',jar={}); break
        except OSError: time.sleep(.2)
    sl=open(D+'/server.log').read(); sec=re.search(r'admin totp \(base32\)\t(\S+)',sl).group(1); pw=re.search(r'admin\t(\S+?):(\S+)',sl)
    s,l,t=req('GET','/admin/login'); fm=[f for f in forms(t).forms if 'password' in f['f']][0]
    fm['f'].update(username=pw.group(1),password=pw.group(2)); s,l,t=req('POST',fm['action'] or '/admin/login',fm['f']); print('login',s,l)
    s,l,t=req('GET',l); fm=[f for f in forms(t).forms if 'code' in f['f']][0]; fm['f']['code']=totp(sec); s,l,t=req('POST',fm['action'] or '/admin/login/mfa',fm['f']); print('mfa',s,l)
    s,l,t=req('GET','/admin/clients'); print('clients',s)
    F1=[f for f in forms(t).forms if f['action'].endswith('/disabled')]; print('disable forms',[(f['text'],sorted(f['f'])) for f in F1])
    f=F1[0]; cid=f['action'].split('/')[3]
    s,l,t=req('POST',f['action'],f['f']); print('PRESS AS RENDERED ->',s,l,'|',text(t)[-260:])
    g=dict(f['f'],_confirmed='1'); s,l,t=req('POST',f['action'],g); print('CONTROL with _confirmed=1 ->',s,l)
    s,l,t=req('GET','/admin/clients'); f=[x for x in forms(t).forms if x['action']==f['action']][0]; print('now shows',f['text']); s,l,t=req('POST',f['action'],f['f']); print('PRESS',f['text'],'->',s)
    for u in (f'/admin/clients/{cid}',f'/admin/clients/{cid}/edit'):
        s,l,t=req('GET',u); x=forms(t); print(u[-8:],s,'rotate control:',[y['action'] for y in x.forms if 'rotate' in y['action']]+[y for y in x.links if 'rotate' in y])
    s,l,t=req('GET','/admin/audit'); print('audit actions shown:',sorted(set(re.findall(r'<td class="cell-wrap">([a-z_.]+)</td>',t)))[:8])
    for u in ('/no-such-page','/oauth2/authorize','/oauth2/authorize?max_age=x'):
        s,l,t=req('GET',u,jar={}); print(u,s,len(t),repr(text(t)[:90]))
    # request ids: slow logins in parallel with quick requests, each with its own id
    def one(i,slow):
        jar={}; 
        if slow:
            s,l,t=req('GET','/admin/login',jar=jar,hdr={'X-Request-Id':f'get-{i}'}); f=[f for f in forms(t).forms if 'password' in f['f']][0]
            f['f'].update(username=f'nobody{i}',password='wrong-wrong-wrong'); req('POST',f['action'] or '/admin/login',f['f'],{'X-Request-Id':f'slow-{i}'},jar)
        else: req('GET','/healthz',hdr={'X-Request-Id':f'quick-{i}'},jar=jar)
    for r in range(3):
        T=[threading.Thread(target=one,args=(f'{r}x{i}',i%2==0)) for i in range(16)]; [x.start() for x in T]; [x.join() for x in T]
    time.sleep(.5)
finally:
    p.terminate(); p.wait(10)
for r,_,fs in os.walk(D+'/data'):
    for x in fs: print(oct(os.stat(os.path.join(r,x)).st_mode&0o777),x)
L=re.sub(r'\x1b\[[0-9;]*m','',open(D+'/server.log').read()).splitlines(); done=[x for x in L if 'request completed' in x]; import collections
n=collections.Counter(len(re.findall(r'request_id=',x)) for x in done); print('completed lines by number of request ids on the line',dict(n)); print('received by count',dict(collections.Counter(len(re.findall(r'request_id=',x)) for x in L if 'request received' in x)))
for x in [x for x in L if len(set(re.findall(r'request_id=(\S+?)[ }]',x)))>1][:2]: print('MULTI',x[:500])
o=[x for x in L if ' WARN' in x or 'audit' in x.lower()]; print('other events',len(o),'without id',sum('request_id=' not in x for x in o)); print('\n'.join(y[:260] for y in o[-3:]))
