import subprocess,sys,time,os,re,hmac,hashlib,base64,struct,threading,http.client,urllib.parse
from html.parser import HTMLParser
D=sys.argv[1]; BIN=sys.argv[2]; PORT=int(sys.argv[3])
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
        elif t=='select' and s.cur is not None: s.sel=a.get('name')
        elif t=='option' and s.cur is not None and getattr(s,'sel',None) and (s.sel not in s.cur['f'] or 'selected' in a): s.cur['f'][s.sel]=a.get('value','')
        elif t=='textarea' and s.cur is not None and a.get('name'): s.cur['f'].setdefault(a['name'],'')
        elif t=='button': s.btn=True
        elif t=='a': s.links.append(a.get('href',''))
    def handle_endtag(s,t):
        if t=='form': s.cur=None
        if t=='button': s.btn=False
        if t=='select': s.sel=None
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
    def st(t): 
        x=text(t); return x.replace('Skip to main content sui-id ','')[:170]
    def go(jar,m,p,f=None):   # follow to the last page, as a browser does
        trail=[p]; s,l,t=req(m,p,f,jar=jar)
        for _ in range(8):
            if s!=303 and s!=308: break
            trail.append(l); s,l,t=req('GET',l,jar=jar)
        return s,trail,t
    def signin(who,w,start,jar=None):
        jar={} if jar is None else jar; s,tr,t=go(jar,'GET',start); shown=st(t)
        fm=[x for x in forms(t).forms if 'password' in x['f']]
        if not fm: return jar,s,tr,t,shown
        f=fm[0]['f']; f.update(username=who,password=w); s,tr2,t=go(jar,'POST','/admin/login',f); return jar,s,tr+['POST']+tr2,t,shown
    def P(k,r): print(f'{k}\n    sign-in page: {r[4][:120]}\n    {r[1]} {" > ".join(r[2])}\n    lands on: {st(r[3])[:150]}')
    pwa='alice-alice-alice'
    M=signin('alice',pwa,'/admin/login?next=/me/security/overview')[0]
    s,tr,t=go(M,'GET','/me/security/mfa'); fs=forms(t); print('mfa page',s,[(x['action'],sorted(x['f'])) for x in fs.forms if 'mfa' in x['action'] or 'step' in x['action']],[x for x in fs.links if 'mfa' in x][:6])
    x=[x for x in fs.forms if 'mfa' in x['action']]
    if x: s,tr,t=go(M,x[0]['method'].upper(),x[0]['action'],x[0]['f'] if x[0]['method'].lower()=='post' else None)
    else: s,tr,t=go(M,'GET',[x for x in fs.links if 'mfa' in x][-1])
    print('enrol page',s,tr); sm=re.search(r'\b([A-Z2-7]{32,})\b',text(t)) or re.search(r'secret=([A-Z2-7]+)',t); f=[y for y in forms(t).forms if 'code' in y['f'] or 'mfa' in y['action']]
    f=[y for y in f if 'code' in y['f']][0]; f['f']['code']=totp(sm.group(1)); s,tr,t=go(M,'POST',f['action'],f['f']); print('enrolled',s,tr)
    time.sleep(30-time.time()%30+.5)
    for who,w,sc in(('alice',pwa,sm.group(1)),('admin',pw.group(2),sec)):
        A={}; r=signin(who,w,'/',A); fm=[x for x in forms(r[3]).forms if 'code' in x['f']]
        if not fm: print(who,'no second-factor step:',r[1],' > '.join(r[2]),st(r[3])[:150]); continue
        fm=fm[0]; fm['f']['code']=totp(sc); s,tr,t=go(A,'POST','/admin/login/mfa',fm['f']); print(who,'with a second factor, bare address:',s,' > '.join(r[2]+['CODE']+tr),'|',st(t)[:80])
finally:
    p.terminate(); p.wait(10)
for r,_,fs in os.walk(D+'/data'):
    for x in fs: print(oct(os.stat(os.path.join(r,x)).st_mode&0o777),x)
