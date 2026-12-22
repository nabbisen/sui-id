import subprocess,sys,time,os,re,hmac,hashlib,base64,struct,threading,http.client,urllib.parse
from html.parser import HTMLParser
D=sys.argv[1]; BIN=sys.argv[2]; PORT=18802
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
    seen=set(); todo=['/admin','/me/security/overview']; fs={}
    while todo and len(seen)<160:
        u=todo.pop(0); k=u.split('?')[0].split('#')[0]
        if k in seen or 'logout' in k or not k.startswith(('/admin','/me')): continue
        seen.add(k); s,l,t=req('GET',k)
        if s in(302,303) and l: todo.append(l); continue
        if s!=200: print('GET',k,s,l); continue
        x=forms(t); todo+= [y for y in x.links if y]
        for f in x.forms:
            if f['method'].lower()=='post': fs.setdefault((re.sub(r'[0-9a-f]{8}-[0-9a-f-]{27}','{id}',f['action'] or k),re.sub(r'\s+',' ',f['text']).strip()),(k,f))
    print('pages',len(seen),'distinct post forms',len(fs))
    order=sorted(fs.items(),key=lambda kv:('logout' in kv[0][0],any(w in kv[0][0] for w in('revoke-all','mfa/disable','/delete')),kv[0]))
    for (a,txt),(pg,f) in order:
        pos=os.path.getsize(D+'/server.log'); s,l,t=req('POST',f['action'] or pg,f['f']); time.sleep(.03)
        m=re.findall(r'code=\w+ error=([^\n]*)',re.sub(r'\x1b\[[0-9;]*m','',open(D+'/server.log').read()[0:]) [-1500:]) if s>=400 else []
        if s>=400: m=m or [text(t)[-160:]]
        print(s,'|',a,'|',txt[:40],'| on',re.sub(r'[0-9a-f]{8}-[0-9a-f-]{27}','{id}',pg),'|',(l or (m[-1][:170] if m else '')))
finally:
    p.terminate(); p.wait(10)
for r,_,fs in os.walk(D+'/data'):
    for x in fs: print(oct(os.stat(os.path.join(r,x)).st_mode&0o777),x)
