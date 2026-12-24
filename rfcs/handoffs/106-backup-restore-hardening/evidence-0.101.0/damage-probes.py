# Damages a backup in many ways and gives each to verify and restore. S is a folder that holds the sui-id binary.
import subprocess,os,tarfile,io,shutil,time,base64
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
B=os.environ['S']+'/sui-id'; W=os.environ['S']+'/probe'; shutil.rmtree(W,ignore_errors=True); os.makedirs(W+'/tmp'); os.chdir(W)
env={k:v for k,v in os.environ.items() if not k.startswith('SUI_ID')}; env['TMPDIR']=W+'/tmp'; PP={'SUI_ID_BACKUP_PASSPHRASE':'correct horse battery staple'}
def cfg(n,d): open(n,'w').write(f'[server]\nlisten_addr="127.0.0.1:18874"\nissuer="http://localhost:18874"\ncookie_secure=false\n[storage]\ndb_path="{W}/{d}/sui-id.sqlite"\nkey_file="{W}/{d}/sui-id.key"\n')
def run(*a,e={}): return subprocess.run([B,*a],capture_output=True,text=True,env={**env,**e})
os.mkdir('d'); cfg('c.toml','d')
p=subprocess.Popen([B,'serve','--config','c.toml'],stdout=-3,stderr=-3,env=env); time.sleep(3); p.terminate(); p.wait()
print(run('backup','create','--config','c.toml','--to',W+'/b.tar').returncode, run('backup','create','--config','c.toml','--to',W+'/e.enc','--encrypt',e=PP).returncode)
s=tarfile.open('b.tar'); E=[(m.name,s.extractfile(m).read()) for m in s]; db=dict(E)['sui-id.sqlite']; raw=open('b.tar','rb').read(); enc=open('e.enc','rb').read()
def tar(rep):
    o=io.BytesIO(); t=tarfile.open(fileobj=o,mode='w',format=tarfile.USTAR_FORMAT)
    for k,b in E:
        b=rep.get(k,b)
        if b is None: continue
        i=tarfile.TarInfo(k); i.size=len(b); t.addfile(i,io.BytesIO(b))
    t.close(); return o.getvalue()
cases=[]
for f in (0,255):
  for pg in range(len(db)//4096):
    x=bytearray(db); x[pg*4096:pg*4096+4096]=bytes([f])*4096; cases.append(('page',f'{pg}/{f}',tar({'sui-id.sqlite':bytes(x)}),0))
for i in range(16): cases.append(('cut plain',i,raw[:len(raw)*i//16],0))
for n in ('1b','100b','511b','512b','513b','600b','1023b'): cases.append(('cut plain',n,raw[:int(n[:-1])],0))
for i in range(6): cases.append(('cut enc',i,enc[:len(enc)*i//6],1))
for n in ('4b','8b','12b','20b','30b','50b'): cases.append(('cut enc',n,enc[:int(n[:-1])],1))
nm=[k for k,_ in E]
for k in nm: cases.append(('entry missing',k,tar({k:None}),0)); cases.append(('entry garbage',k,tar({k:b'garbage'*20}),0)); cases.append(('entry empty',k,tar({k:b''}),0))
for off in range(0,512,16):
    x=bytearray(raw); x[off]^=0xff; cases.append(('header byte',off,bytes(x),0))
def one(c):
    kind,l,data,e=c; f=f'x{abs(hash((kind,str(l))))}'; open(f,'wb').write(data); d='r'+f; os.mkdir(d); cfg(f+'.toml',d)
    a=['--decrypt'] if e else []
    v=run('backup','verify','--from',f,*a,e=PP if e else {}); r=run('backup','restore','--config',f+'.toml','--from',f,*a,e=PP if e else {})
    left=[z for z in os.listdir(d) if 'rotation-lock' not in z]; os.unlink(f); return kind,l,v,r,left
C=Counter(); seen={}
with ThreadPoolExecutor(8) as ex:
  for kind,l,v,r,left in ex.map(one,cases):
    st='passes' if v.returncode==0 else ('damaged+step' if 'This backup is damaged' in v.stderr and 'Try an earlier backup' in v.stderr else 'OTHER')
    if (v.returncode==0)!=(r.returncode==0): print('DISAGREE',kind,l,v.stderr,r.stderr)
    if r.returncode and left: print('LEFT',kind,l,left)
    if v.returncode and v.stderr.replace('Error: ','').strip().split('\n')[0] not in r.stderr: print('TEXT DIFFERS',kind,l,v.stderr,r.stderr)
    C[kind,st]+=1; m=v.stderr.strip()[:260]
    if st=='OTHER' or kind!='page' : seen.setdefault((kind,m),[]).append(l)
for k,n in sorted(C.items()): print(k,n)
for (k,m),l in seen.items(): print(f'[{k} {l[:6]}{"..." if len(l)>6 else ""}] {m or "passes"}')
