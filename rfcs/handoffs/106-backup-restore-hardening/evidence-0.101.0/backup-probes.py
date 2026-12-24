import subprocess,os,tarfile,io,shutil,signal,time,resource,sqlite3,re,sys
B=os.environ['S']+'/sui-id'; W=os.environ['S']+'/pw'; shutil.rmtree(W,ignore_errors=True); os.makedirs(W+'/tmp'); os.chdir(W)
env={k:v for k,v in os.environ.items() if not k.startswith('SUI_ID')}; env['TMPDIR']=W+'/tmp'
def cfg(n,db,key):
    open(n,'w').write(f'[server]\nlisten_addr="127.0.0.1:18873"\nissuer="http://localhost:18873"\ncookie_secure=false\n[storage]\ndb_path="{db}"\nkey_file="{key}"\n')
def run(*a,**k):
    e=dict(env); e.update(k.pop('env',{})); r=subprocess.run([B,*a],capture_output=True,text=True,env=e,**k); return r
def show(t,r): print(f'--- {t}: exit {r.returncode}\n'+(r.stdout+r.stderr).strip().replace(W,'W')[-900:])
os.mkdir('d'); cfg('c.toml',W+'/d/sui-id.sqlite',W+'/d/sui-id.key')
p=subprocess.Popen([B,'serve','--config','c.toml'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=env)
time.sleep(3); p.terminate(); p.wait()
show('create',run('backup','create','--config','c.toml','--to',W+'/b.tar')); show('verify good',run('backup','verify','--from','b.tar'))
def ents(f): 
    s=tarfile.open(f); return [(m.name,s.extractfile(m).read()) for m in s]
def wr(f,e):
    t=tarfile.open(f,'w',format=tarfile.USTAR_FORMAT)
    for k,b in e: i=tarfile.TarInfo(k); i.size=len(b); t.addfile(i,io.BytesIO(b))
    t.close()
E=ents('b.tar'); db=dict(E)['sui-id.sqlite']; N=len(db)//4096
print('== 1 refusal text, printed'); os.mkdir('o'); cfg('o.toml',W+'/o/sui-id.sqlite',W+'/o/sui-id.key'); open('o/sui-id.sqlite','w').write('x')
show('existing db',run('backup','restore','--config','o.toml','--from','b.tar'))
print('== 2 damage sweep: one page zeroed / filled'); from collections import Counter; C=Counter(); ex={}
for fill in (b'\x00',b'\xff'):
  for pg in range(N):
    x=bytearray(db); x[pg*4096:(pg+1)*4096]=fill*4096
    wr('x.tar',[(k,bytes(x) if k=='sui-id.sqlite' else b) for k,b in E]); r=run('backup','verify','--from','x.tar')
    k=('ok' if r.returncode==0 else 'refused')+(', next step said' if 'earlier backup' in r.stderr else ', no next step'); C[k]+=1; ex.setdefault(k,r)
print(dict(C)); show('damage, no next step',ex.get('refused, no next step') or run('version'))
wr('t.tar',E); open('t2.tar','wb').write(open('t.tar','rb').read()[:200000]); show('cut-off archive',run('backup','verify','--from','t2.tar'))
print('== 3 disk full while staging (file size limit)'); os.mkdir('f'); cfg('f.toml',W+'/f/sui-id.sqlite',W+'/f/sui-id.key')
def lim(): signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
for L in (300000,):
    os.makedirs('f',exist_ok=True)
    # check copy goes to TMPDIR and would hit the limit first, so measure through strace-injected failure below
r=subprocess.run(['strace','-f','-qq','-o','/dev/null','-e','trace=fsync','-e','inject=fsync:error=ENOSPC:when=1',B,'backup','restore','--config','f.toml','--from','b.tar'],capture_output=True,text=True,env=env); show('first sync fails',r); print('left:',[(f,oct(os.stat('f/'+f).st_mode&0o777),os.path.getsize('f/'+f)) for f in sorted(os.listdir('f'))])
r=subprocess.run(['strace','-f','-qq','-o','/dev/null','-e','trace=fsync','-e','inject=fsync:error=ENOSPC:when=2',B,'backup','restore','--config','f.toml','--from','b.tar'],capture_output=True,text=True,env=env); print('second sync fails, left:',sorted(os.listdir('f')))
print('== 4 bare --to: which directories are synced')
for to in ('bare.tar',W+'/full.tar'):
    r=subprocess.run(['strace','-f','-y','-qq','-e','trace=fsync,fdatasync',B,'backup','create','--config','c.toml','--to',to],capture_output=True,text=True,env=env)
    print(to.replace(W,'W'),[m.replace(W,'W') for m in re.findall(r'sync\(\d+<([^>]*)>',r.stderr) if not m.startswith(W+'/tmp')])
print('== 5 key-to-file spelled another way, fresh host'); key=open('d/sui-id.key').read().strip()
r=run('backup','create','--config','c.toml','--to',W+'/e.enc','--encrypt',env={'SUI_ID_MASTER_KEY':key,'SUI_ID_BACKUP_PASSPHRASE':'correct horse battery staple'}); print('enc create',r.returncode,r.stderr[-200:])
os.mkdir('g'); cfg('g.toml',W+'/g/sui-id.sqlite',W+'/g/sui-id.key')
show('restore',run('backup','restore','--config','g.toml','--from','e.enc','--decrypt','--key-to-file',W+'/g/../g/sui-id.sqlite',env={'SUI_ID_BACKUP_PASSPHRASE':'correct horse battery staple'}))
for f in sorted(os.listdir('g')): b=open('g/'+f,'rb').read(); print(' ',f,len(b),'IS THE MASTER KEY' if b.strip()==key.encode() else '')
print('== 6 wrong key in environment'); os.mkdir('k'); cfg('k.toml',W+'/k/sui-id.sqlite',W+'/k/sui-id.key'); import base64
show('restore',run('backup','restore','--config','k.toml','--from','b.tar',env={'SUI_ID_MASTER_KEY':base64.b64encode(b'x'*32).decode()}))
