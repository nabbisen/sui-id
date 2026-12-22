import subprocess,os,sys,sqlite3,tarfile,io,json,time,shutil,stat
S,B=sys.argv[1:3]; os.umask(0o022)
env={k:v for k,v in os.environ.items() if not k.startswith('SUI_ID')}
def run(d,*a,t=60):
    r=subprocess.run([B,*a],cwd=d,env=env,capture_output=True,text=True,timeout=t,stdin=subprocess.DEVNULL); return r.returncode,(r.stdout+r.stderr).strip()
A=S+'/a'; cfg=open(A+'/sui-id.toml').read().replace('8801','18803'); open(A+'/sui-id.toml','w').write(cfg)
p=subprocess.Popen([B,'serve'],cwd=A,env=env,stdout=open(S+'/serve.log','w'),stderr=subprocess.STDOUT); 
for _ in range(100):
    time.sleep(.2)
    if os.path.exists(A+'/sui-id.key') and 'listening' in open(S+'/serve.log').read().lower(): break
time.sleep(1); p.terminate(); p.wait(15)
print('PRODUCTION-PATH MODES (umask 022):',{f:oct(os.stat(A+'/'+f).st_mode&0o777) for f in sorted(os.listdir(A))})
print('backup create',run(A,'backup','create','--to','good.tar')[0], oct(os.stat(A+'/good.tar').st_mode&0o777))
print('verify good',run(A,'backup','verify','--from','good.tar'))
def rebuild(out,edit):
    src=tarfile.open(A+'/good.tar'); o=tarfile.open(out,'w',format=tarfile.USTAR_FORMAT)
    for m in src.getmembers():
        b=edit(m.name,src.extractfile(m).read()); i=tarfile.TarInfo(m.name); i.size=len(b); i.mode=0o600; o.addfile(i,io.BytesIO(b))
    o.close()
def newer(n,b):
    if 'MANIFEST' in n.upper(): j=json.loads(b); j['format_version']+=1; return json.dumps(j).encode()
    return b
def corrupt(n,b):
    if 'MANIFEST' in n.upper() or len(b)<8192: return b
    b=bytearray(b); ps=int.from_bytes(b[16:18],'big'); N=len(b)//ps
    for pg in range(N//2,N//2+6): b[pg*ps:pg*ps+ps]=b'\xa5'*ps
    return bytes(b)
def target(name):
    d=S+'/'+name; shutil.rmtree(d,ignore_errors=True); os.makedirs(d); open(d+'/sui-id.toml','w').write(cfg); return d
for name,ed in (('newer-format',newer),('corrupt-db',corrupt)):
    f=f'{S}/{name}.tar'; rebuild(f,ed); d=target('t-'+name)
    print('\n##',name); r=run(A,'backup','verify','--from',f); print(' verify  exit',r[0],'|',r[1][-330:])
    r=run(d,'backup','restore','--from',f); print(' restore exit',r[0],'|',r[1][-330:]); print(' files written:',sorted(x for x in os.listdir(d) if x!='sui-id.toml'))
    if os.path.exists(d+'/sui-id.sqlite'):
        try: print(' integrity_check of restored db:',str(sqlite3.connect(d+'/sui-id.sqlite').execute('pragma integrity_check').fetchall())[:160])
        except Exception as e: print(' integrity:',e)
# parent directory cannot be created
d=target('t-parent'); open(d+'/afile','w').write('x'); open(d+'/sui-id.toml','w').write(cfg.replace('./sui-id.sqlite','./afile/sub/sui-id.sqlite')); print('\n## parent cannot be created'); print(run(d,'backup','restore','--from',A+'/good.tar'))
