import sys; src=open(sys.argv[1]+'/backup-checks.py').read()
head=src[:src.index("A=S+'/a'")]; exec(head); A=S+'/a'; cfg=open(A+'/sui-id.toml').read()
exec(src[src.index('def rebuild'):src.index('def newer')]); exec(src[src.index('def target'):src.index('for name,ed')])
import tempfile
raw=tarfile.open(A+'/good.tar'); nm=[m.name for m in raw.getmembers() if raw.extractfile(m).read(6)==b'SQLite'][0]; db=raw.extractfile(nm).read(); ps=int.from_bytes(db[16:18],'big'); N=len(db)//ps
hit=0
for pg in range(3,N,3):
    b=bytearray(db); o=pg*ps
    if b[o] not in (10,13): continue
    b[o+3:o+5]=b'\x00\x00' # cell count of a leaf set to zero: rows silently gone
    t=S+'/x.db'; open(t,'wb').write(b)
    try: r=str(sqlite3.connect(t).execute('pragma integrity_check').fetchall())
    except Exception as e: continue
    if "('ok'" in r: continue
    f=S+'/leaf.tar'; rebuild(f,lambda n,x:bytes(b) if n==nm else x); d=target('t-leaf')
    v=run(A,'backup','verify','--from',f); w=run(d,'backup','restore','--from',f)
    if w[0]==0:
        hit+=1
        if hit==1: print('page',pg,'\nverify',v[0],v[1][:200],'\nrestore',w[0],w[1][:300],'\nrestored db integrity:',str(sqlite3.connect(d+'/sui-id.sqlite').execute('pragma integrity_check').fetchall())[:160])
print('pages damaged where verify refused but restore succeeded:',hit)
