import sqlite3,threading,time,os,statistics as st
f='big.sqlite'
for x in(f,f+'-wal',f+'-shm'):
    if os.path.exists(x): os.remove(x)
N=1_000_000
c=sqlite3.connect(f,isolation_level=None,check_same_thread=False); c.execute('pragma journal_mode=wal'); c.execute('pragma synchronous=normal')
c.execute('create table audit_log(seq integer primary key autoincrement, at text, actor text, action text, target text, result text, note text, hash text)'); c.execute('create index ix on audit_log(at)')
c.execute('begin'); c.executemany('insert into audit_log(at,actor,action,target,result,note,hash) values(?,?,?,?,?,?,?)',((f'2026-{1+i%12:02}-{1+i%28:02} 12:00:00.{i%1000:03}+00:00','a'*36,('auth.login.success','auth.login.failure','token.issued')[i%3],'b'*36,'ok','x'*40,'h'*64) for i in range(N))); c.execute('commit')
print('sqlite',sqlite3.sqlite_version,'rows',N,'MB',os.path.getsize(f)//2**20)
rep="select substr(at,1,7),action,count(*),count(distinct actor) from audit_log group by 1,2"
def run(shared):
    lock=threading.Lock(); stop=[0]; lat=[]
    rd=c if shared else sqlite3.connect(f'file:{f}?mode=ro',uri=True,check_same_thread=False)
    def sign():
        while not stop[0]:
            t=time.perf_counter()
            with lock: c.execute('begin immediate'); c.execute("insert into audit_log(at,actor,action,hash) values('2026-01-01','s','auth.login.success','h')"); c.execute('commit')
            lat.append((time.perf_counter()-t)*1000); time.sleep(.01)
    th=threading.Thread(target=sign); th.start(); time.sleep(.3); t=time.perf_counter()
    if shared:
        with lock: rd.execute(rep).fetchall()
    else: rd.execute(rep).fetchall()
    d=time.perf_counter()-t; stop[0]=1; th.join(); return d,max(lat),st.median(lat)
for s in(True,False):
    d,m,md=run(s); print('one connection' if s else 'own read connection',f'| report {d:.2f}s | longest sign-in write waited {m:.0f} ms | median {md:.1f} ms')
t=time.perf_counter(); n=0; last=0; mx=0
while True:
    q=time.perf_counter(); r=c.execute('select seq,at,actor,action,target,result,note,hash from audit_log where seq>? order by seq limit 500',(last,)).fetchall(); mx=max(mx,time.perf_counter()-q)
    if not r: break
    n+=len(r); last=r[-1][0]
print(f'export by pages of 500: {n} rows in {time.perf_counter()-t:.1f}s, longest page {mx*1000:.1f} ms')
t=time.perf_counter(); n=sum(1 for _ in c.execute('select * from audit_log')); print(f'one streamed query: {time.perf_counter()-t:.1f}s')
