# Same, using only what the server itself writes, then asking the real server to start. Control: without the old log.
import atexit
import subprocess,os,sys,sqlite3,time,shutil,signal,http.client,urllib.parse,re
S,B=sys.argv[1:3]; env={k:v for k,v in os.environ.items() if not k.startswith('SUI_ID')}
d=S+'/w2'; shutil.rmtree(d,ignore_errors=True); os.makedirs(d); PORT=18806
def run(cwd,*a): r=subprocess.run([B,*a],cwd=cwd,env=env,capture_output=True,text=True,timeout=60,stdin=subprocess.DEVNULL); return r.returncode,(r.stdout+r.stderr).strip()[-260:]
def serve(cwd,log):
    p=subprocess.Popen([B,'serve'],cwd=cwd,env=env,stdout=open(log,'w'),stderr=subprocess.STDOUT); atexit.register(lambda: p.poll() is None and p.kill()); time.sleep(.5); assert p.poll() is None, open(log).read()[-300:]; return p
run(d,'init'); c=open(d+'/sui-id.toml').read().replace('8801',str(PORT)); open(d+'/sui-id.toml','w').write(c)
env['SUI_ID_ADMIN_PASSWORD']='throwaway-Only-4-this-run'; print('setup',run(d,'setup','--admin-username','root')[0]); del env['SUI_ID_ADMIN_PASSWORD']
p=serve(d,S+'/a.log'); time.sleep(3); p.terminate(); p.wait(15); print('backup',run(d,'backup','create','--to','b.tar')[0])
p=serve(d,S+'/a.log'); time.sleep(3)
from html import unescape
codes=[]
for i in range(14):   # failed sign-ins, which the server itself records in the audit log
    c=http.client.HTTPConnection('127.0.0.1',PORT); c.request('GET','/admin/login'); r=c.getresponse(); t=r.read().decode(); ck=(r.getheader('set-cookie') or '').split(';')[0]; m=re.search(r'name="_csrf" value="([^"]+)"',t); tok=m.group(1) if m else ''
    c=http.client.HTTPConnection('127.0.0.1',PORT); c.request('POST','/admin/login',urllib.parse.urlencode(dict(_csrf=tok,username=f'nobody{i}',password='wrong-wrong-wrong')),{'Content-Type':'application/x-www-form-urlencoded','Cookie':ck}); r=c.getresponse(); r.read(); codes.append(r.status)
print('failed sign-ins',codes)
p.send_signal(signal.SIGKILL); p.wait()
sz=lambda x:{f:os.path.getsize(x+'/'+f) for f in sorted(os.listdir(x)) if 'sqlite' in f}
print('after kill -9',sz(d))
for name,rm in (('AS RESTORE DOES IT',False),('CONTROL: old -wal and -shm removed first',True)):
    x=S+'/r'+str(rm); shutil.rmtree(x,ignore_errors=True); shutil.copytree(d,x)
    if rm: [os.remove(x+'/sui-id.sqlite'+e) for e in('-wal','-shm') if os.path.exists(x+'/sui-id.sqlite'+e)]
    print('\n##',name); print(' restore',run(x,'backup','restore','--from','b.tar','--force'))
    y=S+'/chk'; shutil.rmtree(y,ignore_errors=True); shutil.copytree(x,y)
    try: q=sqlite3.connect(y+'/sui-id.sqlite'); print(' integrity',str(q.execute('pragma integrity_check').fetchall())[:200])
    except Exception as e: print(' cannot open:',e)
    p=serve(x,S+'/s.log'); time.sleep(3); rc=p.poll()
    print(' server:', 'running' if rc is None else f'exited {rc}'); t=re.sub(r'\x1b\[[0-9;]*m','',open(S+'/s.log').read()); 
    if rc is not None: print('  ',t.strip()[-420:])
    else: p.terminate(); p.wait(15)
    pass
