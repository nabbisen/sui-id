import re,json
seen=json.load(open('seen.json'))
def rep(f,mark,name):
    cur=None; err=[]
    for l in open(f,errors='replace'):
        m=re.match(r'S (\d+)\s*$',l)
        if m: cur=int(m.group(1)); continue
        if 'ERROR' in l: err.append((cur,re.sub(r'^.*?ERROR:?\s*','',l).strip()))
    print(f'== {name}: statements refused',len(err))
    for i,e in err[:60]: print('  ',seen[i][0].split('/')[-1] if i is not None else '?','|',e[:130],'|',(seen[i][1] if i is not None else '')[:100])
import sys
print('== PG schema'); t=open('pg.out').read(); print(len(re.findall('ERROR',t)),'errors'); print('\n'.join(x[:170] for x in re.findall(r'.*\n.*ERROR.*',t)[:25]))
print('== MY schema'); t=open('my.out',errors='replace').read(); e=re.findall(r'ERROR.*',t); print(len(e)); print('\n'.join(x[:200] for x in e[:30]))
rep('pgs.out','S','PG'); rep('mys.out','S','MariaDB')
