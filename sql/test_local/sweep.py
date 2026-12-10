import sys; sys.path.insert(0,'/tmp/pgtest')
from harness import *
db="mig_sweep"; reset(db); setup_users(db)
OW,SA,MG,ST,OT=(U[k] for k in ("OWNER","SAFAL","MGR","STAFF","OUT"))
for sql in [f"select public.add_company_member('{CO}','{SA}','admin')",f"select public.add_company_member('{CO}','{MG}','manager')",f"select public.add_company_member('{CO}','{ST}','staff')"]:
    assert run(db,"OWNER",sql+";",commit=True)[0]
# seed one row in EVERY public table that has company_id (generic columns only), as platform role
tabs=psql(db,"select c.relname from pg_class c join pg_namespace n on n.oid=c.relnamespace join pg_attribute a on a.attrelid=c.oid and a.attname='company_id' and not a.attisdropped where n.nspname='public' and c.relkind='r' order by 1")[1].split()
seeded=[]
for t in tabs:
    if t in ('companies','company_members','audit_logs','role_permissions','member_permissions'): continue
    rc,o,e=psql(db,f"insert into public.{t}(company_id) values ('{CO}') on conflict do nothing;")
    if rc==0: seeded.append(t)
    else: print("   could not seed",t,e.strip()[:80])
psql(db,"insert into public.staff_pay(staff_id,amount) select id,1 from public.staff limit 1;")
alltabs=psql(db,"select relname from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relkind='r' order by 1")[1].split()
print(f"seeded {len(seeded)} tables; sweeping {len(alltabs)} public tables")
leaks=[];dml=[]
authority={'company_members','user_roles','member_permissions','role_permissions','permission_modules','companies','audit_logs','_meta'}
rows=[]
for t in alltabs:
    cnt={}
    for who in ("anon","OUT","STAFF","MGR","SAFAL","OWNER"):
        ok,out,err=run(db,who,f"select count(*) from public.{t};")
        cnt[who]=out if ok else "denied"
    rows.append((t,cnt))
    # a no-grant persona must never see rows of business tables
    if t not in authority:
        for who in ("anon","OUT","STAFF","MGR"):
            if cnt[who] not in ("0","denied"): leaks.append((t,who,cnt[who]))
        # and must not be able to change rows or insert
        for who in ("OUT","STAFF","MGR"):
            for stmt in (f"update public.{t} set company_id=company_id;", f"delete from public.{t};"):
                ok,out,err=run(db,who,stmt)
                if ok and out not in ("UPDATE 0","DELETE 0"): dml.append((t,who,stmt,out))
            ok,out,err=run(db,who,f"insert into public.{t}(company_id) values ('{CO}');")
            if ok: dml.append((t,who,"insert",out))
    if t not in authority and t not in ('_meta',):
        # privileged personas see the seeded row
        for who in ("SAFAL","OWNER"):
            if cnt[who] in ("0","denied") and t in seeded: leaks.append((t,who,"CANNOT SEE OWN SEEDED ROW "+cnt[who]))
print("business-table rows visible to anon/outsider/staff/manager with NO grants:", leaks or "none")
print("business-table writes possible for outsider/staff/manager with NO grants:", dml or "none")
print("\ntable                    anon   OUT  STAFF  MGR  SAFAL  OWNER")
for t,c in rows: print(f"{t:24s}{c['anon']:>6}{c['OUT']:>6}{c['STAFF']:>6}{c['MGR']:>6}{c['SAFAL']:>7}{c['OWNER']:>7}")
