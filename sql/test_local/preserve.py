import subprocess,sys; sys.path.insert(0,'/tmp/pgtest')
from harness import *
reset("mig_data", apply=False)
rc,o,e=psql("mig_data","",extra=("-f","/tmp/pgtest/data_seed.sql")); assert rc==0,e
snap_sql = """select 'companies', count(*), md5(coalesce(string_agg(c::text,'|' order by c.id),'')) from public.companies c union all
select 'company_members', count(*), md5(coalesce(string_agg(m::text,'|' order by m.company_id,m.user_id),'')) from public.company_members m union all
select 'user_roles', count(*), md5(coalesce(string_agg(u::text,'|' order by u.id),'')) from public.user_roles u union all
select 'role_permissions', count(*), md5(coalesce(string_agg(r::text,'|' order by r.id),'')) from public.role_permissions r union all
select 'auth.users', count(*), md5(coalesce(string_agg(a::text,'|' order by a.id),'')) from auth.users a union all
""" + " union all\n".join(f"select '{t}', count(*), md5(coalesce(string_agg((to_jsonb(x)-'company_id'-'salary')::text,'|' order by x.id),'')) from public.{t} x" for t in ["orders","items","staff","staff_pay","followups","production","advances","outlets","dispatches","purchases","notes","materials","payments"]) + " order by 1;"
rc,before,e=psql("mig_data",snap_sql); assert rc==0,e
SAL_BEFORE=psql("mig_data","select string_agg(name||':'||salary::text,',' order by name) from public.staff;")[1].strip()
rc,o,e=psql("mig_data","",extra=("-f",MIG)); print("migration exit", rc, e[-300:] if rc else "")
rc,after,e=psql("mig_data",snap_sql); assert rc==0,e
SAL_AFTER=psql("mig_data","select string_agg(s.name||':'||ss.salary::text,',' order by s.name) from public.staff s join public.staff_salary ss on ss.staff_id=s.id;")[1].strip()
LEFT=psql("mig_data","select count(salary) from public.staff;")[1].strip()
print("SALARY moved intact into staff_salary:", SAL_BEFORE==SAL_AFTER, SAL_BEFORE, "| non-null staff.salary left:", LEFT)
assert SAL_BEFORE==SAL_AFTER and LEFT=="0"
print("BEFORE==AFTER (row counts + md5 of every pre-existing row, ignoring the added company_id column):", before==after)
if before!=after:
    import difflib; print("\n".join(difflib.unified_diff(before.splitlines(),after.splitlines(),lineterm="")))
else:
    print(after)
for q,exp in [("select count(*) from public.orders where company_id is distinct from '%s'"%CO,"0"),
              ("select count(*) from (select company_id from public.notes union all select company_id from public.staff union all select company_id from public.advances union all select company_id from public.purchases union all select company_id from public.outlets union all select company_id from public.dispatches union all select company_id from public.production union all select company_id from public.followups union all select company_id from public.items) x where company_id is distinct from '%s'"%CO,"0")]:
    print("backfill check:", psql("mig_data",q)[1].strip()==exp, "(rows with wrong/NULL company_id =", psql("mig_data",q)[1].strip(),")")
# pre-existing role_permissions + memberships behave
T("mig_data","pre-existing manager role-default (orders v+c) is honoured","MGR",f"select string_agg(module||':'||can_view::int||can_create::int||can_update::int||can_delete::int,',') from public.my_permissions('{CO}') where can_view;",("=","orders:1100"),group="PRESERVE")
T("mig_data","pre-existing manager sees the 2 orders","MGR","select count(*) from public.orders;",("=","2"),group="PRESERVE")
T("mig_data","pre-existing manager can create order (role default)","MGR","insert into public.orders(order_no) values('O-3') returning company_id;",("~",CO),group="PRESERVE")
T("mig_data","pre-existing manager cannot see payments","MGR","select count(*) from public.payments;",("=","0"),group="PRESERVE")
T("mig_data","pre-existing admin (Safal) reads payments + staff_pay","SAFAL","select (select count(*) from public.payments)||'/'||(select count(*) from public.staff_pay);",("=","1/2"),group="PRESERVE")
T("mig_data","pre-existing INACTIVE staff member has no access","STAFF","select count(*) from public.notes;",("=","0"),group="PRESERVE")
T("mig_data","owner still sees everything incl. legacy data","OWNER","select (select count(*) from public.orders)||'/'||(select count(*) from public.staff)||'/'||(select count(*) from public.advances)||'/'||(select count(*) from public.notes);",("=","2/2/1/2"),group="PRESERVE")
T("mig_data","legacy insert still works for owner (auto company)","OWNER","insert into public.notes(title,body) values('n3','b3') returning company_id;",("~",CO),group="PRESERVE")
T("mig_data","user_roles mirror untouched for existing rows","postgres","select string_agg(is_admin::text,',' order by user_id) from public.user_roles;",("=","true,true,false,false"),group="PRESERVE")
f=[r for r in RESULTS if not r['passed']]; print("PRESERVE tests:",len(RESULTS),"fail",len(f))
