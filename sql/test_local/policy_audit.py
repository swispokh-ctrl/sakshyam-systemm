import sys,re,json; sys.path.insert(0,'/tmp/pgtest')
from harness import *
SQLF=open(MIG).read()
m=SQLF[SQLF.index('insert into _stage1_map'):SQLF.index('do $$',SQLF.index('insert into _stage1_map'))]
MAP=dict(re.findall(r"\('(\w+)','(\w+)'\)",m)); MAP['staff_pay']='staff_pay'
reset("mig_audit")   # fresh migrated DB, no test data
def q(sql): 
    rc,o,e=psql("mig_audit",sql); assert rc==0,e; return o.strip()
bad=[]
# 1 RLS on everywhere
t=q("select relname from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relkind='r' and not c.relrowsecurity")
print("1. public tables with RLS DISABLED:", t or "none"); 
if t: bad.append("rls-off:"+t)
# 2 mapped tables: exactly 4 policies, right cmd, right module+action, authenticated only
exp_cmd={'select':('SELECT','view'),'insert':('INSERT','create'),'update':('UPDATE','update'),'delete':('DELETE','delete')}
pol=q("select tablename||'~~'||policyname||'~~'||cmd||'~~'||roles::text||'~~'||replace(coalesce(qual,''),chr(10),' ')||'~~'||replace(coalesce(with_check,''),chr(10),' ') from pg_policies where schemaname='public'").splitlines()
by={}
for l in pol:
    tb,pn,cmd,roles,qual,wc=l.split('~~',5); by.setdefault(tb,[]).append((pn,cmd,roles,qual,wc))
ok_tables=0
for tb,mod in sorted(MAP.items()):
    ps=by.get(tb,[]); good=len(ps)==4
    seen=set()
    for pn,cmd,roles,qual,wc in ps:
        suffix=pn.replace(tb+'_mp_','')
        if suffix not in exp_cmd or pn!=f"{tb}_mp_{suffix}": good=False; continue
        ecmd,eact=exp_cmd[suffix]; seen.add(suffix)
        expr=(qual if suffix!='insert' else wc)
        if cmd!=ecmd or roles!='{authenticated}': good=False
        mm=re.findall(r"has_permission\(([^)]*)\)",expr)
        if tb=='staff_pay':
            if not mm or f"'{mod}'::text" not in mm[0] or f"'{eact}'::text" not in mm[0]: good=False
        else:
            if len(mm)<1 or not all(f"'{mod}'::text, '{eact}'::text" in x for x in mm) or 'company_id' not in mm[0]: good=False
        if suffix=='update' and (qual!=wc): good=False   # USING == WITH CHECK
    if seen!=set(exp_cmd): good=False
    ok_tables+=good
    if not good: bad.append("policy-shape:"+tb); print("   BAD", tb, ps)
print(f"2. mapped tables with exactly the intended 4 module policies: {ok_tables}/{len(MAP)}")
# 3 unmapped tables: expected exact policies
unm={tb:[x[0] for x in v] for tb,v in by.items() if tb not in MAP}
for k in sorted(unm): print("   unmapped:",k,sorted(unm[k]))
exp_unm={'companies':{'companies_admin_update','companies_member_select'},'company_members':{'members_view_self_or_admin'},'user_roles':{'user_roles_select_own'},
 'role_permissions':{'role_permissions_select_admin'},'member_permissions':{'member_permissions_select'},'permission_modules':{'permission_modules_read'},'audit_logs':{'audit_logs_admin_read'},
 'notifications':{'notifications_user_or_admin'},'documents':{'documents_admin_only'},'employees':{'employees_admin_only'}}
for tb in ['cash_account_transactions','cash_accounts','chart_of_accounts','employee_salary_history','external_record_links','integration_sync_runs','journal_entries','journal_lines','tax_rates','payroll_entries','payroll_periods']: exp_unm[tb]={tb+'_admin_only'}
okun=all(set(unm.get(k,[]))==v for k,v in exp_unm.items()) and set(unm)==set(exp_unm)
print("3. unmapped tables carry exactly the intended policies:", okun)
if not okun: bad.append("unmapped-set")
# 4 permissive / bypass scan
perm=q("select tablename||'.'||policyname from pg_policies where schemaname='public' and (qual in ('true','(true)') or with_check in ('true','(true)') or lower(coalesce(qual,'')) ~ '(^|[^a-z_])true([^a-z_]|$)' or lower(coalesce(with_check,'')) ~ '(^|[^a-z_])true([^a-z_]|$)')")
print("4a. policies containing literal TRUE:", perm or "none")
nul=q("select tablename||'.'||policyname||' '||cmd from pg_policies where schemaname='public' and ((cmd in ('SELECT','DELETE') and qual is null) or (cmd='INSERT' and with_check is null) or (cmd in ('UPDATE','ALL') and qual is null))")
print("4b. policies with NULL (unrestricted) expressions:", nul or "none")
nonauth=q("select tablename||'.'||policyname||' '||roles::text from pg_policies where schemaname='public' and roles::text<>'{authenticated}'")
print("4c. policies not restricted to {authenticated}:", nonauth or "none")
auth_all=q("select tablename||'.'||policyname from pg_policies where schemaname='public' and (policyname='auth_all' or policyname like 'rls\\_%')")
print("4d. leftover auth_all / rls_* policies:", auth_all or "none")
member=q("select tablename||'.'||policyname from pg_policies where schemaname='public' and (coalesce(qual,'') like '%is_company_member(%' or coalesce(with_check,'') like '%is_company_member(%') and tablename not in ('companies','notifications')")
print("4e. bare-membership policies outside companies/notifications:", member or "none")
for x,n in [(perm,'literal-true'),(nul,'null-expr'),(nonauth,'non-auth-role'),(auth_all,'auth_all'),(member,'bare-member')]:
    if x: bad.append(n)
# 5 grants
g1=q("select count(*) from information_schema.role_table_grants where table_schema='public' and grantee='anon'")
g2=q("select table_name||':'||privilege_type from information_schema.role_table_grants where table_schema='public' and grantee='authenticated' and privilege_type in ('TRUNCATE','REFERENCES','TRIGGER')")
g3=q("select table_name||':'||p from (select table_name, string_agg(privilege_type,',' order by privilege_type) p from information_schema.role_table_grants where table_schema='public' and grantee='authenticated' and table_name in ('user_roles','company_members','role_permissions','member_permissions','permission_modules','audit_logs') group by table_name) s order by 1")
g4=q("select p.proname from pg_proc p where p.pronamespace='public'::regnamespace and p.prosecdef and has_function_privilege('anon',p.oid,'EXECUTE')")
g5=q("select n.nspname||'.'||p.proname from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname in ('public','private') and p.prosecdef and not exists (select 1 from unnest(coalesce(p.proconfig,'{}')) c where c like 'search_path=%')")
g6=q("select count(*) from information_schema.role_usage_grants where false")  # placeholder
print("5a. anon table grants:", g1); print("5b. authenticated TRUNCATE/REFERENCES/TRIGGER grants:", g2 or "none")
print("5c. authority-table grants for authenticated:\n   "+g3.replace("\n","\n   "))
print("5d. public SECURITY DEFINER functions executable by anon:", g4 or "none")
print("5e. SECURITY DEFINER functions with unpinned search_path:", g5 or "none")
if g1!='0': bad.append('anon-grants')
if g2: bad.append('priv-trunc')
if g4: bad.append('anon-def')
print("\nRESULT:", "ALL POLICY/GRANT AUDITS PASS" if not bad else "FAILURES: "+str(bad))
