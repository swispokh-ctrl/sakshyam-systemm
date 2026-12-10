import sys,subprocess,hashlib,re; sys.path.insert(0,'/tmp/pgtest')
from harness import *
PGDUMP="/usr/lib/postgresql/16/bin/pg_dump"
def dump(db):
    p=subprocess.run([PGDUMP,"-h",SOCK,"-p",PORT,"-U","postgres","--no-comments","-d",db],capture_output=True,text=True); assert p.returncode==0,p.stderr
    return re.sub(r'^\\(un)?restrict .*$','',p.stdout,flags=re.M)
U1=U['SAFAL']
scen=[
 # (name, mutation sql, expected message fragment)
 ("PRE-FLIGHT no active owner", "update public.company_members set is_active=false;", "no active owner"),
 ("PRE-FLIGHT two owners in one company", f"insert into auth.users values ('{U1}','s@x'); insert into public.company_members(company_id,user_id,role) values ('{CO}','{U1}','owner');", "more than one owner"),
 ("PRE-FLIGHT legacy rows + 2 companies", f"insert into public.companies(id,name) values ('{CB}','B'); insert into public.notes(title) values('x');", "backfill needs a manual mapping"),
 ("PRE-FLIGHT authenticated lacks USAGE on private", "revoke usage on schema private from authenticated;", "lacks USAGE on schema private"),
 ("MID-RUN mapped table missing (section 4, after sections 1-3 ran)", "drop table public.deliveries;", "does not exist"),
 ("MID-RUN staff_pay lacks staff_id (section 4 policy creation fails)", "alter table public.staff_pay drop column staff_id;", "staff_id"),
 ("MID-RUN legacy table missing (section 3 DO block)", "drop table public.dispatches;", "dispatches"),
 ("POST-CHECK permissive policy on an unmapped table", "create table public.zz_extra(id int, company_id uuid); alter table public.zz_extra enable row level security; create policy zz_open on public.zz_extra for all to authenticated using (true) with check (true);", "permissive policies remain"),
 ("POST-CHECK bare-membership policy on an unmapped table", "create table public.zz_member(id int, company_id uuid); alter table public.zz_member enable row level security; create policy zz_m on public.zz_member for select to authenticated using (private.is_company_member(company_id));", "member-wide policies remain"),
 ("POST-CHECK anon-executable SECURITY DEFINER function", "create function public.zz_definer() returns int language sql security definer as $$ select 1 $$;", "anon can execute a SECURITY DEFINER function"),
 ("POST-CHECK extra policy on a mapped table (cannot be dropped: created by event-less race is impossible) -> unmapped policy name collision simulated via 5th policy name", "", None),
]

def ev(tag, body): return f"create function public.zz_ev() returns event_trigger language plpgsql as $$ begin {body} end $$; create event trigger zz_ev on ddl_command_end when tag in ('{tag}') execute function public.zz_ev();"
scen[-1:]=[
 ("POST-CHECK injected: a REVOKE is silently undone -> anon keeps a table grant", ev("REVOKE","grant select on public.orders to anon;"), "anon still holds table privileges"),
 ("POST-CHECK injected: authenticated regains INSERT on company_members", ev("REVOKE","grant insert on public.company_members to authenticated;"), "authenticated can still write"),
 ("POST-CHECK injected: protected company row modified during migration", ev("CREATE INDEX","update public.companies set name = name || '!';"), "rows were modified"),
 ("POST-CHECK injected: a mapped table loses one module policy", ev("CREATE POLICY","drop policy if exists customers_mp_delete on public.customers;"), "unexpected policy set"),
 ("POST-CHECK injected: authenticated loses EXECUTE on private.has_permission (RLS would break)", ev("GRANT","if to_regprocedure('private.has_permission(uuid,text,text)') is not null then revoke execute on function private.has_permission(uuid,text,text) from authenticated; end if;"), "execute privileges are wrong"),
 ("POST-CHECK injected: a second owner row appears", ev("CREATE INDEX","insert into public.company_members(company_id,user_id,role) select company_id, user_id, 'owner' from public.company_members where false;"), None),
]
scen=[x for x in scen if x[2] is not None]
res=[]
for name,mut,frag in scen:
    if frag is None: continue
    reset("mig_rb",apply=False)
    if mut:
        rc,o,e=psql("mig_rb",mut); assert rc==0,(name,e)
    before=dump("mig_rb")
    rc,o,e=psql("mig_rb","",extra=("-f",MIG))
    after=dump("mig_rb")
    msg=[l for l in e.splitlines() if "ERROR" in l]
    ok_fail = rc!=0 and any(frag.lower() in l.lower() for l in msg)
    ok_same = before==after
    leftover=psql("mig_rb","select (to_regclass('public.member_permissions') is not null)::int + (to_regclass('public.permission_modules') is not null)::int + (select count(*) from pg_proc where proname in ('add_company_member','has_permission','assert_owner'))::int + (select count(*) from pg_policies where policyname like '%\\_mp\\_%')::int;")[1].strip()
    res.append((name,ok_fail,ok_same,leftover))
    print(("PASS " if ok_fail and ok_same and leftover=='0' else "FAIL ")+f"{name}\n      aborted={rc!=0} message_ok={ok_fail} db_identical_after_failure={ok_same} leftover_new_objects={leftover}\n      -> {(msg[0] if msg else 'NO ERROR')[:150]}")
print(f"\nrollback scenarios: {len(res)}  all-pass: {all(a and b and c=='0' for _,a,b,c in res)}")
