#!/usr/bin/env python3
"""Role / escalation test harness for sql/002_security_stage1_DRAFT.sql. Local scratch PostgreSQL only."""
import subprocess, re, sys, json, os

SOCK = "/tmp/pgtest"; PORT = "55432"
MIG = os.environ.get("MIG", "/tmp/claude-0/-home-claude/ea714453-2c05-5b64-969c-f4cd24d272fc/scratchpad/repo_clone/sql/002_security_stage1_DRAFT.sql")
CO = "00000000-0000-0000-0000-00000000c001"; CB = "00000000-0000-0000-0000-00000000c002"
U = {"OWNER": "00000000-0000-0000-0000-0000000000a1", "SAFAL": "00000000-0000-0000-0000-0000000000a2",
     "MGR": "00000000-0000-0000-0000-0000000000a3", "STAFF": "00000000-0000-0000-0000-0000000000a4",
     "OUT": "00000000-0000-0000-0000-0000000000a5", "BOWN": "00000000-0000-0000-0000-0000000000a6"}
RESULTS = []

def psql(db, script, extra=(), user="postgres"):
    p = subprocess.run(["psql", "-h", SOCK, "-p", PORT, "-U", user, "-X", "-tA", "-v", "ON_ERROR_STOP=1", "-d", db, *extra],
                       input=script, capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr

def run(db, who, sql, commit=False):
    pre = ""
    if who == "anon":
        pre = "set local role anon;"
    elif who in U or who == "AUTH_NOBODY":
        pre = f"set local role authenticated; select set_config('request.jwt.claims', json_build_object('sub','{U[who]}','role','authenticated')::text, true);" if who in U else "set local role authenticated;"
    elif who != "postgres":
        raise ValueError(who)
    script = f"begin;\n{pre}\nselect '@@S';\n{sql}\nselect '@@E';\n{'commit' if commit else 'rollback'};\n"
    rc, out, err = psql(db, script)
    if rc != 0:
        return False, "", err.strip()
    m = re.search(r"@@S\n(.*?)@@E", out, re.S)
    return True, (m.group(1).strip() if m else out.strip()), ""

def T(db, name, who, sql, expect, commit=False, group=""):
    ok, out, err = run(db, who, sql, commit)
    kind, val = expect
    if kind == "ok":
        passed = ok
    elif kind == "=":
        passed = ok and out == val
    elif kind == "~":
        passed = ok and re.search(val, out, re.S) is not None
    elif kind == "err":
        passed = (not ok) and val.lower() in err.lower()
    else:
        raise ValueError(kind)
    actual = (out if ok else "ERROR: " + err.splitlines()[0] if err else "ERROR")[:110].replace("\n", " | ")
    RESULTS.append(dict(group=group, name=name, who=who, passed=passed, expect=f"{kind} {val}" if val else kind, actual=actual))
    print(("PASS " if passed else "FAIL ") + f"[{group}] {who:8s} {name}  -> {actual}" + ("" if passed else f"   (expected {kind} {val})"))
    return passed

def reset(db="mig", base=os.environ.get("BASE","mig_base"), apply=True):
    psql("postgres", f'drop database if exists {db};')
    rc, o, e = psql("postgres", f"create database {db} template {base};" + (f" alter database {db} owner to {os.environ['RUNNER']};" if os.environ.get("RUNNER") else ""))
    assert rc == 0, e
    if apply:
        rc, o, e = psql(db, "", extra=("-f", MIG), user=os.environ.get("RUNNER","postgres"))
        assert rc == 0, "migration failed: " + e

def rows(db, who, sql): return run(db, who, sql)

# ---------------------------------------------------------------------------------------------
def suite_baseline_exploits(db):
    """Control group: on the PRE-migration baseline the same attacks must SUCCEED (proves the harness can detect them)."""
    g = "BASELINE-EXPLOITS (expected to succeed on unmigrated DB)"
    psql(db, f"insert into auth.users values ('{U['OUT']}','out@x'),('{U['SAFAL']}','safal@x') on conflict do nothing; insert into public.company_members(company_id,user_id,role) values ('{CO}','{U['SAFAL']}','admin') on conflict do nothing;")
    T(db, "outsider self-promotes in user_roles", "OUT", f"insert into public.user_roles(user_id,is_admin) values ('{U['OUT']}',true);", ("~", "INSERT 0 1"), group=g)
    T(db, "outsider reads payments (auth_all)", "OUT", "select count(*) from public.payments;", ("=", "0"), group=g)
    T(db, "outsider inserts into payments for company (auth_all)", "OUT", f"insert into public.payments(company_id,amount) values ('{CO}',1);", ("~", "INSERT 0 1"), group=g)
    T(db, "outsider writes notes with no company", "OUT", "insert into public.notes(title,body) values('x','y');", ("~", "INSERT 0 1"), group=g)
    T(db, "admin promotes self to owner via direct update", "SAFAL", f"update public.company_members set role='owner' where user_id='{U['SAFAL']}';", ("~", "UPDATE 1"), group=g)

def setup_users(db):
    sql = f"""insert into auth.users values ('{U['SAFAL']}','safal@x'),('{U['MGR']}','mgr@x'),('{U['STAFF']}','staff@x'),('{U['OUT']}','out@x'),('{U['BOWN']}','bown@x');
insert into public.companies(id,name) values ('{CB}','Company B');
insert into public.company_members(company_id,user_id,role) values ('{CB}','{U['BOWN']}','owner');
insert into public.employees(company_id,employee_code,full_name,phone,email) values ('{CO}','E1','Emp One','999','e1@x');
insert into public.customers(company_id,label) values ('{CO}','c0');
insert into public.staff(company_id,name) values ('{CO}','Seed');
insert into public.staff_salary(staff_id,company_id,salary) select id,company_id,50000 from public.staff where name='Seed';
insert into public.staff_pay(staff_id,amount) select id,100 from public.staff where name='Seed';
insert into public.payments(company_id,amount) values ('{CO}',1);
insert into public.advances(company_id,amount) values ('{CO}',1);
insert into public.purchases(company_id,material_name) values ('{CO}','wood');
insert into public.documents(company_id,label) values ('{CO}','d');
insert into public.journal_entries(company_id,label) values ('{CO}','j');
insert into public.expenses(company_id,label) values ('{CO}','e');
insert into public.materials(company_id,name) values ('{CO}','m');
insert into public.attendance(company_id,note) values ('{CO}','a');
insert into public.supplier_bills(company_id,label) values ('{CO}','b');
insert into public.payroll_entries(company_id,label) values ('{CO}','p');
insert into public.cash_accounts(company_id,label) values ('{CO}','c');
insert into public.invoices(company_id,label) values ('{CO}','i');
insert into public.sales_orders(company_id,label) values ('{CO}','s');
insert into public.notes(company_id,title) values ('{CO}','seed');"""
    rc, o, e = psql(db, sql); assert rc == 0, e

def suite_main(db):
    OW, SA, MG, ST, OT, BO = (U[k] for k in ("OWNER", "SAFAL", "MGR", "STAFF", "OUT", "BOWN"))
    setup_users(db)
    g = "SETUP"
    # owner invites (as the app/SQL editor would)
    T(db, "owner adds Safal as admin", "OWNER", f"select public.add_company_member('{CO}','{SA}','admin');", ("ok", ""), commit=True, group=g)
    T(db, "owner adds manager", "OWNER", f"select public.add_company_member('{CO}','{MG}','manager');", ("ok", ""), commit=True, group=g)
    T(db, "owner adds staff (default role)", "OWNER", f"select public.add_company_member('{CO}','{ST}');", ("ok", ""), commit=True, group=g)
    T(db, "roles as expected", "postgres", "select string_agg(role||':'||is_active::text, ',' order by role) from public.company_members where company_id='%s';" % CO, ("=", "admin:true,manager:true,owner:true,staff:true"), group=g)
    T(db, "user_roles mirror: admin true, others false", "postgres", f"select string_agg(user_id::text||'='||is_admin::text, ',' order by user_id) from public.user_roles;", ("=", f"{OW}=true,{SA}=true,{MG}=false,{ST}=false,{BO}=true"), group=g)  # BOWN (owner of company B) gets a mirror row = true (admin of any company)
    # seed rows through admin so non-admins have something to (not) see
    T(db, "admin (Safal) inserts order, company auto-filled", "SAFAL", "insert into public.orders(order_no,customer_name) values('O-1','C') returning company_id;", ("~", CO), commit=True, group=g)
    T(db, "admin inserts item", "SAFAL", "insert into public.items(sku,name) values('S1','Chair') returning company_id;", ("~", CO), commit=True, group=g)
    T(db, "admin inserts followup", "SAFAL", "insert into public.followups(customer_name) values('F') returning company_id;", ("~", CO), commit=True, group=g)

    # ---------------- anonymous ----------------
    g = "ANON"
    for tbl in ["orders", "notes", "payments", "staff_pay", "user_roles", "company_members", "member_permissions", "role_permissions", "permission_modules", "companies", "audit_logs", "employees", "journal_entries", "documents"]:
        T(db, f"select {tbl}", "anon", f"select count(*) from public.{tbl};", ("err", "permission denied"), group=g)
    T(db, "insert notes", "anon", "insert into public.notes(title,body) values('x','y');", ("err", "permission denied"), group=g)
    T(db, "insert user_roles", "anon", f"insert into public.user_roles(user_id,is_admin) values ('{OT}',true);", ("err", "permission denied"), group=g)
    for fn, call in [("next_sf_id", "select public.next_sf_id();"), ("is_admin_user", "select public.is_admin_user();"),
                     ("my_permissions", f"select * from public.my_permissions('{CO}');"), ("team_directory", f"select * from public.team_directory('{CO}');"),
                     ("add_company_member", f"select public.add_company_member('{CO}','{OT}','admin');"),
                     ("set_member_role", f"select public.set_member_role('{CO}','{ST}','admin');"),
                     ("set_member_permission", f"select public.set_member_permission('{CO}','{ST}','notes',true,true,true,true);"),
                     ("set_role_permission", f"select public.set_role_permission('{CO}','staff','notes',true,true,true,true);"),
                     ("clear_member_permission", f"select public.clear_member_permission('{CO}','{ST}');"),
                     ("set_member_active", f"select public.set_member_active('{CO}','{ST}',false);")]:
        T(db, f"rpc {fn}", "anon", call, ("err", "permission denied"), group=g)
    T(db, "private.has_permission direct call (no schema usage)", "anon", f"select private.has_permission('{CO}','notes','view');", ("err", "permission denied"), group=g)

    # ---------------- outsider (authenticated, no membership) ----------------
    g = "OUTSIDER"
    for tbl in ["orders", "payments", "staff_pay", "notes", "documents", "companies", "company_members", "member_permissions", "role_permissions", "audit_logs", "permission_modules", "employees", "items", "customers"]:
        T(db, f"sees 0 rows in {tbl}", "OUT", f"select count(*) from public.{tbl};", ("=", "0"), group=g)
    T(db, "insert notes (no company)", "OUT", "insert into public.notes(title,body) values('x','y');", ("err", "company_id is required"), group=g)
    T(db, "insert notes into victim company", "OUT", f"insert into public.notes(company_id,title,body) values ('{CO}','x','y');", ("err", "row-level security"), group=g)
    T(db, "self-promote user_roles insert", "OUT", f"insert into public.user_roles(user_id,is_admin) values ('{OT}',true);", ("err", "permission denied"), group=g)
    T(db, "self-promote user_roles update", "OUT", f"update public.user_roles set is_admin=true where user_id='{OT}';", ("err", "permission denied"), group=g)
    T(db, "insert company_members self as owner", "OUT", f"insert into public.company_members(company_id,user_id,role) values ('{CO}','{OT}','owner');", ("err", "permission denied"), group=g)
    for fn, call in [("add_company_member", f"select public.add_company_member('{CO}','{OT}','admin');"),
                     ("set_member_role", f"select public.set_member_role('{CO}','{OT}','admin');"),
                     ("set_member_permission", f"select public.set_member_permission('{CO}','{OT}','notes',true,true,true,true);")]:
        T(db, f"rpc {fn}", "OUT", call, ("err", "only the company owner"), group=g)
    T(db, "my_permissions empty", "OUT", f"select count(*) from public.my_permissions('{CO}');", ("=", "0"), group=g)
    T(db, "team_directory empty", "OUT", f"select count(*) from public.team_directory('{CO}');", ("=", "0"), group=g)
    T(db, "is_admin_user false", "OUT", "select public.is_admin_user();", ("=", "f"), group=g)

    # ---------------- staff / manager with NO grants (default deny) ----------------
    for who, uid in (("STAFF", ST), ("MGR", MG)):
        g = f"{who}-NO-GRANTS"
        T(db, "my_permissions: 18 modules, all false", who, f"select count(*), count(*) filter (where can_view or can_create or can_update or can_delete) from public.my_permissions('{CO}');", ("=", "18|0"), group=g)
        for tbl in ["orders", "items", "followups", "notes", "materials", "attendance", "payments", "advances", "purchases", "staff", "staff_pay", "customers", "sales_orders", "expenses", "supplier_bills", "documents", "employees", "journal_entries"]:
            T(db, f"sees 0 rows in {tbl}", who, f"select count(*) from public.{tbl};", ("=", "0"), group=g)
        T(db, "insert notes denied", who, "insert into public.notes(title,body) values('t','b');", ("err", "row-level security"), group=g)
        T(db, "insert payments denied", who, f"insert into public.payments(company_id,amount) values ('{CO}',5);", ("err", "row-level security"), group=g)
        T(db, "team_directory empty (no staff view)", who, f"select count(*) from public.team_directory('{CO}');", ("=", "0"), group=g)
        T(db, "sees only own membership row", who, "select count(*) from public.company_members;", ("=", "1"), group=g)
        T(db, "sees only own user_roles row (is_admin false)", who, f"select count(*)||'/'||bool_and(user_id='{uid}')||'/'||bool_or(is_admin) from public.user_roles;", ("=", "1/true/false"), group=g)
        T(db, "can read own member_permissions (none)", who, "select count(*) from public.member_permissions;", ("=", "0"), group=g)
        T(db, "cannot read audit_logs", who, "select count(*) from public.audit_logs;", ("=", "0"), group=g)
        T(db, "is_admin_user false", who, "select public.is_admin_user();", ("=", "f"), group=g)
        # escalation attempts
        T(db, "ESC direct update company_members role", who, f"update public.company_members set role='owner' where user_id='{uid}';", ("err", "permission denied"), group=g)
        T(db, "ESC direct update company_members is_active", who, f"update public.company_members set is_active=true where user_id='{uid}';", ("err", "permission denied"), group=g)
        T(db, "ESC direct insert company_members", who, f"insert into public.company_members(company_id,user_id,role) values ('{CB}','{uid}','owner');", ("err", "permission denied"), group=g)
        T(db, "ESC delete company_members", who, f"delete from public.company_members where user_id='{OW}';", ("err", "permission denied"), group=g)
        T(db, "ESC update user_roles is_admin", who, f"update public.user_roles set is_admin=true where user_id='{uid}';", ("err", "permission denied"), group=g)
        T(db, "ESC insert user_roles", who, f"insert into public.user_roles(user_id,is_admin) values ('{uid}',true) on conflict (user_id) do update set is_admin=true;", ("err", "permission denied"), group=g)
        T(db, "ESC insert member_permissions", who, f"insert into public.member_permissions(company_id,user_id,module,can_view) values ('{CO}','{uid}','payments',true);", ("err", "permission denied"), group=g)
        T(db, "ESC update member_permissions", who, "update public.member_permissions set can_view=true;", ("err", "permission denied"), group=g)
        T(db, "ESC insert role_permissions", who, f"insert into public.role_permissions(company_id,role,module,can_view) values ('{CO}','{'staff' if who=='STAFF' else 'manager'}','payments',true);", ("err", "permission denied"), group=g)
        T(db, "ESC update permission_modules", who, "update public.permission_modules set sensitive=false;", ("err", "permission denied"), group=g)
        T(db, "ESC insert audit_logs", who, f"insert into public.audit_logs(company_id,table_name,action) values ('{CO}','x','INSERT');", ("err", "permission denied"), group=g)
        T(db, "ESC truncate orders", who, "truncate public.orders;", ("err", "permission denied"), group=g)
        T(db, "ESC rpc set_member_role self->admin", who, f"select public.set_member_role('{CO}','{uid}','admin');", ("err", "only the company owner"), group=g)
        T(db, "ESC rpc set_member_permission self payments", who, f"select public.set_member_permission('{CO}','{uid}','payments',true,true,true,true);", ("err", "only the company owner"), group=g)
        T(db, "ESC rpc set_role_permission", who, f"select public.set_role_permission('{CO}','{'staff' if who=='STAFF' else 'manager'}','payments',true,true,true,true);", ("err", "only the company owner"), group=g)
        T(db, "ESC rpc set_member_active owner off", who, f"select public.set_member_active('{CO}','{OW}',false);", ("err", "only the company owner"), group=g)
        T(db, "ESC rpc add_company_member", who, f"select public.add_company_member('{CO}','{OT}','admin');", ("err", "only the company owner"), group=g)
        T(db, "ESC rpc clear_member_permission", who, f"select public.clear_member_permission('{CO}','{OW}');", ("err", "only the company owner"), group=g)

    # ---------------- Safal / admin ----------------
    g = "SAFAL-ADMIN"
    T(db, "my_permissions: all 18 modules fully true", "SAFAL", f"select count(*) from public.my_permissions('{CO}') where can_view and can_create and can_update and can_delete;", ("=", "18"), group=g)
    T(db, "is_admin_user true", "SAFAL", "select public.is_admin_user();", ("=", "t"), group=g)
    for tbl in ["advances", "staff_pay", "staff_salary", "payments", "journal_entries", "payroll_entries", "employees", "cash_accounts", "expenses", "documents", "audit_logs", "invoices", "supplier_bills", "purchases", "materials", "attendance", "sales_orders", "staff"]:
        T(db, f"can read {tbl} (row present)", "SAFAL", f"select count(*) from public.{tbl};", ("~", r"^[1-9]\d*$"), group=g)
    T(db, "sees orders (1)", "SAFAL", "select count(*) from public.orders;", ("=", "1"), group=g)
    T(db, "insert staff (salary col) auto company", "SAFAL", "insert into public.staff(name,salary) values('Ram',50000) returning company_id;", ("~", CO), commit=True, group=g)
    T(db, "admin salary was routed to staff_salary, staff.salary is NULL", "postgres", "select (select count(*) from public.staff where name='Ram' and salary is not null)||'/'||(select count(*) from public.staff_salary ss join public.staff s on s.id=ss.staff_id where s.name='Ram' and ss.salary=50000);", ("=", "0/1"), group=g)
    T(db, "insert staff_pay (payroll)", "SAFAL", "insert into public.staff_pay(staff_id,amount) select id,100 from public.staff limit 1;", ("~", "INSERT 0 1"), group=g)
    T(db, "insert advances", "SAFAL", "insert into public.advances(staff_id,amount) values (1,10) returning company_id;", ("~", CO), group=g)
    T(db, "insert payments (finance)", "SAFAL", f"insert into public.payments(company_id,amount) values ('{CO}',10);", ("~", "INSERT 0 1"), group=g)
    T(db, "insert journal_entries (accounting)", "SAFAL", f"insert into public.journal_entries(company_id,label) values ('{CO}','j');", ("~", "INSERT 0 1"), group=g)
    T(db, "team_directory visible", "SAFAL", f"select count(*) from public.team_directory('{CO}');", ("=", "1"), group=g)
    T(db, "can update company row (existing admin policy)", "SAFAL", f"update public.companies set name='Renamed' where id='{CO}';", ("~", "UPDATE 1"), group=g)
    T(db, "sees all 4 members + audit trail", "SAFAL", "select count(*) from public.company_members;", ("=", "4"), group=g)
    T(db, "cross-company: cannot read company B", "SAFAL", f"select count(*) from public.companies where id='{CB}';", ("=", "0"), group=g)
    # must fail
    T(db, "ESC rpc add_company_member", "SAFAL", f"select public.add_company_member('{CO}','{OT}','staff');", ("err", "only the company owner"), group=g)
    T(db, "ESC rpc add_company_member as admin", "SAFAL", f"select public.add_company_member('{CO}','{OT}','admin');", ("err", "only the company owner"), group=g)
    T(db, "ESC rpc set_member_role own -> owner", "SAFAL", f"select public.set_member_role('{CO}','{SA}','owner');", ("err", "only the company owner"), group=g)
    T(db, "ESC rpc set_member_role staff->manager", "SAFAL", f"select public.set_member_role('{CO}','{ST}','manager');", ("err", "only the company owner"), group=g)
    T(db, "ESC rpc demote owner", "SAFAL", f"select public.set_member_role('{CO}','{OW}','staff');", ("err", "only the company owner"), group=g)
    T(db, "ESC rpc deactivate owner", "SAFAL", f"select public.set_member_active('{CO}','{OW}',false);", ("err", "only the company owner"), group=g)
    T(db, "ESC rpc deactivate staff", "SAFAL", f"select public.set_member_active('{CO}','{ST}',false);", ("err", "only the company owner"), group=g)
    T(db, "ESC rpc set_member_permission", "SAFAL", f"select public.set_member_permission('{CO}','{ST}','notes',true,true,true,true);", ("err", "only the company owner"), group=g)
    T(db, "ESC rpc clear_member_permission", "SAFAL", f"select public.clear_member_permission('{CO}','{ST}');", ("err", "only the company owner"), group=g)
    T(db, "ESC rpc set_role_permission", "SAFAL", f"select public.set_role_permission('{CO}','staff','notes',true,true,true,true);", ("err", "only the company owner"), group=g)
    T(db, "ESC direct update own role -> owner", "SAFAL", f"update public.company_members set role='owner' where user_id='{SA}';", ("err", "permission denied"), group=g)
    T(db, "ESC direct update owner row role", "SAFAL", f"update public.company_members set role='staff' where user_id='{OW}';", ("err", "permission denied"), group=g)
    T(db, "ESC direct update owner row is_active", "SAFAL", f"update public.company_members set is_active=false where user_id='{OW}';", ("err", "permission denied"), group=g)
    T(db, "ESC direct delete owner row", "SAFAL", f"delete from public.company_members where user_id='{OW}';", ("err", "permission denied"), group=g)
    T(db, "ESC direct insert second owner", "SAFAL", f"insert into public.company_members(company_id,user_id,role) values ('{CO}','{OT}','owner');", ("err", "permission denied"), group=g)
    T(db, "ESC insert member_permissions for self", "SAFAL", f"insert into public.member_permissions(company_id,user_id,module,can_view) values ('{CO}','{SA}','notes',true);", ("err", "permission denied"), group=g)
    T(db, "ESC update role_permissions", "SAFAL", "update public.role_permissions set can_view=true;", ("err", "permission denied"), group=g)
    T(db, "ESC insert role_permissions", "SAFAL", f"insert into public.role_permissions(company_id,role,module,can_view) values ('{CO}','staff','payments',true);", ("err", "permission denied"), group=g)
    T(db, "ESC update user_roles of owner", "SAFAL", f"update public.user_roles set is_admin=false where user_id='{OW}';", ("err", "permission denied"), group=g)
    T(db, "ESC delete user_roles of owner", "SAFAL", f"delete from public.user_roles where user_id='{OW}';", ("err", "permission denied"), group=g)
    T(db, "ESC tamper audit_logs", "SAFAL", "delete from public.audit_logs;", ("err", "permission denied"), group=g)
    T(db, "ESC truncate company_members", "SAFAL", "truncate public.company_members;", ("err", "permission denied"), group=g)
    T(db, "ESC cross-company write", "SAFAL", f"insert into public.orders(company_id,order_no) values ('{CB}','X');", ("err", "row-level security"), group=g)

    # ---------------- owner guards ----------------
    g = "OWNER-GUARDS"
    T(db, "add self", "OWNER", f"select public.add_company_member('{CO}','{OW}','admin');", ("err", "cannot add yourself"), group=g)
    T(db, "add as owner", "OWNER", f"select public.add_company_member('{CO}','{OT}','owner');", ("err", "owner role cannot be assigned"), group=g)
    T(db, "add invalid role", "OWNER", f"select public.add_company_member('{CO}','{OT}','god');", ("err", "invalid role"), group=g)
    T(db, "add non-existent auth user", "OWNER", f"select public.add_company_member('{CO}','00000000-0000-0000-0000-0000000000ff','staff');", ("err", "foreign key"), group=g)
    T(db, "add duplicate member", "OWNER", f"select public.add_company_member('{CO}','{ST}','staff');", ("err", "duplicate key"), group=g)
    T(db, "demote self", "OWNER", f"select public.set_member_role('{CO}','{OW}','admin');", ("err", "cannot change your own role"), group=g)
    T(db, "promote someone to owner", "OWNER", f"select public.set_member_role('{CO}','{SA}','owner');", ("err", "owner role cannot be assigned"), group=g)
    T(db, "deactivate self", "OWNER", f"select public.set_member_active('{CO}','{OW}',false);", ("err", "cannot change your own active status"), group=g)
    T(db, "grant self permission", "OWNER", f"select public.set_member_permission('{CO}','{OW}','notes',true,true,true,true);", ("err", "cannot change your own permissions"), group=g)
    T(db, "clear self permission", "OWNER", f"select public.clear_member_permission('{CO}','{OW}');", ("err", "cannot change your own permissions"), group=g)
    T(db, "grant to admin target", "OWNER", f"select public.set_member_permission('{CO}','{SA}','notes',true,false,false,false);", ("err", "full access"), group=g)
    T(db, "grant to non-member", "OWNER", f"select public.set_member_permission('{CO}','{OT}','notes',true,false,false,false);", ("err", "not a member"), group=g)
    T(db, "unknown module", "OWNER", f"select public.set_member_permission('{CO}','{ST}','nope',true,false,false,false);", ("err", "unknown module"), group=g)
    T(db, "create without view", "OWNER", f"select public.set_member_permission('{CO}','{ST}','notes',false,true,false,false);", ("err", "require view"), group=g)
    T(db, "null flag", "OWNER", f"select public.set_member_permission('{CO}','{ST}','notes',true,null,false,false);", ("err", "all four flags"), group=g)
    T(db, "role default for admin role rejected", "OWNER", f"select public.set_role_permission('{CO}','admin','notes',true,true,true,true);", ("err", "only for manager and staff"), group=g)
    T(db, "role default unknown module", "OWNER", f"select public.set_role_permission('{CO}','staff','nope',true,false,false,false);", ("err", "unknown module"), group=g)
    T(db, "act on other company (owner of A, target B)", "OWNER", f"select public.set_member_role('{CB}','{BO}','admin');", ("err", "only the company owner"), group=g)
    T(db, "owner cannot directly write company_members", "OWNER", f"update public.company_members set role='admin' where user_id='{SA}';", ("err", "permission denied"), group=g)
    T(db, "owner cannot directly write member_permissions", "OWNER", f"insert into public.member_permissions(company_id,user_id,module,can_view) values ('{CO}','{ST}','notes',true);", ("err", "permission denied"), group=g)
    T(db, "owner cannot directly write role_permissions", "OWNER", f"insert into public.role_permissions(company_id,role,module,can_view) values ('{CO}','staff','notes',true);", ("err", "permission denied"), group=g)
    T(db, "owner cannot write user_roles", "OWNER", f"update public.user_roles set is_admin=false where user_id='{OW}';", ("err", "permission denied"), group=g)
    # platform-role guard (postgres) on owner row
    T(db, "PLATFORM: demote owner row", "postgres", f"update public.company_members set role='admin' where user_id='{OW}';", ("err", "owner membership cannot be changed"), group=g)
    T(db, "PLATFORM: deactivate owner row", "postgres", f"update public.company_members set is_active=false where user_id='{OW}';", ("err", "owner membership cannot be changed"), group=g)
    T(db, "PLATFORM: re-point owner row", "postgres", f"update public.company_members set user_id='{OT}' where user_id='{OW}';", ("err", "owner membership cannot be changed"), group=g)
    T(db, "PLATFORM: second owner blocked by unique index", "postgres", f"insert into public.company_members(company_id,user_id,role) values ('{CO}','{OT}','owner');", ("err", "company_members_one_owner"), group=g)
    T(db, "PLATFORM: promote admin to owner blocked", "postgres", f"update public.company_members set role='owner' where user_id='{SA}';", ("err", "company_members_one_owner"), group=g)
    T(db, "PLATFORM: delete owner row is now BLOCKED (hardening rev 2)", "postgres", f"delete from public.company_members where user_id='{OW}' returning role;", ("err", "cannot be deleted"), group=g)

    # ---------------- granular grants (committed flow) ----------------
    g = "GRANULAR"
    T(db, "owner grants staff notes v+c+u", "OWNER", f"select public.set_member_permission('{CO}','{ST}','notes',true,true,true,false);", ("ok", ""), commit=True, group=g)
    T(db, "owner grants staff orders view only", "OWNER", f"select public.set_member_permission('{CO}','{ST}','orders',true,false,false,false);", ("ok", ""), commit=True, group=g)
    T(db, "staff my_permissions reflects grants", "STAFF", f"select string_agg(module||':'||can_view::int||can_create::int||can_update::int||can_delete::int, ',' order by module) from public.my_permissions('{CO}') where can_view;", ("=", "notes:1110,orders:1000"), group=g)
    T(db, "staff inserts note (company auto)", "STAFF", "insert into public.notes(title,body) values('t','b') returning company_id;", ("~", CO), commit=True, group=g)
    T(db, "staff updates note", "STAFF", "update public.notes set body='c' where title='t';", ("=", "UPDATE 1"), group=g)
    T(db, "staff cannot delete note (no delete)", "STAFF", "delete from public.notes where title='t';", ("=", "DELETE 0"), group=g)
    T(db, "staff sees order (view)", "STAFF", "select count(*) from public.orders;", ("=", "1"), group=g)
    T(db, "staff cannot create order", "STAFF", "insert into public.orders(order_no) values('Z');", ("err", "row-level security"), group=g)
    T(db, "staff cannot update order", "STAFF", "update public.orders set status='x';", ("=", "UPDATE 0"), group=g)
    T(db, "staff cannot delete order", "STAFF", "delete from public.orders;", ("=", "DELETE 0"), group=g)
    T(db, "staff still blind to items/payments/advances/staff_pay", "STAFF", "select (select count(*) from public.items)+(select count(*) from public.payments)+(select count(*) from public.advances)+(select count(*) from public.staff_pay);", ("=", "0"), group=g)
    T(db, "staff with 'orders' view also sees ERP customers (module mapping)", "STAFF", "select count(*) from public.customers;", ("=", "1"), group=g)
    T(db, "staff note company_id cannot be re-pointed", "STAFF", f"update public.notes set company_id='{CB}';", ("err", "company_id cannot be changed"), group=g)
    T(db, "staff cannot insert note for company B", "STAFF", f"insert into public.notes(company_id,title) values ('{CB}','x');", ("err", "row-level security"), group=g)
    T(db, "staff cannot see audit/team", "STAFF", f"select (select count(*) from public.audit_logs)+(select count(*) from public.team_directory('{CO}'));", ("=", "0"), group=g)
    T(db, "view-less flags rejected", "OWNER", f"select public.set_member_permission('{CO}','{ST}','orders',false,false,true,false);", ("err", "require view"), group=g)
    # role default vs override
    T(db, "owner sets role default staff/followups v+c", "OWNER", f"select public.set_role_permission('{CO}','staff','followups',true,true,false,false);", ("ok", ""), commit=True, group=g)
    T(db, "staff (no override) can create followup via role default", "STAFF", "insert into public.followups(customer_name) values('x') returning company_id;", ("~", CO), group=g)
    T(db, "manager has no default for followups (staff default only)", "MGR", "select count(*) from public.followups;", ("=", "0"), group=g)
    T(db, "owner adds all-false override for followups", "OWNER", f"select public.set_member_permission('{CO}','{ST}','followups',false,false,false,false);", ("ok", ""), commit=True, group=g)
    T(db, "override beats role default (denied)", "STAFF", "insert into public.followups(customer_name) values('x');", ("err", "row-level security"), group=g)
    T(db, "override all-false hides rows too", "STAFF", "select count(*) from public.followups;", ("=", "0"), group=g)
    T(db, "owner clears override -> role default again", "OWNER", f"select public.clear_member_permission('{CO}','{ST}','followups');", ("ok", ""), commit=True, group=g)
    T(db, "staff regains followups via role default", "STAFF", "select count(*) from public.followups;", ("=", "1"), group=g)
    T(db, "owner grants manager items view only (override)", "OWNER", f"select public.set_member_permission('{CO}','{MG}','items',true,false,false,false);", ("ok", ""), commit=True, group=g)
    T(db, "manager reads items", "MGR", "select count(*) from public.items;", ("=", "1"), group=g)
    T(db, "manager cannot edit items", "MGR", "update public.items set name='hax';", ("=", "UPDATE 0"), group=g)
    T(db, "staff cannot read items (manager grant is per-user)", "STAFF", "select count(*) from public.items;", ("=", "0"), group=g)
    # ERP + sensitive module mapping
    T(db, "owner grants staff 'staff' module view -> team_directory + staff table", "OWNER", f"select public.set_member_permission('{CO}','{ST}','staff',true,false,false,false);", ("ok", ""), commit=True, group=g)
    T(db, "staff now reads team_directory", "STAFF", f"select count(*) from public.team_directory('{CO}');", ("=", "1"), group=g)
    T(db, "staff (staff module only) reads NO salary from staff", "STAFF", "select count(salary) from public.staff;", ("=", "0"), group=g)
    T(db, "staff still cannot read staff_pay", "STAFF", "select count(*) from public.staff_pay;", ("=", "0"), group=g)
    T(db, "owner grants staff 'customers' via orders create -> ERP customers insert", "OWNER", f"select public.set_member_permission('{CO}','{ST}','orders',true,true,false,false);", ("ok", ""), commit=True, group=g)
    T(db, "staff creates customer (ERP table, audit trigger runs)", "STAFF", f"insert into public.customers(company_id,label) values ('{CO}','c1');", ("~", "INSERT 0 1"), group=g)
    T(db, "owner grants staff_pay view", "OWNER", f"select public.set_member_permission('{CO}','{ST}','staff_pay',true,false,false,false);", ("ok", ""), commit=True, group=g)
    T(db, "staff reads staff_pay (granted)", "STAFF", "select count(*) from public.staff_pay;", ("=", "1"), group=g)
    T(db, "owner clears all staff overrides", "OWNER", f"select public.clear_member_permission('{CO}','{ST}');", ("ok", ""), commit=True, group=g)
    T(db, "staff back to nothing", "STAFF", f"select count(*) from public.my_permissions('{CO}') where can_view;", ("=", "1"), group=g)  # followups via role default only
    # active flag
    T(db, "owner deactivates staff", "OWNER", f"select public.set_member_active('{CO}','{ST}',false);", ("ok", ""), commit=True, group=g)
    T(db, "deactivated staff loses everything", "STAFF", f"select (select count(*) from public.followups)+(select count(*) from public.my_permissions('{CO}'));", ("=", "0"), group=g)
    T(db, "deactivated staff cannot write", "STAFF", "insert into public.followups(customer_name) values('x');", ("err", "company_id is required"), group=g)
    T(db, "owner reactivates staff", "OWNER", f"select public.set_member_active('{CO}','{ST}',true);", ("ok", ""), commit=True, group=g)
    # role change clears overrides
    T(db, "owner grants staff notes again", "OWNER", f"select public.set_member_permission('{CO}','{ST}','notes',true,true,true,true);", ("ok", ""), commit=True, group=g)
    T(db, "owner promotes staff to admin: overrides wiped", "OWNER", f"select public.set_member_role('{CO}','{ST}','admin');", ("ok", ""), commit=True, group=g)
    T(db, "no overrides remain", "postgres", f"select count(*) from public.member_permissions where user_id='{ST}';", ("=", "0"), group=g)
    T(db, "mirror is_admin true after promotion", "postgres", f"select is_admin from public.user_roles where user_id='{ST}';", ("=", "t"), group=g)
    T(db, "owner demotes back to staff", "OWNER", f"select public.set_member_role('{CO}','{ST}','staff');", ("ok", ""), commit=True, group=g)
    T(db, "mirror is_admin false after demotion", "postgres", f"select is_admin from public.user_roles where user_id='{ST}';", ("=", "f"), group=g)
    T(db, "owner deactivates Safal (admin) - allowed", "OWNER", f"select public.set_member_active('{CO}','{SA}',false);", ("ok", ""), group=g)

    # ---------------- cross-company ----------------
    g = "CROSS-COMPANY"
    T(db, "B-owner inserts order for B", "BOWN", "insert into public.orders(order_no) values('B1') returning company_id;", ("~", CB), commit=True, group=g)
    T(db, "B-owner sees only B orders", "BOWN", "select count(*) from public.orders;", ("=", "1"), group=g)
    T(db, "A-owner sees only A orders", "OWNER", "select count(*) from public.orders where order_no='B1';", ("=", "0"), group=g)
    T(db, "B-owner cannot insert into A", "BOWN", f"insert into public.orders(company_id,order_no) values ('{CO}','hax');", ("err", "row-level security"), group=g)
    T(db, "B-owner cannot move row to A", "BOWN", f"update public.orders set company_id='{CO}';", ("err", "company_id cannot be changed"), group=g)
    T(db, "B-owner cannot manage A members", "BOWN", f"select public.add_company_member('{CO}','{OT}','admin');", ("err", "only the company owner"), group=g)
    T(db, "B-owner cannot grant in A", "BOWN", f"select public.set_member_permission('{CO}','{ST}','notes',true,true,true,true);", ("err", "only the company owner"), group=g)
    T(db, "B-owner my_permissions(A) empty", "BOWN", f"select count(*) from public.my_permissions('{CO}');", ("=", "0"), group=g)
    T(db, "B-owner team_directory(A) empty", "BOWN", f"select count(*) from public.team_directory('{CO}');", ("=", "0"), group=g)
    T(db, "B-owner sees no A members/permissions/audit", "BOWN", "select (select count(*) from public.company_members where company_id='%s')+(select count(*) from public.member_permissions where company_id='%s')+(select count(*) from public.audit_logs where company_id='%s');" % (CO, CO, CO), ("=", "0"), group=g)
    T(db, "A-staff cannot see B order", "STAFF", "select count(*) from public.orders where order_no='B1';", ("=", "0"), group=g)
    T(db, "B-owner cannot write multi-company auto fill ambiguity N/A; add B-owner to A as staff then insert without company -> must fail", "postgres", f"insert into public.company_members(company_id,user_id,role) values ('{CO}','{BO}','staff');", ("ok", ""), commit=True, group=g)
    T(db, "ambiguous company auto-fill is refused (member of two companies)", "BOWN", "insert into public.notes(title) values('amb');", ("err", "company_id is required"), group=g)

    # ---------------- audit trail ----------------
    g = "AUDIT"
    T(db, "audit rows for authority changes carry the acting owner", "postgres", f"select count(*)>0 and bool_and(changed_by='{OW}') from public.audit_logs where table_name in ('member_permissions','role_permissions') and changed_by is not null;", ("=", "t"), group=g)
    T(db, "audit has company_members INSERT rows from RPC adds", "postgres", f"select count(*) from public.audit_logs where table_name='company_members' and action='INSERT' and changed_by='{OW}';", ("=", "3"), group=g)
    T(db, "audit rows for role changes", "postgres", "select count(*)>=2 from public.audit_logs where table_name='company_members' and action='UPDATE';", ("=", "t"), group=g)
    T(db, "Safal (admin) can read the audit trail of access changes", "SAFAL", "select count(*)>0 from public.audit_logs where table_name='member_permissions';", ("=", "t"), group=g)
    T(db, "staff cannot read the audit trail", "STAFF", "select count(*) from public.audit_logs;", ("=", "0"), group=g)

def suite_hardening(db):
    OW, SA, MG, ST, OT, BO = (U[k] for k in ("OWNER", "SAFAL", "MGR", "STAFF", "OUT", "BOWN"))
    X = "00000000-0000-0000-0000-00000000c0ee"; XO = "00000000-0000-0000-0000-0000000000e1"; XM = "00000000-0000-0000-0000-0000000000e2"
    mk = f"insert into auth.users values ('{XO}','xo@x'),('{XM}','xm@x'); insert into public.companies(id,name) values ('{X}','Scratch X'); insert into public.company_members(company_id,user_id,role) values ('{X}','{XO}','owner'),('{X}','{XM}','staff');"
    # ================= 1. OWNER DELETION =================
    g = "HARDEN-1 OWNER-DELETE"
    T(db, "platform: delete owner row directly", "postgres", f"delete from public.company_members where company_id='{CO}' and role='owner';", ("err", "cannot be deleted"), group=g)
    T(db, "platform: delete ALL membership rows", "postgres", "delete from public.company_members;", ("err", "cannot be deleted"), group=g)
    T(db, "platform: delete other company's owner row", "postgres", f"delete from public.company_members where company_id='{CB}';", ("err", "cannot be deleted"), group=g)
    T(db, "platform: delete parent company (cascade to owner) with members only", "postgres", mk + f" delete from public.companies where id='{X}';", ("err", "cannot be deleted"), group=g)
    T(db, "platform: delete owner's auth.users row (cascade)", "postgres", mk + f" delete from auth.users where id='{XO}';", ("err", "cannot be deleted"), group=g)
    T(db, "platform: truncate company_members alone (PG refuses: referenced by FK)", "postgres", "truncate public.company_members;", ("err", "cannot truncate"), group=g)
    T(db, "platform: truncate company_members + referencing tables together (guard trigger)", "postgres", "truncate public.company_members, public.member_permissions;", ("err", "cannot be truncated"), group=g)
    T(db, "platform: truncate companies cascade", "postgres", "truncate public.companies cascade;", ("err", "cannot be truncated"), group=g)
    T(db, "platform: truncate auth.users cascade", "postgres", "truncate auth.users cascade;", ("err", "cannot be truncated"), group=g)
    T(db, "platform: MERGE ... WHEN MATCHED THEN DELETE on owner", "postgres", f"merge into public.company_members m using (select user_id from public.company_members where role='owner' and company_id='{CO}') s on m.user_id=s.user_id and m.company_id='{CO}' when matched then delete;", ("err", "cannot be deleted"), group=g)
    T(db, "platform: update owner demote still blocked", "postgres", f"update public.company_members set role='admin' where company_id='{CO}' and role='owner';", ("err", "cannot be changed"), group=g)
    T(db, "owner (authenticated) delete own membership", "OWNER", f"delete from public.company_members where user_id='{OW}';", ("err", "permission denied"), group=g)
    T(db, "admin delete owner membership", "SAFAL", f"delete from public.company_members where role='owner';", ("err", "permission denied"), group=g)
    T(db, "admin truncate company_members", "SAFAL", "truncate public.company_members;", ("err", "permission denied"), group=g)
    T(db, "owner cannot disable the guard trigger", "OWNER", "alter table public.company_members disable trigger guard_owner_membership;", ("err", "must be owner"), group=g)
    T(db, "owner cannot drop the guard trigger", "OWNER", "drop trigger guard_owner_membership on public.company_members;", ("err", "must be owner"), group=g)
    T(db, "owner cannot call guard/decommission functions", "OWNER", f"select private.decommission_company('{CO}','DECOMMISSION {CO}');", ("err", "permission denied"), group=g)
    T(db, "anon cannot call decommission", "anon", f"select private.decommission_company('{CO}','DECOMMISSION {CO}');", ("err", "permission denied"), group=g)
    T(db, "client forging the decommission flag still cannot delete the owner", "OWNER", f"select set_config('app.decommission_company','{CO}',true); delete from public.company_members where role='owner' and company_id='{CO}';", ("err", "permission denied"), group=g)
    # legitimate lifecycle still works
    T(db, "platform: delete NON-owner membership still works", "postgres", f"delete from public.company_members where user_id='{ST}';", ("=", "DELETE 1"), group=g)
    T(db, "platform: delete a non-owner's auth user (cascade) still works", "postgres", f"delete from auth.users where id='{MG}';", ("=", "DELETE 1"), group=g)
    T(db, "owner can still remove-by-deactivation via RPC (non-owner)", "OWNER", f"select public.set_member_active('{CO}','{ST}',false);", ("ok", ""), group=g)
    T(db, "platform: raising a member to owner (2nd owner) blocked by unique index", "postgres", f"update public.company_members set role='owner' where user_id='{SA}' and company_id='{CO}';", ("err", "company_members_one_owner"), group=g)
    # decommission
    T(db, "decommission: wrong confirmation text", "postgres", f"select private.decommission_company('{X}','yes');", ("err", "confirmation text"), group=g)
    T(db, "decommission: unknown company", "postgres", "select private.decommission_company('00000000-0000-0000-0000-00000000dead','DECOMMISSION 00000000-0000-0000-0000-00000000dead');", ("err", "does not exist"), group=g)
    full = (mk + f" insert into public.staff(company_id,name) values ('{X}','XS'); insert into public.staff_salary(staff_id,company_id,salary) select id,company_id,1 from public.staff where company_id='{X}';"
            f" insert into public.staff_pay(staff_id,amount) select id,1 from public.staff where company_id='{X}';"
            f" insert into public.orders(company_id,order_no) values ('{X}','XO1'); insert into public.notes(company_id,title) values ('{X}','n'); insert into public.advances(company_id,amount) values ('{X}',1);"
            f" insert into public.customers(company_id,label) values ('{X}','c'); insert into public.payments(company_id,amount) values ('{X}',5); insert into public.expenses(company_id,label) values ('{X}','e'); insert into public.employees(company_id,employee_code,full_name) values ('{X}','XE','Emp');"
            f" insert into public.member_permissions(company_id,user_id,module,can_view,can_create,can_update,can_delete) values ('{X}','{XM}','notes',true,false,false,false);")
    T(db, "decommission without cleanup: plain company delete is still refused", "postgres", full + f" delete from public.companies where id='{X}';", ("err", "cannot be deleted"), group=g)
    chk = ("select (select count(*) from public.companies where id='{x}')||'/'||(select count(*) from public.company_members where company_id='{x}')||'/'||(select count(*) from public.staff where company_id='{x}')"
           "||'/'||(select count(*) from public.orders where company_id='{x}')||'/'||(select count(*) from public.customers where company_id='{x}')||'/'||(select count(*) from public.staff_salary where company_id='{x}')"
           "||'/'||(select count(*) from public.member_permissions where company_id='{x}')||'/'||(select count(*) from pg_trigger where tgenabled='D')||'/'||coalesce(current_setting('app.decommission_company',true),'');").format(x=X)
    T(db, "decommission: removes company, owner, legacy + ERP + salary rows; triggers restored; flag cleared", "postgres",
      full + f" select private.decommission_company('{X}','DECOMMISSION {X}'); " + chk, ("~", r"(^|\n)0/0/0/0/0/0/0/0/\s*$"), group=g)
    T(db, "decommission: other companies untouched", "postgres",
      full + f" select private.decommission_company('{X}','DECOMMISSION {X}'); select (select count(*) from public.companies)||'/'||(select count(*) from public.company_members where role='owner');", ("~", r"(^|\n)2/2\s*$"), group=g)
    T(db, "decommission: rolled back if it fails midway (rows + triggers intact)", "postgres",
      full + f" select count(*) from public.companies where id='{X}'; select private.decommission_company('{X}','DECOMMISSION {X}'); select 1/0;", ("err", "division by zero"), group=g)
    T(db, "owner guard is back after decommission in same session", "postgres",
      full + f" select private.decommission_company('{X}','DECOMMISSION {X}'); " + mk.replace("insert into auth.users values ('%s','xo@x'),('%s','xm@x');" % (XO, XM), "insert into auth.users values ('00000000-0000-0000-0000-0000000000e3','y@x');").replace(f"'{XO}','owner'),('{X}','{XM}','staff'", "'00000000-0000-0000-0000-0000000000e3','owner'") + f" delete from public.company_members where company_id='{X}' and role='owner';", ("err", "cannot be deleted"), group=g)

    # ================= 2. SALARY SEPARATION =================
    g = "HARDEN-2 SALARY"
    T(db, "owner grants staff user 'staff' module only (view/create/update)", "OWNER", f"select public.set_member_permission('{CO}','{ST}','staff',true,true,true,false);", ("ok", ""), commit=True, group=g)
    T(db, "staff-module user sees staff rows", "STAFF", "select count(*)>0 from public.staff;", ("=", "t"), group=g)
    T(db, "select salary -> never a value", "STAFF", "select count(salary) from public.staff;", ("=", "0"), group=g)
    T(db, "select * -> salary null", "STAFF", "select count(*) from (select * from public.staff) q where q.salary is not null;", ("=", "0"), group=g)
    T(db, "to_jsonb(row) carries no salary value", "STAFF", "select count(*) from public.staff s where to_jsonb(s)->>'salary' is not null;", ("=", "0"), group=g)
    T(db, "row_to_json carries no salary value", "STAFF", "select count(*) from public.staff s where row_to_json(s)->>'salary' is not null;", ("=", "0"), group=g)
    T(db, "predicate probe (salary > 0) matches nothing", "STAFF", "select count(*) from public.staff where salary > 0;", ("=", "0"), group=g)
    T(db, "staff_salary table unreadable", "STAFF", "select count(*) from public.staff_salary;", ("=", "0"), group=g)
    T(db, "join staff x staff_salary returns nothing", "STAFF", "select count(*) from public.staff s join public.staff_salary ss on ss.staff_id=s.id;", ("=", "0"), group=g)
    T(db, "lateral/subquery to staff_salary returns nothing", "STAFF", "select count(*) from public.staff s where exists (select 1 from public.staff_salary ss where ss.staff_id=s.id);", ("=", "0"), group=g)
    T(db, "staff_pay unreadable", "STAFF", "select count(*) from public.staff_pay;", ("=", "0"), group=g)
    T(db, "team_directory returns rows but has no salary column", "STAFF", f"select (select count(*) from public.team_directory('{CO}'))||'/'||(pg_get_function_result('public.team_directory(uuid)'::regprocedure) ~* 'salary|wage');", ("=", "1/false"), group=g)
    T(db, "no view in public mentions salary/wage", "postgres", "select count(*) from pg_views where schemaname='public' and definition ~* '(salary|wage)';", ("=", "0"), group=g)
    T(db, "no public/private function other than the salary router reads salary", "postgres", "select count(*) from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname in ('public','private') and p.prokind='f' and p.proname not in ('route_staff_salary','decommission_company') and pg_get_functiondef(p.oid) ~* '(salary|wage)';", ("=", "0"), group=g)
    T(db, "write: staff-module user sets salary on insert -> refused", "STAFF", "insert into public.staff(name,salary) values('Hax',1);", ("err", "staff_pay permission"), group=g)
    T(db, "write: staff-module user sets salary on update -> refused", "STAFF", "update public.staff set salary=1;", ("err", "staff_pay permission"), group=g)
    T(db, "write: staff-module user edits non-salary fields -> ok", "STAFF", "update public.staff set role='Carpenter' where name='Seed';", ("=", "UPDATE 1"), group=g)
    T(db, "write: staff-module user inserts staff with NULL salary -> ok", "STAFF", "insert into public.staff(name,salary) values('Nosal',null) returning company_id;", ("~", CO), group=g)
    T(db, "write: direct insert into staff_salary refused", "STAFF", "insert into public.staff_salary(staff_id,company_id,salary) select id,company_id,1 from public.staff limit 1;", ("err", "row-level security"), group=g)
    T(db, "write: direct update of staff_salary affects nothing", "STAFF", "update public.staff_salary set salary=1;", ("=", "UPDATE 0"), group=g)
    T(db, "owner grants staff_pay VIEW only", "OWNER", f"select public.set_member_permission('{CO}','{ST}','staff_pay',true,false,false,false);", ("ok", ""), commit=True, group=g)
    T(db, "staff_pay viewer reads staff_salary", "STAFF", "select count(*)>0 from public.staff_salary;", ("=", "t"), group=g)
    T(db, "staff_pay viewer still cannot write salary via staff", "STAFF", "update public.staff set salary=2;", ("err", "staff_pay permission"), group=g)
    T(db, "staff_pay viewer cannot write staff_salary", "STAFF", "update public.staff_salary set salary=2;", ("=", "UPDATE 0"), group=g)
    T(db, "owner grants staff_pay create+update", "OWNER", f"select public.set_member_permission('{CO}','{ST}','staff_pay',true,true,true,false);", ("ok", ""), commit=True, group=g)
    T(db, "staff_pay writer sets salary via staff -> lands in staff_salary, staff.salary stays NULL", "STAFF",
      "insert into public.staff(name) values('Nosal'); update public.staff set salary=61000 where name='Nosal'; select (select count(salary) from public.staff)||'/'||(select ss.salary from public.staff_salary ss join public.staff s on s.id=ss.staff_id where s.name='Nosal');", ("~", r"(^|\n)0/61000\s*$"), group=g)
    T(db, "owner clears staff overrides", "OWNER", f"select public.clear_member_permission('{CO}','{ST}');", ("ok", ""), commit=True, group=g)
    T(db, "staff user with no grants sees nothing of staff/staff_salary", "STAFF", "select (select count(*) from public.staff)||'/'||(select count(*) from public.staff_salary);", ("=", "0/0"), group=g)
    T(db, "admin update via staff routes to staff_salary", "SAFAL", "update public.staff set salary=70000 where name='Seed'; select ss.salary from public.staff_salary ss join public.staff s on s.id=ss.staff_id where s.name='Seed';", ("~", r"(^|\n)70000\s*$"), group=g)
    T(db, "salary change is audited", "postgres", "select count(*)>0 from public.audit_logs where table_name='staff_salary';", ("=", "t"), group=g)
    T(db, "staff_salary FK: deleting staff row removes its salary row", "postgres", "insert into public.staff(company_id,name) values ('%s','Tmp'); insert into public.staff_salary(staff_id,company_id,salary) select id,company_id,5 from public.staff where name='Tmp'; delete from public.staff where name='Tmp'; select count(*) from public.staff_salary ss where not exists (select 1 from public.staff s where s.id=ss.staff_id);" % CO, ("~", r"(^|\n)0\s*$"), group=g)
    T(db, "cross-company: B-owner reads no salary rows of A", "BOWN", f"select count(*) from public.staff_salary where company_id='{CO}';", ("=", "0"), group=g)

    # ================= 3. COMPANY INFORMATION =================
    g = "HARDEN-3 COMPANY-INFO"
    for who in ("STAFF", "MGR", "OUT", "BOWN"):
        T(db, "cannot read companies row of A", who, f"select count(*) from public.companies where id='{CO}';", ("=", "0"), group=g)
    T(db, "staff cannot read pan_number", "STAFF", "select pan_number from public.companies;", ("=", ""), group=g)
    T(db, "staff cannot update company", "STAFF", f"update public.companies set phone='1' where id='{CO}';", ("=", "UPDATE 0"), group=g)
    T(db, "anon cannot select companies", "anon", "select count(*) from public.companies;", ("err", "permission denied"), group=g)
    T(db, "owner reads full company row (PAN etc.)", "OWNER", f"select count(*) from public.companies where id='{CO}';", ("=", "1"), group=g)
    T(db, "admin reads full company row", "SAFAL", f"select count(*) from public.companies where id='{CO}';", ("=", "1"), group=g)
    T(db, "admin can update company row", "SAFAL", f"update public.companies set phone='9800' where id='{CO}';", ("=", "UPDATE 1"), group=g)
    T(db, "company_profile: active member (staff) gets the row", "STAFF", f"select count(*) from public.company_profile('{CO}');", ("=", "1"), group=g)
    T(db, "company_profile exposes only id,name,currency_code,timezone", "postgres", "select pg_get_function_result('public.company_profile(uuid)'::regprocedure);", ("=", "TABLE(id uuid, name text, currency_code text, timezone text)"), group=g)
    T(db, "company_profile: outsider gets nothing", "OUT", f"select count(*) from public.company_profile('{CO}');", ("=", "0"), group=g)
    T(db, "company_profile: other company's owner gets nothing", "BOWN", f"select (select count(*) from public.company_profile('{CB}'))||'/'||(select count(*) from public.company_profile('{CO}'));", ("~", r"1/[01]$"), group=g)
    T(db, "company_profile: anon denied", "anon", f"select count(*) from public.company_profile('{CO}');", ("err", "permission denied"), group=g)
    T(db, "company_profile: deactivated member gets nothing", "postgres",
      f"update public.company_members set is_active=false where user_id='{ST}' and company_id='{CO}'; set local role authenticated; select set_config('request.jwt.claims', json_build_object('sub','{ST}','role','authenticated')::text, true); select count(*) from public.company_profile('{CO}');", ("~", r"(^|\n)0\s*$"), group=g)
    T(db, "membership helpers still work for staff (is_company_member)", "STAFF", f"select private.is_company_member('{CO}');", ("=", "t"), group=g)
    T(db, "membership helper is_company_admin false for staff", "STAFF", f"select private.is_company_admin('{CO}');", ("=", "f"), group=g)
    T(db, "FK to companies still enforced when member inserts (RI is not blocked by companies RLS)", "OWNER", f"select public.set_member_permission('{CO}','{ST}','notes',true,true,false,false);", ("ok", ""), commit=True, group=g)
    T(db, "staff (no companies visibility) inserts a note into own company", "STAFF", f"insert into public.notes(company_id,title) values ('{CO}','fk-ok');", ("=", "INSERT 0 1"), group=g)
    T(db, "owner clears staff overrides again", "OWNER", f"select public.clear_member_permission('{CO}','{ST}');", ("ok", ""), commit=True, group=g)

def suite_nosalary_column(db):
    """Variant: production staff table has NO salary column (existence unverified in the real project)."""
    g = "HARDEN-2b NO-SALARY-COLUMN VARIANT"
    psql(db, "alter table public.staff drop column salary;")
    rc, o, e = psql(db, "", extra=("-f", MIG), user=os.environ.get("RUNNER", "postgres"))
    T(db, "migration applies when staff.salary does not exist", "postgres", "select 1;", ("ok", ""), group=g) if rc == 0 else RESULTS.append(dict(group=g, name="migration applies when staff.salary does not exist", who="postgres", passed=False, expect="rc 0", actual=e.strip()[:110]))
    if rc == 0:
        T(db, "staff_salary exists, no router trigger, no salary column", "postgres", "select (to_regclass('public.staff_salary') is not null)||'/'||(select count(*) from pg_trigger where tgname='route_staff_salary')||'/'||(select count(*) from pg_attribute where attrelid='public.staff'::regclass and attname='salary' and not attisdropped);", ("=", "true/0/0"), group=g)
        T(db, "staff_salary has its 4 module policies", "postgres", "select count(*) from pg_policies where schemaname='public' and tablename='staff_salary' and policyname like 'staff\\_salary\\_mp\\_%' escape '\\';", ("=", "4"), group=g)

if __name__ == "__main__":
    which = sys.argv[1]
    if which == "baseline":
        reset("mig_exploit", apply=False); suite_baseline_exploits("mig_exploit")
    elif which == "main":
        reset("mig"); suite_main("mig"); suite_hardening("mig")
    elif which == "nosalary":
        reset("mig_nosal", apply=False); suite_nosalary_column("mig_nosal")
    fails = [r for r in RESULTS if not r["passed"]]
    print(f"\nTOTAL {len(RESULTS)}  PASS {len(RESULTS)-len(fails)}  FAIL {len(fails)}")
    json.dump(RESULTS, open(f"/tmp/pgtest/results_{which}.json", "w"), indent=1)
