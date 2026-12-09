-- =====================================================================
-- 002_security_stage1_VERIFY_DRAFT.sql   (read-only checks + role tests)  DRAFT, NOT EXECUTED
-- Part A/B are SELECTs and are safe anywhere. Part C impersonates users and MUST run only on a
-- Supabase branch / staging copy, inside a transaction that is rolled back.
-- =====================================================================

-- ---------- A. BEFORE migration (production, read-only): record these ----------
-- A1 protected rows: save the md5 values; after migration they must be identical.
select
  (select count(*) from public.companies)       companies,
  (select count(*) from public.company_members) members,
  (select count(*) from public.user_roles)      user_roles,
  (select md5(coalesce(string_agg(c::text,'|' order by c.id),'')) from public.companies c)                          companies_md5,
  (select md5(coalesce(string_agg(m::text,'|' order by m.company_id,m.user_id),'')) from public.company_members m) members_md5,
  (select md5(coalesce(string_agg(u::text,'|' order by u.id),'')) from public.user_roles u)                         user_roles_md5;
-- Expect today: 1 / 1 / 1 and three md5 strings.

-- A2 no stranger accounts appeared since the audit (signup was open). Expect 1.
select count(*) as auth_users from auth.users;

-- A3 legacy tables empty or single company (migration pre-flight). Expect companies=1.
select (select count(*) from public.companies) companies,
       (select count(*) from public.orders) orders, (select count(*) from public.staff) staff;

-- ---------- B. AFTER migration (read-only) ----------
-- B1 no permissive policy anywhere in public. Expect 0 rows.
select tablename, policyname, qual, with_check from pg_policies
 where schemaname='public' and (qual in ('true','(true)') or with_check in ('true','(true)'));

-- B2 no auth_all / rls_* policies left. Expect 0 rows.
select tablename, policyname from pg_policies
 where schemaname='public' and (policyname='auth_all' or policyname like 'rls\_%' escape '\');

-- B3 anon holds nothing. Expect 0 rows each.
select grantee, table_name, privilege_type from information_schema.role_table_grants
 where table_schema='public' and grantee='anon';
select p.proname from pg_proc p
 where p.pronamespace='public'::regnamespace and has_function_privilege('anon', p.oid, 'EXECUTE');
-- Expect 0 rows from both queries (is_admin_user, next_sf_id, set_updated_at must no longer be anon-executable).

-- B4 user_roles: authenticated has SELECT only; exactly one policy (select-own). Expect SELECT | 1 row.
select string_agg(privilege_type, ',' order by privilege_type) privs
  from information_schema.role_table_grants where table_schema='public' and table_name='user_roles' and grantee='authenticated';
select policyname, cmd, qual from pg_policies where schemaname='public' and tablename='user_roles';

-- B5 company_members: clients can only SELECT. Expect SELECT | members_view_self_or_admin only.
select string_agg(privilege_type, ',' order by privilege_type) privs
  from information_schema.role_table_grants where table_schema='public' and table_name='company_members' and grantee='authenticated';
select policyname, cmd from pg_policies where schemaname='public' and tablename='company_members';

-- B6 every legacy table has NOT NULL company_id, an index and the set_company_id trigger. Expect 10 rows, all true.
select c.table_name,
       c.is_nullable = 'NO'                                         as not_null,
       exists (select 1 from pg_indexes i where i.schemaname='public' and i.tablename=c.table_name and i.indexname = c.table_name||'_company_id_idx') as indexed,
       exists (select 1 from information_schema.triggers t where t.event_object_schema='public' and t.event_object_table=c.table_name and t.trigger_name='set_company_id') as trigger_ok
  from information_schema.columns c
 where c.table_schema='public' and c.column_name='company_id'
   and c.table_name in ('orders','items','staff','followups','production','advances','outlets','dispatches','purchases','notes')
 order by 1;

-- B7 policy map for the affected tables (review by eye).
select tablename, policyname, cmd, roles::text, qual, with_check from pg_policies
 where schemaname='public' and tablename in
  ('orders','items','staff','staff_pay','followups','production','advances','outlets','dispatches','purchases','notes','materials','attendance','payments','user_roles','company_members','_meta','employees')
 order by tablename, policyname;
-- Expect: legacy ops tables -> <t>_company_members (is_company_member); advances,purchases -> _admin_only;
--         staff -> staff_company_select + staff_admin_write; staff_pay -> staff_pay_admin_only;
--         materials/attendance -> *_company_members only; payments -> payments_admin_only only;
--         _meta -> no policy; employees_admin_only roles = {authenticated}.

-- B8 functions. Expect: no anon execute; search_path pinned; role RPCs exist for authenticated only.
select p.proname, p.prosecdef, p.proconfig,
       has_function_privilege('anon', p.oid,'EXECUTE')          anon_exec,
       has_function_privilege('authenticated', p.oid,'EXECUTE') auth_exec
  from pg_proc p
 where p.pronamespace='public'::regnamespace
   and p.proname in ('is_admin_user','next_sf_id','set_updated_at','set_member_role','add_company_member','set_member_active');
-- Expect: next_sf_id auth_exec=false; is_admin_user/set_member_role/add_company_member/set_member_active auth_exec=true, anon_exec=false.

-- B9 protected rows unchanged: rerun A1 and compare md5s. Expect identical.

-- B10 advisor re-run (Dashboard > Advisors or get_advisors): expect no anon_security_definer_function_executable,
--     no function_search_path_mutable. Remaining: auth_leaked_password_protection (dashboard setting).

-- ---------- C. Role-based access tests (BRANCH/STAGING ONLY, always ROLLBACK) ----------
-- Personas (create the auth users on the branch via Dashboard > Authentication > Users; do NOT create them in production):
--   OWNER   = existing owner uuid        ADMIN   = member role 'admin'     MANAGER = member role 'manager'
--   STAFF   = member role 'staff'        OUTSIDER = authenticated user with NO company_members row (simulates a stranger who signed up before signup was disabled)
--   ANON    = no JWT
-- Helper pattern (replace <UUID>):
--   begin;
--   set local role authenticated;
--   select set_config('request.jwt.claims', json_build_object('sub','<UUID>','role','authenticated')::text, true);
--   ... test statements ...
--   rollback;
--
-- C1 OUTSIDER (expect: everything denied or empty)
--   select count(*) from public.orders;                         -- 0 rows (RLS)
--   select count(*) from public.payments;                       -- 0 (was readable before migration)
--   select count(*) from public.staff_pay;                      -- 0
--   insert into public.notes(title,body) values ('x','y');      -- ERROR: company_id is required (23502)
--   insert into public.user_roles(user_id,is_admin) values ('<OUTSIDER_UUID>', true);  -- ERROR permission denied (42501)
--   update public.user_roles set is_admin = true where user_id='<OUTSIDER_UUID>';       -- ERROR permission denied
--   select public.set_member_role('<COMPANY_ID>','<OUTSIDER_UUID>','owner');             -- ERROR not authorized
--   select public.add_company_member('<COMPANY_ID>','<OUTSIDER_UUID>','owner');          -- ERROR not authorized
--
-- C2 STAFF (member, role 'staff')
--   select count(*) from public.orders;                         -- allowed (0 or rows of own company)
--   insert into public.notes(title,body) values ('t','b');      -- OK; company_id auto-filled (verify: select company_id from public.notes)
--   select count(*) from public.advances;                       -- 0 (admin-only)
--   select count(*) from public.purchases;                      -- 0 (admin-only)
--   insert into public.staff(name) values ('n');                -- ERROR new row violates row-level security (staff table is admin-write)
--   select count(*) from public.staff_pay;                      -- 0
--   select is_admin from public.user_roles;                     -- only own row; false
--   select public.set_member_role('<COMPANY_ID>','<MANAGER_UUID>','admin');  -- ERROR not authorized
--
-- C3 MANAGER: same as STAFF (no extra database rights in this draft; see doc "decisions").
--
-- C4 ADMIN (member role 'admin')
--   select count(*) from public.advances;                       -- allowed
--   insert into public.staff(name) values ('n');                -- OK, company_id auto-filled
--   select public.set_member_role('<COMPANY_ID>','<STAFF_UUID>','manager');  -- OK (admin may manage manager/staff)
--   select public.set_member_role('<COMPANY_ID>','<STAFF_UUID>','admin');    -- ERROR only an owner may grant or change owner/admin roles
--   select public.set_member_role('<COMPANY_ID>','<ADMIN_UUID>','owner');    -- ERROR you cannot change your own role
--   update public.company_members set role='owner' where user_id='<ADMIN_UUID>';  -- ERROR permission denied (direct writes closed)
--   select public.add_company_member('<COMPANY_ID>','<OUTSIDER_UUID>','admin');  -- ERROR only an owner may grant owner/admin roles
--
-- C5 OWNER
--   select public.set_member_role('<COMPANY_ID>','<ADMIN_UUID>','staff');    -- OK
--   select public.set_member_role('<COMPANY_ID>','<OWNER_UUID>','admin');    -- ERROR cannot change your own role
--   -- with a second owner present: demote OK; with only one owner: demoting/deactivating it -> ERROR cannot demote/deactivate the last owner
--   select is_admin from public.user_roles where user_id='<ADMIN_UUID>';     -- mirror updated by trigger (false after demotion to staff)
--
-- C6 CROSS-COMPANY (needs a second company on the branch: insert one as postgres, add a member there)
--   As a member of company A only:
--   insert into public.orders(company_id, customer) values ('<COMPANY_B_ID>','x');  -- ERROR new row violates row-level security
--   update public.orders set company_id='<COMPANY_B_ID>' where id='<A_ORDER>';      -- ERROR company_id cannot be changed
--   select count(*) from public.orders where company_id='<COMPANY_B_ID>';           -- 0
--
-- C7 ANON (no JWT; use the anon key from a script or `set local role anon`)
--   select * from public.orders;            -- ERROR permission denied for table orders (42501)
--   select public.next_sf_id();             -- ERROR permission denied for function next_sf_id
--   select public.is_admin_user();          -- ERROR permission denied for function is_admin_user
--
-- C8 APP SMOKE (branch build or live app against the branch): sign in as OWNER;
--   load all 17 modules (no permission banners except tables that are genuinely missing: routines, machines, routine_logs);
--   Admin badge still shows (user_roles select-own works); Notes add/edit/delete works (schema already matches);
--   sign in as STAFF: Advances/Purchases show the "no permission" banner (expected), Notes still works.
