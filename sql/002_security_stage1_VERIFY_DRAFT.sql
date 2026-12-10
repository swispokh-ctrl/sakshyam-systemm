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
  (select count(*) from public.role_permissions) role_permissions,
  (select md5(coalesce(string_agg(c::text,'|' order by c.id),'')) from public.companies c)                          companies_md5,
  (select md5(coalesce(string_agg(m::text,'|' order by m.company_id,m.user_id),'')) from public.company_members m) members_md5,
  (select md5(coalesce(string_agg(u::text,'|' order by u.id),'')) from public.user_roles u)                         user_roles_md5;
-- Expect today: 1 / 1 / 1 / 0 and three md5 strings.
-- A1b exactly one active owner. Expect owner_rows=1, active=1.
select count(*) filter (where role='owner') owner_rows, count(*) filter (where role='owner' and is_active) active from public.company_members;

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
--    Also: one owner index and the guard trigger exist (see B11).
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

-- B7 policy map for every module-mapped table. Expect exactly 4 policies per table: <t>_mp_select/insert/update/delete,
--    each calling private.has_permission(company_id, '<module>', 'view|create|update|delete').
select tablename, count(*) policies,
       count(*) filter (where policyname like '%\_mp\_%' escape '\') mp_policies
  from pg_policies where schemaname='public'
   and tablename in ('orders','items','staff','followups','production','advances','outlets','dispatches','purchases','notes','materials','attendance','payments',
                     'customers','customer_addresses','quotations','quotation_items','sales_orders','sales_order_items','follow_ups','furniture_catalogue',
                     'item_specifications','product_categories','inventory_locations','stock_movements','suppliers','purchase_orders','purchase_order_items',
                     'supplier_bills','supplier_bill_items','work_orders','work_order_stages','work_order_materials','work_assignments','production_stages',
                     'production_time_logs','deliveries','employee_leave_requests','employee_advances','expenses','invoices','invoice_items','payment_allocations','staff_pay','staff_salary')
 group by 1 order by 1;
-- Expect: 45 rows, policies = 4 and mp_policies = 4 on every row (staff_pay and staff_salary included).
-- B7b the rest, review by eye. Expect: documents -> documents_admin_only; user_roles -> user_roles_select_own;
--     company_members -> members_view_self_or_admin; role_permissions -> role_permissions_select_admin; member_permissions -> member_permissions_select;
--     permission_modules -> permission_modules_read; _meta -> no policy; employees_admin_only roles = {authenticated};
--     cash_*, chart_of_accounts, journal_*, tax_rates, payroll_*, employee_salary_history, employees, external_record_links, integration_sync_runs unchanged (admin-only).
select tablename, policyname, cmd, roles::text, qual from pg_policies
 where schemaname='public' and tablename in ('documents','user_roles','company_members','role_permissions','member_permissions','permission_modules','_meta','employees')
 order by 1,2;

-- B7c no policy outside notifications relies on bare membership. Expect 0 rows.
select tablename, policyname from pg_policies
 where schemaname='public' and (coalesce(qual,'') like '%is_company_member(%' or coalesce(with_check,'') like '%is_company_member(%')
   and tablename not in ('notifications');

-- B8 functions. Expect: no anon execute; search_path pinned; role RPCs exist for authenticated only.
select p.proname, p.prosecdef, p.proconfig,
       has_function_privilege('anon', p.oid,'EXECUTE')          anon_exec,
       has_function_privilege('authenticated', p.oid,'EXECUTE') auth_exec
  from pg_proc p
 where p.pronamespace='public'::regnamespace
   and p.proname in ('is_admin_user','next_sf_id','set_updated_at','set_member_role','add_company_member','set_member_active','set_member_permission','clear_member_permission','set_role_permission','my_permissions','team_directory','company_profile');
-- Expect: next_sf_id auth_exec=false; every other row auth_exec=true, anon_exec=false; all definer functions have a pinned search_path (proconfig).

-- B7d hardening rev 2. Expect: companies policies = companies_admin_select (SELECT) + companies_admin_update only.
select policyname, cmd, qual from pg_policies where schemaname='public' and tablename='companies' order by 1;
-- B7e owner guards. Expect 2 rows: guard_owner_membership (UPDATE+DELETE, enabled 'O'), guard_membership_truncate (TRUNCATE, enabled 'O').
select tgname, tgenabled, (tgtype & 8)<>0 as on_delete, (tgtype & 16)<>0 as on_update, (tgtype & 32)<>0 as on_truncate
  from pg_trigger where tgrelid='public.company_members'::regclass and not tgisinternal and tgname like 'guard\_%' escape '\' order by 1;
-- B7f decommission not client-callable. Expect false, false.
select has_function_privilege('authenticated','private.decommission_company(uuid,text)','EXECUTE') auth_exec,
       has_function_privilege('anon','private.decommission_company(uuid,text)','EXECUTE') anon_exec;
-- B7g salary separation. Expect: 0 rows with a non-null staff.salary (query errors with 'column does not exist' if production has no such column: also fine).
select count(*) as staff_rows_with_salary_left from public.staff where salary is not null;
select count(*) as staff_salary_rows from public.staff_salary;

-- B11 authority objects. Expect: owner index present; guard trigger present; 3 audit triggers; authenticated has SELECT only on the 5 authority tables.
select indexname from pg_indexes where schemaname='public' and indexname='company_members_one_owner';
select tgname from pg_trigger where tgname in ('guard_owner_membership','audit_company_members','audit_member_permissions','audit_role_permissions') and not tgisinternal order by 1;
select table_name, string_agg(privilege_type, ',' order by privilege_type) privs
  from information_schema.role_table_grants
 where table_schema='public' and grantee='authenticated'
   and table_name in ('user_roles','company_members','role_permissions','member_permissions','permission_modules') group by 1 order by 1;
select count(*) modules, count(*) filter (where sensitive) sensitive from public.permission_modules;   -- Expect 18 / 6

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
--   select public.set_member_role('<COMPANY_ID>','<OUTSIDER_UUID>','admin');             -- ERROR only the company owner may do this
--   select public.add_company_member('<COMPANY_ID>','<OUTSIDER_UUID>','admin');          -- ERROR only the company owner may do this
--   select * from public.my_permissions('<COMPANY_ID>');         -- 0 rows (not a member)
--
-- C2 STAFF with NO grants (new user, default deny)
--   select * from public.my_permissions('<COMPANY_ID>');         -- 18 rows, every flag false
--   select count(*) from public.orders;                         -- 0
--   select count(*) from public.notes;                          -- 0
--   insert into public.notes(title,body) values ('t','b');      -- ERROR new row violates row-level security (no 'create' on notes)
--   select * from public.team_directory('<COMPANY_ID>');        -- 0 rows
--   select count(*) from public.documents;                      -- 0 (admin-only)
--   select is_admin from public.user_roles;                     -- only own row; false
--   select public.set_member_permission('<COMPANY_ID>','<STAFF_UUID>','staff_pay',true,true,true,true); -- ERROR only the company owner may do this (self-grant blocked)
--   update public.company_members set role='admin' where user_id='<STAFF_UUID>';  -- ERROR permission denied (direct writes closed)
--   update public.user_roles set is_admin=true where user_id='<STAFF_UUID>';      -- ERROR permission denied
--
-- C3 STAFF after the owner grants: notes view+create+update, orders view only (run the grants as OWNER first, then switch to STAFF)
--   (OWNER) select public.set_member_permission('<COMPANY_ID>','<STAFF_UUID>','notes', true,true,true,false);
--   (OWNER) select public.set_member_permission('<COMPANY_ID>','<STAFF_UUID>','orders',true,false,false,false);
--   (STAFF) insert into public.notes(title,body) values ('t','b');            -- OK, company_id auto-filled
--   (STAFF) update public.notes set body='c' where title='t';                 -- OK
--   (STAFF) delete from public.notes where title='t';                         -- 0 rows deleted / denied (no 'delete')
--   (STAFF) select count(*) from public.orders;                               -- allowed (view)
--   (STAFF) insert into public.orders(company_id, customer) values ('<COMPANY_ID>','x');  -- ERROR RLS (no 'create' on orders)
--   (STAFF) select count(*) from public.advances;                             -- 0 (no grant)
--   (STAFF) select count(*) from public.staff_pay;                            -- 0 (no grant)
--   (OWNER) select public.set_member_permission('<COMPANY_ID>','<STAFF_UUID>','orders',false,true,false,false);  -- ERROR create/update/delete require view
--   (OWNER) select public.set_member_permission('<COMPANY_ID>','<STAFF_UUID>','nope',true,false,false,false);    -- ERROR unknown module
--   (OWNER) select public.clear_member_permission('<COMPANY_ID>','<STAFF_UUID>','notes');  -- STAFF now denied on notes again
--   Role default path: (OWNER) set_role_permission('<COMPANY_ID>','staff','followups',true,true,false,false) -> STAFF with no override can view+create followups;
--   a per-user row (even all-false) for 'followups' overrides that default.
--
-- C4 MANAGER: identical rules to STAFF (role only selects the default row in role_permissions). Confirm a MANAGER with no grants sees nothing.
--
-- C5 ADMIN (role 'admin' = Safal): full data access, subordinate to the owner
--   select count(*) from public.advances;                       -- allowed
--   select count(*) from public.staff_pay;                      -- allowed (payroll)
--   select count(*) from public.payments;                       -- allowed (finances)
--   select count(*) from public.journal_entries;                -- allowed (existing admin-only policy)
--   insert into public.staff(name) values ('n');                -- OK, company_id auto-filled
--   select * from public.my_permissions('<COMPANY_ID>');         -- 18 rows, every flag true
--   select * from public.audit_logs limit 1;                    -- allowed (existing admin read policy)
--   -- everything below MUST fail:
--   select public.set_member_role('<COMPANY_ID>','<STAFF_UUID>','manager');          -- ERROR only the company owner may do this
--   select public.add_company_member('<COMPANY_ID>','<OUTSIDER_UUID>','staff');       -- ERROR only the company owner may do this
--   select public.set_member_active('<COMPANY_ID>','<OWNER_UUID>',false);             -- ERROR only the company owner may do this
--   select public.set_member_permission('<COMPANY_ID>','<STAFF_UUID>','notes',true,true,true,true); -- ERROR only the company owner may do this
--   select public.set_role_permission('<COMPANY_ID>','staff','notes',true,true,true,true);          -- ERROR only the company owner may do this
--   update public.company_members set role='manager' where user_id='<OWNER_UUID>';   -- ERROR permission denied
--   delete from public.company_members where user_id='<OWNER_UUID>';                  -- ERROR permission denied
--   insert into public.member_permissions(company_id,user_id,module) values ('<COMPANY_ID>','<ADMIN_UUID>','notes'); -- ERROR permission denied
--   update public.role_permissions set can_view=true;                                 -- ERROR permission denied
--   update public.user_roles set is_admin=false where user_id='<OWNER_UUID>';         -- ERROR permission denied
--
-- C6 OWNER
--   select public.add_company_member('<COMPANY_ID>','<NEW_UUID>','admin');            -- OK (Safal)
--   select public.set_member_role('<COMPANY_ID>','<ADMIN_UUID>','staff');             -- OK; overrides for that user are cleared
--   select public.set_member_permission('<COMPANY_ID>','<ADMIN_UUID>','notes',true,false,false,false);  -- ERROR while still admin: "owner and admins have full access"
--   select public.set_member_active('<COMPANY_ID>','<STAFF_UUID>',false);             -- OK; STAFF immediately loses all access
--   select public.add_company_member('<COMPANY_ID>','<X>','owner');                   -- ERROR invalid role (the owner role cannot be assigned)
--   select public.set_member_role('<COMPANY_ID>','<OWNER_UUID>','admin');             -- ERROR you cannot change your own role
--   select public.set_member_active('<COMPANY_ID>','<OWNER_UUID>',false);             -- ERROR you cannot change your own active status
--   select public.set_member_permission('<COMPANY_ID>','<OWNER_UUID>','notes',true,true,true,true);  -- ERROR you cannot change your own permissions
--   -- as postgres (platform role), the guard still holds:
--   update public.company_members set role='admin' where role='owner';                -- ERROR the owner membership cannot be changed, demoted or deactivated
--   insert into public.company_members(company_id,user_id,role) values ('<COMPANY_ID>','<X>','owner');  -- ERROR duplicate key company_members_one_owner
--   select * from public.audit_logs where table_name in ('company_members','member_permissions','role_permissions') order by id desc; -- one row per change above, changed_by = acting user
--   select is_admin from public.user_roles where user_id='<ADMIN_UUID>';              -- mirror updated by trigger
--
-- C7 CROSS-COMPANY (needs a second company on the branch: insert one as postgres, add a member there)
--   As a member of company A only:
--   (even with full module grants in A) insert into public.orders(company_id, customer) values ('<COMPANY_B_ID>','x');  -- ERROR new row violates row-level security
--   update public.orders set company_id='<COMPANY_B_ID>' where id='<A_ORDER>';      -- ERROR company_id cannot be changed
--   select count(*) from public.orders where company_id='<COMPANY_B_ID>';           -- 0
--
-- C8 ANON (no JWT; use the anon key from a script or `set local role anon`)
--   select * from public.orders;            -- ERROR permission denied for table orders (42501)
--   select public.next_sf_id();             -- ERROR permission denied for function next_sf_id
--   select public.is_admin_user();          -- ERROR permission denied for function is_admin_user
--
-- C9 APP SMOKE (branch build or live app against the branch): sign in as OWNER;
--   load all 17 modules (no permission banners except tables that are genuinely missing: routines, machines, routine_logs; the 18th key, staff_pay, loads for admins);
--   Admin badge still shows (user_roles select-own works); Notes add/edit/delete works (schema already matches);
--   sign in as ADMIN (Safal): all modules load, including Staff pay and Payments;
--   sign in as STAFF with no grants: every module shows the "no permission" banner (expected until the owner grants);
--   after the owner grants notes: Notes works, others still show the banner.
