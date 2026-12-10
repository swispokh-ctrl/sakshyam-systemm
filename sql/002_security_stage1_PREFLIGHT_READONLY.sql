-- =====================================================================
-- 002_security_stage1_PREFLIGHT_READONLY.sql
-- READ-ONLY inventory of the real Supabase project BEFORE 002_security_stage1_DRAFT.sql is considered.
-- Run it as the SAME role that would run the migration (normally `postgres` in the SQL editor).
-- It only SELECTs from catalogs / counts rows. It is wrapped in a READ ONLY transaction, so Postgres itself
-- rejects any write. Nothing here executes the migration.
--
-- Each result set is labelled  P<nn> <what>.  Sets marked BLOCKER must return ZERO rows before migrating.
-- Sets marked REVIEW are information a human must read and confirm (grants/policies/triggers as they really are).
-- The SQL editor shows only the last result set: run each statement separately, or use psql.
-- =====================================================================
begin read only;

-- P01 BLOCKER-info: who am I, and what may I do?
select current_user as run_as, session_user,
       r.rolsuper, r.rolcreaterole, r.rolbypassrls, r.rolinherit,
       has_database_privilege(current_user, current_database(), 'CREATE') as can_create_in_db,
       has_schema_privilege(current_user, 'public', 'CREATE')  as can_create_in_public,
       has_schema_privilege(current_user, 'private', 'CREATE') as can_create_in_private,
       (select string_agg(b.rolname, ', ') from pg_auth_members m join pg_roles b on b.oid = m.roleid where m.member = r.oid) as member_of
  from pg_roles r where r.rolname = current_user;

-- P02 BLOCKER: tables/partitioned tables in public/private NOT owned by (or inheritable from) the migration role
select n.nspname, c.relname, pg_get_userbyid(c.relowner) as owner
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
 where n.nspname in ('public','private') and c.relkind in ('r','p')
   and not pg_has_role(current_user, c.relowner, 'USAGE')
 order by 1,2;

-- P03 REVIEW: ownership of every table / view / sequence / function / type in public + private
select 'relation' as kind, n.nspname, c.relname as name, c.relkind::text as detail, pg_get_userbyid(c.relowner) as owner
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
 where n.nspname in ('public','private') and c.relkind in ('r','p','v','m','S','f')
union all
select 'function', n.nspname, p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')',
       (case when p.prosecdef then 'SECURITY DEFINER' else 'invoker' end) || coalesce(' cfg=' || array_to_string(p.proconfig, ','), ' cfg=NONE'),
       pg_get_userbyid(p.proowner)
  from pg_proc p join pg_namespace n on n.oid = p.pronamespace
 where n.nspname in ('public','private')
order by 1,2,3;

-- P04 BLOCKER: functions that must be replaced by the migration but are owned by a role we cannot act as
select n.nspname, p.proname, pg_get_userbyid(p.proowner) as owner
  from pg_proc p join pg_namespace n on n.oid = p.pronamespace
 where n.nspname in ('public','private') and not pg_has_role(current_user, p.proowner, 'USAGE')
   and p.proname in ('is_admin_user','sync_user_roles','team_directory','set_updated_at','next_sf_id','write_audit_log',
                     'is_company_member','is_company_admin','set_company_id','has_permission','guard_owner_membership');

-- P05 REVIEW: table privileges held by anon / authenticated / PUBLIC (with grantor), exactly as they are today
select g.table_schema, g.table_name, g.grantee, g.grantor, string_agg(g.privilege_type, ',' order by g.privilege_type) as privileges
  from information_schema.role_table_grants g
 where g.table_schema in ('public','private') and g.grantee in ('anon','authenticated','PUBLIC')
 group by 1,2,3,4 order by 1,2,3;

-- P06 REVIEW: column-level grants to anon / authenticated / PUBLIC
select table_schema, table_name, column_name, grantee, privilege_type
  from information_schema.column_privileges
 where table_schema in ('public','private') and grantee in ('anon','authenticated','PUBLIC')
 order by 1,2,3,4,5 limit 500;

-- P07 REVIEW: default ACLs (what NEW tables/functions will be granted automatically)
select pg_get_userbyid(d.defaclrole) as for_role, coalesce(n.nspname,'(all schemas)') as in_schema, d.defaclobjtype as objtype, d.defaclacl::text as acl
  from pg_default_acl d left join pg_namespace n on n.oid = d.defaclnamespace order by 1,2,3;

-- P08 REVIEW: schema usage / create rights
select n.nspname, pg_get_userbyid(n.nspowner) as owner, n.nspacl::text as acl,
       has_schema_privilege('authenticated', n.nspname, 'USAGE') as auth_usage,
       has_schema_privilege('anon', n.nspname, 'USAGE') as anon_usage
  from pg_namespace n where n.nspname in ('public','private','auth','extensions');

-- P09 REVIEW: function EXECUTE exposure to anon / authenticated / PUBLIC (SECURITY DEFINER first)
select n.nspname, p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')' as fn, p.prosecdef as secdef,
       has_function_privilege('anon', p.oid, 'EXECUTE') as anon_exec,
       has_function_privilege('authenticated', p.oid, 'EXECUTE') as auth_exec,
       p.proconfig as config
  from pg_proc p join pg_namespace n on n.oid = p.pronamespace
 where n.nspname in ('public','private')
 order by p.prosecdef desc, 1, 2;

-- P10 REVIEW: RLS flags for every table
select n.nspname, c.relname, c.relrowsecurity as rls_enabled, c.relforcerowsecurity as rls_forced
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
 where n.nspname = 'public' and c.relkind in ('r','p') order by c.relrowsecurity, 2;

-- P11 REVIEW: every policy as it exists today
select schemaname, tablename, policyname, permissive, roles::text, cmd, qual, with_check
  from pg_policies where schemaname in ('public','storage') order by tablename, policyname;

-- P12 BLOCKER-info: policies that grant everything (literal true / no expression / public role / known blanket names)
select tablename, policyname, roles::text, cmd, qual, with_check
  from pg_policies
 where schemaname = 'public'
   and (qual in ('true','(true)') or with_check in ('true','(true)') or (qual is null and with_check is null)
        or roles::text like '%public%' or policyname = 'auth_all' or policyname like 'rls\_%' escape '\')
 order by 1,2;

-- P13 REVIEW: triggers on the tables the migration touches + anything on companies / auth.users / company_members
select c.oid::regclass::text as tbl, g.tgname, g.tgenabled, pg_get_triggerdef(g.oid) as def
  from pg_trigger g join pg_class c on c.oid = g.tgrelid join pg_namespace n on n.oid = c.relnamespace
 where not g.tgisinternal and (n.nspname = 'public' or c.oid = 'auth.users'::regclass)
 order by 1,2;

-- P14 REVIEW: event triggers (can silently alter DDL the migration issues)
select evtname, evtevent, pg_get_userbyid(evtowner) as owner, evtenabled, evtfoid::regproc::text as fn from pg_event_trigger;

-- P15 REVIEW: foreign keys that reference companies / auth.users and their delete rules (cascade paths to company_members)
select conrelid::regclass::text as child, conname, confrelid::regclass::text as parent,
       case confdeltype when 'a' then 'NO ACTION' when 'r' then 'RESTRICT' when 'c' then 'CASCADE' when 'n' then 'SET NULL' else 'SET DEFAULT' end as on_delete
  from pg_constraint
 where contype = 'f' and confrelid in ('public.companies'::regclass, 'auth.users'::regclass)
 order by 3,1;

-- P16 BLOCKER: expected tables missing
select t as missing_table from unnest(array[
  'companies','company_members','user_roles','role_permissions','audit_logs',
  'orders','items','staff','staff_pay','followups','production','advances','outlets','dispatches','purchases','notes',
  'materials','attendance','payments','customers','customer_addresses','quotations','quotation_items','sales_orders','sales_order_items',
  'follow_ups','furniture_catalogue','item_specifications','product_categories','inventory_locations','stock_movements','suppliers',
  'purchase_orders','purchase_order_items','supplier_bills','supplier_bill_items','work_orders','work_order_stages','work_order_materials',
  'work_assignments','production_stages','production_time_logs','deliveries','employee_leave_requests','employee_advances','expenses',
  'invoices','invoice_items','payment_allocations','documents','employees','_meta']) t
 where to_regclass('public.' || t) is null;

-- P17 BLOCKER: permission_modules / member_permissions / staff_salary / other NEW object names already taken
select n.nspname, c.relname, c.relkind::text
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
 where (n.nspname = 'public' and c.relname in ('permission_modules','member_permissions','staff_salary','company_members_one_owner','staff_id_company_id_uidx'))
    or (n.nspname = 'private' and c.relname in ('permission_modules','member_permissions'));
select n.nspname, p.proname from pg_proc p join pg_namespace n on n.oid = p.pronamespace
 where p.proname in ('my_permissions','add_company_member','set_member_role','set_member_active','set_member_permission',
                     'clear_member_permission','set_role_permission','company_profile','decommission_company','route_staff_salary',
                     'guard_owner_membership','guard_membership_truncate','assert_owner','has_permission','sync_user_roles_from_membership');

-- P18 REVIEW: legacy tables: columns + types (company_id absent? salary present? id type?)
select table_name, column_name, data_type, udt_name, is_nullable, column_default
  from information_schema.columns
 where table_schema = 'public' and table_name in ('orders','items','staff','staff_pay','followups','production','advances','outlets','dispatches','purchases','notes','companies','company_members','role_permissions','audit_logs','user_roles')
 order by table_name, ordinal_position;

-- P19 REVIEW: any view / materialized view / column elsewhere that mentions salary / pay / wage (salary must not leak via another object)
select 'column' as kind, table_schema || '.' || table_name as obj, column_name as detail
  from information_schema.columns
 where table_schema = 'public' and column_name ~* '(salary|wage|pay_rate|basic_pay)'
union all
select 'view', schemaname || '.' || viewname, left(definition, 200) from pg_views
 where schemaname = 'public' and definition ~* '(salary|wage)'
union all
select 'function', n.nspname || '.' || p.proname, '' from pg_proc p join pg_namespace n on n.oid = p.pronamespace
 where n.nspname in ('public','private') and pg_get_functiondef(p.oid) ~* '(salary|wage)' and p.prokind = 'f'
 order by 1,2;

-- P20 REVIEW: row counts that decide pre-flight outcomes (legacy rows + >1 company aborts the migration)
select 'companies' as t, count(*) from public.companies
union all select 'company_members', count(*) from public.company_members
union all select 'active owners', count(*) from public.company_members where role = 'owner' and is_active
union all select 'companies with owner count <> 1', count(*) from public.companies c
  where (select count(*) from public.company_members m where m.company_id = c.id and m.role = 'owner') <> 1
union all select 'user_roles', count(*) from public.user_roles
union all select 'role_permissions', count(*) from public.role_permissions
union all select 'auth.users', count(*) from auth.users
union all select 'orders', count(*) from public.orders
union all select 'items', count(*) from public.items
union all select 'staff', count(*) from public.staff
union all select 'staff_pay', count(*) from public.staff_pay
union all select 'followups', count(*) from public.followups
union all select 'production', count(*) from public.production
union all select 'advances', count(*) from public.advances
union all select 'outlets', count(*) from public.outlets
union all select 'dispatches', count(*) from public.dispatches
union all select 'purchases', count(*) from public.purchases
union all select 'notes', count(*) from public.notes;

-- P21 REVIEW: members who are not in auth.users, memberships with unexpected roles
select m.user_id, m.company_id, m.role, m.is_active
  from public.company_members m left join auth.users u on u.id = m.user_id
 where u.id is null or m.role not in ('owner','admin','manager','staff');

-- P22 REVIEW: realtime publications (tables exposed to Realtime bypass nothing, but list them)
select p.pubname, pt.schemaname, pt.tablename from pg_publication p join pg_publication_tables pt on pt.pubname = p.pubname order by 1,2,3;

-- P23 REVIEW: installed extensions and their schema (functions in an exposed schema may be anon-executable)
select e.extname, n.nspname as schema, e.extversion from pg_extension e join pg_namespace n on n.oid = e.extnamespace order by 1;

rollback;
