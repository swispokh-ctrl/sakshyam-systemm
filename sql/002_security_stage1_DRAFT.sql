-- =====================================================================
-- 002_security_stage1_DRAFT.sql
-- DRAFT FOR REVIEW. NOT APPLIED. Do not run on production.
-- Test first on a Supabase branch / staging copy (see 002_security_stage1_VERIFY_DRAFT.sql).
--
-- Prerequisite (Dashboard, BEFORE this file): disable public signup. See docs/SECURITY_STAGE1.md.
--
-- Scope: (1) user_roles self-promotion, (2) owner-controlled membership + module permissions
--        (owner / admin / per-user module grants), (3) company-scoped, permission-checked RLS for
--        legacy + company tables, (4) anon/over-broad grants.
-- Hardening rev 2: owner DELETE/TRUNCATE/cascade guard + private.decommission_company(); salary moved out of
--        the 'staff' module into public.staff_salary (module 'staff_pay'); companies row (PAN/phone/email/address)
--        admin-only with public.company_profile() for members; migration-role ownership pre-flight.
-- Guarantees: no table is dropped or recreated; no existing row in companies,
--        company_members or user_roles is modified; no USING(true)/WITH CHECK(true).
-- The whole file is one transaction: any failed pre-flight or post-check rolls everything back.
-- =====================================================================
begin;

-- ---------------------------------------------------------------------
-- 0. PRE-FLIGHT: abort if assumptions do not hold; snapshot protected tables
-- ---------------------------------------------------------------------
create temp table _stage1_pre on commit drop as
select
  (select count(*) from public.companies)        as companies,
  (select count(*) from public.company_members)  as members,
  (select count(*) from public.user_roles)       as user_roles,
  (select count(*) from public.role_permissions) as role_permissions,
  (select md5(coalesce(string_agg(c::text, '|' order by c.id), '')) from public.companies c)                          as companies_md5,
  (select md5(coalesce(string_agg(m::text, '|' order by m.company_id, m.user_id), '')) from public.company_members m) as members_md5,
  (select md5(coalesce(string_agg(u::text, '|' order by u.id), '')) from public.user_roles u)                         as user_roles_md5;

do $$
declare
  v_companies int;
  v_rows bigint := 0;
  v_n bigint;
  t text;
  v_bad text;
begin
  -- the migration role must own (or be a member of the owner role of) every table it alters / re-polices
  select string_agg(n.nspname || '.' || c.relname || ' (owner ' || pg_get_userbyid(c.relowner) || ')', ', ' order by c.relname)
    into v_bad
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
   where n.nspname in ('public', 'private')
     and c.relkind in ('r', 'p')
     and not pg_has_role(current_user, c.relowner, 'USAGE');
  if v_bad is not null then
    raise exception 'preflight failed: migration role % does not own (or belong to the owner role of): %', current_user, v_bad;
  end if;

  if not exists (select 1 from public.company_members where role = 'owner' and is_active) then
    raise exception 'preflight failed: no active owner exists';
  end if;

  -- exactly one owner per company (the sole-owner index is created in section 2)
  if exists (select 1 from public.company_members where role = 'owner'
              group by company_id having count(*) > 1) then
    raise exception 'preflight failed: a company has more than one owner';
  end if;
  -- policies call private.* helpers as the querying role
  if not has_schema_privilege('authenticated', 'private', 'USAGE') then
    raise exception 'preflight failed: authenticated lacks USAGE on schema private';
  end if;

  select count(*) into v_companies from public.companies;

  foreach t in array array['orders','items','staff','followups','production','advances','outlets','dispatches','purchases','notes'] loop
    execute format('select count(*) from public.%I', t) into v_n;
    v_rows := v_rows + v_n;
  end loop;

  -- Legacy tables have no company_id. With existing rows we can only backfill safely when there is exactly one company.
  if v_rows > 0 and v_companies <> 1 then
    raise exception 'preflight failed: % legacy rows exist and % companies exist; backfill needs a manual mapping', v_rows, v_companies;
  end if;
end $$;

-- ---------------------------------------------------------------------
-- 1. user_roles: close self-promotion (read-only for clients)
-- ---------------------------------------------------------------------
drop policy if exists users_own_row on public.user_roles;
drop policy if exists user_roles_select_own on public.user_roles;

create policy user_roles_select_own on public.user_roles
  for select to authenticated
  using (user_id = (select auth.uid()));

-- RLS has no INSERT/UPDATE/DELETE policy left, and the grants are removed as a second layer.
revoke all on table public.user_roles from anon;
revoke insert, update, delete, truncate, references, trigger on table public.user_roles from authenticated;

-- is_admin_user(): derive from company membership (owner/admin) instead of the writable user_roles flag.
create or replace function public.is_admin_user()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.company_members m
    where m.user_id = (select auth.uid())
      and m.is_active
      and m.role in ('owner', 'admin')
  );
$$;
revoke all on function public.is_admin_user() from public, anon;
grant execute on function public.is_admin_user() to authenticated;

-- Keep user_roles.is_admin (read by the UI at index.html:460) in step with membership.
-- Fires only on FUTURE company_members changes; existing rows are not touched.
create or replace function private.sync_user_roles_from_membership()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := coalesce(new.user_id, old.user_id);
  v_admin boolean;
begin
  select exists (
    select 1 from public.company_members m
    where m.user_id = v_uid and m.is_active and m.role in ('owner', 'admin')
  ) into v_admin;

  if tg_op = 'DELETE' then
    -- never INSERT here: the auth user may be mid-deletion (FK cascade)
    update public.user_roles set is_admin = v_admin where user_id = v_uid;
  else
    insert into public.user_roles (user_id, is_admin) values (v_uid, v_admin)
    on conflict (user_id) do update set is_admin = excluded.is_admin;
  end if;
  return null;
end $$;
revoke all on function private.sync_user_roles_from_membership() from public, anon, authenticated;

drop trigger if exists sync_user_roles on public.company_members;
create trigger sync_user_roles
  after insert or update or delete on public.company_members
  for each row execute function private.sync_user_roles_from_membership();

-- ---------------------------------------------------------------------
-- 2. Owner-controlled membership (replaces direct writes to company_members)
--    Authority model (confirmed by the business owner):
--      owner   = sole Super Admin. One per company, immutable, cannot be demoted,
--                deactivated or re-pointed by any code path.
--      admin   = "practically full access" incl. payroll and finances (intended role for Safal),
--                but subordinate: may NOT manage members or permissions and cannot touch the owner.
--      manager / staff = no access by default; module-level permissions granted by the owner (2b).
--    Every membership or permission change goes through owner-only RPCs (2c). Nobody can change
--    their own role, status or permissions.
--    NEEDS APPROVAL: today any company admin can UPDATE company_members directly, including
--    promoting themselves to owner. Direct writes are closed here.
-- ---------------------------------------------------------------------
drop policy if exists members_insert_admin on public.company_members;
drop policy if exists members_update_admin on public.company_members;
drop policy if exists members_delete_admin on public.company_members;
-- members_view_self_or_admin (SELECT) is kept unchanged.
revoke insert, update, delete, truncate, references, trigger on table public.company_members from authenticated;
revoke all on table public.company_members from anon;

-- exactly one owner row per company (pre-flight verified: one owner today)
create unique index if not exists company_members_one_owner
  on public.company_members (company_id) where role = 'owner';

-- Defence in depth, independent of grants/RLS/RPCs: the owner row can never be demoted,
-- deactivated, re-pointed or DELETED (directly, or through ON DELETE CASCADE from companies / auth.users),
-- and company_members can never be TRUNCATEd (incl. TRUNCATE ... CASCADE from companies / auth.users).
-- The only legitimate removal of an owner row is private.decommission_company() (section 3c), which retires
-- the WHOLE company and marks the transaction with app.decommission_company = <company id>.
-- A deliberate ownership transfer remains a platform-admin operation (disable trigger, change, re-enable).
create or replace function private.guard_owner_membership()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if tg_op = 'DELETE' then
    if old.role = 'owner'
       and coalesce(current_setting('app.decommission_company', true), '') <> old.company_id::text then
      raise exception 'the owner membership cannot be deleted (company decommission is the only supported path)' using errcode = '42501';
    end if;
    return old;
  end if;
  if old.role = 'owner'
     and (new.role <> 'owner' or not new.is_active
          or new.user_id <> old.user_id or new.company_id <> old.company_id) then
    raise exception 'the owner membership cannot be changed, demoted or deactivated' using errcode = '42501';
  end if;
  return new;
end $$;
revoke all on function private.guard_owner_membership() from public, anon, authenticated;

drop trigger if exists guard_owner_membership on public.company_members;
create trigger guard_owner_membership
  before update or delete on public.company_members
  for each row execute function private.guard_owner_membership();

create or replace function private.guard_membership_truncate()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  raise exception 'company_members cannot be truncated' using errcode = '42501';
end $$;
revoke all on function private.guard_membership_truncate() from public, anon, authenticated;

drop trigger if exists guard_membership_truncate on public.company_members;
create trigger guard_membership_truncate
  before truncate on public.company_members
  for each statement execute function private.guard_membership_truncate();

-- Shared gate for every management RPC: caller must be the ACTIVE OWNER of that company.
create or replace function private.assert_owner(p_company_id uuid)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare v_caller uuid := auth.uid();
begin
  if v_caller is null then
    raise exception 'not authenticated' using errcode = '28000';
  end if;
  if not exists (select 1 from public.company_members
                  where company_id = p_company_id and user_id = v_caller
                    and role = 'owner' and is_active) then
    raise exception 'only the company owner may do this' using errcode = '42501';
  end if;
  return v_caller;
end $$;
revoke all on function private.assert_owner(uuid) from public, anon, authenticated;

-- ---------------------------------------------------------------------
-- 2b. Module permission model (reuses role_permissions; adds a per-user override layer)
--     Resolution for manager/staff, per (company, module, action):
--       1. member_permissions row for that user+module  -> it decides (even if it says "no")
--       2. else role_permissions row for that role+module (role default; table exists, empty today)
--       3. else DENY.
--     owner/admin always pass. Inactive or non-members always fail.
--     No default permissions are seeded: a newly added manager/staff sees nothing until the owner grants.
-- ---------------------------------------------------------------------
create table if not exists public.permission_modules (
  module    text primary key,
  label     text not null,
  sensitive boolean not null default false,
  sort      int  not null default 0
);

insert into public.permission_modules (module, label, sensitive, sort) values
  ('orders',      'Orders',        false,  10),
  ('items',       'Items',         false,  20),
  ('materials',   'Materials',     false,  30),
  ('purchases',   'Purchases',     true,   40),
  ('staff',       'Staff',         true,   50),   -- legacy staff table also holds salary
  ('followups',   'Follow-ups',    false,  60),
  ('attendance',  'Attendance',    false,  70),
  ('production',  'Production',    false,  80),
  ('advances',    'Advances',      true,   90),
  ('outlets',     'Outlets',       false, 100),
  ('dispatches',  'Dispatches',    false, 110),
  ('payments',    'Payments',      true,  120),
  ('notes',       'Notes',         false, 130),
  ('expenses',    'Expenses',      true,  140),
  ('routines',    'Routines',      false, 150),
  ('routine_logs','Routine logs',  false, 160),
  ('machines',    'Machines',      false, 170),
  ('staff_pay',   'Staff pay',     true,  180)
on conflict (module) do nothing;

alter table public.permission_modules enable row level security;
drop policy if exists permission_modules_read on public.permission_modules;
create policy permission_modules_read on public.permission_modules
  for select to authenticated
  using (exists (select 1 from public.company_members m
                  where m.user_id = (select auth.uid()) and m.is_active));

create table if not exists public.member_permissions (
  company_id uuid not null,
  user_id    uuid not null,
  module     text not null references public.permission_modules (module),
  can_view   boolean not null default false,
  can_create boolean not null default false,
  can_update boolean not null default false,
  can_delete boolean not null default false,
  granted_by uuid references auth.users (id) on delete set null,
  updated_at timestamptz not null default now(),
  primary key (company_id, user_id, module),
  foreign key (company_id, user_id) references public.company_members (company_id, user_id) on delete cascade,
  check (can_view or not (can_create or can_update or can_delete))
);
create index if not exists member_permissions_user_idx on public.member_permissions (user_id);

alter table public.member_permissions enable row level security;
drop policy if exists member_permissions_select on public.member_permissions;
create policy member_permissions_select on public.member_permissions
  for select to authenticated
  using (user_id = (select auth.uid()) or private.is_company_admin(company_id));
-- no INSERT/UPDATE/DELETE policy: writes only through the owner-only RPCs below.

-- role_permissions (existing, empty): keep admin READ, remove direct writes (owner RPC instead).
drop policy if exists role_permissions_admin_only on public.role_permissions;
drop policy if exists role_permissions_select_admin on public.role_permissions;
create policy role_permissions_select_admin on public.role_permissions
  for select to authenticated
  using (private.is_company_admin(company_id));

create or replace function private.has_permission(p_company_id uuid, p_module text, p_action text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce((
    select case
      when m.role in ('owner', 'admin') then true
      else coalesce(
        (select case p_action when 'view' then mp.can_view when 'create' then mp.can_create
                              when 'update' then mp.can_update when 'delete' then mp.can_delete end
           from public.member_permissions mp
          where mp.company_id = m.company_id and mp.user_id = m.user_id and mp.module = p_module),
        (select case p_action when 'view' then rp.can_view when 'create' then rp.can_create
                              when 'update' then rp.can_update when 'delete' then rp.can_delete end
           from public.role_permissions rp
          where rp.company_id = m.company_id and rp.role = m.role and rp.module = p_module),
        false)
    end
    from public.company_members m
    where m.company_id = p_company_id
      and m.user_id = (select auth.uid())
      and m.is_active
  ), false);
$$;
-- policies run as the querying role, so authenticated needs EXECUTE (same as private.is_company_member)
revoke all on function private.has_permission(uuid, text, text) from public, anon;
grant execute on function private.has_permission(uuid, text, text) to authenticated;

-- Audit trail (reuses existing private.write_audit_log + audit_logs): who changed whose access.
drop trigger if exists audit_company_members on public.company_members;
create trigger audit_company_members after insert or update or delete on public.company_members
  for each row execute function private.write_audit_log();
drop trigger if exists audit_member_permissions on public.member_permissions;
create trigger audit_member_permissions after insert or update or delete on public.member_permissions
  for each row execute function private.write_audit_log();
drop trigger if exists audit_role_permissions on public.role_permissions;
create trigger audit_role_permissions after insert or update or delete on public.role_permissions
  for each row execute function private.write_audit_log();

-- ---------------------------------------------------------------------
-- 2c. Owner-only management RPCs (SECURITY DEFINER, search_path pinned, never anon)
-- ---------------------------------------------------------------------
create or replace function public.add_company_member(p_company_id uuid, p_user_id uuid, p_role text default 'staff')
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare v_caller uuid := private.assert_owner(p_company_id);
begin
  if p_role is null or p_role not in ('admin', 'manager', 'staff') then
    raise exception 'invalid role (the owner role cannot be assigned)' using errcode = '22023';
  end if;
  if p_user_id = v_caller then
    raise exception 'you cannot add yourself' using errcode = '42501';
  end if;
  -- the auth user must already exist (Dashboard invite); the FK enforces it.
  insert into public.company_members (company_id, user_id, role, is_active)
  values (p_company_id, p_user_id, p_role, true);
end $$;

create or replace function public.set_member_role(p_company_id uuid, p_user_id uuid, p_role text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_caller uuid := private.assert_owner(p_company_id);
  v_target text;
begin
  if p_role is null or p_role not in ('admin', 'manager', 'staff') then
    raise exception 'invalid role (the owner role cannot be assigned)' using errcode = '22023';
  end if;
  if p_user_id = v_caller then
    raise exception 'you cannot change your own role' using errcode = '42501';
  end if;
  select role into v_target from public.company_members
   where company_id = p_company_id and user_id = p_user_id for update;
  if v_target is null then
    raise exception 'target is not a member of this company' using errcode = 'P0002';
  end if;
  if v_target = 'owner' then
    raise exception 'the owner role cannot be changed' using errcode = '42501';
  end if;

  update public.company_members set role = p_role
   where company_id = p_company_id and user_id = p_user_id;
  -- least privilege: per-user overrides never silently survive a role change
  delete from public.member_permissions
   where company_id = p_company_id and user_id = p_user_id;
end $$;

create or replace function public.set_member_active(p_company_id uuid, p_user_id uuid, p_active boolean)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_caller uuid := private.assert_owner(p_company_id);
  v_target text;
begin
  if p_active is null then raise exception 'p_active required' using errcode = '22023'; end if;
  if p_user_id = v_caller then
    raise exception 'you cannot change your own active status' using errcode = '42501';
  end if;
  select role into v_target from public.company_members
   where company_id = p_company_id and user_id = p_user_id for update;
  if v_target is null then
    raise exception 'target is not a member of this company' using errcode = 'P0002';
  end if;
  if v_target = 'owner' then
    raise exception 'the owner cannot be deactivated' using errcode = '42501';
  end if;
  update public.company_members set is_active = p_active
   where company_id = p_company_id and user_id = p_user_id;
end $$;

-- Grant / customise one module for one manager or staff user (replaces that user's row for the module).
create or replace function public.set_member_permission(
  p_company_id uuid, p_user_id uuid, p_module text,
  p_view boolean, p_create boolean, p_update boolean, p_delete boolean)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_caller uuid := private.assert_owner(p_company_id);
  v_target text;
begin
  if p_user_id = v_caller then
    raise exception 'you cannot change your own permissions' using errcode = '42501';
  end if;
  if p_view is null or p_create is null or p_update is null or p_delete is null then
    raise exception 'all four flags are required' using errcode = '22023';
  end if;
  if (p_create or p_update or p_delete) and not p_view then
    raise exception 'create/update/delete require view' using errcode = '22023';
  end if;
  if not exists (select 1 from public.permission_modules where module = p_module) then
    raise exception 'unknown module %', p_module using errcode = '22023';
  end if;
  select role into v_target from public.company_members
   where company_id = p_company_id and user_id = p_user_id;
  if v_target is null then
    raise exception 'target is not a member of this company' using errcode = 'P0002';
  end if;
  if v_target in ('owner', 'admin') then
    raise exception 'owner and admins have full access; change the role instead' using errcode = '22023';
  end if;

  insert into public.member_permissions
    (company_id, user_id, module, can_view, can_create, can_update, can_delete, granted_by, updated_at)
  values (p_company_id, p_user_id, p_module, p_view, p_create, p_update, p_delete, v_caller, now())
  on conflict (company_id, user_id, module) do update
    set can_view = excluded.can_view, can_create = excluded.can_create,
        can_update = excluded.can_update, can_delete = excluded.can_delete,
        granted_by = excluded.granted_by, updated_at = now();
end $$;

-- Revoke overrides (one module, or all when p_module is null): the user falls back to the role default / deny.
create or replace function public.clear_member_permission(p_company_id uuid, p_user_id uuid, p_module text default null)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare v_caller uuid := private.assert_owner(p_company_id);
begin
  if p_user_id = v_caller then
    raise exception 'you cannot change your own permissions' using errcode = '42501';
  end if;
  delete from public.member_permissions
   where company_id = p_company_id and user_id = p_user_id
     and (p_module is null or module = p_module);
end $$;

-- Role defaults (manager / staff) stored in the existing role_permissions table.
create or replace function public.set_role_permission(
  p_company_id uuid, p_role text, p_module text,
  p_view boolean, p_create boolean, p_update boolean, p_delete boolean)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  perform private.assert_owner(p_company_id);
  if p_role is null or p_role not in ('manager', 'staff') then
    raise exception 'role defaults exist only for manager and staff' using errcode = '22023';
  end if;
  if p_view is null or p_create is null or p_update is null or p_delete is null then
    raise exception 'all four flags are required' using errcode = '22023';
  end if;
  if (p_create or p_update or p_delete) and not p_view then
    raise exception 'create/update/delete require view' using errcode = '22023';
  end if;
  if not exists (select 1 from public.permission_modules where module = p_module) then
    raise exception 'unknown module %', p_module using errcode = '22023';
  end if;
  insert into public.role_permissions (company_id, role, module, can_view, can_create, can_update, can_delete)
  values (p_company_id, p_role, p_module, p_view, p_create, p_update, p_delete)
  on conflict (company_id, role, module) do update
    set can_view = excluded.can_view, can_create = excluded.can_create,
        can_update = excluded.can_update, can_delete = excluded.can_delete;
end $$;

-- The caller's effective permissions, for the UI (hide modules the user cannot open).
create or replace function public.my_permissions(p_company_id uuid)
returns table (module text, can_view boolean, can_create boolean, can_update boolean, can_delete boolean)
language sql
stable
security definer
set search_path = ''
as $$
  select pm.module,
         private.has_permission(p_company_id, pm.module, 'view'),
         private.has_permission(p_company_id, pm.module, 'create'),
         private.has_permission(p_company_id, pm.module, 'update'),
         private.has_permission(p_company_id, pm.module, 'delete')
    from public.permission_modules pm
   where private.is_company_member(p_company_id)
   order by pm.sort;
$$;

revoke all on function public.add_company_member(uuid, uuid, text)                                   from public, anon;
revoke all on function public.set_member_role(uuid, uuid, text)                                      from public, anon;
revoke all on function public.set_member_active(uuid, uuid, boolean)                                 from public, anon;
revoke all on function public.set_member_permission(uuid, uuid, text, boolean, boolean, boolean, boolean) from public, anon;
revoke all on function public.clear_member_permission(uuid, uuid, text)                              from public, anon;
revoke all on function public.set_role_permission(uuid, text, text, boolean, boolean, boolean, boolean)   from public, anon;
revoke all on function public.my_permissions(uuid)                                                   from public, anon;
grant execute on function public.add_company_member(uuid, uuid, text)                                   to authenticated;
grant execute on function public.set_member_role(uuid, uuid, text)                                      to authenticated;
grant execute on function public.set_member_active(uuid, uuid, boolean)                                 to authenticated;
grant execute on function public.set_member_permission(uuid, uuid, text, boolean, boolean, boolean, boolean) to authenticated;
grant execute on function public.clear_member_permission(uuid, uuid, text)                              to authenticated;
grant execute on function public.set_role_permission(uuid, text, text, boolean, boolean, boolean, boolean)   to authenticated;
grant execute on function public.my_permissions(uuid)                                                   to authenticated;

-- ---------------------------------------------------------------------
-- 3. Legacy tables: add company_id (additive), backfill, auto-fill, lock
--    Legacy tables: orders, items, staff, followups, production, advances, outlets,
--    dispatches, purchases, notes. None has company_id today (all currently 0 rows).
--    Cross-table references (orders.item, orders.worker, production.order, advances.staff ...)
--    are left as they are; same-company consistency between referenced rows is a follow-up (see doc).
-- ---------------------------------------------------------------------
create or replace function private.set_company_id()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_ids uuid[];
begin
  if tg_op = 'INSERT' then
    if new.company_id is null then
      -- default only when the caller belongs to exactly one active company; RLS WITH CHECK still validates the result
      select array_agg(company_id) into v_ids
        from (select company_id from public.company_members
               where user_id = auth.uid() and is_active limit 2) s;
      if coalesce(array_length(v_ids, 1), 0) = 1 then
        new.company_id := v_ids[1];
      else
        raise exception 'company_id is required (caller must belong to exactly one active company)'
          using errcode = '23502';
      end if;
    end if;
  elsif old.company_id is not null and new.company_id is distinct from old.company_id then
    raise exception 'company_id cannot be changed' using errcode = '42501';
  end if;
  return new;
end $$;
revoke all on function private.set_company_id() from public, anon, authenticated;

do $$
declare
  t text;
  v_company uuid;
  v_count int;
begin
  select count(*) into v_count from public.companies;
  select id into v_company from public.companies limit 1;

  foreach t in array array['orders','items','staff','followups','production','advances','outlets','dispatches','purchases','notes'] loop
    execute format('alter table public.%I add column if not exists company_id uuid references public.companies(id) on delete restrict', t);
    if v_count = 1 then
      execute format('update public.%I set company_id = $1 where company_id is null', t) using v_company;
    end if;
    -- fails (and aborts the migration) if any row is still NULL
    execute format('alter table public.%I alter column company_id set not null', t);
    execute format('create index if not exists %I on public.%I (company_id)', t || '_company_id_idx', t);
    execute format('drop trigger if exists set_company_id on public.%I', t);
    execute format('create trigger set_company_id before insert or update on public.%I for each row execute function private.set_company_id()', t);
  end loop;
end $$;

-- ---------------------------------------------------------------------
-- 3b. Salary separation. The ordinary 'staff' module (directory) must never expose salary.
--     Salary lives in public.staff_salary under the restricted 'staff_pay' module (owner/admin by default).
--     If public.staff.salary exists: existing values are MOVED to staff_salary (no value is lost), the column is
--     set to NULL, and a trigger keeps it NULL forever: a write that carries a salary is routed into
--     staff_salary and only succeeds for callers holding staff_pay create/update.
--     (Column existence/type in production is unverified: everything below is dynamic. Pre-flight file checks it.)
--     APP IMPACT: the staff screen shows a blank salary until the app reads staff_salary (later stage).
-- ---------------------------------------------------------------------
do $$
declare
  v_idtype text;
  v_has_salary boolean;
begin
  select format_type(a.atttypid, a.atttypmod) into v_idtype
    from pg_attribute a
   where a.attrelid = 'public.staff'::regclass and a.attname = 'id' and not a.attisdropped;
  if v_idtype is null then
    raise exception 'preflight failed: public.staff has no id column';
  end if;

  create unique index if not exists staff_id_company_id_uidx on public.staff (id, company_id);

  execute format($t$create table if not exists public.staff_salary (
      id         uuid primary key default gen_random_uuid(),
      staff_id   %s not null unique,
      company_id uuid not null references public.companies(id) on delete restrict,
      salary     numeric not null,
      updated_at timestamptz not null default now(),
      constraint staff_salary_staff_fk foreign key (staff_id, company_id)
        references public.staff (id, company_id) on delete cascade)$t$, v_idtype);
  create index if not exists staff_salary_company_id_idx on public.staff_salary (company_id);
  alter table public.staff_salary enable row level security;
  grant select, insert, update, delete on table public.staff_salary to authenticated;

  select exists (select 1 from pg_attribute a
                  where a.attrelid = 'public.staff'::regclass and a.attname = 'salary' and not a.attisdropped)
    into v_has_salary;

  if v_has_salary then
    execute $m$insert into public.staff_salary (staff_id, company_id, salary)
               select id, company_id, salary from public.staff where salary is not null
               on conflict (staff_id) do update set salary = excluded.salary, updated_at = now()$m$;
    execute 'update public.staff set salary = null where salary is not null';
  end if;
end $$;

create or replace function private.route_staff_salary()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new.salary is not null then
    if not private.has_permission(new.company_id, 'staff_pay', case when tg_op = 'INSERT' then 'create' else 'update' end) then
      raise exception 'salary can only be set by users with the staff_pay permission' using errcode = '42501';
    end if;
    insert into public.staff_salary (staff_id, company_id, salary)
      values (new.id, new.company_id, new.salary)
      on conflict (staff_id) do update set salary = excluded.salary, updated_at = now();
    update public.staff set salary = null where id = new.id;
  end if;
  return null;
end $$;
revoke all on function private.route_staff_salary() from public, anon, authenticated;

do $$
begin
  if exists (select 1 from pg_attribute a
              where a.attrelid = 'public.staff'::regclass and a.attname = 'salary' and not a.attisdropped) then
    drop trigger if exists route_staff_salary on public.staff;
    create trigger route_staff_salary after insert or update of salary on public.staff
      for each row execute function private.route_staff_salary();
  end if;
end $$;

drop trigger if exists audit_staff_salary on public.staff_salary;
create trigger audit_staff_salary after insert or update or delete on public.staff_salary
  for each row execute function private.write_audit_log();

-- ---------------------------------------------------------------------
-- 3c. Company lifecycle: the only supported way to remove a company (and its owner row).
--     Platform-only (postgres / service role via SQL): NOT executable by anon or authenticated.
--     Requires the confirmation text 'DECOMMISSION <company id>'. Deletes company-scoped rows of the legacy tables
--     (their company_id FK is RESTRICT), then the company (cascading ERP tables, members, permissions, audit rows).
--     The ERP audit triggers are disabled for the duration (they would otherwise insert audit rows that point at the
--     company being deleted: this already fails at baseline for any company that has audited rows) and are restored
--     before the function returns; any error rolls back the whole transaction, including the trigger state.
-- ---------------------------------------------------------------------
create or replace function private.decommission_company(p_company_id uuid, p_confirm text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_trg record;
  t text;
begin
  if p_confirm is distinct from ('DECOMMISSION ' || p_company_id::text) then
    raise exception 'confirmation text must be: DECOMMISSION %', p_company_id using errcode = '22023';
  end if;
  if not exists (select 1 from public.companies where id = p_company_id) then
    raise exception 'company % does not exist', p_company_id using errcode = 'P0002';
  end if;

  perform set_config('app.decommission_company', p_company_id::text, true);

  -- audit triggers write rows that reference the company being deleted
  for v_trg in
    select c.oid::regclass as tbl, g.tgname
      from pg_trigger g
      join pg_class c on c.oid = g.tgrelid
      join pg_namespace n on n.oid = c.relnamespace
     where not g.tgisinternal and g.tgenabled <> 'D' and n.nspname = 'public'
       and g.tgfoid = 'private.write_audit_log()'::regprocedure
  loop
    execute format('alter table %s disable trigger %I', v_trg.tbl, v_trg.tgname);
  end loop;

  if to_regclass('public.staff_pay') is not null then
    delete from public.staff_pay sp using public.staff s
     where sp.staff_id = s.id and s.company_id = p_company_id;
  end if;
  foreach t in array array['staff_salary','followups','production','advances','outlets','dispatches','purchases','notes','orders','items','staff'] loop
    if to_regclass(format('public.%I', t)) is not null then
      execute format('delete from public.%I where company_id = $1', t) using p_company_id;
    end if;
  end loop;

  delete from public.companies where id = p_company_id;   -- cascades members (owner row allowed by the flag), permissions, ERP rows

  for v_trg in
    select c.oid::regclass as tbl, g.tgname
      from pg_trigger g
      join pg_class c on c.oid = g.tgrelid
      join pg_namespace n on n.oid = c.relnamespace
     where not g.tgisinternal and g.tgenabled = 'D' and n.nspname = 'public'
       and g.tgfoid = 'private.write_audit_log()'::regprocedure
  loop
    execute format('alter table %s enable trigger %I', v_trg.tbl, v_trg.tgname);
  end loop;
  perform set_config('app.decommission_company', '', true);
end $$;
revoke all on function private.decommission_company(uuid, text) from public, anon, authenticated;

-- ---------------------------------------------------------------------
-- 4. Module-permission RLS (create new policies; every old policy on these tables is removed)
--    Each mapped table gets 4 policies (select/insert/update/delete) that call
--    private.has_permission(company_id, <module>, view|create|update|delete).
--    owner/admin pass everything; manager/staff pass only what the owner granted (section 2b).
--    Tables not listed here keep their existing admin-only policies (accounting, payroll, employees, ...).
--    All pre-existing policies on the mapped tables were reviewed: <t>_company_members, <t>_admin_only,
--    auth_all, rls_read_<t>, rls_write_<t>. Because permissive policies OR together, ALL are dropped.
-- ---------------------------------------------------------------------
create temp table _stage1_map (tbl text primary key, module text not null) on commit drop;
insert into _stage1_map (tbl, module) values
  -- legacy tables (company_id added in section 3)
  ('orders','orders'), ('items','items'), ('followups','followups'), ('production','production'),
  ('outlets','outlets'), ('dispatches','dispatches'), ('notes','notes'), ('advances','advances'),
  ('purchases','purchases'), ('staff','staff'),
  -- tables that carried blanket auth_all / rls_* policies
  ('materials','materials'), ('attendance','attendance'), ('payments','payments'),
  -- company (ERP) tables: module they belong to in the app
  ('customers','orders'), ('customer_addresses','orders'), ('quotations','orders'), ('quotation_items','orders'),
  ('sales_orders','orders'), ('sales_order_items','orders'),
  ('follow_ups','followups'),
  ('furniture_catalogue','items'), ('item_specifications','items'), ('product_categories','items'),
  ('inventory_locations','materials'), ('stock_movements','materials'),
  ('suppliers','purchases'), ('purchase_orders','purchases'), ('purchase_order_items','purchases'),
  ('supplier_bills','purchases'), ('supplier_bill_items','purchases'),
  ('work_orders','production'), ('work_order_stages','production'), ('work_order_materials','production'),
  ('work_assignments','production'), ('production_stages','production'), ('production_time_logs','production'),
  ('deliveries','dispatches'),
  ('employee_leave_requests','staff'),
  ('employee_advances','advances'),
  ('expenses','expenses'),
  ('invoices','payments'), ('invoice_items','payments'), ('payment_allocations','payments'),
  -- salary (section 3b): restricted module, NOT 'staff'
  ('staff_salary','staff_pay');

do $$
declare
  r record;
  p record;
begin
  for r in select tbl, module from _stage1_map order by tbl loop
    if to_regclass(format('public.%I', r.tbl)) is null then
      raise exception 'table public.% does not exist', r.tbl;
    end if;
    if not exists (select 1 from public.permission_modules where module = r.module) then
      raise exception 'module % is not in permission_modules', r.module;
    end if;

    for p in select policyname from pg_policies where schemaname = 'public' and tablename = r.tbl loop
      execute format('drop policy %I on public.%I', p.policyname, r.tbl);
    end loop;
    execute format('alter table public.%I enable row level security', r.tbl);

    execute format($p$create policy %I on public.%I for select to authenticated
                      using (private.has_permission(company_id, %L, 'view'))$p$,
                   r.tbl || '_mp_select', r.tbl, r.module);
    execute format($p$create policy %I on public.%I for insert to authenticated
                      with check (private.has_permission(company_id, %L, 'create'))$p$,
                   r.tbl || '_mp_insert', r.tbl, r.module);
    execute format($p$create policy %I on public.%I for update to authenticated
                      using (private.has_permission(company_id, %L, 'update'))
                      with check (private.has_permission(company_id, %L, 'update'))$p$,
                   r.tbl || '_mp_update', r.tbl, r.module, r.module);
    execute format($p$create policy %I on public.%I for delete to authenticated
                      using (private.has_permission(company_id, %L, 'delete'))$p$,
                   r.tbl || '_mp_delete', r.tbl, r.module);
  end loop;
end $$;

-- staff_pay (legacy salaries, no company_id): scope through the owning staff row, module 'staff_pay'.
do $$
declare p record;
begin
  for p in select policyname from pg_policies where schemaname = 'public' and tablename = 'staff_pay' loop
    execute format('drop policy %I on public.staff_pay', p.policyname);
  end loop;
end $$;
alter table public.staff_pay enable row level security;
create policy staff_pay_mp_select on public.staff_pay for select to authenticated
  using (exists (select 1 from public.staff s where s.id = staff_pay.staff_id
                  and private.has_permission(s.company_id, 'staff_pay', 'view')));
create policy staff_pay_mp_insert on public.staff_pay for insert to authenticated
  with check (exists (select 1 from public.staff s where s.id = staff_pay.staff_id
                       and private.has_permission(s.company_id, 'staff_pay', 'create')));
create policy staff_pay_mp_update on public.staff_pay for update to authenticated
  using (exists (select 1 from public.staff s where s.id = staff_pay.staff_id
                  and private.has_permission(s.company_id, 'staff_pay', 'update')))
  with check (exists (select 1 from public.staff s where s.id = staff_pay.staff_id
                       and private.has_permission(s.company_id, 'staff_pay', 'update')));
create policy staff_pay_mp_delete on public.staff_pay for delete to authenticated
  using (exists (select 1 from public.staff s where s.id = staff_pay.staff_id
                  and private.has_permission(s.company_id, 'staff_pay', 'delete')));

-- documents: was open to any member and has no app module. Default-deny: owner/admin only.
drop policy if exists documents_company_members on public.documents;
drop policy if exists documents_admin_only on public.documents;
create policy documents_admin_only on public.documents
  for all to authenticated
  using (private.is_company_admin(company_id))
  with check (private.is_company_admin(company_id));

-- team_directory(): returns employee phone/email. Same signature and columns; gate on the 'staff' module.
create or replace function public.team_directory(p_company_id uuid)
returns table (id uuid, employee_code text, full_name text, job_title text, department text,
               phone text, email text, hire_date date, employment_type text, is_active boolean)
language sql
security definer
set search_path = 'public', 'private'
as $$
  select e.id, e.employee_code, e.full_name, e.job_title, e.department,
         e.phone, e.email, e.hire_date, e.employment_type, e.is_active
    from public.employees e
   where e.company_id = p_company_id
     and private.has_permission(p_company_id, 'staff', 'view');
$$;

-- Unchanged by design (already admin-only, no app module): cash_accounts, cash_account_transactions,
-- chart_of_accounts, journal_entries, journal_lines, tax_rates, payroll_entries, payroll_periods,
-- employee_salary_history, external_record_links, integration_sync_runs.
-- Unchanged (not a data module): notifications (own rows or admin).

-- companies: the row holds PAN / phone / email / address / legal name. Only owner/admin may read or update it.
-- Ordinary members need just the display name, currency and timezone: public.company_profile() returns exactly that.
drop policy if exists companies_member_select on public.companies;
drop policy if exists companies_admin_select on public.companies;
create policy companies_admin_select on public.companies for select to authenticated
  using (private.is_company_admin(id));

create or replace function public.company_profile(p_company_id uuid)
returns table (id uuid, name text, currency_code text, timezone text)
language sql
stable
security definer
set search_path = 'public', 'private'
as $$
  select c.id, c.name, c.currency_code, c.timezone
    from public.companies c
   where c.id = p_company_id
     and private.is_company_member(p_company_id);
$$;
revoke all on function public.company_profile(uuid) from public, anon;
grant execute on function public.company_profile(uuid) to authenticated;

-- employees_admin_only is defined TO public (so it is evaluated for anon too); narrow it to signed-in users.
-- Same USING/WITH CHECK expressions; only the role list changes.
alter policy employees_admin_only on public.employees to authenticated;

-- _meta (global counter, no company): no client policy. Only SECURITY DEFINER code may touch it.
drop policy if exists rls_meta_read on public._meta;

-- ---------------------------------------------------------------------
-- 5. Grants and function exposure
-- ---------------------------------------------------------------------
-- anon never needs table access (login uses the Auth API, not tables)
revoke all on all tables    in schema public from anon;
revoke all on all sequences in schema public from anon;
-- authenticated should never hold TRUNCATE / REFERENCES / TRIGGER (views currently do)
revoke truncate, references, trigger on all tables in schema public from authenticated;

-- next_sf_id(): unused by the app, SECURITY DEFINER, writes _meta. Remove all client access.
alter function public.next_sf_id() set search_path = public;
revoke all on function public.next_sf_id() from public, anon, authenticated;

-- set_updated_at(): trigger function, pin search_path, no anon access
alter function public.set_updated_at() set search_path = '';
revoke all on function public.set_updated_at() from public, anon;
grant execute on function public.set_updated_at() to authenticated;


-- Permission tables: clients may only read (RLS decides what); all writes go through the owner-only RPCs.
revoke insert, update, delete on table public.permission_modules, public.member_permissions, public.role_permissions from authenticated;

-- ---------------------------------------------------------------------
-- 6. POST-CHECKS: roll back the entire migration if any goal is missed
-- ---------------------------------------------------------------------
do $$
declare
  pre record;
  v_bad text;
  v_n bigint;
begin
  select * into pre from _stage1_pre;

  if (select count(*) from public.companies) <> pre.companies
     or (select count(*) from public.company_members) <> pre.members
     or (select count(*) from public.user_roles) <> pre.user_roles
     or (select count(*) from public.role_permissions) <> pre.role_permissions then
    raise exception 'post-check failed: row counts changed in companies/company_members/user_roles/role_permissions';
  end if;
  if (select md5(coalesce(string_agg(c::text, '|' order by c.id), '')) from public.companies c) <> pre.companies_md5
     or (select md5(coalesce(string_agg(m::text, '|' order by m.company_id, m.user_id), '')) from public.company_members m) <> pre.members_md5
     or (select md5(coalesce(string_agg(u::text, '|' order by u.id), '')) from public.user_roles u) <> pre.user_roles_md5 then
    raise exception 'post-check failed: existing company/membership/role rows were modified';
  end if;

  -- sole owner per company, active
  select string_agg(c.id::text, ', ') into v_bad
    from public.companies c
   where (select count(*) from public.company_members m where m.company_id = c.id and m.role = 'owner') <> 1
      or not exists (select 1 from public.company_members m where m.company_id = c.id and m.role = 'owner' and m.is_active);
  if v_bad is not null then
    raise exception 'post-check failed: company without exactly one active owner: %', v_bad;
  end if;

  -- no permissive policy anywhere
  select string_agg(tablename || '.' || policyname, ', ') into v_bad
    from pg_policies
   where schemaname = 'public'
     and (qual in ('true', '(true)') or with_check in ('true', '(true)'));
  if v_bad is not null then
    raise exception 'post-check failed: permissive policies remain: %', v_bad;
  end if;

  -- every mapped table has exactly the 4 module policies and nothing else
  select string_agg(m.tbl, ', ') into v_bad
    from _stage1_map m
   where (select count(*) from pg_policies p where p.schemaname = 'public' and p.tablename = m.tbl) <> 4
      or (select count(*) from pg_policies p where p.schemaname = 'public' and p.tablename = m.tbl
             and p.policyname in (m.tbl || '_mp_select', m.tbl || '_mp_insert', m.tbl || '_mp_update', m.tbl || '_mp_delete')) <> 4;
  if v_bad is not null then
    raise exception 'post-check failed: unexpected policy set on: %', v_bad;
  end if;

  -- bare "any member" access survives only where intended (own notifications)
  select string_agg(tablename || '.' || policyname, ', ') into v_bad
    from pg_policies
   where schemaname = 'public'
     and (coalesce(qual, '') like '%is_company_member(%' or coalesce(with_check, '') like '%is_company_member(%')
     and tablename not in ('notifications');
  if v_bad is not null then
    raise exception 'post-check failed: member-wide policies remain: %', v_bad;
  end if;

  -- hardening rev 2 checks
  if (select count(*) from pg_trigger g where g.tgrelid = 'public.company_members'::regclass and not g.tgisinternal
         and g.tgname = 'guard_owner_membership' and g.tgenabled = 'O' and (g.tgtype & 8) <> 0 and (g.tgtype & 16) <> 0) <> 1
     or (select count(*) from pg_trigger g where g.tgrelid = 'public.company_members'::regclass and not g.tgisinternal
         and g.tgname = 'guard_membership_truncate' and g.tgenabled = 'O' and (g.tgtype & 32) <> 0) <> 1 then
    raise exception 'post-check failed: owner DELETE/TRUNCATE guards are missing or disabled';
  end if;
  if has_function_privilege('authenticated', 'private.decommission_company(uuid,text)', 'EXECUTE')
     or has_function_privilege('anon', 'private.decommission_company(uuid,text)', 'EXECUTE') then
    raise exception 'post-check failed: decommission_company is client-executable';
  end if;
  if exists (select 1 from pg_attribute a
              where a.attrelid = 'public.staff'::regclass and a.attname = 'salary' and not a.attisdropped) then
    execute 'select count(*) from public.staff where salary is not null' into v_n;
    if v_n > 0 then
      raise exception 'post-check failed: staff.salary still holds values';
    end if;
  end if;
  if exists (select 1 from pg_policies where schemaname = 'public' and tablename = 'companies' and policyname = 'companies_member_select')
     or has_function_privilege('anon', 'public.company_profile(uuid)', 'EXECUTE')
     or not has_function_privilege('authenticated', 'public.company_profile(uuid)', 'EXECUTE') then
    raise exception 'post-check failed: companies exposure / company_profile privileges are wrong';
  end if;

  -- anon holds nothing
  if exists (select 1 from information_schema.role_table_grants
              where table_schema = 'public' and grantee = 'anon') then
    raise exception 'post-check failed: anon still holds table privileges';
  end if;

  -- clients cannot write identity / authority tables
  if exists (
       select 1
         from unnest(array['user_roles','company_members','role_permissions','member_permissions','permission_modules']) t,
              unnest(array['INSERT','UPDATE','DELETE']) priv
        where has_table_privilege('authenticated', format('public.%I', t), priv)) then
    raise exception 'post-check failed: authenticated can still write user_roles/company_members/role_permissions/member_permissions/permission_modules';
  end if;

  -- no SECURITY DEFINER function is reachable by anon
  if exists (select 1 from pg_proc p
              where p.pronamespace = 'public'::regnamespace
                and has_function_privilege('anon', p.oid, 'EXECUTE')
                and p.prosecdef) then
    raise exception 'post-check failed: anon can execute a SECURITY DEFINER function';
  end if;
  if has_function_privilege('anon', 'public.next_sf_id()', 'EXECUTE')
     or has_function_privilege('anon', 'public.is_admin_user()', 'EXECUTE') then
    raise exception 'post-check failed: anon can execute next_sf_id/is_admin_user';
  end if;

  -- management RPCs exist for authenticated only; helper internals are not client-callable
  if not has_function_privilege('authenticated', 'public.set_member_permission(uuid,uuid,text,boolean,boolean,boolean,boolean)', 'EXECUTE')
     or has_function_privilege('authenticated', 'private.assert_owner(uuid)', 'EXECUTE')
     or not has_function_privilege('authenticated', 'private.has_permission(uuid,text,text)', 'EXECUTE') then
    raise exception 'post-check failed: RPC/helper execute privileges are wrong';
  end if;
end $$;

commit;
