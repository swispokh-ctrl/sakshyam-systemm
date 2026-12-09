-- =====================================================================
-- 002_security_stage1_DRAFT.sql
-- DRAFT FOR REVIEW. NOT APPLIED. Do not run on production.
-- Test first on a Supabase branch / staging copy (see 002_security_stage1_VERIFY_DRAFT.sql).
--
-- Prerequisite (Dashboard, BEFORE this file): disable public signup. See docs/SECURITY_STAGE1.md.
--
-- Scope: (1) user_roles self-promotion, (2) controlled role management,
--        (3) company-scoped RLS for legacy + company tables, (4) anon/over-broad grants.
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
  (select md5(coalesce(string_agg(c::text, '|' order by c.id), '')) from public.companies c)                          as companies_md5,
  (select md5(coalesce(string_agg(m::text, '|' order by m.company_id, m.user_id), '')) from public.company_members m) as members_md5,
  (select md5(coalesce(string_agg(u::text, '|' order by u.id), '')) from public.user_roles u)                         as user_roles_md5;

do $$
declare
  v_companies int;
  v_rows bigint := 0;
  v_n bigint;
  t text;
begin
  if not exists (select 1 from public.company_members where role = 'owner' and is_active) then
    raise exception 'preflight failed: no active owner exists';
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
-- 2. Controlled role management (replaces direct writes to company_members)
--    NEEDS APPROVAL: today any company admin can UPDATE company_members directly,
--    including promoting themselves to owner. Direct writes are closed; the RPCs below
--    enforce: owner-only for owner/admin changes, no self-changes, never remove the last owner.
-- ---------------------------------------------------------------------
drop policy if exists members_insert_admin on public.company_members;
drop policy if exists members_update_admin on public.company_members;
drop policy if exists members_delete_admin on public.company_members;
-- members_view_self_or_admin (SELECT) is kept unchanged.
revoke insert, update, delete, truncate, references, trigger on table public.company_members from authenticated;
revoke all on table public.company_members from anon;

create or replace function public.set_member_role(p_company_id uuid, p_user_id uuid, p_role text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_caller uuid := auth.uid();
  v_caller_role text;
  v_target_role text;
  v_other_owners int;
begin
  if v_caller is null then raise exception 'not authenticated' using errcode = '28000'; end if;
  if p_role is null or p_role not in ('owner', 'admin', 'manager', 'staff') then
    raise exception 'invalid role' using errcode = '22023';
  end if;

  select role into v_caller_role from public.company_members
   where company_id = p_company_id and user_id = v_caller and is_active;
  if v_caller_role is null or v_caller_role not in ('owner', 'admin') then
    raise exception 'not authorized' using errcode = '42501';
  end if;
  if p_user_id = v_caller then
    raise exception 'you cannot change your own role' using errcode = '42501';
  end if;

  select role into v_target_role from public.company_members
   where company_id = p_company_id and user_id = p_user_id for update;
  if v_target_role is null then
    raise exception 'target is not a member of this company' using errcode = 'P0002';
  end if;

  if (p_role in ('owner', 'admin') or v_target_role in ('owner', 'admin')) and v_caller_role <> 'owner' then
    raise exception 'only an owner may grant or change owner/admin roles' using errcode = '42501';
  end if;

  if v_target_role = 'owner' and p_role <> 'owner' then
    select count(*) into v_other_owners from public.company_members
     where company_id = p_company_id and role = 'owner' and is_active and user_id <> p_user_id;
    if v_other_owners = 0 then
      raise exception 'cannot demote the last owner' using errcode = '23514';
    end if;
  end if;

  update public.company_members set role = p_role
   where company_id = p_company_id and user_id = p_user_id;
end $$;

create or replace function public.add_company_member(p_company_id uuid, p_user_id uuid, p_role text default 'staff')
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_caller uuid := auth.uid();
  v_caller_role text;
begin
  if v_caller is null then raise exception 'not authenticated' using errcode = '28000'; end if;
  if p_role is null or p_role not in ('owner', 'admin', 'manager', 'staff') then
    raise exception 'invalid role' using errcode = '22023';
  end if;

  select role into v_caller_role from public.company_members
   where company_id = p_company_id and user_id = v_caller and is_active;
  if v_caller_role is null or v_caller_role not in ('owner', 'admin') then
    raise exception 'not authorized' using errcode = '42501';
  end if;
  if p_role in ('owner', 'admin') and v_caller_role <> 'owner' then
    raise exception 'only an owner may grant owner/admin roles' using errcode = '42501';
  end if;
  if p_user_id = v_caller then
    raise exception 'you cannot add yourself' using errcode = '42501';
  end if;

  -- user must already exist in auth.users (created via Dashboard invite); FK enforces this.
  insert into public.company_members (company_id, user_id, role, is_active)
  values (p_company_id, p_user_id, p_role, true);
end $$;

create or replace function public.set_member_active(p_company_id uuid, p_user_id uuid, p_active boolean)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_caller uuid := auth.uid();
  v_caller_role text;
  v_target_role text;
  v_other_owners int;
begin
  if v_caller is null then raise exception 'not authenticated' using errcode = '28000'; end if;
  if p_active is null then raise exception 'p_active required' using errcode = '22023'; end if;

  select role into v_caller_role from public.company_members
   where company_id = p_company_id and user_id = v_caller and is_active;
  if v_caller_role is null or v_caller_role not in ('owner', 'admin') then
    raise exception 'not authorized' using errcode = '42501';
  end if;
  if p_user_id = v_caller then
    raise exception 'you cannot change your own active status' using errcode = '42501';
  end if;

  select role into v_target_role from public.company_members
   where company_id = p_company_id and user_id = p_user_id for update;
  if v_target_role is null then
    raise exception 'target is not a member of this company' using errcode = 'P0002';
  end if;
  if v_target_role in ('owner', 'admin') and v_caller_role <> 'owner' then
    raise exception 'only an owner may change owner/admin accounts' using errcode = '42501';
  end if;

  if v_target_role = 'owner' and not p_active then
    select count(*) into v_other_owners from public.company_members
     where company_id = p_company_id and role = 'owner' and is_active and user_id <> p_user_id;
    if v_other_owners = 0 then
      raise exception 'cannot deactivate the last owner' using errcode = '23514';
    end if;
  end if;

  update public.company_members set is_active = p_active
   where company_id = p_company_id and user_id = p_user_id;
end $$;

revoke all on function public.set_member_role(uuid, uuid, text)        from public, anon;
revoke all on function public.add_company_member(uuid, uuid, text)     from public, anon;
revoke all on function public.set_member_active(uuid, uuid, boolean)   from public, anon;
grant execute on function public.set_member_role(uuid, uuid, text)      to authenticated;
grant execute on function public.add_company_member(uuid, uuid, text)   to authenticated;
grant execute on function public.set_member_active(uuid, uuid, boolean) to authenticated;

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
-- 4. Company-scoped RLS (create new policies, then drop the permissive ones)
--    members = any active company member (owner/admin/manager/staff)
--    admins  = owner/admin
-- ---------------------------------------------------------------------
do $$
declare t text;
begin
  -- operational tables: any active member of the row's company
  foreach t in array array['orders','items','outlets','dispatches','followups','production','notes'] loop
    execute format('drop policy if exists %I on public.%I', t || '_company_members', t);
    execute format($p$create policy %I on public.%I for all to authenticated
                      using (private.is_company_member(company_id))
                      with check (private.is_company_member(company_id))$p$, t || '_company_members', t);
  end loop;

  -- money tables: owner/admin only (consistent with employee_advances, supplier_bills, payments)
  foreach t in array array['advances','purchases'] loop
    execute format('drop policy if exists %I on public.%I', t || '_admin_only', t);
    execute format($p$create policy %I on public.%I for all to authenticated
                      using (private.is_company_admin(company_id))
                      with check (private.is_company_admin(company_id))$p$, t || '_admin_only', t);
  end loop;
end $$;

-- staff: members may read; only owner/admin may change
drop policy if exists staff_company_select on public.staff;
drop policy if exists staff_admin_write on public.staff;
create policy staff_company_select on public.staff
  for select to authenticated
  using (private.is_company_member(company_id));
create policy staff_admin_write on public.staff
  for all to authenticated
  using (private.is_company_admin(company_id))
  with check (private.is_company_admin(company_id));

-- staff_pay (salaries): owner/admin of the staff member's company
drop policy if exists admin_only on public.staff_pay;
drop policy if exists staff_pay_admin_only on public.staff_pay;
create policy staff_pay_admin_only on public.staff_pay
  for all to authenticated
  using (exists (select 1 from public.staff s
                  where s.id = staff_pay.staff_id and private.is_company_admin(s.company_id)))
  with check (exists (select 1 from public.staff s
                       where s.id = staff_pay.staff_id and private.is_company_admin(s.company_id)));

-- employees_admin_only is defined TO public (so it is evaluated for anon too); narrow it to signed-in users.
-- Same USING/WITH CHECK expressions; only the role list changes.
alter policy employees_admin_only on public.employees to authenticated;

-- _meta (global counter, no company): no client policy. Only SECURITY DEFINER code may touch it.
drop policy if exists rls_meta_read on public._meta;

-- Remove every permissive legacy policy. The existing company policies on materials,
-- attendance and payments (members / members / admin_only) remain and now actually apply.
do $$
declare t text;
begin
  foreach t in array array['orders','items','staff','followups','production','advances','outlets','dispatches','purchases','notes','materials','attendance','payments'] loop
    execute format('drop policy if exists auth_all on public.%I', t);
    execute format('drop policy if exists %I on public.%I', 'rls_read_' || t, t);
    execute format('drop policy if exists %I on public.%I', 'rls_write_' || t, t);
  end loop;
end $$;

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

-- ---------------------------------------------------------------------
-- 6. POST-CHECKS: roll back the entire migration if any goal is missed
-- ---------------------------------------------------------------------
do $$
declare
  pre record;
  v_bad text;
begin
  select * into pre from _stage1_pre;

  if (select count(*) from public.companies) <> pre.companies
     or (select count(*) from public.company_members) <> pre.members
     or (select count(*) from public.user_roles) <> pre.user_roles then
    raise exception 'post-check failed: row counts changed in companies/company_members/user_roles';
  end if;
  if (select md5(coalesce(string_agg(c::text, '|' order by c.id), '')) from public.companies c) <> pre.companies_md5
     or (select md5(coalesce(string_agg(m::text, '|' order by m.company_id, m.user_id), '')) from public.company_members m) <> pre.members_md5
     or (select md5(coalesce(string_agg(u::text, '|' order by u.id), '')) from public.user_roles u) <> pre.user_roles_md5 then
    raise exception 'post-check failed: existing company/membership/role rows were modified';
  end if;

  select string_agg(tablename || '.' || policyname, ', ') into v_bad
    from pg_policies
   where schemaname = 'public'
     and (qual in ('true', '(true)') or with_check in ('true', '(true)'));
  if v_bad is not null then
    raise exception 'post-check failed: permissive policies remain: %', v_bad;
  end if;

  if exists (select 1 from information_schema.role_table_grants
              where table_schema = 'public' and grantee = 'anon') then
    raise exception 'post-check failed: anon still holds table privileges';
  end if;
  if has_table_privilege('authenticated', 'public.user_roles', 'INSERT')
     or has_table_privilege('authenticated', 'public.user_roles', 'UPDATE')
     or has_table_privilege('authenticated', 'public.user_roles', 'DELETE') then
    raise exception 'post-check failed: authenticated can still write user_roles';
  end if;
  if has_function_privilege('anon', 'public.next_sf_id()', 'EXECUTE')
     or has_function_privilege('anon', 'public.is_admin_user()', 'EXECUTE') then
    raise exception 'post-check failed: anon can still execute a SECURITY DEFINER function';
  end if;
end $$;

commit;
