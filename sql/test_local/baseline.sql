-- MOCK of the production baseline BEFORE Stage 1 (reconstructed from read-only audit evidence). Local scratch DB only.
\set ON_ERROR_STOP on
-- ---- Supabase roles / schemas (mock) ----
do $$ begin if not exists (select 1 from pg_roles where rolname='anon') then create role anon nologin; end if; if not exists (select 1 from pg_roles where rolname='authenticated') then create role authenticated nologin; end if; if not exists (select 1 from pg_roles where rolname='service_role') then create role service_role nologin bypassrls; end if; end $$;
grant anon, authenticated, service_role to postgres;
create schema auth; create schema private;
create table auth.users (id uuid primary key, email text);
create function auth.uid() returns uuid language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claim.sub', true), ''),
                  nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')::uuid $$;
grant usage on schema public to anon, authenticated, service_role;
grant usage on schema auth to anon, authenticated, service_role;
grant execute on function auth.uid() to anon, authenticated, service_role;
grant usage on schema private to authenticated, service_role;           -- anon has NO usage on private (as in prod)
-- Supabase default privileges: everything created in public is granted to the API roles
alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
alter default privileges in schema public grant all on sequences to anon, authenticated, service_role;
alter default privileges in schema public grant all on functions to anon, authenticated, service_role;
create schema extensions; grant usage on schema extensions to anon, authenticated, service_role; create extension if not exists pgcrypto schema extensions;

-- ---- core company model ----
create table public.companies (id uuid primary key default gen_random_uuid(), name text not null, legal_name text, email text, phone text,
  address text, pan_number text, currency_code text, timezone text, created_at timestamptz default now(), updated_at timestamptz default now());
create table public.company_members (company_id uuid not null references public.companies(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null default 'staff' constraint company_members_role_check check (role in ('owner','admin','manager','staff')),
  is_active boolean not null default true, joined_at timestamptz not null default now(), primary key (company_id, user_id));
create table public.user_roles (id uuid primary key default gen_random_uuid(), user_id uuid not null unique references auth.users(id) on delete cascade,
  is_admin boolean default false, created_at timestamptz default now());
create table public.role_permissions (id uuid primary key default gen_random_uuid(), company_id uuid not null references public.companies(id) on delete cascade,
  role text not null constraint role_permissions_role_check check (role in ('manager','staff')), module text not null,
  can_view boolean not null default false, can_create boolean not null default false, can_update boolean not null default false, can_delete boolean not null default false,
  unique (company_id, role, module));
create table public.audit_logs (id bigint generated always as identity primary key, company_id uuid not null references public.companies(id) on delete cascade,
  table_name text not null, record_id text, action text not null check (action in ('INSERT','UPDATE','DELETE')),
  old_data jsonb, new_data jsonb, changed_by uuid, changed_at timestamptz not null default now());

-- ---- functions (definitions copied from production audit) ----
create function private.is_company_admin(p_company_id uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.company_members m where m.company_id = p_company_id and m.user_id = (select auth.uid()) and m.is_active = true and m.role in ('owner','admin')); $$;
create function private.is_company_member(p_company_id uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.company_members m where m.company_id = p_company_id and m.user_id = (select auth.uid()) and m.is_active = true); $$;
revoke all on function private.is_company_admin(uuid), private.is_company_member(uuid) from public, anon;
grant execute on function private.is_company_admin(uuid), private.is_company_member(uuid) to authenticated;
create function private.write_audit_log() returns trigger language plpgsql security definer set search_path = '' as $$
declare v_company_id uuid; v_id text; v_old jsonb; v_new jsonb;
begin
  if TG_OP = 'DELETE' then v_old := to_jsonb(old); v_company_id := (v_old->>'company_id')::uuid; v_id := v_old->>'id';
  else v_new := to_jsonb(new); v_company_id := (v_new->>'company_id')::uuid; v_id := v_new->>'id'; if TG_OP = 'UPDATE' then v_old := to_jsonb(old); end if; end if;
  insert into public.audit_logs(company_id,table_name,record_id,action,old_data,new_data,changed_by) values(v_company_id,TG_TABLE_NAME,v_id,TG_OP,v_old,v_new,auth.uid());
  if TG_OP = 'DELETE' then return old; else return new; end if;
end; $$;
create function public.is_admin_user() returns boolean language sql stable security definer as $$
  select coalesce((select is_admin from public.user_roles where user_id = auth.uid()), false) $$;
create function public.set_updated_at() returns trigger language plpgsql as $$ begin new.updated_at = now(); return new; end $$;
create table public._meta (k text primary key, v bigint);
create function public.next_sf_id() returns bigint language plpgsql security definer as $$
declare n bigint; begin insert into _meta values ('sf',1) on conflict (k) do update set v=_meta.v+1 returning v into n; return n; end $$;

-- ---- legacy tables (NO company_id), columns from the app's save payloads (mock; types assumed) ----
create table public.orders (id bigint generated always as identity primary key, order_no text, customer_name text, phone text, items text, total_amount numeric, advance_paid numeric, due_date date, status text, notes text, updated_at timestamptz default now());
create table public.items (id bigint generated always as identity primary key, sku text, name text, category text, price numeric, stock_qty numeric, status text, description text, updated_at timestamptz default now());
create table public.staff (id bigint generated always as identity primary key, name text, role text, phone text, salary numeric, join_date date, status text, updated_at timestamptz default now());
create table public.staff_pay (id bigint generated always as identity primary key, staff_id bigint references public.staff(id), amount numeric);
create table public.followups (id bigint generated always as identity primary key, customer_name text, due_date date, note text, done boolean, updated_at timestamptz default now());
create table public.production (id bigint generated always as identity primary key, item_name text, qty_pcs int, assigned_to text, start_date date, target_date date, status text, notes text, updated_at timestamptz default now());
create table public.advances (id bigint generated always as identity primary key, staff_id bigint, amount numeric, date date, reason text, status text, updated_at timestamptz default now());
create table public.outlets (id bigint generated always as identity primary key, name text, location text, manager text, phone text, status text, updated_at timestamptz default now());
create table public.dispatches (id bigint generated always as identity primary key, recipient text, dispatch_date date, items text, vehicle text, driver text, status text, updated_at timestamptz default now());
create table public.purchases (id bigint generated always as identity primary key, material_name text, purchase_date date, qty_kg numeric, unit text, rate_per_unit numeric, total_amount numeric, supplier text, status text, updated_at timestamptz default now());
create table public.notes (id bigint generated always as identity primary key, title text, body text, created_at timestamptz default now());

-- ---- company tables that already have company_id (materials, attendance, payments + ERP) ----
create table public.materials (id uuid primary key default gen_random_uuid(), company_id uuid not null references public.companies(id) on delete cascade, name text, qty numeric);
create table public.attendance (id uuid primary key default gen_random_uuid(), company_id uuid not null references public.companies(id) on delete cascade, note text);
create table public.payments (id uuid primary key default gen_random_uuid(), company_id uuid not null references public.companies(id) on delete cascade, amount numeric);
do $$ declare t text; begin
  foreach t in array array['customers','customer_addresses','quotations','quotation_items','sales_orders','sales_order_items','follow_ups','furniture_catalogue','item_specifications','product_categories',
   'inventory_locations','stock_movements','suppliers','purchase_orders','purchase_order_items','supplier_bills','supplier_bill_items','work_orders','work_order_stages','work_order_materials',
   'work_assignments','production_stages','production_time_logs','deliveries','employee_leave_requests','employee_advances','expenses','invoices','invoice_items','payment_allocations',
   'documents','cash_accounts','cash_account_transactions','chart_of_accounts','journal_entries','journal_lines','tax_rates','payroll_entries','payroll_periods','employee_salary_history',
   'external_record_links','integration_sync_runs','notifications'] loop
    execute format('create table public.%I (id uuid primary key default gen_random_uuid(), company_id uuid not null references public.companies(id) on delete cascade, label text)', t);
  end loop;
end $$;
alter table public.notifications add column user_id uuid;
create table public.employees (id uuid primary key default gen_random_uuid(), company_id uuid not null references public.companies(id) on delete cascade,
  employee_code text, full_name text, job_title text, department text, phone text, email text, hire_date date, employment_type text, is_active boolean default true);
create function public.team_directory(p_company_id uuid) returns table(id uuid, employee_code text, full_name text, job_title text, department text, phone text, email text, hire_date date, employment_type text, is_active boolean)
language sql security definer set search_path to 'public','private' as $$
  select e.id, e.employee_code, e.full_name, e.job_title, e.department, e.phone, e.email, e.hire_date, e.employment_type, e.is_active
  from public.employees e where e.company_id = p_company_id and private.is_company_member(p_company_id); $$;
revoke all on function public.team_directory(uuid) from public, anon;

-- audit triggers as in production (subset)
do $$ declare t text; begin
  foreach t in array array['attendance','customers','sales_orders','expenses','payments','materials','employees','invoices','employee_advances'] loop
    execute format('create trigger audit_%I after insert or update or delete on public.%I for each row execute function private.write_audit_log()', t, t);
  end loop;
end $$;

-- ---- RLS + the policies found in production ----
do $$ declare t text; begin
  for t in select tablename from pg_tables where schemaname='public' loop execute format('alter table public.%I enable row level security', t); end loop;
  -- legacy blanket policies
  foreach t in array array['orders','items','staff','followups','production','advances','outlets','dispatches','purchases','notes','materials','attendance','payments'] loop
    execute format('create policy auth_all on public.%I for all to authenticated using (true) with check (true)', t);
    execute format('create policy %I on public.%I for select to authenticated using (true)', 'rls_read_'||t, t);
    execute format('create policy %I on public.%I for all to authenticated using (true) with check (true)', 'rls_write_'||t, t);
  end loop;
end $$;
create policy rls_meta_read on public._meta for select to authenticated using (true);
create policy admin_only on public.staff_pay for all to authenticated using (public.is_admin_user()) with check (public.is_admin_user());
create policy attendance_company_members on public.attendance for all to authenticated using (private.is_company_member(company_id)) with check (private.is_company_member(company_id));
create policy materials_company_members on public.materials for all to authenticated using (private.is_company_member(company_id)) with check (private.is_company_member(company_id));
create policy payments_admin_only on public.payments for all to authenticated using (private.is_company_admin(company_id)) with check (private.is_company_admin(company_id));
do $$ declare t text; begin
  foreach t in array array['customer_addresses','customers','deliveries','documents','employee_leave_requests','follow_ups','furniture_catalogue','inventory_locations','item_specifications','product_categories',
    'production_stages','production_time_logs','purchase_order_items','purchase_orders','quotation_items','quotations','sales_order_items','sales_orders','stock_movements','suppliers','work_assignments','work_order_materials','work_order_stages','work_orders'] loop
    execute format('create policy %I on public.%I for all to authenticated using (private.is_company_member(company_id)) with check (private.is_company_member(company_id))', t||'_company_members', t);
  end loop;
  foreach t in array array['cash_account_transactions','cash_accounts','chart_of_accounts','employee_advances','employee_salary_history','expenses','external_record_links','integration_sync_runs','invoice_items','invoices','journal_entries','journal_lines',
    'payment_allocations','payroll_entries','payroll_periods','supplier_bill_items','supplier_bills','tax_rates'] loop
    if to_regclass('public.'||t) is null then
      execute format('create table public.%I (id uuid primary key default gen_random_uuid(), company_id uuid not null references public.companies(id) on delete cascade, label text)', t);
      execute format('alter table public.%I enable row level security', t);
    end if;
    execute format('create policy %I on public.%I for all to authenticated using (private.is_company_admin(company_id)) with check (private.is_company_admin(company_id))', t||'_admin_only', t);
  end loop;
end $$;
create policy employees_admin_only on public.employees for all to public using (private.is_company_admin(company_id)) with check (private.is_company_admin(company_id));  -- TO public, as in prod
create policy companies_admin_update on public.companies for update to authenticated using (private.is_company_admin(id)) with check (private.is_company_admin(id));
create policy companies_member_select on public.companies for select to authenticated using (private.is_company_member(id));
create policy notifications_user_or_admin on public.notifications for all to authenticated using (private.is_company_member(company_id) and (user_id = (select auth.uid()) or private.is_company_admin(company_id)));
create policy audit_logs_admin_read on public.audit_logs for select to authenticated using (private.is_company_admin(company_id));
create policy members_delete_admin on public.company_members for delete to authenticated using (private.is_company_admin(company_id));
create policy members_insert_admin on public.company_members for insert to authenticated with check (private.is_company_admin(company_id));
create policy members_update_admin on public.company_members for update to authenticated using (private.is_company_admin(company_id)) with check (private.is_company_admin(company_id));
create policy members_view_self_or_admin on public.company_members for select to authenticated using (user_id = (select auth.uid()) or private.is_company_admin(company_id));
create policy role_permissions_admin_only on public.role_permissions for all to authenticated using (private.is_company_admin(company_id)) with check (private.is_company_admin(company_id));
create policy users_own_row on public.user_roles for all to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
-- audit_logs: SELECT only for authenticated in prod
revoke insert, update, delete, truncate, references, trigger on public.audit_logs from authenticated, anon;

-- ---- existing production data: ONE auth user, ONE company, ONE owner, ONE admin flag ----
insert into auth.users values ('00000000-0000-0000-0000-0000000000a1','owner@example.test');
insert into public.companies (id, name) values ('00000000-0000-0000-0000-00000000c001','Sakshyam (mock)');
insert into public.company_members (company_id,user_id,role) values ('00000000-0000-0000-0000-00000000c001','00000000-0000-0000-0000-0000000000a1','owner');
insert into public.user_roles (user_id,is_admin) values ('00000000-0000-0000-0000-0000000000a1', true);
