-- DRAFT FOR REVIEW - NOT APPLIED. Option A: additive, keeps legacy columns, no data loss (app tables currently have 0 rows).
-- Verify each type against the app before applying. attendance/materials/payments/expenses are NOT included (ERP schema, needs decision #6).
begin;
alter table public.outlets     add column if not exists location text, add column if not exists manager text, add column if not exists status text default 'active';
alter table public.orders      alter column customer drop not null,
  add column if not exists customer_name text, add column if not exists order_no text, add column if not exists items text,
  add column if not exists status text default 'new', add column if not exists total_amount numeric, add column if not exists advance_paid numeric, add column if not exists due_date date;
alter table public.items       add column if not exists description text, add column if not exists sku text, add column if not exists status text default 'active', add column if not exists stock_qty numeric;
alter table public.staff       add column if not exists join_date date;   -- salary lives in staff_pay; app saveStaff must write there (check)
alter table public.followups   alter column note drop not null, add column if not exists customer_name text, add column if not exists due_date date;
alter table public.dispatches  add column if not exists dispatch_date date, add column if not exists driver text, add column if not exists items text, add column if not exists recipient text, add column if not exists vehicle text;
alter table public.advances    add column if not exists staff_id uuid, add column if not exists reason text, add column if not exists status text;
alter table public.production  add column if not exists assigned_to uuid, add column if not exists item_name text, add column if not exists notes text, add column if not exists qty_pcs integer, add column if not exists start_date date, add column if not exists target_date date, add column if not exists status text;
alter table public.purchases   add column if not exists material_name text, add column if not exists purchase_date date, add column if not exists qty_kg numeric, add column if not exists rate_per_unit numeric, add column if not exists total_amount numeric, add column if not exists status text, add column if not exists unit text;
create table if not exists public.machines(id uuid primary key default gen_random_uuid(), name text not null, type text, model text, status text default 'active', purchase_date date, last_service date, next_service date, service_interval_days integer, notes text, created_at timestamptz default now(), updated_at timestamptz default now());
create table if not exists public.routines(id uuid primary key default gen_random_uuid(), title text not null, description text, category text, frequency text, days_of_week text, time_of_day text, date date, priority text default 'low', assigned_to text, created_at timestamptz default now(), updated_at timestamptz default now());
create table if not exists public.routine_logs(id uuid primary key default gen_random_uuid(), routine_id uuid references public.routines(id) on delete cascade, date date, completed boolean default true, created_at timestamptz default now());
alter table public.machines enable row level security; alter table public.routines enable row level security; alter table public.routine_logs enable row level security;
-- TEMPORARY policies matching current model; tighten in the RLS batch (issue #2/#3):
create policy machines_auth on public.machines for all to authenticated using (true) with check (true);
create policy routines_auth on public.routines for all to authenticated using (true) with check (true);
create policy routine_logs_auth on public.routine_logs for all to authenticated using (true) with check (true);
commit;
