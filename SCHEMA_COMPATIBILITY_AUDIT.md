# Frontend / Live Database Compatibility Audit

Audit date: 2026-12-03
Branch: `repair/system-recovery`
Audited frontend: `index.html`
Supabase project: Sakshyam production project (read-only inspection)

## Executive finding

The current `index.html` is not compatible with the live database schema. It was written against an older, partly different data model. Several pages read properties that do not exist in the corresponding live tables, and multiple save handlers submit column names that PostgreSQL will reject. Some tables referenced by the UI (`routines`, `routine_logs`, `machines`) do not exist in the live public schema.

The live database contains both legacy tables and a newer company-scoped schema. The exact-count read-only checks found no operational rows in the audited legacy or modern business tables. The company and company-membership records exist, and production-stage seed rows exist. This substantially lowers migration risk, but it does not justify dropping or rewriting tables: verify no records are stored in related schemas, storage, backups, or external systems before any destructive action.

## Exact-count snapshot

The following tables were checked with `count(*)` on 2026-12-03:

- `companies`: 1
- `company_members`: 1
- `production_stages`: 8
- Legacy UI tables: `orders`, `items`, `materials`, `purchases`, `staff`, `followups`, `attendance`, `production`, `advances`, `outlets`, `dispatches`, `payments`, `notes`: all 0
- Modern business tables: `customers`, `sales_orders`, `work_orders`, `employees`, `payroll_entries`, `expenses`: all 0

The optional UI tables `routines`, `routine_logs`, and `machines` are absent from the live public schema. `staff_pay` exists but is an old-style staff salary table and currently has no rows.

## Frontend-to-database mismatch register

| UI module / operation | Frontend expects or writes | Live database structure | Impact |
|---|---|---|---|
| Orders | `order_no`, `customer_name`, `items`, `total_amount`, `advance_paid`, `due_date`, `status` | `orders` has `sf_id`, `customer`, `phone`, `item`, `color`, `qty`, `due`, `stage`, `worker`, `amount`, `advance`, `notes`, etc. | Reads show blanks; create/update fails on unknown columns |
| Items/catalogue | `sku`, `stock_qty`, `status`, `description` | `items` has `name`, `category`, `size`, `colors`, `stock`, `reorder`, `price`, `notes`, `files` | Writes fail; display fields don't match |
| Raw materials | `qty_kg`, `min_qty`, `last_price`, `supplier` | `materials` has `company_id`, `supplier_id`, `material_code`, `description`, `unit`, `reorder_level`, `average_unit_cost`, `is_active` | Writes fail; live table is company-scoped |
| Purchases | `material_name`, `purchase_date`, `qty_kg`, `unit`, `rate_per_unit`, `total_amount`, `supplier`, `status` | `purchases` has `supplier`, `billno`, `date`, `material` (UUID FK), `qty`, `amount`, `paid`, `notes` | Writes fail; model differs |
| Staff | UI reads `salary`, `join_date`; salary is also expected on staff rows | `staff` has `joined` and no salary; separate `staff_pay(staff_id,salary)` exists. Modern `employees` has company_id, hire_date, base_salary, etc. | Salary/date display incorrect; mixed old/new employee model |
| Attendance | Writes `staff_id`, `date`; upsert conflict target `staff_id,date` | Live `attendance` has `company_id`, `employee_id`, `attendance_date`, status and timestamps | Insert/upsert fails; FK points to modern employees |
| Payments | Writes `order_id`, `payment_date`, `method`, `note`, `type` | Live `payments` has `company_id`, `customer_id`, `payment_number`, `payment_date`, `direction`, `payment_method`, `amount`, `reference_number`, `received_by`, `notes`, etc. | Writes fail; no order_id/method/type columns |
| Follow-ups | UI uses `due_date`, `customer_name`, `done` | Legacy `followups` has `order`, `date`, `note`, `done`, `by`; modern `follow_ups` is company-scoped and relates to customers/sales_orders | Calendar and save flows mismatch |
| Expenses | UI uses legacy fields; inspect exact payload before enabling | Live `expenses` is company-scoped: supplier_id, expense_number/date, category, description, amount, payment_method, etc. | Must be rewritten to modern schema |
| Machines / routines | UI queries and writes `machines`, `routines`, `routine_logs` | These relations are absent from public schema | Module load/write errors; hide until built or create designed tables |
| Notes / advances / dispatches / outlets / production | UI uses legacy model | Legacy tables exist but are not company-scoped | Need explicit company ownership and safe RLS before use |

## Security observations relevant to this frontend

1. Legacy tables including `orders`, `items`, `purchases`, `staff`, `attendance`, and `payments` have permissive authenticated policies with `USING (true)` / `WITH CHECK (true)`. Some have multiple overlapping permissive policies. RLS being enabled does not make these tables company-isolated.
2. `user_roles.users_own_row` is an ALL policy whose check is only `user_id = auth.uid()`. That can permit a user to update their own `is_admin` value. This is a privilege-escalation risk and should be replaced with a policy design that prevents self-editing privileged role fields.
3. Modern tables have company-scoped policies, but their coverage and role semantics need a full policy/function audit before enabling staff workflows.
4. Do not fix this by simply deleting the permissive policies. Legacy tables do not consistently have `company_id`, and the frontend still relies on them. First move the frontend to a coherent company-scoped model or add and backfill ownership safely, then replace policies and test each role.

## Recommended repair direction

Use the newer company-scoped schema as the target architecture rather than extending the old mixed model:

1. Treat the existing modern schema as the canonical model: customers, furniture_catalogue/product_categories, quotations/sales_orders/sales_order_items, work_orders/work_order_stages/work_assignments, employees, attendance, payroll, materials, stock_movements, purchase_orders/supplier_bills, expenses, payments, invoices, cash accounts, and accounting tables.
2. Rebuild the frontend data access and UI adapters around those real columns. Avoid creating a second competing set of old-style columns such as `customer_name` or `stock_qty` on the modern tables.
3. Build an explicit mapping for every legacy feature that is still required (including legacy order stages, follow-ups, outlet dispatches, machine maintenance, routines, and notes). Decide whether each feature maps to an existing modern table or needs a new company-scoped table.
4. Do not infer that zero row counts mean a table is safe to drop. Confirm backups, storage objects, external integrations, and any hidden schemas before destructive cleanup.
5. Correct `user_roles` privilege escalation and the legacy RLS policies only as part of a tested security migration with owner/admin/manager/staff test identities.
6. Add automated schema-contract tests and a browser smoke test before treating the application as operational.

## Actions deliberately not taken

- No SQL DDL or DML was run.
- No rows, policies, grants, functions, triggers, or Auth settings were changed.
- No production table was dropped or renamed.
- No branch other than `repair/system-recovery` was modified.

## Validation limitations

This audit used GitHub source inspection and read-only Supabase schema, policy, and exact row-count queries. It did not run the application in a browser, exercise authenticated CRUD, or verify storage buckets/backups. All such checks remain outstanding.
