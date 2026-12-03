# Sakshyam database structure — initial audit

**Project:** Supabase `tkpsrzlzgphnkvppkdke`  
**Audit date:** 2026-12-03  
**Status:** Read-only inspection; no schema or business data changed.

## Executive finding

The database contains both legacy tables used by the current single-file frontend and a newer company-scoped operational schema. They are not yet reconciled. Several identically named tables have materially different column models from what the frontend expects. Do not assume the current frontend's CRUD operations work against the live schema.

## Confirmed legacy frontend table models

The current frontend loads these legacy tables: `orders`, `items`, `materials`, `purchases`, `staff`, `followups`, `attendance`, `production`, `advances`, `outlets`, `dispatches`, `payments`, and `notes`. It also attempts `expenses`, `routines`, `routine_logs`, `machines`, and admin-only `staff_pay`.

| Table | Live columns observed | Company-scoped? |
|---|---|---|
| orders | id, sf_id, customer, phone, item, color, qty, due, stage, worker, amount, advance, notes, remarks, files, created_at, updated_at | No |
| items | id, name, category, size, colors, stock, reorder, price, notes, remarks, files, created_at, updated_at | No |
| materials | id, company_id, supplier_id, material_code, name, category, description, unit, reorder_level, average_unit_cost, is_active, created_at, updated_at | Yes |
| purchases | id, supplier, billno, date, material, qty, amount, paid, notes, remarks, created_at, updated_at | No |
| staff | id, name, role, phone, joined, address, emergency, status, notes, remarks, created_at, updated_at | No |
| followups | id, order, date, note, done, by, remarks, created_at, updated_at | No |
| attendance | id, company_id, employee_id, attendance_date, status, check_in, check_out, overtime_hours, notes, recorded_by, created_at | Yes |
| advances | id, staff, date, amount, note, settled, created_at, updated_at | No |
| dispatches | id, item, color, qty, date, outlet, value, status, notes, created_at, updated_at | No |
| payments | id, company_id, customer_id, payment_number, payment_date, direction, payment_method, amount, reference_number, received_by, notes, created_at, supplier_id, cash_account_id | Yes |
| outlets | id, name, type, contact, phone, address, since, notes, remarks, created_at, updated_at | No |
| notes | id, title, body, pinned, color, created_at, updated_at | No |
| user_roles | id, user_id, is_admin, created_at | No |

## Confirmed newer company-scoped tables

Newer structures include:
- Company/access: `companies`, `company_members`, `role_permissions`
- CRM/catalogue: `customers`, `customer_addresses`, `suppliers`, `product_categories`, `furniture_catalogue`
- Inventory/procurement: `materials`, `inventory_locations`, `stock_movements`, `purchase_orders`, `purchase_order_items`, `supplier_bills`, `supplier_bill_items`
- Sales: `quotations`, `quotation_items`, `sales_orders`, `sales_order_items`, `item_specifications`, `invoices`, `invoice_items`, `payments`, `payment_allocations`
- Production: `production_stages`, `work_orders`, `work_order_stages`, `work_assignments`, `work_order_materials`, `production_time_logs`
- HR: `employees`, `attendance`, `employee_advances`, `payroll_periods`, `payroll_entries`, `employee_leave_requests`, `employee_salary_history`
- Finance/operations: `expenses`, `cash_accounts`, `cash_account_transactions`, `chart_of_accounts`, `journal_entries`, `journal_lines`, `tax_rates`, `deliveries`, `documents`, `follow_ups`, `notifications`, `audit_logs`

## Known frontend/schema mismatches

1. Frontend attendance uses the legacy concepts `staff_id` and `date`; live `attendance` instead has `employee_id` and `attendance_date`.
2. Frontend materials logic expects stock-style legacy fields; live `materials` is company-scoped and has `reorder_level` and `average_unit_cost`, not the old full field set.
3. Frontend payments and attendance are written against legacy concepts that do not match their live company-scoped table columns.
4. Legacy orders, items, purchases, staff, followups, advances, dispatches, outlets and notes have no `company_id`, preventing safe company-level RLS without a deliberate migration or compatibility layer.
5. The current frontend's data loader requests legacy tables and does not yet use the newer quotation, sales order, work order, payroll, invoice, or accounting workflows.

## Migration principles

- Preserve every existing record.
- Do not rename, drop, or truncate tables as a first step.
- Map legacy identifiers and relationships before moving data.
- Decide whether to migrate legacy data into newer tables or maintain a temporary compatibility layer.
- Add company ownership to legacy records only after a verified ownership/backfill plan.
- Validate row counts, relationships, financial totals, and representative records before and after any migration.
- Keep rollback steps for every production migration.

## Next required work

Produce a complete field-level mapping for every legacy table, then propose a reversible migration plan. This document is an initial audit, not a final schema specification.
