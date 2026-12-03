# Sakshyam System — Repair Handoff

## Purpose
This document is the working handoff for completing the repair of the Sakshyam Furniture factory/business management system. The goal is a dependable production system, not a cosmetic demo. Preserve all existing records and keep a tested rollback path.

## Confirmed project identity
- GitHub repository: https://github.com/swispokh-ctrl/sakshyam-systemm
- Current production branch at inspection: `main`
- Repair branch created: `repair/system-recovery`
- Current main commit inspected: `3f4d183a37c1abc860fc98a60c49882c140d5c3c`
- Frontend currently consists of a very large single `index.html` plus `vercel.json`.
- Vercel was retained from an earlier hosting attempt. Do not assume Vercel is the final hosting choice or deploy there automatically.

## Connected Supabase project
- Project ref: `tkpsrzlzgphnkvppkdke`
- Region: `ap-southeast-1`
- Project status at inspection: `ACTIVE_HEALTHY`
- Database engine: PostgreSQL 17
- The frontend's configured URL matches this project.
- Do not copy or expose any API keys or secrets into documentation, source control, or client-side code beyond the intended publishable/anon key.
- No Edge Functions were present at inspection.

## Work already completed directly in Supabase
The database initially had one Auth user (`swispokh@gmail.com`), one company (`Sakshyam Furniture`), but no `company_members` or `user_roles` row. This meant the newer company-aware schema had no owner membership.
A membership row was added for the existing Auth user with role `owner`, active=true, and the corresponding legacy `user_roles.is_admin` row was set true. The resulting row was read back and verified. No business records were created, modified, or deleted.

## Existing database
The database already has 64 public tables, including:
- Company and access: `companies`, `company_members`, `role_permissions`
- CRM and catalogue: `customers`, `customer_addresses`, `suppliers`, `product_categories`, `furniture_catalogue`
- Materials and purchasing: `materials`, `inventory_locations`, `stock_movements`, `purchase_orders`, `purchase_order_items`, `supplier_bills`, `supplier_bill_items`
- Sales: `quotations`, `quotation_items`, `sales_orders`, `sales_order_items`, `item_specifications`, `invoices`, `invoice_items`, `payments`, `payment_allocations`
- Production: `production_stages`, `work_orders`, `work_order_stages`, `work_assignments`, `work_order_materials`, `production_time_logs`
- HR: `employees`, `attendance`, `employee_advances`, `payroll_periods`, `payroll_entries`, `employee_leave_requests`, `employee_salary_history`
- Finance: `expenses`, `cash_accounts`, `cash_account_transactions`, `chart_of_accounts`, `journal_entries`, `journal_lines`, `tax_rates`
- Operations and supporting: `deliveries`, `documents`, `follow_ups`, `notifications`, `audit_logs`, integrations tables
- Older frontend tables remain too: `orders`, `items`, `staff`, `staff_pay`, `purchases`, `followups`, `production`, `advances`, `dispatches`, `outlets`, `notes`, `user_roles`, etc.

At inspection, almost all modern operational tables were empty. The older and newer models coexist. Do not create a parallel schema or delete either model before designing and testing a controlled migration/mapping strategy.

## Confirmed frontend defects
1. The raw HTML begins with malformed text before the doctype, and the Google Fonts stylesheet URL contains a typo (`fonts.googhleapis.com`). The root CSS selector also begins with an extra character (`:root{h`). Confirm the repository's actual bytes before changing these.
2. `serviceMachineNow()` contains an unclosed `_mw(...)` expression:
   ```js
   const{error}=await _mw(sb.from('machines').update({...}).eq('id',id);
   ```
   It needs the missing closing parenthesis after `.eq('id',id)`.
3. After applying that obvious correction in memory, a JavaScript parser check still reported another `missing ) after argument list`. Therefore there is at least one additional syntax issue to isolate. Do not claim the entire script parses until a real parser check passes.
4. Login handler has no try/catch/finally. Network/runtime exceptions can leave the button disabled.
5. Auth initialization invokes `onLogin()` from both `onAuthStateChange` and `getSession()`, without a single-flight guard. This can duplicate initial loads and Realtime subscriptions.
6. `loadAll()` converts timeouts into empty arrays for required tables and ignores query errors for several core tables. This can make a failed data load look like an empty business.
7. `subscribeAll()` has no guard against duplicate channels.
8. Team view is a placeholder linking to the Supabase dashboard; it does not provide in-app invitations, membership management, role assignment, or deactivation.
9. Legacy authorization is coarse. The UI checks only `user_roles.is_admin`; it does not use the newer company membership and per-module permissions consistently.
10. Some modules write only one basic row and are not yet connected to the full workflows (e.g. material stock ledger, work orders/stages, material issue/return, production time logs, payroll, payment allocation and accounting).

## Confirmed security issues to fix before adding staff accounts
- Several legacy tables have permissive `auth_all` policies with `USING (true)` and `WITH CHECK (true)`, often alongside other policies. This means any authenticated user can potentially read/write rows without company scoping.
- The `user_roles` policy named `users_own_row` allows a user to write their own row. Since the row includes `is_admin`, a user may be able to self-promote. Replace this with a server-controlled/owner-authorized role-management path.
- Supabase security advisor reported public/anon execution of `SECURITY DEFINER` functions `is_admin_user()` and `next_sf_id()`, and authenticated execution of `team_directory(uuid)`. Review exact intended access and revoke unnecessary grants. Pin a safe `search_path` on functions.
- Supabase Auth leaked-password protection was disabled at inspection; enable it in Auth security settings.
- Performance advisor reported multiple permissive policies on many legacy tables. Consolidate policies after verifying behavior.
- Never expose the Supabase service-role key in browser code. Use Edge Functions or a trusted server for Auth Admin actions such as inviting/creating users.

## Required target architecture and workflows
Build a modular, maintainable application using the existing Supabase database as the source of truth. Keep the UI usable on desktop and mobile, with clear loading, empty, success, validation and failure states. Use the Sakshyam brand direction: warm premium, restrained, clean, human; palette ink #1A1715, stone #6E655A, clay #A36A53, line #D6CDBF, paper #FAF7F1.

Minimum complete workflows:
1. Auth: sign in/out, forgot/reset password, safe invitation-only staff onboarding, session recovery, role-aware navigation, no self-signup unless deliberately enabled.
2. Company/team: owner/admin/manager/staff roles, invite user, accept invitation, activate/deactivate, role and module permission controls, audit every privileged change. The owner and Safal should have the intended full business access; do not grant access to an unverified email or create duplicate users.
3. CRM: customers, contacts/addresses, suppliers, follow-ups and communication history.
4. Catalogue/specifications: product categories, furniture catalogue, custom dimensions, wood/frame/upholstery/workshop specifications, swatches and attachments.
5. Quotations and orders: quote revisions/approval, convert quote to sales order, line items, advances, balance due, order status and delivery date, customer history.
6. Production: create work orders from confirmed sales orders; stage-based workflow (cutting, frame, webbing/foam, upholstery, finishing, QC, ready); assign employees; planned/actual dates; work logs; stage completion; QC/rework.
7. Materials/inventory: supplier purchase orders and receiving; stock ledger with receipts, issues, returns, adjustments and transfers; reserve/issue materials to work orders; low-stock alerts; valuation and movement history. Never edit a computed stock balance directly if ledger movements are the source of truth.
8. HR: employee profiles, attendance, leave, time logs, advances, salary history, payroll periods and payroll entries. Payroll and salary data must be owner/admin-only by default.
9. Finance: customer receipts, supplier payments, expense tracking, cash/bank accounts, payment allocation, invoice balances, tax settings and double-entry journal integrity. Prevent duplicate payment posting and keep immutable audit trails.
10. Dispatch/delivery: schedule, dispatch, proof of delivery, delivery status and outstanding balance.
11. Dashboard/reports: orders due/late, production bottlenecks, material shortages, sales/receivables, cash movement, payroll summary (privileged), employee output and productivity, audit/activity.
12. Documents: quotations, order confirmations, invoices, receipts and production/specification sheets with downloadable PDF/print views.

## Mandatory implementation and verification rules
- First run a real syntax/build check on every script and add automated tests. Fix all parse errors before UI work.
- Prefer modular files (or a framework) over a single 260KB inline script. Add a README with local setup, environment variables, backup/restore and deployment steps.
- Inspect every table's columns, foreign keys, constraints, triggers, RLS policies, grants and functions before writing migrations.
- Use migrations for schema changes; back up before any destructive migration. Do not delete legacy tables or records.
- Implement least-privilege RLS. Use `TO authenticated` plus explicit company membership predicates. Do not trust user-editable `user_metadata` for authorization. Do not use service-role credentials in browser code.
- All writes must validate input, surface server errors, avoid duplicate submissions and use database transactions/RPCs where multiple rows must change together.
- Use pagination and selected columns instead of unbounded `select('*')` for all tables.
- Test CRUD for every module, permissions as owner/admin/manager/staff, concurrent sessions, failed network, timeouts, empty states, Realtime updates, mobile layout and refresh/session restoration.
- Do not deploy until all checks pass. Vercel is only a leftover from a previous hosting experiment; compare practical hosting options and recommend one, but don't deploy without a confirmed decision.
- At the end, provide a concise list of completed changes, migration IDs, test results, deployment steps and anything still requiring a human credential/approval.

## Immediate next steps
1. Checkout `repair/system-recovery` and fetch the exact current `index.html` bytes.
2. Fix all syntax errors and run a parser/linter. Verify the HTML and CSS separately.
3. Add auth single-flight handling, reliable error recovery, load errors instead of silent empty arrays, and Realtime subscription cleanup.
4. Bootstrap verified owner membership (already done for the existing account) and design safe invitation-based membership onboarding for Safal.
5. Resolve RLS privilege escalation and broad legacy policies before inviting staff or exposing payroll/finance.
6. Build the frontend against the modern company-scoped schema in safe vertical slices, with end-to-end tests and no data loss.


## Repair progress — 2026-12-03

### Source changes committed
- Commit: `e30f7aa388a2f1aa607bfa492d4cbed4f88604f9`
- Branch: `repair/system-recovery`
- Corrected malformed document prefix to a valid HTML doctype.
- Corrected the Google Fonts stylesheet hostname.
- Removed the stray character after the opening `:root{` CSS selector.
- Closed the missing parenthesis in `serviceMachineNow()`.
- Verified the updated branch head and re-fetched the opening source lines from GitHub.

### Verification still required
- These are targeted source corrections, not a completed repair.
- The earlier parser check found another JavaScript syntax error after the machine-service expression was corrected. Isolate and fix that before claiming the application script parses.
- Run a real HTML/JavaScript syntax check, browser smoke test, and workflow tests before further functional claims.
- Production database records and schema were not changed in this source-code repair commit.
- `main` remains untouched.


## Repair progress — 2026-12-03 (continued)

### JavaScript syntax and authentication hardening
- Commit `d33b8284cb75b3a4f24503333186b354b494382f`: corrected the missing closing parenthesis in `markAllPresent()` (bulk attendance action).
- Commit `cf68024cbcb922cf6a0179c3f373394cc22fc752`: added a same-user login initialization guard, prevented duplicate Realtime channel creation, cleaned up the Realtime channel on explicit sign-out, and added try/catch/finally handling to the sign-in button so it is re-enabled after thrown errors.
- Re-fetched the current branch source and compiled the complete inline JavaScript with the JavaScript engine: **PASS**. This is a syntax check only; browser and end-to-end tests remain outstanding.

### Current Supabase security review (read-only)
- Security advisor still reports mutable search paths on `next_sf_id()`, `set_updated_at()`, and `is_admin_user()`.
- `is_admin_user()` and `next_sf_id()` are SECURITY DEFINER and executable by anon/authenticated roles according to the advisor. `team_directory(uuid)` is SECURITY DEFINER and executable by authenticated users; it does set a search_path and checks company membership in its body.
- The legacy `auth_all` policies on 13 legacy tables use `USING (true)` and `WITH CHECK (true)`. Other legacy read/write policies on many of those tables also use unconditional true predicates, so simply dropping `auth_all` would not secure them.
- `user_roles.users_own_row` is an ALL policy with `USING (user_id = auth.uid())` and `WITH CHECK (user_id = auth.uid())`. Because it permits users to update their own row, the `is_admin` field may be self-modifiable unless constrained elsewhere. This needs a carefully designed owner-only write policy.
- The security advisor also reports leaked-password protection disabled.
- No security policies, grants, functions, Auth settings, or business records were changed during this review. Do not apply blanket policy drops: legacy tables do not yet have a verified company-scoped replacement policy set, and changing access prematurely could lock out legitimate users or leave data exposed.

### Next actions
1. Inspect the full legacy-to-modern table mapping and company_id coverage.
2. Design and test a safe replacement RLS policy set before applying it.
3. Review function grants and set safe search_path values through a migration after confirming all callers.
4. Review Auth leaked-password protection setting with owner approval.
5. Run browser smoke tests and verify login, sign-out, attendance, CRUD, and Realtime workflows.


### Data loader error visibility
- Commit `77ee77f4b0678d57cc9eea5142004de155853a3e`: changed the legacy bulk loader to distinguish query failures/timeouts from valid empty datasets, collect core-table failures, and show a concise error toast while keeping optional table failures in diagnostics.
- Full inline JavaScript compilation passed immediately before commit. Browser verification is still required.
