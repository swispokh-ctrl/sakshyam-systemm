# Sakshyam Factory Management - Audit & Implementation Log
Repo swispokh-ctrl/sakshyam-systemm (review branch: review/audit-stage2-20261210). Supabase project tkpsrzlzgphnkvppkdke. Updated 2026-12-10.

## Recovery status
- Login stuck on "Signing in..." : ROOT CAUSE `_mw` declared inside loadAll() only -> ReferenceError. Fixed 5fca31a (live). Live email-and-password login verified using a Gmail address (not Google OAuth). Console/network capture: no errors seen.
- Also fixed: corrupted DOCTYPE, 2 missing `)` (script did not parse on live), escHtml/esc hardening, toast textContent, button reset after login.

## Issue register (severity / where / cause / fix / verification)
| # | Sev | Area | Finding | Proposed fix | Verify |
|---|-----|------|---------|--------------|--------|
| 1 | CRIT | app vs DB | 20 of 23 write sites write columns that do not exist (e.g. outlets.location/manager/status; orders.customer_name/order_no/total_amount...) or tables that do not exist (machines, routines, routine_logs). Only notes + followup-done match. Add Outlet cannot succeed. | DECISION NEEDED: (A) additive migration so DB fits app (draft: sql/001_align_schema_to_app_DRAFT.sql) or (B) rewrite app to deployed uuid-FK schema. Rec: A (tables empty, app is source of truth). | run every Save in UI; script compares payload keys to information_schema |
| 2 | CRIT | RLS user_roles | policy ALL on own row: any signed-in user can set own is_admin=true, then read staff_pay (payroll). | split policies: SELECT own row; INSERT/UPDATE/DELETE admin-only (or service role) | attempt self-promotion with a 2nd test user |
| 3 | HIGH | RLS all app tables | `ALL ... authenticated USING true` (plus duplicate policies). Any authenticated account, incl. self-signup if enabled, can read/write all business data. | restrict to allow-listed users (user_roles) / company members; drop duplicate policies; confirm Auth signups disabled | 2nd non-allowlisted user gets 0 rows/denied |
| 4 | HIGH | function next_sf_id | SECURITY DEFINER, executable by anon, increments _meta counter -> unauthenticated tampering. | REVOKE EXECUTE FROM anon, public; fixed search_path | anon rpc call returns 401/permission denied |
| 5 | MED | functions | is_admin_user & next_sf_id have mutable search_path; is_admin_user anon-callable. | ALTER FUNCTION ... SET search_path = public; revoke anon | advisor re-run |
| 6 | MED | ERP-schema tables | attendance, materials, payments, expenses use a different company_id/NOT NULL schema than app (company_id, employee_id required). | decide with #1; app has no company concept | per-module save test |
| 7 | MED | Auth | leaked-password protection off (dashboard setting). Login is email+password using a Gmail address; Google OAuth is not used or requested. | review leaked-password protection setting; no OAuth change needed | settings check |
| 8 | MED | XSS | esc() applied to text fields (8ece508). 536 template interpolations NOT hand-reviewed. | full review pass; add lint rule | outstanding |
| 9 | LOW | app | modules routines/machines/calendar depend on missing tables; loadAll swallows errors ("table not set up yet"). | covered by #1 | - |
| 10 | LOW | process | no automated tests/CI; single 1.7k-line HTML file. | add syntax check + smoke test script | - |

## Not yet audited
Every nav route functionally, dashboard calculations, mobile layout, remaining 49 non-app public tables (ERP schema, mostly empty), realtime subscriptions.

## Tests actually run
node --check (pass). _mw unit behaviour (pass-through, 8s timeout). Live login (pass). Read-only DB inspection (policies, functions, columns). NO save/Add Outlet test yet (blocked by #1).
