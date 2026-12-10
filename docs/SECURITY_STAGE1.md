# Security Stage 1 (DRAFT, nothing applied)

Files: `sql/002_security_stage1_DRAFT.sql` (migration), `sql/002_security_stage1_VERIFY_DRAFT.sql` (checks + role tests). Revision 2 adds the Owner / Safal / per-user permission model (section F).
Order of work: **1) Dashboard (A) -> 2) test migration on a Supabase branch -> 3) your approval -> 4) production.**

## A. Dashboard actions (not SQL)
Current state, read from the public Auth settings endpoint on 2026-12-10: `disable_signup=false`, `mailer_autoconfirm=true`, only the `email` provider enabled, anonymous sign-ins off. So anyone can create and use an account immediately.

1. Supabase Dashboard -> project `tkpsrzlzgphnkvppkdke` -> **Authentication** -> **Sign In / Providers** (older dashboards: Authentication -> Settings).
2. Under **User Signups**, turn **off** "Allow new users to sign up". Save. (Labels can differ slightly by dashboard version.)
3. Leave the **Email** provider enabled. Existing email/password logins are unaffected; this only blocks new self-registration.
4. Confirm "Allow anonymous sign-ins" is off (it already is).
5. Verify (read-only). On the app page, in the browser console: `fetch(SB_URL+'/auth/v1/settings',{headers:{apikey:SB_KEY}}).then(r=>r.json()).then(j=>j.disable_signup)` must print `true`. Then sign in with your normal account. Do not test by attempting a signup: if the toggle had not saved, that would create an account.
6. Adding people afterwards: Authentication -> Users -> **Add user** (or **Invite**). Admin-created users still work with signups disabled. After the migration, the owner adds them to the company with `add_company_member()` (section F); no one else can.
7. Not part of this stage, still open: Authentication -> Attack Protection -> leaked-password protection; consider turning "Confirm email" on once users are invited rather than self-registered.

## F. Authority model (confirmed by the business owner)
| Person | `company_members.role` | Access |
|---|---|---|
| Owner (you) | `owner` (exactly one, enforced by a unique index) | Everything, including inviting users and granting, customising or revoking permissions. The owner row cannot be demoted, deactivated or re-pointed by anyone: a trigger blocks it even for platform SQL. |
| Safal | `admin` | Every data module incl. payroll and finances (all `is_company_admin` policies, all module permissions implicitly true). **Cannot** add or remove members, change roles or permissions, or touch the owner. |
| Other users | `manager` / `staff` | **Nothing by default.** Module-level view/create/update/delete grants set by the owner, per user (override) or per role (default). |

Rules enforced in the database, not the UI:
- Only the active owner can call `add_company_member`, `set_member_role`, `set_member_active`, `set_member_permission`, `clear_member_permission`, `set_role_permission`. Admins get "only the company owner may do this".
- Nobody (owner included) can change their own role, active status or permissions; the owner role can never be assigned through an RPC; the owner cannot be changed.
- Clients cannot write `user_roles`, `company_members`, `role_permissions`, `member_permissions` or `permission_modules` at all (no policy, no grant). `user_roles.is_admin` is only a read-only mirror.
- Changing someone's role deletes their per-user overrides (least privilege). Deactivating a user removes all access at once.
- Every change is recorded in the existing `audit_logs` table (triggers on `company_members`, `member_permissions`, `role_permissions`), including who made it.

How permissions resolve for manager/staff, per module and action: **per-user row (if any, even all-false) -> else role default row in `role_permissions` -> else deny**. 18 modules, matching the app's module keys (`permission_modules`; 6 flagged sensitive: purchases, staff, advances, payments, expenses, staff_pay). The existing, empty `role_permissions` table is reused for role defaults; `member_permissions` is the only new authority table. The app can call `my_permissions(company_id)` to hide modules a user cannot open.

Onboarding a person: Dashboard -> Authentication -> Users -> Add/Invite; then as owner: `select add_company_member('<company>','<new user uuid>','admin')` for Safal, or `'staff'`/`'manager'` for others followed by `set_member_permission(...)` per module. These are SQL-editor/RPC calls today; a small owner-only "Team and permissions" screen in the app is a later stage.

## B. SQL draft summary
One transaction. Pre-flight aborts if: no active owner, more than one owner, `authenticated` cannot use schema `private`, legacy rows exist with more than one company, or any table in `public`/`private` is not owned by (or inheritable from) the migration role (clear error naming the tables). Post-checks abort (roll back everything) if: any `companies`/`company_members`/`user_roles`/`role_permissions` row changed (counts and md5); a company lacks exactly one active owner; a `true` policy exists; a mapped table does not have exactly its 4 module policies; any policy outside `notifications` still relies on bare membership; the owner DELETE/TRUNCATE guards are missing or disabled; `decommission_company` is client-executable; `staff.salary` still holds a value; `companies_member_select` exists or `company_profile` privileges are wrong; `anon` holds a table grant or can run a SECURITY DEFINER function in `public`; `authenticated` can write any authority table; the RPC/helper execute rights are wrong. No table is dropped or recreated. New objects only: `permission_modules`, `member_permissions`, `staff_salary`, owner index, guard triggers, helper/RPC functions, `company_id` columns on 10 legacy tables.

## C. What each change does
| Change | Why / effect |
|---|---|
| Drop `users_own_row` on `user_roles`; add `user_roles_select_own`; revoke writes | Closes self-promotion. Users can only read their own row. |
| `is_admin_user()` reads `company_members` (owner/admin); pinned `search_path`; no anon | Admin is no longer a writable flag. Existing owner stays admin. |
| Trigger `sync_user_roles` | Keeps `user_roles.is_admin` as a read-only mirror for the UI. Fires only on future changes; the DELETE branch never inserts. |
| Drop `members_insert/update/delete_admin`; revoke writes on `company_members` | Today an admin can update their own row to `owner`. Direct writes are closed. |
| Unique index `company_members_one_owner`; trigger `guard_owner_membership` (UPDATE **and DELETE**); statement trigger `guard_membership_truncate` | Sole owner; owner row cannot be changed, demoted, deactivated or deleted: not directly, not through `ON DELETE CASCADE` from `companies` or `auth.users`, not by MERGE, and `company_members` cannot be TRUNCATEd (incl. `TRUNCATE ... CASCADE`). A platform operator can still disable the trigger on purpose (documented ownership-transfer path). |
| `private.decommission_company(company, 'DECOMMISSION <id>')` (platform only, no client execute) | The one supported way to retire a whole company so no unremovable orphan exists: removes legacy rows (their FK is RESTRICT), then the company and its cascades. Audit triggers are disabled inside it and restored; any failure rolls back everything. Not an app feature. |
| `staff_salary` table (module `staff_pay`), `route_staff_salary` trigger, `staff.salary` forced NULL | Salary is no longer part of the `staff` module. Existing salaries are moved (not lost). A write carrying a salary needs `staff_pay` create/update, else error. Tested against `select`, `*`, `to_jsonb`, joins, `team_directory`, views, RPCs. |
| `companies`: `companies_member_select` dropped; `companies_admin_select` (owner/admin) kept `companies_admin_update`; new `company_profile(company)` returns id, name, currency, timezone to active members | PAN / legal name / phone / email / address are admin-only. The app does not read `companies` at all; members need only the display fields. |
| `private.assert_owner()` + six owner-only RPCs + `my_permissions()` | The only way to change membership or permissions; self-changes blocked. |
| New `permission_modules` (catalog) and `member_permissions` (per-user overrides); `role_permissions` reused for role defaults, writes via RPC only; admin keeps read | Granular module-level control without a new role system. |
| `private.has_permission(company, module, action)` | One resolver used by every policy: owner/admin true; else override -> role default -> deny; inactive/non-member false. |
| Audit triggers on `company_members`, `member_permissions`, `role_permissions` | Reuses `write_audit_log`; records who changed access. |
| `company_id` (NOT NULL, FK RESTRICT, index, auto-fill trigger) on 10 legacy tables | Additive; backfilled to the single company; no app change needed. |
| Module policies (select/insert/update/delete) on 45 tables: 10 legacy, `materials`/`attendance`/`payments`, 30 ERP tables (ops and finance), `staff_salary`, plus `staff_pay` via its staff row | Replaces ALL old policies on them (incl. `auth_all`, `rls_*`, bare-membership). Mapping is the `_stage1_map` table in section 4. |
| `documents` -> admin only; `team_directory()` -> requires `staff` view | Both were open to any member and have no module. |
| Left as is (already admin-only): cash accounts, chart of accounts, journals, tax rates, payroll tables, salary history, `employees`, external links, sync runs | Accounting/payroll ERP stays owner/admin; legacy `staff_pay` is grantable via module `staff_pay`. |
| `employees_admin_only` TO public -> authenticated; drop `_meta` policy | Same expression; no anon evaluation. |
| anon: revoke all table/sequence access; authenticated: no TRUNCATE/REFERENCES/TRIGGER and no writes on authority tables | anon never needs tables (login is the Auth API). |
| `next_sf_id()` no client EXECUTE; `set_updated_at()` pinned, no anon | Unused anon-callable definer function removed; search_path fixed. |

## D. Verification
`sql/002_security_stage1_VERIFY_DRAFT.sql`: A (pre-snapshot incl. one-owner check), B (post-migration checks with expected results, incl. 45-table policy map, authority objects), C (owner / admin(Safal) / staff-with-no-grants / staff-after-grants / manager / outsider / anon / cross-company tests incl. every escalation attempt and the platform-role owner guard), C9 app smoke. Part C runs only on a Supabase branch, inside a rolled-back transaction.

## E. Risks, unresolved decisions, approvals needed
Approvals needed from you:
1. Do step A (signup off) first; confirm `auth.users` is still 1 row before migrating (verify A2).
2. Run on a Supabase **branch** first; production only after your explicit approval.
3. Closing direct writes on `company_members` and moving all member management to owner-only RPCs. Approve, or ask me to split section 2 out.
4. Default-deny for manager/staff: the moment they are invited they see **nothing** until you grant modules. Intended; confirm.

Decisions for you (current draft choice in bold):
- Who may manage members/permissions: **owner only** (as you said). If you later want Safal to manage manager/staff accounts, it is a small change to the RPC gate (never owner/admin accounts).
- Accounting and payroll ERP tables (journals, cash accounts, payroll runs, salary history, `employees`): **owner/admin only, not grantable**. The legacy `staff_pay`, `advances`, `expenses`, `payments`, `purchases` modules **are** grantable.
- `ON DELETE RESTRICT` for the new `company_id` vs CASCADE on ERP tables: **RESTRICT**.

Known limits / risks:
- **Syntax is unverified by a parser.** Reviewed by hand and with balance checks only. Local PostgreSQL 16 server binaries exist in this workspace, so I can run the whole file against a throwaway local database with stubbed `auth`/roles (nothing near Supabase) if you approve; the Supabase branch run is still the real test.
- **App impact of salary separation:** the app still reads/writes `staff.salary`. After the migration the staff screen shows a blank salary (and a zero payroll sum) until the app reads `staff_salary`; admin saves still succeed (routed), a `staff`-only user who types a salary gets an error. A later app stage must read `staff_salary`. Clearing a salary by saving blank does not delete the `staff_salary` row (a NULL write is ignored).
- **Owner removal:** owner deletion is blocked on every ordinary path. Retiring a company = `private.decommission_company()` as a platform operator. Ownership transfer is still manual (disable `guard_owner_membership`, change, re-enable); `DROP TABLE`/`ALTER TABLE ... DISABLE TRIGGER` by a table owner cannot be prevented by any trigger.
- Production pre-flight: run `sql/002_security_stage1_PREFLIGHT_READONLY.sql` (read-only transaction) as the migration role BEFORE considering the migration; P02/P04/P16/P17 must return no rows. It does not execute the migration.
- A user granted a module sees every row of that module in the company (no row-level ownership). Not requested; flag if needed.
- `REVOKE` only removes grants made by the role running it. If a grant came from `supabase_admin`, the anon post-check aborts cleanly and that part is rerun as the right role.
- Trigger functions are assumed to need no EXECUTE (`private.set_company_id`, `guard_owner_membership`); test C3 (notes insert) confirms.
- Same-company consistency between legacy rows that reference each other is not enforced (fine with one company; needs composite FKs before adding a second).
- App/schema mismatch is untouched: after this stage only Notes saves work end to end. The `attendance`/`payments` `updated_at` trigger bug is separate.
- `private.write_audit_log()` is executable by `anon` but anon has no USAGE on schema `private`, so it is unreachable; left alone.
- Not covered: leaked-password protection, `innerHTML` review, raw database errors in toasts, owner-only "Team and permissions" screen in the app.
