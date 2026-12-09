# Security Stage 1 (DRAFT, nothing applied)

Files: `sql/002_security_stage1_DRAFT.sql` (migration), `sql/002_security_stage1_VERIFY_DRAFT.sql` (checks + role tests).
Order of work: **1) Dashboard (A) -> 2) test migration on a Supabase branch -> 3) your approval -> 4) production.**

## A. Dashboard actions (not SQL)
Current state, read from the public Auth settings endpoint on 2026-12-10: `disable_signup=false`, `mailer_autoconfirm=true`, only the `email` provider enabled, anonymous sign-ins off. So anyone can create and use an account immediately.

1. Supabase Dashboard -> project `tkpsrzlzgphnkvppkdke` -> **Authentication** -> **Sign In / Providers** (older dashboards: Authentication -> Settings).
2. Under **User Signups**, turn **off** "Allow new users to sign up". Save. (Labels can differ slightly by dashboard version.)
3. Leave the **Email** provider enabled. Existing email/password logins are unaffected; this only blocks new self-registration.
4. Confirm "Allow anonymous sign-ins" is off (it already is).
5. Verify (read-only). On the app page, in the browser console: `fetch(SB_URL+'/auth/v1/settings',{headers:{apikey:SB_KEY}}).then(r=>r.json()).then(j=>j.disable_signup)` must print `true`. Then sign in with your normal account. Do not test by attempting a signup: if the toggle had not saved, that would create an account.
6. Adding people afterwards: Authentication -> Users -> **Add user** (or **Invite**). Admin-created users still work with signups disabled. Add them to the company with `add_company_member()` (after the migration) or in the SQL editor.
7. Not part of this stage, still open: Authentication -> Attack Protection -> leaked-password protection; consider turning "Confirm email" on once users are invited rather than self-registered.

## B. SQL draft summary
One transaction. Pre-flight aborts if there is no active owner, or legacy rows exist with more than one company. Post-checks abort (roll back everything) if: any `USING/WITH CHECK (true)` policy remains, anon still has table privileges, authenticated can still write `user_roles`, anon can still run a SECURITY DEFINER function, or any row in `companies`, `company_members` or `user_roles` changed (count and md5 compared with the pre-flight snapshot). Parser/syntax validation was not possible here; see section E.

## C. What each change does
| Change | Why / effect |
|---|---|
| Drop `users_own_row` on `user_roles`; add `user_roles_select_own`; revoke INSERT/UPDATE/DELETE from authenticated | Closes self-promotion. Users can only read their own row; the UI admin flag (`index.html:460`) keeps working. |
| `is_admin_user()` now reads `company_members` (owner/admin); pinned `search_path`; no anon | Admin can no longer be a writable flag. Existing owner stays admin. |
| Trigger `sync_user_roles` on `company_members` | Keeps `user_roles.is_admin` as a read-only mirror for the UI. Fires only on future changes; DELETE branch never inserts (avoids blocking user deletion). |
| Drop `members_insert/update/delete_admin`; revoke writes on `company_members`; add `set_member_role`, `add_company_member`, `set_member_active` | Today an admin can UPDATE their own membership to `owner`. RPCs: only owners grant/alter owner/admin; nobody changes their own role/status; last owner can't be demoted/deactivated. Dashboard/SQL editor (postgres) still works as break-glass. |
| `company_id` (NOT NULL, FK RESTRICT, index) on 10 legacy tables; backfill to the only company; BEFORE trigger fills it from the caller's single active membership and blocks changing it | Legacy tables had no company. App code needs no change (it never sends `company_id`). A user in 2+ companies must send `company_id` explicitly. |
| Policies: orders, items, outlets, dispatches, followups, production, notes -> any active member; advances, purchases -> owner/admin; staff -> members read, owner/admin write; staff_pay -> owner/admin of the staff member's company | Same `private.is_company_member/admin` helpers already used by the ERP tables. No `true` policies. |
| Drop `auth_all`, `rls_read_*`, `rls_write_*` on the 10 legacy tables + `materials`, `attendance`, `payments`; drop `_meta` policy | On the three ERP tables these OR-ed with, and defeated, `*_company_members` / `payments_admin_only`; those remain and now apply. `_meta` becomes definer-only. |
| `employees_admin_only` narrowed from `public` to `authenticated` | Same expression; no longer evaluated for anon. |
| `revoke all` on all public tables/sequences from anon; revoke TRUNCATE/REFERENCES/TRIGGER from authenticated | anon never needs table access (login is the Auth API). |
| `next_sf_id()`: no client EXECUTE, `search_path=public`; `set_updated_at()`: `search_path=''`, no anon | Unused anon-callable definer function removed; two lint warnings cleared. |

## D. Verification
See `sql/002_security_stage1_VERIFY_DRAFT.sql`: part A (pre-snapshot), part B (post-migration checks with expected results), part C (owner/admin/manager/staff/outsider/anon test matrix, branch only, always ROLLBACK).

## E. Risks, unresolved decisions, approvals needed
Approvals needed from you:
1. Do step A (signup off) first; confirm `auth.users` is still 1 row before migrating (verify A2).
2. Run on a Supabase **branch** first; production only after your explicit approval.
3. Closing direct writes on `company_members` changes how admins manage members (RPCs instead). Approve or ask me to split section 2 out.

Decisions I made that you may want different:
- `purchases` and `advances` are owner/admin only (like `supplier_bills`, `employee_advances`). A manager/staff user will see a permission banner on Purchases. Say if managers should have access.
- `manager` and `staff` have identical database rights (the unused `role_permissions` table is not enforced anywhere). Per-role module permissions are a later stage.
- FK `ON DELETE RESTRICT` for `company_id` (the ERP tables use CASCADE).

Known limits / risks:
- **Syntax is unverified by a parser.** I could not install one here (blocked) and there is no database to run it on. Reviewed by hand only; the branch test run is the real check.
- `REVOKE` only removes grants made by the role running it. If a grant was made by `supabase_admin`, the post-check `anon still holds table privileges` will abort the migration cleanly; then we run that part as the right role.
- I assumed trigger functions need no EXECUTE at fire time (so `private.set_company_id` has none granted). Test C2 (insert into `notes`) confirms it.
- Same-company consistency between legacy rows that reference each other (`orders.item`, `orders.worker`, `production.order`, `advances.staff`) is not enforced by FKs. Fine with one company; needs composite FKs before a second company is added.
- This stage does not fix the app/schema mismatch: after it, only Notes saves work end to end. Orders, Items, Staff etc. remain blocked by the column mismatch (next stage), and `attendance`/`payments` UPDATE still hits the `updated_at` trigger bug.
- Not covered: leaked-password protection, `team_directory()` exposing employee phone/email to every member, `index.html` innerHTML review, raw error messages in toasts.
