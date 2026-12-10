# Security Stage 1 - local test results (disposable PostgreSQL 16.15, no Supabase connection)

Migration under test: `sql/002_security_stage1_DRAFT.sql` (see commit in the final report). Executed unmodified, in one transaction, by `psql -v ON_ERROR_STOP=1`. Every number below was produced by the scripts in `sql/test_local/`.

| Suite | Result |
|---|---|
| Control group (unmigrated mock): outsider self-promotes in `user_roles`, writes `payments`/`notes`, admin promotes self to owner | 5/5 attacks succeed, so the harness detects the original holes |
| Migration + verification SQL file (Part A/B), parsed and executed | 0 errors; all expected values matched (44-row policy map, 18 modules / 6 sensitive, owner index + 4 triggers, authority tables SELECT-only) |
| Role / escalation suite, migration run as superuser | 297/297: anon 27, outsider 25, staff-no-grants 45, manager-no-grants 45, Safal/admin 52, owner guards 28, granular grants 49, cross-company 13, audit 5, setup 8 |
| Same suite, migration run by a NON-superuser owner role | 297/297 |
| Preservation (extra members, inactive member, role_permissions rows, 13 legacy tables with data) | counts + md5 of every pre-existing row identical before/after; `company_id` backfilled on all legacy rows; pre-existing role defaults honoured; 9/9 |
| Policy / grant audit | RLS on every public table; 44/44 mapped tables have exactly 4 correct module policies; unmapped tables have exactly the intended policies; 0 literal-true, 0 NULL-expression, 0 non-`authenticated`, 0 `auth_all`/`rls_*`, 0 bare-membership policies; anon 0 table grants; no TRUNCATE/REFERENCES/TRIGGER; no anon-executable or unpinned SECURITY DEFINER function in `public` |
| Table x persona sweep (66 tables; anon / outsider / staff / manager with no grants / Safal / owner, rows seeded in 57 tables) | no read leak, no insert/update/delete possible for no-grant personas; Safal and owner see every seeded row |
| Rollback: 4 pre-flight, 3 mid-run, 8 post-check failure scenarios (6 post-checks forced via event triggers) | 15/15 aborted with the intended message; `pg_dump` identical before/after; no new objects left behind |
| Idempotence (re-run on a clean migrated DB) | passes after a fix (see below) |

## Defects found
1. **Not re-runnable (real, fixed):** `create policy user_roles_select_own` had no preceding `drop policy if exists`, so a second run failed. Added. Runs 2 and 3 now succeed with identical policy count (198) and unchanged protected rows. A failed first run was never affected (full rollback).
2. Four early test failures were mistakes in my harness, not the migration: wrong expected mirror value for the company-B owner; a `staff_pay` row seeded inside a rolled-back test; `pg_dump` 16.15 emits random `\restrict` tokens that made every before/after diff differ; an event-trigger injection ran before the function existed. Fixed in the harness; nothing in the migration was relaxed to pass a test.

## Unresolved issues / observations (not fixed, need your decision or later work)
- Granting a user the `staff` module lets them read `staff.salary` (tested: returns 50000). Known and documented; needs salary moved to `staff_pay`.
- Any active member, even with zero permissions, can read the `companies` row (legal name, PAN number, phone, email, address) via the existing `companies_member_select`. Pre-existing, unchanged.
- Any active member can read the `permission_modules` catalog (labels only).
- `user_roles.is_admin` / `is_admin_user()` mean "owner/admin of ANY company" (tested: the owner of company B gets `is_admin = true`). Fine for one company; RLS itself is per company. Revisit before a second tenant.
- The platform role can delete the owner row (cascade path is deliberately not blocked); the guard only stops demotion, deactivation and re-pointing. Ownership transfer is a platform-admin operation.
- If any table in `public` is owned by a role other than the one running the migration, the blanket `REVOKE` aborts with "permission denied for table X" and everything rolls back (tested). Before production, list tables not owned by the migration role.
- Same-company consistency between legacy rows that reference each other is not enforced (unchanged from the draft).

## Mock assumptions / what this does NOT prove
- Baseline reconstructed from read-only audit evidence, not a production dump. Legacy table columns/types come from the app's save payloads; 30 ERP tables are generic (`id, company_id, label`); `employees` has only the `team_directory` columns. Production `updated_at` triggers (known `attendance`/`payments` bug), sequences' real grants, views, storage/realtime/vault/graphql schemas, publications and `supabase_admin`-owned objects are not mocked.
- `auth.uid()` is a mock reading `request.jwt.claims`; personas are simulated with `set local role` plus that setting, not through PostgREST, GoTrue or real JWTs.
- Supabase's real `postgres` role differs from a plain non-superuser owner; the non-superuser run is the closest local approximation.
- Part C of `002_security_stage1_VERIFY_DRAFT.sql` is a commented manual script. Its scenarios were executed through `harness.py` equivalents, not by running that file's comments.
- The front end (`index.html`) was not run against the migrated schema; most app saves still fail on the pre-existing schema mismatch.
- No concurrency, load or large-table performance testing (`has_permission` is called per row).
- The Supabase branch test remains the authoritative final check.
