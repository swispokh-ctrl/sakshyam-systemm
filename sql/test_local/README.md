# Local test harness for the Security Stage 1 migration (scratch PostgreSQL only)

NOT for Supabase. Needs a local PostgreSQL 16 server on a unix socket. Paths are hard-coded to `/tmp/pgtest`, port `55432`; edit `SOCK`/`PORT` in `harness.py` if you use another location. `MIG=<path>` overrides the migration file.

1. `initdb`, start on `/tmp/pgtest` socket, create database `mig_base` and load `baseline.sql` (mock Supabase roles, `auth.uid()`, the production-like schema, existing policies, 1 owner / 1 company).
   `baseline_ns.sql` is the same without the superuser-only grant line, for a baseline owned by a non-superuser role (`ns_base`, run with `BASE=ns_base RUNNER=mrunner`).
2. `python3 harness.py baseline` - control group: the attacks succeed on the unmigrated DB.
3. `python3 harness.py main` - applies the migration, runs 382 role / escalation / hardening tests (`python3 harness.py nosalary` = variant without `staff.salary`).
4. `python3 preserve.py` - pre-existing members, roles, role_permissions and legacy rows (md5 before/after).
5. `python3 policy_audit.py` - policy, grant and function audit; `python3 sweep.py` - every table x every persona.
6. `python3 rollback_tests.py` - 19 pre-flight / mid-run / post-check failure scenarios (20 with `RUNNER` set); DB must be byte-identical after each.

All fixtures are mocks: see `docs/STAGE1_LOCAL_TEST_RESULTS.md` for assumptions and gaps.
