# Supabase Function Privilege Audit

Audit date: 2026-12-03
Method: read-only catalog inspection of SECURITY DEFINER functions, configured search_path, and effective EXECUTE privileges.

## High-priority findings

| Function | SECURITY DEFINER | search_path | anon can execute | authenticated can execute | Finding |
|---|---:|---|---:|---:|---|
| `public.is_admin_user()` | yes | not set | yes | yes | Privileged function has no fixed search_path and is executable by anonymous users |
| `public.next_sf_id()` | yes | not set | yes | yes | Mutates the legacy `_meta` counter and is executable by anonymous users; no fixed search_path |
| `private.write_audit_log()` | yes | empty | yes | yes | Trigger function has broad EXECUTE ACL; review whether direct grants are needed, though trigger functions cannot be invoked as ordinary functions |
| `private.is_company_admin(uuid)` | yes | empty | no | yes | Company-scoped helper; fixed empty search_path |
| `private.is_company_member(uuid)` | yes | empty | no | yes | Company-scoped helper; fixed empty search_path |
| `private.next_number(uuid,text,text,int)` | yes | public, private | no | yes | Company membership is checked; use an empty search_path and schema-qualify references for defense in depth |
| `public.team_directory(uuid)` | yes | public, private | no | yes | Authenticated-only; inspect its data-return scope and replace search_path with empty plus qualified references where feasible |

## Recommended remediation order

1. Fix `user_roles` first. Its current ALL policy allows the authenticated user to update their own row as long as `user_id = auth.uid()`; that can let a user self-set `is_admin = true`. Replace it with separate safe SELECT and privileged write policies. Never allow users to update their own privileged role fields.
2. Revoke `EXECUTE` on `public.is_admin_user()` and `public.next_sf_id()` from `PUBLIC` and `anon` if unauthenticated use is not required. Then grant only to the roles and callers that need them. The legacy frontend should not depend on `next_sf_id()` after the move to company-scoped document numbering.
3. Set a safe fixed search_path for both functions (prefer `SET search_path = ''`) and schema-qualify every referenced object/function. Review the function bodies before deployment.
4. Review `private.next_number` and `public.team_directory` for a minimal search_path and verify all object references are qualified.
5. Preserve trigger behavior when adjusting EXECUTE grants for trigger functions. Test audit logging after any ACL changes.
6. Validate owner, admin, manager, staff, and anonymous behavior in a staging project before production rollout.

## Important distinction

The new company-scoped helper functions `private.is_company_member` and `private.is_company_admin` already use an empty search_path and are not executable by anon. This is a better pattern to retain. Do not broaden access to these helpers or expose private schema objects unnecessarily.

## Not changed

No function definition, function grant, schema object, RLS policy, or data was modified during this audit. Remediation is deliberately deferred until the complete caller inventory and a role-based test plan are ready.
