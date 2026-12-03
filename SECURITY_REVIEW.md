# Sakshyam Supabase security review

**Project:** `tkpsrzlzgphnkvppkdke`  
**Date:** 2026-12-03  
**Method:** Read-only Supabase advisor and catalog inspection.  
**Changes applied:** None.

## Critical findings

### 1. Legacy tables are not company-isolated

The following legacy tables have permissive `auth_all` policies with `USING (true)` and `WITH CHECK (true)` for authenticated users:

- advances
- attendance
- dispatches
- followups
- items
- materials
- notes
- orders
- outlets
- payments
- production
- purchases
- staff

Many also have additional read/write policies that are themselves unconditional (`true`). Removing only `auth_all` would therefore not solve the exposure.

Several of these legacy tables have no `company_id`, so company-level access cannot be enforced until ownership and data mapping are designed.

### 2. Self-modifiable administrator flag

Policy `user_roles.users_own_row` is an ALL policy with:
- `USING (user_id = auth.uid())`
- `WITH CHECK (user_id = auth.uid())`

The policy permits a user to update their own row, including potentially the `is_admin` flag. Replace this with self-read access and a separate owner-authorized write path after confirming all application dependencies.

### 3. SECURITY DEFINER functions and grants

Advisor findings:
- `public.is_admin_user()`: SECURITY DEFINER, mutable search_path, executable by anon and authenticated.
- `public.next_sf_id()`: SECURITY DEFINER, mutable search_path, executable by anon and authenticated.
- `public.team_directory(uuid)`: SECURITY DEFINER, executable by authenticated. Its definition sets `search_path = public, private` and checks company membership.

Function definitions inspected:
- `is_admin_user()` reads the current user's `user_roles.is_admin`.
- `next_sf_id()` updates a counter in `_meta`.
- `set_updated_at()` is a trigger function with mutable search_path.

Review intended callers before revoking grants. Set a safe, explicit search_path for functions that need one and schema-qualify referenced objects.

## Additional advisor findings

- Leaked-password protection is disabled in Supabase Auth.
- Performance advisor reports 48 multiple-permissive-policy findings.
- Performance advisor reports 15 unindexed foreign keys.
- Performance advisor reports a policy init-plan issue on `user_roles`.
- Private `doc_counters` has RLS enabled but no policies; confirm intended access path.

## Safe remediation sequence

1. Map legacy records to the Sakshyam company and identify every table's company ownership.
2. Design replacement RLS policies and verify read/write behavior using owner, admin, manager, staff, and unauthenticated test identities.
3. Remove broad legacy policies only in the same reviewed migration that installs tested replacements.
4. Replace `user_roles` self-write access with owner-controlled role management.
5. Review function callers, then pin search_path and narrow EXECUTE grants.
6. Enable leaked-password protection after confirming auth settings and expected user experience.
7. Re-run security and performance advisors and record the before/after results.

## Explicit safety rule

Do not apply blanket policy drops or broad grants changes. Do not risk locking out the owner or staff. No policies, grants, functions, Auth settings, or business records were changed during this review.
