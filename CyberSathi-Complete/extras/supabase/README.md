# Supabase setup

Run from the repository root after installing the Supabase CLI:

```bash
supabase login
supabase link --project-ref YOUR_PROJECT_REF
supabase db push
supabase functions deploy create-family-invite
supabase functions deploy accept-family-invite
supabase functions deploy approve-family-connection
supabase functions deploy revoke-family-connection
supabase functions deploy submit-event
supabase functions deploy acknowledge-alert
```

Required server environment values: `SUPABASE_URL`, `SUPABASE_ANON_KEY` and `SUPABASE_SERVICE_ROLE_KEY`. Supabase normally supplies project variables in Edge Functions; set/update them through Supabase project/function secrets if your deployment environment does not. The service-role key is server-only.

All Edge Functions require a valid Supabase Auth access token (`verify_jwt = true`). They use server-side service access only after validating the caller and checking user ownership/participation. Keep all direct client writes revoked; clients may read only RLS-filtered tables.

The invitation code is random, returned once and stored as a SHA-256 hash with a 15-minute expiry. Family pairing flow: pending → accepted_by_family → active. A protected user approves after the invited family member accepts. Either participant can revoke an active connection.
