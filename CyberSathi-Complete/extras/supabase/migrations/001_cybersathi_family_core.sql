-- CyberSathi family-alert MVP schema.
-- Raw SMS content, sender labels, OTPs and full URLs are deliberately absent.

create extension if not exists pgcrypto;

create table if not exists public.family_connections (
  id uuid primary key default gen_random_uuid(),
  protected_user_id uuid not null references auth.users(id) on delete cascade,
  family_user_id uuid references auth.users(id) on delete cascade,
  status text not null default 'pending'
    check (status in ('pending', 'accepted_by_family', 'active', 'revoked')),
  created_at timestamptz not null default now(),
  accepted_at timestamptz,
  approved_at timestamptz,
  revoked_at timestamptz,
  constraint family_connection_not_self check (family_user_id is null or protected_user_id <> family_user_id)
);
create index if not exists family_connections_protected_idx on public.family_connections(protected_user_id, status);
create index if not exists family_connections_family_idx on public.family_connections(family_user_id, status);

-- Invite hashes are isolated from client-readable tables. The raw invite code is returned once only.
create table if not exists public.family_invites (
  id uuid primary key default gen_random_uuid(),
  connection_id uuid not null unique references public.family_connections(id) on delete cascade,
  code_hash text not null unique,
  expires_at timestamptz not null,
  used_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.security_events (
  id uuid primary key,
  owner_id uuid not null references auth.users(id) on delete cascade,
  severity text not null check (severity in ('high', 'known_threat')),
  category text not null check (category in ('BANK', 'GOVERNMENT', 'CREDENTIAL', 'REWARD', 'OTHER')),
  source text not null default 'SMS' check (source in ('SMS')),
  created_at timestamptz not null default now()
);
create index if not exists security_events_owner_created_idx on public.security_events(owner_id, created_at desc);

create table if not exists public.family_alerts (
  event_id uuid not null references public.security_events(id) on delete cascade,
  recipient_id uuid not null references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending', 'acknowledged')),
  created_at timestamptz not null default now(),
  acknowledged_at timestamptz,
  primary key (event_id, recipient_id)
);
create index if not exists family_alerts_recipient_idx on public.family_alerts(recipient_id, created_at desc);

alter table public.family_connections enable row level security;
alter table public.family_invites enable row level security;
alter table public.security_events enable row level security;
alter table public.family_alerts enable row level security;

-- Authenticated users can read only their own relationship rows or active links they belong to.
drop policy if exists family_connections_read_participant on public.family_connections;
create policy family_connections_read_participant
  on public.family_connections for select to authenticated
  using (auth.uid() = protected_user_id or auth.uid() = family_user_id);

-- Invite hashes must never be exposed to end users. Edge Functions use service_role.
revoke all on public.family_invites from public, anon, authenticated;
grant all on public.family_connections, public.family_invites, public.security_events, public.family_alerts to service_role;

-- An owner can see their events; a linked family member can see events only while the link is active.
drop policy if exists security_events_read_owner_or_active_family on public.security_events;
create policy security_events_read_owner_or_active_family
  on public.security_events for select to authenticated
  using (
    owner_id = auth.uid()
    or exists (
      select 1 from public.family_connections c
      where c.protected_user_id = security_events.owner_id
        and c.family_user_id = auth.uid()
        and c.status = 'active'
    )
  );

-- Each recipient sees their alert; the protected owner may also see delivery/ack state.
drop policy if exists family_alerts_read_recipient_or_owner on public.family_alerts;
create policy family_alerts_read_recipient_or_owner
  on public.family_alerts for select to authenticated
  using (
    recipient_id = auth.uid()
    or exists (
      select 1 from public.security_events e
      where e.id = family_alerts.event_id and e.owner_id = auth.uid()
    )
  );

-- All writes go through authenticated Edge Functions using a server-only service role key.
revoke insert, update, delete on public.family_connections from anon, authenticated;
revoke insert, update, delete on public.security_events from anon, authenticated;
revoke insert, update, delete on public.family_alerts from anon, authenticated;
grant select on public.family_connections, public.security_events, public.family_alerts to authenticated;

-- Enable Realtime refreshes in the family dashboard where the publication exists.
do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    begin alter publication supabase_realtime add table public.family_connections; exception when duplicate_object then null; end;
    begin alter publication supabase_realtime add table public.security_events; exception when duplicate_object then null; end;
    begin alter publication supabase_realtime add table public.family_alerts; exception when duplicate_object then null; end;
  end if;
end $$;
