-- Run in the Supabase SQL editor. Only signed-in accounts can use these functions.
create table if not exists public.campaign_votes (
    reporter uuid not null references auth.users(id) on delete cascade,
    fingerprint text not null check (fingerprint ~ '^[a-f0-9]{64}$'),
    reported_at timestamptz not null default now(),
    primary key(reporter, fingerprint)
);
alter table public.campaign_votes enable row level security;
revoke all on public.campaign_votes from anon, authenticated, public;
create index if not exists campaign_votes_recent on public.campaign_votes(reported_at);
create or replace function public.campaign_report(p_key text, p_remove boolean default false)
returns jsonb language plpgsql security definer set search_path='' as $$
declare actor uuid := auth.uid();
begin
  if actor is null or p_key is null or p_key !~ '^[a-f0-9]{64}$' then
    raise exception 'Invalid report';
  end if;
  perform pg_advisory_xact_lock(hashtext(actor::text));
  delete from public.campaign_votes where reported_at < now()-interval '30 days';
  if p_remove then
    delete from public.campaign_votes where reporter=actor and fingerprint=p_key;
  else
    if (select count(*) from public.campaign_votes where reporter=actor and reported_at > now()-interval '1 day' and fingerprint<>p_key) >= 30 then
      raise exception 'Daily report limit reached';
    end if;
    insert into public.campaign_votes(reporter,fingerprint) values(actor,p_key)
      on conflict (reporter,fingerprint) do update set reported_at=now();
  end if;
  return jsonb_build_object('accepted',true);
end $$;
create or replace function public.campaign_feed() returns jsonb
language sql stable security definer set search_path='' as $$
  select coalesce(jsonb_object_agg(fingerprint,n),'{}'::jsonb) from (
    select fingerprint,count(*) as n from public.campaign_votes
    where auth.uid() is not null and reported_at > now()-interval '30 days'
    group by fingerprint having count(*)>=2 order by max(reported_at) desc limit 2000
  ) as recent;
$$;
revoke all on function public.campaign_report(text,boolean),public.campaign_feed() from public,anon;
grant execute on function public.campaign_report(text,boolean),public.campaign_feed() to authenticated;
