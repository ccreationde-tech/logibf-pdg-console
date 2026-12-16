create table public.pdg_trusted_collaborators (
  id uuid primary key default gen_random_uuid(),
  pdg_user_id uuid not null references auth.users(id) on delete cascade,
  invited_email text not null,
  display_name text,
  allowed_modules jsonb not null default '[]'::jsonb,
  invitation_token_hash text not null unique,
  invited_by uuid not null references auth.users(id),
  accepted_by uuid references auth.users(id),
  accepted_at timestamptz,
  expires_at timestamptz not null,
  revoked_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint pdg_trusted_collaborators_email_lower check (invited_email = lower(trim(invited_email))),
  constraint pdg_trusted_collaborators_modules_array check (jsonb_typeof(allowed_modules) = 'array')
);
create index pdg_trusted_collaborators_accepted_by_idx on public.pdg_trusted_collaborators(accepted_by);
create index pdg_trusted_collaborators_active_idx on public.pdg_trusted_collaborators(pdg_user_id, accepted_by) where revoked_at is null;
create index pdg_trusted_collaborators_invited_by_idx on public.pdg_trusted_collaborators(invited_by);
create index pdg_trusted_collaborators_pdg_created_idx on public.pdg_trusted_collaborators(pdg_user_id, created_at desc);
create unique index pdg_trusted_collaborators_pending_email_unique on public.pdg_trusted_collaborators(pdg_user_id, invited_email) where accepted_at is null and revoked_at is null;

create table public.pdg_invitation_accept_attempts (
  user_id uuid primary key references auth.users(id) on delete cascade,
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0,
  updated_at timestamptz not null default now()
);
alter table public.pdg_trusted_collaborators enable row level security;
alter table public.pdg_invitation_accept_attempts enable row level security;
revoke all on table public.pdg_trusted_collaborators from anon, authenticated;
revoke all on table public.pdg_invitation_accept_attempts from anon, authenticated;
grant all on table public.pdg_trusted_collaborators to service_role;
grant all on table public.pdg_invitation_accept_attempts to service_role;
