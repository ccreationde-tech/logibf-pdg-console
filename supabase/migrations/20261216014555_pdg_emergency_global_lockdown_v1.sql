create table public.pdg_global_controls (
  id smallint primary key default 1 check (id = 1),
  emergency_lockdown boolean not null default false,
  lockdown_reason text check (lockdown_reason is null or char_length(lockdown_reason) <= 500),
  changed_by uuid references auth.users(id) on delete set null,
  changed_at timestamptz not null default now()
);
insert into public.pdg_global_controls(id,emergency_lockdown) values (1,false) on conflict (id) do nothing;
alter table public.pdg_global_controls enable row level security;
revoke all privileges on table public.pdg_global_controls from anon, authenticated, service_role;
grant select, insert, update on table public.pdg_global_controls to service_role;
