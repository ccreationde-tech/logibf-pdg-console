create table public.pdg_emergency_cases (
  id uuid primary key default gen_random_uuid(),
  emergency_code text not null unique,
  title text not null check (char_length(title) between 5 and 180),
  description text not null check (char_length(description) between 10 and 5000),
  emergency_type text not null check (emergency_type = any (array['SECURITE','FRAUDE','TECHNIQUE','DONNEES','SERVICE','AUTRE']::text[])),
  severity text not null check (severity = any (array['MOYENNE','HAUTE','CRITIQUE']::text[])),
  emergency_status text not null default 'OUVERTE' check (emergency_status = any (array['OUVERTE','PRISE_EN_CHARGE','MESURES_EN_COURS','RESOLUE','CLOTUREE']::text[])),
  assigned_to uuid,
  response_note text,
  reported_by uuid references auth.users(id) on delete set null,
  resolved_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  resolved_at timestamptz
);
create index pdg_emergency_cases_reported_by_idx on public.pdg_emergency_cases(reported_by);
create index pdg_emergency_cases_resolved_by_idx on public.pdg_emergency_cases(resolved_by);
create index pdg_emergency_cases_status_created_idx on public.pdg_emergency_cases(emergency_status, created_at desc);
alter table public.pdg_emergency_cases enable row level security;
revoke all on table public.pdg_emergency_cases from anon, authenticated;
grant all on table public.pdg_emergency_cases to service_role;
