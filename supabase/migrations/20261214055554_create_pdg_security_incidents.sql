create table public.pdg_security_incidents (
  id uuid primary key default gen_random_uuid(),
  incident_code text not null unique,
  title text not null check (length(trim(title)) between 5 and 180),
  description text not null check (length(trim(description)) between 10 and 5000),
  incident_type text not null check (incident_type = any (array['CONNEXION','ACCES','DONNEES','ANNONCE_FRAUDULEUSE','PAIEMENT','TECHNIQUE','AUTRE']::text[])),
  severity text not null default 'MOYENNE' check (severity = any (array['FAIBLE','MOYENNE','HAUTE','CRITIQUE']::text[])),
  incident_status text not null default 'OUVERT' check (incident_status = any (array['OUVERT','EN_COURS','CONFINEMENT','RESOLU','CLOTURE']::text[])),
  source_reference text,
  resolution_note text check (resolution_note is null or length(resolution_note) <= 4000),
  reported_by uuid references auth.users(id),
  assigned_to uuid references auth.users(id),
  resolved_by uuid references auth.users(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  resolved_at timestamptz
);
create index pdg_security_incidents_assigned_to_idx on public.pdg_security_incidents(assigned_to);
create index pdg_security_incidents_reported_by_idx on public.pdg_security_incidents(reported_by);
create index pdg_security_incidents_resolved_by_idx on public.pdg_security_incidents(resolved_by);
create index pdg_security_incidents_severity_idx on public.pdg_security_incidents(severity, created_at desc);
create index pdg_security_incidents_status_created_idx on public.pdg_security_incidents(incident_status, created_at desc);
alter table public.pdg_security_incidents enable row level security;
revoke all on table public.pdg_security_incidents from anon, authenticated;
grant all on table public.pdg_security_incidents to service_role;
