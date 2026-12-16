create table public.pdg_trusted_collaborator_tasks (
  id uuid primary key default gen_random_uuid(),
  collaborator_id uuid not null references public.pdg_trusted_collaborators(id) on delete restrict,
  pdg_user_id uuid not null references auth.users(id) on delete restrict,
  title text not null check (char_length(btrim(title)) between 3 and 180),
  description text check (description is null or char_length(description) <= 5000),
  module_code text not null check (module_code = any (array['missions','annonces','agences','partenaires','reclamations','rapports']::text[])),
  task_status text not null default 'A_FAIRE' check (task_status = any (array['A_FAIRE','EN_COURS','RAPPORT_SOUMIS','A_CORRIGER','VALIDE','ANNULEE']::text[])),
  report_text text check (report_text is null or char_length(report_text) <= 10000),
  submitted_at timestamptz,
  review_note text check (review_note is null or char_length(review_note) <= 2000),
  reviewed_by uuid references auth.users(id) on delete set null,
  reviewed_at timestamptz,
  due_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index pdg_trusted_tasks_collaborator_created_idx on public.pdg_trusted_collaborator_tasks(collaborator_id, created_at desc);
create index pdg_trusted_tasks_pdg_created_idx on public.pdg_trusted_collaborator_tasks(pdg_user_id, created_at desc);
create index pdg_trusted_tasks_status_due_idx on public.pdg_trusted_collaborator_tasks(task_status, due_at);
alter table public.pdg_trusted_collaborator_tasks enable row level security;
revoke all on table public.pdg_trusted_collaborator_tasks from anon, authenticated;
grant select, insert, update on table public.pdg_trusted_collaborator_tasks to service_role;
