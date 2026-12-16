revoke all privileges on table public.pdg_trusted_collaborator_tasks from anon, authenticated, service_role;
grant select, insert, update on table public.pdg_trusted_collaborator_tasks to service_role;
create index if not exists pdg_trusted_tasks_reviewed_by_idx on public.pdg_trusted_collaborator_tasks(reviewed_by);
