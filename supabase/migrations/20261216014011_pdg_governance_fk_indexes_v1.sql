create index if not exists pdg_founder_decisions_created_by_idx on public.pdg_founder_decisions(created_by);
create index if not exists pdg_temporary_delegations_created_by_idx on public.pdg_temporary_delegations(created_by);
create index if not exists pdg_temporary_delegations_revoked_by_idx on public.pdg_temporary_delegations(revoked_by);
create index if not exists pdg_emergency_cases_assigned_to_idx on public.pdg_emergency_cases(assigned_to);
