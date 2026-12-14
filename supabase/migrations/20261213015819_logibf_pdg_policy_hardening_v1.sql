
-- Preserve financial records: PDG may read, add, and correct expenses, but not delete them.
drop policy if exists expenses_pdg_all on public.expenses;
create policy expenses_pdg_read on public.expenses
for select to authenticated using ((select private.has_active_role('PDG_FONDATEUR')));
create policy expenses_pdg_insert on public.expenses
for insert to authenticated with check ((select private.has_active_role('PDG_FONDATEUR')));
create policy expenses_pdg_update on public.expenses
for update to authenticated
using ((select private.has_active_role('PDG_FONDATEUR')))
with check ((select private.has_active_role('PDG_FONDATEUR')));
revoke delete on public.expenses from authenticated;
grant select, insert, update on public.expenses to authenticated;

-- Keep the 18 PDG centres; allow configuration updates, not deletion.
drop policy if exists pdg_centers_pdg_manage on public.pdg_centers;
create policy pdg_centers_pdg_read on public.pdg_centers
for select to authenticated using ((select private.has_active_role('PDG_FONDATEUR')));
create policy pdg_centers_pdg_insert on public.pdg_centers
for insert to authenticated with check ((select private.has_active_role('PDG_FONDATEUR')));
create policy pdg_centers_pdg_update on public.pdg_centers
for update to authenticated
using ((select private.has_active_role('PDG_FONDATEUR')))
with check ((select private.has_active_role('PDG_FONDATEUR')));
revoke delete on public.pdg_centers from authenticated;
grant select, insert, update on public.pdg_centers to authenticated;

-- Mission readers see their own assignments; only PDG creates, changes, or deletes missions.
drop policy if exists internal_missions_pdg_manage on public.internal_missions;
create policy internal_missions_pdg_insert on public.internal_missions
for insert to authenticated with check ((select private.has_active_role('PDG_FONDATEUR')));
create policy internal_missions_pdg_update on public.internal_missions
for update to authenticated
using ((select private.has_active_role('PDG_FONDATEUR')))
with check ((select private.has_active_role('PDG_FONDATEUR')));
create policy internal_missions_pdg_delete on public.internal_missions
for delete to authenticated using ((select private.has_active_role('PDG_FONDATEUR')));
grant select, insert, update, delete on public.internal_missions to authenticated;
