
create unique index if not exists pdg_centers_number_unique
on public.pdg_centers (center_number);
create unique index if not exists pdg_centers_code_unique
on public.pdg_centers (center_code);

-- The PDG can supervise all strategic data; ordinary users remain blocked unless
-- a specific owner/participant policy is explicitly added.
drop policy if exists owner_contributions_owner_or_pdg_read on public.owner_contribution_records;
create policy owner_contributions_owner_or_pdg_read
on public.owner_contribution_records for select to authenticated
using (owner_user_id = (select auth.uid()) or (select private.has_active_role('PDG_FONDATEUR')));
grant select on public.owner_contribution_records to authenticated;

drop policy if exists expenses_pdg_all on public.expenses;
create policy expenses_pdg_all
on public.expenses for all to authenticated
using ((select private.has_active_role('PDG_FONDATEUR')))
with check ((select private.has_active_role('PDG_FONDATEUR')));
grant select, insert, update, delete on public.expenses to authenticated;

drop policy if exists payment_transactions_pdg_read on public.payment_transactions;
create policy payment_transactions_pdg_read
on public.payment_transactions for select to authenticated
using ((select private.has_active_role('PDG_FONDATEUR')));
grant select on public.payment_transactions to authenticated;
revoke insert, update, delete on public.payment_transactions from anon, authenticated;

drop policy if exists pdg_centers_pdg_manage on public.pdg_centers;
create policy pdg_centers_pdg_manage
on public.pdg_centers for all to authenticated
using ((select private.has_active_role('PDG_FONDATEUR')))
with check ((select private.has_active_role('PDG_FONDATEUR')));
grant select, insert, update, delete on public.pdg_centers to authenticated;

drop policy if exists internal_missions_read_assigned_or_pdg on public.internal_missions;
create policy internal_missions_read_assigned_or_pdg
on public.internal_missions for select to authenticated
using (
  assigned_to = (select auth.uid())
  or created_by = (select auth.uid())
  or (select private.has_active_role('PDG_FONDATEUR'))
);
drop policy if exists internal_missions_pdg_manage on public.internal_missions;
create policy internal_missions_pdg_manage
on public.internal_missions for all to authenticated
using ((select private.has_active_role('PDG_FONDATEUR')))
with check ((select private.has_active_role('PDG_FONDATEUR')));
grant select, insert, update, delete on public.internal_missions to authenticated;

drop policy if exists partners_owner_or_pdg_read on public.partners;
create policy partners_owner_or_pdg_read
on public.partners for select to authenticated
using (owner_user_id = (select auth.uid()) or (select private.has_active_role('PDG_FONDATEUR')));
grant select on public.partners to authenticated;

drop policy if exists claims_pdg_update on public.claims;
create policy claims_pdg_update
on public.claims for update to authenticated
using ((select private.has_active_role('PDG_FONDATEUR')))
with check ((select private.has_active_role('PDG_FONDATEUR')));
grant update (claim_status, priority, assigned_to, resolution_note, resolved_at)
on public.claims to authenticated;

-- Seed the 18 strategic PDG centres already defined for LOGIBF.
insert into public.pdg_centers (center_number, center_code, center_name, configuration)
values
(1, 'GOUVERNANCE', 'Gouvernance et autorité', '{"description":"Règles fondatrices, décisions stratégiques et autorité du PDG."}'::jsonb),
(2, 'OPERATIONS', 'Direction des opérations', '{"description":"Suivi des opérations quotidiennes et des responsables délégués."}'::jsonb),
(3, 'ADMIN_DELEGATIONS', 'Administration et délégations', '{"description":"Gestion des administrateurs, rôles et délégations."}'::jsonb),
(4, 'CONTROLE_GENERAL', 'Contrôle général', '{"description":"Vue transversale et contrôle global de LOGIBF."}'::jsonb),
(5, 'SECURITE', 'Sécurité', '{"description":"Accès, alertes, incidents et contrôles de sécurité."}'::jsonb),
(6, 'URGENCES', 'Gestion des urgences', '{"description":"Incidents critiques et procédures d’urgence."}'::jsonb),
(7, 'ANNONCES', 'Annonces immobilières', '{"description":"Modération, qualité et suivi des annonces."}'::jsonb),
(8, 'UTILISATEURS', 'Utilisateurs', '{"description":"Comptes, vérification, restrictions et assistance."}'::jsonb),
(9, 'AGENCES', 'Agences immobilières', '{"description":"Agences, collaborateurs, vérification et abonnements."}'::jsonb),
(10, 'PROPRIETAIRES', 'Propriétaires et bailleurs', '{"description":"Propriétaires, justificatifs et contributions."}'::jsonb),
(11, 'AGENTS_MISSIONS', 'Agents et missions', '{"description":"Personnel terrain, affectations et rapports de mission."}'::jsonb),
(12, 'PARTENAIRES', 'Partenaires', '{"description":"Partenaires de services et partenaires commerciaux."}'::jsonb),
(13, 'FINANCES', 'Finances', '{"description":"Recettes, dépenses, paiements et rapprochements."}'::jsonb),
(14, 'COMMUNICATION', 'Communication', '{"description":"Notifications, campagnes et communications officielles."}'::jsonb),
(15, 'RAPPORTS_STATS', 'Rapports et statistiques', '{"description":"Indicateurs, tableaux de bord et rapports."}'::jsonb),
(16, 'SAUVEGARDES_VERSIONS', 'Sauvegardes et versions', '{"description":"Sauvegardes, restauration et historique des versions."}'::jsonb),
(17, 'LITIGES', 'Réclamations et litiges', '{"description":"Réclamations, affectations, résolution et suivi."}'::jsonb),
(18, 'TECHNIQUE_EQUIPE', 'Technique et supervision équipe', '{"description":"Santé technique, maintenance et supervision des équipes."}'::jsonb)
on conflict (center_number) do update
set center_code = excluded.center_code,
    center_name = excluded.center_name,
    configuration = excluded.configuration,
    updated_at = now();
