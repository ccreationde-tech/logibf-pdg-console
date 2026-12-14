
create or replace function private.is_agency_member(p_agency_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.agency_members am
    where am.agency_id = p_agency_id
      and am.user_id = (select auth.uid())
      and am.is_active = true
  );
$$;

create or replace function private.is_agency_owner(p_agency_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.agencies a
    where a.id = p_agency_id
      and a.owner_user_id = (select auth.uid())
  );
$$;

revoke all on function private.is_agency_member(uuid) from public, anon;
revoke all on function private.is_agency_owner(uuid) from public, anon;
grant execute on function private.is_agency_member(uuid) to authenticated;
grant execute on function private.is_agency_owner(uuid) to authenticated;

-- Agency records are private to the owner, active collaborators, and PDG.
drop policy if exists agencies_select_authorized on public.agencies;
create policy agencies_select_authorized
on public.agencies for select to authenticated
using (
  owner_user_id = (select auth.uid())
  or (select private.is_agency_member(id))
  or (select private.has_active_role('PDG_FONDATEUR'))
);

drop policy if exists agencies_insert_owner on public.agencies;
create policy agencies_insert_owner
on public.agencies for insert to authenticated
with check (owner_user_id = (select auth.uid()));

drop policy if exists agencies_update_owner_or_pdg on public.agencies;
create policy agencies_update_owner_or_pdg
on public.agencies for update to authenticated
using (owner_user_id = (select auth.uid()) or (select private.has_active_role('PDG_FONDATEUR')))
with check (owner_user_id = (select auth.uid()) or (select private.has_active_role('PDG_FONDATEUR')));

grant select, insert, update on public.agencies to authenticated;

-- Members can see their own membership; agency owners and PDG can see the team.
drop policy if exists agency_members_select_authorized on public.agency_members;
create policy agency_members_select_authorized
on public.agency_members for select to authenticated
using (
  user_id = (select auth.uid())
  or (select private.is_agency_owner(agency_id))
  or (select private.has_active_role('PDG_FONDATEUR'))
);
grant select on public.agency_members to authenticated;
revoke insert, update, delete on public.agency_members from anon, authenticated;

-- Invitations are visible only to agency owner and PDG.
drop policy if exists agency_invitations_select_owner_pdg on public.agency_invitations;
create policy agency_invitations_select_owner_pdg
on public.agency_invitations for select to authenticated
using (
  (select private.is_agency_owner(agency_id))
  or (select private.has_active_role('PDG_FONDATEUR'))
);
grant select on public.agency_invitations to authenticated;
revoke insert, update, delete on public.agency_invitations from anon, authenticated;

-- Agency subscription history is private to the agency owner and PDG.
drop policy if exists agency_subscriptions_select_owner_pdg on public.agency_subscriptions;
create policy agency_subscriptions_select_owner_pdg
on public.agency_subscriptions for select to authenticated
using (
  (select private.is_agency_owner(agency_id))
  or (select private.has_active_role('PDG_FONDATEUR'))
);
grant select on public.agency_subscriptions to authenticated;
revoke insert, update, delete on public.agency_subscriptions from anon, authenticated;

-- Agency collaborators can read their agency's listings; writes will go through
-- validated server-side operations so moderation fields cannot be forged.
drop policy if exists listings_read_agency_team on public.listings;
create policy listings_read_agency_team
on public.listings for select to authenticated
using (
  moderation_status = 'PUBLIEE'
  or advertiser_user_id = (select auth.uid())
  or (agency_id is not null and (select private.is_agency_member(agency_id)))
  or (select private.has_active_role('PDG_FONDATEUR'))
);
