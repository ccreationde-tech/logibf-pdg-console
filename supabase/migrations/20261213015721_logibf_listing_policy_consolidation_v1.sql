
drop policy if exists listings_read_agency_team on public.listings;
drop policy if exists listings_public_read_published on public.listings;
create policy listings_select_visibility
on public.listings for select to anon, authenticated
using (
  moderation_status = 'PUBLIEE'
  or advertiser_user_id = (select auth.uid())
  or (agency_id is not null and (select private.is_agency_member(agency_id)))
  or (select private.has_active_role('PDG_FONDATEUR'))
);
