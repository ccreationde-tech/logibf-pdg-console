
-- Tighten profile writes to ordinary profile fields only.
revoke insert, update on public.user_profiles from authenticated;
grant insert (user_id, full_name, phone, email, avatar_path, city)
on public.user_profiles to authenticated;
grant update (full_name, phone, avatar_path, city)
on public.user_profiles to authenticated;

-- Prevent agency owners from setting their own verification or account status.
revoke insert, update on public.agencies from authenticated;
grant insert (owner_user_id, legal_name, trade_name, phone, email, city, address, rccm, ifu, authorization_reference, logo_path)
on public.agencies to authenticated;
grant update (legal_name, trade_name, phone, email, city, address, rccm, ifu, authorization_reference, logo_path)
on public.agencies to authenticated;

-- Listing photos follow the visibility of their parent listing.
drop policy if exists listing_photos_read_visible_parent on public.listing_photos;
create policy listing_photos_read_visible_parent
on public.listing_photos for select to anon, authenticated
using (
  exists (
    select 1 from public.listings l
    where l.id = listing_id
      and (
        l.moderation_status = 'PUBLIEE'
        or l.advertiser_user_id = (select auth.uid())
        or (l.agency_id is not null and (select private.is_agency_member(l.agency_id)))
        or (select private.has_active_role('PDG_FONDATEUR'))
      )
  )
);
grant select on public.listing_photos to anon, authenticated;

-- Contact requests: only the client and the advertiser attached to the listing can read.
drop policy if exists contact_requests_read_participants on public.contact_requests;
create policy contact_requests_read_participants
on public.contact_requests for select to authenticated
using (
  client_user_id = (select auth.uid())
  or advertiser_user_id = (select auth.uid())
  or (select private.has_active_role('PDG_FONDATEUR'))
);

drop policy if exists contact_requests_create_client_for_published_listing on public.contact_requests;
create policy contact_requests_create_client_for_published_listing
on public.contact_requests for insert to authenticated
with check (
  client_user_id = (select auth.uid())
  and exists (
    select 1 from public.listings l
    where l.id = listing_id
      and l.moderation_status = 'PUBLIEE'
      and l.availability_status = 'DISPONIBLE'
      and l.advertiser_user_id = advertiser_user_id
  )
);
grant select, insert on public.contact_requests to authenticated;

-- Appointments are readable only by their two participants or PDG.
drop policy if exists appointments_read_participants on public.appointments;
create policy appointments_read_participants
on public.appointments for select to authenticated
using (
  client_user_id = (select auth.uid())
  or advertiser_user_id = (select auth.uid())
  or (select private.has_active_role('PDG_FONDATEUR'))
);
grant select on public.appointments to authenticated;
revoke insert, update, delete on public.appointments from anon, authenticated;

-- Conversations are read only by the two participants or PDG.
drop policy if exists conversations_read_participants on public.conversations;
create policy conversations_read_participants
on public.conversations for select to authenticated
using (
  participant_one = (select auth.uid())
  or participant_two = (select auth.uid())
  or (select private.has_active_role('PDG_FONDATEUR'))
);
grant select on public.conversations to authenticated;
revoke insert, update, delete on public.conversations from anon, authenticated;

-- Messages can be read by conversation participants and inserted only by the sender.
drop policy if exists messages_read_conversation_participants on public.messages;
create policy messages_read_conversation_participants
on public.messages for select to authenticated
using (
  exists (
    select 1 from public.conversations c
    where c.id = conversation_id
      and (
        c.participant_one = (select auth.uid())
        or c.participant_two = (select auth.uid())
      )
  )
  or (select private.has_active_role('PDG_FONDATEUR'))
);

drop policy if exists messages_insert_sender_in_conversation on public.messages;
create policy messages_insert_sender_in_conversation
on public.messages for insert to authenticated
with check (
  sender_user_id = (select auth.uid())
  and exists (
    select 1 from public.conversations c
    where c.id = conversation_id
      and (
        c.participant_one = (select auth.uid())
        or c.participant_two = (select auth.uid())
      )
  )
);
grant select, insert on public.messages to authenticated;
revoke update, delete on public.messages from anon, authenticated;

-- Claims: creator sees own claim; PDG can supervise. Clients cannot resolve claims.
drop policy if exists claims_read_creator_or_pdg on public.claims;
create policy claims_read_creator_or_pdg
on public.claims for select to authenticated
using (
  created_by = (select auth.uid())
  or (select private.has_active_role('PDG_FONDATEUR'))
);

drop policy if exists claims_create_self on public.claims;
create policy claims_create_self
on public.claims for insert to authenticated
with check (
  created_by = (select auth.uid())
  and claim_status = 'NOUVELLE'
  and priority = 'NORMALE'
  and assigned_to is null
  and resolution_note is null
  and resolved_at is null
);
grant select, insert on public.claims to authenticated;
revoke update, delete on public.claims from anon, authenticated;

-- Notifications are private; clients may only mark their own notification as read.
drop policy if exists notifications_read_own_or_pdg on public.notifications;
create policy notifications_read_own_or_pdg
on public.notifications for select to authenticated
using (user_id = (select auth.uid()) or (select private.has_active_role('PDG_FONDATEUR')));

drop policy if exists notifications_update_own on public.notifications;
create policy notifications_update_own
on public.notifications for update to authenticated
using (user_id = (select auth.uid()))
with check (user_id = (select auth.uid()));
grant select on public.notifications to authenticated;
revoke update on public.notifications from authenticated;
grant update (read_at) on public.notifications to authenticated;
revoke insert, delete on public.notifications from anon, authenticated;
