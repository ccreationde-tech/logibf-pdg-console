
-- Listing media: files are private. Approved photos of published listings can
-- be read by the public; owners/agency members and PDG can inspect their own
-- listing media before publication.
create policy "logibf_listing_media_public_approved_read"
on storage.objects
for select
to anon, authenticated
using (
  bucket_id = 'logibf-listing-media'
  and exists (
    select 1
    from public.listing_photos lp
    join public.listings l on l.id = lp.listing_id
    where lp.storage_path = storage.objects.name
      and lp.moderation_status = 'APPROUVEE'
      and l.moderation_status = 'PUBLIEE'
  )
);

create policy "logibf_listing_media_owner_read"
on storage.objects
for select
to authenticated
using (
  bucket_id = 'logibf-listing-media'
  and exists (
    select 1
    from public.listing_photos lp
    join public.listings l on l.id = lp.listing_id
    where lp.storage_path = storage.objects.name
      and (
        l.advertiser_user_id = (select auth.uid())
        or (l.agency_id is not null and private.is_agency_member(l.agency_id))
        or private.has_active_role('PDG_FONDATEUR')
      )
  )
);

create policy "logibf_listing_media_upload_authorized_listing"
on storage.objects
for insert
to authenticated
with check (
  bucket_id = 'logibf-listing-media'
  and (storage.foldername(name))[1] = (select auth.uid())::text
  and exists (
    select 1
    from public.listings l
    where l.id::text = (storage.foldername(name))[2]
      and (
        l.advertiser_user_id = (select auth.uid())
        or (l.agency_id is not null and private.is_agency_member(l.agency_id))
      )
      and l.moderation_status in ('BROUILLON', 'EN_ATTENTE')
  )
);

-- Owner documents: never public. Only the owner and PDG may read them.
create policy "logibf_owner_documents_owner_pdg_read"
on storage.objects
for select
to authenticated
using (
  bucket_id = 'logibf-owner-documents'
  and (storage.foldername(name))[1] = (select auth.uid())::text
  or (
    bucket_id = 'logibf-owner-documents'
    and private.has_active_role('PDG_FONDATEUR')
  )
);

create policy "logibf_owner_documents_owner_upload"
on storage.objects
for insert
to authenticated
with check (
  bucket_id = 'logibf-owner-documents'
  and (storage.foldername(name))[1] = (select auth.uid())::text
  and private.has_active_role('PROPRIETAIRE')
);
