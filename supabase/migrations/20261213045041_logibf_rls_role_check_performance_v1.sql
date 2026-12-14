
DO $$
DECLARE r record; new_qual text;
BEGIN
  FOR r IN
    SELECT p.polname, c.relname, n.nspname, pg_get_expr(p.polqual, p.polrelid) AS qual
    FROM pg_policy p
    JOIN pg_class c ON c.oid = p.polrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND (c.relname, p.polname) IN (
        ('appointments','appointments_read_authorized'),
        ('contact_requests','contact_requests_read_authorized'),
        ('conversations','conversations_read_authorized'),
        ('listing_photos','listing_photos_owner_agency_pdg_read'),
        ('listings','listings_owner_agency_pdg_read'),
        ('messages','messages_read_authorized'),
        ('role_access_requests','role_access_requests_read_self_or_pdg')
      )
  LOOP
    new_qual := replace(
      r.qual,
      'private.has_active_role(''PDG_FONDATEUR''::text)',
      '( SELECT private.has_active_role(''PDG_FONDATEUR''::text) AS has_active_role)'
    );
    IF new_qual <> r.qual THEN
      EXECUTE format('ALTER POLICY %I ON %I.%I USING (%s)',
        r.polname, r.nspname, r.relname, new_qual);
    END IF;
  END LOOP;
END $$;
