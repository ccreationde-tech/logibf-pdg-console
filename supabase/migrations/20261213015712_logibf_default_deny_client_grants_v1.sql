
-- Default-deny the exposed public schema for client roles.
revoke all privileges on all tables in schema public from anon, authenticated;
revoke all privileges on all sequences in schema public from anon, authenticated;
revoke execute on all functions in schema public from public, anon, authenticated;

-- Regrant only the exact client capabilities defined by the current RLS policies.
grant select on public.listings, public.listing_photos to anon, authenticated;

grant select, insert (user_id, full_name, phone, email, avatar_path, city),
  update (full_name, phone, avatar_path, city)
on public.user_profiles to authenticated;

grant select on public.user_role_assignments, public.audit_logs to authenticated;

grant select on public.agencies to authenticated;
grant insert (owner_user_id, legal_name, trade_name, phone, email, city, address, rccm, ifu, authorization_reference, logo_path)
on public.agencies to authenticated;
grant update (legal_name, trade_name, phone, email, city, address, rccm, ifu, authorization_reference, logo_path)
on public.agencies to authenticated;

grant select on public.agency_members, public.agency_invitations, public.agency_subscriptions to authenticated;
grant select, insert on public.contact_requests to authenticated;
grant select on public.appointments, public.conversations to authenticated;
grant select, insert on public.messages to authenticated;
grant select, insert on public.claims to authenticated;
grant select on public.notifications to authenticated;
grant update (read_at) on public.notifications to authenticated;

-- Future objects created by postgres are not automatically exposed to client roles.
alter default privileges for role postgres in schema public
  revoke select, insert, update, delete on tables from anon, authenticated;
alter default privileges for role postgres in schema public
  revoke usage, select on sequences from anon, authenticated;
alter default privileges for role postgres in schema public
  revoke execute on functions from public, anon, authenticated;
