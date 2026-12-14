
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;
grant usage on schema private to authenticated;

create or replace function private.has_active_role(p_role text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.user_role_assignments ura
    where ura.user_id = (select auth.uid())
      and ura.role_code = p_role
      and ura.is_active = true
      and ura.revoked_at is null
  );
$$;

revoke all on function private.has_active_role(text) from public, anon;
grant execute on function private.has_active_role(text) to authenticated;

-- User profiles: each account can read and update only its own profile.
drop policy if exists profile_select_self_or_pdg on public.user_profiles;
create policy profile_select_self_or_pdg
on public.user_profiles for select to authenticated
using (user_id = (select auth.uid()) or (select private.has_active_role('PDG_FONDATEUR')));

drop policy if exists profile_insert_self on public.user_profiles;
create policy profile_insert_self
on public.user_profiles for insert to authenticated
with check (user_id = (select auth.uid()));

drop policy if exists profile_update_self on public.user_profiles;
create policy profile_update_self
on public.user_profiles for update to authenticated
using (user_id = (select auth.uid()))
with check (user_id = (select auth.uid()));

grant select, insert, update on public.user_profiles to authenticated;

-- Role assignments are readable by the account holder and PDG only.
-- No client-side INSERT/UPDATE/DELETE: privileged assignment is server-controlled.
drop policy if exists role_assignments_select_self_or_pdg on public.user_role_assignments;
create policy role_assignments_select_self_or_pdg
on public.user_role_assignments for select to authenticated
using (user_id = (select auth.uid()) or (select private.has_active_role('PDG_FONDATEUR')));

grant select on public.user_role_assignments to authenticated;
revoke insert, update, delete on public.user_role_assignments from anon, authenticated;

-- Public users may browse published listings only.
drop policy if exists listings_public_read_published on public.listings;
create policy listings_public_read_published
on public.listings for select to anon, authenticated
using (
  moderation_status = 'PUBLIEE'
  or advertiser_user_id = (select auth.uid())
  or (select private.has_active_role('PDG_FONDATEUR'))
);

grant select on public.listings to anon, authenticated;

-- Audit history is never exposed to anonymous users or ordinary accounts.
drop policy if exists audit_logs_pdg_read on public.audit_logs;
create policy audit_logs_pdg_read
on public.audit_logs for select to authenticated
using ((select private.has_active_role('PDG_FONDATEUR')));

grant select on public.audit_logs to authenticated;
revoke insert, update, delete on public.audit_logs from anon, authenticated;
