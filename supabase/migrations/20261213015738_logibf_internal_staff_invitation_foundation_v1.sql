
-- Enforce one and only one active PDG account at database level.
create unique index if not exists one_active_pdg_founder
on public.user_role_assignments (role_code)
where role_code = 'PDG_FONDATEUR' and is_active = true and revoked_at is null;

-- Internal LOGIBF staff invitations are distinct from agency collaborator invitations.
create table if not exists public.internal_staff_invitations (
  id uuid primary key default gen_random_uuid(),
  invited_email text not null,
  internal_role_code text not null
    check (internal_role_code in (
      'DIRECTEUR_OPERATIONS',
      'ADMIN',
      'SPECIALISTE',
      'PROFESSIONNEL',
      'AGENT_TERRAIN'
    )),
  permissions jsonb not null default '{}'::jsonb
    check (jsonb_typeof(permissions) = 'object'),
  invitation_token_hash text not null unique,
  invited_by uuid not null references auth.users(id) on delete restrict,
  expires_at timestamptz not null,
  accepted_by uuid references auth.users(id) on delete restrict,
  accepted_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz not null default now(),
  constraint internal_staff_invitation_expiry_after_creation
    check (expires_at > created_at),
  constraint internal_staff_invitation_acceptance_consistent
    check ((accepted_by is null and accepted_at is null) or
           (accepted_by is not null and accepted_at is not null))
);

create unique index if not exists one_open_internal_invitation_per_email
on public.internal_staff_invitations (lower(invited_email))
where accepted_at is null and revoked_at is null;

create index if not exists internal_staff_invitations_expiry_idx
on public.internal_staff_invitations (expires_at)
where accepted_at is null and revoked_at is null;

alter table public.internal_staff_invitations enable row level security;

drop policy if exists internal_staff_invites_pdg_read on public.internal_staff_invitations;
create policy internal_staff_invites_pdg_read
on public.internal_staff_invitations for select to authenticated
using ((select private.has_active_role('PDG_FONDATEUR')));

revoke all on public.internal_staff_invitations from anon, authenticated;
grant select on public.internal_staff_invitations to authenticated;
