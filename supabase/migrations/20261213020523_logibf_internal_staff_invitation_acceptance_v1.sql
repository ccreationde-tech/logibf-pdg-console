
create or replace function private.accept_internal_staff_invitation(
  p_token_hash text,
  p_user_id uuid,
  p_user_email text
) returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_inv public.internal_staff_invitations%rowtype;
  v_role text;
begin
  if p_token_hash is null or length(p_token_hash) <> 64
     or p_user_id is null or p_user_email is null then
    raise exception 'Invitation invalide' using errcode = '22023';
  end if;

  select * into v_inv
  from public.internal_staff_invitations
  where invitation_token_hash = p_token_hash
  for update;

  if not found
     or v_inv.accepted_at is not null
     or v_inv.revoked_at is not null
     or v_inv.expires_at <= pg_catalog.now()
     or pg_catalog.lower(v_inv.invited_email) <> pg_catalog.lower(p_user_email) then
    raise exception 'Invitation invalide, expirée ou déjà utilisée' using errcode = '22023';
  end if;

  v_role := case v_inv.internal_role_code
    when 'ADMIN' then 'ADMINISTRATEUR'
    else v_inv.internal_role_code
  end;

  update public.internal_staff_invitations
  set accepted_by = p_user_id, accepted_at = pg_catalog.now()
  where id = v_inv.id;

  insert into public.user_role_assignments
    (user_id, role_code, assigned_by, is_active, assigned_at, revoked_at)
  values
    (p_user_id, v_role, v_inv.invited_by, true, pg_catalog.now(), null)
  on conflict (user_id, role_code)
  do update set
    assigned_by = excluded.assigned_by,
    is_active = true,
    assigned_at = pg_catalog.now(),
    revoked_at = null;

  update public.user_profiles
  set account_status = 'ACTIF', updated_at = pg_catalog.now()
  where user_id = p_user_id;

  insert into public.audit_logs
    (actor_user_id, action_code, target_table, target_id, after_data, created_at)
  values
    (p_user_id, 'INTERNAL_STAFF_INVITATION_ACCEPTED',
     'user_role_assignments', p_user_id::text,
     pg_catalog.jsonb_build_object('role_code', v_role, 'invitation_id', v_inv.id),
     pg_catalog.now());

  return pg_catalog.jsonb_build_object('accepted', true, 'role_code', v_role);
end;
$$;

revoke all on function private.accept_internal_staff_invitation(text, uuid, text) from public, anon, authenticated;
grant execute on function private.accept_internal_staff_invitation(text, uuid, text) to service_role;
