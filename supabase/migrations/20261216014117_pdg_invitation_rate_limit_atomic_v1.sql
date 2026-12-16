create or replace function private.consume_pdg_invitation_accept_attempt(p_user_id uuid)
returns boolean
language plpgsql
security definer
set search_path to ''
as $function$
declare
  v_window_started_at timestamptz;
  v_attempts integer;
begin
  if p_user_id is null then return false; end if;
  insert into public.pdg_invitation_accept_attempts(user_id, window_started_at, attempts, updated_at)
  values (p_user_id, pg_catalog.now(), 0, pg_catalog.now())
  on conflict (user_id) do nothing;
  select window_started_at, attempts into v_window_started_at, v_attempts
  from public.pdg_invitation_accept_attempts where user_id = p_user_id for update;
  if v_window_started_at <= pg_catalog.now() - interval '15 minutes' then
    v_window_started_at := pg_catalog.now(); v_attempts := 1;
  else
    v_attempts := v_attempts + 1;
  end if;
  update public.pdg_invitation_accept_attempts
  set window_started_at = v_window_started_at, attempts = v_attempts, updated_at = pg_catalog.now()
  where user_id = p_user_id;
  return v_attempts <= 5;
end;
$function$;
create or replace function public.consume_pdg_invitation_accept_attempt(p_user_id uuid)
returns boolean language sql security definer set search_path to ''
as $function$ select private.consume_pdg_invitation_accept_attempt(p_user_id); $function$;
revoke all on function private.consume_pdg_invitation_accept_attempt(uuid) from public, anon, authenticated;
revoke all on function public.consume_pdg_invitation_accept_attempt(uuid) from public, anon, authenticated;
grant execute on function public.consume_pdg_invitation_accept_attempt(uuid) to service_role;
