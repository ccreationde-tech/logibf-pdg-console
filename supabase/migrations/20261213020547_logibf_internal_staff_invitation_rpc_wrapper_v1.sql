
create or replace function public.accept_internal_staff_invitation(
  p_token_hash text,
  p_user_id uuid,
  p_user_email text
) returns jsonb
language sql
security definer
set search_path = ''
as $$
  select private.accept_internal_staff_invitation(p_token_hash, p_user_id, p_user_email);
$$;
revoke all on function public.accept_internal_staff_invitation(text, uuid, text) from public, anon, authenticated;
grant execute on function public.accept_internal_staff_invitation(text, uuid, text) to service_role;
