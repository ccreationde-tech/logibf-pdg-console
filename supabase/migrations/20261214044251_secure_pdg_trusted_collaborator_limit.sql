create or replace function private.enforce_pdg_trusted_collaborator_limit()
returns trigger
language plpgsql
security definer
set search_path to ''
as $function$
declare
  active_count integer;
begin
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext(new.pdg_user_id::text));
  select count(*) into active_count
  from public.pdg_trusted_collaborators c
  where c.pdg_user_id = new.pdg_user_id
    and c.revoked_at is null
    and c.expires_at > now();
  if active_count >= 3 then
    raise exception 'La limite de 3 accès Mon Cercle est atteinte.';
  end if;
  return new;
end;
$function$;

drop trigger if exists trg_pdg_trusted_collaborator_limit on public.pdg_trusted_collaborators;
create trigger trg_pdg_trusted_collaborator_limit
before insert on public.pdg_trusted_collaborators
for each row execute function private.enforce_pdg_trusted_collaborator_limit();
