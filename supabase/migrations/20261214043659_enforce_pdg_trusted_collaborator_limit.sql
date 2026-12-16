create or replace function public.enforce_pdg_trusted_collaborator_limit()
returns trigger
language plpgsql
set search_path to ''
as $function$
declare
  active_count integer;
begin
  if new.revoked_at is null then
    perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(new.pdg_user_id::text, 0));
    select count(*) into active_count
    from public.pdg_trusted_collaborators c
    where c.pdg_user_id = new.pdg_user_id
      and c.revoked_at is null
      and c.id is distinct from new.id;
    if active_count >= 3 then
      raise exception 'Maximum de trois collaborateurs de confiance atteint.';
    end if;
  end if;
  return new;
end;
$function$;

create trigger trg_pdg_trusted_collaborator_limit
before insert on public.pdg_trusted_collaborators
for each row execute function public.enforce_pdg_trusted_collaborator_limit();
