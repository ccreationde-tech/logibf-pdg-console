create or replace function private.prevent_audit_log_mutation()
returns trigger
language plpgsql
set search_path to ''
as $function$
begin
  raise exception 'AUDIT_LOGS_APPEND_ONLY: les journaux de gouvernance ne peuvent pas être modifiés ou supprimés.';
end;
$function$;

drop trigger if exists trg_audit_logs_no_update_delete on public.audit_logs;
create trigger trg_audit_logs_no_update_delete
before update or delete on public.audit_logs
for each row execute function private.prevent_audit_log_mutation();

drop trigger if exists trg_audit_logs_no_truncate on public.audit_logs;
create trigger trg_audit_logs_no_truncate
before truncate on public.audit_logs
for each statement execute function private.prevent_audit_log_mutation();

revoke update, delete, truncate on table public.audit_logs from service_role;
