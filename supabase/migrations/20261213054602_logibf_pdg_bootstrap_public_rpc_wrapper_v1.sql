CREATE OR REPLACE FUNCTION public.bootstrap_first_pdg(p_user_id uuid, p_expected_email text)
RETURNS jsonb
LANGUAGE sql
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT private.bootstrap_first_pdg(p_user_id, p_expected_email);
$function$;
REVOKE ALL ON FUNCTION public.bootstrap_first_pdg(uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.bootstrap_first_pdg(uuid, text) FROM anon;
REVOKE ALL ON FUNCTION public.bootstrap_first_pdg(uuid, text) FROM authenticated;
GRANT EXECUTE ON FUNCTION public.bootstrap_first_pdg(uuid, text) TO service_role;