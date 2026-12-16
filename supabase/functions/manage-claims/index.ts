import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json"
};
function reply(status: number, body: Record<string, unknown>) {
  return new Response(JSON.stringify(body), { status, headers: cors });
}
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const staffRoles = ["DIRECTEUR_OPERATIONS", "ADMINISTRATEUR", "SPECIALISTE", "PROFESSIONNEL", "AGENT_TERRAIN"];
const statuses = ["NOUVELLE", "EN_EXAMEN", "EN_ATTENTE", "RESOLUE", "REJETEE"];

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return reply(405, { error: "Méthode non autorisée." });
  try {
    const authHeader = req.headers.get("Authorization");
    if (!authHeader?.startsWith("Bearer ")) return reply(401, { error: "Connexion requise." });
    const url = Deno.env.get("SUPABASE_URL");
    const anon = Deno.env.get("SUPABASE_ANON_KEY");
    const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!url || !anon || !service) return reply(500, { error: "Configuration serveur incomplète." });

    const userClient = createClient(url, anon, {
      global: { headers: { Authorization: authHeader } },
      auth: { persistSession: false, autoRefreshToken: false }
    });
    const { data: authData, error: authError } = await userClient.auth.getUser(authHeader.slice(7));
    const user = authData.user;
    if (authError || !user) return reply(401, { error: "Session invalide." });

    const admin = createClient(url, service, { auth: { persistSession: false, autoRefreshToken: false } });
    
    const {data:globalControl,error:globalControlError}=await admin.from("pdg_global_controls").select("emergency_lockdown").eq("id",1).maybeSingle();
    if(globalControlError||!globalControl)return reply(503,{error:"État du verrouillage général indisponible.",code:"GLOBAL_LOCK_STATE_UNAVAILABLE"});
    if(globalControl.emergency_lockdown)return reply(423,{error:"ALERTE — VERROUILLAGE GÉNÉRAL. Les opérations administratives sont temporairement bloquées.",code:"GLOBAL_LOCKDOWN"});
const { data: pdgRole, error: roleError } = await admin.from("user_role_assignments")
      .select("id").eq("user_id", user.id).eq("role_code", "PDG_FONDATEUR")
      .eq("is_active", true).is("revoked_at", null).maybeSingle();
    if (roleError) return reply(500, { error: "Vérification des droits PDG impossible." });
    if(pdgRole){
      const {data:aalData,error:aalError}=await userClient.auth.mfa.getAuthenticatorAssuranceLevel(authHeader.slice(7));
      if(aalError)return reply(401,{error:"Vérification de la double authentification impossible."});
      if(aalData?.currentLevel!=="aal2")return reply(403,{error:"Double authentification obligatoire. Configure ou valide ton application d'authentification puis réessaie.",code:"MFA_REQUIRED"});
    }

    const body = await req.json();
    const action = String(body.action ?? "");
    let delegatedAccess: { delegation_id: string; role_code: string } | null = null;
    if (!pdgRole) {
      const { data: profile, error: profileError } = await admin.from("user_profiles")
        .select("account_status").eq("user_id", user.id).maybeSingle();
      if (profileError) return reply(500, { error: "Vérification du compte impossible." });
      if (!profile || profile.account_status !== "ACTIF") return reply(403, { error: "Compte inactif." });
      const { data: activeRoles, error: activeRolesError } = await admin.from("user_role_assignments")
        .select("role_code").eq("user_id", user.id).eq("is_active", true).is("revoked_at", null)
        .in("role_code", staffRoles);
      if (activeRolesError) return reply(500, { error: "Vérification du rôle interne impossible." });
      const roleCodes = (activeRoles ?? []).map((r: any) => r.role_code);
      if (!roleCodes.length) return reply(403, { error: "Aucun rôle interne actif." });
      const { data: delegations, error: delegationError } = await admin.from("pdg_temporary_delegations")
        .select("id,delegated_role_code").eq("delegatee_user_id", user.id).eq("revoked_at", null)
        .contains("delegated_modules", ["LITIGES"]).lte("starts_at", new Date().toISOString())
        .gt("expires_at", new Date().toISOString()).in("delegated_role_code", roleCodes)
        .order("created_at", { ascending: false }).limit(1);
      if (delegationError) return reply(500, { error: "Vérification de la délégation impossible." });
      if (!delegations?.length) return reply(403, { error: "Accès réservé au PDG ou à un collaborateur disposant d’une délégation LITIGES valide." });
      delegatedAccess = { delegation_id: delegations[0].id, role_code: delegations[0].delegated_role_code };
    }

    if (action === "staff_list") {
      if (!pdgRole) return reply(403, { error: "La liste des collaborateurs est réservée au PDG." });
      const { data: roles, error: staffError } = await admin.from("user_role_assignments").select("user_id,role_code").eq("is_active", true).is("revoked_at", null).in("role_code", staffRoles);
      if (staffError) return reply(500, { error: "Lecture des collaborateurs disponibles impossible." });
      const ids = [...new Set((roles ?? []).map((r: any) => r.user_id))];
      if (!ids.length) return reply(200, { staff: [] });
      const { data: profiles, error: profilesError } = await admin.from("user_profiles").select("user_id,full_name,email,account_status").in("user_id", ids).eq("account_status", "ACTIF");
      if (profilesError) return reply(500, { error: "Lecture des profils collaborateurs impossible." });
      const byId = new Map((profiles ?? []).map((p: any) => [p.user_id, p]));
      const staff = (roles ?? []).filter((r: any) => byId.has(r.user_id)).map((r: any) => ({...byId.get(r.user_id), role_code:r.role_code}));
      return reply(200, { staff });
    }

    if (action === "list") {
      const limit = Math.min(100, Math.max(1, Number(body.limit ?? 50) || 50));
      const offset = Math.max(0, Number(body.offset ?? 0) || 0);
      const { data, error, count } = await admin.from("claims").select("id, created_by, listing_id, subject, description, evidence_paths, claim_status, priority, assigned_to, resolution_note, created_at, resolved_at", { count: "exact" }).order("created_at", { ascending: false }).range(offset, offset + limit - 1);
      if (error) return reply(500, { error: "Lecture des réclamations impossible." });
      const ids = [...new Set((data ?? []).flatMap((r: any) => [r.created_by, r.assigned_to].filter(Boolean)))];
      const { data: profiles, error: profilesError } = ids.length ? await admin.from("user_profiles").select("user_id,full_name,email,phone").in("user_id", ids) : {data:[],error:null};
      if (profilesError) return reply(500, { error: "Lecture des personnes liées aux réclamations impossible." });
      const byId = new Map((profiles ?? []).map((p: any) => [p.user_id,p]));
      const claims = (data ?? []).map((r: any) => ({...r, creator:byId.get(r.created_by) ?? null, assignee:r.assigned_to ? byId.get(r.assigned_to) ?? null : null}));
      return reply(200, { claims, total: count ?? 0, limit, offset });
    }

    const claimId = String(body.claim_id ?? "");
    if (!uuid.test(claimId)) return reply(400, { error: "Identifiant de réclamation invalide." });
    const { data: claim, error: readError } = await admin.from("claims").select("*").eq("id", claimId).maybeSingle();
    if (readError) return reply(500, { error: "Lecture de la réclamation impossible." });
    if (!claim) return reply(404, { error: "Réclamation introuvable." });

    if (action === "assign") {
      const assignedTo = body.assigned_to === null ? null : String(body.assigned_to ?? "");
      if (assignedTo && !uuid.test(assignedTo)) return reply(400, { error: "Identifiant de collaborateur invalide." });
      if (assignedTo) {
        const { data: staff, error } = await admin.from("user_role_assignments")
          .select("id").eq("user_id", assignedTo).eq("is_active", true).is("revoked_at", null)
          .in("role_code", staffRoles).limit(1).maybeSingle();
        if (error) return reply(500, { error: "Vérification du collaborateur impossible." });
        if (!staff) return reply(400, { error: "Le collaborateur ne possède pas de rôle interne actif." });
      }
      const { data: updated, error } = await admin.from("claims").update({ assigned_to: assignedTo })
        .eq("id", claimId).select("*").single();
      if (error) return reply(500, { error: "Affectation de la réclamation impossible." });
      const { error: auditError } = await admin.from("audit_logs").insert({actor_user_id:user.id,action_code:"CLAIM_ASSIGNED",target_table:"claims",target_id:claimId,before_data:{assigned_to:claim.assigned_to},after_data:{assigned_to:assignedTo,delegation_id:delegatedAccess?.delegation_id??null,delegated_by_pdg:!!delegatedAccess}});
      if (auditError) return reply(500, { error: "Affectation appliquée, mais son journal d’audit n’a pas pu être enregistré." });
      return reply(200, { claim: updated });
    }

    if (action === "update_status") {
      const status = String(body.claim_status ?? "");
      if (!statuses.includes(status)) return reply(400, { error: "Statut de réclamation invalide." });
      const note = typeof body.resolution_note === "string" ? body.resolution_note.trim().slice(0, 4000) : claim.resolution_note;
      if (["RESOLUE", "REJETEE"].includes(status) && !note) {
        return reply(400, { error: "Une note de résolution ou de rejet est obligatoire." });
      }
      const priority = body.priority === undefined ? claim.priority : String(body.priority);
      if (!["BASSE","NORMALE","HAUTE","URGENTE"].includes(priority)) return reply(400,{error:"Priorité invalide."});
      const patch: Record<string, unknown> = {claim_status:status,priority,resolution_note:note,resolved_at:["RESOLUE","REJETEE"].includes(status)?new Date().toISOString():null};
      const { data: updated, error } = await admin.from("claims").update(patch).eq("id", claimId).select("*").single();
      if (error) return reply(500, { error: "Mise à jour de la réclamation impossible." });
      const { error: auditError } = await admin.from("audit_logs").insert({actor_user_id:user.id,action_code:"CLAIM_STATUS_UPDATED",target_table:"claims",target_id:claimId,before_data:{claim_status:claim.claim_status,priority:claim.priority,resolution_note:claim.resolution_note,resolved_at:claim.resolved_at},after_data:{claim_status:status,priority,resolution_note:note,resolved_at:patch.resolved_at,delegation_id:delegatedAccess?.delegation_id??null,delegated_by_pdg:!!delegatedAccess}});
      if (auditError) return reply(500,{error:"Décision appliquée, mais son journal d’audit n’a pas pu être enregistré."});
      return reply(200, { claim: updated });
    }

    return reply(400, { error: "Action inconnue. Utilisez list, assign ou update_status." });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});