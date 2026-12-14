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
const roles = ["GESTIONNAIRE", "AGENT", "COMMERCIAL", "LECTURE"];
const rolePermissions: Record<string, string[]> = {
  GESTIONNAIRE: ["annonces_consulter","annonces_creer","annonces_modifier","annonces_soumettre","demandes_consulter","demandes_gerer","rendez_vous_consulter","rendez_vous_gerer","equipe_consulter"],
  AGENT: ["annonces_consulter","annonces_creer","annonces_modifier","annonces_soumettre","demandes_consulter","demandes_gerer","rendez_vous_consulter","rendez_vous_gerer"],
  COMMERCIAL: ["annonces_consulter","demandes_consulter","demandes_gerer","rendez_vous_consulter","rendez_vous_gerer"],
  LECTURE: ["annonces_consulter","demandes_consulter","rendez_vous_consulter","equipe_consulter"]
};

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
    const token = authHeader.slice(7);
    const userClient = createClient(url, anon, {
      global: { headers: { Authorization: authHeader } },
      auth: { persistSession: false, autoRefreshToken: false }
    });
    const { data: authData, error: authError } = await userClient.auth.getUser(token);
    const user = authData.user;
    if (authError || !user) return reply(401, { error: "Session invalide." });
    const admin = createClient(url, service, { auth: { persistSession: false, autoRefreshToken: false } });
    const body = await req.json();
    const agencyId = String(body.agency_id ?? "");
    if (!uuid.test(agencyId)) return reply(400, { error: "Identifiant d'agence invalide." });
    const { data: agency, error: agencyError } = await admin.from("agencies")
      .select("id, owner_user_id, account_status")
      .eq("id", agencyId).maybeSingle();
    if (agencyError) return reply(500, { error: "Vérification de l'agence impossible." });
    if (!agency || agency.owner_user_id !== user.id) return reply(403, { error: "Seul le propriétaire principal peut gérer son équipe." });
    if (agency.account_status !== "ACTIF") return reply(403, { error: "L'agence doit être active." });

    const action = String(body.action ?? "");
    if (action === "update_member") {
      const memberId = String(body.member_id ?? "");
      const role = String(body.role ?? "");
      const permissions = body.permissions ?? {};
      if (!uuid.test(memberId)) return reply(400, { error: "Identifiant de membre invalide." });
      if (!roles.includes(role)) return reply(400, { error: "Rôle d'agence invalide." });
      if (!permissions || typeof permissions !== "object" || Array.isArray(permissions) ||
          new TextEncoder().encode(JSON.stringify(permissions)).length > 4096 ||
          Object.keys(permissions).some((key) => !rolePermissions[role]?.includes(key)) ||
          Object.values(permissions).some((value) => typeof value !== "boolean")) {
        return reply(400, { error: "Permissions invalides." });
      }
      const { data: before, error: readError } = await admin.from("agency_members")
        .select("id,user_id,role_in_agency,permissions,is_active")
        .eq("id", memberId).eq("agency_id", agencyId).maybeSingle();
      if (readError) return reply(500, { error: "Lecture du membre impossible." });
      if (!before) return reply(404, { error: "Membre introuvable." });
      if (before.user_id === user.id) return reply(400, { error: "Le propriétaire principal ne peut pas modifier son propre accès de cette manière." });
      const { data: after, error } = await admin.from("agency_members")
        .update({ role_in_agency: role, permissions })
        .eq("id", memberId).eq("agency_id", agencyId)
        .select("id,user_id,role_in_agency,permissions,is_active").single();
      if (error) return reply(500, { error: "Modification du membre impossible." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "AGENCY_MEMBER_PERMISSIONS_UPDATED",
        target_table: "agency_members", target_id: memberId,
        before_data: { role: before.role_in_agency, permissions: before.permissions },
        after_data: { role, permissions }
      });
      return reply(200, { member: after });
    }

    if (action === "set_member_active") {
      const memberId = String(body.member_id ?? "");
      const active = body.is_active;
      if (!uuid.test(memberId) || typeof active !== "boolean") return reply(400, { error: "Paramètres invalides." });
      const { data: member, error: readError } = await admin.from("agency_members")
        .select("id,user_id,role_in_agency,is_active")
        .eq("id", memberId).eq("agency_id", agencyId).maybeSingle();
      if (readError) return reply(500, { error: "Lecture du membre impossible." });
      if (!member) return reply(404, { error: "Membre introuvable." });
      if (member.user_id === user.id) return reply(400, { error: "Le propriétaire principal ne peut pas désactiver son propre accès." });
      if (member.is_active === active) return reply(200, { unchanged: true, is_active: active });

      const { error } = await admin.from("agency_members")
        .update({ is_active: active })
        .eq("id", memberId).eq("agency_id", agencyId);
      if (error) return reply(500, { error: "Mise à jour du membre impossible." });

      if (!active) {
        await admin.from("listings").update({ assigned_member_user_id: null })
          .eq("agency_id", agencyId).eq("assigned_member_user_id", member.user_id);
        const { data: otherMemberships, error: membershipsError } = await admin.from("agency_members")
          .select("id").eq("user_id", member.user_id).eq("is_active", true);
        if (membershipsError) return reply(500, { error: "Vérification des autres agences impossible." });
        const { data: ownedAgencies, error: ownedError } = await admin.from("agencies")
          .select("id").eq("owner_user_id", member.user_id).limit(1);
        if (ownedError) return reply(500, { error: "Vérification des agences détenues impossible." });
        if ((!otherMemberships || otherMemberships.length === 0) && (!ownedAgencies || ownedAgencies.length === 0)) {
          await admin.from("user_role_assignments")
            .update({ is_active: false, revoked_at: new Date().toISOString() })
            .eq("user_id", member.user_id).eq("role_code", "AGENCE").eq("is_active", true);
        }
      } else {
        const { error: roleError } = await admin.from("user_role_assignments").upsert({
          user_id: member.user_id, role_code: "AGENCE", assigned_by: user.id,
          is_active: true, revoked_at: null
        }, { onConflict: "user_id,role_code" });
        if (roleError) return reply(500, { error: "Réactivation du rôle agence impossible." });
      }

      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: active ? "AGENCY_MEMBER_REACTIVATED" : "AGENCY_MEMBER_DEACTIVATED",
        target_table: "agency_members", target_id: memberId,
        before_data: { is_active: member.is_active },
        after_data: { is_active: active, agency_id: agencyId, member_user_id: member.user_id }
      });
      return reply(200, { updated: true, is_active: active });
    }
    return reply(400, { error: "Action inconnue. Utilisez update_member ou set_member_active." });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});