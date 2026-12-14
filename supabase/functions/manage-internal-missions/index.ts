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
const staffRoles = ["DIRECTEUR_OPERATIONS","ADMINISTRATEUR","SPECIALISTE","PROFESSIONNEL","AGENT_TERRAIN"];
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
    const { data: roleRows, error: roleError } = await admin.from("user_role_assignments")
      .select("role_code").eq("user_id", user.id).eq("is_active", true).is("revoked_at", null)
      .in("role_code", ["PDG_FONDATEUR", ...staffRoles]);
    if (roleError) return reply(500, { error: "Vérification des rôles impossible." });
    const activeRoles = (roleRows ?? []).map((row) => row.role_code);
    const isPdg = activeRoles.includes("PDG_FONDATEUR");
    const isStaff = activeRoles.some((role) => staffRoles.includes(role));
    if (!isPdg && !isStaff) return reply(403, { error: "Accès réservé au personnel interne LOGIBF." });

    const body = await req.json();
    const action = String(body.action ?? "");

    if (action === "create") {
      if (!isPdg) return reply(403, { error: "Création de mission réservée au PDG Fondateur." });
      const title = String(body.title ?? "").trim();
      const missionType = String(body.mission_type ?? "").trim();
      const assignedTo = body.assigned_to ? String(body.assigned_to) : null;
      if (!title || title.length > 180 || !missionType || missionType.length > 80) return reply(400, { error: "Titre ou type de mission invalide." });
      if (assignedTo && !uuid.test(assignedTo)) return reply(400, { error: "Identifiant de collaborateur invalide." });
      if (assignedTo) {
        const { data: assignee, error } = await admin.from("user_role_assignments")
          .select("id").eq("user_id", assignedTo).eq("is_active", true).is("revoked_at", null)
          .in("role_code", staffRoles).limit(1).maybeSingle();
        if (error) return reply(500, { error: "Vérification du collaborateur impossible." });
        if (!assignee) return reply(400, { error: "La personne choisie ne possède pas de rôle interne actif." });
      }
      const { data: mission, error } = await admin.from("internal_missions").insert({
        created_by: user.id, assigned_to: assignedTo, mission_type: missionType,
        title, description: typeof body.description === "string" ? body.description.slice(0, 5000) : null,
        city: typeof body.city === "string" ? body.city.slice(0, 120) : null,
        sector: typeof body.sector === "string" ? body.sector.slice(0, 120) : null,
        listing_id: body.listing_id && uuid.test(String(body.listing_id)) ? String(body.listing_id) : null,
        mission_status: assignedTo ? "ATTRIBUEE" : "A_ATTRIBUER",
        due_at: body.due_at ? new Date(String(body.due_at)).toISOString() : null
      }).select("*").single();
      if (error) return reply(400, { error: "Création de la mission impossible." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "INTERNAL_MISSION_CREATED",
        target_table: "internal_missions", target_id: mission.id,
        after_data: { mission_type: missionType, assigned_to: assignedTo, mission_status: mission.mission_status }
      });
      return reply(201, { mission });
    }

    const missionId = String(body.mission_id ?? "");
    if (!uuid.test(missionId)) return reply(400, { error: "Identifiant de mission invalide." });
    const { data: mission, error: missionError } = await admin.from("internal_missions")
      .select("*").eq("id", missionId).maybeSingle();
    if (missionError) return reply(500, { error: "Lecture de la mission impossible." });
    if (!mission) return reply(404, { error: "Mission introuvable." });

    if (action === "assign") {
      if (!isPdg) return reply(403, { error: "Réaffectation réservée au PDG Fondateur." });
      const assignedTo = body.assigned_to === null ? null : String(body.assigned_to ?? "");
      if (assignedTo && !uuid.test(assignedTo)) return reply(400, { error: "Identifiant de collaborateur invalide." });
      if (assignedTo) {
        const { data: assignee, error } = await admin.from("user_role_assignments")
          .select("id").eq("user_id", assignedTo).eq("is_active", true).is("revoked_at", null)
          .in("role_code", staffRoles).limit(1).maybeSingle();
        if (error) return reply(500, { error: "Vérification du collaborateur impossible." });
        if (!assignee) return reply(400, { error: "La personne choisie ne possède pas de rôle interne actif." });
      }
      const status = assignedTo ? "ATTRIBUEE" : "A_ATTRIBUER";
      const { data: updated, error } = await admin.from("internal_missions")
        .update({ assigned_to: assignedTo, mission_status: status, updated_at: new Date().toISOString() })
        .eq("id", missionId).select("*").single();
      if (error) return reply(500, { error: "Réaffectation impossible." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "INTERNAL_MISSION_ASSIGNED",
        target_table: "internal_missions", target_id: missionId,
        before_data: { assigned_to: mission.assigned_to, mission_status: mission.mission_status },
        after_data: { assigned_to: assignedTo, mission_status: status }
      });
      return reply(200, { mission: updated });
    }

    if (action === "update_status") {
      const status = String(body.mission_status ?? "");
      const allowedPdg = ["A_ATTRIBUER","ATTRIBUEE","EN_COURS","EN_ATTENTE","TERMINEE","ANNULEE"];
      const allowedStaff = ["EN_COURS","EN_ATTENTE","TERMINEE"];
      if (isPdg) {
        if (!allowedPdg.includes(status)) return reply(400, { error: "Statut de mission invalide." });
      } else {
        if (mission.assigned_to !== user.id) return reply(403, { error: "Cette mission ne vous est pas attribuée." });
        if (!allowedStaff.includes(status)) return reply(400, { error: "Statut non autorisé pour un collaborateur." });
        const transitions: Record<string,string[]> = {
          ATTRIBUEE: ["EN_COURS"],
          EN_COURS: ["EN_ATTENTE","TERMINEE"],
          EN_ATTENTE: ["EN_COURS","TERMINEE"]
        };
        if (!(transitions[mission.mission_status] ?? []).includes(status)) {
          return reply(409, { error: "Cette transition de statut n'est pas autorisée." });
        }
      }
      const note = typeof body.completion_note === "string" ? body.completion_note.trim().slice(0, 4000) : mission.completion_note;
      const patch: Record<string, unknown> = {
        mission_status: status, completion_note: note, updated_at: new Date().toISOString()
      };
      if (status === "EN_COURS" && !mission.started_at) patch.started_at = new Date().toISOString();
      if (status === "TERMINEE") patch.completed_at = new Date().toISOString();
      if (status !== "TERMINEE") patch.completed_at = null;
      const { data: updated, error } = await admin.from("internal_missions")
        .update(patch).eq("id", missionId).select("*").single();
      if (error) return reply(500, { error: "Mise à jour de la mission impossible." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "INTERNAL_MISSION_STATUS_UPDATED",
        target_table: "internal_missions", target_id: missionId,
        before_data: { mission_status: mission.mission_status },
        after_data: { mission_status: status, completion_note: note }
      });
      return reply(200, { mission: updated });
    }
    return reply(400, { error: "Action inconnue. Utilisez create, assign ou update_status." });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});