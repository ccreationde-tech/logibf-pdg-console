import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json",
};

function reply(status: number, body: Record<string, unknown>) {
  return new Response(JSON.stringify(body), { status, headers: cors });
}
async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function validUuid(value: string) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}
const allowedRoles = ["GESTIONNAIRE", "AGENT", "COMMERCIAL", "LECTURE"];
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
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!url || !anonKey || !serviceKey) return reply(500, { error: "Configuration serveur incomplète." });

    const token = authHeader.slice(7);
    const userClient = createClient(url, anonKey, {
      global: { headers: { Authorization: authHeader } },
      auth: { persistSession: false, autoRefreshToken: false }
    });
    const { data: userData, error: userError } = await userClient.auth.getUser(token);
    const user = userData.user;
    if (userError || !user?.email) return reply(401, { error: "Session invalide." });

    const admin = createClient(url, serviceKey, { auth: { persistSession: false, autoRefreshToken: false } });
    const body = await req.json();
    const action = String(body?.action ?? "");

    if (action === "accept") {
      const supplied = String(body.token ?? "").trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(supplied)) return reply(400, { error: "Code d'invitation invalide." });
      const { data, error } = await admin.rpc("accept_agency_invitation", {
        p_token_hash: await sha256(supplied),
        p_user_id: user.id,
        p_user_email: user.email.toLowerCase()
      });
      if (error) return reply(400, { error: "Invitation invalide, expirée, déjà utilisée ou liée à une autre adresse e-mail." });
      return reply(200, data as Record<string, unknown>);
    }

    if (action !== "create" && action !== "revoke") {
      return reply(400, { error: "Action inconnue. Utilisez create, revoke ou accept." });
    }

    const agencyId = String(body.agency_id ?? "");
    if (!validUuid(agencyId)) return reply(400, { error: "Identifiant d'agence invalide." });

    const { data: agency, error: agencyError } = await admin
      .from("agencies")
      .select("id, owner_user_id, account_status")
      .eq("id", agencyId)
      .maybeSingle();
    if (agencyError) return reply(500, { error: "Vérification de l'agence impossible." });
    if (!agency || agency.owner_user_id !== user.id) return reply(403, { error: "Seul le propriétaire principal de l'agence peut gérer les invitations." });
    if (agency.account_status !== "ACTIF") return reply(403, { error: "L'agence doit être active pour gérer son équipe." });

    if (action === "create") {
      const email = String(body.email ?? "").trim().toLowerCase();
      const role = String(body.role ?? "");
      const hours = Number(body.expires_in_hours ?? 72);
      const permissions = body.permissions ?? {};
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return reply(400, { error: "Adresse e-mail invalide." });
      if (email === user.email.toLowerCase()) return reply(400, { error: "Le propriétaire principal ne peut pas s'inviter lui-même." });
      if (!allowedRoles.includes(role)) return reply(400, { error: "Rôle d'agence non autorisé." });
      if (!Number.isInteger(hours) || hours < 1 || hours > 168) return reply(400, { error: "Durée invalide (1 à 168 heures)." });
      if (!permissions || typeof permissions !== "object" || Array.isArray(permissions) ||
          new TextEncoder().encode(JSON.stringify(permissions)).length > 4096 ||
          Object.keys(permissions).some((key) => !rolePermissions[role]?.includes(key)) ||
          Object.values(permissions).some((value) => typeof value !== "boolean")) {
        return reply(400, { error: "Permissions invalides. Utilisez uniquement les autorisations prévues." });
      }
      const { data: existing } = await admin.from("agency_members")
        .select("id").eq("agency_id", agencyId).eq("user_id", user.id).limit(1);
      // Membership of the owner is not required; the agencies.owner_user_id field is authoritative.
      const raw = new Uint8Array(32);
      crypto.getRandomValues(raw);
      const invitationToken = [...raw].map((b) => b.toString(16).padStart(2, "0")).join("");
      const expiresAt = new Date(Date.now() + hours * 3600 * 1000).toISOString();
      const { data: invitation, error } = await admin.from("agency_invitations").insert({
        agency_id: agencyId,
        invited_email: email,
        role_in_agency: role,
        permissions,
        token_hash: await sha256(invitationToken),
        invited_by: user.id,
        expires_at: expiresAt
      }).select("id, agency_id, invited_email, role_in_agency, expires_at").single();
      if (error) {
        if (error.code === "23505") return reply(409, { error: "Une invitation active existe déjà pour cette adresse dans cette agence." });
        return reply(500, { error: "Impossible de créer l'invitation." });
      }
      await admin.from("audit_logs").insert({
        actor_user_id: user.id,
        action_code: "AGENCY_INVITATION_CREATED",
        target_table: "agency_invitations",
        target_id: invitation.id,
        after_data: { agency_id: agencyId, invited_email: email, role, expires_at: expiresAt }
      });
      return reply(201, {
        invitation,
        invitation_token: invitationToken,
        instruction: "Transmettez ce code uniquement à la personne invitée. Il ne sera plus affiché."
      });
    }

    const invitationId = String(body.invitation_id ?? "");
    if (!validUuid(invitationId)) return reply(400, { error: "Identifiant d'invitation invalide." });
    const { data: invitation, error: revokeError } = await admin.from("agency_invitations")
      .update({ revoked_at: new Date().toISOString() })
      .eq("id", invitationId).eq("agency_id", agencyId)
      .is("accepted_at", null).is("revoked_at", null)
      .select("id, invited_email").maybeSingle();
    if (revokeError) return reply(500, { error: "Révocation impossible." });
    if (!invitation) return reply(404, { error: "Invitation introuvable, déjà acceptée ou déjà révoquée." });
    await admin.from("audit_logs").insert({
      actor_user_id: user.id,
      action_code: "AGENCY_INVITATION_REVOKED",
      target_table: "agency_invitations",
      target_id: invitation.id,
      after_data: { agency_id: agencyId, invited_email: invitation.invited_email }
    });
    return reply(200, { revoked: true });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});