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
    const body = await req.json();
    const partnerType = String(body.partner_type ?? "");
    const role = partnerType === "SERVICES" ? "PARTENAIRE_SERVICES" :
      partnerType === "COMMERCIAL" ? "PARTENAIRE_COMMERCIAL" : "";
    if (!role) return reply(400, { error: "Type de partenaire invalide." });
    const { data: roleRow, error: roleError } = await admin.from("user_role_assignments")
      .select("id").eq("user_id", user.id).eq("role_code", role)
      .eq("is_active", true).is("revoked_at", null).maybeSingle();
    if (roleError) return reply(500, { error: "Vérification du rôle partenaire impossible." });
    if (!roleRow) return reply(403, { error: "Votre demande de statut partenaire doit être approuvée avant de créer votre profil." });

    const businessName = String(body.business_name ?? "").trim();
    if (!businessName || businessName.length > 180) return reply(400, { error: "Nom de l'entreprise ou de l'activité invalide." });
    const payload = {
      owner_user_id: user.id,
      partner_type: partnerType,
      business_name: businessName,
      contact_phone: typeof body.contact_phone === "string" ? body.contact_phone.trim().slice(0, 40) : null,
      city: typeof body.city === "string" ? body.city.trim().slice(0, 120) : null
    };
    const { data: existing, error: existingError } = await admin.from("partners")
      .select("id,verification_status").eq("owner_user_id", user.id)
      .eq("partner_type", partnerType).maybeSingle();
    if (existingError) return reply(500, { error: "Lecture du profil partenaire impossible." });
    if (existing) {
      const { data: updated, error } = await admin.from("partners")
        .update({ business_name: payload.business_name, contact_phone: payload.contact_phone, city: payload.city,
          verification_status: existing.verification_status === "REFUSE" ? "A_VERIFIER" : existing.verification_status === "VERIFIE" ? "EN_EXAMEN" : existing.verification_status })
        .eq("id", existing.id).select("id,partner_type,business_name,contact_phone,city,verification_status").single();
      if (error) return reply(500, { error: "Mise à jour du profil partenaire impossible." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "PARTNER_PROFILE_UPDATED",
        target_table: "partners", target_id: existing.id,
        after_data: { partner_type: partnerType }
      });
      return reply(200, { partner: updated });
    }
    const { data: created, error } = await admin.from("partners").insert(payload)
      .select("id,partner_type,business_name,contact_phone,city,verification_status").single();
    if (error) return reply(500, { error: "Création du profil partenaire impossible." });
    await admin.from("audit_logs").insert({
      actor_user_id: user.id, action_code: "PARTNER_PROFILE_CREATED",
      target_table: "partners", target_id: created.id,
      after_data: { partner_type: partnerType }
    });
    return reply(201, { partner: created });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});