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
    
    const {data:globalControl,error:globalControlError}=await admin.from("pdg_global_controls").select("emergency_lockdown").eq("id",1).maybeSingle();
    if(globalControlError||!globalControl)return reply(503,{error:"État du verrouillage général indisponible.",code:"GLOBAL_LOCK_STATE_UNAVAILABLE"});
    if(globalControl.emergency_lockdown)return reply(423,{error:"ALERTE — VERROUILLAGE GÉNÉRAL. Les opérations administratives sont temporairement bloquées.",code:"GLOBAL_LOCKDOWN"});
const { data: pdg, error: pdgError } = await admin.from("user_role_assignments")
      .select("id").eq("user_id", user.id).eq("role_code", "PDG_FONDATEUR")
      .eq("is_active", true).is("revoked_at", null).maybeSingle();
    if (pdgError) return reply(500, { error: "Vérification des droits PDG impossible." });
    if (!pdg) return reply(403, { error: "Action réservée au PDG Fondateur." });
    const {data:aalData,error:aalError}=await userClient.auth.mfa.getAuthenticatorAssuranceLevel(authHeader.slice(7));
    if(aalError)return reply(401,{error:"Vérification de la double authentification impossible."});
    if(aalData?.currentLevel!=="aal2")return reply(403,{error:"Double authentification obligatoire. Configure ou valide ton application d'authentification puis réessaie.",code:"MFA_REQUIRED"});
    const body = await req.json();
    if (body.action === "list") {
      const { data: partners, error: listError } = await admin.from("partners")
        .select("id,business_name,partner_type,contact_phone,city,verification_status,created_at")
        .order("created_at", { ascending: false }).limit(100);
      if (listError) return reply(500, { error: "Lecture des profils partenaires impossible." });
      return reply(200, { partners: partners || [] });
    }
    const partnerId = String(body.partner_id ?? "");
    const decision = String(body.decision ?? "");
    if (!uuid.test(partnerId) || !["APPROUVER","REFUSER","SUSPENDRE"].includes(decision)) {
      return reply(400, { error: "Identifiant ou décision invalide." });
    }
    const { data: partner, error } = await admin.from("partners")
      .select("id,owner_user_id,verification_status,partner_type")
      .eq("id", partnerId).maybeSingle();
    if (error) return reply(500, { error: "Lecture du profil partenaire impossible." });
    if (!partner) return reply(404, { error: "Profil partenaire introuvable." });
    if (partner.owner_user_id === user.id) return reply(403, { error: "Vous ne pouvez pas vérifier votre propre profil." });
    const status = decision === "APPROUVER" ? "VERIFIE" : decision === "REFUSER" ? "REFUSE" : "SUSPENDU";
    const { data: updated, error: updateError } = await admin.from("partners")
      .update({ verification_status: status })
      .eq("id", partnerId).eq("verification_status", partner.verification_status)
      .select("id,owner_user_id,partner_type,verification_status").single();
    if (updateError) return reply(409, { error: "Le profil a peut-être déjà été modifié. Actualisez puis réessayez." });
    await admin.from("audit_logs").insert({
      actor_user_id: user.id,
      action_code: decision === "APPROUVER" ? "PARTNER_VERIFIED" : decision === "REFUSER" ? "PARTNER_REJECTED" : "PARTNER_SUSPENDED",
      target_table: "partners", target_id: partnerId,
      before_data: { verification_status: partner.verification_status },
      after_data: { verification_status: status, partner_type: partner.partner_type }
    });
    return reply(200, { partner: updated });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});