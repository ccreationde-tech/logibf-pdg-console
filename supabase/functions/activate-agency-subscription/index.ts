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

    const { data: pdgRole, error: pdgError } = await admin.from("user_role_assignments")
      .select("id").eq("user_id", user.id).eq("role_code", "PDG_FONDATEUR")
      .eq("is_active", true).is("revoked_at", null).maybeSingle();
    if (pdgError) return reply(500, { error: "Vérification des droits PDG impossible." });
    if (!pdgRole) return reply(403, { error: "Action réservée au PDG Fondateur." });
    const {data:aalData,error:aalError}=await userClient.auth.mfa.getAuthenticatorAssuranceLevel(authHeader.slice(7));
    if(aalError)return reply(401,{error:"Vérification de la double authentification impossible."});
    if(aalData?.currentLevel!=="aal2")return reply(403,{error:"Double authentification obligatoire. Configure ou valide ton application d'authentification puis réessaie.",code:"MFA_REQUIRED"});
    const body = await req.json();
    const subscriptionId = String(body.subscription_id ?? "");
    const paymentId = String(body.payment_transaction_id ?? "");
    if (!uuid.test(subscriptionId) || !uuid.test(paymentId)) return reply(400, { error: "Identifiants invalides." });
    const { data, error } = await admin.rpc("activate_agency_subscription", {
      p_subscription_id: subscriptionId,
      p_payment_transaction_id: paymentId,
      p_reviewer_id: user.id
    });
    if (error) {
      const message = String(error.message ?? "");
      if (message.includes("confirmed matching payment required")) return reply(409, { error: "Aucun paiement confirmé correspondant à cette demande. L'abonnement reste en attente." });
      if (message.includes("subscription unavailable")) return reply(404, { error: "Demande introuvable ou déjà traitée." });
      if (message.includes("agency not eligible")) return reply(409, { error: "L'agence n'est pas active et vérifiée." });
      if (message.includes("not authorized")) return reply(403, { error: "Action réservée au PDG Fondateur." });
      return reply(400, { error: "Activation impossible." });
    }
    return reply(200, { subscription: data });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});