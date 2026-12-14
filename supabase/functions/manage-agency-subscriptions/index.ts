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
const plans: Record<string, number> = { STARTER: 5000, BUSINESS: 10000, PREMIUM: 15000 };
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
    const action = String(body?.action ?? "");
    const agencyId = String(body?.agency_id ?? "");
    if (!uuid.test(agencyId)) return reply(400, { error: "Identifiant d'agence invalide." });

    const { data: agency, error: agencyError } = await admin.from("agencies")
      .select("id, owner_user_id, account_status, verification_status")
      .eq("id", agencyId).maybeSingle();
    if (agencyError) return reply(500, { error: "Vérification de l'agence impossible." });
    if (!agency || agency.owner_user_id !== user.id) return reply(403, { error: "Seul le propriétaire principal peut gérer l'abonnement." });
    if (agency.account_status !== "ACTIF" || agency.verification_status !== "VERIFIEE") {
      return reply(403, { error: "L'agence doit être active et vérifiée avant de souscrire." });
    }

    if (action === "request_quote") {
      const { data: sub, error } = await admin.from("agency_subscriptions").insert({
        agency_id: agencyId,
        plan_code: "AGENCE_PLUS",
        monthly_price_fcfa: null,
        subscription_status: "EN_ATTENTE"
      }).select("id, agency_id, plan_code, monthly_price_fcfa, subscription_status, created_at").single();
      if (error) {
        if (error.code === "23505") return reply(409, { error: "Une demande d'abonnement est déjà en attente pour cette agence." });
        return reply(500, { error: "Impossible d'enregistrer la demande de devis." });
      }
      await admin.from("audit_logs").insert({
        actor_user_id: user.id,
        action_code: "AGENCY_PLUS_QUOTE_REQUESTED",
        target_table: "agency_subscriptions",
        target_id: sub.id,
        after_data: { agency_id: agencyId, plan_code: "AGENCE_PLUS", status: "EN_ATTENTE" }
      });
      return reply(201, {
        subscription: sub,
        payment_status: "NON_INITIE",
        message: "Demande de devis AGENCE PLUS transmise à LOGIBF. Aucun paiement ni tarif n'a été fixé."
      });
    }

    if (action === "request") {
      const plan = String(body.plan_code ?? "");
      if (!Object.hasOwn(plans, plan)) {
        return reply(400, { error: "Forfait invalide. AGENCE PLUS nécessite un devis validé par LOGIBF." });
      }
      const { data: sub, error } = await admin.from("agency_subscriptions").insert({
        agency_id: agencyId,
        plan_code: plan,
        monthly_price_fcfa: plans[plan],
        subscription_status: "EN_ATTENTE"
      }).select("id, agency_id, plan_code, monthly_price_fcfa, subscription_status, created_at").single();
      if (error) {
        if (error.code === "23505") return reply(409, { error: "Une demande d'abonnement est déjà en attente pour cette agence." });
        return reply(500, { error: "Impossible d'enregistrer la demande d'abonnement." });
      }
      await admin.from("audit_logs").insert({
        actor_user_id: user.id,
        action_code: "AGENCY_SUBSCRIPTION_REQUESTED",
        target_table: "agency_subscriptions",
        target_id: sub.id,
        after_data: { agency_id: agencyId, plan_code: plan, monthly_price_fcfa: plans[plan], status: "EN_ATTENTE" }
      });
      return reply(201, {
        subscription: sub,
        payment_status: "NON_INITIE",
        message: "Demande enregistrée. Aucun paiement n'a été effectué. L'activation attendra la mise en place et la vérification du paiement par LOGIBF."
      });
    }

    if (action === "cancel") {
      const subscriptionId = String(body.subscription_id ?? "");
      if (!uuid.test(subscriptionId)) return reply(400, { error: "Identifiant d'abonnement invalide." });
      const { data: sub, error } = await admin.from("agency_subscriptions")
        .update({ subscription_status: "ANNULEE" })
        .eq("id", subscriptionId).eq("agency_id", agencyId)
        .eq("subscription_status", "EN_ATTENTE")
        .select("id, plan_code").maybeSingle();
      if (error) return reply(500, { error: "Annulation impossible." });
      if (!sub) return reply(404, { error: "Demande introuvable ou déjà traitée." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id,
        action_code: "AGENCY_SUBSCRIPTION_REQUEST_CANCELLED",
        target_table: "agency_subscriptions",
        target_id: sub.id,
        after_data: { agency_id: agencyId, plan_code: sub.plan_code }
      });
      return reply(200, { cancelled: true });
    }
    return reply(400, { error: "Action inconnue. Utilisez request ou cancel." });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});