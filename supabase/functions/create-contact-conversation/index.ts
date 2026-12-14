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
    const requestId = String(body.contact_request_id ?? "");
    if (!uuid.test(requestId)) return reply(400, { error: "Demande de contact invalide." });
    const { data: request, error } = await admin.from("contact_requests")
      .select("id,listing_id,client_user_id,advertiser_user_id")
      .eq("id", requestId).maybeSingle();
    if (error) return reply(500, { error: "Lecture de la demande impossible." });
    if (!request) return reply(404, { error: "Demande de contact introuvable." });

    let authorized = request.client_user_id === user.id || request.advertiser_user_id === user.id;
    if (!authorized) {
      const { data: listing } = await admin.from("listings")
        .select("agency_id,assigned_member_user_id")
        .eq("id", request.listing_id).maybeSingle();
      if (listing?.agency_id && listing.assigned_member_user_id === user.id) {
        const { data: member } = await admin.from("agency_members")
          .select("permissions").eq("agency_id", listing.agency_id)
          .eq("user_id", user.id).eq("is_active", true).maybeSingle();
        authorized = member?.permissions?.demandes_gerer === true;
      }
    }
    if (!authorized) return reply(403, { error: "Vous ne participez pas à cette demande." });

    const { data: existing, error: existingError } = await admin.from("conversations")
      .select("id,listing_id,participant_one,participant_two,created_at")
      .eq("listing_id", request.listing_id)
      .eq("participant_one", request.client_user_id)
      .eq("participant_two", request.advertiser_user_id)
      .maybeSingle();
    if (existingError) return reply(500, { error: "Vérification de la conversation impossible." });
    if (existing) return reply(200, { conversation: existing, already_exists: true });

    const { data: conversation, error: insertError } = await admin.from("conversations").insert({
      listing_id: request.listing_id,
      participant_one: request.client_user_id,
      participant_two: request.advertiser_user_id
    }).select("id,listing_id,participant_one,participant_two,created_at").single();
    if (insertError) {
      if (insertError.code === "23505") {
        const { data: found } = await admin.from("conversations")
          .select("id,listing_id,participant_one,participant_two,created_at")
          .eq("listing_id", request.listing_id)
          .eq("participant_one", request.client_user_id)
          .eq("participant_two", request.advertiser_user_id).maybeSingle();
        if (found) return reply(200, { conversation: found, already_exists: true });
      }
      return reply(500, { error: "Création de la conversation impossible." });
    }
    await admin.from("audit_logs").insert({
      actor_user_id: user.id, action_code: "CONVERSATION_CREATED_FROM_CONTACT_REQUEST",
      target_table: "conversations", target_id: conversation.id,
      after_data: { contact_request_id: requestId, listing_id: request.listing_id }
    });
    return reply(201, { conversation, already_exists: false });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});