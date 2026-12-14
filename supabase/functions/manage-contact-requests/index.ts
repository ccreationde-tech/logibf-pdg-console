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
    const action = String(body.action ?? "");
    const requestId = String(body.contact_request_id ?? "");
    if (!uuid.test(requestId)) return reply(400, { error: "Identifiant de demande invalide." });
    const { data: request, error } = await admin.from("contact_requests")
      .select("id,listing_id,client_user_id,advertiser_user_id,request_status,outcome_code")
      .eq("id", requestId).maybeSingle();
    if (error) return reply(500, { error: "Lecture de la demande impossible." });
    if (!request) return reply(404, { error: "Demande introuvable." });

    const isClient = request.client_user_id === user.id;
    let canManage = request.advertiser_user_id === user.id;
    const { data: listing, error: listingError } = await admin.from("listings")
      .select("id,agency_id,assigned_member_user_id,transaction_type,availability_status")
      .eq("id", request.listing_id).maybeSingle();
    if (listingError) return reply(500, { error: "Vérification de l'annonce impossible." });
    if (!canManage && listing?.agency_id && listing.assigned_member_user_id === user.id) {
      const { data: member } = await admin.from("agency_members")
        .select("permissions").eq("agency_id", listing.agency_id)
        .eq("user_id", user.id).eq("is_active", true).maybeSingle();
      canManage = member?.permissions?.demandes_gerer === true;
    }

    if (action === "client_cancel") {
      if (!isClient) return reply(403, { error: "Seul le client peut annuler sa propre demande." });
      if (!["NOUVELLE","EN_COURS","RENDEZ_VOUS"].includes(request.request_status)) {
        return reply(409, { error: "Cette demande ne peut plus être annulée." });
      }
      const { data: updated, error: updateError } = await admin.from("contact_requests")
        .update({ request_status: "ANNULEE", updated_by: user.id, updated_at: new Date().toISOString() })
        .eq("id", requestId).select("id,request_status,updated_at").single();
      if (updateError) return reply(500, { error: "Annulation impossible." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "CONTACT_REQUEST_CANCELLED_BY_CLIENT",
        target_table: "contact_requests", target_id: requestId,
        after_data: { request_status: "ANNULEE" }
      });
      return reply(200, { request: updated });
    }

    if (!canManage) return reply(403, { error: "Vous n'êtes pas autorisé à gérer cette demande." });

    if (action === "update_status") {
      const status = String(body.request_status ?? "");
      if (!["EN_COURS","RENDEZ_VOUS","ANNULEE"].includes(status)) return reply(400, { error: "Statut invalide. Utilisez EN_COURS, RENDEZ_VOUS ou ANNULEE." });
      if (request.outcome_code) return reply(409, { error: "Cette demande possède déjà un résultat enregistré." });
      if (["TERMINEE","ANNULEE"].includes(request.request_status)) return reply(409, { error: "Cette demande est déjà clôturée." });
      const { data: updated, error: updateError } = await admin.from("contact_requests")
        .update({ request_status: status, updated_by: user.id, updated_at: new Date().toISOString(),
          result_note: typeof body.result_note === "string" ? body.result_note.trim().slice(0, 2000) : null })
        .eq("id", requestId).select("id,request_status,result_note,updated_at").single();
      if (updateError) return reply(500, { error: "Mise à jour impossible." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "CONTACT_REQUEST_STATUS_UPDATED",
        target_table: "contact_requests", target_id: requestId,
        before_data: { request_status: request.request_status },
        after_data: { request_status: status }
      });
      return reply(200, { request: updated });
    }

    if (action === "record_outcome") {
      const outcome = String(body.outcome_code ?? "");
      if (!["LOUE","VENDU","SANS_SUITE"].includes(outcome)) return reply(400, { error: "Résultat invalide." });
      if (request.outcome_code || ["TERMINEE","ANNULEE"].includes(request.request_status)) return reply(409, { error: "Cette demande est déjà clôturée." });
      if (outcome === "LOUE" && listing?.transaction_type !== "LOCATION") return reply(409, { error: "Le résultat LOUE concerne uniquement une annonce de location." });
      if (outcome === "VENDU" && listing?.transaction_type !== "VENTE") return reply(409, { error: "Le résultat VENDU concerne uniquement une annonce de vente." });
      const { data: updated, error: updateError } = await admin.from("contact_requests")
        .update({
          request_status: "TERMINEE", outcome_code: outcome,
          outcome_reported_by: user.id, outcome_reported_at: new Date().toISOString(),
          result_note: typeof body.result_note === "string" ? body.result_note.trim().slice(0, 2000) : null,
          updated_by: user.id, updated_at: new Date().toISOString()
        }).eq("id", requestId)
        .select("id,request_status,outcome_code,outcome_reported_at,result_note").single();
      if (updateError) return reply(500, { error: "Enregistrement du résultat impossible." });
      if (outcome === "LOUE" || outcome === "VENDU") {
        const availability = outcome === "LOUE" ? "LOUE" : "VENDU";
        await admin.from("listings").update({ availability_status: availability, updated_at: new Date().toISOString() })
          .eq("id", request.listing_id);
      }
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "CONTACT_REQUEST_OUTCOME_RECORDED",
        target_table: "contact_requests", target_id: requestId,
        after_data: { outcome_code: outcome, listing_id: request.listing_id }
      });
      return reply(200, {
        request: updated,
        listing_availability_updated: outcome === "LOUE" || outcome === "VENDU",
        note: "Résultat déclaré par l'annonceur. Il n'est pas considéré comme vérifié par LOGIBF sans contrôle complémentaire."
      });
    }
    return reply(400, { error: "Action inconnue. Utilisez client_cancel, update_status ou record_outcome." });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});