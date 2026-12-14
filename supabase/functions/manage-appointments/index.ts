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

    if (action === "create") {
      const requestId = String(body.contact_request_id ?? "");
      const scheduledAt = new Date(String(body.scheduled_at ?? ""));
      if (!uuid.test(requestId) || Number.isNaN(scheduledAt.getTime()) || scheduledAt.getTime() <= Date.now()) {
        return reply(400, { error: "Demande ou date de rendez-vous invalide. Choisissez une date future." });
      }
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
          authorized = member?.permissions?.rendez_vous_gerer === true;
        }
      }
      if (!authorized) return reply(403, { error: "Vous ne participez pas à cette demande." });
      const { data: appointment, error: insertError } = await admin.from("appointments").insert({
        contact_request_id: request.id,
        listing_id: request.listing_id,
        client_user_id: request.client_user_id,
        advertiser_user_id: request.advertiser_user_id,
        scheduled_at: scheduledAt.toISOString(),
        appointment_status: "PROPOSE",
        notes: typeof body.notes === "string" ? body.notes.trim().slice(0, 2000) : null,
        created_by: user.id
      }).select("id,contact_request_id,listing_id,client_user_id,advertiser_user_id,scheduled_at,appointment_status,created_by,created_at").single();
      if (insertError) return reply(500, { error: "Création du rendez-vous impossible." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "APPOINTMENT_PROPOSED",
        target_table: "appointments", target_id: appointment.id,
        after_data: { scheduled_at: appointment.scheduled_at, listing_id: appointment.listing_id }
      });
      return reply(201, { appointment });
    }

    if (action === "confirm" || action === "cancel") {
      const appointmentId = String(body.appointment_id ?? "");
      if (!uuid.test(appointmentId)) return reply(400, { error: "Identifiant de rendez-vous invalide." });
      const { data: appointment, error } = await admin.from("appointments")
        .select("id,listing_id,client_user_id,advertiser_user_id,appointment_status,created_by")
        .eq("id", appointmentId).maybeSingle();
      if (error) return reply(500, { error: "Lecture du rendez-vous impossible." });
      if (!appointment) return reply(404, { error: "Rendez-vous introuvable." });
      const isParticipant = appointment.client_user_id === user.id || appointment.advertiser_user_id === user.id;
      let canActAsAgency = false;
      const { data: listing } = await admin.from("listings")
        .select("agency_id,assigned_member_user_id")
        .eq("id", appointment.listing_id).maybeSingle();
      if (listing?.agency_id && listing.assigned_member_user_id === user.id) {
        const { data: member } = await admin.from("agency_members")
          .select("permissions").eq("agency_id", listing.agency_id)
          .eq("user_id", user.id).eq("is_active", true).maybeSingle();
        canActAsAgency = member?.permissions?.rendez_vous_gerer === true;
      }
      if (!isParticipant && !canActAsAgency) return reply(403, { error: "Action non autorisée sur ce rendez-vous." });
      if (action === "confirm") {
        if (appointment.appointment_status !== "PROPOSE") return reply(409, { error: "Seule une proposition en attente peut être confirmée." });
        if (appointment.created_by === user.id) return reply(403, { error: "La personne qui a proposé le rendez-vous ne peut pas confirmer sa propre proposition." });
        if (!isParticipant && !canActAsAgency) return reply(403, { error: "Confirmation réservée à l'autre participant." });
      } else {
        if (!["PROPOSE","CONFIRME"].includes(appointment.appointment_status)) return reply(409, { error: "Ce rendez-vous ne peut plus être annulé." });
      }
      const newStatus = action === "confirm" ? "CONFIRME" : "ANNULE";
      const { data: updated, error: updateError } = await admin.from("appointments")
        .update({ appointment_status: newStatus, updated_by: user.id, updated_at: new Date().toISOString() })
        .eq("id", appointmentId).eq("appointment_status", appointment.appointment_status)
        .select("id,scheduled_at,appointment_status,updated_at").single();
      if (updateError) return reply(409, { error: "Le rendez-vous a peut-être déjà été modifié. Actualisez puis réessayez." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: action === "confirm" ? "APPOINTMENT_CONFIRMED" : "APPOINTMENT_CANCELLED",
        target_table: "appointments", target_id: appointmentId,
        before_data: { appointment_status: appointment.appointment_status },
        after_data: { appointment_status: newStatus }
      });
      return reply(200, { appointment: updated });
    }
    return reply(400, { error: "Action inconnue. Utilisez create, confirm ou cancel." });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});