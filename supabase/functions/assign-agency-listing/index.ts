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
    const agencyId = String(body.agency_id ?? "");
    const listingId = String(body.listing_id ?? "");
    const assigned = body.assigned_member_user_id === null ? null : String(body.assigned_member_user_id ?? "");
    if (!uuid.test(agencyId) || !uuid.test(listingId) || (assigned !== null && !uuid.test(assigned))) {
      return reply(400, { error: "Identifiants invalides." });
    }
    const { data: agency, error: agencyError } = await admin.from("agencies")
      .select("id,owner_user_id,account_status").eq("id", agencyId).maybeSingle();
    if (agencyError) return reply(500, { error: "Vérification de l'agence impossible." });
    if (!agency || agency.owner_user_id !== user.id) return reply(403, { error: "Action réservée au propriétaire principal de l'agence." });
    if (agency.account_status !== "ACTIF") return reply(403, { error: "Agence inactive." });
    const { data: listing, error: listingError } = await admin.from("listings")
      .select("id,assigned_member_user_id,availability_status")
      .eq("id", listingId).eq("agency_id", agencyId).maybeSingle();
    if (listingError) return reply(500, { error: "Vérification de l'annonce impossible." });
    if (!listing) return reply(404, { error: "Annonce introuvable." });
    if (["LOUE","VENDU","ARCHIVE"].includes(String(listing.availability_status))) {
      return reply(409, { error: "Cette annonce n'est plus réaffectable." });
    }
    if (assigned !== null) {
      const { data: member, error } = await admin.from("agency_members")
        .select("user_id,permissions").eq("agency_id", agencyId)
        .eq("user_id", assigned).eq("is_active", true).maybeSingle();
      if (error) return reply(500, { error: "Vérification du membre impossible." });
      if (!member || member.permissions?.annonces_consulter !== true) {
        return reply(400, { error: "Le membre doit être actif et disposer de la permission de consulter les annonces." });
      }
    }
    const { data: updated, error } = await admin.from("listings")
      .update({ assigned_member_user_id: assigned, updated_at: new Date().toISOString() })
      .eq("id", listingId).eq("agency_id", agencyId)
      .select("id,listing_code,assigned_member_user_id,updated_at").single();
    if (error) return reply(500, { error: "Réaffectation impossible." });
    await admin.from("audit_logs").insert({
      actor_user_id: user.id, action_code: "AGENCY_LISTING_REASSIGNED",
      target_table: "listings", target_id: listingId,
      before_data: { assigned_member_user_id: listing.assigned_member_user_id },
      after_data: { assigned_member_user_id: assigned, agency_id: agencyId }
    });
    return reply(200, { listing: updated });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});