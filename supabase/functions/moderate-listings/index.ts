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
    if (!pdg) return reply(403, { error: "Modération réservée au PDG Fondateur." });
    const {data:aalData,error:aalError}=await userClient.auth.mfa.getAuthenticatorAssuranceLevel(authHeader.slice(7));
    if(aalError)return reply(401,{error:"Vérification de la double authentification impossible."});
    if(aalData?.currentLevel!=="aal2")return reply(403,{error:"Double authentification obligatoire. Configure ou valide ton application d'authentification puis réessaie.",code:"MFA_REQUIRED"});

    const body = await req.json();
    const action = String(body.action ?? "");
    const listingId = String(body.listing_id ?? "");
    if (!uuid.test(listingId)) return reply(400, { error: "Identifiant d'annonce invalide." });
    const { data: listing, error: listingError } = await admin.from("listings")
      .select("id,advertiser_user_id,agency_id,moderation_status,availability_status")
      .eq("id", listingId).maybeSingle();
    if (listingError) return reply(500, { error: "Lecture de l'annonce impossible." });
    if (!listing) return reply(404, { error: "Annonce introuvable." });
    if (listing.advertiser_user_id === user.id) return reply(403, { error: "Vous ne pouvez pas modérer votre propre annonce." });
    if (listing.agency_id) {
      const { data: owner } = await admin.from("agencies").select("owner_user_id").eq("id", listing.agency_id).maybeSingle();
      if (owner?.owner_user_id === user.id) return reply(403, { error: "Vous ne pouvez pas modérer une annonce de votre propre agence." });
    }

    if (action === "moderate_photo") {
      const photoId = String(body.photo_id ?? "");
      const decision = String(body.decision ?? "");
      const note = typeof body.note === "string" ? body.note.trim().slice(0, 1000) : null;
      if (!uuid.test(photoId) || !["APPROUVER","REFUSER"].includes(decision)) return reply(400, { error: "Photo ou décision invalide." });
      const { data: photo, error } = await admin.from("listing_photos")
        .select("id,photo_category,moderation_status")
        .eq("id", photoId).eq("listing_id", listingId).maybeSingle();
      if (error) return reply(500, { error: "Lecture de la photo impossible." });
      if (!photo) return reply(404, { error: "Photo introuvable pour cette annonce." });
      if (photo.moderation_status !== "EN_ATTENTE") return reply(409, { error: "Cette photo a déjà été traitée." });
      const status = decision === "APPROUVER" ? "APPROUVEE" : "REFUSEE";
      const { data: updated, error: updateError } = await admin.from("listing_photos")
        .update({ moderation_status: status })
        .eq("id", photoId).eq("moderation_status", "EN_ATTENTE")
        .select("id,photo_category,moderation_status").single();
      if (updateError) return reply(409, { error: "La photo a peut-être déjà été modérée." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: status === "APPROUVEE" ? "LISTING_PHOTO_APPROVED" : "LISTING_PHOTO_REJECTED",
        target_table: "listing_photos", target_id: photoId,
        before_data: { moderation_status: photo.moderation_status },
        after_data: { moderation_status: status, listing_id: listingId, note }
      });
      return reply(200, { photo: updated });
    }

    if (action === "moderate_listing") {
      const decision = String(body.decision ?? "");
      const note = typeof body.note === "string" ? body.note.trim().slice(0, 2000) : null;
      if (!["APPROUVER","REFUSER","CORRECTION_DEMANDEE","SUSPENDRE"].includes(decision)) return reply(400, { error: "Décision de modération invalide." });
      if (decision === "APPROUVER") {
        if (listing.moderation_status !== "EN_ATTENTE" && listing.moderation_status !== "SUSPENDUE") {
          return reply(409, { error: "Seule une annonce en attente ou suspendue peut être publiée." });
        }
        if (listing.availability_status !== "DISPONIBLE") return reply(409, { error: "Une annonce non disponible ne peut pas être publiée." });
        const { data: photos, error } = await admin.from("listing_photos")
          .select("photo_category,moderation_status").eq("listing_id", listingId);
        if (error) return reply(500, { error: "Vérification des photos impossible." });
        const required = ["EXTERIEUR","PORTAIL_ENTREE","COUR"];
        const approved = new Set((photos ?? []).filter((photo) => photo.moderation_status === "APPROUVEE").map((photo) => photo.photo_category));
        if (!required.every((category) => approved.has(category))) {
          return reply(409, { error: "Les trois photos obligatoires doivent être approuvées avant publication." });
        }
      } else if (decision !== "SUSPENDRE" && listing.moderation_status !== "EN_ATTENTE") {
        return reply(409, { error: "Cette annonce n'est pas en attente de modération." });
      }
      const statusMap: Record<string,string> = {
        APPROUVER: "PUBLIEE", REFUSER: "REFUSEE",
        CORRECTION_DEMANDEE: "CORRECTION_DEMANDEE", SUSPENDRE: "SUSPENDUE"
      };
      const newStatus = statusMap[decision];
      const { data: updated, error: updateError } = await admin.from("listings")
        .update({
          moderation_status: newStatus,
          moderated_by: user.id,
          moderated_at: new Date().toISOString(),
          moderation_note: note,
          updated_at: new Date().toISOString()
        }).eq("id", listingId).eq("moderation_status", listing.moderation_status)
        .select("id,listing_code,moderation_status,moderated_at,moderation_note").single();
      if (updateError) return reply(409, { error: "L'annonce a peut-être déjà été modifiée. Actualisez puis réessayez." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "LISTING_MODERATION_" + decision,
        target_table: "listings", target_id: listingId,
        before_data: { moderation_status: listing.moderation_status },
        after_data: { moderation_status: newStatus, note }
      });
      return reply(200, { listing: updated });
    }
    return reply(400, { error: "Action inconnue. Utilisez moderate_photo ou moderate_listing." });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});