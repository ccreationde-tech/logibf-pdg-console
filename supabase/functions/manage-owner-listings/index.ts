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
const propertyTypes = ["MAISON","APPARTEMENT","STUDIO","CHAMBRE","BOUTIQUE","LOCAL_COMMERCIAL","TERRAIN","AUTRE"];
const transactionTypes = ["LOCATION","VENTE"];
const availability = ["DISPONIBLE","NEGOCIATION","LOUE","VENDU","SUSPENDU","ARCHIVE"];
const categories = ["EXTERIEUR","PORTAIL_ENTREE","COUR","INTERIEUR","AUTRE"];
const editableFields = [
  "property_type","transaction_type","title","description","city","sector","neighborhood",
  "address_hint","latitude","longitude","price_fcfa","bedrooms","bathrooms","courtyard_type",
  "availability_status"
];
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
    const { data: role, error: roleError } = await admin.from("user_role_assignments")
      .select("id").eq("user_id", user.id).in("role_code", ["PROPRIETAIRE","AGENT_IMMOBILIER"])
      .eq("is_active", true).is("revoked_at", null).limit(1).maybeSingle();
    if (roleError) return reply(500, { error: "Vérification du statut propriétaire impossible." });
    if (!role) return reply(403, { error: "Votre compte doit être validé comme propriétaire ou agent immobilier avant de publier un bien." });
    const body = await req.json();
    const action = String(body.action ?? "");
    const listingId = body.listing_id ? String(body.listing_id) : "";

    if (action === "create") {
      const data = body.listing ?? {};
      if (!propertyTypes.includes(String(data.property_type)) ||
          !transactionTypes.includes(String(data.transaction_type)) ||
          typeof data.title !== "string" || !data.title.trim() ||
          typeof data.city !== "string" || !data.city.trim() ||
          !Number.isInteger(Number(data.price_fcfa)) || Number(data.price_fcfa) < 0) {
        return reply(400, { error: "Informations obligatoires de l'annonce invalides." });
      }
      const row: Record<string, unknown> = {
        listing_code: "LOG-" + crypto.randomUUID().replaceAll("-", "").slice(0, 12).toUpperCase(),
        advertiser_user_id: user.id, agency_id: null, assigned_member_user_id: null,
        property_type: data.property_type, transaction_type: data.transaction_type,
        title: data.title.trim().slice(0, 160),
        description: typeof data.description === "string" ? data.description.slice(0, 8000) : null,
        country_code: "BF", city: data.city.trim().slice(0, 120),
        sector: typeof data.sector === "string" ? data.sector.slice(0, 120) : null,
        neighborhood: typeof data.neighborhood === "string" ? data.neighborhood.slice(0, 160) : null,
        address_hint: typeof data.address_hint === "string" ? data.address_hint.slice(0, 300) : null,
        latitude: data.latitude ?? null, longitude: data.longitude ?? null,
        price_fcfa: Number(data.price_fcfa), bedrooms: data.bedrooms ?? null,
        bathrooms: data.bathrooms ?? null, courtyard_type: data.courtyard_type ?? null,
        availability_status: "DISPONIBLE", moderation_status: "BROUILLON"
      };
      const { data: created, error } = await admin.from("listings").insert(row)
        .select("id,listing_code,title,moderation_status,created_at").single();
      if (error) return reply(400, { error: "Création de l'annonce impossible. Vérifiez les champs fournis." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "OWNER_LISTING_CREATED",
        target_table: "listings", target_id: created.id,
        after_data: { listing_code: created.listing_code }
      });
      return reply(201, { listing: created });
    }

    if (!uuid.test(listingId)) return reply(400, { error: "Identifiant d'annonce invalide." });
    const { data: listing, error: listingError } = await admin.from("listings")
      .select("id,moderation_status,availability_status")
      .eq("id", listingId).eq("advertiser_user_id", user.id).is("agency_id", null).maybeSingle();
    if (listingError) return reply(500, { error: "Vérification de l'annonce impossible." });
    if (!listing) return reply(404, { error: "Annonce introuvable." });

    if (action === "update") {
      if (!["BROUILLON","CORRECTION_DEMANDEE"].includes(listing.moderation_status)) {
        return reply(409, { error: "Seuls les brouillons ou annonces à corriger peuvent être modifiés directement." });
      }
      const patch: Record<string, unknown> = {};
      for (const key of editableFields) {
        if (Object.hasOwn(body.listing ?? {}, key)) patch[key] = body.listing[key];
      }
      if (Object.keys(patch).length === 0) return reply(400, { error: "Aucune modification autorisée fournie." });
      if (patch.property_type && !propertyTypes.includes(String(patch.property_type))) return reply(400, { error: "Type de bien invalide." });
      if (patch.transaction_type && !transactionTypes.includes(String(patch.transaction_type))) return reply(400, { error: "Type de transaction invalide." });
      if (patch.availability_status && !availability.includes(String(patch.availability_status))) return reply(400, { error: "Disponibilité invalide." });
      if (patch.price_fcfa !== undefined && (!Number.isInteger(Number(patch.price_fcfa)) || Number(patch.price_fcfa) < 0)) return reply(400, { error: "Prix invalide." });
      patch.updated_at = new Date().toISOString();
      const { data: updated, error } = await admin.from("listings").update(patch)
        .eq("id", listingId).select("id,listing_code,title,moderation_status,updated_at").single();
      if (error) return reply(400, { error: "Modification impossible." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "OWNER_LISTING_UPDATED",
        target_table: "listings", target_id: listingId,
        after_data: { changed_fields: Object.keys(patch) }
      });
      return reply(200, { listing: updated });
    }

    if (action === "register_photo") {
      const category = String(body.photo_category ?? "");
      const path = String(body.storage_path ?? "");
      if (!categories.includes(category) || !path.startsWith(user.id + "/" + listingId + "/") ||
          path.includes("..") || path.length > 500) return reply(400, { error: "Catégorie ou chemin de photo invalide." });
      if (!["BROUILLON","CORRECTION_DEMANDEE"].includes(listing.moderation_status)) {
        return reply(409, { error: "Les photos ne peuvent être ajoutées qu'à un brouillon ou une annonce à corriger." });
      }
      const fileName = path.split("/").pop() ?? "";
      const folder = path.split("/").slice(0, -1).join("/");
      const { data: files, error: storageError } = await admin.storage.from("logibf-listing-media").list(folder, { search: fileName, limit: 100 });
      if (storageError || !files?.some((file) => file.name === fileName)) return reply(400, { error: "Fichier absent du stockage privé." });
      const { data: photo, error } = await admin.from("listing_photos").insert({
        listing_id: listingId, storage_path: path, photo_category: category,
        display_order: Number.isInteger(Number(body.display_order)) ? Number(body.display_order) : 0,
        moderation_status: "EN_ATTENTE"
      }).select("id,listing_id,photo_category,storage_path,moderation_status").single();
      if (error) return reply(400, { error: "Enregistrement de la photo impossible." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "OWNER_LISTING_PHOTO_REGISTERED",
        target_table: "listing_photos", target_id: photo.id,
        after_data: { listing_id: listingId, photo_category: category }
      });
      return reply(201, { photo });
    }

    if (action === "submit") {
      if (!["BROUILLON","CORRECTION_DEMANDEE"].includes(listing.moderation_status)) {
        return reply(409, { error: "Seuls les brouillons ou annonces à corriger peuvent être soumis." });
      }
      const { data: photos, error } = await admin.from("listing_photos")
        .select("photo_category").eq("listing_id", listingId);
      if (error) return reply(500, { error: "Vérification des photos impossible." });
      const present = new Set((photos ?? []).map((photo) => photo.photo_category));
      if (!["EXTERIEUR","PORTAIL_ENTREE","COUR"].every((category) => present.has(category))) {
        return reply(400, { error: "Ajoutez au minimum une photo de l'extérieur, du portail/entrée et de la cour." });
      }
      const { data: submitted, error: submitError } = await admin.from("listings").update({
        moderation_status: "EN_ATTENTE", moderation_note: null,
        moderated_by: null, moderated_at: null, updated_at: new Date().toISOString()
      }).eq("id", listingId).select("id,listing_code,moderation_status,updated_at").single();
      if (submitError) return reply(400, { error: "Envoi en modération impossible." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "OWNER_LISTING_SUBMITTED",
        target_table: "listings", target_id: listingId,
        after_data: { moderation_status: "EN_ATTENTE" }
      });
      return reply(200, { listing: submitted, message: "Annonce transmise à l'équipe LOGIBF pour vérification." });
    }
    if (action === "set_availability") {
      const status = String(body.availability_status ?? "");
      if (!availability.includes(status)) return reply(400, { error: "Disponibilité invalide." });
      if (listing.moderation_status !== "PUBLIEE") return reply(409, { error: "Seule une annonce publiée peut changer de disponibilité." });
      const { data: updated, error } = await admin.from("listings")
        .update({ availability_status: status, updated_at: new Date().toISOString() })
        .eq("id", listingId).select("id,listing_code,availability_status,updated_at").single();
      if (error) return reply(500, { error: "Mise à jour de la disponibilité impossible." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "OWNER_LISTING_AVAILABILITY_UPDATED",
        target_table: "listings", target_id: listingId,
        after_data: { availability_status: status }
      });
      return reply(200, { listing: updated });
    }
    return reply(400, { error: "Action inconnue. Utilisez create, update, register_photo, submit ou set_availability." });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});