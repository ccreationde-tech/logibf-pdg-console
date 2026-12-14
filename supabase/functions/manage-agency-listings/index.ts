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
    const action = String(body.action ?? "");
    const agencyId = String(body.agency_id ?? "");
    if (!uuid.test(agencyId)) return reply(400, { error: "Identifiant d'agence invalide." });

    const { data: agency, error: agencyError } = await admin.from("agencies")
      .select("id,owner_user_id,account_status,verification_status")
      .eq("id", agencyId).maybeSingle();
    if (agencyError) return reply(500, { error: "Vérification de l'agence impossible." });
    if (!agency || agency.account_status !== "ACTIF") return reply(403, { error: "Agence introuvable ou inactive." });

    const isOwner = agency.owner_user_id === user.id;
    let membership: Record<string, unknown> | null = null;
    if (!isOwner) {
      const { data: member, error } = await admin.from("agency_members")
        .select("id,role_in_agency,permissions,is_active")
        .eq("agency_id", agencyId).eq("user_id", user.id).eq("is_active", true).maybeSingle();
      if (error) return reply(500, { error: "Vérification des accès impossible." });
      if (!member) return reply(403, { error: "Vous ne faites pas partie de cette équipe." });
      membership = member as Record<string, unknown>;
    }
    const permissions = (membership?.permissions ?? {}) as Record<string, unknown>;
    const can = (key: string) => isOwner || permissions[key] === true;
    const listingId = body.listing_id ? String(body.listing_id) : "";

    if (action === "create") {
      if (!can("annonces_creer")) return reply(403, { error: "Permission de création d'annonce non accordée." });
      const data = body.listing ?? {};
      if (!propertyTypes.includes(String(data.property_type)) ||
          !transactionTypes.includes(String(data.transaction_type)) ||
          typeof data.title !== "string" || !data.title.trim() ||
          typeof data.city !== "string" || !data.city.trim() ||
          !Number.isInteger(Number(data.price_fcfa)) || Number(data.price_fcfa) < 0) {
        return reply(400, { error: "Informations obligatoires de l'annonce invalides." });
      }
      let assigned = isOwner ? (body.assigned_member_user_id ? String(body.assigned_member_user_id) : null) : user.id;
      if (assigned) {
        if (!uuid.test(assigned)) return reply(400, { error: "Membre affecté invalide." });
        if (assigned !== user.id || isOwner) {
          const { data: activeMember, error } = await admin.from("agency_members")
            .select("user_id,permissions").eq("agency_id", agencyId).eq("user_id", assigned).eq("is_active", true).maybeSingle();
          if (error) return reply(500, { error: "Vérification du membre affecté impossible." });
          if (!activeMember || activeMember.permissions?.annonces_consulter !== true) return reply(400, { error: "Le membre affecté doit être actif et disposer de la permission de consulter les annonces." });
        }
      }
      const row: Record<string, unknown> = {
        listing_code: "LOG-" + crypto.randomUUID().replaceAll("-", "").slice(0, 12).toUpperCase(),
        advertiser_user_id: agency.owner_user_id,
        agency_id: agencyId,
        assigned_member_user_id: assigned,
        property_type: data.property_type,
        transaction_type: data.transaction_type,
        title: data.title.trim().slice(0, 160),
        description: typeof data.description === "string" ? data.description.slice(0, 8000) : null,
        country_code: "BF",
        city: data.city.trim().slice(0, 120),
        sector: typeof data.sector === "string" ? data.sector.slice(0, 120) : null,
        neighborhood: typeof data.neighborhood === "string" ? data.neighborhood.slice(0, 160) : null,
        address_hint: typeof data.address_hint === "string" ? data.address_hint.slice(0, 300) : null,
        latitude: data.latitude ?? null,
        longitude: data.longitude ?? null,
        price_fcfa: Number(data.price_fcfa),
        bedrooms: data.bedrooms ?? null,
        bathrooms: data.bathrooms ?? null,
        courtyard_type: data.courtyard_type ?? null,
        availability_status: "DISPONIBLE",
        moderation_status: "BROUILLON"
      };
      const { data: created, error } = await admin.from("listings").insert(row)
        .select("id,listing_code,agency_id,assigned_member_user_id,title,moderation_status,created_at").single();
      if (error) return reply(400, { error: "Création de l'annonce impossible. Vérifiez les champs fournis." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "AGENCY_LISTING_CREATED",
        target_table: "listings", target_id: created.id,
        after_data: { agency_id: agencyId, listing_code: created.listing_code, assigned_member_user_id: assigned }
      });
      return reply(201, { listing: created });
    }

    if (action === "update") {
      if (!uuid.test(listingId)) return reply(400, { error: "Identifiant d'annonce invalide." });
      const { data: current, error: readError } = await admin.from("listings")
        .select("id,agency_id,assigned_member_user_id,moderation_status")
        .eq("id", listingId).eq("agency_id", agencyId).maybeSingle();
      if (readError) return reply(500, { error: "Lecture de l'annonce impossible." });
      if (!current) return reply(404, { error: "Annonce introuvable." });
      if (!isOwner && current.assigned_member_user_id !== user.id) return reply(403, { error: "Cette annonce ne vous est pas affectée." });
      if (!can("annonces_modifier")) return reply(403, { error: "Permission de modification non accordée." });
      if (current.moderation_status === "PUBLIEE" || current.moderation_status === "EN_ATTENTE") {
        return reply(409, { error: "Une annonce publiée ou en attente doit repasser par le processus de correction avant modification." });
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
        .eq("id", listingId).eq("agency_id", agencyId)
        .select("id,listing_code,title,moderation_status,updated_at").single();
      if (error) return reply(400, { error: "Modification de l'annonce impossible." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "AGENCY_LISTING_UPDATED",
        target_table: "listings", target_id: listingId,
        after_data: { changed_fields: Object.keys(patch) }
      });
      return reply(200, { listing: updated });
    }

    if (action === "register_photo") {
      if (!uuid.test(listingId)) return reply(400, { error: "Identifiant d'annonce invalide." });
      const category = String(body.photo_category ?? "");
      const path = String(body.storage_path ?? "");
      if (!categories.includes(category) || !path.startsWith(user.id + "/" + listingId + "/") ||
          path.includes("..") || path.length > 500) {
        return reply(400, { error: "Catégorie ou chemin de photo invalide." });
      }
      const { data: listing, error } = await admin.from("listings")
        .select("id,assigned_member_user_id,moderation_status")
        .eq("id", listingId).eq("agency_id", agencyId).maybeSingle();
      if (error) return reply(500, { error: "Vérification de l'annonce impossible." });
      if (!listing) return reply(404, { error: "Annonce introuvable." });
      if (!isOwner && listing.assigned_member_user_id !== user.id) return reply(403, { error: "Cette annonce ne vous est pas affectée." });
      if (!can("annonces_creer") && !can("annonces_modifier")) return reply(403, { error: "Permission de gestion des photos non accordée." });
      if (!["BROUILLON","CORRECTION_DEMANDEE"].includes(listing.moderation_status)) return reply(409, { error: "Les photos ne peuvent être ajoutées qu'à un brouillon ou une annonce à corriger." });
      const fileName = path.split("/").pop() ?? "";
      const folder = path.split("/").slice(0, -1).join("/");
      const { data: files, error: storageError } = await admin.storage.from("logibf-listing-media").list(folder, { search: fileName, limit: 100 });
      if (storageError || !files?.some((file) => file.name === fileName)) return reply(400, { error: "Fichier absent du stockage privé." });
      const { data: photo, error: insertError } = await admin.from("listing_photos").insert({
        listing_id: listingId, storage_path: path, photo_category: category,
        display_order: Number.isInteger(Number(body.display_order)) ? Number(body.display_order) : 0,
        moderation_status: "EN_ATTENTE"
      }).select("id,listing_id,photo_category,storage_path,moderation_status").single();
      if (insertError) return reply(400, { error: "Enregistrement de la photo impossible." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "AGENCY_LISTING_PHOTO_REGISTERED",
        target_table: "listing_photos", target_id: photo.id,
        after_data: { listing_id: listingId, photo_category: category }
      });
      return reply(201, { photo });
    }

    if (action === "submit") {
      if (!uuid.test(listingId)) return reply(400, { error: "Identifiant d'annonce invalide." });
      if (!can("annonces_soumettre")) return reply(403, { error: "Permission d'envoi en modération non accordée." });
      if (agency.verification_status !== "VERIFIEE") return reply(403, { error: "L'agence doit être vérifiée avant de soumettre des annonces." });
      const { data: listing, error } = await admin.from("listings")
        .select("id,assigned_member_user_id,moderation_status")
        .eq("id", listingId).eq("agency_id", agencyId).maybeSingle();
      if (error) return reply(500, { error: "Vérification de l'annonce impossible." });
      if (!listing) return reply(404, { error: "Annonce introuvable." });
      if (!isOwner && listing.assigned_member_user_id !== user.id) return reply(403, { error: "Cette annonce ne vous est pas affectée." });
      if (!["BROUILLON","CORRECTION_DEMANDEE"].includes(listing.moderation_status)) return reply(409, { error: "Seuls les brouillons ou annonces à corriger peuvent être soumis." });
      const { data: photos, error: photoError } = await admin.from("listing_photos")
        .select("photo_category").eq("listing_id", listingId);
      if (photoError) return reply(500, { error: "Vérification des photos impossible." });
      const present = new Set((photos ?? []).map((photo) => photo.photo_category));
      const required = ["EXTERIEUR","PORTAIL_ENTREE","COUR"];
      if (!required.every((category) => present.has(category))) {
        return reply(400, { error: "Ajoutez au minimum une photo de l'extérieur, du portail/entrée et de la cour." });
      }
      const { data: submitted, error: submitError } = await admin.from("listings").update({
        moderation_status: "EN_ATTENTE", moderation_note: null, moderated_by: null,
        moderated_at: null, updated_at: new Date().toISOString()
      }).eq("id", listingId).eq("agency_id", agencyId)
        .select("id,listing_code,moderation_status,updated_at").single();
      if (submitError) return reply(400, { error: "Envoi en modération impossible." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "AGENCY_LISTING_SUBMITTED",
        target_table: "listings", target_id: listingId,
        after_data: { moderation_status: "EN_ATTENTE" }
      });
      return reply(200, { listing: submitted, message: "Annonce transmise à l'équipe LOGIBF pour vérification." });
    }

    if (action === "set_availability") {
      if (!uuid.test(listingId)) return reply(400, { error: "Identifiant d'annonce invalide." });
      const status = String(body.availability_status ?? "");
      if (!availability.includes(status)) return reply(400, { error: "Disponibilité invalide." });
      const { data: listing, error } = await admin.from("listings")
        .select("id,assigned_member_user_id,moderation_status")
        .eq("id", listingId).eq("agency_id", agencyId).maybeSingle();
      if (error) return reply(500, { error: "Lecture de l'annonce impossible." });
      if (!listing) return reply(404, { error: "Annonce introuvable." });
      if (!isOwner && listing.assigned_member_user_id !== user.id) return reply(403, { error: "Cette annonce ne vous est pas affectée." });
      if (!can("annonces_modifier")) return reply(403, { error: "Permission de modification non accordée." });
      if (listing.moderation_status !== "PUBLIEE") return reply(409, { error: "Seule une annonce publiée peut changer de disponibilité." });
      const { data: updated, error: updateError } = await admin.from("listings")
        .update({ availability_status: status, updated_at: new Date().toISOString() })
        .eq("id", listingId).eq("agency_id", agencyId)
        .select("id,listing_code,availability_status,updated_at").single();
      if (updateError) return reply(500, { error: "Mise à jour de la disponibilité impossible." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "AGENCY_LISTING_AVAILABILITY_UPDATED",
        target_table: "listings", target_id: listingId,
        after_data: { agency_id: agencyId, availability_status: status }
      });
      return reply(200, { listing: updated });
    }
    return reply(400, { error: "Action inconnue. Utilisez create, update, register_photo, submit ou set_availability." });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});