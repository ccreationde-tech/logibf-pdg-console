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
const roles = ["PROPRIETAIRE","AGENT_IMMOBILIER","PARTENAIRE_SERVICES","PARTENAIRE_COMMERCIAL"];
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
      const role = String(body.requested_role_code ?? "");
      if (!roles.includes(role)) return reply(400, { error: "Type de demande non autorisé." });
      const { data: existingRole, error: roleError } = await admin.from("user_role_assignments")
        .select("id").eq("user_id", user.id).eq("role_code", role)
        .eq("is_active", true).is("revoked_at", null).maybeSingle();
      if (roleError) return reply(500, { error: "Vérification du rôle impossible." });
      if (existingRole) return reply(409, { error: "Ce rôle est déjà actif sur votre compte." });
      const { data: request, error } = await admin.from("role_access_requests").insert({
        user_id: user.id, requested_role_code: role,
        request_reason: typeof body.request_reason === "string" ? body.request_reason.trim().slice(0, 2000) : null
      }).select("id,user_id,requested_role_code,request_status,created_at").single();
      if (error) {
        if (error.code === "23505") return reply(409, { error: "Une demande de ce type est déjà en attente." });
        return reply(500, { error: "Impossible de créer la demande." });
      }
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "ROLE_ACCESS_REQUEST_CREATED",
        target_table: "role_access_requests", target_id: request.id,
        after_data: { requested_role_code: role }
      });
      return reply(201, {
        request,
        document_upload_path_format: role === "PROPRIETAIRE" ? user.id + "/" + request.id + "/nom-du-document.pdf" : null,
        message: role === "PROPRIETAIRE" ? "Demande créée. Vous pouvez maintenant déposer vos justificatifs dans votre dossier privé." : "Demande transmise pour vérification."
      });
    }

    if (action === "attach_document") {
      const requestId = String(body.request_id ?? "");
      const path = String(body.storage_path ?? "");
      if (!uuid.test(requestId) || !path.startsWith(user.id + "/" + requestId + "/") ||
          path.includes("..") || path.length > 500) return reply(400, { error: "Demande ou chemin de document invalide." });
      const { data: request, error } = await admin.from("role_access_requests")
        .select("id,requested_role_code,document_paths,request_status")
        .eq("id", requestId).eq("user_id", user.id).maybeSingle();
      if (error) return reply(500, { error: "Lecture de la demande impossible." });
      if (!request || request.request_status !== "EN_ATTENTE" || request.requested_role_code !== "PROPRIETAIRE") {
        return reply(404, { error: "Demande propriétaire active introuvable." });
      }
      const fileName = path.split("/").pop() ?? "";
      const folder = path.split("/").slice(0, -1).join("/");
      const { data: files, error: storageError } = await admin.storage.from("logibf-owner-documents")
        .list(folder, { search: fileName, limit: 100 });
      if (storageError || !files?.some((file) => file.name === fileName)) {
        return reply(400, { error: "Document absent du stockage privé." });
      }
      const paths = Array.isArray(request.document_paths) ? request.document_paths as string[] : [];
      if (paths.includes(path)) return reply(200, { already_attached: true, document_count: paths.length });
      if (paths.length >= 5) return reply(409, { error: "Maximum de cinq justificatifs par demande." });
      const { error: updateError } = await admin.from("role_access_requests")
        .update({ document_paths: [...paths, path], updated_at: new Date().toISOString() })
        .eq("id", requestId).eq("user_id", user.id).eq("request_status", "EN_ATTENTE");
      if (updateError) return reply(500, { error: "Enregistrement du justificatif impossible." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "ROLE_ACCESS_DOCUMENT_ATTACHED",
        target_table: "role_access_requests", target_id: requestId,
        after_data: { document_count: paths.length + 1 }
      });
      return reply(200, { attached: true, document_count: paths.length + 1 });
    }

    if (action === "cancel") {
      const requestId = String(body.request_id ?? "");
      if (!uuid.test(requestId)) return reply(400, { error: "Identifiant de demande invalide." });
      const { data: request, error } = await admin.from("role_access_requests")
        .update({ request_status: "ANNULEE", reviewed_by: user.id, reviewed_at: new Date().toISOString(), updated_at: new Date().toISOString() })
        .eq("id", requestId).eq("user_id", user.id).eq("request_status", "EN_ATTENTE")
        .select("id,requested_role_code").maybeSingle();
      if (error) return reply(500, { error: "Annulation impossible." });
      if (!request) return reply(404, { error: "Demande introuvable ou déjà traitée." });
      await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "ROLE_ACCESS_REQUEST_CANCELLED",
        target_table: "role_access_requests", target_id: requestId,
        after_data: { requested_role_code: request.requested_role_code }
      });
      return reply(200, { cancelled: true });
    }
    return reply(400, { error: "Action inconnue. Utilisez create, attach_document ou cancel." });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});