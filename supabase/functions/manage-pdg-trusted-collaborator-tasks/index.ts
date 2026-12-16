import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json",
};
const modules = ["missions", "annonces", "agences", "partenaires", "reclamations", "rapports"];
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const reply = (status: number, body: Record<string, unknown>) =>
  new Response(JSON.stringify(body), { status, headers: cors });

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
      auth: { persistSession: false, autoRefreshToken: false },
    });
    const { data: authData, error: authError } = await userClient.auth.getUser(token);
    const user = authData.user;
    if (authError || !user) return reply(401, { error: "Session invalide." });

    const admin = createClient(url, service, { auth: { persistSession: false, autoRefreshToken: false } });
    
    const {data:globalControl,error:globalControlError}=await admin.from("pdg_global_controls").select("emergency_lockdown").eq("id",1).maybeSingle();
    if(globalControlError||!globalControl)return reply(503,{error:"État du verrouillage général indisponible.",code:"GLOBAL_LOCK_STATE_UNAVAILABLE"});
    if(globalControl.emergency_lockdown)return reply(423,{error:"ALERTE — VERROUILLAGE GÉNÉRAL. Les opérations administratives sont temporairement bloquées.",code:"GLOBAL_LOCKDOWN"});
const { data: pdgRole, error: roleError } = await admin.from("user_role_assignments")
      .select("id").eq("user_id", user.id).eq("role_code", "PDG_FONDATEUR")
      .eq("is_active", true).is("revoked_at", null).maybeSingle();
    if (roleError) return reply(500, { error: "Vérification des droits impossible." });

    const body = await req.json().catch(() => ({}));
    const action = String(body.action ?? "");

    if (pdgRole) {
      const { data: aal, error: aalError } = await userClient.auth.mfa.getAuthenticatorAssuranceLevel(token);
      if (aalError) return reply(401, { error: "Vérification de la double authentification impossible." });
      if (aal?.currentLevel !== "aal2") return reply(403, {
        error: "Double authentification obligatoire.",
        code: "MFA_REQUIRED",
      });

      if (action === "list") {
        const { data: tasks, error } = await admin.from("pdg_trusted_collaborator_tasks")
          .select("*").eq("pdg_user_id", user.id).order("created_at", { ascending: false }).limit(300);
        if (error) return reply(500, { error: "Lecture des tâches impossible." });
        const ids = [...new Set((tasks ?? []).map((t: any) => t.collaborator_id))];
        const { data: collaborators, error: collabError } = ids.length
          ? await admin.from("pdg_trusted_collaborators")
              .select("id,display_name,invited_email,accepted_by,accepted_at,expires_at,revoked_at")
              .in("id", ids)
          : { data: [], error: null };
        if (collabError) return reply(500, { error: "Lecture des collaborateurs impossible." });
        const byId = new Map((collaborators ?? []).map((x: any) => [x.id, x]));
        return reply(200, { tasks: (tasks ?? []).map((t: any) => ({ ...t, collaborator: byId.get(t.collaborator_id) ?? null })) });
      }

      if (action === "create") {
        const collaboratorId = String(body.collaborator_id ?? "");
        const title = String(body.title ?? "").trim();
        const description = typeof body.description === "string" ? body.description.trim() : "";
        const moduleCode = String(body.module_code ?? "");
        const dueAtRaw = String(body.due_at ?? "").trim();
        if (!uuid.test(collaboratorId)) return reply(400, { error: "Personne invitée invalide." });
        if (title.length < 3 || title.length > 180) return reply(400, { error: "Le titre doit contenir entre 3 et 180 caractères." });
        if (description.length > 5000) return reply(400, { error: "La description est trop longue (5 000 caractères maximum)." });
        if (!modules.includes(moduleCode)) return reply(400, { error: "Rubrique non autorisée." });
        let dueAt: string | null = null;
        if (dueAtRaw) {
          const parsed = new Date(dueAtRaw);
          if (!Number.isFinite(parsed.getTime()) || parsed.getTime() <= Date.now()) return reply(400, { error: "La date limite doit être une date future valide." });
          dueAt = parsed.toISOString();
        }
        const { data: collaborator, error: collaboratorError } = await admin.from("pdg_trusted_collaborators")
          .select("id,invited_email,display_name,allowed_modules,expires_at,revoked_at")
          .eq("id", collaboratorId).eq("pdg_user_id", user.id).maybeSingle();
        if (collaboratorError) return reply(500, { error: "Vérification de la personne invitée impossible." });
        if (!collaborator || collaborator.revoked_at || new Date(collaborator.expires_at).getTime() <= Date.now()) {
          return reply(404, { error: "Invitation introuvable, révoquée ou expirée." });
        }
        if (!(collaborator.allowed_modules ?? []).includes(moduleCode)) {
          return reply(403, { error: "Cette personne n'a pas l'autorisation pour cette rubrique." });
        }
        const { data: task, error: insertError } = await admin.from("pdg_trusted_collaborator_tasks")
          .insert({
            collaborator_id: collaboratorId, pdg_user_id: user.id, title,
            description: description || null, module_code: moduleCode, due_at: dueAt,
          }).select("*").single();
        if (insertError) return reply(500, { error: "Création de la tâche impossible." });
        const { error: auditError } = await admin.from("audit_logs").insert({
          actor_user_id: user.id, action_code: "PDG_TRUSTED_TASK_CREATED",
          target_table: "pdg_trusted_collaborator_tasks", target_id: task.id,
          after_data: { collaborator_id: collaboratorId, module_code: moduleCode, title, due_at: dueAt },
        });
        if (auditError) {
          await admin.from("pdg_trusted_collaborator_tasks")
            .update({ task_status: "ANNULEE", review_note: "Annulation automatique : journalisation impossible.", updated_at: new Date().toISOString() })
            .eq("id", task.id).eq("pdg_user_id", user.id);
          return reply(500, { error: "Tâche non activée : journalisation impossible. Réessaie." });
        }
        return reply(201, { task, message: "Tâche attribuée. La personne la verra dans son espace après connexion." });
      }

      if (action === "review") {
        const taskId = String(body.task_id ?? "");
        const nextStatus = String(body.status ?? "");
        const note = String(body.review_note ?? "").trim();
        if (!uuid.test(taskId) || !["VALIDE", "A_CORRIGER"].includes(nextStatus)) return reply(400, { error: "Décision de vérification invalide." });
        if (note.length < 5 || note.length > 2000) return reply(400, { error: "Ajoute un commentaire de 5 à 2 000 caractères." });
        const { data: before, error: readError } = await admin.from("pdg_trusted_collaborator_tasks")
          .select("id,task_status,review_note").eq("id", taskId).eq("pdg_user_id", user.id).maybeSingle();
        if (readError) return reply(500, { error: "Lecture de la tâche impossible." });
        if (!before) return reply(404, { error: "Tâche introuvable." });
        if (before.task_status !== "RAPPORT_SOUMIS") return reply(409, { error: "Cette tâche n'attend pas de vérification." });
        const now = new Date().toISOString();
        const { data: task, error: updateError } = await admin.from("pdg_trusted_collaborator_tasks")
          .update({ task_status: nextStatus, review_note: note, reviewed_by: user.id, reviewed_at: now, updated_at: now })
          .eq("id", taskId).eq("pdg_user_id", user.id).eq("task_status", "RAPPORT_SOUMIS").select("*").maybeSingle();
        if (updateError || !task) return reply(500, { error: "Enregistrement de la décision impossible." });
        const { error: auditError } = await admin.from("audit_logs").insert({
          actor_user_id: user.id, action_code: nextStatus === "VALIDE" ? "PDG_TRUSTED_TASK_APPROVED" : "PDG_TRUSTED_TASK_RETURNED",
          target_table: "pdg_trusted_collaborator_tasks", target_id: taskId,
          before_data: { task_status: before.task_status, review_note: before.review_note },
          after_data: { task_status: nextStatus, review_note: note },
        });
        if (auditError) {
          await admin.from("pdg_trusted_collaborator_tasks")
            .update({ task_status: before.task_status, review_note: before.review_note, reviewed_by: null, reviewed_at: null, updated_at: new Date().toISOString() })
            .eq("id", taskId).eq("pdg_user_id", user.id);
          return reply(500, { error: "Décision non confirmée : journalisation impossible." });
        }
        return reply(200, { task });
      }

      if (action === "cancel") {
        const taskId = String(body.task_id ?? "");
        if (!uuid.test(taskId)) return reply(400, { error: "Identifiant de tâche invalide." });
        const { data: before, error: readError } = await admin.from("pdg_trusted_collaborator_tasks")
          .select("id,task_status").eq("id", taskId).eq("pdg_user_id", user.id).maybeSingle();
        if (readError) return reply(500, { error: "Lecture de la tâche impossible." });
        if (!before) return reply(404, { error: "Tâche introuvable." });
        if (["VALIDE", "ANNULEE"].includes(before.task_status)) return reply(409, { error: "Cette tâche est déjà clôturée." });
        const now = new Date().toISOString();
        const { data: task, error: updateError } = await admin.from("pdg_trusted_collaborator_tasks")
          .update({ task_status: "ANNULEE", updated_at: now }).eq("id", taskId).eq("pdg_user_id", user.id).select("*").maybeSingle();
        if (updateError || !task) return reply(500, { error: "Annulation impossible." });
        const { error: auditError } = await admin.from("audit_logs").insert({
          actor_user_id: user.id, action_code: "PDG_TRUSTED_TASK_CANCELLED",
          target_table: "pdg_trusted_collaborator_tasks", target_id: taskId,
          before_data: { task_status: before.task_status }, after_data: { task_status: "ANNULEE" },
        });
        if (auditError) {
          await admin.from("pdg_trusted_collaborator_tasks").update({ task_status: before.task_status, updated_at: new Date().toISOString() }).eq("id", taskId).eq("pdg_user_id", user.id);
          return reply(500, { error: "Annulation non confirmée : journalisation impossible." });
        }
        return reply(200, { task });
      }
      return reply(400, { error: "Action PDG inconnue." });
    }

    const { data: profile, error: profileError } = await admin.from("user_profiles")
      .select("account_status").eq("user_id", user.id).maybeSingle();
    if (profileError) return reply(500, { error: "Vérification du compte impossible." });
    if (!profile || profile.account_status !== "ACTIF") return reply(403, { error: "Compte inactif." });

    const { data: collaboratorRows, error: collaboratorError } = await admin.from("pdg_trusted_collaborators")
      .select("id,pdg_user_id,allowed_modules,expires_at,revoked_at")
      .eq("accepted_by", user.id).not("accepted_at", "is", null)
      .is("revoked_at", null).gt("expires_at", new Date().toISOString()).limit(2);
    if (collaboratorError) return reply(500, { error: "Vérification de ton accès collaborateur impossible." });
    if (!collaboratorRows?.length) return reply(403, { error: "Aucun accès collaborateur actif n'est associé à ce compte." });
    if (collaboratorRows.length > 1) return reply(409, { error: "Plusieurs accès actifs ont été trouvés. Contacte le PDG." });
    const collaborator = collaboratorRows[0];

    if (action === "my_tasks") {
      const { data: tasks, error } = await admin.from("pdg_trusted_collaborator_tasks")
        .select("id,title,description,module_code,task_status,report_text,submitted_at,review_note,reviewed_at,due_at,created_at,updated_at")
        .eq("collaborator_id", collaborator.id).order("created_at", { ascending: false }).limit(100);
      if (error) return reply(500, { error: "Lecture de tes tâches impossible." });
      const allowed = collaborator.allowed_modules ?? [];
      return reply(200, { tasks: (tasks ?? []).filter((t: any) => allowed.includes(t.module_code)), collaborator: { id: collaborator.id, allowed_modules: allowed, expires_at: collaborator.expires_at } });
    }

    if (action === "start_task") {
      const taskId = String(body.task_id ?? "");
      if (!uuid.test(taskId)) return reply(400, { error: "Identifiant de tâche invalide." });
      const { data: task, error } = await admin.from("pdg_trusted_collaborator_tasks")
        .update({ task_status: "EN_COURS", updated_at: new Date().toISOString() })
        .eq("id", taskId).eq("collaborator_id", collaborator.id).eq("task_status", "A_FAIRE")
        .select("id,task_status,title,module_code").maybeSingle();
      if (error) return reply(500, { error: "Démarrage de la tâche impossible." });
      if (!task) return reply(409, { error: "Tâche introuvable ou déjà démarrée." });
      if (!(collaborator.allowed_modules ?? []).includes(task.module_code)) {
        await admin.from("pdg_trusted_collaborator_tasks").update({ task_status: "A_FAIRE", updated_at: new Date().toISOString() }).eq("id", taskId).eq("collaborator_id", collaborator.id);
        return reply(403, { error: "Cette rubrique ne fait plus partie de tes autorisations." });
      }
      const { error: auditError } = await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "TRUSTED_COLLABORATOR_TASK_STARTED",
        target_table: "pdg_trusted_collaborator_tasks", target_id: taskId,
        after_data: { task_status: "EN_COURS" },
      });
      if (auditError) {
        await admin.from("pdg_trusted_collaborator_tasks").update({ task_status: "A_FAIRE", updated_at: new Date().toISOString() }).eq("id", taskId).eq("collaborator_id", collaborator.id);
        return reply(500, { error: "Démarrage non confirmé : journalisation impossible." });
      }
      return reply(200, { task });
    }

    if (action === "submit_report") {
      const taskId = String(body.task_id ?? "");
      const report = String(body.report_text ?? "").trim();
      if (!uuid.test(taskId)) return reply(400, { error: "Identifiant de tâche invalide." });
      if (report.length < 10 || report.length > 10000) return reply(400, { error: "Le compte rendu doit contenir entre 10 et 10 000 caractères." });
      const { data: before, error: readError } = await admin.from("pdg_trusted_collaborator_tasks")
        .select("id,task_status,report_text,submitted_at,module_code").eq("id", taskId).eq("collaborator_id", collaborator.id).maybeSingle();
      if (readError) return reply(500, { error: "Lecture de la tâche impossible." });
      if (!before) return reply(404, { error: "Tâche introuvable." });
      if (!(collaborator.allowed_modules ?? []).includes(before.module_code)) return reply(403, { error: "Cette rubrique ne fait plus partie de tes autorisations." });
      if (!["A_FAIRE", "EN_COURS", "A_CORRIGER"].includes(before.task_status)) return reply(409, { error: "Cette tâche ne peut pas recevoir de nouveau compte rendu." });
      const now = new Date().toISOString();
      const { data: task, error: updateError } = await admin.from("pdg_trusted_collaborator_tasks")
        .update({ task_status: "RAPPORT_SOUMIS", report_text: report, submitted_at: now, review_note: null, reviewed_by: null, reviewed_at: null, updated_at: now })
        .eq("id", taskId).eq("collaborator_id", collaborator.id).select("id,title,task_status,submitted_at").maybeSingle();
      if (updateError || !task) return reply(500, { error: "Envoi du compte rendu impossible." });
      const { error: auditError } = await admin.from("audit_logs").insert({
        actor_user_id: user.id, action_code: "TRUSTED_COLLABORATOR_REPORT_SUBMITTED",
        target_table: "pdg_trusted_collaborator_tasks", target_id: taskId,
        before_data: { task_status: before.task_status },
        after_data: { task_status: "RAPPORT_SOUMIS", report_length: report.length },
      });
      if (auditError) {
        await admin.from("pdg_trusted_collaborator_tasks")
          .update({ task_status: before.task_status, report_text: before.report_text, submitted_at: before.submitted_at, updated_at: new Date().toISOString() })
          .eq("id", taskId).eq("collaborator_id", collaborator.id);
        return reply(500, { error: "Compte rendu non confirmé : journalisation impossible." });
      }
      return reply(200, { task, message: "Compte rendu transmis au PDG pour vérification." });
    }

    return reply(400, { error: "Action collaborateur inconnue." });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});