import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json",
};

function reply(status: number, body: Record<string, unknown>) {
  return new Response(JSON.stringify(body), { status, headers: cors });
}

async function sha256(value: string): Promise<string> {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return reply(405, { error: "Méthode non autorisée." });

  try {
    const authHeader = req.headers.get("Authorization");
    if (!authHeader?.startsWith("Bearer ")) return reply(401, { error: "Connexion requise." });

    const url = Deno.env.get("SUPABASE_URL");
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!url || !anonKey || !serviceKey) {
      return reply(500, { error: "Configuration serveur incomplète." });
    }

    const token = authHeader.slice(7);
    const userClient = createClient(url, anonKey, {
      global: { headers: { Authorization: authHeader } },
      auth: { persistSession: false, autoRefreshToken: false },
    });
    const { data: userData, error: userError } = await userClient.auth.getUser(token);
    const user = userData.user;
    if (userError || !user || !user.email) return reply(401, { error: "Session invalide." });

    const admin = createClient(url, serviceKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    });

    const body = await req.json();
    const action = body?.action;

    const { data: globalControl, error: globalControlError } = await admin
      .from("pdg_global_controls")
      .select("emergency_lockdown")
      .eq("id", 1)
      .maybeSingle();
    if (globalControlError || !globalControl) {
      return reply(503, { error: "État du verrouillage général indisponible.", code: "GLOBAL_LOCK_STATE_UNAVAILABLE" });
    }
    if (globalControl.emergency_lockdown) {
      return reply(423, { error: "ALERTE — VERROUILLAGE GÉNÉRAL. Les opérations administratives sont temporairement bloquées.", code: "GLOBAL_LOCKDOWN" });
    }

    // Acceptation autonome : le jeton à usage unique et l'e-mail authentifié sont
    // vérifiés atomiquement par la RPC. Aucun droit PDG n'est requis pour accepter.
    if (action === "accept") {
      const suppliedToken = String(body.token ?? "").trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(suppliedToken)) {
        return reply(400, { error: "Code d'invitation invalide." });
      }
      const { data, error } = await admin.rpc("accept_internal_staff_invitation", {
        p_token_hash: await sha256(suppliedToken),
        p_user_id: user.id,
        p_user_email: user.email.toLowerCase(),
      });
      if (error) {
        return reply(400, { error: "Invitation invalide, expirée, déjà utilisée ou liée à une autre adresse e-mail." });
      }
      return reply(200, data as Record<string, unknown>);
    }

    // Toutes les actions de gestion restent réservées au PDG et à la MFA.
    const { data: pdgRole, error: pdgError } = await admin
      .from("user_role_assignments")
      .select("id")
      .eq("user_id", user.id)
      .eq("role_code", "PDG_FONDATEUR")
      .eq("is_active", true)
      .is("revoked_at", null)
      .maybeSingle();

    if (pdgError) return reply(500, { error: "Vérification des droits impossible." });
    if (!pdgRole) return reply(403, { error: "Accès réservé au PDG fondateur.", code: "PDG_REQUIRED" });

    const { data: aalData, error: aalError } = await userClient.auth.mfa.getAuthenticatorAssuranceLevel(token);
    if (aalError) return reply(401, { error: "Vérification de la double authentification impossible." });
    if (aalData?.currentLevel !== "aal2") {
      return reply(403, { error: "Double authentification obligatoire. Configure ou valide ton application d'authentification puis réessaie.", code: "MFA_REQUIRED" });
    }

    if (action === "active_roles") {
      const staffRoles = ["DIRECTEUR_OPERATIONS", "ADMINISTRATEUR", "SPECIALISTE", "PROFESSIONNEL", "AGENT_TERRAIN"];
      const { data: assignments, error: assignmentError } = await admin
        .from("user_role_assignments")
        .select("id,user_id,role_code,assigned_at")
        .in("role_code", staffRoles)
        .eq("is_active", true)
        .is("revoked_at", null)
        .order("assigned_at", { ascending: false })
        .limit(200);
      if (assignmentError) return reply(500, { error: "Lecture des accès actifs impossible." });
      const ids = [...new Set((assignments ?? []).map((row) => row.user_id))];
      if (!ids.length) return reply(200, { assignments: [] });
      const { data: profiles, error: profileError } = await admin
        .from("user_profiles")
        .select("user_id,full_name,email,account_status")
        .in("user_id", ids);
      if (profileError) return reply(500, { error: "Lecture des profils impossible." });
      const profileMap = new Map((profiles ?? []).map((p) => [p.user_id, p]));
      const rows = (assignments ?? []).map((row) => ({
        ...row,
        profile: profileMap.get(row.user_id) ?? null
      }));
      return reply(200, { assignments: rows, limited: rows.length === 200 });
    }

    if (action === "revoke_role") {
      const id = String(body.assignment_id ?? "");
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)) {
        return reply(400, { error: "Identifiant de rôle invalide." });
      }
      const staffRoles = ["DIRECTEUR_OPERATIONS", "ADMINISTRATEUR", "SPECIALISTE", "PROFESSIONNEL", "AGENT_TERRAIN"];
      const { data: assignment, error: lookupError } = await admin
        .from("user_role_assignments")
        .select("id,user_id,role_code,is_active,revoked_at")
        .eq("id", id)
        .in("role_code", staffRoles)
        .eq("is_active", true)
        .is("revoked_at", null)
        .maybeSingle();
      if (lookupError) return reply(500, { error: "Vérification du rôle impossible." });
      if (!assignment) return reply(404, { error: "Accès interne actif introuvable." });
      const { data: profile, error: profileError } = await admin
        .from("user_profiles").select("full_name,email").eq("user_id", assignment.user_id).maybeSingle();
      if (profileError) return reply(500, { error: "Vérification du compte impossible." });
      const { data: revoked, error: revokeError } = await admin
        .from("user_role_assignments")
        .update({ is_active: false, revoked_at: new Date().toISOString() })
        .eq("id", id).eq("is_active", true).is("revoked_at", null)
        .select("id,user_id,role_code").maybeSingle();
      if (revokeError) return reply(500, { error: "Révocation du rôle impossible." });
      if (!revoked) return reply(409, { error: "Cet accès a déjà été modifié." });
      const { error: auditError } = await admin.from("audit_logs").insert({
        actor_user_id: user.id,
        action_code: "INTERNAL_STAFF_ROLE_REVOKED",
        target_table: "user_role_assignments",
        target_id: id,
        before_data: { user_id: assignment.user_id, role_code: assignment.role_code, is_active: true },
        after_data: { is_active: false, revoked_at: new Date().toISOString(), full_name: profile?.full_name ?? null, email: profile?.email ?? null }
      });
      if (auditError) return reply(500, { error: "Accès révoqué, mais le journal d'audit n'a pas pu être écrit." });
      return reply(200, { revoked: true, role_code: assignment.role_code });
    }

    if (action === "list") {
      const limit = Math.min(100, Math.max(1, Number(body.limit ?? 50) || 50));
      const offset = Math.max(0, Number(body.offset ?? 0) || 0);
      const { data, error, count } = await admin
        .from("internal_staff_invitations")
        .select("id, invited_email, internal_role_code, permissions, invited_by, expires_at, accepted_by, accepted_at, revoked_at, created_at", { count: "exact" })
        .order("created_at", { ascending: false })
        .range(offset, offset + limit - 1);
      if (error) return reply(500, { error: "Lecture des invitations impossible." });
      return reply(200, { invitations: data ?? [], total: count ?? 0, limit, offset });
    }

    if (action === "create") {
      const email = String(body.email ?? "").trim().toLowerCase();
      const role = String(body.role ?? "");
      const allowed = ["DIRECTEUR_OPERATIONS", "ADMINISTRATEUR", "SPECIALISTE", "PROFESSIONNEL", "AGENT_TERRAIN"];
      const hours = Number(body.expires_in_hours ?? 72);
      const firstName = String(body.first_name ?? "").trim();
      const lastName = String(body.last_name ?? "").trim();
      const suppliedPermissions = body.permissions ?? {};
      if (suppliedPermissions === null || typeof suppliedPermissions !== "object" || Array.isArray(suppliedPermissions)) {
        return reply(400, { error: "Configuration des permissions invalide." });
      }
      const permissions = {
        ...suppliedPermissions,
        _invitee_profile: { first_name: firstName, last_name: lastName },
      };

      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return reply(400, { error: "Adresse e-mail invalide." });
      if (firstName.length < 1 || firstName.length > 80 || lastName.length < 1 || lastName.length > 80) {
        return reply(400, { error: "Le prénom et le nom sont obligatoires (80 caractères maximum chacun)." });
      }
      if (!allowed.includes(role)) return reply(400, { error: "Rôle interne non autorisé." });
      if (!Number.isInteger(hours) || hours < 1 || hours > 168) return reply(400, { error: "Durée invalide (1 à 168 heures)." });
      if (new TextEncoder().encode(JSON.stringify(permissions)).length > 4096) {
        return reply(400, { error: "Configuration des permissions invalide." });
      }

      const raw = new Uint8Array(32);
      crypto.getRandomValues(raw);
      const invitationToken = [...raw].map((b) => b.toString(16).padStart(2, "0")).join("");
      const tokenHash = await sha256(invitationToken);
      const expiresAt = new Date(Date.now() + hours * 3600 * 1000).toISOString();

      const { data: invitation, error } = await admin
        .from("internal_staff_invitations")
        .insert({
          invited_email: email,
          internal_role_code: role,
          permissions,
          invitation_token_hash: tokenHash,
          invited_by: user.id,
          expires_at: expiresAt,
        })
        .select("id, invited_email, internal_role_code, expires_at")
        .single();

      if (error) {
        if (error.code === "23505") return reply(409, { error: "Une invitation active existe déjà pour cette adresse." });
        return reply(500, { error: "Impossible de créer l'invitation." });
      }

      const { error: auditError } = await admin.from("audit_logs").insert({
        actor_user_id: user.id,
        action_code: "INTERNAL_STAFF_INVITATION_CREATED",
        target_table: "internal_staff_invitations",
        target_id: invitation.id,
        after_data: { invited_email: email, role, expires_at: expiresAt },
      });
      if (auditError) {
        await admin.from("internal_staff_invitations").delete().eq("id", invitation.id).is("accepted_at", null);
        return reply(500, { error: "Invitation non finalisée : journalisation impossible. Réessaie." });
      }

      return reply(201, {
        invitation,
        invitation_token: invitationToken,
        instruction: "Copiez ce code et transmettez-le uniquement à la personne invitée. Il ne sera plus affiché.",
      });
    }

    if (action === "revoke") {
      const id = String(body.invitation_id ?? "");
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)) {
        return reply(400, { error: "Identifiant d'invitation invalide." });
      }
      const { data: invitation, error } = await admin
        .from("internal_staff_invitations")
        .update({ revoked_at: new Date().toISOString() })
        .eq("id", id)
        .is("accepted_at", null)
        .is("revoked_at", null)
        .select("id, invited_email")
        .maybeSingle();
      if (error) return reply(500, { error: "Révocation impossible." });
      if (!invitation) return reply(404, { error: "Invitation introuvable, déjà acceptée ou déjà révoquée." });

      const { error: auditError } = await admin.from("audit_logs").insert({
        actor_user_id: user.id,
        action_code: "INTERNAL_STAFF_INVITATION_REVOKED",
        target_table: "internal_staff_invitations",
        target_id: id,
        after_data: { invited_email: invitation.invited_email },
      });
      if (auditError) {
        return reply(500, { error: "Invitation révoquée, mais journalisation impossible. Vérification technique requise." });
      }
      return reply(200, { revoked: true });
    }
    return reply(400, { error: "Action inconnue. Utilisez create, revoke ou accept." });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});