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
function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
async function sha256(value: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
}
Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return reply(405, { error: "Méthode non autorisée." });

  try {
    const authHeader = req.headers.get("Authorization");
    if (!authHeader?.startsWith("Bearer ")) return reply(401, { error: "Connexion requise." });

    const url = Deno.env.get("SUPABASE_URL");
    const anon = Deno.env.get("SUPABASE_ANON_KEY");
    const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    const bootstrapSecret = Deno.env.get("LOGIBF_PDG_BOOTSTRAP_SECRET");
    const bootstrapEmail = Deno.env.get("LOGIBF_PDG_BOOTSTRAP_EMAIL");

    if (!url || !anon || !service) return reply(500, { error: "Configuration serveur incomplète." });
    if (!bootstrapSecret || bootstrapSecret.length < 32 || !bootstrapEmail) {
      return reply(503, { error: "Le dispositif de première activation PDG n'est pas encore configuré." });
    }

    const userClient = createClient(url, anon, {
      global: { headers: { Authorization: authHeader } },
      auth: { persistSession: false, autoRefreshToken: false }
    });
    const token = authHeader.slice(7);
    const { data: authData, error: authError } = await userClient.auth.getUser(token);
    const user = authData.user;
    if (authError || !user) return reply(401, { error: "Session invalide." });

    const confirmedAt = (user as { email_confirmed_at?: string | null }).email_confirmed_at;
    if (!user.email || !confirmedAt) return reply(403, { error: "Vous devez d'abord confirmer votre adresse e-mail." });
    if (user.email.trim().toLowerCase() !== bootstrapEmail.trim().toLowerCase()) {
      return reply(403, { error: "Ce compte n'est pas autorisé à effectuer l'activation initiale." });
    }

    const body = await req.json();
    const suppliedSecret = typeof body.bootstrap_code === "string" ? body.bootstrap_code : "";
    if (suppliedSecret.length < 32 || suppliedSecret.length > 512) {
      return reply(403, { error: "Code de première activation invalide." });
    }
    const [expectedHash, suppliedHash] = await Promise.all([
      sha256(bootstrapSecret),
      sha256(suppliedSecret)
    ]);
    if (!equalBytes(expectedHash, suppliedHash)) {
      return reply(403, { error: "Code de première activation invalide." });
    }

    const admin = createClient(url, service, { auth: { persistSession: false, autoRefreshToken: false } });
    const { data, error } = await admin.rpc("bootstrap_first_pdg", {
      p_user_id: user.id,
      p_expected_email: bootstrapEmail.trim()
    });
    if (error) {
      if (error.message.includes("PDG_ALREADY_ASSIGNED")) return reply(409, { error: "Le PDG fondateur est déjà activé. Cette opération est définitivement fermée." });
      if (error.message.includes("VERIFIED_AUTH_USER_REQUIRED")) return reply(403, { error: "Un compte avec adresse e-mail confirmée est obligatoire." });
      if (error.message.includes("BOOTSTRAP_EMAIL_MISMATCH")) return reply(403, { error: "L'adresse e-mail ne correspond pas à celle autorisée." });
      return reply(500, { error: "L'activation initiale a échoué. Aucun accès privilégié n'a été accordé." });
    }
    return reply(200, {
      success: true,
      role: "PDG_FONDATEUR",
      message: "Première activation PDG terminée. Déconnectez-vous puis reconnectez-vous pour actualiser les droits de votre session."
    });
  } catch (_error) {
    return reply(400, { error: "Requête invalide." });
  }
});