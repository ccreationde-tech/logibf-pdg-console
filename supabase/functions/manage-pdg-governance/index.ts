import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json",
};
const allowedRoles = ["DIRECTEUR_OPERATIONS","ADMINISTRATEUR","SPECIALISTE","PROFESSIONNEL","AGENT_TERRAIN"];
const allowedDelegationModules = new Set(["AGENTS_MISSIONS","LITIGES","TECHNIQUE_EQUIPE","SECURITE","URGENCES"]);
function reply(status:number, body:Record<string,unknown>) {
  return new Response(JSON.stringify(body), {status, headers:cors});
}
Deno.serve(async (req:Request) => {
  if (req.method === "OPTIONS") return new Response("ok",{headers:cors});
  if (req.method !== "POST") return reply(405,{error:"Méthode non autorisée."});
  try {
    const authHeader=req.headers.get("Authorization");
    if (!authHeader?.startsWith("Bearer ")) return reply(401,{error:"Connexion requise."});
    const url=Deno.env.get("SUPABASE_URL"), anon=Deno.env.get("SUPABASE_ANON_KEY"), service=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!url || !anon || !service) return reply(500,{error:"Configuration serveur incomplète."});
    const userClient=createClient(url,anon,{global:{headers:{Authorization:authHeader}},auth:{persistSession:false,autoRefreshToken:false}});
    const {data:auth,error:authError}=await userClient.auth.getUser(authHeader.slice(7));
    if (authError || !auth.user) return reply(401,{error:"Session invalide."});
    const admin=createClient(url,service,{auth:{persistSession:false,autoRefreshToken:false}});
    
    const {data:globalControl,error:globalControlError}=await admin.from("pdg_global_controls").select("emergency_lockdown").eq("id",1).maybeSingle();
    if(globalControlError||!globalControl)return reply(503,{error:"État du verrouillage général indisponible.",code:"GLOBAL_LOCK_STATE_UNAVAILABLE"});
    if(globalControl.emergency_lockdown)return reply(423,{error:"ALERTE — VERROUILLAGE GÉNÉRAL. Les opérations administratives sont temporairement bloquées.",code:"GLOBAL_LOCKDOWN"});
const {data:pdg,error:pdgError}=await admin.from("user_role_assignments").select("id").eq("user_id",auth.user.id).eq("role_code","PDG_FONDATEUR").eq("is_active",true).is("revoked_at",null).maybeSingle();
    if (pdgError) return reply(500,{error:"Vérification des droits impossible."});
      const {data:aalData,error:aalError}=await userClient.auth.mfa.getAuthenticatorAssuranceLevel(authHeader.slice(7));
      if(aalError)return reply(401,{error:"Vérification de la double authentification impossible."});
      if(aalData?.currentLevel!=="aal2")return reply(403,{error:"Double authentification obligatoire. Configure ou valide ton application d'authentification puis réessaie.",code:"MFA_REQUIRED"});
    const body=await req.json().catch(()=>({}));
    const action=String(body.action??"");
    if (action==="list_decisions") {
      const {data,error}=await admin.from("pdg_founder_decisions").select("id,decision_title,decision_body,category,decision_status,created_by,created_at,updated_at").order("created_at",{ascending:false}).limit(200);
      if(error) return reply(500,{error:"Lecture du coffre stratégique impossible."});
      return reply(200,{decisions:data??[]});
    }
    if (action==="create_decision") {
      const title=String(body.title??"").trim(), decisionBody=String(body.body??"").trim(), category=String(body.category??"STRATEGIQUE").trim().toUpperCase();
      if(title.length<4||title.length>180) return reply(400,{error:"Le titre doit contenir entre 4 et 180 caractères."});
      if(decisionBody.length<10||decisionBody.length>10000) return reply(400,{error:"La décision doit contenir entre 10 et 10 000 caractères."});
      const {data,error}=await admin.from("pdg_founder_decisions").insert({decision_title:title,decision_body:decisionBody,category,created_by:auth.user.id}).select("*").single();
      if(error) return reply(500,{error:"Enregistrement de la décision impossible."});
      const {error:auditError}=await admin.from("audit_logs").insert({actor_user_id:auth.user.id,action_code:"PDG_FOUNDER_DECISION_CREATED",target_table:"pdg_founder_decisions",target_id:data.id,before_data:null,after_data:{title,category}});
      if(auditError) return reply(500,{error:"Décision enregistrée, mais journalisation impossible. Vérification technique requise."});
      return reply(200,{success:true,decision:data});
    }
    if (action==="update_decision_status") {
      const id=String(body.id??""), status=String(body.status??"");
      if(!/^[0-9a-f-]{36}$/i.test(id)||!["ACTIVE","REMPLACEE","ANNULEE"].includes(status)) return reply(400,{error:"Paramètres de décision invalides."});
      const {data:before,error:readError}=await admin.from("pdg_founder_decisions").select("id,decision_status,decision_title").eq("id",id).maybeSingle();
      if(readError) return reply(500,{error:"Lecture de la décision impossible."});
      if(!before) return reply(404,{error:"Décision introuvable."});
      const {data,error}=await admin.from("pdg_founder_decisions").update({decision_status:status,updated_at:new Date().toISOString()}).eq("id",id).select("*").single();
      if(error) return reply(500,{error:"Mise à jour impossible."});
      const {error:auditError}=await admin.from("audit_logs").insert({actor_user_id:auth.user.id,action_code:"PDG_FOUNDER_DECISION_STATUS_CHANGED",target_table:"pdg_founder_decisions",target_id:id,before_data:{decision_status:before.decision_status},after_data:{decision_status:status}});
      if(auditError) return reply(500,{error:"Statut modifié, mais journalisation impossible."});
      return reply(200,{success:true,decision:data});
    }
    if (action==="list_delegations") {
      const {data,error}=await admin.from("pdg_temporary_delegations").select("id,delegatee_user_id,delegated_role_code,delegated_modules,reason,starts_at,expires_at,revoked_at,created_by,created_at").order("created_at",{ascending:false}).limit(200);
      if(error) return reply(500,{error:"Lecture des délégations impossible."});
      const ids=[...new Set((data??[]).map((x:any)=>x.delegatee_user_id))];
      const {data:profiles,error:profileError}=ids.length?await admin.from("user_profiles").select("user_id,full_name,email,account_status").in("user_id",ids):{data:[],error:null};
      if(profileError) return reply(500,{error:"Lecture des profils délégués impossible."});
      const map=new Map((profiles??[]).map((p:any)=>[p.user_id,p]));
      return reply(200,{delegations:(data??[]).map((x:any)=>({...x,delegatee_profile:map.get(x.delegatee_user_id)??null,currently_valid:!x.revoked_at&&new Date(x.starts_at)<=new Date()&&new Date(x.expires_at)>new Date()}))});
    }
    if (action==="create_delegation") {
      const targetId=String(body.user_id??""), role=String(body.role_code??""), reason=String(body.reason??"").trim();
      const hours=Number(body.duration_hours), modules=body.modules;
      if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(targetId)) return reply(400,{error:"Identifiant du collaborateur invalide."});
      if(targetId===auth.user.id) return reply(400,{error:"Le PDG ne peut pas se déléguer ses propres pouvoirs."});
      if(!allowedRoles.includes(role)) return reply(400,{error:"Ce rôle ne peut pas recevoir une délégation PDG."});
      if(!Number.isInteger(hours)||hours<1||hours>720) return reply(400,{error:"La durée doit être comprise entre 1 heure et 30 jours."});
      if(reason.length<8||reason.length>1000) return reply(400,{error:"Le motif doit contenir entre 8 et 1 000 caractères."});
      if(!Array.isArray(modules)||modules.length<1||modules.length>10||modules.some((x:any)=>typeof x!=="string"||!allowedDelegationModules.has(x.trim().toUpperCase()))) return reply(400,{error:"Choisis uniquement des modules opérationnels autorisés : OPERATIONS, ANNONCES, AGENCES, PROPRIETAIRES, AGENTS_MISSIONS, PARTENAIRES, RAPPORTS_STATS, LITIGES, COMMUNICATION, TECHNIQUE_EQUIPE, SECURITE ou URGENCES."});
      const {data:profile,error:profileError}=await admin.from("user_profiles").select("user_id,full_name,email,account_status").eq("user_id",targetId).maybeSingle();
      if(profileError) return reply(500,{error:"Vérification du collaborateur impossible."});
      if(!profile||profile.account_status!=="ACTIF") return reply(400,{error:"Le collaborateur doit avoir un compte actif."});
      const {data:targetPdg,error:targetPdgError}=await admin.from("user_role_assignments").select("id").eq("user_id",targetId).eq("role_code","PDG_FONDATEUR").eq("is_active",true).is("revoked_at",null).maybeSingle();
      if(targetPdgError) return reply(500,{error:"Vérification du statut PDG impossible."});
      if(targetPdg) return reply(400,{error:"Un compte PDG FONDATEUR ne peut pas recevoir de délégation subordonnée."});
      const {data:roleRow,error:roleError}=await admin.from("user_role_assignments").select("id").eq("user_id",targetId).eq("role_code",role).eq("is_active",true).is("revoked_at",null).maybeSingle();
      if(roleError) return reply(500,{error:"Vérification du rôle interne impossible."});
      if(!roleRow) return reply(400,{error:"Le collaborateur ne possède pas ce rôle interne actif."});
      const starts=new Date(), expires=new Date(starts.getTime()+hours*3600000);
      const {data,error}=await admin.from("pdg_temporary_delegations").insert({delegatee_user_id:targetId,delegated_role_code:role,delegated_modules:[...new Set(modules.map((x:string)=>x.trim().toUpperCase()))],reason,starts_at:starts.toISOString(),expires_at:expires.toISOString(),created_by:auth.user.id}).select("*").single();
      if(error) return reply(500,{error:"Création de la délégation impossible."});
      const {error:auditError}=await admin.from("audit_logs").insert({actor_user_id:auth.user.id,action_code:"PDG_TEMPORARY_DELEGATION_CREATED",target_table:"pdg_temporary_delegations",target_id:data.id,after_data:{delegatee_user_id:targetId,role_code:role,modules:[...new Set(modules)],expires_at:expires.toISOString(),reason}});
      if(auditError) return reply(500,{error:"Délégation enregistrée, mais journalisation impossible."});
      return reply(200,{success:true,delegation:data,notice:"Délégation enregistrée. Les modules AGENTS_MISSIONS, SECURITE et URGENCES sont raccordés au contrôle serveur ; les autres modules ne donnent pas encore de droits supplémentaires tant que leur espace n'a pas été raccordé."});
    }
    if (action==="revoke_delegation") {
      const id=String(body.id??"");
      if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)) return reply(400,{error:"Identifiant de délégation invalide."});
      const {data:before,error:readError}=await admin.from("pdg_temporary_delegations").select("id,delegatee_user_id,delegated_role_code,revoked_at").eq("id",id).maybeSingle();
      if(readError) return reply(500,{error:"Lecture de la délégation impossible."});
      if(!before) return reply(404,{error:"Délégation introuvable."});
      if(before.revoked_at) return reply(200,{success:true,already_revoked:true});
      const now=new Date().toISOString();
      const {data,error}=await admin.from("pdg_temporary_delegations").update({revoked_at:now,revoked_by:auth.user.id}).eq("id",id).is("revoked_at",null).select("id,revoked_at").maybeSingle();
      if(error||!data) return reply(500,{error:"Révocation impossible."});
      const {error:auditError}=await admin.from("audit_logs").insert({actor_user_id:auth.user.id,action_code:"PDG_TEMPORARY_DELEGATION_REVOKED",target_table:"pdg_temporary_delegations",target_id:id,before_data:{revoked_at:null},after_data:{revoked_at:now,delegatee_user_id:before.delegatee_user_id,role_code:before.delegated_role_code}});
      if(auditError) return reply(500,{error:"Délégation révoquée, mais journalisation impossible."});
      return reply(200,{success:true});
    }
    return reply(400,{error:"Action inconnue."});
  } catch (_error) {
    return reply(400,{error:"Requête invalide."});
  }
});