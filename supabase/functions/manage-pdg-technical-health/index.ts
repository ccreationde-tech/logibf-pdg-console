import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"GET, POST, OPTIONS","Content-Type":"application/json"};
function reply(status:number,body:Record<string,unknown>){return new Response(JSON.stringify(body),{status,headers:cors});}
Deno.serve(async(req:Request)=>{
 if(req.method==="OPTIONS")return new Response("ok",{headers:cors});
 if(req.method!=="POST")return reply(405,{error:"Méthode non autorisée."});
 try{
  const authHeader=req.headers.get("Authorization");
  if(!authHeader?.startsWith("Bearer "))return reply(401,{error:"Connexion requise."});
  const url=Deno.env.get("SUPABASE_URL"),anon=Deno.env.get("SUPABASE_ANON_KEY"),service=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if(!url||!anon||!service)return reply(500,{error:"Configuration serveur incomplète."});
  const userClient=createClient(url,anon,{global:{headers:{Authorization:authHeader}},auth:{persistSession:false,autoRefreshToken:false}});
  const {data:authData,error:authError}=await userClient.auth.getUser(authHeader.slice(7));
  if(authError||!authData.user)return reply(401,{error:"Session invalide."});
  const admin=createClient(url,service,{auth:{persistSession:false,autoRefreshToken:false}});
  
    const {data:globalControl,error:globalControlError}=await admin.from("pdg_global_controls").select("emergency_lockdown").eq("id",1).maybeSingle();
    if(globalControlError||!globalControl)return reply(503,{error:"État du verrouillage général indisponible.",code:"GLOBAL_LOCK_STATE_UNAVAILABLE"});
    if(globalControl.emergency_lockdown)return reply(423,{error:"ALERTE — VERROUILLAGE GÉNÉRAL. Les opérations administratives sont temporairement bloquées.",code:"GLOBAL_LOCKDOWN"});
const {data:pdg,error:roleError}=await admin.from("user_role_assignments").select("id").eq("user_id",authData.user.id).eq("role_code","PDG_FONDATEUR").eq("is_active",true).is("revoked_at",null).maybeSingle();
  if(pdg){
  const {data:aalData,error:aalError}=await userClient.auth.mfa.getAuthenticatorAssuranceLevel(authHeader.slice(7));
  if(aalError)return reply(401,{error:"Vérification de la double authentification impossible."});
  if(aalData?.currentLevel!=="aal2")return reply(403,{error:"Double authentification obligatoire. Configure ou valide ton application d'authentification puis réessaie.",code:"MFA_REQUIRED"});
  }
  let delegatedAccess:{delegation_id:string;role_code:string}|null=null;
  if(!pdg){
   const {data:profile,error:profileError}=await admin.from("user_profiles").select("account_status").eq("user_id",authData.user.id).maybeSingle();
   if(profileError)return reply(500,{error:"Vérification du compte impossible."});
   if(!profile||profile.account_status!=="ACTIF")return reply(403,{error:"Compte inactif."});
   const {data:roles,error:rolesError}=await admin.from("user_role_assignments").select("role_code").eq("user_id",authData.user.id).eq("is_active",true).is("revoked_at",null).in("role_code",["DIRECTEUR_OPERATIONS","ADMINISTRATEUR","SPECIALISTE","PROFESSIONNEL","AGENT_TERRAIN"]);
   if(rolesError)return reply(500,{error:"Vérification du rôle interne impossible."});
   const roleCodes=(roles??[]).map((r:any)=>r.role_code);
   if(!roleCodes.length)return reply(403,{error:"Aucun rôle interne actif."});
   const now=new Date().toISOString();
   const {data:delegations,error:delegationError}=await admin.from("pdg_temporary_delegations").select("id,delegated_role_code").eq("delegatee_user_id",authData.user.id).eq("revoked_at",null).contains("delegated_modules",["TECHNIQUE_EQUIPE"]).lte("starts_at",now).gt("expires_at",now).in("delegated_role_code",roleCodes).order("created_at",{ascending:false}).limit(1);
   if(delegationError)return reply(500,{error:"Vérification de la délégation impossible."});
   if(!delegations?.length)return reply(403,{error:"Accès réservé au PDG ou à un collaborateur disposant d’une délégation TECHNIQUE_EQUIPE valide."});
   delegatedAccess={delegation_id:delegations[0].id,role_code:delegations[0].delegated_role_code};
  }
  const checks=[
   ["user_profiles","Profils utilisateurs"],["listings","Annonces"],["user_role_assignments","Attributions de rôles"],
   ["audit_logs","Journal d'audit"],["internal_missions","Missions internes"],["payment_transactions","Transactions"],
   ["claims","Réclamations"],["notifications","Notifications"]
  ];
  const results=await Promise.all(checks.map(async([table,label])=>{
   const {count,error}=await admin.from(table).select("id",{count:"exact",head:true});
   return {code:table,label,status:error?"ERREUR":"OK",count:error?null:(count??0),message:error?"Lecture indisponible": "Connexion à la table réussie"};
  }));
  const {data:lastAudit,error:auditError}=await admin.from("audit_logs").select("created_at").order("created_at",{ascending:false}).limit(1).maybeSingle();
  const failures=results.filter(x=>x.status!=="OK").length+(auditError?1:0);
  if(delegatedAccess){
   const {error:auditAccessError}=await admin.from("audit_logs").insert({actor_user_id:authData.user.id,action_code:"PDG_TECHNICAL_HEALTH_VIEWED_BY_DELEGATE",target_table:"pdg_temporary_delegations",target_id:delegatedAccess.delegation_id,before_data:null,after_data:{delegated_by_pdg:true,role_code:delegatedAccess.role_code}});
   if(auditAccessError)return reply(500,{error:"Contrôle effectué, mais le journal d’audit n’a pas pu être enregistré."});
  }
  return reply(200,{success:true,generated_at:new Date().toISOString(),database:"CONNECTEE",checks:results,summary:{total:results.length+1,ok:results.length+1-failures,errors:failures},last_audit_at:auditError?null:(lastAudit?.created_at??null),audit_read_status:auditError?"ERREUR":"OK",delegated:!!delegatedAccess,note:"Contrôle applicatif de disponibilité des tables. Ne mesure pas la charge serveur, les sauvegardes, ni l'état de chaque Edge Function."});
 }catch(e){console.error("technical health:",e);return reply(500,{error:"Le contrôle technique n'a pas pu aboutir."});}
});