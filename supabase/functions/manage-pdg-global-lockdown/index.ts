import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS","Content-Type":"application/json"};
const reply=(status:number,body:Record<string,unknown>)=>new Response(JSON.stringify(body),{status,headers:cors});
Deno.serve(async(req:Request)=>{
 if(req.method==="OPTIONS")return new Response("ok",{headers:cors});
 if(req.method!=="POST")return reply(405,{error:"Méthode non autorisée."});
 try{
  const authHeader=req.headers.get("Authorization");
  if(!authHeader?.startsWith("Bearer "))return reply(401,{error:"Connexion requise."});
  const url=Deno.env.get("SUPABASE_URL"),anon=Deno.env.get("SUPABASE_ANON_KEY"),service=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if(!url||!anon||!service)return reply(500,{error:"Configuration serveur incomplète."});
  const token=authHeader.slice(7);
  const userClient=createClient(url,anon,{global:{headers:{Authorization:authHeader}},auth:{persistSession:false,autoRefreshToken:false}});
  const {data:authData,error:authError}=await userClient.auth.getUser(token);
  if(authError||!authData.user)return reply(401,{error:"Session invalide."});
  const admin=createClient(url,service,{auth:{persistSession:false,autoRefreshToken:false}});
  const {data:role,error:roleError}=await admin.from("user_role_assignments").select("id").eq("user_id",authData.user.id).eq("role_code","PDG_FONDATEUR").eq("is_active",true).is("revoked_at",null).maybeSingle();
  if(roleError)return reply(500,{error:"Vérification des droits PDG impossible."});
  if(!role)return reply(403,{error:"Commande réservée au PDG Fondateur."});
  const {data:aal,error:aalError}=await userClient.auth.mfa.getAuthenticatorAssuranceLevel(token);
  if(aalError)return reply(401,{error:"Vérification de la double authentification impossible."});
  if(aal?.currentLevel!=="aal2")return reply(403,{error:"Double authentification obligatoire.",code:"MFA_REQUIRED"});
  const body=await req.json().catch(()=>({})),action=String(body.action||"");
  const {data:before,error:readError}=await admin.from("pdg_global_controls").select("*").eq("id",1).single();
  if(readError||!before)return reply(503,{error:"État du verrouillage général indisponible."});
  if(action==="status")return reply(200,{active:before.emergency_lockdown,reason:before.lockdown_reason,changed_at:before.changed_at,changed_by:before.changed_by});
  if(!["activate","deactivate"].includes(action))return reply(400,{error:"Action inconnue."});
  const confirmation=String(body.confirmation||"").trim();
  const reason=String(body.reason||"").trim();
  if(action==="activate"){
   if(confirmation!=="VERROUILLAGE GENERAL")return reply(400,{error:"Pour confirmer, saisis exactement VERROUILLAGE GENERAL."});
   if(reason.length<10||reason.length>500)return reply(400,{error:"Le motif doit contenir entre 10 et 500 caractères."});
   if(before.emergency_lockdown)return reply(409,{error:"Le verrouillage général est déjà actif."});
  }else{
   if(confirmation!=="DEVERROUILLER LOGIBF")return reply(400,{error:"Pour confirmer, saisis exactement DEVERROUILLER LOGIBF."});
   if(reason.length<5||reason.length>500)return reply(400,{error:"Le motif de déverrouillage doit contenir entre 5 et 500 caractères."});
   if(!before.emergency_lockdown)return reply(409,{error:"Le verrouillage général est déjà désactivé."});
  }
  const now=new Date().toISOString(),active=action==="activate";
  const {data:after,error:updateError}=await admin.from("pdg_global_controls").update({emergency_lockdown:active,lockdown_reason:active?reason:null,changed_by:authData.user.id,changed_at:now}).eq("id",1).select("*").single();
  if(updateError||!after)return reply(500,{error:"Modification du verrouillage impossible."});
  const {error:auditError}=await admin.from("audit_logs").insert({
   actor_user_id:authData.user.id,
   action_code:active?"PDG_GLOBAL_LOCKDOWN_ACTIVATED":"PDG_GLOBAL_LOCKDOWN_DEACTIVATED",
   target_table:"pdg_global_controls",
   target_id:"1",
   before_data:{emergency_lockdown:before.emergency_lockdown,lockdown_reason:before.lockdown_reason},
   after_data:{emergency_lockdown:active,lockdown_reason:active?reason:null,reason}
  });
  if(auditError){
   await admin.from("pdg_global_controls").update({emergency_lockdown:before.emergency_lockdown,lockdown_reason:before.lockdown_reason,changed_by:before.changed_by,changed_at:before.changed_at}).eq("id",1);
   return reply(500,{error:"Action annulée : journalisation impossible."});
  }
  return reply(200,{active:after.emergency_lockdown,reason:after.lockdown_reason,changed_at:after.changed_at,message:active?"VERROUILLAGE GÉNÉRAL ACTIVÉ. Les opérations d'administration sont bloquées.":"VERROUILLAGE GÉNÉRAL DÉSACTIVÉ. Les espaces administratifs peuvent reprendre."});
 }catch(_){return reply(400,{error:"Requête invalide."});}
});