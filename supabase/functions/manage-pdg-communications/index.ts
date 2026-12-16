import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS","Content-Type":"application/json"};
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
const {data:role,error:roleError}=await admin.from("user_role_assignments").select("id").eq("user_id",authData.user.id).eq("role_code","PDG_FONDATEUR").eq("is_active",true).is("revoked_at",null).maybeSingle();
  if(roleError)return reply(500,{error:"Vérification des droits PDG impossible."});
  const {data:aalData,error:aalError}=await userClient.auth.mfa.getAuthenticatorAssuranceLevel(authHeader.slice(7));
  if(aalError)return reply(401,{error:"Vérification de la double authentification impossible."});
  if(aalData?.currentLevel!=="aal2")return reply(403,{error:"Double authentification obligatoire. Configure ou valide ton application d'authentification puis réessaie.",code:"MFA_REQUIRED"});
  const body=await req.json().catch(()=>({}));
  if(body.action!=="send_announcement")return reply(400,{error:"Action inconnue."});
  const title=typeof body.title==="string"?body.title.trim():"";
  const message=typeof body.body==="string"?body.body.trim():"";
  const confirmation=body.confirmation===true;
  if(title.length<3||title.length>120)return reply(400,{error:"Le titre doit contenir entre 3 et 120 caractères."});
  if(message.length<5||message.length>2000)return reply(400,{error:"Le message doit contenir entre 5 et 2 000 caractères."});
  if(!confirmation)return reply(400,{error:"Confirmation d'envoi obligatoire."});
  const {data:profiles,error:profilesError,count:recipientCount}=await admin.from("user_profiles").select("user_id",{count:"exact"}).eq("account_status","ACTIF").order("created_at",{ascending:true}).limit(5000);
  if(profilesError)return reply(500,{error:"Impossible de préparer la liste des destinataires."});
  if((recipientCount??0)>5000)return reply(409,{error:"Plus de 5 000 comptes actifs : envoi interrompu par sécurité. Un envoi par lots contrôlés sera nécessaire."});
  const recipients=[...new Set((profiles??[]).map((p:any)=>p.user_id))];
  if(!recipients.length)return reply(200,{success:true,sent:0,message:"Aucun compte actif à notifier."});
  let sent=0;
  for(let i=0;i<recipients.length;i+=250){
   const rows=recipients.slice(i,i+250).map(user_id=>({user_id,notification_type:"ANNONCE_OFFICIELLE",title,body:message,payload:{source:"PDG",audience:"ALL_ACTIVE_USERS"}}));
   const {error}=await admin.from("notifications").insert(rows);
   if(error)return reply(500,{error:"Envoi partiel : "+sent+" notification(s) enregistrée(s). Le reste n'a pas été envoyé. Vérifie le journal avant de recommencer."});
   sent+=rows.length;
  }
  const {error:auditError}=await admin.from("audit_logs").insert({actor_user_id:authData.user.id,action_code:"OFFICIAL_ANNOUNCEMENT_SENT",target_table:"notifications",target_id:null,before_data:{sent:0},after_data:{sent,title,audience:"ALL_ACTIVE_USERS",message}});
  if(auditError)return reply(500,{error:"Notifications envoyées ("+sent+"), mais le journal d'audit n'a pas été enregistré. Préviens l'équipe technique."});
  return reply(200,{success:true,sent,audience:"ALL_ACTIVE_USERS",message:"Annonce publiée dans les notifications internes LOGIBF."});
 }catch(_){return reply(400,{error:"Requête invalide."});}
});