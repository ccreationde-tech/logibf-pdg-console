import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS","Content-Type":"application/json"};
const reply=(status:number,body:Record<string,unknown>)=>new Response(JSON.stringify(body),{status,headers:cors});
Deno.serve(async(req:Request)=>{
 if(req.method==="OPTIONS")return new Response("ok",{headers:cors});
 if(req.method!=="POST")return reply(405,{error:"Méthode non autorisée."});
 try{
  const auth=req.headers.get("Authorization");
  if(!auth?.startsWith("Bearer "))return reply(401,{error:"Connexion requise."});
  const url=Deno.env.get("SUPABASE_URL"),anon=Deno.env.get("SUPABASE_ANON_KEY"),secret=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if(!url||!anon||!secret)return reply(500,{error:"Configuration serveur incomplète."});
  const userClient=createClient(url,anon,{global:{headers:{Authorization:auth}},auth:{persistSession:false,autoRefreshToken:false}});
  const {data:{user},error:userErr}=await userClient.auth.getUser(auth.slice(7));
  if(userErr||!user)return reply(401,{error:"Session invalide."});
  const admin=createClient(url,secret,{auth:{persistSession:false,autoRefreshToken:false}});
  
    const {data:globalControl,error:globalControlError}=await admin.from("pdg_global_controls").select("emergency_lockdown").eq("id",1).maybeSingle();
    if(globalControlError||!globalControl)return reply(503,{error:"État du verrouillage général indisponible.",code:"GLOBAL_LOCK_STATE_UNAVAILABLE"});
    if(globalControl.emergency_lockdown)return reply(423,{error:"ALERTE — VERROUILLAGE GÉNÉRAL. Les opérations administratives sont temporairement bloquées.",code:"GLOBAL_LOCKDOWN"});
const {data:roles,error:roleErr}=await admin.from("user_role_assignments").select("role_code").eq("user_id",user.id).eq("is_active",true).is("revoked_at",null);
  if(roleErr)return reply(500,{error:"Vérification des droits impossible."});
  const activeRoles=(roles||[]).map((r:any)=>r.role_code);
  const isPdg=activeRoles.includes("PDG_FONDATEUR");
  if(isPdg){
  const {data:aalData,error:aalError}=await userClient.auth.mfa.getAuthenticatorAssuranceLevel(auth.slice(7));
  if(aalError)return reply(401,{error:"Vérification de la double authentification impossible."});
  if(aalData?.currentLevel!=="aal2")return reply(403,{error:"Double authentification obligatoire. Configure ou valide ton application d'authentification puis réessaie.",code:"MFA_REQUIRED"});
  }
  const internalRoles=["DIRECTEUR_OPERATIONS","ADMINISTRATEUR","SPECIALISTE","PROFESSIONNEL","AGENT_TERRAIN"];
  const isInternal=activeRoles.some((r:string)=>internalRoles.includes(r));
  if(!isPdg&&!isInternal)return reply(403,{error:"Cette action est réservée au PDG ou au personnel interne autorisé."});
  const body=await req.json(),action=String(body.action||"list");
  let delegationId:string|null=null;
  if(!isPdg){
   const {data:profile,error:profileError}=await admin.from("user_profiles").select("account_status").eq("user_id",user.id).maybeSingle();
   if(profileError)return reply(500,{error:"Vérification de l'état du compte impossible."});
   if(!profile||profile.account_status!=="ACTIF")return reply(403,{error:"Le compte doit être actif pour utiliser une délégation."});
   const {data:delegation,error:delegationError}=await admin.from("pdg_temporary_delegations").select("id")
    .eq("delegatee_user_id",user.id).in("delegated_role_code",activeRoles.filter((r:string)=>internalRoles.includes(r)))
    .contains("delegated_modules",["SECURITE"]).is("revoked_at",null)
    .lte("starts_at",new Date().toISOString()).gt("expires_at",new Date().toISOString())
    .order("created_at",{ascending:false}).limit(1).maybeSingle();
   if(delegationError)return reply(500,{error:"Vérification de la délégation SECURITE impossible."});
   if(!delegation)return reply(403,{error:"Aucune délégation SECURITE active ne vous autorise à consulter ou gérer ces incidents."});
   delegationId=delegation.id;
  }
  if(action==="list"){
   const {data,error}=await admin.from("pdg_security_incidents").select("id,incident_code,title,description,incident_type,severity,incident_status,source_reference,resolution_note,reported_by,assigned_to,resolved_by,created_at,updated_at,resolved_at").order("created_at",{ascending:false}).limit(100);
   if(error)return reply(500,{error:"Lecture du registre des incidents impossible."});
   return reply(200,{incidents:data||[],total:(data||[]).length});
  }
  if(action==="create"){
   const title=String(body.title||"").trim(),description=String(body.description||"").trim();
   const types=["CONNEXION","ACCES","DONNEES","ANNONCE_FRAUDULEUSE","PAIEMENT","TECHNIQUE","AUTRE"];
   const severities=["FAIBLE","MOYENNE","HAUTE","CRITIQUE"];
   const type=String(body.incident_type||"AUTRE"),severity=String(body.severity||"MOYENNE");
   if(title.length<5||title.length>180)return reply(400,{error:"Le titre doit contenir entre 5 et 180 caractères."});
   if(description.length<10||description.length>5000)return reply(400,{error:"La description doit contenir entre 10 et 5 000 caractères."});
   if(!types.includes(type)||!severities.includes(severity))return reply(400,{error:"Type ou gravité invalide."});
   const code="INC-"+new Date().toISOString().slice(0,10).replaceAll("-","")+"-"+crypto.randomUUID().slice(0,6).toUpperCase();
   const {data,error}=await admin.from("pdg_security_incidents").insert({incident_code:code,title,description,incident_type:type,severity,source_reference:String(body.source_reference||"").trim().slice(0,300)||null,reported_by:user.id}).select("*").single();
   if(error)return reply(500,{error:"Enregistrement de l'incident impossible."});
   const {error:auditError}=await admin.from("audit_logs").insert({actor_user_id:user.id,action_code:"PDG_SECURITY_INCIDENT_CREATED",target_table:"pdg_security_incidents",target_id:data.id,after_data:{incident_code:code,severity,type,delegated_by_pdg:!isPdg,delegation_id:delegationId}});
   if(auditError)return reply(500,{error:"Incident enregistré, mais son journal d'audit n'a pas pu être écrit. Signale cette anomalie au support technique."});
   return reply(201,{incident:data,message:"Incident enregistré dans le registre."});
  }
  if(action==="update"){
   const id=String(body.incident_id||"");
   const statuses=["OUVERT","EN_COURS","CONFINEMENT","RESOLU","CLOTURE"];
   const status=String(body.incident_status||"");
   if(!id||!statuses.includes(status))return reply(400,{error:"Incident ou statut invalide."});
   const note=String(body.resolution_note||"").trim();
   if(["RESOLU","CLOTURE"].includes(status)&&note.length<5)return reply(400,{error:"Ajoute une note avant de résoudre ou clôturer l'incident."});
   const patch:Record<string,unknown>={incident_status:status,updated_at:new Date().toISOString()};
   if(body.assigned_to!==undefined){
    const assignee=body.assigned_to?String(body.assigned_to):null;
    if(assignee&&!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(assignee))return reply(400,{error:"Identifiant du responsable invalide."});
    if(assignee){
     const allowedRoles=["DIRECTEUR_OPERATIONS","ADMINISTRATEUR","SPECIALISTE","PROFESSIONNEL","AGENT_TERRAIN"];
     const {data:assignment,error:assignmentError}=await admin.from("user_role_assignments").select("id,user_id").eq("user_id",assignee).in("role_code",allowedRoles).eq("is_active",true).is("revoked_at",null).limit(1).maybeSingle();
     if(assignmentError)return reply(500,{error:"Vérification du responsable impossible."});
     if(!assignment)return reply(400,{error:"Ce responsable ne possède pas de rôle interne actif autorisé."});
     const {data:profile,error:profileError}=await admin.from("user_profiles").select("account_status").eq("user_id",assignee).maybeSingle();
     if(profileError)return reply(500,{error:"Vérification du compte responsable impossible."});
     if(!profile||profile.account_status!=="ACTIF")return reply(400,{error:"Le compte du responsable n'est pas actif."});
    }
    patch.assigned_to=assignee;
   }
   if(note)patch.resolution_note=note;
   if(status==="RESOLU"||status==="CLOTURE"){patch.resolved_by=user.id;patch.resolved_at=new Date().toISOString();}
   const {data,error}=await admin.from("pdg_security_incidents").update(patch).eq("id",id).select("*").maybeSingle();
   if(error)return reply(500,{error:"Mise à jour de l'incident impossible."});
   if(!data)return reply(404,{error:"Incident introuvable."});
   const {error:auditError}=await admin.from("audit_logs").insert({actor_user_id:user.id,action_code:"PDG_SECURITY_INCIDENT_UPDATED",target_table:"pdg_security_incidents",target_id:id,after_data:{incident_status:status,resolution_note:note||null,assigned_to:patch.assigned_to??undefined,delegated_by_pdg:!isPdg,delegation_id:delegationId}});
   if(auditError)return reply(500,{error:"Incident mis à jour, mais son journal d'audit n'a pas pu être écrit. Signale cette anomalie au support technique."});
   return reply(200,{incident:data,message:"Suivi de l'incident mis à jour."});
  }
  return reply(400,{error:"Action inconnue."});
 }catch(_){return reply(400,{error:"Requête invalide."});}
});