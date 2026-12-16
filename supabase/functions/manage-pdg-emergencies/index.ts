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
  if(!isPdg&&!isInternal)return reply(403,{error:"Accès réservé au PDG ou au personnel interne autorisé."});
  const body=await req.json(),action=String(body.action||"list");
  let delegationId:string|null=null;
  if(!isPdg){
   if(action==="staff_list")return reply(403,{error:"La liste du personnel est réservée au PDG."});
   const {data:profile,error:profileError}=await admin.from("user_profiles").select("account_status").eq("user_id",user.id).maybeSingle();
   if(profileError)return reply(500,{error:"Vérification de l'état du compte impossible."});
   if(!profile||profile.account_status!=="ACTIF")return reply(403,{error:"Le compte doit être actif pour utiliser une délégation."});
   const {data:delegation,error:delegationError}=await admin.from("pdg_temporary_delegations").select("id")
    .eq("delegatee_user_id",user.id).in("delegated_role_code",activeRoles.filter((r:string)=>internalRoles.includes(r)))
    .contains("delegated_modules",["URGENCES"]).is("revoked_at",null)
    .lte("starts_at",new Date().toISOString()).gt("expires_at",new Date().toISOString())
    .order("created_at",{ascending:false}).limit(1).maybeSingle();
   if(delegationError)return reply(500,{error:"Vérification de la délégation URGENCES impossible."});
   if(!delegation)return reply(403,{error:"Aucune délégation URGENCES active ne vous autorise à gérer ces dossiers."});
   delegationId=delegation.id;
  }
  if(action==="staff_list"){
   if(!isPdg)return reply(403,{error:"Liste du personnel réservée au PDG."});
   const staffRoles=["DIRECTEUR_OPERATIONS","ADMINISTRATEUR","SPECIALISTE","PROFESSIONNEL","AGENT_TERRAIN"];
   const {data:assignments,error:assignErr}=await admin.from("user_role_assignments").select("user_id,role_code").in("role_code",staffRoles).eq("is_active",true).is("revoked_at",null);
   if(assignErr)return reply(500,{error:"Lecture des rôles du personnel impossible."});
   const ids=[...new Set((assignments||[]).map((x:any)=>x.user_id))];
   if(!ids.length)return reply(200,{staff:[]});
   const {data:profiles,error:profileErr}=await admin.from("user_profiles").select("user_id,full_name,email,account_status").in("user_id",ids).eq("account_status","ACTIF");
   if(profileErr)return reply(500,{error:"Lecture des profils du personnel impossible."});
   const staff=(profiles||[]).map((p:any)=>({user_id:p.user_id,full_name:p.full_name,email:p.email,roles:[...new Set((assignments||[]).filter((a:any)=>a.user_id===p.user_id).map((a:any)=>a.role_code))]}));
   return reply(200,{staff});
  }
  if(action==="list"){
   const {data,error}=await admin.from("pdg_emergency_cases").select("id,emergency_code,title,description,emergency_type,severity,emergency_status,assigned_to,response_note,reported_by,resolved_by,created_at,updated_at,resolved_at").order("created_at",{ascending:false}).limit(100);
   if(error)return reply(500,{error:"Lecture des urgences impossible."});
   return reply(200,{emergencies:data||[],total:(data||[]).length});
  }
  if(action==="create"){
   const title=String(body.title||"").trim(),description=String(body.description||"").trim();
   const types=["SECURITE","FRAUDE","TECHNIQUE","DONNEES","SERVICE","AUTRE"],levels=["MOYENNE","HAUTE","CRITIQUE"];
   const type=String(body.emergency_type||"AUTRE"),severity=String(body.severity||"HAUTE");
   if(title.length<5||title.length>180)return reply(400,{error:"Le titre doit contenir entre 5 et 180 caractères."});
   if(description.length<10||description.length>5000)return reply(400,{error:"La description doit contenir entre 10 et 5 000 caractères."});
   if(!types.includes(type)||!levels.includes(severity))return reply(400,{error:"Type ou gravité invalide."});
   const code="URG-"+new Date().toISOString().slice(0,10).replaceAll("-","")+"-"+crypto.randomUUID().slice(0,6).toUpperCase();
   const {data,error}=await admin.from("pdg_emergency_cases").insert({emergency_code:code,title,description,emergency_type:type,severity,reported_by:user.id}).select("*").single();
   if(error)return reply(500,{error:"Création de l'urgence impossible."});
   const {error:auditError}=await admin.from("audit_logs").insert({actor_user_id:user.id,action_code:"PDG_EMERGENCY_CREATED",target_table:"pdg_emergency_cases",target_id:data.id,after_data:{emergency_code:code,severity,type,delegated_by_pdg:!isPdg,delegation_id:delegationId}});
   if(auditError)return reply(500,{error:"Urgence enregistrée, mais journal d'audit impossible."});
   return reply(201,{emergency:data,message:"Urgence enregistrée."});
  }
  if(action==="update"){
   const id=String(body.emergency_id||""),status=String(body.emergency_status||"");
   const statuses=["OUVERTE","PRISE_EN_CHARGE","MESURES_EN_COURS","RESOLUE","CLOTUREE"];
   if(!id||!statuses.includes(status))return reply(400,{error:"Urgence ou statut invalide."});
   const {data:currentEmergency,error:currentError}=await admin.from("pdg_emergency_cases").select("emergency_status,assigned_to,response_note").eq("id",id).maybeSingle();
   if(currentError)return reply(500,{error:"Lecture de l'urgence avant modification impossible."});
   if(!currentEmergency)return reply(404,{error:"Urgence introuvable."});
   const note=String(body.response_note||"").trim();
   if(["RESOLUE","CLOTUREE"].includes(status)&&note.length<5)return reply(400,{error:"Ajoute une note d'au moins 5 caractères avant de résoudre ou clôturer."});
   let assignedTo: string | null | undefined = undefined;
   if(body.assigned_to!==undefined){
    assignedTo=body.assigned_to?String(body.assigned_to):null;
    if(assignedTo){
     const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
     if(!uuid.test(assignedTo))return reply(400,{error:"Identifiant de collaborateur invalide."});
     const staffRoles=["DIRECTEUR_OPERATIONS","ADMINISTRATEUR","SPECIALISTE","PROFESSIONNEL","AGENT_TERRAIN"];
     const {data:assignment,error:assignmentErr}=await admin.from("user_role_assignments").select("id").eq("user_id",assignedTo).in("role_code",staffRoles).eq("is_active",true).is("revoked_at",null).limit(1).maybeSingle();
     if(assignmentErr)return reply(500,{error:"Vérification du rôle du collaborateur impossible."});
     if(!assignment)return reply(400,{error:"Cette personne ne possède pas de rôle interne actif."});
     const {data:profile,error:profileErr}=await admin.from("user_profiles").select("user_id").eq("user_id",assignedTo).eq("account_status","ACTIF").maybeSingle();
     if(profileErr)return reply(500,{error:"Vérification du compte impossible."});
     if(!profile)return reply(400,{error:"Le compte choisi n'est pas actif."});
    }
   }
   const patch:Record<string,unknown>={emergency_status:status,updated_at:new Date().toISOString()};
   if(assignedTo!==undefined)patch.assigned_to=assignedTo;
   if(note)patch.response_note=note;
   if(["RESOLUE","CLOTUREE"].includes(status)){patch.resolved_by=user.id;patch.resolved_at=new Date().toISOString();}
   else {patch.resolved_by=null;patch.resolved_at=null;}
   const {data,error}=await admin.from("pdg_emergency_cases").update(patch).eq("id",id).select("*").maybeSingle();
   if(error)return reply(500,{error:"Mise à jour de l'urgence impossible."});
   if(!data)return reply(404,{error:"Urgence introuvable."});
   const {error:auditError}=await admin.from("audit_logs").insert({actor_user_id:user.id,action_code:"PDG_EMERGENCY_UPDATED",target_table:"pdg_emergency_cases",target_id:id,before_data:{emergency_status:currentEmergency.emergency_status,assigned_to:currentEmergency.assigned_to,response_note:currentEmergency.response_note},after_data:{emergency_status:status,response_note:note||currentEmergency.response_note,assigned_to:assignedTo===undefined?currentEmergency.assigned_to:assignedTo,delegated_by_pdg:!isPdg,delegation_id:delegationId}});
   if(auditError)return reply(500,{error:"Urgence mise à jour, mais l'écriture du journal d'audit a échoué."});
   return reply(200,{emergency:data,message:"Suivi de l'urgence mis à jour."});
  }
  return reply(400,{error:"Action inconnue."});
 }catch(_){return reply(400,{error:"Requête invalide."});}
});