import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const cors = {"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS","Content-Type":"application/json"};
const reply=(status:number,body:Record<string,unknown>)=>new Response(JSON.stringify(body),{status,headers:cors});
const sha256=async(v:string)=>{const d=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(v));return [...new Uint8Array(d)].map(b=>b.toString(16).padStart(2,"0")).join("");};
const modules=["missions","annonces","agences","partenaires","reclamations","rapports"];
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
  if(userErr||!user?.email)return reply(401,{error:"Session invalide."});
  const admin=createClient(url,secret,{auth:{persistSession:false,autoRefreshToken:false}});
  
    const {data:globalControl,error:globalControlError}=await admin.from("pdg_global_controls").select("emergency_lockdown").eq("id",1).maybeSingle();
    if(globalControlError||!globalControl)return reply(503,{error:"État du verrouillage général indisponible.",code:"GLOBAL_LOCK_STATE_UNAVAILABLE"});
    if(globalControl.emergency_lockdown)return reply(423,{error:"ALERTE — VERROUILLAGE GÉNÉRAL. Les opérations administratives sont temporairement bloquées.",code:"GLOBAL_LOCKDOWN"});
const body=await req.json(),action=String(body?.action||"");
  if(action==="accept"){
   const {data:allowed,error:rateError}=await admin.rpc("consume_pdg_invitation_accept_attempt",{p_user_id:user.id});
   if(rateError)return reply(500,{error:"Contrôle anti-abus temporairement indisponible."});
   if(!allowed)return reply(429,{error:"Trop d'essais. Attends 15 minutes avant de réessayer."});
   const token=String(body.token||"").trim().toUpperCase().replace(/[-\s]/g,"");
   if(!/^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{8}$/.test(token))return reply(400,{error:"Code invalide. Saisis les 8 caractères reçus du PDG."});
   const {data:inv,error}=await admin.from("pdg_trusted_collaborators").select("id,pdg_user_id,invited_email,expires_at,revoked_at,accepted_by").eq("invitation_token_hash",await sha256(token.toLowerCase())).maybeSingle();
   if(error||!inv)return reply(404,{error:"Invitation introuvable."});
   if(inv.revoked_at||inv.accepted_by||new Date(inv.expires_at).getTime()<=Date.now()||inv.invited_email!==user.email.toLowerCase())return reply(400,{error:"Invitation expirée, déjà utilisée, révoquée ou liée à une autre adresse."});
   const {data:updated,error:updateErr}=await admin.from("pdg_trusted_collaborators").update({accepted_by:user.id,accepted_at:new Date().toISOString(),updated_at:new Date().toISOString()}).eq("id",inv.id).is("accepted_by",null).is("revoked_at",null).select("id").maybeSingle();
   if(updateErr||!updated)return reply(409,{error:"Cette invitation a déjà été utilisée ou ne peut plus être acceptée."});
   await admin.from("pdg_invitation_accept_attempts").delete().eq("user_id",user.id);
   await admin.from("audit_logs").insert({actor_user_id:user.id,action_code:"PDG_TRUSTED_COLLABORATOR_ACCEPTED",target_table:"pdg_trusted_collaborators",target_id:inv.id,after_data:{pdg_user_id:inv.pdg_user_id}});
   return reply(200,{accepted:true,message:"Invitation acceptée. L'accès à l'espace de travail délégué sera activé après la mise en place de son interface dédiée."});
  }
  if(action==="my_access"){
   const {data:access,error:accessErr}=await admin.from("pdg_trusted_collaborators").select("id,pdg_user_id,display_name,invited_email,allowed_modules,expires_at,accepted_at,revoked_at").eq("accepted_by",user.id).is("revoked_at",null).not("accepted_at","is",null).gt("expires_at",new Date().toISOString()).limit(2);
   if(accessErr)return reply(500,{error:"Vérification de ton accès impossible."});
   if(!access?.length)return reply(403,{error:"Aucun accès Mon Cercle actif n'est associé à ce compte."});
   if(access.length>1)return reply(409,{error:"Plusieurs accès actifs ont été trouvés. Contacte le PDG pour régulariser la situation."});
   const a=access[0];
   return reply(200,{active:true,collaborator:{id:a.id,display_name:a.display_name,invited_email:a.invited_email,allowed_modules:a.allowed_modules,expires_at:a.expires_at},workspace_status:"ACTIVE_TASK_WORKFLOW",message:"Accès reconnu. Tu peux consulter les tâches attribuées par le PDG, les démarrer et transmettre des comptes rendus dans les rubriques autorisées."});
  }
  const {data:role,error:roleErr}=await admin.from("user_role_assignments").select("id").eq("user_id",user.id).eq("role_code","PDG_FONDATEUR").eq("is_active",true).is("revoked_at",null).maybeSingle();
  if(roleErr)return reply(500,{error:"Vérification des droits impossible."});
  if(!role)return reply(403,{error:"Accès réservé au PDG fondateur.",code:"PDG_REQUIRED"});
  const {data:aalData,error:aalError}=await userClient.auth.mfa.getAuthenticatorAssuranceLevel(auth.slice(7));
  if(aalError)return reply(401,{error:"Vérification de la double authentification impossible."});
  if(aalData?.currentLevel!=="aal2")return reply(403,{error:"Double authentification obligatoire. Configure ou valide ton application d'authentification puis réessaie.",code:"MFA_REQUIRED"});
  if(action==="list"){
   const {data,error}=await admin.from("pdg_trusted_collaborators").select("id,invited_email,display_name,allowed_modules,expires_at,accepted_by,accepted_at,revoked_at,created_at").eq("pdg_user_id",user.id).order("created_at",{ascending:false}).limit(10);
   if(error)return reply(500,{error:"Lecture de Mon Cercle impossible."});
   return reply(200,{collaborators:data||[],module_catalog:modules,max_collaborators:3});
  }
  if(action==="create"){
   const email=String(body.email||"").trim().toLowerCase(),name=String(body.display_name||"").trim().slice(0,100);
   const allowed=body.allowed_modules;
   const hours=Number(body.expires_in_hours??72);
   if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return reply(400,{error:"Adresse e-mail invalide."});
   if(!Array.isArray(allowed)||allowed.length<1||allowed.length>modules.length||allowed.some((m:string)=>!modules.includes(m)))return reply(400,{error:"Choisis au moins une rubrique autorisée."});
   if(!Number.isInteger(hours)||hours<1||hours>168)return reply(400,{error:"La durée doit être comprise entre 1 et 168 heures."});
   const alphabet="ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
   let token="";
   for(let i=0;i<8;i++){const byte=new Uint8Array(1);crypto.getRandomValues(byte);token+=alphabet[byte[0]&31];}
   const expires=new Date(Date.now()+hours*3600000).toISOString();
   const invitationData={display_name:name||null,allowed_modules:allowed,invitation_token_hash:await sha256(token.toLowerCase()),invited_by:user.id,expires_at:expires,updated_at:new Date().toISOString()};
   const {data:existing,error:existingErr}=await admin.from("pdg_trusted_collaborators").select("id,accepted_by").eq("pdg_user_id",user.id).eq("invited_email",email).is("revoked_at",null).gt("expires_at",new Date().toISOString()).maybeSingle();
   if(existingErr)return reply(500,{error:"Vérification de l'invitation précédente impossible."});
   if(existing?.accepted_by)return reply(409,{error:"Cette personne dispose déjà d'un accès actif. Révoque son ancien accès avant de créer une nouvelle invitation."});
   let row:any=null,error:any=null;
   if(existing){
    const result=await admin.from("pdg_trusted_collaborators").update(invitationData).eq("id",existing.id).select("id,invited_email,display_name,allowed_modules,expires_at").single();
    row=result.data;error=result.error;
   }else{
    const result=await admin.from("pdg_trusted_collaborators").insert({pdg_user_id:user.id,invited_email:email,...invitationData}).select("id,invited_email,display_name,allowed_modules,expires_at").single();
    row=result.data;error=result.error;
   }
   if(error){if(error.message?.includes("limite de 3"))return reply(409,{error:"Tu as déjà 3 accès Mon Cercle actifs ou en attente."});return reply(500,{error:"Création impossible : "+error.message});}
   await admin.from("audit_logs").insert({actor_user_id:user.id,action_code:"PDG_TRUSTED_COLLABORATOR_INVITED",target_table:"pdg_trusted_collaborators",target_id:row.id,after_data:{invited_email:email,allowed_modules:allowed,expires_at:expires}});
   return reply(201,{collaborator:row,invitation_token:token,instruction:"Code affiché une seule fois. Ne le transmets qu'à la personne invitée."});
  }
  if(action==="revoke"){
   const id=String(body.collaborator_id||"");
   const {data:row,error}=await admin.from("pdg_trusted_collaborators").update({revoked_at:new Date().toISOString(),updated_at:new Date().toISOString()}).eq("id",id).eq("pdg_user_id",user.id).is("revoked_at",null).select("id,invited_email").maybeSingle();
   if(error)return reply(500,{error:"Révocation impossible."});
   if(!row)return reply(404,{error:"Accès introuvable ou déjà révoqué."});
   await admin.from("audit_logs").insert({actor_user_id:user.id,action_code:"PDG_TRUSTED_COLLABORATOR_REVOKED",target_table:"pdg_trusted_collaborators",target_id:id,after_data:{invited_email:row.invited_email}});
   return reply(200,{revoked:true});
  }
  return reply(400,{error:"Action inconnue."});
 }catch(_){return reply(400,{error:"Requête invalide."});}
});