import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"GET, POST, OPTIONS","Content-Type":"application/json"};
function reply(status:number,body:Record<string,unknown>){return new Response(JSON.stringify(body),{status,headers:cors});}
Deno.serve(async(req:Request)=>{
 if(req.method==="OPTIONS")return new Response("ok",{headers:cors});
 if(!["GET","POST"].includes(req.method))return reply(405,{error:"Méthode non autorisée."});
 try{
  const authHeader=req.headers.get("Authorization");
  if(!authHeader?.startsWith("Bearer "))return reply(401,{error:"Connexion requise."});
  const url=Deno.env.get("SUPABASE_URL"),anon=Deno.env.get("SUPABASE_ANON_KEY"),service=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if(!url||!anon||!service)return reply(500,{error:"Configuration serveur incomplète."});
  const userClient=createClient(url,anon,{global:{headers:{Authorization:authHeader}},auth:{persistSession:false,autoRefreshToken:false}});
  const {data:authData,error:authError}=await userClient.auth.getUser(authHeader.slice(7));
  if(authError||!authData.user)return reply(401,{error:"Session invalide."});
  const admin=createClient(url,service,{auth:{persistSession:false,autoRefreshToken:false}});
  const {data:pdg,error:roleError}=await admin.from("user_role_assignments").select("id").eq("user_id",authData.user.id).eq("role_code","PDG_FONDATEUR").eq("is_active",true).is("revoked_at",null).maybeSingle();
  if(roleError)return reply(500,{error:"Vérification des droits impossible."});
  if(!pdg)return reply(403,{error:"Accès réservé au PDG fondateur.",code:"PDG_REQUIRED"});
  const {data:aalData,error:aalError}=await userClient.auth.mfa.getAuthenticatorAssuranceLevel(authHeader.slice(7));
  if(aalError)return reply(401,{error:"Vérification de la double authentification impossible."});
  if(aalData?.currentLevel!=="aal2")return reply(403,{error:"Double authentification obligatoire. Configure ou valide ton application d'authentification puis réessaie.",code:"MFA_REQUIRED"});
  const {data:profile,error:profileError}=await admin.from("user_profiles").select("user_id,full_name,email,phone,city,account_status,created_at").eq("user_id",authData.user.id).maybeSingle();
  if(profileError)return reply(500,{error:"Lecture du profil PDG impossible."});
  const body=req.method==="POST"?await req.json().catch(()=>({})): {};
  const params=new URL(req.url).searchParams;
  const action=String(body.action??params.get("action")??"overview");
  if(action==="team"){
   const internalRoles=["DIRECTEUR_OPERATIONS","ADMINISTRATEUR","SPECIALISTE","PROFESSIONNEL","AGENT_TERRAIN","AGENT_IMMOBILIER"];
   const {data:assignments,error:assignError}=await admin.from("user_role_assignments").select("id,user_id,role_code,assigned_at").in("role_code",internalRoles).eq("is_active",true).is("revoked_at",null).order("assigned_at",{ascending:false}).limit(500);
   if(assignError){console.error("TEAM_ASSIGNMENTS_ERROR",assignError);return reply(500,{error:"Lecture des rôles de l'équipe impossible.",code:assignError.code||"TEAM_ASSIGNMENTS_ERROR",detail:assignError.message||"Erreur Supabase non précisée."});}
   const ids=[...new Set((assignments??[]).map(x=>x.user_id))];
   const {data:profiles,error:profilesError}=ids.length?await admin.from("user_profiles").select("user_id,full_name,email,phone,city,account_status,avatar_path,created_at").in("user_id",ids):{data:[],error:null};
   if(profilesError){console.error("TEAM_PROFILES_ERROR",profilesError);return reply(500,{error:"Lecture des profils de l'équipe impossible.",code:profilesError.code||"TEAM_PROFILES_ERROR",detail:profilesError.message||"Erreur Supabase non précisée."});}
   const members=await Promise.all((profiles??[]).map(async p=>{
    let avatar_url=null;
    if(p.avatar_path){
     const {data:signed}=await admin.storage.from("logibf-profile-avatars").createSignedUrl(p.avatar_path,3600);
     avatar_url=signed?.signedUrl??null;
    }
    return {...p,avatar_url,roles:(assignments??[]).filter(a=>a.user_id===p.user_id).map(a=>({id:a.id,role_code:a.role_code,assigned_at:a.assigned_at}))};
   }));
   return reply(200,{members,total:members.length});
  }
  if(action==="users"){
   const limit=Math.min(100,Math.max(1,Number(body.limit??params.get("limit")??50)||50)),offset=Math.max(0,Number(body.offset??params.get("offset")??0)||0);
   const {data,error,count}=await admin.from("user_profiles").select("user_id,full_name,email,phone,city,account_status,created_at,updated_at",{count:"exact"}).order("created_at",{ascending:false}).range(offset,offset+limit-1);
   if(error)return reply(500,{error:"Lecture des profils utilisateurs impossible."});
   const ids=(data??[]).map(x=>x.user_id);
   const {data:roles,error:rolesError}=ids.length?await admin.from("user_role_assignments").select("user_id,role_code,is_active,assigned_at").in("user_id",ids).eq("is_active",true).is("revoked_at",null):{data:[],error:null};
   if(rolesError)return reply(500,{error:"Lecture des rôles impossible."});
   return reply(200,{users:(data??[]).map(p=>({...p,roles:(roles??[]).filter(r=>r.user_id===p.user_id).map(r=>r.role_code)})),total:count??0,limit,offset});
  }
  if(action==="set_user_status"){
   const {data:globalControl,error:globalControlError}=await admin.from("pdg_global_controls").select("emergency_lockdown").eq("id",1).maybeSingle();
   if(globalControlError||!globalControl)return reply(503,{error:"État du verrouillage général indisponible.",code:"GLOBAL_LOCK_STATE_UNAVAILABLE"});
   if(globalControl.emergency_lockdown)return reply(423,{error:"ALERTE — VERROUILLAGE GÉNÉRAL. La modification des comptes est temporairement bloquée.",code:"GLOBAL_LOCKDOWN"});
   const targetId=String(body.user_id??"").trim();
   const nextStatus=String(body.account_status??"").trim();
   const reason=String(body.reason??"").trim();
   if(!targetId||!/^([0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/i.test(targetId))return reply(400,{error:"Identifiant utilisateur invalide."});
   if(!["ACTIF","SUSPENDU","BLOQUE"].includes(nextStatus))return reply(400,{error:"État demandé non autorisé."});
   if(reason.length<8||reason.length>1000)return reply(400,{error:"Indique un motif de 8 à 1 000 caractères."});
   if(targetId===authData.user.id)return reply(403,{error:"Le PDG ne peut pas suspendre ou bloquer son propre compte depuis cet espace."});
   const {data:target,error:targetError}=await admin.from("user_profiles").select("user_id,full_name,email,account_status").eq("user_id",targetId).maybeSingle();
   if(targetError)return reply(500,{error:"Lecture du compte cible impossible."});
   if(!target)return reply(404,{error:"Utilisateur introuvable."});
   const {data:targetPdg,error:targetPdgError}=await admin.from("user_role_assignments").select("id").eq("user_id",targetId).eq("role_code","PDG_FONDATEUR").eq("is_active",true).is("revoked_at",null).limit(1);
   if(targetPdgError)return reply(500,{error:"Vérification du rôle du compte cible impossible."});
   if((targetPdg??[]).length)return reply(403,{error:"Un compte PDG fondateur ne peut pas être suspendu depuis la gestion générale des utilisateurs."});
   if(target.account_status===nextStatus)return reply(200,{success:true,unchanged:true,user_id:targetId,account_status:nextStatus});
   const authUpdate=await admin.auth.admin.updateUserById(targetId,{ban_duration:nextStatus==="ACTIF"?"none":"876000h"});
   if(authUpdate.error)return reply(500,{error:"Modification de l'accès à la connexion impossible : "+authUpdate.error.message});
   const {data:updated,error:updateError}=await admin.from("user_profiles").update({account_status:nextStatus,updated_at:new Date().toISOString()}).eq("user_id",targetId).select("user_id,full_name,email,account_status").maybeSingle();
   if(updateError||!updated){
    if(nextStatus==="ACTIF")await admin.auth.admin.updateUserById(targetId,{ban_duration:"876000h"});
    else await admin.auth.admin.updateUserById(targetId,{ban_duration:"none"});
    return reply(500,{error:"Le statut du profil n'a pas pu être enregistré. L'accès de connexion a été restauré à son état précédent autant que possible."});
   }
   const {error:auditError}=await admin.from("audit_logs").insert({actor_user_id:authData.user.id,action_code:nextStatus==="ACTIF"?"USER_ACCOUNT_RESTORED":nextStatus==="BLOQUE"?"USER_ACCOUNT_BLOCKED":"USER_ACCOUNT_SUSPENDED",target_table:"user_profiles",target_id:targetId,before_data:{account_status:target.account_status},after_data:{account_status:nextStatus,reason}});
   if(auditError)return reply(500,{error:"Statut appliqué, mais l'écriture du journal d'audit a échoué. Préviens l'équipe technique."});
   return reply(200,{success:true,user:updated,reason});
  }
  if(action==="audit"){
   const limit=Math.min(100,Math.max(1,Number(body.limit??params.get("limit")??50)||50)),offset=Math.max(0,Number(body.offset??params.get("offset")??0)||0);
   const {data,error,count}=await admin.from("audit_logs").select("id,actor_user_id,action_code,target_table,target_id,before_data,after_data,created_at",{count:"exact"}).order("created_at",{ascending:false}).range(offset,offset+limit-1);
   if(error)return reply(500,{error:"Lecture du journal d'audit impossible."});
   const actorIds=[...new Set((data??[]).map(x=>x.actor_user_id).filter(Boolean))];
   const {data:actors,error:actorsError}=actorIds.length?await admin.from("user_profiles").select("user_id,full_name,email").in("user_id",actorIds):{data:[],error:null};
   if(actorsError)return reply(500,{error:"Lecture des auteurs du journal impossible."});
   const actorMap=new Map((actors??[]).map(x=>[x.user_id,{full_name:x.full_name,email:x.email}]));
   const enriched=(data??[]).map(row=>({...row,actor_profile:row.actor_user_id?actorMap.get(row.actor_user_id)??null:null}));
   return reply(200,{audit_logs:enriched,total:count??0,limit,offset});
  }
  if(action!=="overview")return reply(400,{error:"Action inconnue."});
  const tables=["user_profiles","listings","agencies","role_access_requests","claims","internal_missions","payment_transactions","expenses","contact_requests"];
  const counts=await Promise.all(tables.map(async table=>{const {count,error}=await admin.from(table).select("*",{count:"exact",head:true});return {table,count:error?null:(count??0),error:!!error};}));
  const [{data:centers,error:centerError},{data:ops,error:opsError}]=await Promise.all([
   admin.from("pdg_centers").select("center_number,center_code,center_name,configuration").order("center_number"),
   admin.from("pdg_center_operations").select("center_code,operation_code,operation_name,operation_description,implementation_status,edge_function_slug,notes,display_order").order("center_code").order("display_order")
  ]);
  if(centerError||opsError)return reply(500,{error:"Lecture du référentiel PDG impossible."});
  const operations=ops??[];
  const {data:pdgAccounts,error:pdgCountError}=await admin.from("user_role_assignments").select("user_id").eq("role_code","PDG_FONDATEUR").eq("is_active",true).is("revoked_at",null);
  if(pdgCountError)return reply(500,{error:"Calcul des comptes PDG impossible."});
  const pdgIds=new Set((pdgAccounts??[]).map(x=>x.user_id));
  const profileCount=counts.find(x=>x.table==="user_profiles")?.count??0;
  const metrics={
   utilisateurs_ordinaires:Math.max(0,profileCount-pdgIds.size),
   pdg_fondateurs:pdgIds.size,
   ...Object.fromEntries(counts.filter(x=>x.table!=="user_profiles").map(x=>[x.table,x.count]))
  };
  return reply(200,{
   dashboard:"LOGIBF_PDG_FONDATEUR",generated_at:new Date().toISOString(),profile,
   metrics,
   metric_warnings:counts.filter(x=>x.error).map(x=>x.table),
   centers:(centers??[]).map(c=>({...c,operations:operations.filter(o=>o.center_code===c.center_code)})),
   operation_summary:{total:operations.length,implemented:operations.filter(x=>x.implementation_status==="IMPLEMENTEE").length,partial:operations.filter(x=>x.implementation_status==="PARTIELLE").length,to_build:operations.filter(x=>x.implementation_status==="A_DEVELOPPER").length,external:operations.filter(x=>x.implementation_status==="EXTERNE").length}
  });
 }catch(_){return reply(400,{error:"Requête invalide."});}
});