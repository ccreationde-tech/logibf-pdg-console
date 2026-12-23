import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS","Content-Type":"application/json"};
function reply(status:number,body:Record<string,unknown>){return new Response(JSON.stringify(body),{status,headers:cors});}
const categories=["DEVELOPPEMENT","HEBERGEMENT","MARKETING","SALAIRES","MISSIONS","COMMUNICATIONS","MAINTENANCE","ADMINISTRATION","AUTRES"];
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
  if(!role)return reply(403,{error:"Accès réservé au PDG fondateur.",code:"PDG_ROLE_REQUIRED"});
  const {data:aalData,error:aalError}=await userClient.auth.mfa.getAuthenticatorAssuranceLevel(authHeader.slice(7));
  if(aalError)return reply(401,{error:"Vérification de la double authentification impossible."});
  if(aalData?.currentLevel!=="aal2")return reply(403,{error:"Double authentification obligatoire. Configure ou valide ton application d'authentification puis réessaie.",code:"MFA_REQUIRED"});
  const body=await req.json().catch(()=>({}));
  if(body.action!=="record_expense")return reply(400,{error:"Action inconnue."});
  const category=String(body.category??"").trim(),description=String(body.description??"").trim();
  const amount=Number(body.amount_fcfa),date=String(body.expense_date??"");
  if(!categories.includes(category))return reply(400,{error:"Catégorie de dépense invalide."});
  if(description.length<3||description.length>1000)return reply(400,{error:"La description doit contenir entre 3 et 1 000 caractères."});
  if(!Number.isSafeInteger(amount)||amount<=0||amount>1000000000)return reply(400,{error:"Le montant doit être un nombre entier positif en FCFA (maximum 1 milliard)."});
  if(!/^\d{4}-\d{2}-\d{2}$/.test(date)||Number.isNaN(Date.parse(date+"T00:00:00Z")))return reply(400,{error:"Date de dépense invalide."});
  const {data:expense,error:insertError}=await admin.from("expenses").insert({category,description,amount_fcfa:amount,expense_date:date,recorded_by:authData.user.id}).select("id,category,description,amount_fcfa,expense_date,created_at").single();
  if(insertError)return reply(500,{error:"Enregistrement de la dépense impossible."});
  const {error:auditError}=await admin.from("audit_logs").insert({actor_user_id:authData.user.id,action_code:"EXPENSE_RECORDED",target_table:"expenses",target_id:expense.id,before_data:null,after_data:{category,description,amount_fcfa:amount,expense_date:date}});
  if(auditError)return reply(500,{error:"Dépense enregistrée, mais le journal d'audit n'a pas pu être écrit. Préviens l'équipe technique."});
  return reply(200,{success:true,expense,message:"Dépense enregistrée et journalisée."});
 }catch(_){return reply(400,{error:"Requête invalide."});}
});