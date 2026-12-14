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
  if(!pdg)return reply(403,{error:"Accès réservé au PDG Fondateur."});
  const {data:profile,error:profileError}=await admin.from("user_profiles").select("user_id,full_name,email,phone,city,account_status,created_at").eq("user_id",authData.user.id).maybeSingle();
  if(profileError)return reply(500,{error:"Lecture du profil PDG impossible."});
  const body=req.method==="POST"?await req.json().catch(()=>({})): {};
  const params=new URL(req.url).searchParams;
  const action=String(body.action??params.get("action")??"overview");
  if(action==="users"){
   const limit=Math.min(100,Math.max(1,Number(body.limit??params.get("limit")??50)||50)),offset=Math.max(0,Number(body.offset??params.get("offset")??0)||0);
   const {data,error,count}=await admin.from("user_profiles").select("user_id,full_name,email,phone,city,account_status,created_at,updated_at",{count:"exact"}).order("created_at",{ascending:false}).range(offset,offset+limit-1);
   if(error)return reply(500,{error:"Lecture des profils utilisateurs impossible."});
   const ids=(data??[]).map(x=>x.user_id);
   const {data:roles,error:rolesError}=ids.length?await admin.from("user_role_assignments").select("user_id,role_code,is_active,assigned_at").in("user_id",ids).eq("is_active",true).is("revoked_at",null):{data:[],error:null};
   if(rolesError)return reply(500,{error:"Lecture des rôles impossible."});
   return reply(200,{users:(data??[]).map(p=>({...p,roles:(roles??[]).filter(r=>r.user_id===p.user_id).map(r=>r.role_code)})),total:count??0,limit,offset});
  }
  if(action==="audit"){
   const limit=Math.min(100,Math.max(1,Number(body.limit??params.get("limit")??50)||50)),offset=Math.max(0,Number(body.offset??params.get("offset")??0)||0);
   const {data,error,count}=await admin.from("audit_logs").select("id,actor_user_id,action_code,target_table,target_id,before_data,after_data,created_at",{count:"exact"}).order("created_at",{ascending:false}).range(offset,offset+limit-1);
   if(error)return reply(500,{error:"Lecture du journal d'audit impossible."});
   return reply(200,{audit_logs:data??[],total:count??0,limit,offset});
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