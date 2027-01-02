"use strict";
const $ = id => document.getElementById(id);
const create = (tag, value, cls) => {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = value;
  if (cls) node.className = cls;
  return node;
};
const labels = ["Normal","Credential abuse","Traffic anomaly","Data transfer anomaly"];
const severities = ["Normal","Low","Medium","High","Critical"];
const features = ["failed_logins_5m","distinct_source_ips_5m","requests_1m","outbound_mb_5m","blocked_connections_5m","unusual_region","off_hours"];
let selected = null;
async function api(path, data) {
  const res = await fetch(path, data === undefined ? {} : {
    method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)
  });
  const content = await res.json();
  if (!res.ok) throw Error(content.error || "Request failed.");
  return content;
}
function notice(msg, error=false){ $("notice").textContent=msg; $("notice").className=error?"error":""; }
function barChart(id, rows, max, percent=false, css=""){
  const host=$(id);host.replaceChildren();
  rows.forEach(([name,value])=>{
    const row=create("div",undefined,"barrow");
    const progress=create("progress",undefined,css);progress.max=Math.max(max,1);progress.value=value;progress.setAttribute("aria-label",name);
    row.append(create("span",name),progress,create("span",percent?value.toFixed(1)+"%":value));host.append(row);
  });
}
async function refresh(){
  const query=new URLSearchParams({status:$("status-filter").value,severity:$("severity-filter").value});
  const [stats,events]=await Promise.all([api("/api/stats"),api("/api/events?"+query)]);
  ["total","flagged","active","high"].forEach(k=>$(k).textContent=stats[k]);
  barChart("categories",labels.map(k=>[k,stats.by_label[k]||0]),stats.total);
  barChart("severity-chart",severities.map(k=>[k,stats.by_severity[k]||0]),stats.total,false,"severity-bar");
  breakdown(stats);
  const tbody=$("events-body");tbody.replaceChildren();
  if(!events.length){const row=create("tr");const cell=create("td","No matching events. Generate demo data or analyze a telemetry window.");cell.colSpan=7;row.append(cell);tbody.append(row);}
  events.forEach(e=>{
    const tr=create("tr");const event=create("td","#"+e.id);
    event.append(create("small",new Date(e.timestamp).toLocaleString()));
    const sev=create("td");sev.append(create("span",e.severity,"pill "+e.severity.toLowerCase()));
    const button=create("button","Review","secondary");button.onclick=()=>openDetail(e);
    const action=create("td");action.append(button);
    tr.append(event,create("td",e.source),create("td",e.label),create("td",e.risk+"/100","risk"),sev,create("td",e.status),action);tbody.append(tr);
  });
}
 
function listSignals(target,prediction){
  target.append(create("h3","Threshold signals"));
  const ul=create("ul",undefined,"detail-list");prediction.signals.forEach(s=>ul.append(create("li",s)));target.append(ul);
}
function openDetail(e){
  selected=e;
  $("detail-title").textContent="Event #"+e.id; $("new-status").value=e.status;$("note").value=e.note;$("modal-error").textContent="";
  const host=$("details");host.replaceChildren();
  host.append(create("p",e.source+" · "+new Date(e.timestamp).toLocaleString()));
  const grid=create("div",undefined,"details-grid");
  [["Prediction",e.label],["Risk priority",e.risk+"/100"],["Classifier confidence",e.prediction.confidence+"%"],["Isolation Forest",e.prediction.anomaly?"Unusual":"Typical"]].forEach(([label,val])=>{
    const box=create("span",label);box.append(create("b",val));grid.append(box);
  });host.append(grid);listSignals(host,e.prediction);$("detail").showModal();
}
async function loadModel(){
  const m=await api("/api/model");
  $("dataset-info").textContent=m.training_samples+" training / "+m.test_samples+" held-out samples · "+m.dataset;
  const scores=$("metrics");scores.replaceChildren();
  [["Accuracy","accuracy"],["Macro precision","macro_precision"],["Macro recall","macro_recall"],["Macro F1","macro_f1"]].forEach(([name,key])=>{
    const n=create("div");n.append(create("span",name),create("strong",(m[key]*100).toFixed(1)+"%"));scores.append(n);
  });
  barChart("importance",m.feature_importance.map(e=>[e.name,e.importance*100]),Math.max(...m.feature_importance.map(e=>e.importance*100)),true);
  const table=$("matrix");table.replaceChildren();
  const short={"Normal":"Normal","Credential abuse":"Credential","Traffic anomaly":"Traffic","Data transfer anomaly":"Transfer"};
  const head=create("tr");head.append(create("th","Actual / Pred."));
  m.labels.forEach(l=>head.append(create("th",short[l])));table.append(head);
  m.confusion_matrix.forEach((row,i)=>{
    const tr=create("tr");tr.append(create("th",short[m.labels[i]]));row.forEach((v,j)=>tr.append(create("td",v,i===j?"diagonal":"")));table.append(tr);
  });
}
async function busy(button,fn){
  button.disabled=true;
  try{await fn();}catch(e){notice(e.message,true);}finally{button.disabled=false;}
}
$("demo").onclick=()=>busy($("demo"),async()=>{
  const r=await api("/api/demo",{count:30});notice(r.created+" simulated events analyzed.");await refresh();
});
$("refresh").onclick=()=>refresh().catch(e=>notice(e.message,true));
$("status-filter").onchange=$("severity-filter").onchange=()=>refresh().catch(e=>notice(e.message,true));
$("analyze").onsubmit=ev=>{
  ev.preventDefault();
  const btn=ev.target.querySelector("button");
  busy(btn,async()=>{
    const data=Object.fromEntries(new FormData(ev.target));
    const e=await api("/api/events",data);const result=$("result");result.hidden=false;result.replaceChildren();
    result.append(create("h3",e.label+" · "+e.severity),create("p","Risk "+e.risk+"/100 · Confidence "+e.prediction.confidence+"% · "+(e.prediction.anomaly?"Unusual behavior detected":"Typical behavior")));
    listSignals(result,e.prediction);notice("Event #"+e.id+" recorded.");await refresh();
  });
};
$("close").onclick=()=>$("detail").close();
$("triage").onsubmit=async ev=>{
  ev.preventDefault();if(!selected)return;
  const submit=ev.target.querySelector('button[type="submit"]');submit.disabled=true;
  try{await api("/api/events/"+selected.id+"/status",{status:$("new-status").value,note:$("note").value});$("detail").close();notice("Investigation saved.");await refresh();}
  catch(e){$("modal-error").textContent=e.message;}finally{submit.disabled=false;}
};
// RFC-style quoted CSV fields: commas and line breaks inside quotes are supported.
function parseCSV(text){
  let rows=[],row=[],field="",quoted=false;
  text=text.replace(/^\uFEFF/,"");
  for(let i=0;i<text.length;i++){
    const c=text[i];
    if(quoted){if(c==='"'){if(text[i+1]==='"'){field+='"';i++;}else quoted=false;}else field+=c;}
    else if(c==='"'&&field==="")quoted=true;
    else if(c===","){row.push(field);field="";}
    else if(c==="\n"||c==="\r"){if(c==="\r"&&text[i+1]==="\n")i++;row.push(field);if(row.some(v=>v.trim()))rows.push(row);field="";row=[];}
    else field+=c;
  }
  if(quoted)throw Error("Unclosed quote in CSV.");
  row.push(field);if(row.some(v=>v.trim()))rows.push(row);
  if(rows.length<2)throw Error("CSV must have a header and at least one data row.");
  const headers=rows.shift().map(v=>v.trim());
  if(new Set(headers).size!==headers.length||!features.every(f=>headers.includes(f)))throw Error("CSV requires all seven telemetry feature columns.");
  if(rows.length>250)throw Error("Upload no more than 250 rows.");
  return rows.map((r,i)=>{
    if(r.length!==headers.length)throw Error("Wrong number of columns in CSV row "+(i+2));
    const obj=Object.fromEntries(headers.map((h,j)=>[h,r[j]]));
    if(features.some(f=>obj[f].trim()===""))throw Error("Missing telemetry value in row "+(i+2));
    return {source:obj.source||"csv-import",features:Object.fromEntries(features.map(f=>[f,obj[f]]))};
  });
}
$("import").onclick=()=>busy($("import"),async()=>{
  const file=$("csv-file").files[0];if(!file)throw Error("Choose a CSV file first.");
  if(file.size>200000)throw Error("CSV file must be under 200 KB.");
  const events=parseCSV(await file.text());const output=await api("/api/import",{events});
  notice(output.created+" CSV records analyzed.");await refresh();
});
$("sample-csv").onclick=ev=>{
  ev.preventDefault();
  const sample="source,"+features.join(",")+"\noffice-laptop,1,2,70,45,2,0,0\nauth-gateway,44,32,120,35,12,1,1\nweb-gateway,3,46,1800,130,220,0,0\nfile-server,2,3,88,8500,4,1,1\n";
  const url=URL.createObjectURL(new Blob([sample],{type:"text/csv"}));const a=create("a");a.href=url;a.download="sample_events.csv";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
};
let first=false;
const say=(id,t)=>$(id).textContent=t;
function filterRows(){
 const q=$("find").value.trim().toLowerCase();
 for(const tr of $("events-body").rows)tr.hidden=tr.cells.length>1&&!tr.textContent.toLowerCase().includes(q);
}
$("find").oninput=filterRows;
new MutationObserver(filterRows).observe($("events-body"),{childList:true});
function breakdown(stats){
 say("bell","🔔 "+stats.active+" active");
 const ctx=$("ring").getContext("2d"),colors=["#9373ff","#ffc75c","#39b8cc","#fb8185"];
 function paint(focus){
  ctx.clearRect(0,0,400,400);let a=-Math.PI/2;
  labels.forEach((k,i)=>{
   const end=a+Math.PI*2*(stats.by_label[k]||0)/(stats.total||1);
   ctx.beginPath();ctx.arc(200,200,154,a,end);ctx.lineWidth=focus===i?63:42;
   ctx.strokeStyle=colors[i];ctx.stroke();a=end;
  });
  ctx.fillStyle=getComputedStyle(document.body).color;ctx.font="bold 48px system-ui";ctx.textAlign="center";
  ctx.fillText(focus<0?stats.total:Math.round(100*(stats.by_label[labels[focus]]||0)/(stats.total||1))+"%",200,215);
 }
 paint(-1);$("keys").replaceChildren();
 labels.forEach((k,i)=>{
  const btn=create("button",k+" · "+(stats.by_label[k]||0),"secondary color"+i);
  btn.onclick=()=>paint(i);$("keys").append(btn);
 });
}
$("bell").onclick=()=>{
 $("find").value="";$("status-filter").value="";$("severity-filter").value="";
 location.hash="events";refresh().then(()=>{
 for(const row of $("events-body").rows)if(row.cells.length>1)row.hidden=!["Open","Investigating"].includes(row.cells[5].textContent);
 notice("Active incidents in the most recent 250 events. Refresh to clear.");
 }).catch(e=>notice(e.message,true));
};
$("theme").onclick=()=>{
 const light=document.body.classList.toggle("light");say("theme",light?"Dark mode":"Light mode");
 refresh().catch(e=>notice(e.message,true));
};
$("print").onclick=()=>window.print();
$("samplePw").oninput=e=>{
 const v=e.target.value;
 const weak=/(password|qwerty|12345|admin|letmein|^(.)\2+$)/i.test(v);
 const n=weak?1:[1,8,12,16].filter(k=>v.length>=k).length;
 $("strength").value=n;say("pwResult",weak?"Predictable pattern detected.":[ "Try a sample passphrase.","Very short","Short","Longer sample","Long sample. Uniqueness still matters."][n]);
};
$("urlForm").onsubmit=async e=>{
 e.preventDefault();
 try{
 const u=new URL($("urlText").value);
 if(!["http:","https:"].includes(u.protocol))throw Error("Use HTTP or HTTPS.");
 const flags=[u.protocol==="http:",u.href.length>85,!!(u.username||u.password),u.hostname.split(".").length>3,/xn--|^\d+\.|^\[/.test(u.hostname),/verify|login|secure|account/i.test(u.pathname)].map(Number);
 const names=["HTTP","long URL","embedded credentials","many subdomains","numeric or encoded host","account-related path"];
 const r=await api("/api/url",{flags});say("urlResult","Demo score "+r.score+"/100 · "+(names.filter((_,i)=>flags[i]).join(", ")||"No selected indicators"));
 }catch(err){say("urlResult",err.message);}
};
let mode="login";
const form=$("login");
function showMode(next) {
 mode=next;
 const reset=mode==="reset", signup=mode==="signup", login=mode==="login";
 const title=first?"Create admin account":reset?"Reset password":signup?"Create account":"Sign in";
 say("entryTitle",title);
 say("enter",title);
 say("intro",first?"Set up the administrator on this computer.":reset?
 "Enter the code saved at signup. For Google accounts, sign in with Google. Team members should contact the admin.":
 signup?"Create a private workspace. Choose a username using letters, digits, dots, underscores or dashes.":
 "Review alerts and manage security incidents.");
 say("loginerror","");
 $("choices").hidden=first;
 $("forgot").hidden=!login;
 $("alternatives").hidden=!login;
 $("switchMode").textContent=login?"Create account":"Back to sign in";
 $("codeLabel").hidden=!reset;
 form.elements.code.disabled=!reset;
 form.elements.code.required=reset;
 form.elements.code.value="";
 form.elements.password.value="";
 form.elements.password.autocomplete=login?"current-password":"new-password";
 say("pwLabel",reset?"New password":"Password");
 $("enter").disabled=false;
}
$("switchMode").onclick=()=>showMode(mode==="login"?"signup":"login");
$("forgot").onclick=()=>showMode("reset");
$("savedKey").onclick=()=>location.replace("/");
form.onsubmit=async e=>{
 e.preventDefault();
 $("enter").disabled=true;
 say("loginerror","");
 try{
  const result=await api("/api/"+(first?"register":mode),Object.fromEntries(new FormData(form)));
  if(!result.recovery){location.replace("/");return;}
  form.reset();
  for(const id of ["entryTitle","intro","choices","login"])$(id).hidden=true;
  say("newKey",result.recovery);
  $("saveKey").hidden=false;
 }catch(err){say("loginerror",err.message);$("enter").disabled=false;}
};
$("guestLogin").onclick=async()=>{
 $("guestLogin").disabled=true;
 say("loginerror","Preparing sample events…");
 try{
  await api("/api/guest",{});
  try{await api("/api/demo",{count:12});}finally{location.replace("/");}
 }catch(err){say("loginerror",err.message);$("guestLogin").disabled=false;}
};
$("logout").onclick=async()=>{await api("/api/logout",{});location.replace("/");};
$("add").onsubmit=async e=>{
 e.preventDefault();try{const r=await api("/api/register",Object.fromEntries(new FormData(e.target)));say("added","Analyst added · "+r.created);e.target.reset();}catch(err){say("added",err.message);}
};
$("mail").onclick=async()=>{
 $("mail").disabled=true;
 try{await api("/api/email",{});say("mailStatus","SMTP server accepted the summary.");}
 catch(err){say("mailStatus",err.message);}finally{$("mail").disabled=false;}
};
async function boot(){
 const s=await api("/api/session");first=s.first;
 if(!s.user){
  showMode("login");
  $("googleLogin").hidden=!s.google;
  if(location.protocol==="https:"&&!s.postgres)say("storageMessage","Temporary cloud storage · Accounts and events may reset on restart.");
  if(new URLSearchParams(location.search).has("google"))say("loginerror","Google sign-in was cancelled or failed. Please try again.");
  return;
 }
 document.body.classList.remove("locked");$("entry").hidden=true;
 const role=s.user.role;
 say("profile",role==="guest"?"Guest":role==="google"?"Google account":s.user.name+" · "+role);
 document.querySelector("#overview .eyebrow").textContent=role==="guest"?"Guest demo · Temporary data":role==="admin"||role==="analyst"?"Team workspace":"Personal workspace";
 if(s.user.role==="admin"){
  startMonitor();
  $("admin").hidden=$("adminLink").hidden=false;
  const logs=await api("/api/admin");logs.forEach(l=>$("logins").append(create("p",l.name+" · "+l.logged)));
  $("mail").disabled=!s.email;say("mailStatus",s.email?"Manual delivery of aggregate counts only.":"SMTP is off. See README for optional setup.");
 }
 await Promise.all([refresh(),loadModel()]);
 if(location.hash)document.getElementById(location.hash.slice(1))?.scrollIntoView();
}
boot().catch(e=>{say("loginerror",e.message);notice(e.message,true);});

let sampling=false;
async function sampleMachine(){
 if(!sampling || document.hidden)return;
 try{
   const r=await api("/api/resources");
   if(!sampling)return;
   const box=$("resourceGrid");box.replaceChildren();
   for(const [k,label] of Object.entries({cpu:"CPU",ram:"Memory",disk:"Disk used",down:"Download",up:"Upload"})){
     const tile=create("div");
     const unit=["up","down"].includes(k)?" KiB/s":"%";
     tile.append(create("span",label),create("strong",r[k]==null?"Waiting":r[k]+unit));box.append(tile);
   }
   say("sampleTime","Python host · "+new Date().toLocaleTimeString()+" · refresh every 5 seconds");
   say("auditCounts",r.audit?"Windows logons · "+r.audit.success+" successful / "+r.audit.failed+" failed"+(r.audit.capped?" (latest 1,001 only)":""):"Windows audit counts unavailable on this system or account.");
 }catch(e){say("sampleTime","Sample unavailable · "+e.message);}
}
function startMonitor(){
 $("resources").hidden=$("resourceLink").hidden=false;
 sampling=true;sampleMachine();setInterval(sampleMachine,5000);
 $("toggleMonitor").onclick=()=>{sampling=!sampling;say("toggleMonitor",sampling?"Pause":"Resume");if(sampling)sampleMachine();else say("sampleTime","Paused · last sample");};
}
