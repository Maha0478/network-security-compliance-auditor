"use strict";
const $=id=>document.getElementById(id);
let last=null, snapshot=null, busy=false;
const exports=["csv","json","pdf","plan"];
const text=(id,value)=>{$(id).textContent=value;};
function notice(message,error=false){text("notice",message);$("notice").classList.toggle("error",error);}
function state(){
  const active=Boolean(last&&snapshot)&&!busy;
  exports.forEach(x=>$("export-"+x).disabled=!active);
  $("run").disabled=busy;
  $("compare-run").disabled=!active||!$("before-config").value.trim();
}
function updateInput(){
  text("input-count",($("config").value ? $("config").value.split(/\r?\n/).length : 0)+" lines");
  if(last){ last=null;snapshot=null;resetComparison();render();notice("Input changed. Analyze again to update findings.");}
  state();
}
async function request(path,payload){
  const resp=await fetch(path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
  if(!resp.ok){let error="Request failed.";try{error=(await resp.json()).error||error;}catch{}throw new Error(error);}
  return resp;
}
function element(tag,cls,value){
  const node=document.createElement(tag);if(cls)node.className=cls;if(value!==undefined)node.textContent=value;return node;
}
function resetComparison(){ $("comparison-result").replaceChildren();text("compare-notice",""); }
function renderPlan(){
 const box=$("plan-list");box.replaceChildren();
 if(!last){box.append(element("p","hint","Analyze a configuration to generate actions."));return;}
 if(!last.plan.length){box.append(element("p","hint","No open actions in this demo baseline. Runtime controls still need verification."));return;}
 for(const a of last.plan){const row=element("div","action");const header=element("div","action-head");header.append(element("span","pill priority "+a.priority.toLowerCase(),a.priority),element("strong","",a.id+" · "+a.title),element("span","pill "+(a.status==="FAIL"?"fail":"unknown"),a.status));row.append(header,element("p","",a.kind+": "+a.action));box.append(row);}
}
function render(){
  renderPlan();
  if(!last){
    ["score","coverage","high","pass","fail","unknown","na"].forEach(x=>text(x,"—"));
    $("score-bar").style.width="0%";$("coverage-bar").style.width="0%";
    text("scope-label","Awaiting configuration");
    $("findings").replaceChildren();$("empty").hidden=false;return;
  }
  $("score-bar").style.width=(last.score||0)+"%";
  $("coverage-bar").style.width=(last.coverage||0)+"%";
  text("score",last.score===null?"N/A":last.score+"%");
  text("coverage",last.coverage===null?"N/A":last.coverage+"%");
  text("high",last.findings.filter(f=>f.status==="FAIL"&&f.severity==="HIGH").length);
  for(const [id,key] of [["pass","PASS"],["fail","FAIL"],["unknown","UNKNOWN"],["na","N/A"]])text(id,last.counts[key]);
  text("scope-label",(last.vendor==="huawei"?"Huawei VRP-style":"Cisco IOS-style")+" · "+last.recognized_vty_sections+" VTY section(s) · snapshot assessed");
  $("empty").hidden=true;
  const container=$("findings");container.replaceChildren();
  const filter=$("filter").value;
  const list=last.findings.filter(f=>filter==="all"||f.status===filter);
  if(!list.length){container.append(element("p","empty","No findings match the selected status."));return;}
  const order={FAIL:0,UNKNOWN:1,PASS:2,"N/A":3};
  list.sort((a,b)=>order[a.status]-order[b.status]||a.id.localeCompare(b.id));
  for(const f of list){
    const node=element("article","finding");
    const header=element("div","finding-header");
    header.append(element("span","fid",f.id),element("span","finding-title",f.title));
    const badges=element("div","badges");
    badges.append(element("span","pill severity",f.severity),element("span","pill "+(f.status==="N/A"?"na":f.status.toLowerCase()),f.status));
    header.append(badges);node.append(header,element("p","",f.explanation));
    const details=element("details");details.append(element("summary","","Evidence and recommendation"));
    details.append(element("pre","",f.evidence.length?f.evidence.join("\n"):"No matching evidence in this snapshot."));
    details.append(element("p","remediation",f.remediation),element("p","ref",f.reference));
    node.append(details);container.append(node);
  }
}
$("example").addEventListener("change",async()=>{const sample=$("example").value;if(!sample)return;try{
  const res=await fetch("/api/example/"+encodeURIComponent(sample));if(!res.ok)throw new Error("Could not load sample.");
  const data=await res.json();$("config").value=data.text;$("vendor").value=data.vendor;updateInput();notice("Synthetic example loaded. Click Analyze configuration.");
}catch(e){notice(e.message,true);}});
$("file").addEventListener("change",async()=>{const file=$("file").files[0];if(!file)return;if(file.size>1000000){notice("File exceeds 1 MB.",true);return;}try{$("config").value=await file.text();$("vendor").value="auto";$("example").value="";updateInput();notice("Configuration loaded locally.");}catch(e){notice(e.message,true);}});
$("config").addEventListener("input",updateInput);$("vendor").addEventListener("change",updateInput);
$("clear").addEventListener("click",()=>{$("config").value="";$("example").value="";$("file").value="";updateInput();notice("");});
$("filter").addEventListener("change",render);
$("run").addEventListener("click",async()=>{
  if(busy)return;
  if(!$("config").value.trim()){notice("Paste or load a configuration first.",true);return;}
  const payload={text:$("config").value,vendor:$("vendor").value};
  busy=true;state();notice("Analyzing snapshot…");
  try{
    const response=await request("/api/audit",payload);const result=await response.json();
    if(payload.text!==$("config").value||payload.vendor!==$("vendor").value){notice("Input changed during analysis. Run again.");return;}
    last=result;snapshot=payload;resetComparison();$("filter").value="all";render();
    notice("Assessment complete. Review the evidence and unknown controls.");
  }catch(e){last=null;snapshot=null;render();notice(e.message,true);}finally{busy=false;state();}
});
for(const type of exports)$("export-"+type).addEventListener("click",async()=>{
  if(!snapshot||busy)return;
  busy=true;state();
  try{
    const response=await request("/api/export/"+type,snapshot);const blob=await response.blob();
    const url=URL.createObjectURL(blob);const a=document.createElement("a");a.href=url;a.download=type==="plan"?"netsec-remediation-plan.csv":"netsec-audit."+type;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
    notice("Report generated.");
  }catch(e){notice(e.message,true);}finally{busy=false;state();}
});
$("before-example").addEventListener("change",async()=>{
 const sample=$("before-example").value;if(!sample)return;
 try{const r=await fetch("/api/example/"+encodeURIComponent(sample));if(!r.ok)throw new Error("Could not load sample.");
 const d=await r.json();$("before-config").value=d.text;resetComparison();state();text("compare-notice","Previous sample loaded.");}catch(e){text("compare-notice",e.message);}
});
$("before-config").addEventListener("input",()=>{resetComparison();state();});
function renderComparison(result){
 const box=$("comparison-result");box.replaceChildren();
 const metrics=element("div","compare-metrics");
 const pct=v=>v===null?"N/A":v+"%";
 for(const [label,value] of [["Pass rate",pct(result.before.score)+" → "+pct(result.after.score)],["Coverage",pct(result.before.coverage)+" → "+pct(result.after.coverage)],["Failures resolved",String(result.resolved)],["Regressions",String(result.regressed)]]){
  const node=element("div","compare-metric");node.append(element("span","",label),element("strong","",value));metrics.append(node);
 }
 box.append(metrics);
 if(!result.changes.length){box.append(element("p","hint","No control status changes."));}
 for(const f of result.changes){const row=element("div","action");const h=element("div","action-head");h.append(element("strong","",f.id+" · "+f.title),element("span","pill "+(f.classification==="RESOLVED"?"pass":f.classification==="REGRESSED"?"fail":"na"),f.classification.replaceAll("_"," ")));
  row.append(h,element("p","",f.before+" → "+f.after));const details=element("details");details.append(element("summary","","Before and after evidence"),element("pre","","Before:\n"+(f.before_evidence.join("\n")||"No matching evidence")+"\n\nAfter:\n"+(f.after_evidence.join("\n")||"No matching evidence")));row.append(details);box.append(row);
 }
 box.append(element("p","hint",result.scope));
}
$("compare-run").addEventListener("click",async()=>{
 if(!snapshot||busy)return;const before=$("before-config").value, current=snapshot;
 busy=true;state();resetComparison();text("compare-notice","Comparing snapshots…");
 try{const r=await request("/api/compare",{before,after:current.text,vendor:last.vendor});const result=await r.json();
 if(snapshot!==current||before!==$("before-config").value){text("compare-notice","Input changed; compare again.");return;}
 renderComparison(result);text("compare-notice","Comparison complete.");
 }catch(e){text("compare-notice",e.message);}finally{busy=false;state();}
});
render();state();
