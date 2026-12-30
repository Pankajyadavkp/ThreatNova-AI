const by=id=>document.getElementById(id);
let chosen;
const openCase=e=>['Open','Investigating'].includes(e.state);
function draw(){
 const n=events.filter(openCase).length;
 by('active').textContent=n;by('closed').textContent=events.length-n;
 const f=by('filter').value,q=by('search').value.toLowerCase();
 const shown=events.filter(e=>(f==='All events'||openCase(e)===(f==='Active'))&&(e.host+' '+e.label).toLowerCase().includes(q));
 const list=by('list');list.replaceChildren();
 by('panel').hidden=!shown.length;
 if(!shown.length){list.textContent='No matching events. Clear the search or filter.';return;}
 if(!shown.includes(chosen))chosen=shown[0];
 for(const e of shown){
 const b=document.createElement('button');b.className='row';b.setAttribute('aria-pressed',e===chosen);
 b.innerHTML='<span>'+e.label+'<small>'+e.host+' · '+e.state+'</small></span><em>'+e.risk+'/100</em>';
 b.onclick=()=>{chosen=e;draw();if(innerWidth<781)by('panel').scrollIntoView()};list.append(b);
 }
 const e=chosen;
 by('host').textContent='#'+e.id+' · '+e.host;
 by('category').textContent=e.label;by('score').textContent=e.severity+' · Priority '+e.risk+'/100';
 by('meter').value=e.risk;by('flag').textContent=e.anomaly?'Unusual activity flagged':'Within modeled baseline';
 by('signals').replaceChildren(...e.signals.map(s=>{let li=document.createElement('li');li.textContent=s;return li}));
 by('status').value=e.state;by('note').value=e.note;by('saved').textContent='';
}
by('save').onclick=()=>{chosen.state=by('status').value;chosen.note=by('note').value;draw();by('saved').textContent='Saved in this tab';};
by('search').oninput=by('filter').onchange=draw;
by('reset').onclick=()=>{events.forEach(e=>{e.state=e.severity==='Normal'?'Resolved':'Open';e.note=''});chosen=null;by('search').value='';by('filter').selectedIndex=0;draw();};
by('reset').click();
