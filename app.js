/* =====================================================================
   Consulta de Fletes Logitrans · V2
   - Ingreso con Auth0 (correo + código), flujo Authorization Code + PKCE.
   - Las tarifas las entrega el Worker de Cloudflare solo con un token válido.
     La clave de datos nunca llega al navegador.
   - config.json: dominio y cliente de Auth0, audiencia y URL del Worker.
   ===================================================================== */
'use strict';
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt=new Intl.NumberFormat('es-CO',{style:'currency',currency:'COP',maximumFractionDigits:0});
const nf=new Intl.NumberFormat('es-CO');
const norm=s=>String(s??'').normalize('NFD').replace(/[̀-ͯ]/g,'').toLowerCase().trim();
const te=new TextEncoder(), td=new TextDecoder();
const today=()=>new Date().toLocaleDateString('en-CA');
const store={
  get(s,k){try{return s.getItem(k)}catch(e){return null}},
  set(s,k,v){try{s.setItem(k,v)}catch(e){}},
  del(k){try{localStorage.removeItem(k)}catch(e){} try{sessionStorage.removeItem(k)}catch(e){}}
};
const PERFILES={
  Administrador:'Todo: fletes Logitrans y general, tarifas, indicadores y gestión de usuarios.',
  Profesional:'Fletes Logitrans y general, tarifas e indicadores de uso.',
  Consulta:'Fletes Logitrans y general (solo el asistente).'};
// Qué pestañas ve cada perfil. El Worker aplica los permisos de verdad (los datos e indicadores
// solo salen con el permiso correspondiente en el token); esto solo ordena la interfaz.
const CAN={Administrador:['log','gen','mer','com','tab','bi','usr'],Profesional:['log','gen','mer','com','tab','bi'],Consulta:['log','gen','mer','com']};
const VIEWS=['log','gen','mer','com','tab','bi','usr'];
const DEV=/Mobi|Android|iPhone|iPad/i.test(navigator.userAgent)?'Móvil':'Escritorio';

let CFG={auth0:{},api:'',proveedor_propio:'1000000001',nombre_propio:'Logitrans'}, USER=null, NAME='', PROF='Consulta', D=null, ROWS=[];

// Limpieza de la V1: service workers y llaves viejas guardadas en el navegador
if('serviceWorker' in navigator) navigator.serviceWorker.getRegistrations().then(rs=>rs.forEach(r=>r.unregister())).catch(()=>{});
['lgt_session_v1','lgt_session_v2','lgt_log_v1','lgt_log_v2','lgt_evq_v1','lgt_fail_v1','lgt_gh_v1'].forEach(store.del);

/* ------------------------- Auth0 (Authorization Code + PKCE) ------------------------- */
const RK='fl_rt', PK='fl_pkce';
const b64u=bytes=>{let s='';bytes.forEach(b=>s+=String.fromCharCode(b));return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');};
const b64uDec=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')+'==='.slice((s.length+3)%4)),c=>c.charCodeAt(0));
const rnd=n=>b64u(crypto.getRandomValues(new Uint8Array(n)));
const sha256u=async s=>b64u(new Uint8Array(await crypto.subtle.digest('SHA-256',te.encode(s))));
const redirectUri=()=>location.origin+location.pathname;
const A=()=>CFG.auth0;
let AT=null, ATexp=0, IDC=null;           // token de acceso solo en memoria

const SESION_MS=24*3600e3, SK='fl_inicio';    // la sesión se guarda 24 h desde el ingreso
async function login(){
  const verifier=rnd(32), state=rnd(16), nonce=rnd(16);
  store.set(sessionStorage,PK,JSON.stringify({verifier,state,nonce}));
  const q=new URLSearchParams({response_type:'code',client_id:A().clientId,redirect_uri:redirectUri(),
    scope:'openid profile email offline_access',audience:A().audience,state,nonce,
    code_challenge:await sha256u(verifier),code_challenge_method:'S256'});
  location.assign(`https://${A().domain}/authorize?${q}`);
}
async function tokenReq(body){
  const r=await fetch(`https://${A().domain}/oauth/token`,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},
    body:new URLSearchParams(Object.assign({client_id:A().clientId},body))});
  const j=await r.json().catch(()=>({}));
  if(!r.ok){const e=new Error(j.error_description||j.error||('Auth0 '+r.status));e.code=j.error;throw e;}
  return j;
}
function saveTokens(j,nuevoIngreso){
  AT=j.access_token; ATexp=Date.now()+((j.expires_in||3600)-60)*1000;
  if(j.id_token){try{IDC=JSON.parse(td.decode(b64uDec(j.id_token.split('.')[1])));}catch(e){IDC=null;}}
  // El refresh token (rotativo) queda en este navegador; Auth0 lo vence a las 24 h del ingreso.
  if(j.refresh_token){store.del(RK);store.set(localStorage,RK,j.refresh_token);}
  if(nuevoIngreso) store.set(localStorage,SK,String(Date.now()));
}
function clearTokens(){AT=null;ATexp=0;IDC=null;store.del(RK);store.del(SK);}
function sesionVencida(){const t=Number(store.get(localStorage,SK)||0);return !t||Date.now()-t>SESION_MS;}
async function handleCallback(){
  const p=new URLSearchParams(location.search);
  if(!p.has('state')) return false;
  history.replaceState(null,'',redirectUri());
  let saved=null; try{saved=JSON.parse(store.get(sessionStorage,PK)||'null');}catch(e){}
  store.del(PK);
  if(p.get('error')) throw new Error(p.get('error_description')||p.get('error'));
  if(!saved||saved.state!==p.get('state')) throw new Error('La respuesta de ingreso no coincide con esta pestaña. Intente de nuevo.');
  saveTokens(await tokenReq({grant_type:'authorization_code',code:p.get('code'),code_verifier:saved.verifier,redirect_uri:redirectUri()}),true);
  if(!IDC||IDC.nonce!==saved.nonce){clearTokens();throw new Error('Respuesta de ingreso inválida. Intente de nuevo.');}
  return true;
}
let refreshing=null;
function refresh(){
  if(refreshing) return refreshing;
  const rt=store.get(localStorage,RK);
  if(!rt) return Promise.resolve(false);
  if(sesionVencida()){clearTokens();return Promise.resolve(false);}   // pasaron 24 h: volver a ingresar
  refreshing=tokenReq({grant_type:'refresh_token',refresh_token:rt}).then(j=>{saveTokens(j);return true;})
    .catch(()=>{clearTokens();return false;}).finally(()=>{refreshing=null;});
  return refreshing;
}
async function token(){
  if(AT&&Date.now()<ATexp) return AT;
  if(await refresh()) return AT;
  const e=new Error('Su sesión terminó. Ingrese de nuevo.');e.status=401;throw e;
}
const apiUrl=p=>CFG.api.replace(/\/+$/,'')+p;
async function api(path,opt){
  opt=opt||{};
  for(let i=0;i<2;i++){
    const r=await fetch(apiUrl(path),Object.assign({},opt,{cache:'no-store',headers:Object.assign({},opt.headers,{Authorization:'Bearer '+await token()})}));
    if(r.status===401&&i===0){AT=null;continue;}
    if(!r.ok){const j=await r.json().catch(()=>({}));const e=new Error(j.error||('Error '+r.status));e.status=r.status;throw e;}
    return r;
  }
}

/* ------------------------- Datos y registro de uso ------------------------- */
async function gunzipText(bytes){return new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))).text();}
async function loadData(){
  const r=await api('/api/fletes');
  D=JSON.parse(await gunzipText(new Uint8Array(await r.arrayBuffer())));
  D.act=r.headers.get('X-Actualizado')||D.act||'';
}
function track(e,data){
  if(!USER) return;
  token().then(t=>fetch(apiUrl('/api/eventos'),{method:'POST',keepalive:true,
    headers:{Authorization:'Bearer '+t,'Content-Type':'application/json'},
    body:JSON.stringify({e,d:Object.assign({dev:DEV},data||{})})})).catch(()=>{});
}

/* ------------------------- Arranque e ingreso ------------------------- */
function showLogin(msg){$('boot').hidden=true;$('loginForm').hidden=false;$('go').disabled=false;$('lmsg').textContent=msg||'';}
async function init(){
  try{
    const r=await fetch('config.json?v='+Date.now(),{cache:'no-store'});
    CFG=Object.assign(CFG,await r.json());
  }catch(e){$('boot').textContent='No se pudo cargar la página. Revise su conexión e intente de nuevo.';return;}
  if(!CFG.auth0||!CFG.auth0.domain||!CFG.auth0.clientId||!CFG.auth0.audience||!CFG.api){
    $('boot').textContent='La página aún no está configurada (config.json).';return;}
  let ev='reingreso';
  try{
    if(await handleCallback()) ev='ingreso';
    else if(!await refresh()) return showLogin();
  }catch(e){return showLogin(e.message);}
  try{await startSession(ev);}
  catch(e){
    if(e.status===401||e.status===403) clearTokens();
    showLogin(e.status===403?e.message:e.status===401?'Su sesión terminó. Ingrese de nuevo.':'Ingresó, pero no se pudieron abrir las tarifas: '+e.message);
  }
}
async function startSession(ev){
  $('boot').hidden=false;$('boot').textContent='Abriendo tarifas…';$('loginForm').hidden=true;
  const yo=await (await api('/api/yo')).json();
  USER=yo.email||'(sin correo)'; NAME=yo.nombre||USER; PROF=CAN[yo.perfil]?yo.perfil:'Consulta';
  permisoVoz(yo.voz===true);
  await loadData();
  track(ev,{r:ev==='ingreso'?'Correo + código':'Sesión recordada'});
  start();
}
$('loginForm').addEventListener('submit',e=>{
  e.preventDefault();$('go').disabled=true;$('lmsg').textContent='';
  login().catch(err=>{$('lmsg').textContent=err.message;$('go').disabled=false;});
});
$('logout').addEventListener('click',()=>{
  track('salida');
  setTimeout(()=>{clearTokens();location.assign(`https://${A().domain}/v2/logout?`+new URLSearchParams({client_id:A().clientId,returnTo:redirectUri()}));},200);
});

/* ------------------------- Datos de tarifas ------------------------- */
let ALL=[], MOD='log', RES=[];   // RES: tarifas mostradas en el último resultado
// Ruta SICETAC: columna SICETAC = SI y valor SICETAC (VALOR_TON) mayor que cero
const sicOk=r=>/^S/i.test(r.sic||'');
const sicVal=r=>r.st>0?fmt.format(r.st):'<span style="font-size:13px;font-weight:600">Sin valor registrado</span>';
// Las comparaciones (SICETAC, mercado, competencia) se hacen con el pago al transportador; si no viene, con el flete
const baseCmp=r=>r.ft>0?{v:r.ft,txt:'El pago al transportador está',col:'Pago transp. vs.'}:{v:r.fl,txt:'El flete está',col:'Esta tarifa vs.'};
const difTxt=p=>Math.abs(p)<0.05?'igual al':nf.format(Math.abs(Math.round(p*10)/10))+' % '+(p>0?'por encima del':'por debajo del');
const difSic=r=>{if(!(r.fl>0&&r.st>0))return '';const b=baseCmp(r),p=(b.v/r.st-1)*100;return `<small>${b.txt} ${difTxt(p)} SICETAC</small>`;};
const OPS={'Producto terminado':'Venta','Producto terminado · PF':'Venta · PF','Producto terminado · OL':'Venta · OL','Materia prima':'Compra materia prima'};
const ton=(a,b)=>a==null&&b==null?'—':b==null||b>=1000?`${nf.format(a??0)} toneladas o más`:`${nf.format(a??0)} – ${nf.format(b)} toneladas`;
let DN={}, NC={};      // código DANE → nombre · nombre de sede/cliente → código DANE (para filas sin código)
function build(){
  DN={};NC={};
  const dc=D.dict,en=D.enc,nu=D.num,hoy=today(),propio=String(CFG.proveedor_propio||''),hasPv=!!(dc.pv&&dc.pv.some(Boolean)); ALL=[];
  for(let i=0;i<D.n;i++){
    const r={}; for(const k in en) r[k]=dc[k][en[k][i]]; for(const k in nu) r[k]=nu[k][i];
    if(r.vh&&r.vh<hoy) continue;
    r.O=(r.co&&r.co!==r.o)?r.o+' · '+r.co:r.o;
    r.Dd=(r.dd&&r.dd!==r.d)?r.d+' · '+r.dd:r.d;
    r.own=hasPv?r.pv===propio:true;           // datos antiguos sin columna de proveedor = todo propio
    r.ton=ton(r.rmin,r.rmax);
    r.stv=sicOk(r)&&r.st>0?r.st:null;
    r.op=OPS[r.op]||r.op;               // sin código de proveedor = se asume propio
    if(r.oc&&r.o) DN[r.oc]=DN[r.oc]||r.o;
    if(r.dc&&r.d) DN[r.dc]=DN[r.dc]||r.d;
    if(r.oc&&r.co) NC[norm(r.co)]=NC[norm(r.co)]||r.oc;
    if(r.dc){if(r.cd)NC[norm(r.cd)]=NC[norm(r.cd)]||r.dc;if(r.cl)NC[norm(r.cl)]=NC[norm(r.cl)]||r.dc;}
    ALL.push(r);
  }
}
// Módulo "log": solo el proveedor propio · Módulo "gen": todos los operadores
function setMod(m){
  MOD=m; ROWS=m==='log'?ALL.filter(r=>r.own):ALL;
  const ops=new Set(ROWS.map(r=>r.tr).filter(Boolean)).size;
  $('chatTitle').innerHTML=m==='log'?`Fletes ${esc(CFG.nombre_propio||'Logitrans')}`:'Fletes Otros OPL<span class="mod-pill">Todos los operadores</span>';
  $('srcNote').textContent=`${nf.format(ROWS.length)} tarifas${m==='gen'?` · ${ops} operador${ops===1?'':'es'}`:''} · actualizado ${D.act}`;
  restart();
}
const uniq=(rows,k)=>{const m=new Map();rows.forEach(r=>m.set(r[k],(m.get(r[k])||0)+1));return [...m.entries()].filter(e=>e[0]).sort((a,b)=>a[0].localeCompare(b[0],'es'));};

/* ------------------------- Asistente ------------------------- */
const STEPS=[
  {k:'O',label:'Origen',ask:'¿Desde dónde sale la carga? Escriba la ciudad (ej. Medellín, Jerusalén) o la sucursal (ej. Planta Rioclaro).'},
  {k:'Dd',label:'Destino',ask:'¿A dónde va? Escriba la ciudad, la sucursal o el cliente.'},
  {k:'m',label:'Tipo de producto',ask:'¿Qué tipo de producto? (empacado, granel, mortero, cal…)'},
  {k:'op',label:'Tipo de operación',ask:'¿Qué tipo de operación? (venta, transferencia, compra…)',opt:true,all:'Ver todas las operaciones'},
  {k:'ve',label:'Tipo de vehículo',ask:'¿Qué tipo de vehículo? Puede ver todos.',opt:true,all:'Ver todos los vehículos'},
  {k:'tr',label:'Operador',ask:'¿De qué operador? Puede compararlos todos.',opt:true,all:'Ver todos los operadores',only:'gen'},
];
const CITY={O:'o',Dd:'d'};
let Q={}, step=0, opts=[];
function match(r,s){const v=Q[s.k]; if(!v||v==='*') return true; if(v[0]==='@'&&CITY[s.k]) return r[CITY[s.k]]===v.slice(1); return r[s.k]===v;}
function sub(){return ROWS.filter(r=>STEPS.every(s=>match(r,s)));}
const lbl=v=>v==='*'?'Todos':(v&&v[0]==='@'?v.slice(1)+' (todas las ubicaciones)':v);
const inCity=(o,c)=>o===c||o.startsWith(c+' · ');
function say(html,who){const d=document.createElement('div');d.className='b'+(who==='u'?' u':'');d.innerHTML=html;$('clog').appendChild(d);$('clog').scrollTop=1e9;return d;}
const stepOn=s=>!s.only||s.only===MOD;
function renderRoute(){$('route').innerHTML=STEPS.filter(stepOn).map(s=>`<div><span>${s.label}</span><b>${Q[s.k]?esc(lbl(Q[s.k])):'—'}</b></div>`).join('');}
function ask(){
  renderRoute();
  if(step>=STEPS.length) return answer();
  const s=STEPS[step];
  if(!stepOn(s)){Q[s.k]='*';step++;return ask();}
  if(Q[s.k]!==undefined){if(sub().length){step++;return ask();} delete Q[s.k];}   // ya resuelto (p. ej. por voz)
  opts=uniq(sub(),s.k);
  if(s.opt&&!opts.length){Q[s.k]='*';step++;return ask();}
  if(opts.length===1){Q[s.k]=opts[0][0];say(`<span class="k">${s.label}</span>Solo hay una opción para esta ruta: <b>${esc(opts[0][0])}</b>.`);step++;return ask();}
  say(`${s.ask} <span class="note">(${opts.length} opciones)</span>`);
  if(VOZ.activa) hablar(preguntaVoz(s));
  $('cin').value='';$('cin').placeholder=`Escriba el ${s.label.toLowerCase()} o elija abajo…`;
  drawChips('');
}
function cityChips(f){
  const ck=CITY[(STEPS[step]||{}).k]; if(!ck||!f) return '';
  const m=new Map(); sub().forEach(r=>{const c=r[ck]; if(c&&norm(c).includes(f)) m.set(c,(m.get(c)||0)+1);});
  return [...m.entries()].filter(([c])=>opts.filter(o=>inCity(o[0],c)).length>1).slice(0,6)
    .map(([c,n])=>`<button class="chip alt" type="button" data-v="@${esc(c)}">Toda la ciudad: ${esc(c)}<em>${n}</em></button>`).join('');
}
function drawChips(filter){
  const s=STEPS[step]; if(!s){$('chips').innerHTML='';return;}
  const f=norm(filter), list=opts.filter(o=>!f||norm(o[0]).includes(f)), cc=cityChips(f);
  let html=cc+list.slice(0,80).map(o=>`<button class="chip" type="button" data-v="${esc(o[0])}">${esc(o[0])}<em>${o[1]}</em></button>`).join('');
  if(s.opt) html=`<button class="chip alt" type="button" data-v="*">${esc(s.all||'Ver todos')}</button>`+html;
  if(list.length>80) html+=`<span class="note" style="align-self:center">+${list.length-80} más, siga escribiendo…</span>`;
  if(!list.length&&!cc) html=`<span class="note">No hay ${s.label.toLowerCase()} que coincida con “${esc(filter)}”.</span>`;
  $('chips').innerHTML=html;
}
$('chips').addEventListener('click',e=>{const b=e.target.closest('.chip');if(b&&b.dataset.v!==undefined) pick(b.dataset.v);});
$('cin').addEventListener('input',e=>drawChips(e.target.value));
$('cform').addEventListener('submit',e=>{
  e.preventDefault(); const v=$('cin').value.trim(); if(!v) return;
  if(step>=STEPS.length){restart();return;}
  const f=norm(v), s=STEPS[step];
  if(s.opt&&/todo/.test(f)) return pick('*');
  const exact=opts.find(o=>norm(o[0])===f); if(exact) return pick(exact[0]);
  const ck=CITY[s.k];
  if(ck){const c=[...new Set(sub().map(r=>r[ck]))].find(x=>norm(x)===f);
    if(c){const inC=opts.filter(o=>inCity(o[0],c)); if(inC.length) return pick(inC.length>1?'@'+c:inC[0][0]);}}
  const m=opts.filter(o=>norm(o[0]).includes(f));
  if(m.length===1) pick(m[0][0]);
  else if(!m.length){say(esc(v),'u');say(`No encuentro “${esc(v)}” como ${s.label.toLowerCase()} disponible. Elija una de las opciones.`);track('sin_resultado',{s:s.label,q:v,o:Q.O?lbl(Q.O):''});$('cin').value='';drawChips('');}
  else drawChips(v);
});
function pick(v){const s=STEPS[step];Q[s.k]=v;say(`<span class="k">${s.label}</span>${esc(lbl(v))}`,'u');step++;ask();}
function answer(){
  const rows=sub().sort((a,b)=>(a.fl??0)-(b.fl??0)), min=rows[0], max=rows[rows.length-1];
  track('consulta',{mod:MOD==='log'?'Logitrans':'Otros OPL',o:lbl(Q.O),d:lbl(Q.Dd),m:Q.m,op:lbl(Q.op||'*'),ve:lbl(Q.ve||'*'),opr:MOD==='gen'?lbl(Q.tr||'*'):'',r:rows.length,fmin:min&&min.fl,fmax:max&&max.fl});
  const nops=new Set(rows.map(r=>r.tr)).size, deops=MOD==='gen'?` de <b>${nops} operador${nops===1?'':'es'}</b>`:'';
  const head=rows.length===1?`Encontré <b>1 tarifa</b>${deops}:`:`Encontré <b>${rows.length} tarifas</b>${deops}. Flete entre <b class="num">${fmt.format(min.fl)}</b> y <b class="num">${fmt.format(max.fl)}</b>:`;
  RES=rows.slice(0,30);
  const cards=RES.map((r,i)=>`
    <div class="rcard">
      <div class="rtop"><div><div class="veh">${esc(r.ve)}${r.sc?` <small class="note" style="font-weight:600">${esc(r.sc)}</small>`:''}</div><span class="pill">${esc(r.op)}</span>${r.lic==='SI'?' <span class="pill">Licitada</span>':''}</div>
        <div style="text-align:right"><div class="price num">${fmt.format(r.fl)}<small>${esc(D.unidad||'')}</small></div><div class="note"${MOD==='gen'?' style="font-weight:700;color:var(--fg)"':''}>${esc(r.tr||'')}</div></div></div>
      ${r.own&&r.ft!=null?`<div class="pay"><div><span>Pago al transportador</span><b>${fmt.format(r.ft)}</b></div><div><span>Intermediación${r.pi!=null?' ('+nf.format(Math.abs(r.pi))+' %)':''}</span><b>${r.vi!=null?fmt.format(r.vi):'—'}</b></div></div>`:''}
      ${sicOk(r)?(r.own
        ?`<div class="pay sic"><div><span>Ruta SICETAC · Flete SICETAC</span><b>${sicVal(r)}</b></div>${difSic(r)}</div>`
        :`<div class="pay"><div><span>Flete SICETAC</span><b>${sicVal(r)}</b></div>${difSic(r)}</div>`):''}
      <div class="kv">
        <div><span>Tonelaje</span><b class="num">${esc(r.ton)}</b></div>
        <div><span>Distancia</span><b class="num">${r.km!=null?nf.format(r.km)+' km':'—'}</b></div>
        <div><span>Origen</span>${esc(r.co||r.o||'—')}</div>
        <div><span>${r.cl?'Cliente':'Destino'}</span>${esc(r.cl||r.cd||r.d||'—')}</div>
        <div><span>Descargue incluido</span>${esc(r.dsc||'—')}${r.cp!=null?`<span style="margin-top:8px">Compensado</span>${esc(r.cp||'—')}`:''}</div>
        <div><span>Vigencia</span><b class="num">${esc(r.vd)} → ${esc(r.vh)}</b></div>
        ${r.ob?`<div style="grid-column:1/-1"><span>Observaciones</span>${esc(r.ob)}</div>`:''}
      </div>
      <div class="mk" data-ri="${i}" hidden></div>
      <div class="mk cp" data-ri="${i}" hidden></div>
    </div>`).join('');
  const more=rows.length>30?`<p class="note">Mostrando 30 de ${rows.length}.${CAN[PROF].includes('tab')?' Vea el detalle completo en la pestaña Tarifas.':''}</p>`:'';
  const d=say(`${head}<div class="res" style="margin-top:10px">${cards}</div>${more}`); d.style.maxWidth='100%';
  $('chips').innerHTML=`<button class="chip" type="button" id="again">Nueva consulta</button><button class="chip" type="button" id="chgD">Cambiar destino</button><button class="chip" type="button" id="chgM">Cambiar producto</button>${MOD==='gen'?'<button class="chip" type="button" id="chgT">Cambiar operador</button>':''}<button class="chip" type="button" id="toTab">Ver en tabla</button>`;
  $('again').onclick=restart;
  $('chgD').onclick=()=>{delete Q.Dd;delete Q.m;delete Q.op;delete Q.ve;delete Q.tr;step=1;ask();};
  $('chgM').onclick=()=>{delete Q.m;delete Q.op;delete Q.ve;delete Q.tr;step=2;ask();};
  if($('chgT')) $('chgT').onclick=()=>{delete Q.tr;step=STEPS.findIndex(s=>s.k==='tr');ask();};
  $('toTab').hidden=!CAN[PROF].includes('tab');
  $('toTab').onclick=()=>{show('tab');sel('f-o',min.o);sel('f-d',min.d);sel('f-m',Q.m);sel('f-op',!Q.op||Q.op==='*'?'':Q.op);sel('f-ve',Q.ve==='*'?'':Q.ve);sel('f-tr',MOD==='log'?min.tr:'');renderTab();};
  $('cin').placeholder='Escriba “nueva” para otra consulta';
  fillMercado();
  fillCompetencia();
  routePanel(rows);
  if(VOZ.activa){hablar(resumenVoz(rows));VOZ.activa=false;}
}
function restart(){VOZ.activa=false;if($('rpWrap').classList.contains('full'))$('rpFull').click();$('rp').hidden=true;RES=[];Q={};step=0;$('clog').innerHTML='';say(`Hola, <b>${esc((NAME||USER).split(' ')[0])}</b>. Le ayudo a encontrar el valor del flete. Elija las opciones o escriba para filtrarlas.`);ask();}
$('restart').onclick=restart;
$('swap').onclick=()=>{
  if(!Q.O||!Q.Dd){say('Primero elija origen y destino para poder invertir la ruta.');return;}
  const o=Q.O,d=Q.Dd;Q={O:d,Dd:o};say(`<span class="k">Ruta invertida</span>${esc(lbl(d))} → ${esc(lbl(o))}`,'u');
  if(!sub().length){say('No hay tarifas para la ruta inversa. Empecemos de nuevo.');Q={};step=0;return ask();}
  step=2;ask();
};

/* ------------------------- Asistente por voz -------------------------
   1) La frase se interpreta en el navegador cuando trae nombres exactos (gratis).
   2) Si no, se busca en la caché del dispositivo (gratis).
   3) Si no, el Worker la busca en su caché compartida o le pregunta a Claude Haiku.
   Las tarifas nunca salen del navegador: solo viajan la frase y los nombres válidos. */
const SR=window.SpeechRecognition||window.webkitSpeechRecognition;
const VOZ={activa:false, sonido:store.get(localStorage,'cf_voz')!=='0', voz:null, rec:null, oyendo:false};
const IAK='cf_ia_v1', IAMAX=300;
const GENERICAS=new Set(['planta','bodega','centro','distribucion','cedi','sede','de','del','la','el','los','las','y','producto','tipo','s','a','sa','sas','ltda','colombia']);
function normFrase(s){
  let t=' '+norm(s).replace(/[^a-z0-9 ]+/g,' ').replace(/\s+/g,' ')+' ';
  const MUL=/ (por favor|cuanto (vale|cuesta|sale)|cual es|dame|dime|quiero|necesito|consultar?|buscar?|busca|muestrame|el|la|los|las|un|una|flete|fletes|tarifa|tarifas|valor|precio|en) /g;
  for(let i=0,prev='';i<6&&prev!==t;i++){prev=t;t=t.replace(MUL,' ');}
  t=t.replace(/ desde /g,' de ').replace(/ del /g,' de ').replace(/ (hasta|hacia|para) /g,' a ');
  t=t.replace(/ desde /g,' de ').replace(/ (hasta|hacia|para) /g,' a ');
  return t.replace(/\s+/g,' ').trim();
}
const SINON={mula:'tractomula',tracto:'tractomula',tractocamion:'tractomula','doble troque':'dobletroque','doble troques':'dobletroque',dobletroques:'dobletroque',sacos:'empacado',bultos:'empacado',ensacado:'empacado'};
const sinon=t=>{t=' '+t+' ';for(const[k,v]of Object.entries(SINON))t=t.split(' '+k+' ').join(' '+v+' ');return t.trim();};
/* Nombres del sistema ↔ como se dicen. Los nombres de Torre traen abreviaturas (CD PT RIOCLARO,
   ZNOC CONC BELLO, CV PT AGR…) y la persona dice "el CD de Rioclaro", "la concretera de Bello".
   canon() lleva ambos a la misma forma: tipos en una sola palabra y sin prefijos de región. */
const FRASES_TIPO=[[/\b(plantas? de concretos?|concreteras?|concretos?|conc|con(?= mov\b))\b/g,' concretos '],
  [/\b(centros? de distribucion|centros? distribucion|bodegas?|cedis?|c ?d|ce de)\b/g,' cd '],
  [/\b(plantas? de cemento|fabricas?|cementeras?|plantas?)\b/g,' planta '],
  [/\b(agregados?|canteras?|areneras?|agrg|agr)\b/g,' agregados '],
  [/\b(zonas? francas?|zfa|zf)\b/g,' zonafranca '],[/\b(morteros?|mort)\b/g,' morteros '],[/\b(moviles?|mov)\b/g,' movil '],
  [/\b(materias? primas?|mp)\b/g,' materiaprima '],[/\bbquilla\b/g,' barranquilla '],[/\bctg\b/g,' cartagena '],[/\bbog\b/g,' bogota '],[/\bcem\b/g,' cemento ']];
const RUIDO=new Set(['pt','cv','znoc','zcen','znte','zsoc','znort','de','del','la','el','los','las','en','dist']);
const TIPOS_LUGAR=['planta','cd','concretos','agregados','zonafranca','morteros','movil','materiaprima'];
function canon(t){
  let x=' '+norm(t).replace(/[^a-z0-9 ]+/g,' ').replace(/\s+/g,' ')+' ';
  FRASES_TIPO.forEach(([re,v])=>{x=x.replace(re,v);});
  return x.split(' ').filter(w=>w&&!RUIDO.has(w)).join(' ');
}
const tiposDe=t=>TIPOS_LUGAR.filter(w=>(' '+t+' ').includes(' '+w+' '));
const sinTipos=t=>t.split(' ').filter(w=>!TIPOS_LUGAR.includes(w)).join(' ');
// Cómo decir un nombre en voz alta: "JERUSALEN · CD PT RIOCLARO" → "CD Rioclaro"
const NOM_TIPO={planta:'planta',cd:'CD',concretos:'concretos',agregados:'agregados',zonafranca:'zona franca',morteros:'morteros',movil:'móvil',materiaprima:'materia prima'};
function hablado(v){
  const sede=String(v).split(' · ').slice(-1)[0];
  return canon(sede).split(' ').map(w=>NOM_TIPO[w]||w.charAt(0).toUpperCase()+w.slice(1)).join(' ');
}
// Lo que la persona aclaró antes ("rioclaro" → la planta) queda recordado en este dispositivo
const PREFK='cf_pref_lugar_v1';
const llavePref=(k,nucleo)=>k+'|'+String(nucleo||'').replace(/\s+/g,'');   // "rio claro" = "rioclaro"
const prefLugar=(k,nucleo)=>(jget(PREFK)||{})[llavePref(k,nucleo)];
function guardarPref(k,nucleo,v){if(!String(nucleo||'').trim())return;const p=jget(PREFK)||{};p[llavePref(k,nucleo)]=v;const ks=Object.keys(p);if(ks.length>200)delete p[ks[0]];jset(PREFK,p);}
// Alias hablables de un nombre: completo, sin la ciudad, sin palabras genéricas
function aliasDe(nombre){
  const out=new Set(), add=x=>{[norm(x).replace(/[^a-z0-9 ]+/g,' ').replace(/\s+/g,' ').trim(),normFrase(x)].forEach(y=>{if(y.length>=3) out.add(y);});};
  const partes=String(nombre).split(' · ');
  add(nombre);
  // "CIUDAD · SEDE": la sede sola también vale; la ciudad sola NO (la ciudad es su propia entrada)
  const sede=partes.length>1?partes.slice(1).join(' '):partes[0];
  add(sede);
  const w=norm(sede).replace(/[^a-z0-9 ]+/g,' ').split(' ').filter(x=>x&&!GENERICAS.has(x)); if(w.length) add(w.join(' '));
  const c=canon(sede); if(c.length>=3) out.add(c);                 // "cd rioclaro", "concretos bello"
  const n=sinTipos(c); if(n.length>=3) out.add(n);                  // "rioclaro" (si hay planta y CD, queda ambiguo a propósito)
  return out;
}
let CATV=null;
function catalogoVoz(){
  const key=MOD+'|'+(D&&D.act)+'|'+ROWS.length;
  if(CATV&&CATV.key===key) return CATV;
  const u=k=>[...new Set(ROWS.map(r=>r[k]).filter(Boolean))];
  const cat={o:[...new Set([...u('O'),...u('o')])],d:[...new Set([...u('Dd'),...u('d')])],m:u('m'),op:u('op'),ve:u('ve'),tr:MOD==='gen'?u('tr'):[]};
  const idx={};
  for(const k in cat){const m=new Map();cat[k].forEach(v=>aliasDe(v).forEach(a=>{(m.get(a)||m.set(a,new Set()).get(a)).add(v);}));idx[k]=m;}
  CATV={key,cat,idx};
  return CATV;
}
/* Catálogo recortado para Claude: en vez de mandar todos los lugares (~17 mil tokens), solo los ~40 más
   parecidos a lo que se dijo. Parecido por trozos de 3 letras (trigramas), no "contiene": así "rio claro"
   encuentra RIOCLARO y "tocansipa" encuentra TOCANCIPA. Se suma la segunda mejor coincidencia para que
   "medellin cencosud" prefiera MEDELLIN · CENCOSUD sobre los demás clientes de Medellín. */
const CAT_MAX=40, CAT_MIN=12, VACIAS=new Set(['de','a','y','con','por','que','del','al','desde','hasta','para','hacia','me','mi','lo','le','se','es','sale','salen','va','van','destino','origen']);
const trig=s=>{const t=' '+s.replace(/ /g,'')+' ',o=new Set();for(let i=0;i<t.length-2;i++)o.add(t.slice(i,i+3));return o;};
const dice=(a,b)=>{if(!a.size||!b.size)return 0;let n=0;a.forEach(x=>{if(b.has(x))n++;});return 2*n/(a.size+b.size);};
function piezasDe(v){             // partes comparables de un nombre: cada lado de "·", sus palabras y la parte entera
  const out=new Set();
  String(v).split('·').forEach(p=>{const f=normFrase(p),n=norm(p),c=canon(p);[f,n,c,sinTipos(c)].forEach(x=>{if(!x)return;out.add(x);x.split(' ').filter(w=>w.length>=3).forEach(w=>out.add(w));});});
  return [...out].map(trig);
}
function gramsDe(frase){
  const pal=frase.split(' ').filter(w=>w.length>=3&&!VACIAS.has(w)), grams=[];
  for(let i=0;i<pal.length;i++)for(let k=1;k<=3&&i+k<=pal.length;k++)grams.push(trig(pal.slice(i,i+k).join(' ')));
  return grams;
}
// Puntaje de parecido de cada nombre de la lista ({v, p: piezas}) con la frase, de mayor a menor
const puntuar=(grams,lista)=>lista.map(x=>{
  const m=grams.map(g=>Math.max(0,...x.p.map(p=>dice(g,p)))).sort((a,b)=>b-a);
  return {v:x.v,s:(m[0]||0)+0.3*(m[1]||0)};
}).sort((a,b)=>b.s-a.s||a.v.length-b.v.length||a.v.localeCompare(b.v));
function piezasCat(C){if(!C.piezas){C.piezas={};for(const k in C.cat)C.piezas[k]=C.cat[k].map(v=>({v,p:piezasDe(v)}));}return C.piezas;}
function recortarCatalogo(frase,C){
  const grams=gramsDe(frase), piezas=piezasCat(C), out={};
  for(const k in C.cat){
    const lista=piezas[k];
    if(k!=='o'&&k!=='d'&&lista.length<=150){out[k]=C.cat[k];continue;}   // productos, vehículos…: pocos, van completos
    const sc=puntuar(grams,lista);
    const buenos=sc.filter(x=>x.s>=0.45);
    out[k]=(buenos.length>=CAT_MIN?buenos:sc).slice(0,buenos.length>=CAT_MIN?CAT_MAX:CAT_MIN).map(x=>x.v);
  }
  return out;
}
// El alias más largo que aparece como palabras completas en el texto → valores posibles
function buscarAlias(texto,idx){
  const t=' '+texto+' '; let mejor=null;
  idx.forEach((vals,a)=>{if((!mejor||a.length>mejor.a.length)&&t.includes(' '+a+' ')) mejor={a,vals};});
  return mejor;
}
function interpretarLocal(frase){
  const C=catalogoVoz(), t=sinon(frase);
  let mo=/(?:^| )de (.+?) a (.+)$/.exec(t)||/^(.+?) a (.+)$/.exec(t);
  if(!mo) return null;
  // Primero en forma canónica ("la planta de rioclaro" → "planta rioclaro"), luego tal cual
  const alias=(x,idx)=>{const c=buscarAlias(canon(x),idx),r=buscarAlias(x,idx);return c&&(!r||c.vals.size<=r.vals.size)?c:r;};
  const o=alias(mo[1],C.idx.o), d=alias(mo[2],C.idx.d);
  if(!o||!d) return null;
  const uno=(x,k,txt)=>{if(x.vals.size===1)return [...x.vals][0];
    const vs=[...x.vals], ciudad=vs.find(c=>vs.every(v=>v===c||inCity(v,c)));if(ciudad)return ciudad;   /* "nobsa": la ciudad ya incluye su planta */const p=prefLugar(k,sinTipos(canon(txt)));return p&&x.vals.has(p)?p:null;};
  const fo=uno(o,'o',mo[1]), fd=uno(d,'d',mo[2]); if(!fo||!fd) return null;
  const f={origen:fo,destino:fd};
  const resto=' '+t+' ';
  for(const [campo,k] of [['producto','m'],['operacion','op'],['vehiculo','ve'],['operador','tr']]){
    const x=buscarAlias(resto,C.idx[k]); if(x&&x.vals.size===1) f[campo]=[...x.vals][0];
  }
  return f;
}
// Filtros (nombres del catálogo) → selección de la consulta (Q)
function lugarAQ(v,k,ck){
  const ops=uniq(ROWS,k).map(o=>o[0]);
  if(ops.includes(v)) return v;
  const enC=ops.filter(o=>inCity(o,v)); if(!enC.length) return null;
  return enC.length===1?enC[0]:'@'+v;
}
function aplicarFiltros(f,texto,via){
  VOZ.activa=true;
  if(step>=STEPS.length||step>0||Object.keys(Q).length){Q={};step=0;}
  const notas=[];
  const o=f.origen&&lugarAQ(f.origen,'O','o'), d=f.destino&&lugarAQ(f.destino,'Dd','d');
  if(o) Q.O=o; if(d) Q.Dd=d;
  if(Q.O&&Q.Dd&&!sub().length){notas.push(`No hay tarifas de ${lbl(Q.O)} a ${lbl(Q.Dd)}.`);delete Q.Dd;}
  for(const [campo,k,nom] of [['producto','m','producto'],['operacion','op','operación'],['vehiculo','ve','vehículo'],['operador','tr','operador']]){
    if(!f[campo]||!Q.O||!Q.Dd||(k==='tr'&&MOD!=='gen')) continue;
    Q[k]=f[campo]; if(!sub().length){notas.push(`No hay ${nom} ${f[campo]} para esa ruta; le muestro las opciones.`);delete Q[k];}
  }
  step=0;
  const ent=STEPS.filter(s=>Q[s.k]!==undefined).map(s=>`<b>${esc(s.label)}:</b> ${esc(lbl(Q[s.k]))}`).join(' · ');
  say(ent?`Entendí ${ent}`:'No logré identificar el origen y el destino.');
  notas.forEach(n=>say(esc(n)));
  if(!Q.O&&f.aclaracion) say(esc(f.aclaracion));
  track('asistente',{via,q:texto.slice(0,120),o:Q.O?lbl(Q.O):'',d:Q.Dd?lbl(Q.Dd):''});
  ask();
}
const iaCache=()=>jget(IAK)||{};
function iaGuardar(k,f){const c=iaCache();c[k]=f;const ks=Object.keys(c);if(ks.length>IAMAX)ks.slice(0,ks.length-IAMAX).forEach(x=>delete c[x]);jset(IAK,c);}
async function procesarFrase(texto){
  texto=String(texto||'').trim(); if(!texto) return;
  const frase=normFrase(texto);
  // En medio de una consulta, una respuesta corta ("empacado", "tractomula") contesta el paso actual
  if(step>0&&step<STEPS.length&&!/(^| )a /.test(frase)){VOZ.activa=true;$('cin').value=sinon(frase)||texto;$('cform').requestSubmit();return;}
  if(step>=STEPS.length||step>0) restart();
  say(`<span class="k">Dijo</span>“${esc(texto)}”`,'u');
  const C=catalogoVoz(), clave=frase+'|'+C.key;
  const loc=interpretarLocal(frase); if(loc) return aplicarFiltros(loc,texto,'local');
  const c=iaCache()[clave]; if(c) return aplicarFiltros(c,texto,'cache');
  const espera=say('<span class="note">Interpretando la frase…</span>');
  try{
    const r=await api('/api/asistente',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({texto,catalogo:recortarCatalogo(frase,C)})});
    const j=await r.json(); espera.remove();
    if(j.filtros&&(j.filtros.origen||j.filtros.destino)) iaGuardar(clave,j.filtros);
    aplicarFiltros(j.filtros||{},texto,j.via||'ia');
  }catch(e){
    espera.remove();
    VOZ.activa=true;
    say(e.status===503&&/configurado/.test(e.message)
      ?'No reconocí la ruta. Diga, por ejemplo, <b>“de Planta Rioclaro a Medellín”</b>, o elija las opciones.'
      :esc(e.message||'No pude interpretar la frase.')+' Puede elegir las opciones.');
    ask();
  }
}
// ---- Voz de respuesta: la más natural que tenga el dispositivo ----
function elegirVoz(){
  const vs=(window.speechSynthesis&&speechSynthesis.getVoices())||[];
  let best=null,bs=-1;
  vs.forEach(v=>{if(!/^es/i.test(v.lang))return;let p=0;const l=v.lang.toLowerCase().replace('_','-');
    p+=l==='es-co'?30:/es-(mx|us|419)/.test(l)?20:10;
    if(/natural|online|neural|premium|enhanced/i.test(v.name))p+=40; if(/google/i.test(v.name))p+=15; if(!v.localService)p+=5;
    if(p>bs){bs=p;best=v;}});
  VOZ.voz=best;
}
if(window.speechSynthesis){elegirVoz();speechSynthesis.addEventListener('voiceschanged',elegirVoz);}
function hablar(txt,fin){
  if(!VOZ.sonido||!window.speechSynthesis||!txt){if(fin)setTimeout(fin,300);return;}
  speechSynthesis.cancel();
  const u=new SpeechSynthesisUtterance(txt);
  if(VOZ.voz){u.voice=VOZ.voz;u.lang=VOZ.voz.lang;}else u.lang='es-CO';
  u.rate=1.02;
  if(fin){   // algunos navegadores no avisan el final de frases largas: respaldo por tiempo
    let hecho=false; const listo=()=>{if(hecho)return;hecho=true;clearTimeout(t);fin();};
    const t=setTimeout(listo,txt.length*95+4000); u.onend=listo; u.onerror=listo;
  }
  speechSynthesis.speak(u);
}
const pesos=n=>nf.format(Math.round(n||0))+' pesos';
const sinCiudad=v=>{v=lbl(v);return v.includes(' · ')?v.split(' · ').slice(1).join(' '):v;};
function preguntaVoz(s){
  const base={O:'¿Desde dónde sale la carga?',Dd:'¿A dónde va?',m:'¿Qué tipo de producto?',op:'¿Qué tipo de operación?',ve:'¿Qué tipo de vehículo?',tr:'¿De qué operador?'}[s.k]||s.ask;
  return opts.length&&opts.length<=4?`${base} Puede ser: ${opts.map(o=>o[0].toLowerCase()).join(', ')}.`:base;
}
function resumenVoz(rows){
  if(!rows.length) return 'No encontré tarifas para esa consulta.';
  const r=rows[0], ruta=`de ${sinCiudad(Q.O)} a ${sinCiudad(Q.Dd)}`.toLowerCase();
  const u=String(D.unidad||'').toLowerCase().includes('ton')||!D.unidad?' por tonelada':'';
  if(rows.length===1) return `Encontré una tarifa ${ruta}: ${String(r.ve).toLowerCase()}, ${pesos(r.fl)}${u}.`;
  return `Encontré ${rows.length} tarifas ${ruta}. La más baja es ${String(r.ve).toLowerCase()}, ${pesos(r.fl)}${u}; la más alta, ${pesos(rows[rows.length-1].fl)}.`;
}
// ---- Micrófono ----
function estadoMic(on,msg){VOZ.oyendo=on;const b=$('mic');b.classList.toggle('on',on);b.setAttribute('aria-pressed',on);b.title=on?'Escuchando… toque para detener':'Consultar por voz';if(msg!==undefined)$('cin').placeholder=msg;}
function escuchar(){
  if(!SR) return;
  if(CONV.activa) return VOZ.oyendo?VOZ.rec&&VOZ.rec.stop():escucharConv();
  if(VOZ.oyendo&&VOZ.rec){VOZ.rec.stop();return;}
  if(window.speechSynthesis) speechSynthesis.cancel();
  const rec=new SR(); VOZ.rec=rec;
  rec.lang='es-CO'; rec.interimResults=true; rec.maxAlternatives=1; rec.continuous=false;
  let final='';
  rec.onresult=e=>{let tmp='';for(let i=e.resultIndex;i<e.results.length;i++){const t=e.results[i][0].transcript;if(e.results[i].isFinal)final+=t;else tmp+=t;}$('cin').value=(final+tmp).trim();};
  rec.onerror=e=>{const m={'not-allowed':'Permita el uso del micrófono para consultar por voz.','service-not-allowed':'Permita el uso del micrófono para consultar por voz.','no-speech':'No le escuché. Toque el micrófono e intente de nuevo.','network':'El reconocimiento de voz necesita conexión a internet.','audio-capture':'No encuentro un micrófono en este equipo.'}[e.error];if(m)say(m);};
  rec.onend=()=>{estadoMic(false,'Escriba o toque el micrófono…');const t=final.trim();$('cin').value='';if(t)procesarFrase(t);};
  try{rec.start();estadoMic(true,'Escuchando… diga, por ejemplo: de Planta Rioclaro a Medellín');}catch(e){estadoMic(false);}
}
function marcarSonido(){const b=$('vozTgl');b.setAttribute('aria-pressed',VOZ.sonido);b.textContent=VOZ.sonido?'Respuesta en voz: sí':'Respuesta en voz: no';}
// Solo las personas habilitadas en el Worker (ASISTENTE_CORREOS) ven el micrófono
function permisoVoz(ok){
  $('mic').hidden=!(ok&&(window.SpeechRecognition||window.webkitSpeechRecognition));
  $('vozTgl').hidden=!(ok&&window.speechSynthesis);
  $('convBtn').hidden=!(ok&&(window.SpeechRecognition||window.webkitSpeechRecognition));
}
$('mic').onclick=escuchar;
$('vozTgl').onclick=()=>{VOZ.sonido=!VOZ.sonido;store.set(localStorage,'cf_voz',VOZ.sonido?'1':'0');if(!VOZ.sonido&&window.speechSynthesis)speechSynthesis.cancel();marcarSonido();};
marcarSonido();

/* ------------------------- Modo conversación -------------------------
   Charla por voz con Claude Haiku (vía Worker /api/conversa). Claude pide datos con la herramienta
   buscar_tarifas, que se ejecuta AQUÍ: resuelve los lugares por parecido, filtra las tarifas, las muestra
   en pantalla y le devuelve a Claude solo un resumen de esas pocas filas (nunca la base completa).
   Tras cada respuesta hablada el micrófono vuelve a abrirse; "listo" o dos silencios terminan. */
const CONV={activa:false,msgs:[],silencios:0,ocupado:false};
const FIN_CONV=/^(listo|gracias|muchas gracias|terminar|termina|salir|chao|adios|eso es todo|ya termine)( gracias| chao)?$/;
const r1=x=>x==null?null:Math.round(x*10)/10;
// Lugar dicho → nombre del catálogo (o las opciones si hay duda)
function resolverLugar(texto,k){
  const C=catalogoVoz(), ct=canon(texto), tipos=tiposDe(ct), nucleo=sinTipos(ct);
  let lista=piezasCat(C)[k];
  if(tipos.length){                         // dijo "la planta", "el CD"…: solo ese tipo
    const f=lista.filter(x=>tipos.some(t=>tiposDe(canon(x.v.split(' · ').slice(-1)[0])).includes(t)));
    if(f.length) lista=f;
  }
  // Con el tipo ya filtrado, solo cuenta el resto ("rioclaro"): si no, "planta" empata a todas las plantas
  const sc=puntuar(gramsDe(tipos.length&&nucleo?nucleo:ct+' '+normFrase(texto)),lista);
  const b=sc[0];
  if(!b||b.s<0.35) return {opciones:[]};
  // Empatados: los que puntúan casi igual que el mejor (una ciudad y sus sedes no cuentan como empate)
  const grupo=sc.filter(x=>x.s>=b.s-0.12&&x!==b&&!inCity(x.v,b.v)&&!inCity(b.v,x.v));
  if(b.s>=0.6&&!grupo.length) return {v:b.v,tipos,nucleo};
  const cands=[b,...grupo].slice(0,4).map(x=>x.v);
  return b.s>=0.6?{grupo:cands,nucleo,tipos}:{opciones:sc.filter(x=>x.s>=b.s-0.25).slice(0,4).map(x=>x.v)};
}
// Varios lugares con el mismo nombre (PLANTA RIOCLARO y CD PT RIOCLARO): si solo uno tiene tarifas
// hacia el otro extremo se usa ese; si no, se devuelven con su conteo para preguntar "¿la planta o el CD?"
function desempatar(r,k,otro){
  if(!r.grupo) return r;
  const kk=k==='o'?'O':'Dd', ko=k==='o'?'Dd':'O';
  const con=r.grupo.map(v=>{Q={};Q[kk]=lugarAQ(v,kk,k);if(otro)Q[ko]=lugarAQ(otro,ko,k==='o'?'d':'o');const n=Q[kk]&&(!otro||Q[ko])?sub().length:0;return {v,n};}).filter(x=>x.n>0);
  Q={};
  if(con.length===1) return {v:con[0].v,unico:true,tipos:r.tipos,nucleo:r.nucleo};
  if(!con.length) return {opciones:r.grupo};
  const pref=prefLugar(k,r.nucleo); if(pref&&con.some(x=>x.v===pref)) return {v:pref,recordado:true};
  return {ambiguo:con.map(x=>({nombre:x.v,decir:hablado(x.v),tarifas:x.n})),nucleo:r.nucleo};
}
// Valor de un campo pequeño (producto, vehículo…) entre los disponibles para la ruta
function resolverCampo(texto,k){
  const vals=uniq(sub(),k).map(o=>o[0]); if(!vals.length) return {disp:[]};
  const sc=puntuar(gramsDe(sinon(normFrase(texto))),vals.map(v=>({v,p:piezasDe(v)})));
  return sc[0]&&sc[0].s>=0.5?{v:sc[0].v}:{disp:vals.slice(0,8)};
}
function buscarTarifasTool(inp){
  inp=inp||{};
  let o=resolverLugar(String(inp.origen||''),'o'), d=resolverLugar(String(inp.destino||''),'d');
  o=desempatar(o,'o',d.v); d=desempatar(d,'d',o.v);
  if(o.ambiguo||d.ambiguo){
    const amb=o.ambiguo||d.ambiguo, lado=o.ambiguo?'origen':'destino';
    botonesConv(amb.map(x=>x.decir));
    return {encontradas:0,[lado+'_ambiguo']:amb,nota:`"${lado==='origen'?inp.origen:inp.destino}" puede ser ${amb.map(x=>x.decir).join(' o ')}. Pregunte cuál usando esos nombres cortos (ej. "¿la planta o el CD?"). Cuando responda, vuelva a buscar pasando en ${lado} ese nombre exacto (ej. "${amb[0].decir}").`};
  }
  // Lo que dijo con tipo ("la planta de Rioclaro") queda como preferencia para la próxima vez
  [[o,'o'],[d,'d']].forEach(([r,k])=>{if(r.v&&r.tipos&&r.tipos.length)guardarPref(k,r.nucleo,r.v);});
  if(!o.v||!d.v) return {encontradas:0,
    origen:o.v||null, opciones_origen:o.v?undefined:o.opciones,
    destino:d.v||null, opciones_destino:d.v?undefined:d.opciones,
    nota:(!o.v&&!o.opciones.length)||(!d.v&&!d.opciones.length)?'No encontré ese lugar en las tarifas.':'Hay varios lugares parecidos: pregunte cuál.'};
  Q={}; Q.O=lugarAQ(o.v,'O','o'); Q.Dd=lugarAQ(d.v,'Dd','d');
  if(!Q.O||!Q.Dd||!sub().length){const de=lbl(Q.O||o.v),a=lbl(Q.Dd||d.v);Q={};step=0;renderRoute();return {encontradas:0,origen:de,destino:a,nota:'No hay tarifas para esa ruta.'};}
  const notas=[];
  if(o.recordado||d.recordado) notas.push(`Usé ${hablado((o.recordado?o:d).v)} porque la persona lo eligió antes; si quiere otro, que lo diga.`);
  if(o.unico||d.unico) notas.push(`Solo ${hablado((o.unico?o:d).v)} tiene tarifas para esa ruta.`);
  for(const [campo,k] of [['producto','m'],['operacion','op'],['vehiculo','ve'],['operador','tr']]){
    if(!inp[campo]||(k==='tr'&&MOD!=='gen')) continue;
    const x=resolverCampo(String(inp[campo]),k);
    if(x.v) Q[k]=x.v; else notas.push(`No hay ${campo} "${inp[campo]}" en esa ruta; disponibles: ${x.disp.join(', ')}.`);
  }
  STEPS.forEach(s=>{if(Q[s.k]===undefined) Q[s.k]='*';});
  step=STEPS.length; renderRoute(); answer();                 // muestra las tarjetas como una consulta normal
  const rows=sub().sort((a,b)=>(a.fl??0)-(b.fl??0));
  const u=('pesos '+String(D.unidad||'por tonelada')).replace(/\s+/g,' ').trim();
  return {
    modo:MOD==='log'?'Fletes Logitrans':'Fletes Otros OPL', unidad:u,
    origen:lbl(Q.O), destino:lbl(Q.Dd), encontradas:rows.length,
    vehiculos_disponibles:uniq(rows,'ve').map(x=>x[0]).slice(0,6), productos_disponibles:uniq(rows,'m').map(x=>x[0]).slice(0,6),
    nota:notas.join(' ')||undefined,
    tarifas:rows.slice(0,6).map(r=>{
      const b=baseCmp(r), mk=mercadoDe(r), cp=competenciaDe(r);
      return {vehiculo:r.ve, config:r.sc||undefined, producto:r.m, operacion:r.op, operador:r.tr||undefined,
        cliente:r.cl||r.cd||undefined, flete:r.fl, pago_transportador:r.ft??undefined, km:r.km??undefined, tonelaje:r.ton, vigente_hasta:r.vh,
        sicetac:sicOk(r)&&r.st>0?{valor:r.st,dif_pct:r1((b.v/r.st-1)*100),base:b.v===r.ft?'pago transportador':'flete'}:undefined,
        mercado_rndc:mk&&mk.TARIFA_TON>0?{valor:mk.TARIFA_TON,mes:mesTxt(mk.MES_TARIFA),dif_pct:r1((b.v/mk.TARIFA_TON-1)*100)}:undefined,
        competencia:cp?cp.items.slice(0,3).map(i=>({cementera:i.c,planta:i.p,ultimo:Math.round(i.f||0),mes:mesTxt(i.ult),dif_pct:i.f?r1((b.v/i.f-1)*100):null})):undefined};
    })};
}
// Opciones como botones: tocar uno equivale a decirlo
function botonesConv(ops){
  if(!ops.length) return;
  say('<div style="display:flex;flex-wrap:wrap;gap:6px">'+ops.map(x=>`<button class="chip" type="button" data-conv="${esc(x)}">${esc(x)}</button>`).join('')+'</div>');
}
$('clog').addEventListener('click',e=>{const b=e.target.closest('button[data-conv]');if(!b||!CONV.activa||CONV.ocupado)return;if(VOZ.oyendo&&VOZ.rec)try{VOZ.rec.abort();}catch(_){}turnoConv(b.dataset.conv);});
function convUI(on){
  const b=$('convBtn'); b.classList.toggle('on',on); b.setAttribute('aria-pressed',on); b.textContent=on?'Terminar conversación':'Conversar por voz';
}
function iniciarConv(){
  if(CONV.activa) return terminarConv('Conversación terminada.');
  if(VOZ.oyendo&&VOZ.rec) VOZ.rec.stop();
  CONV.activa=true; CONV.msgs=[]; CONV.silencios=0; convUI(true);
  restart();
  const hola='Modo conversación. Pregúnteme por un flete, por ejemplo: cuánto vale de Rioclaro a Medellín. Diga listo para terminar.';
  say(`<span class="k">Conversación</span>${esc(hola)}`);
  track('asistente',{via:'conversa',q:'inicio'});
  hablar(hola,escucharConv);
}
function terminarConv(msg){
  CONV.activa=false; CONV.ocupado=false; convUI(false);
  if(VOZ.oyendo&&VOZ.rec) try{VOZ.rec.abort();}catch(e){}
  estadoMic(false,'Escriba o toque el micrófono…');
  if(msg){say(esc(msg));hablar(msg);}
}
function escucharConv(){
  if(!CONV.activa||CONV.ocupado||!SR) return;
  if(window.speechSynthesis) speechSynthesis.cancel();
  const rec=new SR(); VOZ.rec=rec; rec.lang='es-CO'; rec.interimResults=true; rec.maxAlternatives=1; rec.continuous=false;
  let final='', fallo=null;
  rec.onresult=e=>{let tmp='';for(let i=e.resultIndex;i<e.results.length;i++){const t=e.results[i][0].transcript;if(e.results[i].isFinal)final+=t;else tmp+=t;}$('cin').value=(final+tmp).trim();};
  rec.onerror=e=>{fallo=e.error;};
  rec.onend=()=>{
    estadoMic(false); $('cin').value='';
    if(!CONV.activa) return;
    const t=final.trim();
    if(t){CONV.silencios=0;return turnoConv(t);}
    if(fallo==='not-allowed'||fallo==='service-not-allowed') return terminarConv('Permita el uso del micrófono para conversar.');
    if(fallo==='network') return terminarConv('El reconocimiento de voz necesita conexión a internet.');
    if(++CONV.silencios>=2) return terminarConv('No le escuché, terminé la conversación. Toque Conversar por voz cuando quiera seguir.');
    escucharConv();
  };
  try{rec.start();estadoMic(true,'Le escucho… diga “listo” para terminar');}
  catch(e){estadoMic(false,'Toque el micrófono para hablar');}   // si el navegador exige un toque para volver a escuchar
}
// Deja el historial corto (≤ 16 mensajes y ~40 mil caracteres) y empezando en una pregunta de la persona
function historialConv(){
  let ms=CONV.msgs.slice();
  const inicio=()=>ms.length&&ms[0].role==='user'&&typeof ms[0].content==='string';
  while(ms.length>1&&(ms.length>16||JSON.stringify(ms).length>40000||!inicio())){ms=ms.slice(1);while(ms.length>1&&!inicio())ms=ms.slice(1);}
  return ms;
}
async function turnoConv(texto){
  const f=normFrase(texto);
  if(FIN_CONV.test(f)) return terminarConv('Listo, con gusto. Hasta luego.');
  CONV.ocupado=true;
  say(`<span class="k">Dijo</span>“${esc(texto)}”`,'u');
  CONV.msgs.push({role:'user',content:texto.slice(0,600)});
  const espera=say('<span class="note">Pensando…</span>');
  try{
    for(let vuelta=0;vuelta<4;vuelta++){
      const r=await api('/api/conversa',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mensajes:historialConv()})});
      const j=await r.json(); const content=Array.isArray(j.content)?j.content:[];
      if(!CONV.activa) return;
      CONV.msgs.push({role:'assistant',content:content.length?content:[{type:'text',text:'…'}]});
      const usos=content.filter(b=>b.type==='tool_use');
      if(!usos.length||vuelta===3){
        espera.remove();
        const txt=content.filter(b=>b.type==='text').map(b=>b.text).join(' ').trim()||'¿Me repite la pregunta?';
        say(`<span class="k">Asistente</span>${esc(txt)}`);
        CONV.ocupado=false;
        return hablar(txt,escucharConv);
      }
      CONV.msgs.push({role:'user',content:usos.map(b=>{
        let res; try{res=b.name==='buscar_tarifas'?buscarTarifasTool(b.input):{error:'herramienta desconocida'};}catch(e){res={error:'No se pudo buscar: '+e.message};}
        return {type:'tool_result',tool_use_id:b.id,content:JSON.stringify(res).slice(0,7900)};
      })});
    }
  }catch(e){
    espera.remove();
    terminarConv(e.status===429?e.message:e.status===503?'El asistente no está disponible en este momento. Intente más tarde.':'No pude seguir la conversación: '+(e.message||'error'));
  }finally{CONV.ocupado=false;}
}
$('convBtn').onclick=iniciarConv;

/* ------------------------- Tabla de tarifas ------------------------- */
const COLS=[['op','Tipo de operación'],['o','Ciudad origen'],['co','Origen'],['d','Ciudad destino'],['cl','Cliente / sucursal'],['m','Tipo de producto'],['ve','Tipo de vehículo'],['ton','Tonelaje'],['sc','SICETAC'],['km','Km',1],['fl','Flete',1,1],['stv','Flete SICETAC',1,1],['ft','Pago transportador',1,1],['pi','% Interm.',1],['vi','Intermediación',1,1],['tr','Operador'],['vh','Vigente hasta'],['ob','Observaciones']];
let sortK='fl',sortDir=1,page=0;const PS=50;
function fillSel(id,k,label){const s=$(id),cur=s.value;s.innerHTML=`<option value="">${label}: todos</option>`+uniq(ALL,k).map(o=>`<option>${esc(o[0])}</option>`).join('');s.value=cur;}
function sel(id,v){$(id).value=v||'';}
function initTab(){
  fillSel('f-op','op','Tipo de operación');fillSel('f-o','o','Ciudad origen');fillSel('f-d','d','Ciudad destino');fillSel('f-m','m','Tipo de producto');fillSel('f-ve','ve','Tipo de vehículo');fillSel('f-tr','tr','Operador');
  $('thead').innerHTML=COLS.map(c=>`<th data-k="${c[0]}" class="${c[2]?'r':''}">${c[1]}</th>`).join('');
  $('thead').onclick=e=>{const k=e.target.dataset.k;if(!k)return;sortDir=sortK===k?-sortDir:1;sortK=k;renderTab();};
  ['f-op','f-o','f-d','f-m','f-ve','f-tr'].forEach(id=>$(id).onchange=()=>{page=0;renderTab();});
  $('f-q').oninput=()=>{page=0;renderTab();};
  $('prev').onclick=()=>{page=Math.max(0,page-1);renderTab();};
  $('next').onclick=()=>{page++;renderTab();};
}
function renderTab(){
  const f={op:$('f-op').value,o:$('f-o').value,d:$('f-d').value,m:$('f-m').value,ve:$('f-ve').value,tr:$('f-tr').value},q=norm($('f-q').value);
  let rows=ALL.filter(r=>Object.entries(f).every(([k,v])=>!v||r[k]===v)&&(!q||norm([r.o,r.co,r.d,r.cl,r.cd,r.tr,r.ob].join(' ')).includes(q)));
  rows.sort((a,b)=>{const x=a[sortK],y=b[sortK];return (typeof x==='number'||typeof y==='number'?((x??-1)-(y??-1)):String(x).localeCompare(String(y),'es'))*sortDir;});
  const fl=rows.map(r=>r.fl).filter(v=>v!=null);
  $('k1').textContent=nf.format(rows.length);
  $('k2').textContent=nf.format(new Set(rows.map(r=>r.o+'>'+r.d)).size);
  $('k3').textContent=fl.length?fmt.format(fl.reduce((a,b)=>a+b,0)/fl.length):'–';
  $('k4').textContent=fl.length?fmt.format(Math.max(...fl)):'–';
  const pages=Math.max(1,Math.ceil(rows.length/PS));page=Math.min(page,pages-1);
  $('tbody').innerHTML=rows.slice(page*PS,page*PS+PS).map(r=>'<tr>'+COLS.map(c=>{let v=r[c[0]];
    if(c[0]==='cl') v=r.cl||r.cd; if(!r.own&&(c[0]==='ft'||c[0]==='vi'||c[0]==='pi')) v=null; if(c[3]&&v!=null) v=fmt.format(v); else if(c[0]==='km'&&v!=null) v=nf.format(v);
    return `<td class="${c[2]?'r num':''}">${esc(v??'—')}</td>`}).join('')+'</tr>').join('')||`<tr><td colspan="${COLS.length}">No hay tarifas con estos filtros.</td></tr>`;
  $('pinfo').textContent=`Página ${page+1} de ${pages} · ${nf.format(rows.length)} tarifas`;
  $('prev').disabled=page===0;$('next').disabled=page>=pages-1;
  [...$('thead').children].forEach(th=>th.textContent=COLS.find(c=>c[0]===th.dataset.k)[1]+(th.dataset.k===sortK?(sortDir>0?' ▲':' ▼'):''));
}

/* ------------------------- Indicadores (BI) ------------------------- */
let EV=null, biDays=30;
const EVN={ingreso:'Ingreso',reingreso:'Reingreso',consulta:'Consulta',sin_resultado:'Sin coincidencia',salida:'Salida'};
async function loadEvents(){
  const j=await (await api('/api/eventos?dias='+(biDays||0))).json();
  return (j.eventos||[]).sort((a,b)=>a.t<b.t?1:-1);
}
async function biLoad(){
  $('biMsg').textContent='';$('biNote').textContent='Cargando registro…';$('biBanner').innerHTML='';
  try{
    EV=await loadEvents();
    biRender();
  }catch(e){$('biMsg').textContent=e.message;$('biNote').textContent='';}
}
function count(arr,key,extra){
  const m=new Map();
  arr.forEach(x=>{const k=key(x);if(!k)return;const o=m.get(k)||{k,n:0,last:'',x:new Set()};o.n++;if(x.t>o.last)o.last=x.t;if(extra)o.x.add(extra(x));m.set(k,o);});
  return [...m.values()].sort((a,b)=>b.n-a.n);
}
const fdt=t=>new Date(t).toLocaleString('es-CO',{day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit'});
function rank(id,rows,sub,top=10){
  const max=rows.length?rows[0].n:1;
  $(id).innerHTML=rows.slice(0,top).map(r=>`<div class="ri"><b title="${esc(r.k)}">${esc(r.k)}</b><span>${nf.format(r.n)}</span><div class="bar"><i style="width:${Math.max(3,r.n/max*100)}%"></i></div>${sub?`<div class="sub">${sub(r)}</div>`:''}</div>`).join('')||'<p class="empty">Sin datos en el periodo.</p>';
}
function mini(id,vals,labels){
  const max=Math.max(1,...vals);
  $(id).innerHTML=`<div class="mini" style="--n:${vals.length}">${vals.map((v,i)=>`<div title="${esc(labels[i])}: ${v}" style="height:${v/max*100}%"></div>`).join('')}</div><div class="mini-l" style="--n:${vals.length}">${labels.map((l,i)=>`<span>${vals.length>12&&i%3?'':esc(l)}</span>`).join('')}</div>`;
}
function biRender(){
  const since=biDays?Date.now()-biDays*864e5:0;
  const ev=(EV||[]).filter(x=>Date.parse(x.t)>=since);
  const ing=ev.filter(x=>x.e==='ingreso'||x.e==='reingreso'), con=ev.filter(x=>x.e==='consulta'),
        miss=ev.filter(x=>x.e==='sin_resultado');
  const people=new Set(ev.filter(x=>x.c).map(x=>x.c));
  $('biNote').textContent=`${nf.format(ev.length)} eventos · registro central`;
  $('biKpis').innerHTML=[
    ['Ingresos',ing.length,`${nf.format(ev.filter(x=>x.e==='ingreso').length)} con código nuevo`],
    ['Personas activas',people.size,'con al menos un evento'],
    ['Consultas',con.length,people.size?`${(con.length/people.size).toLocaleString('es-CO',{maximumFractionDigits:1})} por persona`:''],
    ['Sin coincidencia',miss.length,'búsquedas no encontradas'],
    ['Rutas distintas',new Set(con.map(x=>x.o+'>'+x.d)).size,'consultadas en el periodo']
  ].map(k=>`<div class="kpi"><span>${k[0]}</span><b>${nf.format(k[1])}</b><small>${esc(k[2])}</small></div>`).join('');

  // Actividad diaria
  const days=[]; const end=new Date(); end.setHours(0,0,0,0);
  let n=biDays||Math.min(90,Math.max(7,Math.ceil((Date.now()-Math.min(...ev.map(x=>Date.parse(x.t)),Date.now()))/864e5)+1));
  for(let i=n-1;i>=0;i--){const d=new Date(end-i*864e5);days.push(d.toLocaleDateString('en-CA'));}
  const di=new Map(days.map((d,i)=>[d,{i:0,c:0}]));
  ing.forEach(x=>{const o=di.get(new Date(x.t).toLocaleDateString('en-CA'));if(o)o.i++;});
  con.forEach(x=>{const o=di.get(new Date(x.t).toLocaleDateString('en-CA'));if(o)o.c++;});
  const W=Math.max(420,$('biDaily').clientWidth||700,days.length*8),H=150,pad=22,bw=(W-pad)/days.length,mx=Math.max(1,...[...di.values()].map(v=>Math.max(v.i,v.c)));
  let svg=`<svg viewBox="0 0 ${W} ${H+18}" role="img" aria-label="Ingresos y consultas por día">`;
  [0,.5,1].forEach(f=>{const y=H-f*(H-10);svg+=`<line x1="${pad}" x2="${W}" y1="${y}" y2="${y}" stroke="var(--line)"/><text x="0" y="${y+3}">${Math.round(mx*f)}</text>`;});
  days.forEach((d,i)=>{const v=di.get(d),x=pad+i*bw,w=Math.max(1,bw/2-1);
    const h1=v.i/mx*(H-10),h2=v.c/mx*(H-10);
    svg+=`<rect x="${x+1}" y="${H-h1}" width="${w}" height="${h1}" fill="var(--navy)" opacity=".85"><title>${d}: ${v.i} ingresos</title></rect><rect x="${x+1+w}" y="${H-h2}" width="${w}" height="${h2}" fill="var(--green)"><title>${d}: ${v.c} consultas</title></rect>`;
    if(i%Math.ceil(days.length/10)===0) svg+=`<text x="${x}" y="${H+14}">${d.slice(5)}</text>`;});
  $('biDaily').innerHTML=svg+'</svg>';

  rank('biRutas',count(con,x=>x.o&&x.d?`${x.o} → ${x.d}`:'',x=>x.c),r=>`${r.x.size} persona${r.x.size===1?'':'s'} · última ${fdt(r.last)}`);
  const us=new Map();
  ev.filter(x=>x.c).forEach(x=>{const o=us.get(x.c)||{k:x.n||x.c,n:0,q:0,last:'',p:x.p};if(x.e==='ingreso'||x.e==='reingreso')o.n++;if(x.e==='consulta')o.q++;if(x.t>o.last)o.last=x.t;if(x.n)o.k=x.n;us.set(x.c,o);});
  rank('biUsers',[...us.values()].sort((a,b)=>b.n-a.n||b.q-a.q),r=>`${esc(r.p||'')} · ${nf.format(r.q)} consultas · último ${fdt(r.last)}`);
  rank('biMat',count(con,x=>x.m));
  rank('biOri',count(con,x=>x.o));
  rank('biDes',count(con,x=>x.d));
  rank('biMiss',count(miss,x=>x.q?`${x.s}: “${x.q}”`:''),r=>`última ${fdt(r.last)}`);
  const act=ing.concat(con);
  const hrs=Array(24).fill(0); act.forEach(x=>hrs[new Date(x.t).getHours()]++);
  mini('biHora',hrs,hrs.map((_,i)=>String(i)));
  const dw=Array(7).fill(0); act.forEach(x=>dw[(new Date(x.t).getDay()+6)%7]++);
  mini('biDow',dw,['Lun','Mar','Mié','Jue','Vie','Sáb','Dom']);
  rank('biDev',count(con,x=>x.mod?'Consultas en Fletes '+x.mod:'').concat(count(ing,x=>x.dev),count(ing,x=>x.p?'Perfil '+x.p:'')).sort((a,b)=>b.n-a.n));
  const det=x=>x.e==='consulta'?`${x.mod?x.mod+': ':''}${x.o} → ${x.d} · ${x.m} (${x.r} tarifas)`:x.e==='sin_resultado'?`${x.s}: “${x.q}”`:(x.r||'');
  $('biRecent').innerHTML=ev.slice(0,60).map(x=>`<tr><td class="mono">${esc(new Date(x.t).toLocaleString('es-CO'))}</td><td>${esc(x.n||x.c||'—')}</td><td class="${x.e==='ingreso'||x.e==='reingreso'?'ok':''}">${esc(EVN[x.e]||x.e)}</td><td>${esc(det(x))}</td></tr>`).join('')||'<tr><td colspan="4">Sin eventos en el periodo.</td></tr>';
}
$('biPer').addEventListener('click',async e=>{const b=e.target.closest('button');if(!b)return;
  const prev=biDays;biDays=+b.dataset.d;[...$('biPer').children].forEach(x=>x.setAttribute('aria-pressed',x===b));
  if(biDays===0||(prev!==0&&biDays>prev)) await biLoad(); else biRender();});
$('biRefresh').onclick=biLoad;
$('biCsv').onclick=()=>{
  const since=biDays?Date.now()-biDays*864e5:0, ev=(EV||[]).filter(x=>Date.parse(x.t)>=since);
  const cols=['t','e','c','n','p','dev','mod','o','d','m','ve','r','fmin','fmax','s','q'];
  download('indicadores_fletes.csv',[cols.join(';')].concat(ev.map(x=>cols.map(c=>`"${String(x[c]??'').replace(/"/g,'""')}"`).join(';'))).join('\r\n'));
};
function download(name,text){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob(['\ufeff'+text],{type:'text/csv;charset=utf-8'}));a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);}

/* Diálogo genérico: devuelve los valores del formulario o null */
function modal(title,html,okText,onlyOk){
  return new Promise(res=>{
    const d=$('dlg'),f=$('dlgForm');
    f.innerHTML=`<h3>${esc(title)}</h3>${html}<div class="btns"><button class="btn" value="ok">${esc(okText)}</button>${onlyOk?'':'<button class="btn ghost" value="cancel" formnovalidate>Cancelar</button>'}</div>`;
    d.onclose=()=>{if(d.returnValue!=='ok')return res(null);const o={};new FormData(f).forEach((v,k)=>o[k]=v);f.querySelectorAll('input[type=checkbox]').forEach(c=>o[c.name]=c.checked);res(o);};
    d.returnValue='';d.showModal();
  });
}

/* ------------------------- Ruta estimada (OSRM) -------------------------
   1. Ubica origen y destino por código DANE (municipio + departamento) con Nominatim (OpenStreetMap)
      o con data/coordenadas.json si existe ({"05001000":[lat,lon], "NOMBRE SEDE":[lat,lon]}).
   2. Pide a OSRM la ruta en carretera (perfil de automóvil).
   3. Estima el tiempo del vehículo cargado: horas OSRM × factor de la tipología (config.json → factores_transito).
   A estos servicios solo se envían nombres de municipios y coordenadas; las tarifas no salen del navegador.
   ---------------------------------------------------------------------------------- */
const DEPTOS={'05':'Antioquia','08':'Atlántico','11':'Bogotá','13':'Bolívar','15':'Boyacá','17':'Caldas','18':'Caquetá','19':'Cauca','20':'Cesar','23':'Córdoba','25':'Cundinamarca','27':'Chocó','41':'Huila','44':'La Guajira','47':'Magdalena','50':'Meta','52':'Nariño','54':'Norte de Santander','63':'Quindío','66':'Risaralda','68':'Santander','70':'Sucre','73':'Tolima','76':'Valle del Cauca','81':'Arauca','85':'Casanare','86':'Putumayo','88':'San Andrés','91':'Amazonas','94':'Guainía','95':'Guaviare','97':'Vaupés','99':'Vichada'};
const TIPOS=['TRACTOMULA','DOBLETROQUE','SENCILLO','TURBO'];
const FACT_DEF={TRACTOMULA:1.9,DOBLETROQUE:1.6,SENCILLO:1.45,TURBO:1.35,OTRO:1.6};
const factores=()=>Object.assign({},FACT_DEF,CFG.factores_transito||{});
const baseVe=v=>String(v||'').split(' · ')[0].trim().toUpperCase();
const factorDe=v=>{const f=factores();return f[baseVe(v)]||f.OTRO;};
const hfmt=h=>{if(!(h>=0))return '—';const H=Math.floor(h),M=Math.round((h-H)*60);return M===60?`${H+1} h`:`${H} h${M?' '+String(M).padStart(2,'0')+' min':''}`;};
const cleanName=s=>String(s||'').replace(/\(.*?\)/g,'').split(' - ')[0].split(' · ')[0].trim();
const jget=k=>{try{return JSON.parse(store.get(localStorage,k)||'null');}catch(e){return null;}};
const jset=(k,v)=>store.set(localStorage,k,JSON.stringify(v));
const GEOK='fl_geo_v1'; let COORDS=undefined, geoLast=0, LMAP=null, LLAY=null, RP={rows:[],pairs:[]};
const ROUTES=new Map();
async function loadCoords(){
  if(COORDS!==undefined) return;
  try{const r=await fetch('data/coordenadas.json',{cache:'no-store'});COORDS=r.ok?await r.json():null;}catch(e){COORDS=null;}
}
// Coordenadas oficiales DIVIPOLA (DANE) por código de centro poblado: data/coordenadas_dane.json
let DANE=undefined;
async function loadDane(){
  if(DANE!==undefined) return;
  try{const r=await fetch('data/coordenadas_dane.json');DANE=r.ok?await r.json():null;}catch(e){DANE=null;}
}
const munDe=c=>String(c||'').slice(0,5);
const coordOf=c=>{if(!DANE||!c)return null;const p=DANE[c]||DANE[munDe(c)+'000'];return p?{lat:p[0],lon:p[1],aprox:!DANE[c]}:null;};
function kmEntre(a,b){const R=Math.PI/180,dla=(b.lat-a.lat)*R,dlo=(b.lon-a.lon)*R,x=Math.sin(dla/2)**2+Math.cos(a.lat*R)*Math.cos(b.lat*R)*Math.sin(dlo/2)**2;return 12742*Math.asin(Math.sqrt(x));}
// Origen de una tarifa de Torre: coordenadas de la planta/sede por nombre (data/coordenadas.json) o DIVIPOLA por código
function ptOrigen(r){
  const up=x=>String(x||'').toUpperCase().trim(), c=COORDS&&(COORDS[up(r.co)]||COORDS[up(r.o)]);
  return c?{lat:+c[0],lon:+c[1]}:coordOf(ocOf(r));
}
// Código de municipio de destino por nombre (cuando la tarifa no trae código): solo si el nombre no es ambiguo
let NOMB=null;
function indexarNombres(){
  NOMB=new Map();
  const add=(n,c)=>{if(!n||!c)return;const k=norm(n);(NOMB.get(k)||NOMB.set(k,new Set()).get(k)).add(munDe(c));};
  if(MERC) MERC.rows.forEach(t=>{add(t.DESTINO,t.COD_DESTINO);add(t.ORIGEN,t.COD_ORIGEN);});
  if(COMP) Object.entries(COMP.dest).forEach(([c,n])=>add(n,c));
}
function codPorNombre(n){
  if(!n) return '';
  if(!NOMB) indexarNombres();
  const q=norm(cleanName(n)), mun=new Set();
  NOMB.forEach((set,k)=>{if(k===q||k.startsWith(q+' '))set.forEach(m=>mun.add(m));});
  return mun.size===1?[...mun][0]+'000':'';
}
const dcMer=r=>dcOf(r)||codPorNombre(r.d);
// ¿El punto B (código RNDC / planta) está cerca del origen A? Mismo código, mismo municipio o a ≤ 5 km.
const RADIO_KM=5;
function cerca(codA,ptA,codB,ptB){
  if(codA&&codA===codB) return {tipo:'exacto',km:0};
  const a=ptA||coordOf(codA), b=ptB||coordOf(codB);
  const k=a&&b?kmEntre(a,b):null;
  if(k!=null&&k<=RADIO_KM) return {tipo:'cerca',km:k};
  if(codA&&codB&&munDe(codA)===munDe(codB)) return {tipo:'municipio',km:k};
  return null;
}
async function geoWait(){const w=geoLast+1100-Date.now();if(w>0)await new Promise(r=>setTimeout(r,w));geoLast=Date.now();}   // Nominatim: máx. 1 consulta/s
async function geocode(code,name,alt){
  await loadCoords(); await loadDane();
  const up=x=>String(x||'').toUpperCase().trim();
  const cc=COORDS&&(COORDS[up(name)]||COORDS[up(alt)]||COORDS[code]);
  if(cc) return {lat:+cc[0],lon:+cc[1],q:'coordenadas.json'};
  const dv=coordOf(code); if(dv) return Object.assign({q:'DIVIPOLA'},dv);
  const key=code||'n:'+norm(name)+'|'+norm(alt), cache=jget(GEOK)||{};
  if(cache[key]) return cache[key];
  const dep=code?DEPTOS[code.slice(0,2)]||'':'', mun=code&&code.slice(5)!=='000'?cleanName(DN[code.slice(0,5)+'000']):'', nm=cleanName(name||DN[code]);
  const al=cleanName(alt);
  const tries=[...new Set([[nm,mun,dep],[mun,dep],[nm,dep],[nm],[al,dep],[al]].filter(t=>t[0]).map(t=>t.filter(Boolean).join(', ')+', Colombia'))];
  for(let i=0;i<tries.length;i++){
    await geoWait();
    const r=await fetch(`${CFG.nominatim_url||'https://nominatim.openstreetmap.org'}/search?format=json&limit=1&countrycodes=co&accept-language=es&q=${encodeURIComponent(tries[i])}`);
    if(!r.ok) continue;
    const j=await r.json();
    if(j&&j[0]){const p={lat:+j[0].lat,lon:+j[0].lon,q:tries[i],aprox:i>0};cache[key]=p;jset(GEOK,cache);return p;}
  }
  return null;
}
async function osrmRoute(a,b){
  const k=[a.lat,a.lon,b.lat,b.lon].map(x=>x.toFixed(4)).join(',');
  if(ROUTES.has(k)) return ROUTES.get(k);
  const r=await fetch(`${CFG.osrm_url||'https://router.project-osrm.org'}/route/v1/driving/${a.lon},${a.lat};${b.lon},${b.lat}?overview=full&geometries=geojson`);
  if(!r.ok) throw new Error('El servicio de rutas no respondió ('+r.status+').');
  const j=await r.json();
  if(j.code!=='Ok'||!j.routes||!j.routes.length) throw new Error('No se encontró una ruta en carretera entre estos puntos.');
  ROUTES.set(k,j.routes[0]); return j.routes[0];
}
// Leaflet 1.9.4 alojado en el repo (vendor/leaflet): la página no carga código de terceros
function loadLeaflet(){
  if(window.L) return Promise.resolve();
  return new Promise((ok,ko)=>{
    const c=document.createElement('link');c.rel='stylesheet';c.href='vendor/leaflet/leaflet.min.css';document.head.appendChild(c);
    const s=document.createElement('script');s.src='vendor/leaflet/leaflet.min.js';s.onload=ok;s.onerror=()=>ko(new Error('No se pudo cargar el mapa.'));document.head.appendChild(s);
  });
}
/* Mapa base: Calles (OpenStreetMap) o Satélite (Esri World Imagery + carreteras y nombres) */
let BASES=null, BASE='calles';
const TOUCH=matchMedia('(pointer:coarse)').matches;
function initMap(){
  LMAP=L.map('rpMap',{scrollWheelZoom:false,zoomControl:true,tap:true,maxBounds:[[-6,-85],[16.5,-64]],maxBoundsViscosity:.7,minZoom:5}).setView([6.2,-75.5],6);
  const esri='https://server.arcgisonline.com/ArcGIS/rest/services/', ref={referrerPolicy:'strict-origin'};
  BASES={
    calles:L.tileLayer(CFG.tiles_url||'https://tile.openstreetmap.org/{z}/{x}/{y}.png',Object.assign({maxZoom:19,attribution:'© OpenStreetMap · rutas OSRM'},ref)),
    satelite:L.layerGroup([
      L.tileLayer(esri+'World_Imagery/MapServer/tile/{z}/{y}/{x}',Object.assign({maxZoom:19,attribution:'Imágenes © Esri, Maxar, Earthstar Geographics · rutas OSRM'},ref)),
      L.tileLayer(esri+'Reference/World_Transportation/MapServer/tile/{z}/{y}/{x}',Object.assign({maxZoom:19,opacity:.85},ref)),
      L.tileLayer(esri+'Reference/World_Boundaries_and_Places/MapServer/tile/{z}/{y}/{x}',Object.assign({maxZoom:19},ref))])
  };
  BASE=store.get(localStorage,'fl_mapbase')==='satelite'?'satelite':'calles';
  BASES[BASE].addTo(LMAP); markBase();
  LMAP.on('click',()=>{if(TOUCH&&$('rpWrap').classList.contains('locked'))lockMap(false);});
}
function markBase(){document.querySelectorAll('.map-base button').forEach(b=>b.setAttribute('aria-pressed',b.dataset.b===BASE));}
document.querySelector('.map-base').addEventListener('click',e=>{
  const b=e.target.closest('button');if(!b||!LMAP||b.dataset.b===BASE)return;
  LMAP.removeLayer(BASES[BASE]);BASE=b.dataset.b;BASES[BASE].addTo(LMAP);markBase();
  store.set(localStorage,'fl_mapbase',BASE);
});
// En celular el mapa no captura el desplazamiento de la página hasta que se toca
function lockMap(on){
  if(!LMAP) return;
  const lock=on&&TOUCH&&!$('rpWrap').classList.contains('full');
  $('rpWrap').classList.toggle('locked',lock);
  lock?LMAP.dragging.disable():LMAP.dragging.enable();
}
$('rpTouch').onclick=()=>lockMap(false);
$('rpFull').onclick=()=>{
  const w=$('rpWrap'),on=!w.classList.contains('full');
  w.classList.toggle('full',on);document.body.classList.toggle('map-open',on);
  $('rpFull').textContent=on?'✕':'⤢';$('rpFull').setAttribute('aria-label',on?'Cerrar pantalla completa':'Ver mapa en pantalla completa');
  lockMap(!on);
  setTimeout(()=>{if(!LMAP)return;LMAP.invalidateSize();if(LLAY)LMAP.fitBounds(L.featureGroup(LLAY.getLayers()).getBounds(),{padding:[30,30]});},60);
};
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&$('rpWrap').classList.contains('full'))$('rpFull').click();});
function vehSVG(t){
  const ax=(x)=>`<circle cx="${x}" cy="44" r="6" fill="var(--fg)"/><circle cx="${x}" cy="44" r="2.4" fill="var(--surface)"/>`;
  const cab=(x,w=22)=>`<path d="M${x} 40 V20 q0-6 6-6 h${w-10} l${10-2} 12 v14 z" fill="var(--navy)"/><rect x="${x+5}" y="17" width="${w-12}" height="8" rx="1.5" fill="var(--lav)"/>`;
  const box=(x,w,h=26)=>`<rect x="${x}" y="${40-h}" width="${w}" height="${h}" rx="2" fill="var(--green)"/>`;
  const V={
    TRACTOMULA:{w:170,b:box(4,112,28)+`<rect x="4" y="38" width="150" height="4" fill="var(--gray)"/>`+cab(132,30)+ax(22)+ax(37)+ax(52)+ax(134)+ax(147)+ax(160)},
    DOBLETROQUE:{w:120,b:box(4,74,26)+`<rect x="4" y="38" width="100" height="4" fill="var(--gray)"/>`+cab(82,28)+ax(26)+ax(41)+ax(98)},
    SENCILLO:{w:110,b:box(4,64,24)+`<rect x="4" y="38" width="90" height="4" fill="var(--gray)"/>`+cab(72,28)+ax(24)+ax(88)},
    TURBO:{w:90,b:box(4,46,20)+`<rect x="4" y="38" width="72" height="4" fill="var(--gray)"/>`+cab(54,26)+ax(20)+ax(68)}
  }[t]||{w:110,b:box(4,64,24)+cab(72,28)+ax(24)+ax(88)};
  return `<svg viewBox="0 0 ${V.w+4} 52" role="img" aria-label="${esc(t)}">${V.b}</svg>`;
}
// Código DANE de la fila o, si no lo trae, el que esa misma sede/cliente tiene en otras filas
const ocOf=r=>r.oc||NC[norm(r.co)]||'';
const dcOf=r=>r.dc||NC[norm(r.cl)]||NC[norm(r.cd)]||'';
const pairKey=r=>(ocOf(r)||'n:'+r.co)+'>'+(dcOf(r)||'n:'+(r.cl||r.cd||r.d));
function routePanel(rows){
  const m=new Map();
  rows.forEach(r=>{const k=pairKey(r);if(!m.has(k))m.set(k,{k,oc:ocOf(r),o:r.o,co:r.co,dc:dcOf(r),d:r.d,dd:r.cl||r.cd||r.d});});
  RP={rows,pairs:[...m.values()].slice(0,20)};
  if(!RP.pairs.length){$('rp').hidden=true;return;}
  $('rpSel').innerHTML=RP.pairs.map((p,i)=>`<option value="${i}">${esc(p.o)} → ${esc(p.d)}${p.dd&&p.dd!==p.d?' · '+esc(p.dd):''}</option>`).join('');
  $('rpSel').hidden=RP.pairs.length<2;
  $('rp').hidden=false;
  drawRoute(0);
}
$('rpSel').addEventListener('change',e=>drawRoute(+e.target.value));
let drawSeq=0;
async function drawRoute(i){
  const seq=++drawSeq, p=RP.pairs[i], rows=RP.rows.filter(r=>pairKey(r)===p.k);
  const sel=Q.ve&&Q.ve!=='*'?baseVe(Q.ve):baseVe(rows[0].ve), present=new Set(RP.rows.map(r=>baseVe(r.ve)));
  const kmT=(rows.find(r=>baseVe(r.ve)===sel)||rows[0]).km;
  $('rpVeh').innerHTML=`${vehSVG(sel)}<div><span class="note">Tipología seleccionada</span><b>${esc(sel||'—')}</b><span class="note">Factor de tránsito ×${nf.format(factorDe(sel))}</span></div>`;
  $('rpKpis').innerHTML='';$('rpBars').innerHTML='';$('rpMsg').textContent='Ubicando origen y destino…';
  try{
    await loadLeaflet();
    if(!LMAP) initMap();
    lockMap(true);
    setTimeout(()=>LMAP.invalidateSize(),50);
    const a=await geocode(p.oc,p.co||p.o,p.o), b=await geocode(p.dc,p.dd||p.d,p.d);
    if(seq!==drawSeq) return;
    if(!a||!b) throw new Error(`No se pudo ubicar ${!a?'el origen ('+(p.co||p.o)+')':'el destino ('+(p.dd||p.d)+')'} en el mapa: la tarifa no trae código DANE y el nombre no se encontró. Puede agregarlo en data/coordenadas.json.`);
    $('rpMsg').textContent='Calculando ruta…';
    const rt=await osrmRoute(a,b);
    if(seq!==drawSeq) return;
    if(LLAY) LLAY.remove();
    const pts=rt.geometry.coordinates.map(c=>[c[1],c[0]]);
    const casing=L.polyline(pts,{color:'#FFFFFF',weight:9,opacity:.9}), line=L.polyline(pts,{color:'#38AC36',weight:5,opacity:1});
    LLAY=L.layerGroup([casing,line,
      L.circleMarker([a.lat,a.lon],{radius:7,color:'#111F51',fillColor:'#fff',fillOpacity:1,weight:3}).bindTooltip('Origen: '+(p.co||p.o)),
      L.circleMarker([b.lat,b.lon],{radius:7,color:'#111F51',fillColor:'#38AC36',fillOpacity:1,weight:3}).bindTooltip('Destino: '+(p.dd||p.d))]).addTo(LMAP);
    LMAP.fitBounds(line.getBounds(),{padding:[24,24]});
    const km=rt.distance/1000, hAuto=rt.duration/3600, hCarga=hAuto*factorDe(sel), jor=CFG.horas_conduccion_dia||10;
    $('rpKpis').innerHTML=[
      ['Distancia simulada',nf.format(Math.round(km))+' km'],
      ['Distancia en tarifa',kmT!=null?nf.format(kmT)+' km':'—'],
      ['Tiempo en automóvil',hfmt(hAuto)],
      [`Estimado ${sel.toLowerCase()} cargada`,hfmt(hCarga),1],
      ['Velocidad promedio estimada',nf.format(Math.round(km/hCarga))+' km/h'],
      ['Jornadas de conducción',`${Math.max(1,Math.ceil(hCarga/jor))} (${jor} h/día)`]
    ].map(k=>`<div${k[2]?' class="hl"':''}><span>${esc(k[0])}</span><b>${esc(k[1])}</b></div>`).join('');
    const hs=TIPOS.map(t=>({t,h:hAuto*factorDe(t)})), mx=Math.max(...hs.map(x=>x.h));
    $('rpBars').innerHTML=hs.map(x=>`<div class="rb${x.t===sel?' sel':''}${present.has(x.t)?'':' off'}" title="${present.has(x.t)?'':'Sin tarifa en esta consulta'}"><span>${x.t.charAt(0)+x.t.slice(1).toLowerCase()}</span><i style="width:${x.h/mx*100}%"></i><b>${hfmt(x.h)}</b></div>`).join('');
    const notas=[];
    if(a.aprox||b.aprox) notas.push('Ubicación aproximada: se usó la cabecera municipal.');
    if(a.q&&a.q.includes(', Colombia')||b.q&&b.q.includes(', Colombia')) notas.push('Ubicación buscada por nombre (la tarifa no trae código DANE): verifique que el punto sea correcto.');
    if(kmT>0&&Math.abs(km/kmT-1)>.2) notas.push(`La ruta simulada difiere ${nf.format(Math.round(Math.abs(km/kmT-1)*100))} % de la distancia de la tarifa.`);
    notas.push('Simulación de referencia: no considera estado de vías, peajes, paradas ni restricciones de horario.');
    $('rpMsg').textContent=notas.join(' ');
  }catch(err){ if(seq===drawSeq) $('rpMsg').textContent=err.message; }
}

/* ------------------------- Tarifas de mercado RNDC -------------------------
   Archivos que publica Databricks (cifrados) y entrega el Worker: /api/mercado (tarifa actual por
   corredor × grupo × configuración) y /api/mercado/series (evolución mensual, se carga al abrir una gráfica).
   Si aún no están publicados el Worker responde 204 y aquí no se muestra nada.
   ---------------------------------------------------------------------------------- */
let MERC, SERIES;          // undefined: sin cargar · null: no publicado · objeto: datos
const SKMAP=new Map();     // clave de serie → registro de tarifa actual
const MESES=['ene','feb','mar','abr','may','jun','jul','ago','sep','oct','nov','dic'];
const mesTxt=m=>m&&String(m).length===6?MESES[+String(m).slice(4)-1]+'-'+String(m).slice(0,4):(m||'—');
const pct1=x=>x==null?'—':nf.format(Math.round(x*1000)/10)+' %';
const CFGTXT={'3':'Doble troque (3)','3S3':'Tractomula (3S3)','TODAS':'Todas las configuraciones'};
const GRUPOS=['CEMENTO','AGREGADOS','MATERIAS PRIMAS'];
const grpTxt=g=>g.charAt(0)+g.slice(1).toLowerCase();
const serieKey=t=>`${t.LLAVE_OD}|${t.GRUPO_PRODUCTO}|${t.CONFIGURACION}|${t.FUENTE}`;
async function cargarGz(path){
  const r=await api(path);
  if(r.status===204) return null;
  return {j:JSON.parse(await gunzipText(new Uint8Array(await r.arrayBuffer()))),act:r.headers.get('X-Actualizado')||''};
}
async function loadMercado(){
  await loadDane(); await loadCoords();
  try{
    const x=await cargarGz('/api/mercado');
    if(x&&x.j&&Array.isArray(x.j.tarifas)&&x.j.tarifas.length){
      const idx=new Map(), rows=x.j.tarifas.filter(t=>GRUPOS.includes(t.GRUPO_PRODUCTO));
      const porDest=new Map();
      rows.forEach(t=>{idx.set(t.LLAVE_OD+'|'+t.GRUPO_PRODUCTO+'|'+t.CONFIGURACION,t);SKMAP.set(serieKey(t),t);
        const k=t.GRUPO_PRODUCTO+'|'+t.CONFIGURACION+'|'+munDe(t.COD_DESTINO);(porDest.get(k)||porDest.set(k,[]).get(k)).push(t);});
      MERC={gen:x.j.generado||x.act,mes:x.j.mes_vencido,rows,idx,porDest};
    } else MERC=null;
  }catch(e){console.warn('Tarifas de mercado no disponibles:',e.message);MERC=null;}
  NOMB=null;
  $('t-mer').hidden=!(MERC&&CAN[PROF].includes('mer'));
  if(MERC) merInit();
  fillMercado();
}
// Grupo del RNDC para una tarifa de Torre: por familia (fp) si viene; si no, por el producto / la operación
function grupoDe(r){
  const f=norm(r.fp);
  if(f){if(/agreg/.test(f))return 'AGREGADOS';if(/materia/.test(f))return 'MATERIAS PRIMAS';if(/granel|ensac|cement|empac/.test(f))return 'CEMENTO';return null;}
  const m=norm(r.m), op=norm(r.op);
  if(/materia prima/.test(op)) return 'MATERIAS PRIMAS';
  if(/agregad|arena|grava|triturad|balasto/.test(m)) return 'AGREGADOS';
  if(/cemento|granel|empac|ensac|saco|big ?bag/.test(m)) return 'CEMENTO';
  return null;
}
function cfgDe(r){const s=String(r.sc||'').toUpperCase().replace(/\s/g,'');if(s==='3'||s==='3S3')return s;const v=baseVe(r.ve);return v==='TRACTOMULA'?'3S3':v==='DOBLETROQUE'?'3':null;}
// Tarifa de mercado para una tarifa de Torre: mismo destino (o mismo municipio de destino) y origen RNDC
// con el mismo código, en el mismo municipio o a ≤ 5 km (p. ej. Argos Rioclaro ↔ Sonsón en el RNDC).
const cmpArr=(a,b)=>{for(let i=0;i<a.length;i++){if(a[i]!==b[i])return a[i]<b[i]?-1:1;}return 0;};
function mercadoDe(r){
  if(!MERC) return null;
  const o=ocOf(r), pt=ptOrigen(r), d=dcMer(r), g=grupoDe(r);
  if((!o&&!pt)||!d||!g) return null;
  const c=cfgDe(r);
  const buscar=cf=>{
    let best=null;
    for(const t of MERC.porDest.get(g+'|'+cf+'|'+munDe(d))||[]){
      const m=cerca(o,pt,t.COD_ORIGEN,null); if(!m) continue;
      const sc=[m.tipo==='exacto'?0:m.tipo==='cerca'?1:2, t.COD_DESTINO===d?0:1, t.CONFIABLE==='SI'?0:1, -(t.TON_TOTAL||0)];
      if(!best||cmpArr(sc,best.sc)<0) best={t,m,sc};
    }
    return best;
  };
  const b=(c&&buscar(c))||(g==='CEMENTO'&&buscar('TODAS'))||null;
  return b?Object.assign({},b.t,{_m:b.m,_dExacto:b.t.COD_DESTINO===d}):null;
}
// Sin tarifa de terceros y todo con valor pagado 0 = flota propia
const soloPropia=t=>!(t.TARIFA_TON>0)&&(t.PCT_PROPIA==null||t.PCT_PROPIA>=0.999);
const etiquetaMer=t=>t.FUENTE==='FLETES_RNDC_CEMENTO'?'Cemento – todas las configuraciones (histórico tablero RNDC)':`${grpTxt(t.GRUPO_PRODUCTO)} · ${CFGTXT[t.CONFIGURACION]||t.CONFIGURACION}`;
function mkHTML(t,r){
  const m=t._m, via=m&&m.tipo!=='exacto'?`<div class="mk-row note">Corredor RNDC: ${esc(t.ORIGEN)} → ${esc(t.DESTINO)} (${m.tipo==='cerca'?'origen a '+nf.format(Math.round(m.km*10)/10)+' km':'mismo municipio de origen'})</div>`:(t._dExacto===false?`<div class="mk-row note">Corredor RNDC: ${esc(t.ORIGEN)} → ${esc(t.DESTINO)}</div>`:'');
  const head=`<div class="mk-h"><span>Mercado RNDC · ${esc(etiquetaMer(t))}</span>${t.CONFIABLE==='NO'?'<em class="badge" title="Menos de 30 t o menos de 3 viajes de tercero en el mes">Pocos datos</em>':''}</div>${via}`;
  if(soloPropia(t)) return head+`<div class="mk-row"><b>100 % flota propia</b> en este corredor (${esc(mesTxt(t.MES_TARIFA))}): no hubo pagos a terceros con qué calcular una tarifa.</div>`;
  const v=t.VAR_VS_ANTERIOR, ant=t.MESES_ANTIGUEDAD>0?` · <span class="badge">tarifa de hace ${t.MESES_ANTIGUEDAD} ${t.MESES_ANTIGUEDAD===1?'mes':'meses'}</span>`:'';
  let cmp='';
  if(r&&r.fl>0&&/tonelada/i.test(D.unidad||'')){
    const b=baseCmp(r),p=(b.v/t.TARIFA_TON-1)*100;
    cmp=`<div class="mk-row">${b.txt} <b class="${p>0.05?'up':p<-0.05?'down':''}">${difTxt(p)}</b> mercado.</div>`;
  }
  const bar=t.PCT_PROPIA!=null&&t.PCT_TERCERO!=null?`<div class="flota" title="% de toneladas en ${esc(mesTxt(t.MES_TARIFA))}"><i class="p" style="width:${t.PCT_PROPIA*100}%"></i><i class="t" style="width:${t.PCT_TERCERO*100}%"></i></div><div class="flota-l"><span>Flota propia ${pct1(t.PCT_PROPIA)}</span><span>Tercerizada ${pct1(t.PCT_TERCERO)}</span></div>`:'';
  return head+`<div class="mk-v num">${fmt.format(t.TARIFA_TON)} <small>/ t</small></div>
    <div class="mk-row"><span>Mes de referencia: <b>${esc(mesTxt(t.MES_TARIFA))}</b>${ant}</span>
      ${v!=null?`<span>Vs. anterior: <b class="${v>0?'up':v<0?'down':''}">${v>0?'▲':v<0?'▼':''} ${pct1(Math.abs(v))}</b></span>`:''}
      ${t.TARIFA_PROM_3M!=null?`<span>Prom. 3 meses: <b>${fmt.format(t.TARIFA_PROM_3M)}</b></span>`:''}
      ${t.VIAJES_TERCERO!=null?`<span>${nf.format(t.VIAJES_TERCERO)} viajes de tercero · ${nf.format(t.EMPRESAS_TERCERO||0)} empresas</span>`:''}</div>
    ${cmp}${bar}<button type="button" class="lnk" data-sk="${esc(serieKey(t))}">Ver evolución mensual</button>`;
}
function fillMercado(){
  document.querySelectorAll('.mk[data-ri]:not(.cp)').forEach(el=>{
    const r=RES[+el.dataset.ri], t=r&&mercadoDe(r);
    el.hidden=!t; el.innerHTML=t?mkHTML(t,r):'';
  });
}
/* Pestaña Mercado: consulta de cualquier corredor */
let merListo=false;
function merInit(){
  if(merListo) return; merListo=true;
  const os=new Set(), ds=new Set();
  MERC.rows.forEach(t=>{os.add(t.ORIGEN);ds.add(t.DESTINO);});
  const opts=s=>[...s].filter(Boolean).sort((a,b)=>a.localeCompare(b,'es')).map(x=>`<option value="${esc(x)}">`).join('');
  $('m-ol').innerHTML=opts(os);$('m-dl').innerHTML=opts(ds);
  $('m-g').innerHTML='<option value="">Grupo: todos</option>'+GRUPOS.map(g=>`<option value="${g}">${grpTxt(g)}</option>`).join('');
  $('merNote').textContent=`${nf.format(MERC.rows.length)} tarifas · mes vencido ${mesTxt(MERC.mes)}`;
  $('merGen').textContent=MERC.gen?new Date(MERC.gen).toLocaleString('es-CO',{dateStyle:'medium',timeStyle:'short'}):'—';
  ['m-o','m-d'].forEach(id=>$(id).oninput=merRender);
  ['m-g','m-c','m-conf'].forEach(id=>$(id).onchange=merRender);
}
function merRender(){
  if(!MERC){$('merList').innerHTML='<p class="note">Las tarifas de mercado aún no están publicadas.</p>';return;}
  const o=norm($('m-o').value), d=norm($('m-d').value), g=$('m-g').value, c=$('m-c').value, conf=$('m-conf').checked;
  const rows=MERC.rows.filter(t=>(!o||norm(t.ORIGEN).includes(o))&&(!d||norm(t.DESTINO).includes(d))&&(!g||t.GRUPO_PRODUCTO===g)
    &&(!c||t.CONFIGURACION===c||t.CONFIGURACION==='TODAS')&&(!conf||t.CONFIABLE==='SI'))
    .sort((a,b)=>(o||d)?a.ORIGEN.localeCompare(b.ORIGEN,'es')||a.DESTINO.localeCompare(b.DESTINO,'es')||a.GRUPO_PRODUCTO.localeCompare(b.GRUPO_PRODUCTO):(b.TON_TOTAL||0)-(a.TON_TOTAL||0));
  $('merList').innerHTML=rows.slice(0,60).map(t=>`<div class="panel mer-card"><div class="mer-od"><b>${esc(t.ORIGEN)}</b> → <b>${esc(t.DESTINO)}</b></div><div class="mk">${mkHTML(t,null)}</div></div>`).join('')||'<p class="note">No hay tarifas de mercado con esos filtros.</p>';
  $('merInfo').textContent=rows.length?`${o||d?'':'Corredores con más toneladas. '}Mostrando ${nf.format(Math.min(60,rows.length))} de ${nf.format(rows.length)}${rows.length>60?' · use los filtros para acotar':''}.`:'';
}
/* Gráfica de evolución (SVG, sin librerías). Los meses sin dato no se interpolan; los no confiables van atenuados. */
document.addEventListener('click',e=>{const b=e.target.closest('button[data-sk]');if(b)openChart(b.dataset.sk);});
$('chX').onclick=()=>$('chDlg').close();
async function openChart(sk){
  const t=SKMAP.get(sk); if(!t) return;
  $('chT').textContent=`${t.ORIGEN} → ${t.DESTINO}`;$('chSub').textContent=etiquetaMer(t);
  $('chSvg').innerHTML='<p class="note">Cargando serie…</p>';$('chLeg').innerHTML='';
  if(!$('chDlg').open) $('chDlg').showModal();
  track('mercado',{o:t.ORIGEN,d:t.DESTINO,gp:t.GRUPO_PRODUCTO,cf:t.CONFIGURACION});
  if(SERIES===undefined){try{const x=await cargarGz('/api/mercado/series');SERIES=x&&x.j&&x.j.series||null;}catch(e){SERIES=null;}}
  const ss=[];
  if(SERIES&&SERIES[sk]) ss.push({n:etiquetaMer(t),c:'var(--green)',p:SERIES[sk]});
  const hk=`${t.LLAVE_OD}|CEMENTO|TODAS|FLETES_RNDC_CEMENTO`;
  if(t.GRUPO_PRODUCTO==='CEMENTO'&&hk!==sk&&SERIES&&SERIES[hk]) ss.push({n:'Cemento – todas las configuraciones (histórico tablero RNDC)',c:'var(--lav)',p:SERIES[hk]});
  if(!ss.length){$('chSvg').innerHTML='<p class="note">No hay serie mensual publicada para este corredor.</p>';return;}
  $('chSvg').innerHTML=lineChart(ss);
  $('chLeg').innerHTML=ss.map(s=>`<span><i style="background:${s.c}"></i>${esc(s.n)}</span>`).join('')+'<span><i class="hollow"></i>Mes con pocos datos</span>';
}
function lineChart(ss){
  const mi=m=>+String(m).slice(0,4)*12+(+String(m).slice(4)-1);
  const all=ss.flatMap(s=>s.p), xs=all.map(p=>mi(p[0])), ys=all.map(p=>p[1]);
  const x0=Math.min(...xs), x1=Math.max(...xs,x0+1), lo=Math.min(...ys), hi=Math.max(...ys), pad=(hi-lo)*.12||hi*.1||1;
  const y0=Math.max(0,lo-pad), y1=hi+pad, W=760, H=280, L0=78, R0=30, T0=12, B0=34;
  const X=m=>L0+(mi(m)-x0)/(x1-x0)*(W-L0-R0), Y=v=>T0+(1-(v-y0)/(y1-y0))*(H-T0-B0);
  let g='';
  for(let i=0;i<=4;i++){const v=y0+(y1-y0)*i/4,y=Y(v);g+=`<line x1="${L0}" x2="${W-R0}" y1="${y}" y2="${y}" stroke="var(--line)"/><text x="${L0-8}" y="${y+4}" text-anchor="end">${esc(fmt.format(Math.round(v)))}</text>`;}
  const paso=Math.max(1,Math.ceil((x1-x0+1)/10));
  for(let k=x0;k<=x1;k+=paso){const m=String(Math.floor(k/12))+String(k%12+1).padStart(2,'0');g+=`<text x="${X(m)}" y="${H-10}" text-anchor="middle">${esc(mesTxt(m))}</text>`;}
  [...ss].reverse().forEach(s=>{          // la serie principal se dibuja de última (encima)
    const p=[...s.p].sort((a,b)=>mi(a[0])-mi(b[0]));
    let d='';p.forEach((q,i)=>{const cont=i>0&&mi(q[0])-mi(p[i-1][0])===1;d+=`${cont?'L':'M'}${X(q[0]).toFixed(1)} ${Y(q[1]).toFixed(1)} `;});
    g+=`<path d="${d}" fill="none" stroke="${s.c}" stroke-width="2.5"/>`;
    p.forEach(q=>{g+=`<circle cx="${X(q[0]).toFixed(1)}" cy="${Y(q[1]).toFixed(1)}" r="4" fill="${q[2]?s.c:'var(--surface)'}" stroke="${s.c}" stroke-width="2"${q[2]?'':' opacity=".7"'}><title>${esc(mesTxt(q[0]))}: ${esc(fmt.format(q[1]))} / t${q[2]?'':' (pocos datos)'}</title></circle>`;});
  });
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Evolución mensual de la tarifa de mercado">${g}</svg>`;
}

/* ------------------------- Competencia (fletes por cementera) -------------------------
   Archivo data/competencia.enc.json (lo publica Databricks desde FLETES RNDC; sin Argos), entregado por
   /api/competencia. Flete ponderado por toneladas, por mes × planta × destino. Sin configuración 3/3S3.
   ---------------------------------------------------------------------------------- */
let COMP;                  // undefined: sin cargar · null: no publicado · objeto: datos
const PALETA=['#38AC36','#4C7BD9','#E0A100','#D9534F','#9B6FD1','#20A3A3','#8E8D8D'];
async function loadCompetencia(){
  await loadDane(); await loadCoords();
  try{
    const x=await cargarGz('/api/competencia');
    if(x&&x.j&&Array.isArray(x.j.filas)&&x.j.filas.length){
      const pl=x.j.plantas.map((p,i)=>Object.assign({i,pt:p.lat!=null&&p.lng!=null?{lat:p.lat,lon:p.lng}:null},p));
      const filas=x.j.filas.map(f=>({mes:f[0],pl:pl[f[1]],d:f[2],f:f[3],t:f[4]}));
      const porDest=new Map(); filas.forEach(f=>{const k=munDe(f.d);(porDest.get(k)||porDest.set(k,[]).get(k)).push(f);});
      const meses=[...new Set(filas.map(f=>f.mes))].sort();
      COMP={gen:x.j.generado||x.act,mes:x.j.mes_vencido||meses[meses.length-1],pl,filas,porDest,dest:x.j.destinos||{},meses};
    } else COMP=null;
  }catch(e){console.warn('Fletes de competencia no disponibles:',e.message);COMP=null;}
  NOMB=null;
  $('t-com').hidden=!(COMP&&CAN[PROF].includes('com'));
  if(COMP) comInit();
  fillCompetencia();
}
const ponderado=fs=>{let v=0,t=0;fs.forEach(f=>{v+=f.f*f.t;t+=f.t;});return t?v/t:null;};
const mesAtras=(m,n)=>{let y=+m.slice(0,4),k=+m.slice(4)-1-n;while(k<0){k+=12;y--;}return String(y)+String(k+1).padStart(2,'0');};
// Competencia para una tarifa de Torre: plantas cercanas al origen (≤ 5 km o mismo municipio) hacia el mismo municipio de destino
function competenciaDe(r){
  if(!COMP) return null;
  const o=ocOf(r), d=dcMer(r); if(!d) return null;
  const pt=ptOrigen(r), desde=mesAtras(COMP.mes,11);
  const plOk=new Map();
  const fs=(COMP.porDest.get(munDe(d))||[]).filter(f=>{
    if(f.mes<desde) return false;
    if(!plOk.has(f.pl)) plOk.set(f.pl,(o||pt)?cerca(o,pt,f.pl.o,f.pl.pt):null);
    return !!plOk.get(f.pl);
  });
  if(!fs.length) return null;
  const g=new Map(); fs.forEach(f=>{const k=f.pl.p;(g.get(k)||g.set(k,[]).get(k)).push(f);});
  const items=[...g.entries()].map(([p,l])=>{
    const ult=l.reduce((a,f)=>f.mes>a?f.mes:a,''), ul=l.filter(f=>f.mes===ult);
    return {p,c:l[0].pl.c,m:plOk.get(l[0].pl),ult,f:ponderado(ul),f12:ponderado(l),t:l.reduce((a,f)=>a+f.t,0)};
  }).sort((a,b)=>b.t-a.t);
  return {items,dn:COMP.dest[d]||(fs[0]&&COMP.dest[fs[0].d])||''};
}
function cpHTML(x,r){
  const rows=x.items.slice(0,6).map(i=>{
    const p=r&&r.fl>0&&i.f?(baseCmp(r).v/i.f-1)*100:null;
    return `<tr><td><b>${esc(i.c)}</b><div class="note">${esc(i.p)}${i.m&&i.m.tipo==='cerca'?' · a '+nf.format(Math.round(i.m.km*10)/10)+' km':i.m&&i.m.tipo==='municipio'?' · mismo municipio':''}</div></td>
      <td class="r num">${i.f?fmt.format(Math.round(i.f)):'—'}<div class="note">${esc(mesTxt(i.ult))}</div></td>
      <td class="r num">${i.f12?fmt.format(Math.round(i.f12)):'—'}</td>
      <td class="r">${p==null?'—':`<b class="${p>0.05?'up':p<-0.05?'down':''}">${p>0?'+':''}${nf.format(Math.round(p*10)/10)} %</b>`}</td></tr>`;}).join('');
  return `<div class="mk-h"><span>Competencia hacia ${esc(x.dn||'este destino')} · plantas cercanas al origen</span></div>
    <div class="tbl cp-tbl"><table><thead><tr><th>Cementera · planta</th><th class="r">Último flete</th><th class="r">Prom. 12 m</th><th class="r">${r&&r.fl>0?baseCmp(r).col:'Esta tarifa vs.'}</th></tr></thead><tbody>${rows}</tbody></table></div>
    <button type="button" class="lnk" data-com="${esc(JSON.stringify({o:'',d:x.dn}))}">Ver todas las cementeras hacia ${esc(x.dn||'este destino')}</button>`;
}
function fillCompetencia(){
  document.querySelectorAll('.cp[data-ri]').forEach(el=>{
    const r=RES[+el.dataset.ri], x=r&&competenciaDe(r);
    el.hidden=!x; el.innerHTML=x?cpHTML(x,r):'';
  });
}
document.addEventListener('click',e=>{
  const b=e.target.closest('button[data-com]'); if(!b) return;
  let q={};try{q=JSON.parse(b.dataset.com);}catch(err){}
  show('com'); $('c-o').value=q.o||''; $('c-d').value=q.d||''; $('c-c').value=''; comRender();
  track('competencia',{o:q.o,d:q.d});
});
/* Pestaña Competencia */
let comListo=false;
function comInit(){
  if(comListo) return; comListo=true;
  const opts=a=>[...new Set(a)].filter(Boolean).sort((x,y)=>x.localeCompare(y,'es')).map(x=>`<option value="${esc(x)}">`).join('');
  $('c-ol').innerHTML=opts(COMP.pl.map(p=>p.p).concat(COMP.pl.map(p=>p.on)));
  $('c-dl').innerHTML=opts(Object.values(COMP.dest));
  $('c-c').innerHTML='<option value="">Cementera: todas</option>'+[...new Set(COMP.pl.map(p=>p.c))].sort().map(c=>`<option>${esc(c)}</option>`).join('');
  $('comNote').textContent=`${COMP.pl.length} plantas · ${[...new Set(COMP.pl.map(p=>p.c))].length} cementeras · hasta ${mesTxt(COMP.mes)}`;
  $('comGen').textContent=COMP.gen?new Date(COMP.gen).toLocaleString('es-CO',{dateStyle:'medium',timeStyle:'short'}):'—';
  ['c-o','c-d'].forEach(id=>$(id).oninput=comRender);
  ['c-c','c-p'].forEach(id=>$(id).onchange=comRender);
}
function comFiltrar(){
  const o=norm($('c-o').value), d=norm($('c-d').value), c=$('c-c').value, n=+$('c-p').value;
  const desde=n?mesAtras(COMP.mes,n-1):'000000';
  return COMP.filas.filter(f=>f.mes>=desde&&(!c||f.pl.c===c)&&(!o||norm(f.pl.p).includes(o)||norm(f.pl.on).includes(o))&&(!d||norm(COMP.dest[f.d]||'').includes(d)));
}
function comRender(){
  if(!COMP){$('comBody').innerHTML='<p class="note">Los fletes de la competencia aún no están publicados.</p>';return;}
  const fs=comFiltrar();
  if(!fs.length){$('comKpis').innerHTML='';$('comLine').innerHTML='';$('comBars').innerHTML='';$('comTab').innerHTML='<tr><td colspan="6">No hay fletes con esos filtros.</td></tr>';$('comInfo').textContent='';return;}
  // Por cementera
  const porC=new Map(); fs.forEach(f=>{(porC.get(f.pl.c)||porC.set(f.pl.c,[]).get(f.pl.c)).push(f);});
  const ces=[...porC.entries()].map(([c,l])=>({c,l,t:l.reduce((a,f)=>a+f.t,0)})).sort((a,b)=>b.t-a.t);
  const tTot=ces.reduce((a,x)=>a+x.t,0), ult=fs.reduce((a,f)=>f.mes>a?f.mes:a,'');
  $('comKpis').innerHTML=[
    ['Flete ponderado',fmt.format(Math.round(ponderado(fs)))+' / t','en el periodo'],
    ['Flete último mes',fmt.format(Math.round(ponderado(fs.filter(f=>f.mes===ult))))+' / t',mesTxt(ult)],
    ['Toneladas',nf.format(Math.round(tTot)),'en el periodo'],
    ['Cementeras',ces.length,`${new Set(fs.map(f=>f.pl.p)).size} plantas`]
  ].map(k=>`<div class="kpi"><span>${k[0]}</span><b>${esc(String(k[1]))}</b><small>${esc(k[2])}</small></div>`).join('');
  // Evolución mensual del flete ponderado por cementera (las 6 con más toneladas)
  const ss=ces.slice(0,6).map((x,i)=>{
    const pm=new Map(); x.l.forEach(f=>{(pm.get(f.mes)||pm.set(f.mes,[]).get(f.mes)).push(f);});
    return {n:x.c,c:PALETA[i],p:[...pm.entries()].map(([m,l])=>[m,Math.round(ponderado(l)),1])};
  });
  $('comLine').innerHTML=lineChart(ss)+`<div class="ch-leg">${ss.map(s=>`<span><i style="background:${s.c}"></i>${esc(s.n)}</span>`).join('')}</div>`;
  // Participación en toneladas y flete del periodo
  const mx=Math.max(...ces.map(x=>x.t));
  $('comBars').innerHTML=ces.slice(0,10).map((x,i)=>`<div class="cb"><span title="${esc(x.c)}">${esc(x.c)}</span><i style="width:${x.t/mx*100}%;background:${PALETA[Math.min(i,6)]}"></i><b>${nf.format(Math.round(x.t/tTot*1000)/10)} %</b><em>${fmt.format(Math.round(ponderado(x.l)))}</em></div>`).join('');
  // Detalle planta → destino
  const g=new Map(); fs.forEach(f=>{const k=f.pl.p+'|'+f.d;(g.get(k)||g.set(k,[]).get(k)).push(f);});
  const det=[...g.values()].map(l=>{
    const ms=[...new Set(l.map(f=>f.mes))].sort(), u=ms[ms.length-1], a=ms[ms.length-2];
    const fu=ponderado(l.filter(f=>f.mes===u)), fa=a?ponderado(l.filter(f=>f.mes===a)):null;
    return {c:l[0].pl.c,p:l[0].pl.p,d:COMP.dest[l[0].d]||l[0].d,u,fu,v:fa?fu/fa-1:null,t:l.reduce((s,f)=>s+f.t,0)};
  }).sort((a,b)=>b.t-a.t);
  $('comTab').innerHTML=det.slice(0,100).map(x=>`<tr><td>${esc(x.c)}</td><td>${esc(x.p)}</td><td>${esc(x.d)}</td><td class="r num">${fmt.format(Math.round(x.fu))}<div class="note">${esc(mesTxt(x.u))}</div></td><td class="r">${x.v==null?'—':`<b class="${x.v>0?'up':x.v<0?'down':''}">${x.v>0?'▲':x.v<0?'▼':''} ${pct1(Math.abs(x.v))}</b>`}</td><td class="r num">${nf.format(Math.round(x.t))}</td></tr>`).join('');
  $('comInfo').textContent=`${nf.format(det.length)} corredores planta → destino${det.length>100?' · mostrando los 100 con más toneladas':''}.`;
}

/* ------------------------- Navegación ------------------------- */
function show(v){
  if(!CAN[PROF].includes(v)) v=CAN[PROF][0];
  const view=v==='log'||v==='gen'?'chat':v;
  ['chat','mer','com','tab','bi','usr'].forEach(x=>$('v-'+x).hidden=x!==view);
  VIEWS.forEach(x=>$('t-'+x).setAttribute('aria-selected',x===v));
  if(view==='chat'&&v!==MOD) setMod(v);
  if(v==='tab') renderTab();
  if(v==='mer') merRender();
  if(v==='com') comRender();
  if(v==='bi') (EV?biRender():biLoad());
  if(v==='usr') usrLoad();
}

/* ------------------------- Usuarios (administrador · Auth0 vía Worker) ------------------------- */
let USRS=null;
const PERF_EDIT=['Consulta','Profesional'];
const jsonOpt=(method,body)=>({method,headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
const fdate=t=>t?new Date(t).toLocaleString('es-CO',{day:'2-digit',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit'}):'Nunca';
function umsg(err,ok){$('umsg').textContent=err||'';$('uok').textContent=ok||'';}
async function usrLoad(keepMsg){
  if(keepMsg!==true) umsg();
  $('usrInfo').textContent='Cargando…';
  try{USRS=(await (await api('/api/usuarios')).json()).usuarios||[];usrRender();}
  catch(e){$('usrInfo').textContent='';umsg('No se pudo cargar la lista: '+e.message);}
}
function usrRender(){
  if(!USRS) return;
  const q=norm($('u-q').value);
  const rows=USRS.filter(x=>!q||norm(x.email+' '+x.nombre+' '+x.perfil).includes(q))
    .sort((a,b)=>(a.perfil==='Administrador'?-1:0)-(b.perfil==='Administrador'?-1:0)||a.email.localeCompare(b.email));
  $('usrBody').innerHTML=rows.map(x=>{
    const admin=x.perfil==='Administrador', yo=x.email===USER;
    const est=x.bloqueado?'<span class="tag off">Bloqueado</span>':!x.perfil?'<span class="tag new">Sin perfil</span>':'<span class="tag on">Activo</span>';
    const perf=admin?`<b>Administrador</b>`:`<select class="inp" data-a="perfil" data-id="${esc(x.id)}" style="padding:4px 6px;font-size:13px">${(x.perfil?[]:['']).concat(PERF_EDIT).map(p=>`<option${p===x.perfil?' selected':''} value="${p}">${p||'(sin perfil)'}</option>`).join('')}</select>`;
    const acts=admin||yo?'<span class="note">Se gestiona en Auth0</span>':
      `<button type="button" data-a="nombre" data-id="${esc(x.id)}">Nombre</button><button type="button" data-a="bloq" data-id="${esc(x.id)}">${x.bloqueado?'Desbloquear':'Bloquear'}</button><button type="button" class="del" data-a="del" data-id="${esc(x.id)}">Eliminar</button>`;
    return `<tr><td class="mono">${esc(x.email)}</td><td>${esc(x.nombre||'—')}</td><td>${perf}</td><td>${est}</td><td>${esc(fdate(x.ultimo))}</td><td><div class="acts">${acts}</div></td></tr>`;
  }).join('')||'<tr><td colspan="6">Sin personas.</td></tr>';
  const act=USRS.filter(x=>!x.bloqueado&&x.perfil);
  $('usrInfo').textContent=`${act.length} activas · ${act.filter(x=>x.perfil==='Administrador').length} administrador · ${act.filter(x=>x.perfil==='Profesional').length} profesionales · ${act.filter(x=>x.perfil==='Consulta').length} consulta · ${USRS.filter(x=>x.bloqueado).length} bloqueadas · ${USRS.filter(x=>!x.perfil).length} sin perfil`;
}
const perfDesc=()=>$('perfDesc').textContent=PERFILES[$('a-p').value];
$('a-p').onchange=perfDesc;perfDesc();
$('u-q').oninput=usrRender;
$('u-ref').onclick=usrLoad;
$('addForm').addEventListener('submit',async e=>{
  e.preventDefault();umsg();$('a-go').disabled=true;
  try{
    const r=await (await api('/api/usuarios',jsonOpt('POST',{email:$('a-e').value,nombre:$('a-n').value,perfil:$('a-p').value}))).json();
    $('addForm').reset();perfDesc();
    umsg('',`${r.existia?'Actualizado':'Agregado'}: ${r.email} (${r.perfil}). Ya puede ingresar con su correo.`);
    await usrLoad(true);
  }catch(err){umsg(err.message);}finally{$('a-go').disabled=false;}
});
$('usrBody').addEventListener('change',async e=>{
  const s=e.target.closest('select[data-a="perfil"]');if(!s||!s.value)return;
  const x=USRS.find(u=>u.id===s.dataset.id);umsg();s.disabled=true;
  try{await api('/api/usuarios/'+encodeURIComponent(x.id),jsonOpt('PATCH',{perfil:s.value}));x.perfil=s.value;umsg('',`Perfil de ${x.email}: ${s.value}.`);usrRender();}
  catch(err){umsg(err.message);usrRender();}
});
$('usrBody').addEventListener('click',async e=>{
  const b=e.target.closest('button[data-a]');if(!b)return;
  const x=USRS.find(u=>u.id===b.dataset.id);if(!x)return;umsg();
  try{
    if(b.dataset.a==='nombre'){
      const r=await modal('Cambiar nombre',`<label class="f">Nombre<input class="inp" name="n" value="${esc(x.nombre)}" required></label>`,'Guardar');
      if(!r)return; await api('/api/usuarios/'+encodeURIComponent(x.id),jsonOpt('PATCH',{nombre:r.n}));x.nombre=r.n.trim();umsg('','Nombre actualizado.');
    }else if(b.dataset.a==='bloq'){
      const nuevo=!x.bloqueado;
      if(!await modal(nuevo?'Bloquear persona':'Desbloquear persona',`<p style="margin:0"><b>${esc(x.email)}</b> ${nuevo?'no podrá ingresar. Su sesión actual vence en máximo 1 hora.':'podrá volver a ingresar.'}</p>`,nuevo?'Bloquear':'Desbloquear'))return;
      await api('/api/usuarios/'+encodeURIComponent(x.id),jsonOpt('PATCH',{bloqueado:nuevo}));x.bloqueado=nuevo;umsg('',`${x.email} ${nuevo?'bloqueado':'desbloqueado'}.`);
    }else if(b.dataset.a==='del'){
      if(!await modal('Eliminar persona',`<p style="margin:0">Se elimina <b>${esc(x.email)}</b> de Auth0 y pierde el acceso. No se puede deshacer; para volver a darle acceso hay que agregarla de nuevo.</p>`,'Eliminar'))return;
      await api('/api/usuarios/'+encodeURIComponent(x.id),{method:'DELETE'});USRS=USRS.filter(u=>u!==x);umsg('',`${x.email} eliminado.`);
    }
    usrRender();
  }catch(err){umsg(err.message);}
});
/* Carga masiva: texto pegado desde Excel (tabulador), o separado por ; o , */
function bulkRows(){
  const def=$('bulkPerf').value,out=[],bad=[],seen=new Set();
  $('bulkTxt').value.split(/\r?\n/).map(l=>l.trim()).filter(Boolean).forEach((l,i)=>{
    const c=l.split(/\t|;|,/).map(s=>s.trim());
    if(i===0&&/correo|email|mail/i.test(c[0]||'')) return;   // encabezado
    const email=(c[0]||'').toLowerCase(), nombre=c[1]||'', p=norm(c[2]||'');
    const perfil=/profes/.test(p)?'Profesional':/consult/.test(p)?'Consulta':def;
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)){bad.push(l);return;}
    if(seen.has(email)) return; seen.add(email);
    out.push({email,nombre,perfil});
  });
  return {out,bad};
}
function bulkPreview(){
  const b=bulkRows();
  $('bulkPrev').innerHTML=b.out.length||b.bad.length?`<b>${b.out.length}</b> personas listas`+(b.bad.length?` · ${b.bad.length} líneas sin correo válido (se omiten)`:'')+(b.out.length?`<br>Ej.: ${b.out.slice(0,3).map(x=>esc(x.email)+' ('+x.perfil+')').join(', ')}`:''):'';
  $('bulkGo').disabled=!b.out.length;
}
$('bulkTxt').oninput=bulkPreview;$('bulkPerf').onchange=bulkPreview;
$('bulkGo').onclick=async()=>{
  const b=bulkRows();if(!b.out.length)return;
  if(!await modal('Carga masiva',`<p style="margin:0">Se darán acceso a <b>${b.out.length}</b> personas en Auth0. Las que ya existan se actualizan con el nombre y perfil indicados.</p><p class="note" style="margin:0">No cierre la página mientras termina.</p>`,'Crear accesos'))return;
  $('bulkGo').disabled=true;$('bulkBar').hidden=false;$('bulkMsg').textContent='';umsg();
  const bar=$('bulkBar').firstElementChild,fallas=[];let ok=0;
  for(let i=0;i<b.out.length;i++){
    const x=b.out[i];
    for(let intento=0;intento<3;intento++){
      try{await api('/api/usuarios',jsonOpt('POST',x));ok++;break;}
      catch(err){if(err.status===429&&intento<2){await new Promise(r=>setTimeout(r,3000));continue;}fallas.push(`${x.email}: ${err.message}`);break;}
    }
    bar.style.width=((i+1)/b.out.length*100)+'%';$('bulkPrev').textContent=`Procesando ${i+1} de ${b.out.length}…`;
    await new Promise(r=>setTimeout(r,400));      // respeta el límite de la API de Auth0
  }
  $('bulkBar').hidden=true;bar.style.width='0';
  $('bulkPrev').innerHTML=`✔ ${ok} accesos creados o actualizados.`;
  $('bulkMsg').innerHTML=fallas.length?`No se pudieron procesar ${fallas.length}:<br>`+fallas.map(esc).join('<br>'):'';
  if(!fallas.length) $('bulkTxt').value='';
  $('bulkGo').disabled=false;await usrLoad(true);
};
$('u-csv').onclick=()=>download('personas_fletes.csv',['correo;nombre;perfil;estado;ultimo_ingreso;ingresos'].concat((USRS||[]).map(x=>[x.email,x.nombre,x.perfil,x.bloqueado?'Bloqueado':x.perfil?'Activo':'Sin perfil',x.ultimo||'',x.ingresos].map(v=>`"${String(v).replace(/"/g,'""')}"`).join(';'))).join('\r\n'));
document.querySelector('nav.tabs').addEventListener('click',e=>{const b=e.target.closest('button');if(b)show(b.dataset.v);});
function start(){
  $('login').hidden=true;$('app').hidden=false;
  $('whoName').innerHTML=`${esc(NAME)} <span class="pill">${esc(PROF)}</span>`;
  VIEWS.forEach(x=>$('t-'+x).hidden=!CAN[PROF].includes(x));
  $('t-mer').hidden=true;$('t-com').hidden=true;   // aparecen solo si Databricks ya publicó esos datos
  build();initTab();MOD='';show(CAN[PROF][0]);
  loadMercado();loadCompetencia();
}

init();
