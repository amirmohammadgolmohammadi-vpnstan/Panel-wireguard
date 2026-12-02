// vpnstan - Cloudflare Worker: WARP WireGuard config panel (no password)

// ====== Endpointها ======
// سرور وایرگارد خودت در هر کشور؟ اینجا اضافه کن، مثل:  "Germany": "1.2.3.4:51820",
const COUNTRY_ENDPOINTS = {
  // "Germany": "1.2.3.4:51820",
};
// Endpointهای رسمی WARP (anycast؛ کشور خروجی رو خود کلودفلر تعیین می‌کنه)
const WARP_ENDPOINTS = {
  "Auto (پیش‌فرض WARP)": "engage.cloudflareclient.com:2408",
  "WARP 162.159.192.1": "162.159.192.1:2408",
  "WARP 162.159.193.1": "162.159.193.1:2408",
  "WARP 162.159.195.1": "162.159.195.1:2408",
  "WARP 188.114.96.1": "188.114.96.1:2408",
  "WARP 188.114.97.1": "188.114.97.1:2408",
  "WARP 188.114.98.1": "188.114.98.1:2408",
  "WARP 188.114.99.1": "188.114.99.1:2408",
  "WARP IPv6": "[2606:4700:d0::a29f:c001]:2408",
};
// Endpointهای اضافه (پورت پیش‌فرض 2408؛ اگه پورت دیگه‌ای داره همین‌جا عوضش کن)
const EXTRA_ENDPOINTS = {
  "217.23.3.76": "217.23.3.76:2408",
};
const PROFILES = {
  universal: { mtu: 1280, ka: 25, dns: "1.1.1.1, 1.0.0.1" },
  gaming:    { mtu: 1280, ka: 15, dns: "1.1.1.1" },
  browsing:  { mtu: 1280, ka: 25, dns: "1.1.1.1, 1.0.0.1, 2606:4700:4700::1111" },
};

// ====== X25519 (ساخت کلید) ======
const P = (1n << 255n) - 19n;
const mod = (a) => ((a % P) + P) % P;
function pow(b, e) {
  let r = 1n; b = mod(b);
  while (e > 0n) { if (e & 1n) r = mod(r * b); b = mod(b * b); e >>= 1n; }
  return r;
}
function x25519(kBytes, uBig) {
  const k = Uint8Array.from(kBytes);
  k[0] &= 248; k[31] &= 127; k[31] |= 64;
  let kn = 0n;
  for (let i = 31; i >= 0; i--) kn = (kn << 8n) | BigInt(k[i]);
  const x1 = uBig;
  let x2 = 1n, z2 = 0n, x3 = uBig, z3 = 1n, swap = 0n;
  for (let t = 254n; t >= 0n; t--) {
    const kt = (kn >> t) & 1n;
    swap ^= kt;
    if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
    swap = kt;
    const A = mod(x2 + z2), AA = mod(A * A);
    const B = mod(x2 - z2), BB = mod(B * B);
    const E = mod(AA - BB);
    const C = mod(x3 + z3), D = mod(x3 - z3);
    const DA = mod(D * A), CB = mod(C * B);
    x3 = mod((DA + CB) ** 2n);
    z3 = mod(x1 * mod((DA - CB) ** 2n));
    x2 = mod(AA * BB);
    z2 = mod(E * (AA + 121665n * E));
  }
  if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
  const out = mod(x2 * pow(z2, P - 2n));
  const res = new Uint8Array(32);
  let v = out;
  for (let i = 0; i < 32; i++) { res[i] = Number(v & 255n); v >>= 8n; }
  return res;
}
const b64 = (u8) => btoa(String.fromCharCode(...u8));
function genKeys() {
  const priv = crypto.getRandomValues(new Uint8Array(32));
  priv[0] &= 248; priv[31] &= 127; priv[31] |= 64;
  return { priv: b64(priv), pub: b64(x25519(priv, 9n)) };
}

// ====== WARP ======
function splitEndpoint(ep) {
  const i = ep.lastIndexOf(":");
  return { host: ep.slice(0, i), port: ep.slice(i + 1) };
}

const b64url = (str) => btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64url = (t) => atob(t.replace(/-/g, "+").replace(/_/g, "/"));

function buildUri(o) {
  const { host, port } = splitEndpoint(o.e);
  return "wireguard://" + encodeURIComponent(o.k) + "@" + host + ":" + port +
    "?address=" + encodeURIComponent(o.a + "/32," + o.b + "/128") +
    "&publickey=" + encodeURIComponent(o.p) +
    "&mtu=" + o.m + "&reserved=" + o.r + "#vpnstan";
}

function subResponse(token) {
  let o;
  try { o = JSON.parse(unb64url(token)); } catch { return new Response("Invalid subscription", { status: 400 }); }
  const now = Math.floor(Date.now() / 1000);
  const expired = o.x > 0 && now > o.x;
  const info = ["upload=0", "download=0"];
  if (o.t > 0) info.push("total=" + o.t);
  if (o.x > 0) info.push("expire=" + o.x);
  return new Response(expired ? "" : btoa(buildUri(o)), {
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Subscription-Userinfo": info.join("; "),
      "Profile-Title": "vpnstan",
      "Profile-Update-Interval": "12",
      "Content-Disposition": 'attachment; filename="vpnstan"',
      "Cache-Control": "no-store",
    },
  });
}

async function createWarp(endpoint, profile, gb, days, origin) {
  const pf = PROFILES[profile] || PROFILES.universal;
  const ep = (endpoint || WARP_ENDPOINTS["Auto (پیش‌فرض WARP)"]).trim();
  if (!/^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+):\d{1,5}$/.test(ep)) throw new Error("فرمت Endpoint درست نیست (مثال: 1.2.3.4:2408)");

  const { priv, pub } = genKeys();
  const res = await fetch("https://api.cloudflareclient.com/v0a2158/reg", {
    method: "POST",
    headers: { "Content-Type": "application/json", "CF-Client-Version": "a-6.10-2158", "User-Agent": "okhttp/3.12.1" },
    body: JSON.stringify({
      key: pub, install_id: "", fcm_token: "", tos: new Date().toISOString(),
      model: "PC", serial_number: "", locale: "en_US",
    }),
  });
  if (!res.ok) throw new Error("ثبت حساب WARP ناموفق بود (" + res.status + "). چند ثانیه بعد دوباره امتحان کن.");
  const d = await res.json();
  const peer = d.config.peers[0];
  const addr = d.config.interface.addresses;

  let reserved = [0, 0, 0];
  try { reserved = [...atob(d.config.client_id)].map((c) => c.charCodeAt(0)).slice(0, 3); } catch {}

  const conf =
`[Interface]
PrivateKey = ${priv}
Address = ${addr.v4}/32, ${addr.v6}/128
DNS = ${pf.dns}
MTU = ${pf.mtu}

[Peer]
PublicKey = ${peer.public_key}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = ${ep}
PersistentKeepalive = ${pf.ka}
`;

  const now = Math.floor(Date.now() / 1000);
  const expire = days > 0 ? now + Math.floor(days) * 86400 : 0;
  const total = gb > 0 ? Math.floor(gb * 1073741824) : 0;
  const o = { k: priv, p: peer.public_key, a: addr.v4, b: addr.v6, e: ep, r: reserved.join(","), m: pf.mtu, x: expire, t: total };
  const token = b64url(JSON.stringify(o));
  return { conf, uri: buildUri(o), sub: origin + "/sub/" + token, endpoint: ep, total, expire };
}

// ====== صفحه ======
const HTML = `<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>vpnstan</title>
<style>
:root{--bg:#f4f5f7;--card:#fff;--tx:#18181b;--mut:#71717a;--ac:#f6821f;--bd:#e4e4e7;--ok:#16a34a}
@media(prefers-color-scheme:dark){:root{--bg:#0e0e10;--card:#18181b;--tx:#f4f4f5;--mut:#a1a1aa;--bd:#2c2c30}}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,Tahoma,sans-serif;background:var(--bg);color:var(--tx);padding:16px}
.w{max-width:600px;margin:auto}
header{text-align:center;margin:8px 0 16px}
h1{font-size:28px;margin:0;color:var(--ac);letter-spacing:1px}
header p{color:var(--mut);font-size:14px;margin:4px 0 0}
.c{background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:16px;margin-bottom:14px}
label{font-size:13px;color:var(--mut);display:block;margin:12px 0 5px}
label:first-child{margin-top:0}
input,select,textarea{width:100%;padding:11px;border:1px solid var(--bd);border-radius:10px;background:var(--bg);color:var(--tx);font-size:14px}
input,textarea{direction:ltr;font-family:ui-monospace,monospace;font-size:13px}
.row{display:flex;gap:10px}.row>div{flex:1}
button{padding:11px 14px;border:0;border-radius:10px;background:var(--ac);color:#fff;font-size:14px;cursor:pointer;font-weight:600}
button.s{background:transparent;color:var(--tx);border:1px solid var(--bd);font-weight:500}
button:disabled{opacity:.5}
#g{width:100%;margin-top:16px;padding:13px;font-size:16px}
#m{font-size:13px;color:var(--mut);margin-top:10px;text-align:center;min-height:18px}
.h{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;font-size:13px;color:var(--mut)}
.h b{color:var(--tx)}
textarea{height:210px;background:transparent}
.b{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}
.b button{flex:1;min-width:110px;padding:9px 8px;font-size:13px}
.q{text-align:center;margin-top:12px}.q canvas,.q img{background:#fff;padding:8px;border-radius:8px}
small{color:var(--mut);display:block;margin-top:10px;line-height:1.7;font-size:12px}
</style></head><body><div class="w">
<header><h1>vpnstan</h1><p>ساخت کانفیگ وایرگارد برای وب و گیم</p></header>
<div class="c">
  <label>Endpoint / کشور</label>
  <select id="sel"></select>
  <label>یا IP:PORT دلخواه (اولویت با این است)</label>
  <input id="ep" placeholder="162.159.192.1:2408">
  <div class="row">
    <div><label>نوع استفاده</label>
      <select id="pf"><option value="universal">همه‌کاره (وب + گیم)</option><option value="gaming">گیم</option><option value="browsing">وب‌گردی</option></select></div>
    <div><label>تعداد کانفیگ</label>
      <select id="n"><option>1</option><option>3</option><option>5</option></select></div>
  </div>
  <div class="row">
    <div><label>حجم ساب (GB) - 0 = نامحدود</label><input id="gb" type="number" min="0" value="0" style="direction:rtl"></div>
    <div><label>مدت ساب (روز) - 0 = نامحدود</label><input id="days" type="number" min="0" value="30" style="direction:rtl"></div>
  </div>
  <button id="g">ساخت کانفیگ</button>
  <div id="m"></div>
</div>
<div id="out"></div>
<small>اگه یه کانفیگ روی اینترنتت وصل نشد، چند تا بساز با حالت Random و امتحان کن؛ هر کدوم IP و پورت متفاوتی داره. «کانفیگ» و QR برای اپ رسمی WireGuard هستن. «ساب» رو توی V2Box (Subscription) یا v2rayNG و Hiddify اضافه کن.</small>
</div>
<script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script>
<script>
var LIST=__LIST__;
var RANGES=['162.159.192.','162.159.193.','162.159.195.','188.114.96.','188.114.97.','188.114.98.','188.114.99.'];
var PORTS=[2408,500,1701,4500,854,859,864,878,880,890,891,894,903,908,928,934,939,942,943,945,946,955,968,987,988,1002,1010,1014,1018,1070,1074,1180,1387,1843,2371,2506,3138,3476,3581,3854,4177,4198,4233,5279,5956,7103,7152,7156,7281,7559,8319,8742,8854,8886];
function pick(a){return a[Math.floor(Math.random()*a.length)]}
function rnd(){return pick(RANGES)+(1+Math.floor(Math.random()*254))+':'+pick(PORTS)}
var sel=document.getElementById('sel'),out=document.getElementById('out'),m=document.getElementById('m'),g=document.getElementById('g');
LIST.forEach(function(x){var o=document.createElement('option');o.value=x[1];o.textContent=x[0]==='Random'?'Random (IP و پورت تصادفی - پیشنهادی)':x[0]+'  —  '+x[1];sel.appendChild(o)});

function copy(t,btn){
  var done=function(){var o=btn.textContent;btn.textContent='کپی شد ✓';setTimeout(function(){btn.textContent=o},1200)};
  if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(t).then(done)}
  else{var a=document.createElement('textarea');a.value=t;document.body.appendChild(a);a.select();document.execCommand('copy');a.remove();done()}
}
function mk(tag,cls,txt){var e=document.createElement(tag);if(cls)e.className=cls;if(txt)e.textContent=txt;return e}
function btn(label,cls,fn){var b=mk('button',cls,label);b.onclick=function(){fn(b)};return b}

function card(d,i){
  var c=mk('div','c'),h=mk('div','h');
  h.appendChild(mk('b','', 'کانفیگ '+i));
  var e=mk('span','',d.endpoint);e.style.direction='ltr';h.appendChild(e);c.appendChild(h);
  var ta=mk('textarea');ta.readOnly=true;ta.value=d.conf;c.appendChild(ta);
  var si=mk('input');si.readOnly=true;si.value=d.sub;si.style.marginTop='10px';c.appendChild(si);
  var inf=mk('div','h','حجم: '+(d.total?(d.total/1073741824)+' GB':'نامحدود')+'  |  انقضا: '+(d.expire?new Date(d.expire*1000).toLocaleDateString('fa-IR'):'نامحدود'));
  inf.style.marginTop='8px';c.appendChild(inf);
  var b=mk('div','b'),q=mk('div','q');q.style.display='none';
  b.appendChild(btn('کپی کانفیگ','s',function(x){copy(d.conf,x)}));
  b.appendChild(btn('کپی ساب (V2Box)','',function(x){copy(d.sub,x)}));
  b.appendChild(btn('کپی لینک','s',function(x){copy(d.uri,x)}));
  b.appendChild(btn('دانلود .conf','s',function(){
    var a=document.createElement('a');a.href=URL.createObjectURL(new Blob([d.conf],{type:'text/plain'}));
    a.download='vpnstan-'+i+'.conf';a.click()}));
  b.appendChild(btn('QR','s',function(){
    if(q.style.display==='none'){
      q.style.display='block';
      if(!q.firstChild){
        try{new QRCode(q,{text:d.conf,width:240,height:240,correctLevel:QRCode.CorrectLevel.L})}
        catch(e){q.textContent='QR در دسترس نیست (اینترنت یا کتابخانه)'}
      }
    }else q.style.display='none';
  }));
  c.appendChild(b);c.appendChild(q);
  return c;
}

g.onclick=async function(){
  var n=+document.getElementById('n').value,custom=document.getElementById('ep').value.trim();
  g.disabled=true;out.innerHTML='';var ok=0;
  for(var i=1;i<=n;i++){
    m.textContent='در حال ساخت '+i+' از '+n+' ...';
    var ep=custom||sel.value;if(ep==='random')ep=rnd();else if(ep==='random217')ep='217.23.3.'+(1+Math.floor(Math.random()*254))+':2408';
    try{
      var r=await fetch('/api/new',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({endpoint:ep,profile:document.getElementById('pf').value,gb:document.getElementById('gb').value,days:document.getElementById('days').value})});
      var d=await r.json();
      if(d.error){m.textContent='خطا: '+d.error;break}
      out.appendChild(card(d,i));ok++;
    }catch(e){m.textContent='خطا: '+e.message;break}
    if(i<n)await new Promise(function(res){setTimeout(res,1200)});
  }
  if(ok===n)m.textContent='آماده شد ✓';
  g.disabled=false;
};
</script></body></html>`;

export default {
  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === "/api/new" && req.method === "POST") {
      try {
        const body = await req.json().catch(() => ({}));
        return Response.json(await createWarp(body.endpoint, body.profile, +body.gb || 0, +body.days || 0, url.origin));
      } catch (e) {
        return Response.json({ error: e.message }, { status: 500 });
      }
    }
    if (url.pathname.startsWith("/sub/")) return subResponse(url.pathname.slice(5));
    const list = [
      ...Object.entries(COUNTRY_ENDPOINTS),
      ["Random", "random"],
      ["Random 217.23.3.x (IP خودکار)", "random217"],
      ...Object.entries(EXTRA_ENDPOINTS),
      ...Object.entries(WARP_ENDPOINTS),
    ];
    return new Response(HTML.replace("__LIST__", JSON.stringify(list)), {
      headers: { "Content-Type": "text/html; charset=utf-8" },
    });
  },
};
